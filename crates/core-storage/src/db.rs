//! Encrypted SQLite3MC 2.8.0 wrapper (`chacha20` + `WAL`, ADR-003).
//!
//! WAL checkpoint cadence policy (Phase 1):
//! - Steady state: keep SQLite's default WAL autocheckpoint (`1000` pages) with
//!   `sqlite3_busy_timeout(5000)`.
//! - Explicit truncation: run `checkpoint_truncate()` on graceful shutdown
//!   (`EncryptedDb::close`) and after schema migrations, `VACUUM`, or bulk deletes.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;
use std::ptr;

use core_logging::StorageOp;
use win_platform::excluded_memory::ExcludedSecretPage;

use crate::error::StorageError;
use crate::ffi::{
    self, SQLITE_CHECKPOINT_TRUNCATE, SQLITE_DONE, SQLITE_OK, SQLITE_OPEN_CREATE,
    SQLITE_OPEN_READWRITE, SQLITE_ROW, Sqlite3, Sqlite3Stmt,
};
use crate::key::CipherKey;

/// Default busy timeout verified in ADR-003 (milliseconds).
pub const DEFAULT_BUSY_TIMEOUT_MS: c_int = 5_000;

/// Return statistics from `sqlite3_wal_checkpoint_v2(..., SQLITE_CHECKPOINT_TRUNCATE, ...)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointStats {
    pub log_frames: i32,
    pub checkpointed_frames: i32,
}

/// Return the linked SQLite3 Multiple Ciphers version string.
pub fn mc_version() -> &'static str {
    // SAFETY: `sqlite3mc_version` returns a static NUL-terminated ASCII string.
    let ptr = unsafe { ffi::sqlite3mc_version() };
    if ptr.is_null() {
        return "";
    }
    // SAFETY: Pointer is non-null, static, and NUL-terminated.
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap_or("")
}

struct RawDb {
    ptr: *mut Sqlite3,
}

impl RawDb {
    fn as_ptr(&self) -> *mut Sqlite3 {
        self.ptr
    }

    fn take(&mut self) -> *mut Sqlite3 {
        let ptr = self.ptr;
        self.ptr = ptr::null_mut();
        ptr
    }
}

impl Drop for RawDb {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` is an exclusively owned handle that has not been closed yet.
            unsafe {
                let _ = ffi::sqlite3_close(self.ptr);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

struct RawStmt {
    ptr: *mut Sqlite3Stmt,
}

impl RawStmt {
    fn as_ptr(&self) -> *mut Sqlite3Stmt {
        self.ptr
    }
}

impl Drop for RawStmt {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` is an exclusively owned statement handle.
            unsafe {
                let _ = ffi::sqlite3_finalize(self.ptr);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

/// Encrypted local database connection backed by SQLite3MC (`chacha20` + `WAL`).
pub struct EncryptedDb {
    raw: RawDb,
}

impl EncryptedDb {
    /// Open or create an encrypted database at `path` using a raw 256-bit `CipherKey`.
    /// Never uses URI `?key=` query strings or heap-allocated SQL key text.
    pub fn open(path: &Path, key: &CipherKey) -> Result<Self, StorageError> {
        let path_str = path.to_str().ok_or(StorageError::InvalidPath)?;
        let c_path = CString::new(path_str).map_err(|_| StorageError::InvalidPath)?;

        let mut handle: *mut Sqlite3 = ptr::null_mut();
        // SAFETY: `c_path` is NUL-terminated, `handle` is valid out memory, and no URI VFS is used.
        let open_rc = unsafe {
            ffi::sqlite3_open_v2(
                c_path.as_ptr(),
                &mut handle,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                ptr::null(),
            )
        };
        let raw = RawDb { ptr: handle };

        if open_rc != SQLITE_OK {
            let (ext, msg) = if raw.as_ptr().is_null() {
                (open_rc, String::from("<no handle>"))
            } else {
                last_db_error(raw.as_ptr())
            };
            return Err(StorageError::Sqlite {
                op: StorageOp::Open,
                code: open_rc,
                extended_code: ext,
                message: msg,
            });
        }

        // SAFETY: `raw.as_ptr()` is a live, valid connection handle.
        let busy_rc = unsafe { ffi::sqlite3_busy_timeout(raw.as_ptr(), DEFAULT_BUSY_TIMEOUT_MS) };
        if busy_rc != SQLITE_OK {
            return Err(sqlite_error(raw.as_ptr(), StorageOp::Open, busy_rc));
        }

        // Select `chacha20` via its runtime registered index and encrypt temp DBs too.
        // SAFETY: Both C strings are static and NUL-terminated; `raw` is live.
        let cipher_idx = unsafe { ffi::sqlite3mc_cipher_index(c"chacha20".as_ptr()) };
        if cipher_idx < 1 {
            return Err(StorageError::CipherUnavailable { cipher: "chacha20" });
        }
        // SAFETY: `raw` is live and `cipher_idx` was returned by `sqlite3mc_cipher_index`.
        let configured =
            unsafe { ffi::sqlite3mc_config(raw.as_ptr(), c"cipher".as_ptr(), cipher_idx) };
        if configured != cipher_idx {
            return Err(StorageError::CipherUnavailable { cipher: "chacha20" });
        }
        // SAFETY: `encrypt_temp_db = 1` enables encryption for temporary databases.
        let temp_enc =
            unsafe { ffi::sqlite3mc_config(raw.as_ptr(), c"encrypt_temp_db".as_ptr(), 1) };
        if temp_enc != 1 {
            return Err(StorageError::CipherUnavailable {
                cipher: "encrypt_temp_db",
            });
        }

        // Build and execute `PRAGMA key = 'raw:hex:<64 hex>';` from a temporary excluded page.
        {
            let mut key_page = ExcludedSecretPage::allocate(128)?;
            let _ = key.write_raw_key_pragma(&mut key_page);
            let key_rc = exec_cstr(
                raw.as_ptr(),
                key_page.as_slice().as_ptr().cast::<c_char>(),
                StorageOp::Open,
            );
            // `key_page` is wiped via write_volatile(0) and unregistered immediately on drop.
            key_rc?;
        }

        // Verify the key right away (`PRAGMA key` returns OK before the first read/write).
        {
            let stmt = prepare(
                raw.as_ptr(),
                "SELECT count(*) FROM sqlite_master;",
                StorageOp::Open,
            )?;
            // SAFETY: `stmt` is a freshly prepared statement on a live connection.
            let step_rc = unsafe { ffi::sqlite3_step(stmt.as_ptr()) };
            if step_rc != SQLITE_ROW && step_rc != SQLITE_DONE {
                return Err(sqlite_error(raw.as_ptr(), StorageOp::Open, step_rc));
            }
        }

        let db = Self { raw };
        db.verify_wal_mode()?;
        db.exec_simple(
            "PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;",
            StorageOp::Open,
        )?;
        db.exec_simple(
            "CREATE TABLE IF NOT EXISTS app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
            StorageOp::Migrate,
        )?;
        Ok(db)
    }

    fn verify_wal_mode(&self) -> Result<(), StorageError> {
        let stmt = prepare(
            self.raw.as_ptr(),
            "PRAGMA journal_mode = WAL;",
            StorageOp::Open,
        )?;
        // SAFETY: `stmt` is live and belongs to `self.raw`.
        let step_rc = unsafe { ffi::sqlite3_step(stmt.as_ptr()) };
        if step_rc != SQLITE_ROW {
            return Err(sqlite_error(self.raw.as_ptr(), StorageOp::Open, step_rc));
        }
        let mode = read_text_column(stmt.as_ptr(), 0)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StorageError::UnexpectedState("journal_mode is not WAL"));
        }
        Ok(())
    }

    /// Execute one or more non-parameterized SQL statements (DDL, migrations, pragmas).
    pub fn exec_simple(&self, sql: &str, op: StorageOp) -> Result<(), StorageError> {
        let c_sql = CString::new(sql).map_err(|_| StorageError::InvalidSql)?;
        exec_cstr(self.raw.as_ptr(), c_sql.as_ptr(), op)
    }

    /// Insert or update a UTF-8 metadata value using a parameterized prepared statement.
    pub fn put_meta(&self, key: &str, value: &str) -> Result<(), StorageError> {
        let stmt = prepare(
            self.raw.as_ptr(),
            "INSERT INTO app_meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            StorageOp::Query,
        )?;
        bind_text(self.raw.as_ptr(), stmt.as_ptr(), 1, key)?;
        bind_text(self.raw.as_ptr(), stmt.as_ptr(), 2, value)?;
        // SAFETY: `stmt` has all parameters bound on a live connection.
        let step_rc = unsafe { ffi::sqlite3_step(stmt.as_ptr()) };
        if step_rc != SQLITE_DONE {
            return Err(sqlite_error(self.raw.as_ptr(), StorageOp::Query, step_rc));
        }
        Ok(())
    }

    /// Read a UTF-8 metadata value by exact key.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>, StorageError> {
        let stmt = prepare(
            self.raw.as_ptr(),
            "SELECT value FROM app_meta WHERE key = ?1;",
            StorageOp::Query,
        )?;
        bind_text(self.raw.as_ptr(), stmt.as_ptr(), 1, key)?;
        // SAFETY: `stmt` has parameter 1 bound on a live connection.
        let step_rc = unsafe { ffi::sqlite3_step(stmt.as_ptr()) };
        match step_rc {
            SQLITE_ROW => Ok(Some(read_text_column(stmt.as_ptr(), 0)?)),
            SQLITE_DONE => Ok(None),
            other => Err(sqlite_error(self.raw.as_ptr(), StorageOp::Query, other)),
        }
    }

    /// Force a `TRUNCATE` WAL checkpoint to fold committed frames back into the DB file.
    pub fn checkpoint_truncate(&self) -> Result<CheckpointStats, StorageError> {
        let mut log_frames: c_int = 0;
        let mut ckpt_frames: c_int = 0;
        // SAFETY: `self.raw` is live, `z_db` is static NUL-terminated, and out pointers are valid.
        let rc = unsafe {
            ffi::sqlite3_wal_checkpoint_v2(
                self.raw.as_ptr(),
                c"main".as_ptr(),
                SQLITE_CHECKPOINT_TRUNCATE,
                &mut log_frames,
                &mut ckpt_frames,
            )
        };
        if rc != SQLITE_OK {
            return Err(sqlite_error(self.raw.as_ptr(), StorageOp::Checkpoint, rc));
        }
        Ok(CheckpointStats {
            log_frames,
            checkpointed_frames: ckpt_frames,
        })
    }

    /// Checkpoint WAL with truncation and close the connection cleanly.
    pub fn close(mut self) -> Result<(), StorageError> {
        let ckpt_res = self.checkpoint_truncate();
        let ptr = self.raw.take();
        // SAFETY: `ptr` was owned exclusively by `self.raw` and has not been closed.
        let close_rc = unsafe { ffi::sqlite3_close(ptr) };
        ckpt_res?;
        if close_rc != SQLITE_OK {
            return Err(StorageError::Sqlite {
                op: StorageOp::Checkpoint,
                code: close_rc,
                extended_code: close_rc,
                message: String::from("sqlite3_close failed"),
            });
        }
        Ok(())
    }
}

fn prepare(db: *mut Sqlite3, sql: &str, op: StorageOp) -> Result<RawStmt, StorageError> {
    let n_byte = c_int::try_from(sql.len()).map_err(|_| StorageError::InputTooLarge)?;
    let mut stmt_ptr: *mut Sqlite3Stmt = ptr::null_mut();
    // SAFETY: `db` is live, `sql` spans `n_byte` valid UTF-8 bytes, and `pz_tail` is null.
    let rc = unsafe {
        ffi::sqlite3_prepare_v2(
            db,
            sql.as_ptr().cast::<c_char>(),
            n_byte,
            &mut stmt_ptr,
            ptr::null_mut(),
        )
    };
    if rc != SQLITE_OK {
        return Err(sqlite_error(db, op, rc));
    }
    if stmt_ptr.is_null() {
        return Err(StorageError::UnexpectedState(
            "sqlite3_prepare_v2 returned null",
        ));
    }
    Ok(RawStmt { ptr: stmt_ptr })
}

fn bind_text(
    db: *mut Sqlite3,
    stmt: *mut Sqlite3Stmt,
    index: c_int,
    value: &str,
) -> Result<(), StorageError> {
    let n_bytes = c_int::try_from(value.len()).map_err(|_| StorageError::InputTooLarge)?;
    // SAFETY: `stmt` is live, `value.as_ptr()` is non-null for `n_bytes`, and
    // `sqlite_transient()` ensures SQLite copies the bytes before returning.
    let rc = unsafe {
        ffi::sqlite3_bind_text(
            stmt,
            index,
            value.as_ptr().cast::<c_char>(),
            n_bytes,
            ffi::sqlite_transient(),
        )
    };
    if rc != SQLITE_OK {
        return Err(sqlite_error(db, StorageOp::Query, rc));
    }
    Ok(())
}

fn read_text_column(stmt: *mut Sqlite3Stmt, col: c_int) -> Result<String, StorageError> {
    // SAFETY: Caller only invokes this immediately after `sqlite3_step` returned `SQLITE_ROW`.
    let ptr = unsafe { ffi::sqlite3_column_text(stmt, col) };
    // SAFETY: Same lifetime precondition as `sqlite3_column_text`.
    let len = unsafe { ffi::sqlite3_column_bytes(stmt, col) };
    if ptr.is_null() || len <= 0 {
        return Ok(String::new());
    }
    // SAFETY: `ptr` is non-null and SQLite guarantees `len` valid bytes until next step/finalize.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| StorageError::Utf8Column)
}

fn exec_cstr(db: *mut Sqlite3, c_sql: *const c_char, op: StorageOp) -> Result<(), StorageError> {
    let mut errmsg: *mut c_char = ptr::null_mut();
    // SAFETY: `db` is live, `c_sql` is NUL-terminated, and no row callback is provided.
    let rc = unsafe { ffi::sqlite3_exec(db, c_sql, ptr::null(), ptr::null_mut(), &mut errmsg) };
    if rc == SQLITE_OK {
        return Ok(());
    }
    let ext = unsafe { ffi::sqlite3_extended_errcode(db) };
    let message = if errmsg.is_null() {
        last_db_error(db).1
    } else {
        // SAFETY: SQLite allocated `errmsg` as a NUL-terminated string; freed immediately below.
        let text = unsafe { CStr::from_ptr(errmsg) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: `errmsg` came from `sqlite3_exec` and must be released via `sqlite3_free`.
        unsafe { ffi::sqlite3_free(errmsg.cast::<c_void>()) };
        text
    };
    Err(StorageError::Sqlite {
        op,
        code: rc,
        extended_code: ext,
        message,
    })
}

fn last_db_error(db: *mut Sqlite3) -> (i32, String) {
    // SAFETY: `db` is a valid connection handle.
    let ext = unsafe { ffi::sqlite3_extended_errcode(db) };
    // SAFETY: Pointer returned by `sqlite3_errmsg` is owned by SQLite until the next API call.
    let ptr = unsafe { ffi::sqlite3_errmsg(db) };
    let msg = if ptr.is_null() {
        String::from("<null>")
    } else {
        // SAFETY: Non-null NUL-terminated C string from SQLite.
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    };
    (ext, msg)
}

fn sqlite_error(db: *mut Sqlite3, op: StorageOp, code: c_int) -> StorageError {
    let (extended_code, message) = last_db_error(db);
    StorageError::Sqlite {
        op,
        code,
        extended_code,
        message,
    }
}
