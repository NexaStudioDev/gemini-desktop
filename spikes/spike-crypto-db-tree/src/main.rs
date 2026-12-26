//! Spike 3 (crypto / DB / tray / hotkey): one console binary that proves the
//! whole native dependency tree links cleanly under `+crt-static`:
//!
//!   1. SQLite3MC 2.8.0 (SQLite 3.54.1) C amalgamation compiled by `build.rs`
//!      via `cc`, driven through raw `sqlite3_*` / `sqlite3mc_*` FFI:
//!      open -> `PRAGMA cipher = 'chacha20'` -> `PRAGMA key` (throwaway local
//!      passphrase, never an API key, no `?key=` URI) -> WAL -> table ->
//!      Spanish/Unicode row -> `PRAGMA wal_checkpoint(TRUNCATE)` (callback
//!      logs busy/log/checkpointed) -> close -> raw byte inspection of the
//!      DB/WAL (not the plaintext SQLite header, plaintext absent) -> reopen
//!      with the correct key (count = 1) -> wrong key fails on SELECT.
//!   2. TLS handshake with rustls 0.23 + aws-lc-rs 1.20 + webpki-roots (no
//!      system trust store), first reachable of example.com:443,
//!      www.rust-lang.org:443, github.com:443, then an HTTPS `GET /` and the
//!      logged status line. Runs on a Pentium G3250 via runtime CPU feature
//!      dispatch (any missing ISA must not raise `#UD`).
//!   3. `--tray` / `--hotkey` reachable branches that call tray-icon 0.28 and
//!      global-hotkey 0.11 (including muda/windows) so their Windows code is
//!      linked and exercised without requiring a visible desktop.
//!
//! Everything is written to the exe-adjacent `spike3-crypto-db-tree.log`
//! (flushed per line) and echoed to stdout/stderr. Default exit code is 0
//! only if every DB/TLS assertion passes.

use std::env;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LOG_FILE: &str = "spike3-crypto-db-tree.log";
const CIPHER: &str = "chacha20";
// Throwaway local passphrase for a throwaway local test database. NOT a real
// API key and not read from any URI/query string.
const TEST_PASSPHRASE: &str = "spike3-local-throwaway-passphrase-not-a-real-key";
const WRONG_PASSPHRASE: &str = "spike3-wrong-passphrase-deliberate";
const PLAINTEXT_MARKER: &str = "PLAINTEXT_MARKER_SPIKE3_SECRETO";
const SPANISH_FRAGMENT: &str =
    "Hola, ¿cómo estás? Nota cifrada con SQLite3MC 2.8.0 y ChaCha20: ñ á é í ó ú ü 🙂 漢字";
const TLS_HOSTS: [&str; 3] = ["example.com", "www.rust-lang.org", "github.com"];

// sqlite3 result codes used below.
const SQLITE_OK: c_int = 0;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

struct Log {
    file: File,
    path: PathBuf,
    started: std::time::Instant,
}

impl Log {
    fn new(path: PathBuf) -> std::io::Result<Self> {
        let file = File::create(&path)?;
        Ok(Self {
            file,
            path,
            started: std::time::Instant::now(),
        })
    }

    fn line(&mut self, message: impl AsRef<str>) {
        let message = message.as_ref();
        let elapsed_ms = self.started.elapsed().as_millis();
        let full = format!("t={elapsed_ms}ms {message}");
        let _ = writeln!(self.file, "{full}");
        let _ = self.file.flush();
        println!("{full}");
    }
}

// ---------------------------------------------------------------------------
// Raw SQLite3MC FFI (linked from the static C library built in build.rs)
// ---------------------------------------------------------------------------

#[repr(C)]
struct Sqlite3 {
    _private: [u8; 0],
}

type SqliteCallback =
    Option<unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>;

unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut Sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut Sqlite3) -> c_int;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: SqliteCallback,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    fn sqlite3_libversion() -> *const c_char;
    fn sqlite3_changes(db: *mut Sqlite3) -> c_int;
    fn sqlite3_busy_timeout(db: *mut Sqlite3, ms: c_int) -> c_int;
    fn sqlite3mc_version() -> *const c_char;
    fn sqlite3mc_cipher_count() -> c_int;
    fn sqlite3mc_cipher_name(cipher_index: c_int) -> *const c_char;

    // rustls + aws-lc-rs symbols only enter the link line if the code below
    // actually references them; the references live in `run_tls_test`.
    fn sqlite3_compileoption_get(n: c_int) -> *const c_char;
}

fn rc_name(rc: c_int) -> &'static str {
    match rc {
        0 => "SQLITE_OK",
        1 => "SQLITE_ERROR",
        2 => "SQLITE_INTERNAL",
        3 => "SQLITE_PERM",
        4 => "SQLITE_ABORT",
        5 => "SQLITE_BUSY",
        6 => "SQLITE_LOCKED",
        7 => "SQLITE_NOMEM",
        8 => "SQLITE_READONLY",
        9 => "SQLITE_INTERRUPT",
        10 => "SQLITE_IOERR",
        11 => "SQLITE_CORRUPT",
        13 => "SQLITE_FULL",
        14 => "SQLITE_CANTOPEN",
        19 => "SQLITE_CONSTRAINT",
        20 => "SQLITE_MISMATCH",
        21 => "SQLITE_MISUSE",
        26 => "SQLITE_NOTADB",
        _ => "SQLITE_OTHER",
    }
}

struct ExecResult {
    rc: c_int,
    rows: Vec<Vec<String>>,
    error: Option<String>,
}

unsafe extern "C" fn collect_row(
    arg: *mut c_void,
    ncols: c_int,
    values: *mut *mut c_char,
    _names: *mut *mut c_char,
) -> c_int {
    // SAFETY: `arg` is the `&mut Vec<Vec<String>>` passed to `sqlite3_exec`
    // below; SQLite invokes this callback synchronously with `ncols` entries
    // in `values` (NULL entries mean SQL NULL).
    unsafe {
        let rows = &mut *(arg.cast::<Vec<Vec<String>>>());
        let mut row = Vec::with_capacity(ncols.max(0) as usize);
        for i in 0..ncols {
            let value = *values.add(i as usize);
            if value.is_null() {
                row.push("NULL".to_owned());
            } else {
                row.push(CStr::from_ptr(value).to_string_lossy().into_owned());
            }
        }
        rows.push(row);
    }
    0
}

fn exec_raw(db: *mut Sqlite3, sql: &str) -> ExecResult {
    let c_sql = CString::new(sql).expect("SQL text must not contain NUL");
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut errmsg: *mut c_char = std::ptr::null_mut();
    // SAFETY: `db` is a live connection, `c_sql` is NUL-terminated and outlives
    // the call, `rows` stays alive for the callback, and `errmsg` is freed
    // with `sqlite3_free` if SQLite allocated it.
    let rc = unsafe {
        sqlite3_exec(
            db,
            c_sql.as_ptr(),
            Some(collect_row),
            (&raw mut rows).cast::<c_void>(),
            &mut errmsg,
        )
    };
    let error = if rc == SQLITE_OK {
        None
    } else {
        // SAFETY: on error SQLite may have written an allocated message.
        let message = if errmsg.is_null() {
            String::from("<null>")
        } else {
            let text = unsafe { CStr::from_ptr(errmsg) }
                .to_string_lossy()
                .into_owned();
            unsafe { sqlite3_free(errmsg.cast::<c_void>()) };
            text
        };
        // SAFETY: `db` is still live even after a failed statement.
        let db_message = unsafe {
            let ptr = sqlite3_errmsg(db);
            if ptr.is_null() {
                String::from("<null>")
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        };
        Some(format!("errmsg={message:?} sqlite3_errmsg={db_message:?}"))
    };
    ExecResult { rc, rows, error }
}

fn exec_step(log: &mut Log, db: *mut Sqlite3, label: &str, sql: &str, display: &str) -> ExecResult {
    let result = exec_raw(db, sql);
    match &result.error {
        Some(error) => log.line(format!(
            "db: step={label} sql={display} -> rc={} ({}) rows={:?} ERROR: {error}",
            result.rc,
            rc_name(result.rc),
            result.rows
        )),
        None => log.line(format!(
            "db: step={label} sql={display} -> rc={} ({}) rows={:?}",
            result.rc,
            rc_name(result.rc),
            result.rows
        )),
    }
    result
}

fn open_db(log: &mut Log, path: &Path, label: &str) -> Result<*mut Sqlite3, String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))?;
    let c_path = CString::new(path_str).map_err(|_| "path contains NUL".to_owned())?;
    let mut db: *mut Sqlite3 = std::ptr::null_mut();
    // SAFETY: `c_path` is NUL-terminated, `db` is a valid out pointer and no
    // VFS override is requested (null).
    let rc = unsafe {
        sqlite3_open_v2(
            c_path.as_ptr(),
            &mut db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
            std::ptr::null(),
        )
    };
    if rc != SQLITE_OK {
        // SAFETY: sqlite3_open_v2 may still allocate a handle on failure and
        // requires it to be closed.
        let message = if db.is_null() {
            String::from("<no handle>")
        } else {
            let text = unsafe {
                let ptr = sqlite3_errmsg(db);
                if ptr.is_null() {
                    String::from("<null>")
                } else {
                    CStr::from_ptr(ptr).to_string_lossy().into_owned()
                }
            };
            unsafe { sqlite3_close(db) };
            text
        };
        log.line(format!(
            "db[{label}]: sqlite3_open_v2({path_str:?}) -> rc={rc} ({}) ERROR: {message}",
            rc_name(rc)
        ));
        return Err(format!("open failed rc={rc} ({}) {message}", rc_name(rc)));
    }
    log.line(format!(
        "db[{label}]: sqlite3_open_v2({path_str:?}, READWRITE|CREATE) -> rc=0 (SQLITE_OK)"
    ));
    // SAFETY: `db` is a live connection handle.
    let busy_rc = unsafe { sqlite3_busy_timeout(db, 5_000) };
    log.line(format!(
        "db[{label}]: sqlite3_busy_timeout(5000) -> rc={busy_rc} ({})",
        rc_name(busy_rc)
    ));
    Ok(db)
}

fn close_db(log: &mut Log, db: *mut Sqlite3, label: &str) -> bool {
    // SAFETY: `db` is a live connection handle that is not used afterwards.
    let rc = unsafe { sqlite3_close(db) };
    log.line(format!(
        "db[{label}]: sqlite3_close -> rc={rc} ({})",
        rc_name(rc)
    ));
    rc == SQLITE_OK
}

// ---------------------------------------------------------------------------
// Byte inspection
// ---------------------------------------------------------------------------

fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

struct Inspection {
    exists: bool,
    size: usize,
    plain_sqlite_header: bool,
    plaintext_marker: bool,
    spanish_plaintext: bool,
}

fn inspect_file(log: &mut Log, path: &Path, phase: &str) -> Inspection {
    match fs::read(path) {
        Ok(bytes) => {
            let magic = &bytes[..bytes.len().min(16)];
            let magic_hex: String = magic.iter().map(|b| format!("{b:02x}")).collect();
            let magic_ascii: String = magic
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            let plain_sqlite_header = bytes.starts_with(b"SQLite format 3\0");
            let plaintext_marker = find_subslice(&bytes, PLAINTEXT_MARKER.as_bytes());
            let spanish_plaintext = find_subslice(&bytes, SPANISH_FRAGMENT.as_bytes());
            log.line(format!(
                "inspect[{phase}]: file={} size={} magic_hex={magic_hex} magic_ascii={magic_ascii:?} \
                 header_is_plain_sqlite={plain_sqlite_header} plaintext_marker_found={plaintext_marker} \
                 spanish_utf8_found={spanish_plaintext}",
                path.display(),
                bytes.len()
            ));
            Inspection {
                exists: true,
                size: bytes.len(),
                plain_sqlite_header,
                plaintext_marker,
                spanish_plaintext,
            }
        }
        Err(error) => {
            log.line(format!(
                "inspect[{phase}]: file={} absent/unreadable ({error})",
                path.display()
            ));
            Inspection {
                exists: false,
                size: 0,
                plain_sqlite_header: false,
                plaintext_marker: false,
                spanish_plaintext: false,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// DB test sequence
// ---------------------------------------------------------------------------

fn run_db_test(log: &mut Log, dir: &Path) -> usize {
    let mut failures = 0usize;
    let pid = std::process::id();
    let base = format!("spike3-test-{pid}.db");
    let db_path = dir.join(&base);
    let candidates = [
        db_path.clone(),
        dir.join(format!("{base}-wal")),
        dir.join(format!("{base}-shm")),
        dir.join(format!("{base}-journal")),
    ];
    log.line(format!(
        "db: test database base={base} dir={}",
        dir.display()
    ));
    for path in &candidates {
        match fs::remove_file(path) {
            Ok(()) => log.line(format!("db: removed old {}", path.display())),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => log.line(format!(
                "db: warning could not remove {}: {error}",
                path.display()
            )),
        }
    }

    // Versions and supported ciphers.
    // SAFETY: both pointers are static NUL-terminated strings in the amalgamation.
    let (mc_version, sqlite_version, cipher_count, cipher_names) = unsafe {
        let mc_ptr = sqlite3mc_version();
        let sq_ptr = sqlite3_libversion();
        let mc = if mc_ptr.is_null() {
            String::from("<null>")
        } else {
            CStr::from_ptr(mc_ptr).to_string_lossy().into_owned()
        };
        let sq = if sq_ptr.is_null() {
            String::from("<null>")
        } else {
            CStr::from_ptr(sq_ptr).to_string_lossy().into_owned()
        };
        let count = sqlite3mc_cipher_count();
        let mut names = Vec::new();
        for index in 0..count {
            let ptr = sqlite3mc_cipher_name(index);
            let name = if ptr.is_null() {
                String::from("<null>")
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            };
            names.push(name);
        }
        (mc, sq, count, names)
    };
    log.line(format!("db: sqlite3mc_version()={mc_version:?}"));
    log.line(format!("db: sqlite3_libversion()={sqlite_version:?}"));
    log.line(format!(
        "db: sqlite3mc_cipher_count()={cipher_count} sqlite3mc_cipher_name(0..count)={cipher_names:?}"
    ));
    let has_chacha20 = cipher_names
        .iter()
        .any(|name| name.eq_ignore_ascii_case(CIPHER));
    log.line(format!("db: cipher {CIPHER} available={has_chacha20}"));
    if !has_chacha20 {
        failures += 1;
        log.line(format!("db: FAIL cipher {CIPHER} not listed"));
    }

    // Log selected SQLite compile options (evidence that SQLite3MC codec is in).
    let mut options = Vec::new();
    for n in 0..64 {
        // SAFETY: index scan stops at the first null pointer.
        let ptr = unsafe { sqlite3_compileoption_get(n) };
        if ptr.is_null() {
            break;
        }
        // SAFETY: returned pointer is NUL-terminated.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        if text.to_ascii_lowercase().contains("mc")
            || text.to_ascii_lowercase().contains("cipher")
            || text.to_ascii_lowercase().contains("codec")
            || text.to_ascii_lowercase().contains("threadsafe")
        {
            options.push(text);
        }
    }
    log.line(format!(
        "db: sqlite3_compileoption (codec related)={options:?}"
    ));

    // --- Phase 1: create, configure cipher + key, write encrypted row. ---
    let db = match open_db(log, &db_path, "create") {
        Ok(db) => db,
        Err(error) => {
            log.line(format!("db: FAIL create open: {error}"));
            return failures + 1;
        }
    };

    let cipher_step = exec_step(
        log,
        db,
        "set-cipher",
        &format!("PRAGMA cipher = '{CIPHER}'"),
        &format!("PRAGMA cipher = '{CIPHER}'"),
    );
    if cipher_step.rc != SQLITE_OK {
        failures += 1;
        log.line("db: FAIL setting PRAGMA cipher");
    }

    let key_sql = format!("PRAGMA key = '{TEST_PASSPHRASE}'");
    let key_step = exec_step(
        log,
        db,
        "set-key",
        &key_sql,
        "PRAGMA key = '***' (throwaway local test passphrase, not a real API key)",
    );
    if key_step.rc != SQLITE_OK {
        failures += 1;
        log.line("db: FAIL setting PRAGMA key");
    }
    let key_ack_ok = key_step
        .rows
        .first()
        .and_then(|row| row.first())
        .is_some_and(|value| value == "ok");
    log.line(format!("db: PRAGMA key acknowledged ok={key_ack_ok}"));

    let show_cipher = exec_step(log, db, "show-cipher", "PRAGMA cipher", "PRAGMA cipher");
    let cipher_effective = show_cipher
        .rows
        .first()
        .and_then(|row| row.first())
        .is_some_and(|value| value.eq_ignore_ascii_case(CIPHER));
    log.line(format!(
        "db: effective cipher is {CIPHER}={cipher_effective}"
    ));
    if show_cipher.rc != SQLITE_OK || !cipher_effective {
        failures += 1;
        log.line("db: FAIL effective cipher mismatch");
    }

    let wal_step = exec_step(
        log,
        db,
        "journal-wal",
        "PRAGMA journal_mode = WAL",
        "PRAGMA journal_mode = WAL",
    );
    let wal_mode_ok = wal_step
        .rows
        .first()
        .and_then(|row| row.first())
        .is_some_and(|value| value.eq_ignore_ascii_case("wal"));
    log.line(format!("db: journal_mode WAL active={wal_mode_ok}"));
    if wal_step.rc != SQLITE_OK || !wal_mode_ok {
        failures += 1;
        log.line("db: FAIL enabling WAL");
    }

    let create_step = exec_step(
        log,
        db,
        "create-table",
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)",
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)",
    );
    if create_step.rc != SQLITE_OK {
        failures += 1;
    }

    let expected_body = format!("{PLAINTEXT_MARKER} — {SPANISH_FRAGMENT}");
    let insert_sql = format!(
        "INSERT INTO notes(body) VALUES ('{}')",
        expected_body.replace('\'', "''")
    );
    let insert_step = exec_step(
        log,
        db,
        "insert-row",
        &insert_sql,
        "INSERT INTO notes(body) VALUES ('PLAINTEXT_MARKER_SPIKE3_SECRETO — Hola, ¿cómo estás? ... 漢字')",
    );
    // SAFETY: `db` is live.
    let changes = unsafe { sqlite3_changes(db) };
    log.line(format!(
        "db: insert rc={} ({}) sqlite3_changes={changes}",
        insert_step.rc,
        rc_name(insert_step.rc)
    ));
    if insert_step.rc != SQLITE_OK || changes != 1 {
        failures += 1;
        log.line("db: FAIL inserting Spanish row");
    }

    // Checkpoint with callback: sqlite3_exec already captured the result row
    // (busy, log, checkpointed) through collect_row.
    let checkpoint = exec_step(
        log,
        db,
        "wal-checkpoint",
        "PRAGMA wal_checkpoint(TRUNCATE)",
        "PRAGMA wal_checkpoint(TRUNCATE)",
    );
    if let Some(row) = checkpoint.rows.first() {
        let busy = row.first().map(String::as_str).unwrap_or("<missing>");
        let log_frames = row.get(1).map(String::as_str).unwrap_or("<missing>");
        let checkpointed = row.get(2).map(String::as_str).unwrap_or("<missing>");
        log.line(format!(
            "db: wal_checkpoint result busy={busy} log={log_frames} checkpointed={checkpointed}"
        ));
        if busy != "0" {
            failures += 1;
            log.line("db: FAIL wal_checkpoint busy != 0");
        }
    } else {
        failures += 1;
        log.line("db: FAIL wal_checkpoint returned no (busy,log,checkpointed) row");
    }
    if checkpoint.rc != SQLITE_OK {
        failures += 1;
    }

    // Inspect while still open (WAL exists until close) and after close.
    let wal_path = dir.join(format!("{base}-wal"));
    log.line("db: --- pre-close byte inspection (DB + WAL) ---");
    let pre_db = inspect_file(log, &db_path, "pre-close");
    let pre_wal = inspect_file(log, &wal_path, "pre-close");
    for (name, inspection) in [("db", &pre_db), ("wal", &pre_wal)] {
        if inspection.exists && inspection.size > 0 {
            if inspection.plain_sqlite_header {
                failures += 1;
                log.line(format!(
                    "db: FAIL pre-close {name} has plaintext SQLite header"
                ));
            }
            if inspection.plaintext_marker || inspection.spanish_plaintext {
                failures += 1;
                log.line(format!(
                    "db: FAIL pre-close {name} contains plaintext row data"
                ));
            }
        }
    }

    let close_ok = close_db(log, db, "create");
    if !close_ok {
        failures += 1;
    }

    log.line("db: --- post-close byte inspection ---");
    let post_db = inspect_file(log, &db_path, "post-close");
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let path = dir.join(format!("{base}{suffix}"));
        if !suffix.is_empty() && path.exists() {
            let inspection = inspect_file(log, &path, "post-close-sidecar");
            if inspection.plain_sqlite_header
                || inspection.plaintext_marker
                || inspection.spanish_plaintext
            {
                failures += 1;
                log.line(format!(
                    "db: FAIL sidecar {} exposes plaintext SQLite header or row data",
                    path.display()
                ));
            }
        }
    }
    if !post_db.exists || post_db.size == 0 {
        failures += 1;
        log.line("db: FAIL encrypted database file missing or empty after close");
    }
    if post_db.plain_sqlite_header {
        failures += 1;
        log.line("db: FAIL database file starts with plaintext 'SQLite format 3\\0'");
    }
    if post_db.plaintext_marker || post_db.spanish_plaintext {
        failures += 1;
        log.line("db: FAIL plaintext row content found in database file");
    }

    // --- Phase 2: reopen with the correct key. ---
    log.line("db: --- reopen with the correct key ---");
    let db2 = match open_db(log, &db_path, "reopen") {
        Ok(db) => db,
        Err(error) => {
            log.line(format!("db: FAIL reopen: {error}"));
            return failures + 1;
        }
    };
    let r_cipher = exec_step(
        log,
        db2,
        "reopen-set-cipher",
        &format!("PRAGMA cipher = '{CIPHER}'"),
        &format!("PRAGMA cipher = '{CIPHER}'"),
    );
    if r_cipher.rc != SQLITE_OK {
        failures += 1;
    }
    let r_key = exec_step(
        log,
        db2,
        "reopen-set-key",
        &key_sql,
        "PRAGMA key = '***' (same throwaway local test passphrase)",
    );
    if r_key.rc != SQLITE_OK {
        failures += 1;
    }
    let count = exec_step(
        log,
        db2,
        "reopen-select-count",
        "SELECT COUNT(*) FROM notes",
        "SELECT COUNT(*) FROM notes",
    );
    let count_ok = count.rc == SQLITE_OK
        && count
            .rows
            .first()
            .and_then(|row| row.first())
            .is_some_and(|value| value == "1");
    log.line(format!("db: reopen count == 1: {count_ok}"));
    if !count_ok {
        failures += 1;
        log.line("db: FAIL reopen SELECT COUNT(*) did not return 1");
    }
    let body = exec_step(
        log,
        db2,
        "reopen-select-body",
        "SELECT body FROM notes ORDER BY id LIMIT 1",
        "SELECT body FROM notes ORDER BY id LIMIT 1",
    );
    let body_value = body
        .rows
        .first()
        .and_then(|row| row.first())
        .cloned()
        .unwrap_or_default();
    let body_matches = body.rc == SQLITE_OK && body_value == expected_body;
    log.line(format!(
        "db: reopen body recovered chars={} matches_original={body_matches} text={body_value:?}",
        body_value.chars().count()
    ));
    if !body_matches {
        failures += 1;
        log.line("db: FAIL recovered body differs from the inserted Spanish row");
    }
    if !close_db(log, db2, "reopen") {
        failures += 1;
    }

    // --- Phase 3: reopen with the wrong key, SELECT must fail. ---
    log.line("db: --- reopen with a wrong key (must fail) ---");
    let db3 = match open_db(log, &db_path, "wrong-key") {
        Ok(db) => db,
        Err(error) => {
            log.line(format!("db: FAIL wrong-key open: {error}"));
            return failures + 1;
        }
    };
    let _ = exec_step(
        log,
        db3,
        "wrong-set-cipher",
        &format!("PRAGMA cipher = '{CIPHER}'"),
        &format!("PRAGMA cipher = '{CIPHER}'"),
    );
    let wrong_sql = format!("PRAGMA key = '{WRONG_PASSPHRASE}'");
    let _ = exec_step(
        log,
        db3,
        "wrong-set-key",
        &wrong_sql,
        "PRAGMA key = '***' (deliberately wrong passphrase)",
    );
    let wrong_select = exec_step(
        log,
        db3,
        "wrong-select-count",
        "SELECT COUNT(*) FROM notes",
        "SELECT COUNT(*) FROM notes",
    );
    let wrong_rejected = wrong_select.rc != SQLITE_OK;
    log.line(format!(
        "db: wrong key rejected on SELECT={wrong_rejected} rc={} ({})",
        wrong_select.rc,
        rc_name(wrong_select.rc)
    ));
    if !wrong_rejected {
        failures += 1;
        log.line("db: FAIL SELECT with wrong key unexpectedly succeeded");
    }
    if !close_db(log, db3, "wrong-key") {
        failures += 1;
    }

    log.line(format!(
        "db: files left for artifact upload: {base}, {base}-wal (if still present), {base}-shm (if still present)"
    ));
    log.line(format!("db: failures={failures}"));
    failures
}

// ---------------------------------------------------------------------------
// TLS handshake via rustls + aws-lc-rs + webpki-roots
// ---------------------------------------------------------------------------

fn attempt_tls(log: &mut Log, host: &str, config: Arc<rustls::ClientConfig>) -> bool {
    use rustls::ClientConnection;
    use rustls::pki_types::ServerName;

    let server_name = match ServerName::try_from(host.to_owned()) {
        Ok(name) => name,
        Err(error) => {
            log.line(format!("tls[{host}]: invalid DNS name: {error}"));
            return false;
        }
    };

    let addresses = match (host, 443u16).to_socket_addrs() {
        Ok(iter) => iter.collect::<Vec<_>>(),
        Err(error) => {
            log.line(format!("tls[{host}]: DNS resolution failed: {error}"));
            return false;
        }
    };
    log.line(format!(
        "tls[{host}]: resolved {} address(es): {:?}",
        addresses.len(),
        addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    ));
    if addresses.is_empty() {
        return false;
    }

    let mut connected: Option<TcpStream> = None;
    let mut last_error = String::new();
    for address in &addresses {
        match TcpStream::connect_timeout(address, Duration::from_secs(8)) {
            Ok(stream) => {
                log.line(format!(
                    "tls[{host}]: TCP connected local={:?} peer={address}",
                    stream.local_addr().ok()
                ));
                connected = Some(stream);
                break;
            }
            Err(error) => {
                log.line(format!(
                    "tls[{host}]: TCP connect {address} failed: {error}"
                ));
                last_error = error.to_string();
            }
        }
    }
    let Some(stream) = connected else {
        log.line(format!(
            "tls[{host}]: no reachable address (last error: {last_error})"
        ));
        return false;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let connection = match ClientConnection::new(config, server_name) {
        Ok(connection) => connection,
        Err(error) => {
            log.line(format!("tls[{host}]: ClientConnection::new: {error}"));
            return false;
        }
    };
    let mut tls = rustls::StreamOwned::new(connection, stream);

    let mut io_rounds = 0usize;
    while tls.conn.is_handshaking() {
        io_rounds += 1;
        if io_rounds > 16 {
            log.line(format!(
                "tls[{host}]: handshake did not finish after {io_rounds} I/O rounds"
            ));
            return false;
        }
        match tls.conn.complete_io(&mut tls.sock) {
            Ok((read, written)) => {
                log.line(format!(
                    "tls[{host}]: handshake io round={io_rounds} read={read} written={written} handshaking={}",
                    tls.conn.is_handshaking()
                ));
                if read == 0 && written == 0 {
                    log.line(format!(
                        "tls[{host}]: handshake stalled (would block / peer closed)"
                    ));
                    return false;
                }
            }
            Err(error) => {
                log.line(format!(
                    "tls[{host}]: handshake I/O error kind={:?}: {error}",
                    error.kind()
                ));
                return false;
            }
        }
    }

    let protocol = tls.conn.protocol_version();
    let cipher_suite = tls.conn.negotiated_cipher_suite();
    let suite_id = cipher_suite.map(|suite| suite.suite());
    let alpn = tls
        .conn
        .alpn_protocol()
        .map(|raw| String::from_utf8_lossy(raw).into_owned());
    log.line(format!(
        "tls[{host}]: handshake completed: is_handshaking={} protocol_version={protocol:?} cipher_suite_id={suite_id:?} alpn={alpn:?}",
        tls.conn.is_handshaking()
    ));

    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: spike3-crypto-db-tree/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    match tls.write_all(request.as_bytes()).and_then(|()| tls.flush()) {
        Ok(()) => log.line(format!(
            "tls[{host}]: sent HTTP GET / ({} bytes plaintext)",
            request.len()
        )),
        Err(error) => {
            log.line(format!("tls[{host}]: write HTTP GET failed: {error}"));
            return false;
        }
    }

    let mut response: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut read_error: Option<String> = None;
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&chunk[..n]);
                if response.windows(4).any(|window| window == b"\r\n\r\n")
                    || response.len() >= 16 * 1024
                {
                    break;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                read_error = Some(error.to_string());
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&response);
    let status_line = text
        .lines()
        .next()
        .unwrap_or("<no status line>")
        .trim_end()
        .to_owned();
    let status_ok = status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 ");
    log.line(format!(
        "tls[{host}]: HTTP response bytes={} status_line={status_line:?} status_ok={status_ok} read_error={read_error:?}",
        response.len()
    ));
    let protocol_name = match tls.conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        other => {
            log.line(format!(
                "tls[{host}]: unexpected protocol version {other:?}"
            ));
            return false;
        }
    };
    let final_suite = cipher_suite
        .map(|suite| format!("{:?}", suite.suite()))
        .unwrap_or_else(|| "<none>".to_owned());
    log.line(format!(
        "tls[{host}]: final negotiated protocol={protocol_name} cipher_suite={final_suite}"
    ));
    let success = (status_line.starts_with("HTTP/1.1 2") || status_line.starts_with("HTTP/1.0 2"))
        && read_error.is_none();
    if !success {
        log.line(format!(
            "tls[{host}]: HTTP GET result not a 2xx status line"
        ));
    }
    success
}

fn run_tls_test(log: &mut Log) -> usize {
    log.line("tls: installing rustls process default CryptoProvider (aws-lc-rs)");
    match rustls::crypto::aws_lc_rs::default_provider().install_default() {
        Ok(()) => log.line("tls: CryptoProvider aws-lc-rs installed as process default"),
        Err(_) => log.line("tls: install_default returned Err (provider already installed)"),
    }

    let root_store: rustls::RootCertStore =
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    log.line(format!(
        "tls: webpki-roots anchors loaded={} (no system trust store)",
        root_store.len()
    ));
    if root_store.is_empty() {
        log.line("tls: FAIL no root certificates");
        return 1;
    }

    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    for host in TLS_HOSTS {
        log.line(format!(
            "tls: trying {host}:443 (fallback list {TLS_HOSTS:?})"
        ));
        if attempt_tls(log, host, Arc::clone(&config)) {
            log.line(format!("tls: SUCCESS host={host}"));
            log.line("tls: failures=0");
            return 0;
        }
        log.line(format!(
            "tls: attempt host={host} failed, trying next fallback"
        ));
    }
    log.line("tls: FAIL all hosts failed");
    log.line("tls: failures=1");
    1
}

// ---------------------------------------------------------------------------
// Reachable tray / hotkey branches (link the Windows crates, headless-safe)
// ---------------------------------------------------------------------------

fn run_tray_probe(log: &mut Log) {
    log.line("tray: branch --tray entered (tray-icon 0.28.0)");
    let rgba: Vec<u8> = (0..16 * 16)
        .flat_map(|_| [0x25u8, 0x63, 0xeb, 0xff])
        .collect();
    let icon = match tray_icon::Icon::from_rgba(rgba, 16, 16) {
        Ok(icon) => {
            log.line("tray: Icon::from_rgba(16x16 RGBA) ok");
            icon
        }
        Err(error) => {
            log.line(format!("tray: Icon::from_rgba error: {error}"));
            return;
        }
    };
    match tray_icon::TrayIconBuilder::new()
        .with_tooltip("Spike 3 tray probe")
        .with_icon(icon)
        .build()
    {
        Ok(tray) => {
            log.line("tray: TrayIconBuilder::with_tooltip/with_icon/build ok");
            match tray.set_tooltip(Some("Spike 3 tray probe (updated)")) {
                Ok(()) => log.line("tray: set_tooltip ok"),
                Err(error) => log.line(format!("tray: set_tooltip error: {error}")),
            }
            match tray.set_visible(false) {
                Ok(()) => {
                    log.line("tray: set_visible(false) ok (hidden immediately, headless-safe)")
                }
                Err(error) => log.line(format!("tray: set_visible error: {error}")),
            }
            drop(tray);
            log.line("tray: probe finished (icon dropped)");
        }
        Err(error) => log.line(format!(
            "tray: build error (headless session without taskbar?): {error}"
        )),
    }
}

fn run_hotkey_probe(log: &mut Log) {
    use global_hotkey::GlobalHotKeyManager;
    use global_hotkey::hotkey::{Code, HotKey, Modifiers};

    log.line("hotkey: branch --hotkey entered (global-hotkey 0.11.0)");
    let manager = match GlobalHotKeyManager::new() {
        Ok(manager) => {
            log.line("hotkey: GlobalHotKeyManager::new ok");
            manager
        }
        Err(error) => {
            log.line(format!("hotkey: GlobalHotKeyManager::new error: {error}"));
            return;
        }
    };
    let hotkey = HotKey::new(Some(Modifiers::SHIFT), Code::KeyD);
    match manager.register(hotkey) {
        Ok(()) => {
            log.line("hotkey: register(Shift+D) ok");
            match manager.unregister(hotkey) {
                Ok(()) => log.line("hotkey: unregister(Shift+D) ok"),
                Err(error) => log.line(format!("hotkey: unregister error: {error}")),
            }
        }
        Err(error) => log.line(format!(
            "hotkey: register(Shift+D) error (headless session or key in use?): {error}"
        )),
    }
    drop(manager);
    log.line("hotkey: probe finished (manager dropped)");
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("spike-crypto-db-tree.exe"));
    let dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let log_path = dir.join(LOG_FILE);
    let mut log = match Log::new(log_path) {
        Ok(log) => log,
        Err(error) => {
            eprintln!("spike-crypto-db-tree: cannot create log: {error}");
            return ExitCode::from(2);
        }
    };

    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    log.line("=== Spike 3: crypto / DB / tray / hotkey (SQLite3MC 2.8.0 + rustls 0.23 aws-lc-rs + tray-icon 0.28 + global-hotkey 0.11) ===");
    log.line(format!("exe={}", exe.display()));
    log.line(format!("log={}", log.path.display()));
    log.line(format!(
        "profile={} debug_assertions={}",
        if cfg!(debug_assertions) {
            "dev/custom-debug"
        } else {
            "release-family"
        },
        cfg!(debug_assertions)
    ));
    log.line(format!("pid={}", std::process::id()));
    log.line(format!("unix_seconds={unix_seconds}"));
    log.line(format!("args={args:?}"));

    if args.iter().any(|arg| arg == "--tray") {
        run_tray_probe(&mut log);
        log.line("result: tray probe branch completed");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--hotkey") {
        run_hotkey_probe(&mut log);
        log.line("result: hotkey probe branch completed");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("usage: spike-crypto-db-tree [--tray | --hotkey]");
        println!(
            "  (no args)  run SQLite3MC chacha20 DB assertions and the rustls+aws-lc-rs TLS handshake test"
        );
        println!("  --tray     exercise tray-icon 0.28 creation/tooltip/hide (headless-safe)");
        println!("  --hotkey   exercise global-hotkey 0.11 register/unregister (headless-safe)");
        return ExitCode::SUCCESS;
    }

    let db_failures = run_db_test(&mut log, &dir);
    let tls_failures = run_tls_test(&mut log);
    let failures = db_failures + tls_failures;
    log.line(format!(
        "result: db_failures={db_failures} tls_failures={tls_failures} total_failures={failures} outcome={}",
        if failures == 0 { "PASS" } else { "FAIL" }
    ));
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
