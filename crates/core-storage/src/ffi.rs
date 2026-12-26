//! Minimal raw FFI declarations for SQLite3 Multiple Ciphers 2.8.0 (SQLite 3.54.1).

use std::ffi::{c_char, c_int, c_void};
use std::ptr;

#[repr(C)]
pub(crate) struct Sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
pub(crate) struct Sqlite3Stmt {
    _private: [u8; 0],
}

pub(crate) const SQLITE_OK: c_int = 0;
pub(crate) const SQLITE_ROW: c_int = 100;
pub(crate) const SQLITE_DONE: c_int = 101;
#[allow(dead_code)]
pub(crate) const SQLITE_NOTADB: c_int = 26;

pub(crate) const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
pub(crate) const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

pub(crate) const SQLITE_CHECKPOINT_TRUNCATE: c_int = 3;

/// Sentinel value `(sqlite3_destructor_type)-1` (`SQLITE_TRANSIENT`), telling
/// SQLite to copy bound buffers before `sqlite3_bind_text` returns.
pub(crate) fn sqlite_transient() -> *const c_void {
    ptr::without_provenance(usize::MAX)
}

unsafe extern "C" {
    pub(crate) fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut Sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    pub(crate) fn sqlite3_close(db: *mut Sqlite3) -> c_int;
    pub(crate) fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: *const c_void,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    pub(crate) fn sqlite3_free(ptr: *mut c_void);
    pub(crate) fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    pub(crate) fn sqlite3_extended_errcode(db: *mut Sqlite3) -> c_int;
    pub(crate) fn sqlite3_busy_timeout(db: *mut Sqlite3, ms: c_int) -> c_int;
    pub(crate) fn sqlite3_wal_checkpoint_v2(
        db: *mut Sqlite3,
        z_db: *const c_char,
        e_mode: c_int,
        pn_log: *mut c_int,
        pn_ckpt: *mut c_int,
    ) -> c_int;
    pub(crate) fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut Sqlite3Stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    pub(crate) fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    pub(crate) fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    pub(crate) fn sqlite3_bind_text(
        stmt: *mut Sqlite3Stmt,
        index: c_int,
        value: *const c_char,
        n_bytes: c_int,
        destructor: *const c_void,
    ) -> c_int;
    pub(crate) fn sqlite3_column_text(stmt: *mut Sqlite3Stmt, col: c_int) -> *const u8;
    pub(crate) fn sqlite3_column_bytes(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;

    pub(crate) fn sqlite3mc_version() -> *const c_char;
    pub(crate) fn sqlite3mc_cipher_index(cipher_name: *const c_char) -> c_int;
    pub(crate) fn sqlite3mc_config(
        db: *mut Sqlite3,
        param_name: *const c_char,
        new_value: c_int,
    ) -> c_int;
}
