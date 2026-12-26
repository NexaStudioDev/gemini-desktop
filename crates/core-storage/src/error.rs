use std::fmt;

use core_logging::{LogEvent, StorageOp};
use win_platform::excluded_memory::ExcludedMemoryError;

/// Errors produced by `core-storage` without leaking key material or user text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    InvalidPath,
    InputTooLarge,
    InvalidSql,
    CipherUnavailable {
        cipher: &'static str,
    },
    ExcludedMemory(ExcludedMemoryError),
    Sqlite {
        op: StorageOp,
        code: i32,
        extended_code: i32,
        message: String,
    },
    Utf8Column,
    UnexpectedState(&'static str),
}

impl StorageError {
    /// Convert SQLite failures into the closed, leak-free `core-logging` event taxonomy.
    pub fn to_log_event(&self) -> Option<LogEvent> {
        match *self {
            Self::Sqlite {
                op,
                code,
                extended_code,
                ..
            } => Some(LogEvent::StorageError {
                op,
                sqlite_err_code: code,
                extended_err_code: extended_code,
            }),
            _ => None,
        }
    }
}

impl From<ExcludedMemoryError> for StorageError {
    fn from(value: ExcludedMemoryError) -> Self {
        Self::ExcludedMemory(value)
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath => write!(f, "database path must be valid UTF-8 without NUL bytes"),
            Self::InputTooLarge => write!(f, "input exceeds SQLite i32 byte limit"),
            Self::InvalidSql => write!(f, "SQL statement contains a NUL byte"),
            Self::CipherUnavailable { cipher } => {
                write!(f, "SQLite3MC cipher unavailable or rejected: {cipher}")
            }
            Self::ExcludedMemory(err) => write!(f, "secret memory allocation failed: {err}"),
            Self::Sqlite {
                op,
                code,
                extended_code,
                message,
            } => write!(
                f,
                "SQLite error in {op:?} (rc={code}, ext={extended_code}): {message}"
            ),
            Self::Utf8Column => write!(f, "database text column contains invalid UTF-8"),
            Self::UnexpectedState(detail) => write!(f, "unexpected storage state: {detail}"),
        }
    }
}

impl std::error::Error for StorageError {}
