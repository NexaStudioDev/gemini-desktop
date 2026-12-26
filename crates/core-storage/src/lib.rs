//! Encrypted local storage powered by SQLite3 Multiple Ciphers 2.8.0 (ADR-003).

pub mod db;
pub mod error;
mod ffi;
pub mod key;

pub use db::{CheckpointStats, DEFAULT_BUSY_TIMEOUT_MS, EncryptedDb, mc_version};
pub use error::StorageError;
pub use key::{CipherKey, KEY_BYTES};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_logging::{LogEvent, StorageOp};
    use win_platform::excluded_memory::ExcludedSecretPage;

    use super::*;
    use crate::ffi::SQLITE_NOTADB;

    fn sample_key(flip_last: bool) -> CipherKey {
        let mut raw = [0u8; KEY_BYTES];
        for (i, slot) in raw.iter_mut().enumerate() {
            *slot = i as u8;
        }
        if flip_last {
            raw[KEY_BYTES - 1] ^= 0x01;
        }
        CipherKey::from_bytes(&raw).expect("allocate cipher key")
    }

    fn cleanup_db_files(base: &std::path::Path) {
        let s = base.to_string_lossy();
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = fs::remove_file(format!("{s}{suffix}"));
        }
    }

    #[test]
    fn key_debug_is_redacted_and_raw_key_format_is_exact() {
        let key = sample_key(false);
        let dbg = format!("{key:?}");
        assert!(dbg.contains("redacted: true"));
        assert!(dbg.contains("bits: 256"));
        assert!(!dbg.contains("00010203"));

        let mut out = ExcludedSecretPage::allocate(128).expect("temp page");
        let written = key.write_raw_key_pragma(&mut out);
        assert_eq!(written, 84);
        assert_eq!(
            &out.as_slice()[..written],
            b"PRAGMA key = 'raw:hex:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';\0"
        );
    }

    #[test]
    fn storage_error_maps_to_closed_log_event_without_message() {
        let err = StorageError::Sqlite {
            op: StorageOp::Query,
            code: SQLITE_NOTADB,
            extended_code: SQLITE_NOTADB,
            message: String::from("C:\\secret\\path"),
        };
        assert_eq!(
            err.to_log_event(),
            Some(LogEvent::StorageError {
                op: StorageOp::Query,
                sqlite_err_code: SQLITE_NOTADB,
                extended_err_code: SQLITE_NOTADB,
            })
        );
    }

    #[test]
    fn encrypted_roundtrip_utf8_and_wrong_key_rejected_after_nul_byte() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let db_path = std::env::temp_dir().join(format!(
            "gemini-desktop-core-storage-{}-{nonce}.db",
            std::process::id()
        ));
        cleanup_db_files(&db_path);

        let spanish_utf8 = "Hola, \u{00BF}c\u{00F3}mo est\u{00E1}s? \u{00F1} \u{00E1} \u{00E9} \u{00ED} \u{00F3} \u{00FA} \u{00FC} \u{1F642} \u{6F22}\u{5B57}";
        let key_ok = sample_key(false);
        let key_bad = sample_key(true);

        assert!(
            mc_version().contains("2.8"),
            "unexpected mc_version: {}",
            mc_version()
        );

        {
            let db = EncryptedDb::open(&db_path, &key_ok).expect("open new encrypted db");
            db.put_meta("greeting", spanish_utf8).expect("put meta");
            db.close().expect("checkpoint and close");
        }

        let db_bytes = fs::read(&db_path).expect("read encrypted db file");
        assert!(!db_bytes.starts_with(b"SQLite format 3\0"));
        assert!(
            !db_bytes
                .windows(spanish_utf8.len())
                .any(|w| w == spanish_utf8.as_bytes())
        );

        let wrong_open = EncryptedDb::open(&db_path, &key_bad);
        match wrong_open {
            Err(StorageError::Sqlite { code, .. }) => assert_eq!(code, SQLITE_NOTADB),
            Ok(_) => panic!("wrong key must be rejected"),
            Err(other) => panic!("expected SQLITE_NOTADB, got: {other}"),
        }

        let db = EncryptedDb::open(&db_path, &key_ok).expect("reopen with valid key");
        assert_eq!(
            db.get_meta("greeting").expect("get meta"),
            Some(spanish_utf8.to_owned())
        );
        assert_eq!(db.get_meta("missing").expect("get missing"), None);
        db.close().expect("final close");

        cleanup_db_files(&db_path);
    }
}
