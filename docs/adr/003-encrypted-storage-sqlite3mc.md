# ADR-003: Almacenamiento local cifrado — SQLite3MC (`chacha20` + `WAL`)

- **Estado:** Aceptado (2026-12-26)
- **Contexto:** Persistencia local cifrada para cliente Windows 10 `19044` (Pentium G3250), evaluada dentro de `spike3-crypto-db-tree` (run #3 `51865627525`, commit `799ef17`, `main_exit_code=0`).

## Evidencia (`spike3-crypto-db-tree.log`)

- Versión de motor: **`SQLite3 Multiple Ciphers 2.8.0`** sobre **SQLite `3.54.1`** (`THREADSAFE=1`).
- Ciphers disponibles (`8`): `["", "aes128cbc", "aes256cbc", "chacha20", "sqlcipher", "rc4", "ascon128", "aegis"]`.
- Configuración probada en `spike3-test-1204.db`:
  - `PRAGMA cipher = 'chacha20'` → `rc=0 (SQLITE_OK)`, efectivo `chacha20=true`.
  - `PRAGMA key = '***'` → `rc=0 (SQLITE_OK)`, `[["ok"]]`.
  - `PRAGMA journal_mode = WAL` → `rc=0 (SQLITE_OK)`, `[["wal"]]`.
  - `PRAGMA wal_checkpoint(TRUNCATE)` → `rc=0 (SQLITE_OK)`, `busy=0 log=0 checkpointed=0`.
- Inspección de bytes (pre-cierre y post-cierre):
  - `spike3-test-1204.db` (`8,192 B`): `magic_hex=e61f942859b728af739863ec04cf9d73`, `header_is_plain_sqlite=false`, `plaintext_marker_found=false`, `spanish_utf8_found=false`.
  - `spike3-test-1204.db-wal` (`0 B`, pre-cierre): sin cabecera SQLite en claro ni marcador de texto plano.
- Reapertura con clave correcta: `SELECT COUNT(*) FROM notes` → `1`; texto recuperado (`chars=116`, `matches_original=true`) preservando UTF-8 español, emoji y CJK (`ñ á é í ó ú ü 🙂 漢字`).
- Reapertura con clave incorrecta: `SELECT COUNT(*) FROM notes` → **`rc=26 (SQLITE_NOTADB)`**, `errmsg="file is not a database"`, `wrong key rejected on SELECT=true`.
- Resultado: `db_failures=0`.

## Decisión

Adoptar **SQLite3 Multiple Ciphers 2.8.0** (SQLite `3.54.1`) configurado con `PRAGMA cipher = 'chacha20'`, `PRAGMA journal_mode = WAL` y `sqlite3_busy_timeout(5000)`.

## Consecuencias

- Las claves en memoria deben mantenerse en páginas protegidas y excluidas de WER (`VirtualLock` + `WerRegisterExcludedMemoryBlock`, ver **ADR-005**) y limpiarse al soltar el guard (`panic = "unwind"`, ver **ADR-004**).
- En Fase 1, definir explícitamente la cadencia de `PRAGMA wal_checkpoint(TRUNCATE)` y el esquema de derivación/almacenamiento de clave real.
