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
- **Esquema de clave implementado en Fase 1 (PR #3, `d2ca08d`, commits `2b4d434` y `92c5551`):**
  - **Clave maestra y DPAPI (`win-platform::dpapi`):** clave aleatoria de 32 bytes generada con `aws_lc_rs::rand::fill`, protegida con `CryptProtectData` / `CryptUnprotectData` en ámbito de usuario actual (`CRYPTPROTECT_UI_FORBIDDEN`, `pPromptStruct = NULL`, sin `CRYPTPROTECT_LOCAL_MACHINE`), descifrada directo a `ExcludedSecretPage` con borrado volátil previo a `LocalFree`.
  - **Envelope versionado (`crates/core-crypto::envelope`):** cabecera `GMDKENV1` (versión `1`, esquema `1 = DPAPI current-user scope`), `salt` aleatorio de 32 bytes ligado a la entropía de DPAPI (`gemini-desktop/dpapi/master-key/v1\0`), límite `MAX_ENVELOPE_BYTES = 16 * 1024` y persistencia atómica (`create_new` + `sync_all` + `rename`).
  - **Derivación (`crates/core-crypto::kdf`):** `HKDF-SHA256` vía `aws-lc-rs` con separación de dominio por prefijo de longitud (`gemini-desktop/hkdf-info/v1\0`); la subclave de la base usa `DOMAIN_DB_CHACHA20 = "gemini-desktop/v1/storage/sqlite3mc-chacha20"`.
  - **Clave raw en SQLite3MC 2.8.0 (`core-storage`):** migrado de `PRAGMA hexkey` (que en `sqlite3mc_amalgamation.c` líneas `363700-363711` llama a `sqlite3_key_v2` sin prefijo `raw:` y no omite la derivación interna) a `PRAGMA key = 'raw:hex:<64 lowercase hex>';\0` (89 bytes exactos, validado en `sqlite3mc_amalgamation.c` líneas `356449-356510` con `bypass = 1`).
- **Límite de amenaza de DPAPI:** protege frente a lectura offline o de otros usuarios del equipo, pero cualquier proceso bajo la misma sesión de Windows puede invocar `CryptUnprotectData`. El campo de esquema del envelope permite añadir un respaldo cifrado con contraseña más adelante sin rehacer la base ni la jerarquía HKDF.
- **Pendiente:** fijar explícitamente la cadencia de `PRAGMA wal_checkpoint(TRUNCATE)` durante la operación (actualmente se ejecuta al cierre vía `checkpoint_truncate()`).
