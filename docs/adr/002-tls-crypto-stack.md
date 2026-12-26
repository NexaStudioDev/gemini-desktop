# ADR-002: Stack TLS y criptografía — `rustls` + `aws-lc-rs`

- **Estado:** Aceptado (2026-12-26)
- **Contexto:** Cliente con destino Windows 10 `19044` en Pentium G3250. Evaluado en `spike3-crypto-db-tree` (run #3 `51865627525`, commit `799ef17`, `2m 21s`, artifact `2.27 MB`, `sha256:b35c793f1b2d872c252ba87d5ff91f8e5ef2589ca0675f...`).

## Evidencia (`spike3-crypto-db-tree.log` y `spike3-exit-codes.txt`)

- `main_exit_code=0`, `tls_failures=0`, `total_failures=0`, `outcome=PASS`.
- Proveedor instalado: `rustls` `0.23.49` con `CryptoProvider` por defecto `aws-lc-rs` (`v1.20.0`) y `webpki-roots` (`112` anclas cargadas; sin trust store del sistema).
- Conexión real a `example.com:443` (`172.66.147.243:443`):
  - Handshake completado (`read=5423`, `written=1613`, `is_handshaking=false`).
  - Protocolo negociado: **`TLSv1.3`**, suite cifrada: **`TLS13_AES_256_GCM_SHA384`**, `alpn=None`.
  - Petición `HTTP GET /` (`108 bytes plaintext`) → respuesta **`HTTP/1.1 200 OK`** (`928 bytes`, `read_error=None`).
- `cargo tree -i ring --target x86_64-pc-windows-msvc` → `warning: nothing to print.` (`ring` no entra en el grafo Windows).
- Aviso de CI en `spike3-crypto-db-tree`: `ilammy/setup-nasm@72793074d3c8cdda771dba85f6deafe00623038b` apunta a Node.js 20 y corre sobre Node.js 24.

## Decisión

Estandarizar en **`rustls` (`v0.23.49`)** respaldado por **`aws-lc-rs` (`v1.20.0`)** y `webpki-roots`, sin incorporar `ring`.

## Consecuencias

- Se evita duplicar proveedores criptográficos (`ring` + `aws-lc-rs`) en Windows.
- En Fase 1 (PR #3, `d2ca08d`), `crates/core-crypto` activó `aws-lc-rs = "1.20.0"` con `default-features = false` y `features = ["alloc", "non-fips"]` (sin `ring-sig-verify`), junto con `ed25519-dalek = "3.0.0"` (semilla vía `aws_lc_rs::rand::fill`, `zeroize` y `fast` por defecto), `secrecy = "0.10.3"` y `zeroize = "1.9.2"`.
- Con `ring-sig-verify` desactivada se eliminó `untrusted v0.7.1`: `cargo tree -i untrusted -e normal,build --target x86_64-pc-windows-msvc` devuelve únicamente `untrusted v0.9.0` (vía `rustls-webpki v0.103.17`), y `cargo tree -d -e normal,build --target x86_64-pc-windows-msvc` queda vacío.
- Seguir de cerca la actualización de `ilammy/setup-nasm` en CI para eliminar el aviso de Node.js 20.
