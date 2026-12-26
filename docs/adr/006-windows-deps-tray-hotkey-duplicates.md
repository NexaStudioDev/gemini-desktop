# ADR-006: Dependencias Win32 (`tray-icon`, atajo global) y política de duplicados

- **Estado:** Aceptado (2026-12-26; actualizado en Fase 1, `feat/phase1-scaffold`)
- **Contexto:** Auditoría `cargo tree -d --target x86_64-pc-windows-msvc`, sondas `-i` y sondas headless de ejecución del artifact `spike3-crypto-db-tree` (run #3 `51865627525`, commit `799ef17`).

## Hallazgos del grafo de dependencias en Fase 0 (Windows MSVC)

- **Ausentes en el target Windows (`warning: nothing to print.`):** `windows-sys@0.52.0` y `ring`.
- **Únicos 2 duplicados reales en el spike:**
  1. **`untrusted` (`v0.7.1` y `v0.9.0`):**
    - `untrusted v0.7.1` ← `aws-lc-rs v1.20.0` (la feature por defecto `ring-sig-verify` añade `untrusted = "0.7.1"`).
    - `untrusted v0.9.0` ← `rustls-webpki v0.103.17` (`untrusted ^0.9`).
  2. **`windows-sys` (`v0.59.0` y `v0.61.2`):**
    - `windows-sys v0.59.0` ← únicamente `global-hotkey v0.11.0`.
    - `windows-sys v0.61.2` ← `muda v0.22.3`, `tray-icon v0.28.0`, `spike-mitigations-wer v0.1.0` y `spike-win-mitigations v0.1.0`.

## Evidencia de sondas headless (`spike3-crypto-db-tree`)

- **`spike3-exit-codes.txt`:** `main_exit_code=0`, `tray_exit_code=0`, `hotkey_exit_code=0`.
- **`spike3-crypto-db-tree-hotkey.log` (`--hotkey`, `global-hotkey 0.11.0`):** `GlobalHotKeyManager::new ok`, `register(Shift+D) ok`, `unregister(Shift+D) ok`, `probe finished (manager dropped)`.
- **`spike3-crypto-db-tree-tray.log` (`--tray`, `tray-icon 0.28.0`):** `Icon::from_rgba(16x16 RGBA) ok`, `TrayIconBuilder::with_tooltip/with_icon/build ok`, `set_tooltip ok`, `set_visible(false) ok`, `probe finished (icon dropped)`.
- **Alcance:** ambas sondas verifican inicialización, registro/liberación y cierre en CI headless; no ejecutan un bucle de mensajes Win32 ni validan la entrega interactiva de pulsaciones/clics.

## Decisión

1. Mantener `tray-icon v0.28.0` (junto con `muda v0.22.3`) sobre `windows-sys v0.61.2`.
2. **Atajo global (resuelto en Fase 1 — Opción 2, commit `8bb13a1`):** se reemplazó `global-hotkey v0.11.0` por el wrapper mínimo RAII `win-platform::hotkey::RegisteredHotkey` sobre `RegisterHotKey` / `UnregisterHotKey` usando `windows-sys v0.61.2`, unificando el grafo en una sola versión de `windows-sys` (sin `v0.59.0`).
3. **TLS (`untrusted`, actualizado en Fase 1 — commit `25aa8ea`):** con `rustls v0.23.49` (`default-features = false`, `features = ["aws_lc_rs", "prefer-post-quantum", "std", "tls12"]`), `aws-lc-rs v1.20.0` y `webpki-roots v1.0.12`, no entró `untrusted v0.7.1` en `Cargo.lock` (solo `untrusted v0.9.0`) y `cargo tree -d -e normal,build` salió vacío. No se añade excepción en `deny.toml` mientras no reaparezca; si una feature futura de `aws-lc-rs` llegara a reintroducir `0.7.1`, se documentará una excepción puntual en `[bans.skip]`.

## Consecuencias

- `deny.toml` conserva `multiple-versions = "deny"` y `skip = []` sin excepciones de duplicados (en Fase 1 solo se permitieron las licencias `Unlicense` para `sqlite3mc-src` y `CDLA-Permissive-2.0` para `webpki-roots`).
- `ring` permanece ausente en `x86_64-pc-windows-msvc` (incluso incluyendo `dev-dependencies`).
- La integración de `tray-icon v0.28.0` (`muda v0.22.3`) y la validación interactiva de eventos de bandeja y `WM_HOTKEY` (con bucle de mensajes Win32 activo) permanecen pendientes en Fase 1.
