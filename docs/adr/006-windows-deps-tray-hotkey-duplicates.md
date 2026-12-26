# ADR-006: Dependencias Win32 (`tray-icon`, `global-hotkey`) y política de duplicados

- **Estado:** Aceptado (2026-12-26)
- **Contexto:** Auditoría `cargo tree -d --target x86_64-pc-windows-msvc`, sondas `-i` y sondas headless de ejecución del artifact `spike3-crypto-db-tree` (run #3 `51865627525`, commit `799ef17`).

## Hallazgos del grafo de dependencias (Windows MSVC)

- **Ausentes en el target Windows (`warning: nothing to print.`):** `windows-sys@0.52.0` y `ring`.
- **Únicos 2 duplicados reales:**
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
2. **Atajo global:** en Windows, `global-hotkey v0.11.0` requiere un event loop Win32 en el mismo hilo donde se crea `GlobalHotKeyManager`. Si se mantiene `global-hotkey v0.11.0` en Fase 1, añadir excepción temporal documentada en `deny.toml` para `windows-sys v0.59.0`; como alternativa limpia en Fase 1, reemplazarlo por un wrapper mínimo propio sobre `RegisterHotKey` con `windows-sys v0.61.2` para unificar en una sola versión de `windows-sys`.
3. **TLS (`untrusted`):** registrar excepción puntual y comentada en `deny.toml` para `untrusted v0.7.1` / `v0.9.0` mientras `aws-lc-rs` siga requiriendo `0.7.1` por `ring-sig-verify` y `rustls-webpki` requiera `^0.9`.

## Consecuencias

- Las excepciones de `cargo-deny` en Windows quedan limitadas a solo dos duplicados explícitos y trazables.
- La validación real de eventos de bandeja y atajo global (con event loop Win32 activo) forma parte de la Fase 1.
