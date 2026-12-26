# ADR-001: Framework de UI — `gpui`

- **Estado:** Aceptado (2026-12-26)
- **Contexto:** Cliente nativo de escritorio Windows 10 (build `19044`), hardware restringido (Intel Pentium G3250, 8 GB RAM, Intel HD Graphics Haswell). Se compararon `spike-gpui` y `spike-egui-glow` compilados con `--profile spike` (`inherits release; opt-level=3; lto=off; codegen-units=16`, build limpio) en el run #3 (`51865627525`, commit `799ef17`, artifact `spike1-ui` de `7.95 MB`, `sha256:64b2fcaa26d177fddfaf47c732953da5fb8348ec40ab34...`).

## Mediciones comparativas

| Métrica | `spike-gpui` | `spike-egui-glow` |
| --- | --- | --- |
| Build limpio (CI `windows-2025`) | `222.97 s` | `102.73 s` (`2.17x` más rápido) |
| Tamaño `.exe` | `13,734,400 B` (`13.10 MiB`) | `7,462,912 B` (`7.12 MiB`, `-5.98 MiB`) |
| SHA-256 `.exe` | `f2665c2220667521358b1eee69841dec54e8680a47ea388c7a660a2e68ba3cce` | `ba67f132bfef0954ebccd9e1b7340724f2067a8992fa6c7f6a9f769d44950da7` |
| Reposo limpio (`t=5s` → `t=15s`, `all-three`) | `3 → 3` paints (`Δ=0`) | `8 → 8` frames (`Δ=0`) |
| CPU en reposo (`Δ10s`, `all-three`) | `0.016 s` (`0.219 → 0.234 s`) | `0 s` (`0.219 → 0.219 s`) |
| RAM privada (`t=15s`, `all-three`) | `30.5 MiB` (`-11.6 MiB`) | `42.1 MiB` |
| Working set (`t=15s`, `all-three`) | `42.5 MiB` (`-8.8 MiB`) | `51.3 MiB` |
| Mitigaciones (`--font-disable --ext-disable --no-dyn-code`) | `ALIVE 5s`, `BOOL=1 GetLastError=0` en los 4 combos (`30.6–30.9 MiB` priv) | `ALIVE 5s`, `BOOL=1 GetLastError=0` en los 4 combos (`42.5–42.6 MiB` priv) |
| Portapapeles externo (pegado) | Funciona de fábrica | No pegó texto externo (se compiló `eframe = "=0.38.1"` con `default-features = false` sin la feature `"clipboard"`, que habilita el portapapeles del SO en `egui-winit`) |

## Prueba interactiva en `19044` (`spike-gpui` + `all-three`)

- Las tres mitigaciones devolvieron `BOOL=1 GetLastError=0 (0x00000000)` simultáneamente.
- Unicode y fallback de fuentes bajo `ProcessFontDisablePolicy = 0x1`: legibles tildes, `ñ`, `ü`, `¿`, `—`, `🙂`, CJK, Hangul, cirílico y árabe sin cuadros vacíos.
- IME español y pegado externo: `27` caracteres (`36` bytes UTF-8) más inserción de `64` caracteres (`range_utf8=36..36`, `content_chars=91`).
- Scroll virtualizado (`Mensaje #114`–`#132`, `filas virtualizadas=501`) y streaming (`stream: completed run=1 chunks_sent=60 streaming=false (timer loop exits, no repaint scheduled)`, `renders=258`, `paints=257`) sin panics, `ERROR` ni `BOOL=0`.

## Decisión

Adoptar **`gpui`** como framework de UI para la Fase 1 (Opción A).

## Consecuencias y resguardos para Fase 1

- **Ventajas:** `11.6 MiB` menos de RAM privada en reposo, portapapeles del sistema operativo funcional desde el inicio e IME/Unicode verificados bajo las tres mitigaciones simultáneas.
- **Costos asumidos:** build limpio `2.17x` más largo y binario `5.98 MiB` más grande que `egui-glow` (no se recompiló `spike-egui-glow` con `"clipboard"` tras cerrar en Opción A).
- **Resguardos:**
  - En Windows 10 usar barra de título nativa estándar y evitar fondo Mica (incidencias `zed-industries/gpui#866` y `#865`: fondo Mica en negro en Windows 10 y clics en barra de título personalizada que inician arrastre de ventana).
  - En el primer smoke test interactivo de Fase 1 verificar explícitamente selección + reemplazo (`Ctrl+A`), copia (`Ctrl+C`) y corte (`Ctrl+X`), ya que en el log manual de Spike 1 el pegado entró al final (`range_utf8=36..36`).
