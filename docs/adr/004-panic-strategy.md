# ADR-004: Estrategia de pánicos — `panic = "unwind"`

- **Estado:** Aceptado (2026-12-26)
- **Contexto:** Evaluado por `spike2-panic` en tres perfiles (`spike-unwind`, `spike-abort`, `spike-thin`). El job `spike2-panic` pasó en verde en el run #3 (`51865627525`, commit `799ef17`, `31s`, artifact `420 KB`, `sha256:2d107d3ed4d7ed4694733b584abb9030572744e649967c...`). Los logs literales extraídos provienen del archivo local `spike2-panic.zip` descargado el `2026-12-25 13:12:08` (no hubo cambios en `spike-panic` entre ese commit y `799ef17`).

## Evidencia (`spike2-summary.txt` y `spike2-panic.log`)

| Perfil | `panic_strategy` | `build_rc` | `run_exit_code` | `DropGuard::drop` (`marker_exists`) | Resultado |
| --- | --- | --- | --- | --- | --- |
| `spike-unwind` | `unwind` | `0` | `0` | `True` | `join()=Err`; pánico contenido en borde de hilo y guard ejecutado |
| `spike-thin` | `unwind` | `0` | `0` | `True` | `join()=Err`; pánico contenido en borde de hilo y guard ejecutado |
| `spike-abort` | `abort` | `0` | `-1073740791` (`0xC0000409`) | `False` | Aborto *fail-fast* (`STATUS_STACK_BUFFER_OVERRUN`); `DropGuard::drop` **no** se ejecutó |

- En `spike-unwind` y `spike-thin`, el worker (`Some("spike2-worker")`) ejecutó `DropGuard::drop` (simulación de `ZeroizeOnDrop` y cierre limpio de estado) antes de que `join()` retornara `Err`, y `main` finalizó con código `0`.
- En `spike-abort`, el log se cortó tras `worker: DropGuard armed; about to panic!` y terminó con `-1073740791` (`0xC0000409`).

## Decisión

Usar **`panic = "unwind"`** tanto en perfiles de desarrollo como de release/distribución (incluido el perfil tipo `spike-thin`).

## Consecuencias

- Garantiza que `Drop` (limpieza de secretos vía `ZeroizeOnDrop` y cierre ordenado de estado/DB) se ejecute cuando un hilo secundario entra en pánico y sea contenido en su frontera (`thread::JoinHandle::join`).
- Asume el ligero coste de metadatos de unwinding (`.pdata`) en el binario final; en caso de error irrecuperable fuera de una frontera controlada, aplican los mecanismos de hardening y WER de **ADR-005**.
