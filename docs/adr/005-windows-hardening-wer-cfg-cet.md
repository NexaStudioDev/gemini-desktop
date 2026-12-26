# ADR-005: Hardening Windows, WER y CFG/CET

- **Estado:** Aceptado (2026-12-26)
- **Contexto:** Reducción de superficie de ataque y prevención de fugas de secretos en volcados de error sobre Windows 10 build `19044` (Pentium G3250). Validado en run #3 (`51865627525`, commit `799ef17`): `spike4-cfg-cet` (`35s`, `138 KB`, `sha256:ed951063f74254039285e61162dd47a0ba3a085dd1544e...`) y `spike5-mitigations-wer` (`33s`, `136 KB`, `sha256:2f8993cbd2d812e760a33329c7d722aea8551a735d173...`, `.exe` de `271,872 B`). Los logs literales de `spike4` provienen del archivo local `spike4-cfg-cet.zip` descargado el `2026-12-25 13:12:11` (sin cambios en `spike-cfg-cet` respecto a `799ef17`).

## Evidencia verificada de `spike5-mitigations-wer` (CI `windows-2025` + local `19044`)

- **Ejecuciones:** `windows-2025` (`test_dyn_code=false`, `run_exit_code=0`), local `19044` `spike5-base` (`ExitCode: 0`) y local `19044` `spike5-dyncode` (`--test-dyn-code`, `ExitCode: 0`).
- **`SetErrorMode(0x00008003)`** (`SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX`): en local `19044` `previous_mode=0x00000000` (en `windows-2025` ya heredaba `0x00008003`); lectura `#2` → `0x00008003`, `GetLastError=0`.
- **`WerSetFlags`:** las 6 banderas individuales (`0x20`, `0x1`, `0x40`, `0x80`, `0x100`, `0x4`) y la máscara combinada `0x000001E5` devolvieron `HRESULT=0x00000000` (`GetLastError=0`).
- **Memoria excluida de WER:** `VirtualAlloc(4096, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)` → `VirtualLock` → `WerRegisterExcludedMemoryBlock` → `WerUnregisterExcludedMemoryBlock` → `VirtualUnlock` → `VirtualFree`: todo exitoso (`BOOL=1` / `HRESULT=0x00000000`, `GetLastError=0`).
- **`SetProcessMitigationPolicy`:** todas devolvieron `BOOL=1 GetLastError=0 (0x00000000)`:
  - `ProcessRedirectionTrustPolicy` (`0x00000001`)
  - `ProcessExtensionPointDisablePolicy` (`0x00000001`)
  - `ProcessImageLoadPolicy` (`0x00000001`, `0x00000003`, `0x00000007`)
  - `ProcessFontDisablePolicy` (`0x00000001` = bit `DisableNonSystemFonts` en `PROCESS_MITIGATION_FONT_DISABLE_POLICY`)
  - `ProcessStrictHandleCheckPolicy` (`0x00000003`)
  - `ProcessDynamicCodePolicy` (`0x00000001`, validado en `spike5-dyncode`)
- **Compatibilidad con `gpui` en `19044`:** las tres políticas `--font-disable`, `--ext-disable` y `--no-dyn-code` (`0x1` cada una) operaron juntas en la prueba interactiva de `spike-gpui` (IME español, Unicode/emoji, pegado externo, scroll y streaming) sin errores.

## Evidencia verificada de `spike4-cfg-cet` (CI `windows-2025`)

- Ejecución: `spike4_add(20, 22) = 42`, `spike4_indirect_add(20, 22) = 42`, `verdict=PASS`, `run_exit_code=0`.
- `dumpbin /HEADERS` (`14.52.37032.0`, `PE32+ x64`, `linker version 14.52`, `subsystem Windows CUI`):
  - `DLL characteristics = C160` (`High Entropy Virtual Addresses`, `Dynamic base`, `NX compatible`, `Control Flow Guard`, `Terminal Server Aware`).
  - `extended DLL characteristics = 00000001` (`CET compatible`).
  - `feat`: `Pre-VC++ 11.00=11, C/C++=211, /GS=211, /sdl=0, guardN=211`.
  - Sección `.fptable` presente.
- `dumpbin /LOADCONFIG` (`size = 0x140`):
  - `Guard CF function table = 000000014002A3D8`, `Guard CF function count = 19B` (`411` funciones, incluyendo `main`, `spike4_add` en `0000000140019D60` y `spike4_indirect_add` en `0000000140019D70`).
  - `Guard Flags = 10017500` (`CF instrumented`, `FID table present`, `Protect delayload IAT`, `Delayload IAT in its own section`, `Export suppression info present`, `Long jump target table present`).
  - `Guard EH continuation count = 0`.
- Alcance: `spike-cfg-cet.exe` fue verificado en CI `windows-2025`; no se ejecutó localmente en Windows 10 `19044` (Intel CET en hardware se introdujo en generaciones posteriores como Intel 11th Gen Tiger Lake, mientras CFG opera por soporte del compilador/SO).

## Decisión

1. Activar al arranque del proceso en producción `SetErrorMode(0x00008003)`, `WerSetFlags(0x000001E5)` y todas las políticas `SetProcessMitigationPolicy` listadas arriba (incluyendo `ProcessFontDisablePolicy = 0x1` y `ProcessDynamicCodePolicy = 0x1`).
2. Registrar material criptográfico y claves sensibles mediante `VirtualLock` + `WerRegisterExcludedMemoryBlock`.
3. Mantener habilitados los flags de compilación/enlazado que emiten CFG (`DLL characteristics` con `Control Flow Guard`, tabla FID) y CET compatible (`extended DLL characteristics = 0x1`) en los binarios x64 de release.

## Consecuencias

- Prohibir código dinámico (`ProcessDynamicCodePolicy = 0x1`) descarta usar JIT en el proceso principal en Fase 1+.
- Mantener la prueba interactiva con `ProcessFontDisablePolicy = 0x1` cada vez que se introduzcan fuentes incrustadas o personalizadas.
