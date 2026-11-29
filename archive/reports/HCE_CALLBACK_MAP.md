# HCE Callback Map — Nikon P330

**Status:** PREPARATORY — HCE code segment compressed (type-0x02). All addresses from firmware string metadata; implementations NOT disassembled. Overlay region 0xC0A7xxxx.

---

## 1. Callback Symbol Table (Overlay Region 0xC0A7xxxx)

| Symbol | Address | Hypothesized Role | Registration Vector |
|--------|---------|-------------------|---------------------|
| `OnRegisterHceCallback` | 0xC0A7FD40 | **Registration entry point** — accepts callback table from host/loader | Called by `I43_RegisterHceCallback` (0xC03275A8)? |
| `OnAppLoadSection` | 0xC0A7FDD4 | Module/section load notification | USB/UART download path → `Zburn/Download/*` |
| `OnAppUnloadSection` | 0xC0A7FE10 | Module/section unload notification | Symmetric to load |
| `OnSetLong` | 0xC0A7FE4C | Write 32-bit register/value | Monitor command: set long |
| `OnGetLongRead` | 0xC0A7FE60 | Read 32-bit register (read path) | Monitor command: get long (read) |
| `OnGetLongWrite` | 0xC0A7FE78 | Write 32-bit register (write path) | Monitor command: get long (write) |
| `OnMonitorCmd` | 0xC0A7FE8C | **Primary monitor command dispatcher** | Entry for `I43_MonitorCmd` (0xC0327548) via overlay? |
| `OnSetParamArray` | 0xC0A7FFCC | Write parameter array/buffer | Monitor command: set param array |
| `OnGetParamArray` | 0xC0A80044 | Read parameter array/buffer | Monitor command: get param array |
| `OnUartLibConfig` | 0xC0A800EC | UART library configuration | UART transport setup |
| `OnUartLibConfigEx` | 0xC0A80140 | UART library extended configuration | UART transport extended setup |
| `OnGetCallbackAddress` | 0xC0A8F374 | Query callback function pointer | Introspection / debug |

---

## 2. Transport Layer Symbols (HCE Overlay)

### USB Transport
| Symbol | Address | Role |
|--------|---------|------|
| `UsbVendorCommandThread` | 0xC0A6E2CC | USB vendor command processing thread |
| `UsbCmdDispatcher` | 0xC0A6E378 | USB command dispatch |
| `UsbCameraCommandDispatcherInit` | 0xC0A6E3A4 | Camera USB command init |
| `UsbAgentInit` | 0xC0A6E70C | USB agent initialization |
| `UsbCamCmdGetMessage` | — | Get USB command message |
| `UsbCamCmdPostMessage` | — | Post USB command message |
| `UsbClientCommand` | 0xC0A7EF30 | Client USB command handler |
| `UsbClientRead` | 0xC0A7F13C | USB client read |

### UART Transport
| Symbol | Address | Role |
|--------|---------|------|
| `UartAgentInit` | 0xC0A72E64 | UART agent initialization |
| `UartClientCommand` | 0xC0A7E7B0 | UART client command handler |
| `UartClientWrite` | 0xC0A7E900 | UART client write |
| `UartClientRead` | 0xC0A7EA88 | UART client read |

### Shared Host Command Layer
| Symbol | Address | Role |
|--------|---------|------|
| `HostClientRead` | 0xC0A7EC00 | Generic host read |
| `HostClientWrite` | 0xC0A7EC90 | Generic host write |
| `CommandDispatch` | 0xC0A7ED28 | **Central command dispatcher** |
| `OnUartLibConfig` | 0xC0A800EC | UART lib config callback |
| `OnUartLibConfigEx` | 0xC0A80140 | UART lib config extended |

---

## 3. I43 Interface (System Symbol Map, Region 0xC032xxxx)

| Symbol | Address | Hypothesized Role |
|--------|---------|-------------------|
| `I43_MonitorCmd` | 0xC0327548 | **System-level monitor command entry** |
| `I43_HostPostMessage` | 0xC0327568 | Host message posting (IPC) |
| `I43_RegisterHceCallback` | 0xC03275A8 | Register HCE callback table |

---

## 4. Registration Hypotheses

### Hypothesis A: I43 → HCE Direct Binding
```
I43_RegisterHceCallback(0xC03275A8)
    └─calls─► OnRegisterHceCallback(0xC0A7FD40)
                │
                ├─► Registers OnMonitorCmd(0xC0A7FE8C) as handler
                ├─► Registers OnSetLong/OnGetLongRead/OnGetLongWrite
                ├─► Registers OnSetParamArray/OnGetParamArray
                ├─► Registers OnAppLoadSection/OnAppUnloadSection
                └─► Registers OnUartLibConfig/OnUartLibConfigEx
```

**Evidence:** Naming correspondence (`OnRegisterHceCallback` ↔ `I43_RegisterHceCallback`, `OnMonitorCmd` ↔ `I43_MonitorCmd`). Address proximity (both in overlay regions).

**Counter-evidence:** No direct JAL to `I43_RegisterHceCallback` found in candidate (Agent 2 audit). May be indirect/dynamic registration.

### Hypothesis B: HCE Self-Registration at Init
```
HCE entry (0x80000600, mapped to overlay)
    └─calls─► OnRegisterHceCallback (self-register)
                │
                └─► Populates callback table at known overlay location
```

**Evidence:** HCE entry point 0x80000600 not in PT_LOADs; likely maps to C02B overlay region where I43 and HCE co-reside.

### Hypothesis C: USB/UART Transport → CommandDispatch → Callback
```
UsbVendorCommandThread / UartAgentInit
    └─► HostClientRead / HostClientWrite
            └─► CommandDispatch(0xC0A7ED28)
                    ├─► OnMonitorCmd (monitor commands)
                    ├─► OnSetLong / OnGetLongRead / OnGetLongWrite
                    ├─► OnSetParamArray / OnGetParamArray
                    ├─► OnAppLoadSection / OnAppUnloadSection
                    └─► OnUartLibConfig / OnUartLibConfigEx
```

**Evidence:** Shared `CommandDispatch` symbol at 0xC0A7ED28; `HostClientRead/Write` at 0xC0A7EC00/0xC0A7EC90; transport symbols in same overlay region.

---

## 5. Descriptor Data (Main ELF Data Segment, Verified PT_LOAD[3])

### 0xC00C5628 → file 0xB71D8 (I43_MonitorCmd $a0 at first two JAL sites)
```
Row 0: [0x00000000, 0x000000DE, 0x00000001, 0x00000001]  # cmd=0xDE?
Row 1: [0x00000000, 0x000000DF, 0x00000001, 0x00000001]  # cmd=0xDF?
Row 2: [0x00000000, 0x000000E0, 0x9F9F9F9E, 0x9F9F9F9E]  # CORRUPT/SUSPECT
Row 3: [0x9F9F9F9F, 0x9F9F9F7E, 0x9F9F9F9E, 0x9F9F9F9E]  # CORRUPT
Row 4: [0x9F9F9F9F, 0x9F9F9F7C, 0x00000001, 0x00000001]  # cmd=0xE2?
Row 5: [0x00000000, 0x000000E2, 0x00000001, 0x00000001]  # cmd=0xE2?
Row 6: [0x00000000, 0x000000D8, 0x00000001, 0x00000001]  # cmd=0xD8?
Row 7: [0x00000000, 0x000000D7, 0x00000001, 0x00000001]  # cmd=0xD7?
```
**Interpretation:** 16-byte records. Word 1 = command ID (0xD7–0xE0 range). Words 2–3 = flags/params (often 0x1, 0x1). Rows 2–3 appear corrupted (0x9F9F9F9E pattern = uninitialized/poison).

### 0xC00C56F0 → file 0xB72A0 (I43_MonitorCmd $a0 at latter two JAL sites)
```
Row 0: [1, 1, 0, 0xD3]  # 0xD3 = 211
Row 1: [1, 1, 0, 0xD5]  # 0xD5 = 213
Row 2: [1, 1, 0, 0xD6]  # 0xD6 = 214
Row 3: [1, 1, 0, 0xDB]  # 0xDB = 219
Row 4: [1, 1, 0, 0xDC]  # 0xDC = 220
Row 5: [1, 1, 0, 0xDD]  # 0xDD = 221
```
**Interpretation:** Different format. Words 0–1 = 1,1 (flags?), word 2 = 0, word 3 = command ID (0xD3–0xDD). Contiguous range suggests command table.

### 0xC00C5684–0xC00C569C (MonitorParseAndExec $a0 values)
```
0xC00C5684: [1, 0, 0xD8, 1]
0xC00C5688: [0, 0xD8, 1, 1]  (overlapping read)
0xC00C5694: [0xD8, 1, 1, 0]
0xC00C569C: [1, 1, 0, 0xD7]
```
**Interpretation:** Four argument blocks for `MonitorParseAndExec`, each referencing commands 0xD7/0xD8.

---

## 6. Nearby Symbol Context (Main ELF Data)

| Symbol | Address | Note |
|--------|---------|------|
| `MON_ZOOM_OPT_INDEX` | 0xC00C5214 | Zoom optical index table |
| `MON_ZOOM_VIEW_TBL` | 0xC00C5264 | Zoom view table |
| `MON_ZOOM_SPEED_TBL` | 0xC00C5304 | Zoom speed table |
| `ucMON_Zoom_MemoryCsmCmd_ALLON` | 0xC00C5354 | Zoom memory command |
| `g_byExpanderConfig` | 0xC00C5710 | Expander config |

**Hypothesis:** The descriptor tables at 0xC00C5628/0xC00C56F0 are **zoom/control command tables** for an internal monitor API (`I43_MonitorCmd`), not the HCE `OnMonitorCmd` debug shell. The command IDs (0xD3–0xDD, 0xD7–0xE0) fall in a specific range distinct from standard PTP ops.

---

## 7. Four JAL Sites to I43_MonitorCmd (Conditional)

| File Offset | PC (if 0xC...) | Target | $a0 Value | Context |
|-------------|----------------|--------|-----------|---------|
| 0x2BA4B4 | 0xC2BA4B8 | 0xC0327548 | 0xC00C5628 | Function prologue, stack setup, `lui t3,0xC00C` |
| 0x2BA5D8 | 0xC2BA5DC | 0xC0327548 | 0xC00C5628 | Same |
| 0x2BA6C0 | 0xC2BA6C4 | 0xC0327548 | 0xC00C56F0 | Same |
| 0x2BA74C | 0xC2BA750 | 0xC0327548 | 0xC00C56F0 | Same |

**Critical:** These JALs are **genuine MIPS instructions** in real function prologues (Agent 2 verified). However, their **owning image is unresolved** — they lie between main ELF PT_LOAD[3] end (~0x118730) and small ELF (0x806DA0). The target `0xC0327548` is only reached if the caller executes at PC with upper nibble 0xC (overlay region). **Do not assume a proven call edge from main firmware or HCE.**

---

## 8. Next Steps (When HCE Decompressed)

1. Disassemble `OnRegisterHceCallback` at 0xC0A7FD40 → recover callback table structure
2. Disassemble `CommandDispatch` at 0xC0A7ED28 → map command IDs to callback handlers
3. Disassemble `OnMonitorCmd` at 0xC0A7FE8C → determine request/response format
4. Cross-reference with descriptor tables at 0xC00C5628/0xC00C56F0
5. Resolve I43 vs HCE relationship: trace `I43_MonitorCmd` implementation (requires overlay map)
6. Identify harmless read-only monitor command for P1 acceptance gate