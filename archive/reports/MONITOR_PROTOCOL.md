# Monitor Protocol — Nikon P330

**Status:** PREPARATORY — HCE code compressed; transport paths from symbol metadata only. Implementations NOT disassembled.

---

## 1. Transport Path Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                      HOST (PC / WU-1a)                          │
└─────────────────────┬───────────────────────────────────────────┘
                      │
        ┌─────────────┴─────────────┐
        ▼                           ▼
   ┌─────────┐                 ┌─────────┐
   │ USB     │                 │ UART    │
   │ PTP +   │                 │ (Debug/ │
   │ Vendor  │                 │ Zburn)  │
   │ Ext     │                 │         │
   └────┬────┘                 └────┬────┘
        │                           │
        ▼                           ▼
┌─────────────────────────────────────────────────────────────────┐
│                    HCE CO-PROCESSOR (Overlay 0xC0A6xxxx–0xC0A8xxxx)│
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │ UsbVendor   │  │ UartAgent   │  │ Command     │             │
│  │ CommandThread│  │ Init        │  │ Dispatch    │             │
│  │ (0xC0A6E2CC)│  │ (0xC0A72E64)│  │ (0xC0A7ED28)│             │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘             │
│         │                │                │                    │
│         └────────────────┼────────────────┘                    │
│                          ▼                                    │
│              ┌─────────────────────┐                          │
│              │ HostClientRead/Write│                          │
│              │ (0xC0A7EC00/90)     │                          │
│              └──────────┬──────────┘                          │
│                         ▼                                     │
│              ┌─────────────────────┐                          │
│              │ HCE Callbacks       │                          │
│              │ OnMonitorCmd etc.   │                          │
│              └─────────────────────┘                          │
└─────────────────────────────────────────────────────────────────┘
        ▲
        │
        ▼
┌─────────────────────────────────────────────────────────────────┐
│                    I43 INTERFACE (Overlay 0xC032xxxx)           │
│  I43_MonitorCmd (0xC0327548)                                    │
│  I43_RegisterHceCallback (0xC03275A8)                           │
│  I43_HostPostMessage (0xC0327568)                               │
└─────────────────────────────────────────────────────────────────┘
```

---

## 2. USB Transport Path (PTP + Nikon Vendor Extension)

### 2.1 Physical Layer
- **VID:** 0x04B0 (Nikon)
- **PID:** 0x0227 (PTP mode) — confirmed on retail P330
- **Interface:** PTP (class 0x06) + Nikon Vendor Extension (ID 0x0A)
- **Endpoints:** Bulk IN (responses), Bulk OUT (commands), Interrupt IN (events)
- **Max Packet:** 512 bytes (HS)

### 2.2 PTP Container Format (Standard)
```c
// PTP USB container (libgphoto2 ptp.h)
struct PTPContainer {
    uint32_t length;        // Total length including header
    uint16_t type;          // 0x0001=Command, 0x0002=Data, 0x0003=Response, 0x0004=Event
    uint16_t code;          // Operation code (PTP_OC_*)
    uint32_t transaction_id;
    uint32_t params[5];     // Up to 5 parameters
};
```

### 2.3 Nikon Vendor Extension (Extension ID 0x0A)
**Vendor OpCodes (from libgphoto2 ptp.h, verified on real P330 dump):**

| OpCode | Name | Direction | Safe (Query) |
|--------|------|-----------|--------------|
| 0x9006 | GetProfileAllData | R | ✅ |
| 0x9007 | SendProfileData | W | ❌ |
| 0x9009 | SetProfileData | W | ❌ |
| 0x90C1 | AfDrive | W | ❌ |
| 0x90C2 | ChangeCameraMode | W | ❌ |
| 0x90C4 | GetLargeThumb | R | ✅ |
| 0x90C7 | GetEvent | R | ✅ |
| 0x90C8 | DeviceReady | R | ✅ |
| 0x90CA | GetVendorPropCodes | R | ✅ |
| 0x90CC | GetPictCtrlData | R | ✅ |
| 0x90CD | SetPictCtrlData | W | ❌ |
| 0x90CF | GetPicCtrlCapability | R | ✅ |
| 0x90E0 | GetDevicePTPIPInfo | R | ✅ |
| 0x9200 | GetPreviewImg | R | ✅ |
| 0x9201 | StartLiveView | W | ❌ |
| 0x9203 | GetLiveViewImg | R | ⚠️ (needs 0x9201) |
| 0x9204 | MfDrive | W | ❌ |
| 0x9205 | ChangeAfArea | W | ❌ |
| 0x9206 | AfDriveCancel | W | ❌ |
| 0x9207 | InitiateCaptureRecInMedia | W | ❌ |
| 0x9209 | GetVendorStorageIDs | R | ✅ |
| 0x920A | StartMovieRecInCard | W | ❌ |
| 0x920B | EndMovieRec | W | ❌ |
| 0x920F | GetFhdPicture | R | ✅ |
| 0x9439 | GetVendorCodes | R | ✅ **ENUMERATES ALL** |
| 0x9504 | GetDevicePropEx | R | ✅ |

**Firmware handler symbols (HCE overlay):**
- `HcePtpVendor @ 0xC09AC550` — main vendor op dispatcher
- `fPCM_W_PTP_*` — individual handler functions (AfDrive, ChangeCameraMode, GetLargeThumb, GetEvent, DeviceReady, StartLiveView, EndLiveView, GetLiveViewImage, InitiateCaptureRecInMedia)

### 2.4 HCE USB Stack Symbols
```
UsbVendorCommandThread @ 0xC0A6E2CC     // Vendor command thread
UsbCmdDispatcher @ 0xC0A6E378           // Command dispatch
UsbCameraCommandDispatcherInit @ 0xC0A6E3A4
UsbAgentInit @ 0xC0A6E70C               // USB agent init
UsbCamCmdGetMessage / UsbCamCmdPostMessage
UsbClientCommand @ 0xC0A7EF30           // Client command
UsbClientRead @ 0xC0A7F13C              // Client read
HceUsbInit / HceUsbProtocolThread / HceUsbGetInterface / HceUsbWdmConfigEP2WRITE
```

### 2.5 Hypothesized USB → Monitor Path
```
USB Bulk OUT (PTP Command 0x90xx/0x92xx/0x94xx)
    │
    ▼
UsbVendorCommandThread (0xC0A6E2CC)
    │
    ▼
UsbCmdDispatcher (0xC0A6E378) ──parses vendor opcode──►
    │                                              │
    ├─ Standard PTP ──────────────────────────────► Standard handlers
    │
    └─ Nikon Vendor Ext (0xA) ────────────────────► HcePtpVendor (0xC09AC550)
                                                      │
                                                      ├─ fPCM_W_PTP_* handlers
                                                      │
                                                      └─ (?) ──► CommandDispatch (0xC0A7ED28)
                                                                        │
                                                                        ▼
                                                             OnMonitorCmd (0xC0A7FE8C)
                                                                        │
                                                                        ├─ OnSetLong / OnGetLongRead / OnGetLongWrite
                                                                        ├─ OnSetParamArray / OnGetParamArray
                                                                        └─ ...
```

**Unknown:** Whether vendor extension commands reach `CommandDispatch`/`OnMonitorCmd` or are handled entirely in `HcePtpVendor`.

---

## 3. UART Transport Path (Debug / Zburn Download)

### 3.1 Physical Layer (Unverified on Retail)
- **Two UARTs** in firmware: `Uart 1`, `Uart 2`
- **Baud mapping:** Flag 0x20 → 115,200 baud (from `DebugInit`)
- **Strings:** `Os/Uart/{UartFifo,UartCommon}.c`, `Switch Ms Pro to serial mode`
- **Negative gate:** `"Debug Terminal not supported for COP"` (×2 in firmware)

### 3.2 Zburn UART Download (Factory Path)
- **Source paths:** `Zburn/Download/Uart/Uart.c`, `Zburn/Download/Uart/Protocol.c`
- **Handlers:** `UartOnWriteFlashBurst`
- **Status:** In firmware; retail enablement UNKNOWN

### 3.3 HCE UART Stack Symbols
```
UartAgentInit @ 0xC0A72E64              // UART agent init
UartClientCommand @ 0xC0A7E7B0          // Client command handler
UartClientWrite @ 0xC0A7E900            // Client write
UartClientRead @ 0xC0A7EA88             // Client read
OnUartLibConfig @ 0xC0A800EC            // UART lib config callback
OnUartLibConfigEx @ 0xC0A80140          // UART lib config extended
```

### 3.4 Hypothesized UART → Monitor Path
```
UART RX (Zburn protocol or debug shell)
    │
    ▼
UartAgentInit (0xC0A72E64) ──config──► OnUartLibConfig/Ex
    │
    ▼
UartClientCommand (0xC0A7E7B0) ──parses──►
    │
    ├─ Zburn download protocol ────────► BurnMain / UsbOnWriteFlashBurst
    │
    └─ Monitor/debug commands ─────────► CommandDispatch (0xC0A7ED28)
                                              │
                                              ▼
                                       OnMonitorCmd (0xC0A7FE8C)
```

---

## 4. I43 Interface (System Monitor / Internal Control)

### 4.1 Symbols
| Symbol | Address | Hypothesized Role |
|--------|---------|-------------------|
| `I43_MonitorCmd` | 0xC0327548 | System-level monitor command handler |
| `I43_HostPostMessage` | 0xC0327568 | IPC message post to host |
| `I43_RegisterHceCallback` | 0xC03275A8 | Register HCE callback table |

### 4.2 Call Sites (Conditional — Overlay Mapping Required)
Four JAL sites in candidate region 0x2BA4B4–0x2BA74C (outside main ELF PT_LOADs):
- **First two:** `$a0 = 0xC00C5628` → descriptor table at file 0xB71D8
- **Latter two:** `$a0 = 0xC00C56F0` → descriptor table at file 0xB72A0

**Target resolves to 0xC0327548 ONLY if caller PC upper nibble = 0xC** (overlay region). Owning image UNKNOWN.

### 4.3 Descriptor Tables (Main ELF Data, Verified)

#### Table A: 0xC00C5628 (16-byte records)
| Word0 | Word1 (Cmd) | Word2 | Word3 |
|-------|-------------|-------|-------|
| 0 | 0xDE (222) | 1 | 1 |
| 0 | 0xDF (223) | 1 | 1 |
| 0 | 0xE0 (224) | CORRUPT | CORRUPT |
| ... | ... | ... | ... |
| 0 | 0xE2 (226) | 1 | 1 |
| 0 | 0xD8 (216) | 1 | 1 |
| 0 | 0xD7 (215) | 1 | 1 |

**Command range:** 0xD7–0xE2 (215–226)

#### Table B: 0xC00C56F0 (16-byte records, different format)
| Word0 | Word1 | Word2 | Word3 (Cmd) |
|-------|-------|-------|-------------|
| 1 | 1 | 0 | 0xD3 (211) |
| 1 | 1 | 0 | 0xD5 (213) |
| 1 | 1 | 0 | 0xD6 (214) |
| 1 | 1 | 0 | 0xDB (219) |
| 1 | 1 | 0 | 0xDC (220) |
| 1 | 1 | 0 | 0xDD (221) |

**Command range:** 0xD3–0xDD (211–221), contiguous, step 1–2

#### Table C: 0xC00C5684–0xC00C569C (MonitorParseAndExec args)
| Addr | Words |
|------|-------|
| 0xC00C5684 | [1, 0, 0xD8, 1] |
| 0xC00C5688 | [0, 0xD8, 1, 1] |
| 0xC00C5694 | [0xD8, 1, 1, 0] |
| 0xC00C569C | [1, 1, 0, 0xD7] |

**Commands referenced:** 0xD7, 0xD8

### 4.4 Nearby Zoom/Control Symbols
| Symbol | Address | Note |
|--------|---------|------|
| `MON_ZOOM_OPT_INDEX` | 0xC00C5214 | Zoom optical index |
| `MON_ZOOM_VIEW_TBL` | 0xC00C5264 | Zoom view table |
| `MON_ZOOM_SPEED_TBL` | 0xC00C5304 | Zoom speed table |
| `ucMON_Zoom_MemoryCsmCmd_ALLON` | 0xC00C5354 | Zoom memory command |
| `g_byExpanderConfig` | 0xC00C5710 | Expander config |

**Hypothesis:** `I43_MonitorCmd` is an **internal zoom/control API**, not the HCE debug shell. The descriptor tables define internal control commands (zoom, focus, expander). HCE `OnMonitorCmd` may be a separate debug interface.

---

## 5. Shared Host Command Layer (HCE Overlay)

### 5.1 Core Symbols
```
HostClientRead @ 0xC0A7EC00
HostClientWrite @ 0xC0A7EC90
CommandDispatch @ 0xC0A7ED28          // CENTRAL DISPATCHER
UsbClientCommand @ 0xC0A7EF30
UsbClientRead @ 0xC0A7F13C
```

### 5.2 Hypothesized Dispatch Flow
```
CommandDispatch(cmd_id, params...)
    │
    ├─ cmd in MONITOR_RANGE (0xD0–0xFF?) ──► OnMonitorCmd
    │
    ├─ cmd == SET_LONG ──► OnSetLong
    ├─ cmd == GET_LONG_READ ──► OnGetLongRead
    ├─ cmd == GET_LONG_WRITE ──► OnGetLongWrite
    │
    ├─ cmd == SET_PARAM_ARRAY ──► OnSetParamArray
    ├─ cmd == GET_PARAM_ARRAY ──► OnGetParamArray
    │
    ├─ cmd == APP_LOAD_SECTION ──► OnAppLoadSection
    ├─ cmd == APP_UNLOAD_SECTION ──► OnAppUnloadSection
    │
    └─ cmd == UART_CONFIG ──► OnUartLibConfig/Ex
```

---

## 6. Protocol Message Format Hypotheses

### 6.1 Monitor Command Request (Based on Descriptor Tables)
```c
// 16-byte record format from 0xC00C5628/0xC00C56F0
struct MonitorCmdRequest {
    uint32_t flags;        // Word0: 0 or 1
    uint32_t cmd_id;       // Word1 or Word3: 0xD3–0xE2
    uint32_t param1;       // Word2: often 0 or 1
    uint32_t param2;       // Word3 or Word1: often 1
};
```

### 6.2 Monitor Command Response (Hypothesized)
```c
struct MonitorCmdResponse {
    uint32_t status;       // 0 = OK, non-zero = error
    uint32_t cmd_id;       // Echo of request cmd_id
    uint32_t data[2];      // Return values (register/array data)
};
```

### 6.3 Parameter Array Format (OnSetParamArray / OnGetParamArray)
```c
struct ParamArray {
    uint32_t count;        // Number of elements
    uint32_t type;         // Element type (0=u32, 1=u16, 2=u8, 3=float?)
    uint32_t data[];       // Variable-length payload
};
```

### 6.4 Long Register Format (OnSetLong / OnGetLong*)
```c
struct LongRegister {
    uint32_t address;      // Register address / offset
    uint32_t value;        // 32-bit value
    uint32_t mask;         // Write mask (for SetLong)
};
```

---

## 7. Retail Enablement Status (Critical for Testing)

| Path | Firmware Evidence | Retail Confirmed? | Gate String |
|------|-------------------|-------------------|-------------|
| USB PTP (standard) | VID/PID in libgphoto2 | **YES** | — |
| USB PTP Vendor Ext (0xA) | Real dump (gphoto2 #40) | **YES** | — |
| USB HCE Vendor Commands | `UsbVendorCommandThread`, `HcePtpVendor` | **NO** | `"HCE USB mode is not implemented!"` |
| UART Debug Terminal | `DebugInit`, `DebugConsoleMain` | **NO** | `"Debug Terminal not supported for COP"` |
| UART Zburn Download | `Zburn/Download/Uart/*` | **UNKNOWN** | — |
| JTAG / ARC Monitor | `MonitorSetJtag`, `sg_waitForJtag` | **UNKNOWN** | — |
| I43 MonitorCmd | Symbols + JAL sites | **INTERNAL ONLY** | — |

**Testing Implication:** Only standard PTP + Nikon Vendor Extension (0xA) are confirmed reachable on retail. HCE-specific monitor commands require either:
- A hidden USB vendor command that enables HCE mode
- Physical UART/JTAG access (unconfirmed pads)
- SD-card Zburn (public update path only)

---

## 8. Next Steps (When HCE Decompressed)

1. Disassemble `CommandDispatch` (0xC0A7ED28) → full command ID map
2. Disassemble `OnMonitorCmd` (0xC0A7FE8C) → request/response parsing
3. Trace `UsbVendorCommandThread` → determine if vendor op 0xA reaches monitor
4. Disassemble `I43_MonitorCmd` (requires overlay map) → compare with `OnMonitorCmd`
5. Identify harmless read-only command for P1 acceptance (e.g., `GetVendorCodes` 0x9439 via PTP, or monitor equivalent)