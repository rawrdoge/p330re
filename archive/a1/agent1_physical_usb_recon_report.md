# Agent 1 — Physical / USB Reconnaissance: Nikon COOLPIX P330

**Question:** Can we actually reach any engineering interface on a retail P330?
**Scope:** USB VID/PID, interfaces, endpoints, PTP + vendor extensions; P330-specific
support in libgphoto2 and other open-source tools; board photos / SoC markings / UART
test pads / JTAG access; documented update & recovery; passive-only accessibility.

**Method & epistemics.** Every claim is labeled FACT (a directly observed byte, symbol,
or public document) vs INFERENCE (derived) vs UNKNOWN. Confidence: High / Medium /
Low / Unknown. Three independent evidence streams:
  (A) Firmware symbol/string bytes: `candidate_strings.txt` (+ `hce_strings.txt`,
      `main_strings.txt`) in this workspace — the P330 V1.1 candidate image.
  (B) libgphoto2 `ptp.h`/`library.c` (commit 304000703, 2025-10-21) — the P330 PTP
      model + Nikon PTP vendor-opcode table.
  (C) External public sources: libgphoto2 model table, gphoto2 issue #40 (a real P330
      PTP dump), WU-1a spec, photo-parts board catalog, Nikon update docs, TechRadar.

> **Caveat (from brief §2).** All firmware evidence in (A) depends on whether the
> candidate image really belongs to the P330 and is untruncated. The P330 main image is
> ELF32 MIPS little-endian, entry 0x80010000, flags 0x70001001; HCE ELF at candidate
> absolute 0x80B424. Symbol names/addresses below are **metadata, not proof of runtime
> behaviour** — they show the code *exists*, not that retail firmware *enables* a path.

---

## 1. Executive finding

**A retail P330 exposes, at minimum, two reachable, documented host-command channels —
both PTP, both carrying the Nikon PTP vendor extension — and no documented user-level
engineering/debug channel.**

| Surface | Reachable on retail? | Evidence class | Confidence |
|---|---|---|---|
| USB PTP mode (VID 0x04b0 / PID 0x0227) | YES — real device | libgphoto2 + 3 independent sources + real dump | **High** |
| USB mass-storage mode | YES, but a *separate, undocumented PID* | Inference (PTP+MSC dual mode is standard) | **Medium** |
| USB PTP **Nikon vendor ext (0xa)** — camera control | YES — real device reports it | gphoto2 #40 dump ("Nikon PTP Extensions", ext ID 0xa) | **High** |
| WU-1a Wi-Fi remote (**PTP-IP**, same PTP+vendor ops) | YES — documented, confirmed P330-capable | WU-1a spec + Nikon forums | **High** |
| JTAG / ARC-monitor debug (`MonitorSetJtag`, `sg_waitForJtag`) | IN FIRMWARE; retail reachability UNPROVEN | Byte metadata; no pad photo; "Debug Terminal not supported for COP" | **Low–Unknown** |
| Zburn download (Card/Usb/Uart) | Card=public update path; Usb/Uart IN FIRMWARE, not enabled retail (gated by "HCE USB mode is not implemented!") | Byte metadata + Nikon docs | **Medium (Card) / Low–Unknown (Usb/Uart)** |
| UART debug terminal | 2 UARTs in code; retail disabled ("Debug Terminal not supported for COP") | Byte metadata | **Low–Unknown** |
| Physical JTAG test pads / chip-level access | UNKNOWN — no P330 teardown found | No source | **Unknown** |

**Bottom line for the project:** the *host-command* side of the P330 is fully
reachable and documented (USB PTP / PTP-IP with the Nikon vendor extension, including
`StartLiveView` 0x9201, `GetLiveViewImg` 0x9203, `InitiateCaptureRecInMedia` 0x9207,
`ChangeCameraMode` 0x90C2, `AfDrive` 0x90C1). The *debug/monitor* side (JTAG ARC test
subsystem, Zburn USB/UART download, UART debug terminal) exists **inside the firmware**
but there is **no public evidence it is enabled on a retail unit**, and the only direct
signals are negative ("HCE USB mode is not implemented!", "Debug Terminal not supported
for COP"). The one efficient observation that would most settle the open question is
identified in §8.

---

## 2. Evidence matrix

| # | Claim | Exact source | P330-specific? | Confidence | Caveat |
|---|-------|--------------|:--:|:--:|--------|
| E1 | USB PTP-mode PID = 0x04b0:0x0227 | libgphoto2 `library.c` `{"Nikon:Coolpix P330 (PTP mode)",0x04b0,0x0227,PTP_CAP}`; figuiere P330.c; chromium `usb_ids` "0227 P330" | YES | **High** | PTP mode only; storage-mode PID not documented in these sources |
| E2 | Real P330 reports PTP vendor ext ID **0xa (1.0)**, "Nikon PTP Extensions" | gphoto/libgphoto2 issue #40 (`gphoto2 -p` dump, firmware V1.00, serial 40003182) | YES | **High** | Single real dump; vendor-ext *capability* present even though gphoto2 wires no capture |
| E3 | P330 PTP surface: File Download/Deletion/Upload; **no generic & no vendor capture** in gphoto2; PTP vendor props 0xd280/0xd303/0xd406/0xd407 | issue #40 dump ("No Image Capture, No Open Capture, No vendor specific capture"; `--capture-image` → "Unsupported operation") | YES | **Medium-High** | Reflects gphoto2's mapping, not the full vendor-op set the firmware supports |
| E4 | Firmware implements PTP vendor-op handlers: `fPCM_W_PTP_{AfDrive,ChangeCameraMode,GetLargeThumb,GetEvent,DeviceReady,StartLiveView,EndLiveView,GetLiveViewImage,InitiateCaptureRecInMedia}` + `HcePtpVendor` | (A) candidate strings, `HcePtpVendor @ c09ac550 W` | YES (image) | **Medium** | Symbol metadata only; proves presence, not retail enablement |
| E5 | Multiple USB "agents": `PtpUsbAgent`, `VideoClassUsbAgent`, `MultiUsbAgent`, `CustomUsbAgent`; USB stack owned by HCE (`HceUsbInit`, `HceUsbProtocolThread`, `HceUsbGetInterface`, `HceUsbWdmConfigEP2WRITE`) + isoch-endpoint mgr | (A) candidate strings; `Os/Usb/Usb2_0/Device/Usb.c` | YES (image) | **Medium** | UVC/video agent present in code; no retail descriptor capture confirms a video interface |
| E6 | Dual PTP / mass-storage mode | E1 (PTP mode named) + MSC inference | YES | **Medium** | Storage-mode PID undocumented; standard Coolpix dual-mode |
| E7 | Zburn burn/download framework: backends `SdMmc/Nand/Nor`; download transports `Card/Usb/Uart`; `BurnMain`, `BurnHashManager`, `UsbOnWriteFlash`, `UartOnWriteFlashBurst` | (A) `Zburn/Burn/*`, `Zburn/Download/{Card,Usb,Uart}/*.c` source-path strings | YES (image) | **Medium** | Card = public path; Usb/Uart = factory paths, presence ≠ retail enablement |
| E8 | Recover-area + **triple boot-header** redundancy + hash verify: `Recover Area Enabled`, `Restore boot header from recover area`, `ROM BOOT HEADER Sector: %u`, `Received hash`/`Calculated hash`, `Hash verify success!`/`HASH comparison error!`, `OneNandGetBootHeader`/`LbaNandGetBootHeader` | (A) candidate strings | YES (image) | **Medium-High** | Self-heal boot-header failover on internal NAND; **not** a user recovery path |
| E9 | JTAG/ARC monitor subsystem: `MonitorSetJtag`, `MonitorArcHoldJtag`, `MonitorArcReleaseJtag`, `MonitorArcTestWithFiles/Resources`, `sg_waitForJtag`, `CpuSetJtagConfig` | (A) `MonitorSetJtag @ c0a1564c` etc. | YES (image) | **Medium** | Code exists; retail enablement + physical pad exposure **unknown** |
| E10 | **Negative gates:** `"HCE USB mode is not implemented!"` (0x2d6e1a) and `"Debug Terminal not supported for COP"` (×2) | (A) candidate strings | YES (image) | **High** | Strong evidence retail build disables the HCE USB fast-boot path & debug terminal |
| E11 | Fast Boot framework: `HceCheckUSBBoot`, `HceCheckFastBoot`, `HcePreBoot`/`HcePreBootProc`, `HceSensorSupportsFastBoot`, `DirectFastBootResourceWrite/Load`, `g_bIsFastBoot`, `fMON_FastBootZoomInitWaitStart` | (A) candidate strings | YES (image) | **Medium** | Boot-path subsystem; USB fast-boot variant gated off (E10) |
| E12 | WU-1a (0303) is P330-compatible; data-transfer protocols **PTP and PTP-IP**; remote = live view + trigger; `WMU` app | cameralane.com.au WU-1a listing + Nikon forums + WU-1a download pkg | YES | **High** | A second, network host-command channel; same PTP+vendor op set, no USB |
| E13 | Wi-Fi zoom implemented in P330 firmware: `bMON_Zoom_WiFi`, `fMON_API_GetWiFiZoomTargetPosition` | (A) candidate strings | YES (image) | **Medium** | Confirms Wi-Fi remote zoom, consistent with WU-1a |
| E14 | SoC = MIPS32 ("Crossball" build, entry 0x80010000, flags 0x70001001); marketed **Expeed C2**; sensor 1/1.7" BSI CMOS 12.2 MP; **HCE = separate co-processor ELF @ 0x80B424** | brief §2 (ELF facts) + TechRadar review + firmware build path `/Nikon/Crossball/` | YES | **High (SoC facts) / Medium (Expeed C2 marketing)** | Zoran-family lineage is inference; dual SoC (main MIPS + HCE) = co-location inference |
| E15 | Main PCB assembly = **ZR364282BGCG (14P)**; PMIC **ADP5046**; battery **EN-EL12**; sibling P340 = P4010 | photo-parts.com.ua P330/P340 catalog rows | YES | **Medium** | Repair-parts catalog; no P330 teardown/board photo located |
| E16 | Official update: P330 v1.0→v1.1, **SD-card** (copy `firmware.bin` to card root → Setup→Firmware version→Update). `F-P330-V11W.exe` (74,552,920 B, SHA-256 `9a0e8b…`) → `firmware.bin` (81,264,928 B, `97a727…`). Failure → Nikon service, **no user recovery** | Nikon downloadcenter sw/197 + P330 update PDF + TechRadar | YES | **High** | Recovery on failure is service-only; no user bootloader key |

---

## 3. USB protocol sheet

### 3.1 IDs & capabilities
- **VID = 0x04b0** (Nikon). **PTP mode PID = 0x0227.** Mass-storage mode = a
  *separate PID, not documented in any source I found* (UNKNOWN).
- PTP mode exposes PTP (class 06) object transfer + the **Nikon PTP vendor extension
  (ID 0xa)**, per the real dump (E2).
- Firmware contains a **Video Class (UVC) USB agent** (`VideoClassUsbAgent`) and full
  **isochronous endpoint management** (`UsbDeviceConfigureIsoEndpoint`,
  `UsbCreateEndpointDesc`, `UsbSetEndpointDescriptorsNumber`, `UsbDeviceGetIsoEndpointAvailableDtds`).
  → the P330 *can* present a UVC video interface; **no retail descriptor capture confirms
  one** (INFERENCE, Medium).

### 3.2 Endpoint topology
- **PTP mode — standard PTP topology (INFERENCE from USB-PTP spec; gphoto2 PTP client
  works against it, so confirmed behaviour):** 1 PTP interface, **bulk-in** (data/responses),
  **bulk-out** (commands), **interrupt-in** (events). Bulk max-packet = 512 (HS). PTP
  containers: Command=0x0001, Data=0x0002, Response=0x0003, Event=0x0004 (libgphoto2
  ptp.h `PTP_USB_*`). PTP/IP variant is over **TCP** (default port 554 / 8812) — used by
  the WU-1a (E12).
- **MSC mode — standard (INFERENCE):** 1 bulk-in + 1 bulk-out, 512 max-packet.
- **UVC/video agent — isoch endpoints (INFERENCE, Medium):** firmware isoch mgr present.

### 3.3 PTP operation codes
**Standard (libgphoto2 `ptp.h` `PTP_OC_1_0/1_1_*`):**
Query-only / read (safe, no state change):
`0x1001` GetDeviceInfo · `0x1004` GetStorageIDs · `0x1005` GetStorageInfo ·
`0x1006` GetNumObjects · `0x1007` GetObjectHandles · `0x1008` GetObjectInfo ·
`0x1009` GetObject · `0x100A` GetThumb · `0x1014` GetDevicePropDesc ·
`0x1015` GetDevicePropValue · `0x1017` GetEvent · `0x101B` GetPartialObject.
State-changing (do NOT transmit on a passive capture): `0x1002` OpenSession ·
`0x100B` DeleteObject · `0x100C/0x100D` SendObject* · `0x100E` InitiateCapture ·
`0x100F` FormatStore · `0x1016` SetDevicePropValue · `0x1019/0x101A` Move/CopyObject ·
`0x101C` InitiateOpenCapture.

**Nikon PTP vendor extension (ID 0xa) — `PTP_OC_NIKON_*` (libgphoto2 ptp.h, exact hex):**
QUERY-ONLY (read, no state change — safe to issue during a passive study):
| op | code | op | code |
|---|---|---|---|
| GetVendorPropCodes | **0x90CA** | GetEvent | 0x90C7 |
| GetVendorCodes | **0x9439** | DeviceReady | 0x90C8 |
| GetProfileAllData | 0x9006 | GetVendorStorageIDs | 0x9209 |
| GetPictCtrlData | 0x90CC | GetPicCtrlCapability | 0x90CF |
| GetLargeThumb | 0x90C4 | GetDevicePTPIPInfo | **0x90E0** |
| GetDevicePropEx | 0x9504 | GetPreviewImg | 0x9200 |
STATE-CHANGING (do NOT transmit): AfDrive 0x90C1 · ChangeCameraMode 0x90C2 ·
SetProfileData 0x9009 · SendProfileData 0x9007 · **StartLiveView 0x9201** ·
**GetLiveViewImg 0x9203** (needs 0x9201 first) · **InitiateCaptureRecInMedia 0x9207** ·
StartMovieRecInCard 0x920a · EndMovieRec 0x920b · MfDrive 0x9204 ·
ChangeAfArea 0x9205 · AfDriveCancel 0x9206 · SetPictCtrlData 0x90CD ·
GetVendorCodes-adjacent write 0x9405/0x9419–0x9425 · GetFhdPicture 0x920f.

---

## 4. Board / debug map

### 4.1 Confirmed chip / board identities (E14–E15)
- **SoC (main):** MIPS32 ELF, entry `0x80010000`, flags `0x70001001`; firmware build
  codename **"Crossball"** (build path `/Nikon/Crossball/…`), marketed **Expeed C2**
  (TechRadar). Zoran-family lineage = inference.
- **HCE co-processor:** separate ELF at candidate absolute `0x80B424` (brief §2). The
  **USB stack is HCE-owned** (`HceUsb*`, `HcePtpVendor`) — a dual-SoC architecture.
- **Sensor:** 1/1.7″ BSI CMOS, 12.2 MP.
- **Main PCB assembly:** **ZR364282BGCG (14P)** (P340 = P4010). **PMIC ADP5046.**
  **Battery EN-EL12.** (photo-parts repair catalog — the only P330 board-level source found;
  **no P330 teardown / SoC-marking photo located** → chip placement = UNKNOWN.)

### 4.2 Debug / service surface in the firmware (byte metadata — presence, not retail proof)
| Subsystem | Symbols (addresses from candidate) | What it is | Retail-reachable? |
|---|---|---|---|
| JTAG / ARC monitor | `MonitorSetJtag` @`c0a1564c`, `MonitorArcHoldJtag`/`MonitorArcReleaseJtag`, `MonitorArcTestWithFiles/Resources`, `sg_waitForJtag`/`sg_waitingForJtag`, `CpuSetJtagConfig` @`c00681f8` | SoC JTAG + an ARC (on-chip) test harness | **Unknown** — code exists; "Debug Terminal not supported for COP" suggests retail gating; no pad photo |
| Fast Boot | `HceCheckUSBBoot`, `HceCheckFastBoot`, `HcePreBoot`/`HcePreBootProc`, `HceSensorSupportsFastBoot`, `DirectFastBootResourceWrite/Load/LoadEx`, `g_bIsFastBoot` | Alternate/secondary boot path | **No** — `"HCE USB mode is not implemented!"` (0x2d6e1a) gates the USB fast-boot path |
| Zburn download | `Zburn/Download/{Card,Usb,Uart}/*.c`; `Zburn/Burn/{SdMmc,Nand,Nor}/*.c`; `BurnMain`, `BurnHashManager`, `UsbOnWriteFlash`, `UartOnWriteFlashBurst` | Firmware burn engine: SD-card (public), USB + UART (factory) | Card=**yes** (public update); Usb/Uart=**unknown/gated** |
| UART / debug terminal | `Uart 1`, `Uart 2`, `Os/Uart/{UartFifo,UartCommon}.c`, `Os/Misc/Debug.c`, `Os/Dcu/DcuDebug.c`, `DcuDebugInit` @`c00287e0`, `DebugInit` @`c0061c88`, `Switch Ms Pro to serial mode` | 2 UARTs + debug framework | **No** — "Debug Terminal not supported for COP" |
| Recovery / boot-header | `Recover Area Enabled`, `Restore boot header from recover area`, `ROM BOOT HEADER Sector: %u`, `OneNandGetBootHeader`/`LbaNandGetBootHeader`, hash verify (`Received`/`Calculated`, `Hash verify success!`) | Internal NAND dual/extended/recover boot-header self-heal | Self-heal only; **not a user recovery key** |

> **Interpretation:** the P330 carries a full *service/debug toolchain* (JTAG ARC test,
> Zburn USB/UART download, UART debug terminal, fast-boot) **inside the firmware image**,
> but every retail-facing signal I found is **negative or gated**. Nothing in the public
> record (no teardown, no pad map, no service-manual recovery key, no enabled USB DFU)
> proves these are active on a retail unit. Treat JTAG/UART/Zburn-Usb-Uart as
> **in-firmware, retail-unproven** until a board-level confirmation is obtained.

---

## 5. Safe test checklist (passive only — per brief §5)

**GOAL: establish what the retail P330 exposes over USB without triggering any state
change, burn, or recovery path.**

### 5.1 Passive enumeration (no camera state change)
```bash
# 1. Identify the device & current mode (PTP vs MSC):
lsusb | grep -i nikon
#    expect: 04b0:0227 (PTP mode). Note whether an MSC PID appears too.

# 2. Full descriptor dump — SAFE, read-only:
sudo lsusb -v -d 04b0:0227 | \
  sed -n '/bInterfaceClass/,/bEndpointAddress/p'
#    record: interface class (06 PTP / 08 MSC / 0e UVC), EP addresses, wMaxPacket,
#    bInterval, alternate settings. This is the single most valuable passive artifact.

# 3. Passive USB trace (observe only; gphoto2 in --summary is read-only):
sudo usbmon -D -i <bus> 2>/dev/null &   # or: cat /sys/kernel/debug/usb/usbmon/u1t
gphoto2 -p                                # device-info + storage + property dump, NO capture
gphoto2 --summary                         # full device/property readout, no state change
```
Windows alternative: **USB Device Tree Viewer** (descriptors + endpoints) +
**USBTracer/WinPcap** passive capture, or **Wireshark** with the PTP/IP dissector.

### 5.2 Safe PTP *query-only* ops (read, no state change) — optional, low-risk
Issue only the **query** vendor ops from §3.3 to enumerate the live surface:
`0x9439 GetVendorCodes` (enumerate all vendor ops the P330 supports),
`0x90CA GetVendorPropCodes`, `0x90E0 GetDevicePTPIPInfo`, `0x90C8 DeviceReady`.
These are the ops that *read* capability; they do not start a capture, change mode,
or burn anything. (A passive trace alone is sufficient; issuing these is optional.)

### 5.3 DO **NOT** transmit (state-changing / destructive / recovery)
- `0x9201` StartLiveView, `0x9203` GetLiveViewImg (after StartLiveView),
  `0x9207` InitiateCaptureRecInMedia, `0x90C1` AfDrive, `0x90C2` ChangeCameraMode,
  `0x920a`/`0x920b` Start/EndMovieRec, `0x90CD` SetPictCtrlData, `0x9009` SetProfileData.
- **Never** put `firmware.bin` on the SD card and enter Setup→Firmware version→Update
  (that is the **destructive burn path** — §6; do not run it during passive recon).
- **Do not** attempt to open a UART/JTAG pad on the retail unit without first locating a
  documented pad (none found) — probing unconfirmed pads risks ESD/damage.
- **Do not** issue `0x100F` FormatStore or any `SendObject`/`DeleteObject`.

### 5.4 Instrumentation notes
- A cheap **FTDI/CH341** USB-logic-analyzer capture on the confirmed PTP interface is the
  highest-value passive artifact (gives real endpoints + a live PTP vendor-op exchange).
- For Wi-Fi: `tcpdump -i wlan0 port 554` while the WU-1a streams PTP/IP → records the
  PTP-IP command channel without touching the USB port.

---

## 6. Recovery / update report

### 6.1 Documented update path (E16) — **SD-card**, user-facing
1. `F-P330-V11W.exe` (74,552,920 B, SHA-256 `9a0e8b…`) extracts `firmware.bin`
   (81,264,928 B, SHA-256 `97a727…`) = the official P330 v1.1 image.
2. Copy `firmware.bin` to the **root of the SD card**, insert, then
   **Setup → Firmware version → Update**. The camera burns the image to internal flash
   (Zburn: `SdMmc/Nand/Nor` backend, E7).
3. **On failure: Nikon service only.** No user bootloader, no recovery key, no
   documented "recovery mode" — confirmed by Nikon's own guidance + TechRadar.

### 6.2 Actual recovery guarantees (firmware-side, E8)
- **Internal self-heal only:** triple boot-header (primary / extended / **recover area**)
  on NAND; on boot, if the primary header is corrupt the camera can
  `Restore boot header from recover area` and re-`Reset ROM Boot header`.
- **Integrity = hash/CRC, not signature:** `Received hash` vs `Calculated hash`,
  `Hash verify success!` / `HASH comparison error!` (`BurnHashManager`, `BlockIsBad …
  redundant signature`). No cryptographic signature check observed.
- This is a **boot-header failover**, not a **firmware recovery**: it heals header
  corruption, but a bad full-image burn is **not** recoverable by the user → service /
  manual NAND write.

### 6.3 Remaining unknowns
- Is the Zburn **USB** download transport (E7) active on retail? → gated off per
  `"HCE USB mode is not implemented!"`; **no** public confirmation of a USB DFU/serial
  recovery on the P330.
- Is the **UART** Zburn transport active on retail? → **unknown**; no pad map found.
- Does the recover area ever fail (i.e. is there a "both headers corrupt → dead" state)?
  → **unknown** from public info; the recover-area is itself burn-protected
  (`Protect Recover Boot Header for ugrade!`).

---

## 7. Source list

**Firmware (workspace, candidate image `p330_from_official_updater.bin` /
`p330_unmodified_firmware.bin`, 81,264,928 B):**
- `candidate_strings.txt` (19 MB) — `HcePtpVendor @ c09ac550`, `HceUsbInit @ c09ac560`,
  `fPCM_W_PTP_*` handlers, `Zburn/{Burn,Download}/*` source-path strings,
  `MonitorSetJtag @ c0a1564c`, `sg_waitForJtag`, `OneNandGetBootHeader`/`LbaNandGetBootHeader`,
  `"HCE USB mode is not implemented!"` @`0x2d6e1a`, `"Debug Terminal not supported for COP"`,
  `bMON_Zoom_WiFi`, `UsbVendorCommandThread @ c0a6e2cc`.
- `main_strings.txt` / `hce_strings.txt` — per-ELF splits.

**libgphoto2 (commit 304000703, 2025-10-21):**
- `gphoto2/ptp.h` — `PTP_VENDOR_NIKON=0x0A`; `PTP_OC_NIKON_*` (0x9006…0x9504);
  `PTP_USB_*` container/packet defs; PTP/IP = TCP.
- `gphoto2/library.c` — `{"Nikon:Coolpix P330 (PTP mode)",0x04b0,0x0227,PTP_CAP}`.

**External public:**
- gphoto/libgphoto2 **issue #40** — real P330 PTP dump (ext ID 0xa, "Nikon PTP
  Extensions", no generic/vendor capture; props 0xd280/0xd303/0xd406/0xd407).
- figuiere P330.c (0x04b0/0x0227); chromium `usb.ids` Nikon block; Nikon downloadcenter
  sw/197 + P330 update PDF (v1.0→v1.1, `F-P330-V11W.exe`/`firmware.bin`); cameralane.com.au
  WU-1a listing (P330-compatible, PTP/PTP-IP); Nikon forums WU-1a thread; photo-parts.com.ua
  P330 row (ZR364282BGCG/ADP5046/EN-EL12); TechRadar P330 review (Expeed C2, 1/1.7″ BSI).

**Dates:** firmware = P330 v1.1 (2014 era, ~2013–14). libgphoto2 snapshot 2025-10-21.

---

## 8. Recommendations to the primary investigator

**The 1–2 observations that most efficiently settle "does the retail P330 expose any
HCE/monitor route":**

1. **(Highest value, cheapest) A passive `lsusb -v -d 04b0:0227` descriptor dump + a
   `usbmon` capture of a `gphoto2 -p` session on a physical P330.** This confirms, in one
   artifact, the *real* interface(s), endpoints, and whether a UVC/video or a
   second (MSC) interface is actually presented — settling E5/E6. It is fully passive.

2. **(Settles the debug question) A targeted firmware disassembly of `MonitorSetJtag`
   @`c0a1564c` + `HceCheckUSBBoot` + the `"HCE USB mode is not implemented!"` @`0x2d6e1a`
   guard:** determine whether the JTAG ARC-test entry and the Zburn USB-transport gate are
   *compiled in and reachable at boot* or *stubbed/disabled in retail*. If `HceCheckUSBBoot`
   returns a hard-coded false and `MonitorSetJtag` is an orphaned stub, the retail HCE/monitor
   route is effectively closed and the project should focus on the PTP/PTP-IP host-command
   surface (and SD-card Zburn) instead of hunting debug pads.

If only **one** test is affordable: do **#2** on the candidate image — it converts the
most-uncertain claim (retail JTAG/HCE reachability) from "in-firmware, unknown" to a
concrete enabled/disabled verdict with source-line evidence.

---
*End of Agent 1 report.*
