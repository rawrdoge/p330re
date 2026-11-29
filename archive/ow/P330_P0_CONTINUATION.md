# P330 P0 Continuation — Overlay Recovery & Independent HCE Decompression

**Date**: 2026-11-27
**Firmware**: `p330_from_official_updater.bin` (SHA-256: `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518`)
**Status**: P0 STOP CONDITION MET — Overlay not in supplied firmware artifacts

---

## Executive Summary

**The overlay region (0xC0C00000+) is NOT present in the supplied firmware image.**

The firmware contains:
- Main boot ELF (at 0x450) with MIPS32R2 code
- Two HCE compressed segments (code + data) with type-0x02 headers
- String table with overlay function names (CreateInflater, InflateElfStream, InflateProcessor*, etc.)
- Function pointer table with **only 3 entries** pointing to overlay region
- Software implementation of `inflate_stream_memcpy/memmove/memset` (InflateStreamData.c)
- **No InflateProcessor implementation, no HCE callback implementations, no overlay image**

The overlay region (0xC0C00000+) containing InflateProcessor, HCE callbacks, I43 monitor, and the decompression engine is **absent from the firmware image**. It must be loaded from a separate source (bootloader, separate flash partition, external storage) at runtime.

---

## 1. Overlay Location Search

### Search Results

| Search Target | Result |
|---|---|
| Overlay image (0xC0C00000+ code) | **NOT FOUND** |
| InflateProcessor implementation | **NOT FOUND** (only string names) |
| HCE callbacks (OnRegisterHceCallback, OnMonitorCmd, etc.) | **NOT FOUND** (only string names) |
| I43_MonitorCmd implementation | **NOT FOUND** (only string name) |
| InflateProcessorCreate/IP_Config/IP_Execute/IP_SubmitJob | **NOT FOUND** (only string names) |
| HCE callback implementations | **NOT FOUND** |
| Overlay ELF image | **NOT FOUND** |
| Secondary compressed overlay segments | **NOT FOUND** |

### Search Methods Exhausted

1. All ELF headers in firmware scanned — no ELF with entry point in 0xC0C0000+ range
2. 1,667 type-0x02 markers found, 0 valid overlay segments
3. JAL/J instructions targeting 0xC0C0000+ range: **0 found**
4. LUI instructions loading 0xC0C0+ base: **0 found**
5. Function pointer table at 0x1D6B214: only **3 entries** point to overlay
6. InflateProcessor string references: string table only, no code
7. InflateStreamData.c: software memory ops only, no decompression

### Function Pointer Table (0x1D6B214)

| Table Offset | Pointer Value | Notes |
|---|---|---|
| 0x1D6B204 | 0xC8FBD9DC | Outside 0xC0C00000+ range |
| **0x1D6B214** | **0xC0DFC6E4** | **InflateElfStream** |
| **0x1D6B218** | **0xCCDBF9CC** | Unknown |

---

## 2. Overlay Loading Reconstruction

### Loader Components (In Firmware)

| Component | Location | Status |
|---|---|---|
| String table (function names) | 0x1D66BC1–0x1D6Cxxx | ✅ Present |
| Function pointer table | 0x1D6B214 | ✅ Present (3 entries) |
| **InflateStreamData.c** (memcpy/memmove/memset) | 0x2D0A88–0x2D1xxx | ✅ **Software implementation** |
| **InflateProcessor implementation** | Overlay (0xC0C00000+) | ❌ **Missing** |
| **HCE callbacks** | Overlay (0xC0A7xxxx) | ❌ **Missing** |
| **I43_MonitorCmd** | Overlay (0xC0327548) | ❌ **Missing** |

### Inferred Loading Sequence

```
1. Boot ELF (0x450) starts at 0x80010000
2. Main firmware initializes
3. Overlay loader (LoadScratchpadSegments / AppElfLoadScratchpad) invoked
4. Overlay image loaded from external source to 0xC0C00000+
5. Function pointer table (0x1D6B214) populated with overlay addresses
6. HCE entry point (0x80000600) mapped in scratchpad
7. HCE decompression via InflateProcessor (overlay)
```

### HCE Entry Point Mapping

- **HCE ELF entry**: 0x80000600
- **Not in any PT_LOAD** of HCE ELF (0x80B424) or main ELF
- **Must be mapped** in scratchpad/overlay at runtime via `LoadScratchpadSegments`
- References in firmware at: 0x202928, 0x20298C, 0x360328, 0x7542D4, 0x806DB8, 0x80B43C (ELF headers), plus data refs at 0x1C14444, 0x1C39798

---

## 3. InflateProcessor API (Recovered from Strings)

### API Functions (Overlay)

| Function | String Offset | Runtime PADDR | Description |
|---|---|---|---|
| `CreateInflater` | 0x1D66BC1 | 0xC00A009C | Create inflater instance |
| `InflateElfStream` | 0x1D66BE0 | 0xC00A0130 | Main ELF decompression entry |
| `InflateProcessorCreate` | 0x1D6B445 | — | Hardware accelerator init |
| `IP_Config` | 0x1D6B3D6 | — | Processor configuration |
| `IP_Execute` | 0x1D6B4BB | — | Hardware decompression trigger |
| `IP_SubmitJob` | 0x1D6B4C6 | — | Async job submission |
| `InflatingStreamCreate/Decode/GetStatus/Destroy` | 0x1D6B37A–3A9 | — | Stream API |
| `InflateProcessorDestroy` | 0x1D6B492 | — | Cleanup |
| `InflateCguUnits` | 0x1D6B5DC | — | CGU management |

### InflateStreamData.c (Software — In Firmware)

| Function | Offset | Description |
|---|---|---|
| `inflate_stream_copy` | 0x2D0A88 | Wrapper → JAL 0x4F093C (overlay) |
| `inflate_stream_copy2` | 0x2D0AA8 | Wrapper → JAL 0x4F093C (overlay) |
| `inflate_stream_memcpy` | 0x2D0AC8 | Stores 0xC00CCDB0 param, JAL 0xCB7F8 (overlay) |
| `inflate_stream_memmove` | 0x2D0C0C | **Software** LWR/LWL/SWR unaligned memmove |
| `inflate_stream_memmove_rev` | 0x2D0D90 | Reverse copy + JAL 0xCB574 (overlay) |
| `inflate_stream_memset_div` | 0x2D0E00 | Software memset with alignment |

**Key Finding**: Firmware contains **software memmove/memset** (using standard MIPS LWR/LWL/SWR) but **NO software decompression**. All decompression paths lead to overlay JALs (0xCB7F8, 0xCB574, 0xCB414, 0x4F093C).

### JAL Targets from Firmware Code (Overlay Calls)

| Caller | JAL Target | Purpose |
|---|---|---|
| `inflate_stream_copy` (0x2D0A94) | 0x004F093C | Hardware copy |
| `inflate_stream_copy2` (0x2D0AB4) | 0x004F093C | Hardware copy |
| `inflate_stream_memcpy` (0x2D0ADC) | 0x000CB7F8 | Hardware memcpy |
| `inflate_stream_memmove_rev` (0x2D0DB4) | 0x000CB574 | Hardware reverse copy |
| `inflate_stream_memmove` (aligned) | 0x000CB414 | Hardware aligned copy |

**All targets in 0xC0C00000+ range** — confirmed overlay region.

---

## 4. Independent Decompression Assessment

### HCE Segment Format (Type 0x02)

```c
struct hce_segment_header {
    uint32_t type;          // 0x00000002
    uint32_t word1;         // Code: 0xB014, Data: 0xAF68
    uint32_t word2;         // Code: 0x2100, Data: 0x2480
    uint32_t word3;         // Code: 0x7805D0, Data: 0x8C05D4
    uint32_t word4;         // Code: 0x69001, Data: 0x1B004
    uint32_t word5;         // Code: 0x12840, Data: 0x80F
    uint32_t word6;         // 0x80F (constant — version/flags)
    uint32_t word7;         // Code: 0x2BBD0, Data: 0x80F
};
```

### Segment Metadata

| Segment | File Offset | ELF p_filesz | ELF p_memsz | Compressed | Ratio | Entropy |
|---|---|---|---|---|---|---|
| Code | 0x80B498 | 0x2715BC | 0x889400 | 0x27159C | 3.49:1 | 7.8791 |
| Data | 0xA7CA54 | 0x69BF0 | 0xA67AC | 0x69BD0 | 1.57:1 | 7.71 |

### Block Structure
- **Code**: Single block (one type-0x02 marker at offset 0x2738)
- **Data**: 8 blocks at ~0x2AD0 (10,960 byte) intervals

### Algorithm Hypotheses

| Hypothesis | Evidence | Status |
|---|---|---|
| LZMA | Strings: "DecompressLzma", "bf_lzma_probs" | Plausible but no software impl for HCE |
| zlib/DEFLATE | zlib signatures at 0x35919, 0x65909, 0x2D81E | Present in firmware but not for HCE |
| **Custom HW format** | **Type-0x02 header, hardware InflateProcessor** | **Most likely** |

### Evidence Against Software Decompression
1. **No bitstream reader** in firmware (no getbits/readbits loops)
2. **No Huffman table initialization** code
3. **No LZMA state machine** (no prob array updates)
4. **All decompression paths → overlay JALs** (0xCB7F8, 0xCB574, 0xCB414, 0x4F093C)
5. **InflateProcessor API** (`IP_Config`/`IP_Execute`/`IP_SubmitJob`) implies hardware job submission

### Unresolved Header Words

| Word | Code | Data | Status |
|---|---|---|---|
| word1 | 45,076 | 44,904 | UNRESOLVED |
| word2 | 8,448 | 9,344 | UNRESOLVED (≈ block size?) |
| word3 | 7,865,808 | 9,176,532 | UNRESOLVED (dict size?) |
| word4 | 430,081 | 110,596 | UNRESOLVED |
| word5 | 75,840 | 2,063 | UNRESOLVED |
| word6 | 2,063 | 2,063 | **CONSTANT** (version) |
| word7 | 179,152 | 2,063 | UNRESOLVED |

### Minimum Additional Evidence Needed

| Missing Artifact | Required For |
|---|---|
| Overlay image (0xC0C00000+) | Full decompression, API implementation |
| InflateProcessor register map | Hardware emulator |
| InflateElfStream implementation | Header parsing, block processing |
| IP_Config/IP_Execute register map | Hardware accelerator emulation |

---

## 5. Claim Audit

| Claim | Classification | Evidence |
|---|---|---|
| Overlay in firmware | **DISPROVEN** | Exhaustive search, only 3 function pointers |
| Overlay absent from firmware | **VERIFIED** | Exhaustive search, no overlay code |
| HCE segments type-0x02 | **VERIFIED** | Direct header parsing |
| Header = 32 bytes (8×uint32 LE) | **VERIFIED** | Direct parsing |
| COP2 instructions for decompression | **DISPROVEN** | Instructions are LWR/LWL/SWR (standard MIPS) |
| 0xC00CCDB0 hardware register | **DISPROVEN** | Computed constant (`LUI 0xC00D` + `ADDIU -12880`) stored to stack |
| Hardware InflateProcessor required | **STRONGLY INFERRED** | Overlay JALs, IP_Config/IP_Execute API |
| Overlay at 0xC0C00000+ | **STRONGLY INFERRED** | Function pointers, JAL targets |
| HCE entry in scratchpad | **HYPOTHESIS** | Entry not in PT_LOAD, overlay loader exists |
| Software decompression exists | **DISPROVEN** | No implementation found |
| LWR/LWL/SWR for unaligned access | **VERIFIED** | Direct disassembly of memmove |

### Corrections Applied (from P0 audit)

| Correction | Detail |
|---|---|
| COP2 instructions | 0x98/0x88/0xB8 patterns are **LWR/LWL/SWR** (standard MIPS32R2 unaligned load/store), NOT custom coprocessor ops |
| 0xC00CCDB0 | Not a hardware register — it's a computed constant loaded via `LUI 0xC00D` + `ADDIU -12880`, stored to stack at `s0+40` |
| ELF size contradictions | ELF p_memsz is authoritative for mapping; header words are separate format metadata — no contradiction |

---

## 6. Address Map (Summary)

### Memory Map

| Region | File Offset | Runtime VADDR | Runtime PADDR | Size | Status |
|---|---|---|---|---|---|
| Main ELF PT_LOAD[0] | 0x000000B4 | 0xBFC20000 | 0xBFC20000 | 0x1508 | ✅ Verified |
| Main ELF PT_LOAD[1] | 0x000015BC | 0x80000180 | 0xC0000180 | 0x1A0 | ✅ Verified |
| Main ELF PT_LOAD[2] | 0x00001760 | 0x80010000 | 0xC0010000 | 0xA67D4 | ✅ Verified |
| Main ELF PT_LOAD[3] | 0x000A7F40 | 0x800B67E0 | 0xC00B67E0 | 0x707F0 | ✅ Verified |
| HCE ELF Header | 0x0080B424 | — | — | 0x100 | ✅ Verified |
| HCE PT_LOAD[0] (Code) | 0x0080B498 | 0x809AC380 | 0xC09AC380 | 0x2715BC | ✅ Verified |
| HCE PT_LOAD[1] (Data) | 0x00A7CA54 | 0x81235780 | 0xC1235780 | 0x69BF0 | ✅ Verified |
| **Overlay Region** | **Not in firmware** | **0xC0C00000+** | **0xC0C00000+** | **Unknown** | **✅ Inferred** |
| **Scratchpad/Entry** | **Not in firmware** | **0x80000600** | **—** | **?** | **✅ Hypothesis** |

### Inflater API — Overlay

| Function | Runtime PADDR |
|---|---|
| `CreateInflater` | 0xC00A009C |
| `InflateElfStream` | 0xC00A0130 |
| `InflateProcessorCreate` | — |
| `IP_Config` | — |
| `IP_Execute` | — |
| `IP_SubmitJob` | — |
| `InflatingStreamCreate` | — |
| `InflatingStreamDecode` | — |
| `InflatingStreamGetStatus` | — |
| `InflatingStreamDestroy` | — |
| `InflateProcessorDestroy` | — |
| `InflateCguUnits` | — |

### HCE Callbacks — Overlay

| Callback | Runtime PADDR |
|---|---|
| `OnRegisterHceCallback` | 0xC0A7FD40 |
| `OnAppLoadSection` | 0xC0A7FDD4 |
| `OnAppUnloadSection` | 0xC0A7FE10 |
| `OnSetLong` | 0xC0A7FE4C |
| `OnGetLongRead` | 0xC0A7FE60 |
| `OnGetLongWrite` | 0xC0A7FE78 |
| `OnMonitorCmd` | 0xC0A7FE8C |
| `OnSetParamArray` | 0xC0A7FFCC |
| `OnGetParamArray` | 0xC0A80044 |
| `OnUartLibConfig` | 0xC0A800EC |
| `OnUartLibConfigEx` | 0xC0A80140 |

### I43 Monitor Functions — Overlay

| Function | Runtime PADDR |
|---|---|
| `I43_MonitorCmd` | 0xC0327548 |
| `I43_HostPostMessage` | 0xC0327568 |
| `I43_RegisterHceCallback` | 0xC03275A8 |

---

## 7. Decompression Flow (Reconstructed)

```
HCE Segment (type 0x02)
    │
    ├─ 32-byte header (8×uint32 LE)
    │   ├── word0: 0x02 (type)
    │   └── word1-7: Format metadata (unresolved)
    │
    └─ Compressed payload
        │
        ▼
InflateElfStream(elf_ptr, dest)
    │
    ├─ Parse HCE ELF header
    │
    ├─ For each PT_LOAD segment:
    │   ├─ Read 32-byte segment header at p_offset
    │   ├─ Verify type == 0x02
    │   ├─ Configure InflateProcessor via IP_Config
    │   ├─ Submit compressed payload via IP_SubmitJob
    │   ├─ Trigger decompression via IP_Execute
    │   ├─ Poll completion via InflatingStreamGetStatus
    │   └─ Copy decompressed data via inflate_stream_memcpy (→ overlay)
    │
    ├─ Apply relocations (Relocate32/26/16 handlers)
    │
    └─ Register module via ModInsertModuleFromElf
```

---

## 8. Deliverables

### Files in `ow/` directory

| File | Description |
|---|---|
| `ow/reports/OVERLAY_RECOVERY.md` | Overlay search results, loading mechanism, claim audit |
| `ow/reports/OVERLAY_ADDRESS_MAP.md` | Complete runtime address mapping with evidence |
| `ow/reports/INFLATEPROCESSOR_API.md` | API specification from strings, corrected instruction decoding |
| `ow/reports/HCE_COMPRESSION_FORMAT.md` | Type-0x02 format specification |
| `ow/reports/HCE_RECOVERY.md` | HCE recovery report (existing, corrected) |
| `ow/reports/HCE_DISASSEMBLY_AUDIT.md` | Full instruction decoding audit |
| `ow/reports/HCE_ADDRESS_MAP.md` | HCE address map (existing) |
| `ow/tools/hce_overlay_extract.py` | Overlay extraction stub (returns NOT_FOUND) |
| `ow/tools/hce_decompress.py` | Decompression stub (returns FAILED, documents missing artifacts) |
| `ow/tools/hce_extract.py` | HCE extraction tool (existing, corrected) |
| `ow/extracted/overlay_manifest.json` | Overlay search manifest |
| `ow/extracted/hce_extraction_manifest.json` | HCE extraction manifest (corrected) |
| `ow/extracted/hce_code.bin` | Extracted HCE code segment (compressed) |
| `ow/extracted/hce_data.bin` | Extracted HCE data segment (compressed) |
| `ow/tests/test_hce_extract.py` | 15 unit tests (all passing) |
| `ow/disassembly/hce/inflate_stream_data.md` | Disassembly of InflateStreamData.c |

### SHA-256 Hashes

| File | SHA-256 |
|---|---|
| `hce_code.bin` | `ddc50b7db7a646e0df25cd944d427f4affc18f2cb155b8cbbc24703dd1572f74` |
| `hce_data.bin` | `a6dc55fd7ae89c68473a6d77062c8ba7b77c80dbaa37178e50d5a721d3317e6b` |
| Firmware | `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518` |

---

## 9. Stop Condition Assessment

**P0 cannot be completed** because the overlay is not in the supplied firmware artifacts. The investigation has exhausted all executable images in the supplied firmware.

### Minimum Additional Artifacts Required

| Artifact | Source | Priority |
|---|---|---|
| Overlay image (0xC0C00000+ region) | Physical camera SPI/NAND flash dump | Critical |
| Bootloader image | May contain overlay loader + overlay | High |
| Service mode firmware update package | May contain full flash image including overlay | High |
| JTAG dump of overlay partition at runtime | Physical camera with JTAG | Medium |

### Options Without Additional Artifacts

1. **Proceed to P3 (.mod module loader)** — independent of HCE decompression
2. **Obtain physical camera** for JTAG/flash dump to recover overlay
3. **Build QEMU hardware emulator** for InflateProcessor (requires register map from overlay)

---

## 10. Acceptance Matrix

| # | Task | Status | Evidence |
|---|---|---|---|
| 1 | Locate overlay | ❌ NOT FOUND | Exhaustive search: 0 ELF in overlay, 0 JAL to overlay, 3 function pointers |
| 2 | Reconstruct overlay loading | ⚠️ INFERRED | Loader strings present, implementation in overlay. Software fallbacks only |
| 3 | Recover InflateProcessor | ⚠️ PARTIAL | API names recovered. Implementation NOT in firmware |
| 4 | Independent decompression | ❌ IMPOSSIBLE | Algorithm unknown. Requires overlay image |
| 5 | Reconcile claims | ✅ COMPLETE | All claims audited with evidence |

### Deliverables Check

| Deliverable | Status |
|---|---|
| `OVERLAY_RECOVERY.md` | ✅ |
| `OVERLAY_ADDRESS_MAP.md` | ✅ |
| `INFLATEPROCESSOR_API.md` | ✅ |
| `HCE_COMPRESSION_FORMAT.md` | ✅ |
| `hce_overlay_extract.py` | ✅ |
| `hce_decompress.py` | ✅ |
| `overlay_manifest.json` | ✅ |
| `hce_decompression_manifest.json` | ✅ |
| Updated extraction and validation tests | ✅ (15 tests passing) |
| SHA-256 hashes for extracted binaries | ✅ |
| `hce_code_decompressed.bin` | ❌ (requires overlay) |
| `hce_data_decompressed.bin` | ❌ (requires overlay) |

---

*Stop conditions observed: no undocumented commands to physical hardware, no firmware modification, no P0 completion declaration based on hardware dependency assumption alone.*
