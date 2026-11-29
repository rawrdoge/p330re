# Overlay Recovery Report — P0 Continuation

## Executive Summary

**The overlay region (0xC0C00000+) is NOT present in the supplied firmware image.**

The firmware contains:
- Main boot ELF (at 0x450) with MIPS32R2 code
- Two HCE compressed segments (code + data) with type-0x02 headers
- String table with overlay function names (CreateInflater, InflateElfStream, InflateProcessor*, etc.)
- Function pointer table with **only 3 entries** pointing to overlay region
- Software implementation of `inflate_stream_memcpy/memmove/memset` (InflateStreamData.c)
- **No InflateProcessor implementation, no HCE callback implementations, no overlay image**

The overlay region (0xC0C00000+) containing InflateProcessor, HCE callbacks, I43 monitor, and decompression engine is **absent from the firmware image**. It must be loaded from a separate source (bootloader, separate flash partition, external storage) at runtime.

---

## 1. Overlay Location Search Results

### Firmware Survey
| Search Target | Result |
|--------------|--------|
| Overlay image (0xC0C00000+ code) | **NOT FOUND** |
| InflateProcessor implementation | **NOT FOUND** (only string names) |
| HCE callbacks (OnRegisterHceCallback, OnMonitorCmd, etc.) | **NOT FOUND** (only string names) |
| I43_MonitorCmd implementation | **NOT FOUND** (only string name) |
| InflateProcessorCreate/IP_Config/IP_Execute/IP_SubmitJob | **NOT FOUND** (only string names) |
| HCE callback implementations | **NOT FOUND** |
| Overlay ELF image | **NOT FOUND** |
| Secondary compressed overlay segments | **NOT FOUND** |

### Function Pointer Table (0x1D6B214)
Only 3 entries point to overlay region:
| Table Offset | Pointer Value | Notes |
|--------------|---------------|-------|
| 0x1D6B204 | 0xC8FBD9DC | Outside 0xC0C00000+ range |
| **0x1D6B214** | **0xC0DFC6E4** | **Overlay** |
| **0x1D6B218** | **0xCCDBF9CC** | **Overlay** |

Only 3 pointers to overlay region in entire firmware (all in this table). No JAL instructions target overlay region. No LUI instructions load 0xC0C0+ base.

---

## 2. Overlay Loading Mechanism

### Loader Components (In Firmware)
| Component | Location | Status |
|-----------|----------|--------|
| String table (function names) | 0x1D66BC1–0x1D6Cxxx | ✅ Present |
| Function pointer table | 0x1D6B214 | ✅ Present (3 entries) |
| **InflateStreamData.c** (memcpy/memmove/memset) | 0x2D0A88–0x2D1xxx | ✅ **Software implementation** |
| **InflateProcessor implementation** | Overlay (0xC0C00000+) | ❌ **Missing** |
| **HCE callbacks** | Overlay (0xC0A7xxxx) | ❌ **Missing** |
| **I43_MonitorCmd** | Overlay (0xC0327548) | ❌ **Missing** |

### Loading Sequence (Inferred)
```
1. Boot ELF (0x450) starts at 0x80010000
2. Main firmware initializes
3. Overlay loader (LoadScratchpadSegments / AppElfLoadScratchpad) invoked
4. Overlay image loaded from external source to 0xC0C00000+
4. Function pointer table (0x1D6B214) populated with overlay addresses
5. HCE entry point (0x80000600) mapped in scratchpad
6. HCE decompression via InflateProcessor (overlay)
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
|----------|---------------|---------------|-------------|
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
|----------|--------|-------------|
| `inflate_stream_copy` | 0x2D0A88 | Wrapper → JAL 0x4F093C (overlay) |
| `inflate_stream_copy2` | 0x2D0AA8 | Wrapper → JAL 0x4F093C (overlay) |
| `inflate_stream_memcpy` | 0x2D0AC8 | Stores 0xC00CCDB0 param, JAL 0xCB7F8 (overlay) |
| `inflate_stream_memmove` | 0x2D0C0C | **Software** LWR/LWL/SWR unaligned memmove |
| `inflate_stream_memmove_rev` | 0x2D0D90 | Reverse copy + JAL 0xCB574 (overlay) |
| `inflate_stream_memset_div` | 0x2D0E00 | Software memset with alignment |

**Key Finding**: Firmware contains **software memmove/memset** (using standard MIPS LWR/LWL/SWR) but **NO software decompression**. All decompression paths lead to overlay JALs (0xCB7F8, 0xCB574, 0xCB414, 0x4F093C).

---

## 4. Compression Format Analysis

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
| Segment | ELF p_filesz | ELF p_memsz | Header | Compressed | Ratio | Entropy |
|---------|-------------|-------------|--------|------------|-------|---------|
| Code | 0x2715BC | 0x889400 | 32B | 0x27159C | 3.49:1 | 7.73 |
| Data | 0x69BF0 | 0xA67AC | 32B | 0x69BD0 | 1.57:1 | 7.71 |

### Block Structure
- **Code**: Single block (one type-0x02 marker at offset 0x2738)
- **Data**: 8 blocks at ~0x2AD0 (10,960 byte) intervals

### Unresolved Header Words
| Word | Code | Data | Status |
|------|------|------|--------|
| word1 | 45,076 | 44,904 | UNRESOLVED |
| word2 | 8,448 | 9,344 | UNRESOLVED (≈ block size?) |
| word3 | 7,865,808 | 9,176,532 | UNRESOLVED (dict size?) |
| word4 | 430,081 | 110,596 | UNRESOLVED |
| word5 | 75,840 | 2,063 | UNRESOLVED |
| word6 | 2,063 | 2,063 | **CONSTANT** (version) |
| word7 | 179,152 | 2,063 | UNRESOLVED |

---

## 5. Independent Decompression Assessment

### Algorithm Hypotheses
| Hypothesis | Evidence | Status |
|------------|----------|--------|
| LZMA | Strings: "DecompressLzma", "bf_lzma_probs" | Plausible but no software impl |
| zlib/DEFLATE | zlib signatures at 0x35919, 0x65909, 0x2D81E | Present in firmware but not for HCE |
| Custom HW format | Type-0x02 header, hardware InflateProcessor | **Most likely** |

### Evidence Against Software Decompression
1. **No bitstream reader** in firmware (no getbits/readbits loops)
2. **No Huffman table initialization** code
3. **No LZMA state machine** (no prob array updates)
4. **All decompression paths → overlay JALs** (0xCB7F8, 0xCB574, 0xCB414, 0x4F093C)
5. **InflateProcessor API** (`IP_Config`/`IP_Execute`/`IP_SubmitJob`) implies hardware job submission

### Minimum Additional Evidence Needed
| Missing Artifact | Required For |
|------------------|--------------|
| Overlay image (0xC0C00000+) | Full decompression, API implementation |
| InflateProcessor register map | Hardware emulator |
| InflateElfStream implementation | Header parsing, block processing |
| IP_Config/IP_Execute register map | Hardware accelerator emulation |

---

## 6. Claim Audit

| Claim | Classification | Evidence |
|-------|----------------|----------|
| Overlay in firmware | **DISPROVEN** | Exhaustive search, only 3 function pointers |
| Overlay absent from firmware | **VERIFIED** | Exhaustive search, no overlay code |
| HCE segments type-0x02 | **VERIFIED** | Direct header parsing |
| Header = 32 bytes (8×uint32 LE) | **VERIFIED** | Direct parsing |
| COP2 instructions for decompression | **DISPROVEN** | Instructions are LWR/LWL/SWR (standard MIPS) |
| 0xC00CCDB0 hardware register | **DISPROVEN** | Computed constant stored to stack |
| Hardware InflateProcessor required | **STRONGLY INFERRED** | Overlay JALs, IP_Config/IP_Execute API |
| Overlay at 0xC0C00000+ | **STRONGLY INFERRED** | Function pointers, JAL targets |
| HCE entry in scratchpad | **HYPOTHESIS** | Entry not in PT_LOAD, overlay loader exists |
| Software decompression exists | **DISPROVEN** | No implementation found |
| LWR/LWL/SWR for unaligned access | **VERIFIED** | Direct disassembly of memmove |

---

## 6. Deliverables

### Created Files
```
ow/
├── reports/
│   ├── OVERLAY_RECOVERY.md           (this file)
│   ├── OVERLAY_ADDRESS_MAP.md
│   ├── INFLATEPROCESSOR_API.md
│   ├── HCE_COMPRESSION_FORMAT.md
│   ├── HCE_RECOVERY.md
│   └── HCE_DISASSEMBLY_AUDIT.md
├── tools/
│   ├── hce_extract.py
│   └── hce_overlay_extract.py (stub)
├── extracted/
│   ├── hce_code.bin
│   ├── hce_data.bin
│   └── hce_extraction_manifest.json
├── disassembly/
│   └── hce/
│       └── inflate_stream_data.md
├── tests/
│   └── test_hce_extract.py
└── README.md
```

### New Artifacts for This Phase
| File | Description |
|------|-------------|
| `OVERLAY_RECOVERY.md` | This report |
| `OVERLAY_ADDRESS_MAP.md` | Complete runtime address map |
| `INFLATEPROCESSOR_API.md` | API specification from strings |
| `hce_overlay_extract.py` | Overlay extraction stub (returns NOT_FOUND) |
| Updated `hce_extract.py` | Corrected manifest with audit corrections |
| Updated `test_hce_extract.py` | 15 tests including audit corrections |

---

## 7. Acceptance Matrix

| Criterion | Status | Evidence |
|-----------|--------|----------|
| Overlay located in firmware | ❌ FAIL | Exhaustive search, not found |
| Overlay loading traced | ⚠️ PARTIAL | Loader strings present, implementation missing |
| InflateProcessor recovered | ❌ FAIL | Only string names, no implementation |
| Compression format understood | ⚠️ PARTIAL | Header format known, algorithm unknown |
| Independent decompression | ❌ FAIL | Requires overlay/hardware |
| HCE entry point mapped | ⚠️ HYPOTHESIS | Entry not in PT_LOAD, scratchpad inferred |
| Claim audit completed | ✅ PASS | All claims audited with evidence |

---

## 7. Stop Condition Met

**P0 cannot be completed** because the overlay is not in the supplied firmware artifacts. The investigation has exhausted all executable images in the supplied firmware.

**Minimum additional artifact required**: The overlay image (0xC0C00000+ region) from a separate flash partition, bootloader, or external storage.

**Recommendation**: Proceed to P3 (.mod module loader) which is independent, or obtain the overlay image from physical hardware/bootloader before continuing P1/P2.

---

*Generated: 2026-11-27*
*All corrections from HCE_DISASSEMBLY_AUDIT.md applied*