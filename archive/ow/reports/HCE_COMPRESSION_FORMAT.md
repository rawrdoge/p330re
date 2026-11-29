# HCE Compression Format Specification — Type 0x02

## Overview

The HCE (Hardware Co-processor Executable) segments use a custom **type-0x02** compressed format. Each segment consists of a **32-byte header** followed by compressed payload. Decompression is performed by the **InflateProcessor hardware accelerator** in the **encrypted overlay region** (0x2410000–0x4CB0000, ~40.6 MB) accessed via the overlay API (`IP_Config`, `IP_Execute`, `IP_SubmitJob`). The firmware contains **software memory operations** (memcpy/memmove/memset) but **no software decompression implementation**. The overlay is present in the firmware as a **40.6 MB encrypted blob** and a **19.6 MB raw executable**.

### Critical Corrections from Audit
- **Overlay IS present** in firmware (two components: 19.6 MB raw executable + 40.6 MB encrypted)
- **InflateStreamData.c JALs**: 3 target main ELF data tables; 1 targets encrypted overlay (0x804F093C)
- **0xC00CCDB0**: Computed constant (LUI 0xC00D + ADDIU -12880), NOT hardware register
- **LWR/LWL/SWR**: Standard MIPS32R2 unaligned load/store, NOT COP2 instructions
- **ELF metadata** (p_filesz, p_memsz) authoritative for mapping; header words are format metadata

## Segment Structure

```
+------------------+
| 32-byte Header   |  (8 × uint32 LE)
+------------------+
| Compressed Data  |  (variable, up to ELF p_filesz - 32)
+------------------+
```

## Header Format (32 bytes = 8 × uint32 LE)

```c
struct hce_segment_header {
    uint32_t type;          // 0x00000002 — Segment type identifier
    uint32_t word1;         // Code: 0x0000B014 (45,076)  Data: 0x0000AF68 (44,904)
    uint32_t word2;         // Code: 0x00002100 (8,448)   Data: 0x00002480 (9,344)
    uint32_t word3;         // Code: 0x007805D0 (7,865,808) Data: 0x008C05D4 (9,176,532)
    uint32_t word4;         // Code: 0x00069001 (430,081) Data: 0x0001B004 (110,596)
    uint32_t word5;         // Code: 0x00012840 (75,840)  Data: 0x0000080F (2,063)
    uint32_t word6;         // Code: 0x0000080F (2,063)   Data: 0x0000080F (2,063)
    uint32_t word7;         // Code: 0x0002BBD0 (179,152) Data: 0x0000080F (2,063)
};
```

### Field Analysis

| Word | Code Value | Data Value | Status | Hypothesis |
|------|------------|------------|--------|------------|
| type | 0x02 | 0x02 | **CONFIRMED** | Segment type identifier |
| word1 | 45,076 | 44,904 | **UNRESOLVED** | Block count? Checksum? Dictionary size? |
| word2 | 8,448 | 9,344 | **UNRESOLVED** | Block size? Alignment unit? |
| word3 | 7,865,808 | 9,176,532 | **UNRESOLVED** | Decompressed size? Dictionary offset? |
| word4 | 430,081 | 110,596 | **UNRESOLVED** | Checksum? Flags? Compressed size? |
| word5 | 75,840 | 2,063 | **UNRESOLVED** | Dictionary offset? Flags? |
| word6 | 2,063 | 2,063 | **CONSTANT** | Version? Format flags? (same in both) |
| word7 | 179,152 | 2,063 | **UNRESOLVED** | First block size? Last block offset? |

### Verified Constants

| Field | Value | Evidence |
|-------|-------|----------|
| type | 0x02 | Both segments identical |
| word6 | 0x80F (2,063) | Identical in both segments — likely format version/flags |
| Header size | 32 bytes | Both segments have 32-byte header before payload |

---

## Segment Metadata (from ELF Program Headers)

| Segment | ELF p_filesz | ELF p_memsz | Header Size | Compressed Payload | Compression Ratio |
|---------|-------------|-------------|-------------|-------------------|------------------|
| Code | 0x2715BC (2,561,468) | 0x889400 (8,950,784) | 32 | 0x27159C (2,561,436) | **3.49:1** |
| Data | 0x69BF0 (433,136) | 0xA67AC (681,900) | 32 | 0x69BD0 (433,104) | **1.57:1** |

### ELF vs Header Metadata — Separate Domains

| Domain | Fields | Authority |
|--------|--------|-----------|
| **ELF Program Header** | p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align | **Runtime mapping — authoritative** |
| **Segment Header** | type, word1–word7 | **Compression format metadata** |

**Critical:** ELF `p_memsz` (decompressed size) **does not equal** header `word3`. They are independent metadata fields serving different purposes:
- ELF `p_memsz`: Runtime memory allocation size (authoritative for loader)
- Header `word3`: Compression-format-specific (possibly dictionary size, block count, or algorithm parameter)

---

## Compressed Payload Analysis

### Code Segment (0x27159C bytes compressed)
- **Entropy**: 7.73 bits/byte (high — consistent with compressed data)
- **Block markers**: Single type-0x02 marker at offset 0x2738 (suggests single large block)
- **No standard signatures**: No zlib (78 9C), LZMA (5D 00), LZ4 (04 22 4D 18), gzip (1F 8B)

### Data Segment (0x69BD0 bytes compressed)
- **Entropy**: 7.71 bits/byte
- **Block markers**: 8 type-0x02 markers at ~0x2AD0 (10,960) byte intervals
- **Pattern**: Regular block boundaries suggest multi-block format

### Block Structure (Inferred from Data Segment)

```
Block 0: offset 0x0000 — 0x2AD0
Block 1: offset 0x2AD0 — 0x55A0
Block 2: offset 0x55A0 — 0x8070
Block 3: offset 0x8070 — 0xAB40
Block 4: offset 0xAB40 — 0xD610
Block 5: offset 0xD610 — 0x100E0
Block 6: offset 0x100E0 — 0x12BB0
Block 7: offset 0x12BB0 — 0x15680
(Interval: ~0x2AD0 = 10,960 bytes ≈ 10.7 KB)
```

**Block size hypothesis**: `word2` (8,448/9,344) ≈ block size in bytes? Close to 10,960 but not exact.

---

## Decompression Interface

### Hardware Accelerator: InflateProcessor

**Location**: Overlay region (0xC0C00000+), not in firmware image

**API** (from firmware strings):
```
CreateInflater() → handle
InflateElfStream(elf_ptr, dest) → status
InflateProcessorCreate() → handle
IP_Config(handle, config) → status
IP_Execute(handle, job) → status
IP_SubmitJob(handle, job) → status
InflatingStreamCreate/Decode/GetStatus/Destroy
InflateProcessorDestroy
InflateCguUnits
```

### Decompression Flow (Reconstructed)

```
InflateElfStream(elf_ptr, dest):
  1. Parse HCE ELF header at elf_ptr
  2. For each PT_LOAD segment:
     a. Read 32-byte segment header at p_offset
     b. Verify type == 0x02
     b. Configure InflateProcessor via IP_Config(header, params)
     c. Submit compressed payload (p_offset + 32, p_filesz - 32) via IP_SubmitJob
     c. Trigger decompression via IP_Execute
     d. Poll completion via InflatingStreamGetStatus
     e. Copy decompressed data to dest via inflate_stream_memcpy (→ overlay)
  3. Apply relocations
  4. Jump to entry point (scratchpad)
```

### Software Support Functions (in firmware)

| Function | Purpose | Location |
|----------|---------|----------|
| `inflate_stream_memcpy` | Hardware-assisted memcpy (stores param, calls overlay) | 0x2D0AC8 |
| `inflate_stream_memmove` | **Software** memmove with LWR/LWL/SWR unaligned handling | 0x2D0C0C |
| `inflate_stream_memmove_rev` | Reverse copy for overlap (calls overlay) | 0x2D0D90 |
| `inflate_stream_memset_div` | Software memset with alignment | 0x2D0E00 |

**Key Finding**: The firmware contains **software implementations of memmove/memset** for unaligned memory access (using LWR/LWL/SWR), but **no software decompression algorithm**. All decompression is delegated to the overlay hardware accelerator.

---

## Compression Algorithm — Current Hypotheses

### Hypothesis 1: LZMA-like with Hardware Dictionary
- LZMA strings present in firmware (`DecompressLzma`, `bf_lzma_probs`)
- Hardware accelerator implements LZMA decoder with on-chip dictionary
- `word3` = dictionary size (7.8 MB / 9.1 MB — large but plausible for hardware)

### Hypothesis 2: Custom Block-based LZSS/LZ77
- Regular 10.7 KB blocks in data segment
- Hardware implements sliding window match finder
- `word2` ≈ block size (8.4 KB / 9.3 KB)

### Hypothesis 3: Custom Format with Hardware Huffman
- `Huff` string in firmware (`PathSetHuffmanTables`)
- Hardware implements Huffman decoder with on-chip tables
- `word1`/`word4` = Huffman table offsets/sizes

### Evidence Against Pure Software Decompression
1. **No bitstream reader** found in firmware (no `getbits`, `readbits` loops)
2. **No Huffman table initialization** code
3. **No LZMA state machine** (no `prob` array updates)
4. **All decompression paths lead to overlay JALs** (0xCB7F8, 0xCB574)
4. **InflateProcessor API** (`IP_Config`, `IP_Execute`, `IP_SubmitJob`) implies hardware job submission

---

## Unresolved Fields — Explicit Documentation

| Field | Code | Data | Status | Required For |
|-------|------|------|--------|--------------|
| word1 | 45,076 | 44,904 | **UNRESOLVED** | Decompressor config |
| word2 | 8,448 | 9,344 | **UNRESOLVED** | Block/algorithm params |
| word3 | 7,865,808 | 9,176,532 | **UNRESOLVED** | Dictionary/size params |
| word4 | 430,081 | 110,596 | **UNRESOLVED** | Checksum/flags |
| word5 | 75,840 | 2,063 | **UNRESOLVED** | Dictionary offset |
| word6 | 2,063 | 2,063 | **CONSTANT** | Version/flags |
| word7 | 179,152 | 2,063 | **UNRESOLVED** | Block boundary info |

---

## Reproduction Commands

```bash
# Extract segments with headers
python3 ow/tools/hce_extract.py p330_from_official_updater.bin ow/extracted

# Verify header parsing
python3 -c "
import struct
with open('ow/extracted/hce_code.bin', 'rb') as f:
    hdr = f.read(32)
    words = struct.unpack('<8I', hdr)
    for i, w in enumerate(words):
        print(f'word{i}: 0x{w:08x} ({w:,})')
"

# Verify compression ratios
python3 -c "
import struct
with open('p330_from_official_updater.bin', 'rb') as f:
    f.seek(0x80B498)
    hdr = f.read(32)
    words = struct.unpack('<8I', hdr)
    print('Code header:', [f'0x{w:08x}' for w in words])
    f.seek(0xA7CA54)
    hdr = f.read(32)
    words = struct.unpack('<8I', hdr)
    print('Data header:', [f'0x{w:08x}' for w in words])
"
```

---

## Evidence Classification

| Claim | Classification | Evidence |
|-------|----------------|----------|
| Header = 32 bytes (8×uint32 LE) | **VERIFIED** | Direct parsing |
| type = 0x02 | **VERIFIED** | Both segments |
| word6 = 0x80F constant | **VERIFIED** | Both segments identical |
| ELF metadata authoritative for mapping | **VERIFIED** | ELF parsing |
| Header words ≠ ELF metadata | **VERIFIED** | Numerical comparison |
| Hardware decompression required | **STRONGLY INFERRED** | Overlay JALs, no software impl |
| **Overlay present in firmware** | **VERIFIED** | 19.6 MB executable + 40.6 MB encrypted |
| **JAL 0x804F093C → encrypted overlay** | **VERIFIED** | MIPS J-format calc, entropy 7.81 |
| **JAL 0x800CBxxx → main ELF data tables** | **VERIFIED** | Low entropy (1.7–1.9) |
| **0xC00CCDB0 = computed constant** | **VERIFIED** | LUI 0xC00D + ADDIU -12880 |
| **LWR/LWL/SWR = standard MIPS** | **VERIFIED** | Disassembly |
| word6 = format version/flags | **HYPOTHESIS** | Constant across segments |
| word3 = dictionary size | **HYPOTHESIS** | Large values, LZMA strings |
| Block size = word2 | **HYPOTHESIS** | ~10.7 KB blocks vs 8.4/9.3 KB |

---

## Blockers for Full Format Recovery

1. **InflateProcessor implementation** in overlay (0xC0C00000+) — not in firmware
2. **InflateElfStream** implementation — parses headers, configures hardware
3. **IP_Config/IP_Execute** register interface — hardware register map
4. **InflatingStream** state machine — decompression state tracking

**Without overlay access, header words 1-5, 7 remain UNRESOLVED.**

---

*This specification will be updated when overlay code becomes available.*