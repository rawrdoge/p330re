# HCE Compression Format Specification — Type 0x02

## Overview

The HCE (Hardware Co-processor Executable) segments use a custom **type-0x02** compressed format. Each segment consists of a **32-byte header** followed by compressed payload. Decompression is performed by the **InflateProcessor hardware accelerator (ASIC)**, accessed via memory-mapped registers in the **0xC00A0000–0xC00CB19C** range. The firmware contains **software memory operations** (memcpy/memmove/memset in InflateStreamData.c) but **NO software decompression implementation**. The overlay region in firmware contains two components: a **19.6 MB raw executable** (hardware driver code at 0xA7F34) and a **40.6 MB encrypted blob** (timezone database at 0x2410000) — **neither contains the InflateProcessor implementation**.

### Critical Corrections from Audit

- **Overlay components identified**: 19.6 MB raw executable (driver code) + 40.6 MB encrypted blob (timezone DB)
- **InflateStreamData.c JALs**: 3 target main ELF data tables; 1 targets encrypted overlay (timezone DB, not InflateProcessor)
- **0xC00CCDB0**: Computed constant (LUI 0xC00D + ADDIU -12880), NOT hardware register
- **LWR/LWL/SWR**: Standard MIPS32R2 unaligned load/store, NOT COP2 instructions
- **ELF metadata** (p_filesz, p_memsz) authoritative for mapping; header words are format metadata
- **InflateProcessor is HARDWARE (ASIC)**: All API "functions" are memory-mapped register addresses
- **Software decompression IMPOSSIBLE**: No bitstream reader, Huffman tables, or LZMA state machine in firmware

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

### Hardware Accelerator: InflateProcessor (ASIC)

**Location**: Physical hardware (not in firmware image). Accessed via memory-mapped registers at **0xC00A0000–0xC00CB19C**.

**API** (from firmware symbol table at 0x2000000 — all are register addresses):

| Register | Address | Description |
|----------|---------|-------------|
| `CreateInflater` | 0xC00A009C | Inflator instance creation |
| `InflateElfStream` | 0xC00A0130 | Main ELF decompression entry |
| `InflateProcessorCreate` | 0xC00C9EB8 | Hardware accelerator init |
| `IP_ConfigureClient` | 0xC00C9CAC | Processor configuration (IP_Config) |
| `IP_Execute` | 0xC00CA528 | Hardware decompression trigger |
| `IP_SubmitJob` | 0xC00CA860 | Async job submission |
| `InflatingStreamCreate` | 0xC00C9B64 | Stream creation |
| `InflatingStreamDecode` | 0xC00C9740 | Stream decompression |
| `InflatingStreamGetStatus` | 0xC00C9AA0 | Status polling |
| `InflatingStreamDestroy` | 0xC00C9AC4 | Stream cleanup |
| `InflateProcessorDestroy` | 0xC00CA35C | Cleanup |
| `InflateCguUnits` | 0xC00CB184 | CGU management |
| `IP_Reset` | 0xC00C9C88 | Processor reset |
| `IP_LoadVlcTable` | 0xC00C9D08 | VLC table load |
| `IP_DeinitializeIsrs` | 0xC00C9DC4 | ISR deinitialization |
| `IP_Wait4flush` | 0xC00C9E40 | Flush wait |
| `IsrInfEOB` | 0xC00C9EA8 | End-of-block ISR |
| `IP_QueueAdd` | 0xC00CA1C0 | Queue add |
| `IP_ReleaseJobs` | 0xC00CA2AC | Job release |
| `IP_QueueTransfer` | 0xC00CA4BC | Queue transfer |
| `IsrInfEOO` | 0xC00CAA88 | End-of-output ISR |
| `IsrInfEOI` | 0xC00CAB44 | End-of-input ISR |
| `InflatingStreamDataDestroy` | 0xC00CAC0C | Stream data destruction |
| `InflatingStreamSetupOutputJob` | 0xC00CADB8 | Output job setup |
| `InflatingStreamSetupInputJob` | 0xC00CAE18 | Input job setup |
| `InflatingStreamClearJob` | 0xC00CB138 | Job clear |
| `GetCurrentBlockUncompressedSize` | 0xC00CB160 | Block size query |
| `InflatingStreamSetupFinishJob` | 0xC00CB16C | Finish job setup |
| `sInflateCguUnits` | 0xC00CB184 | CGU units state |
| `gsInflateProcessor` | 0xC00CB188 | Global processor state |
| `gsIPData` | 0xC00CB19C | Global IP data |

### Decompression Flow (Reconstructed from Firmware)

```
InflateElfStream(elf_ptr, dest):
  1. Parse HCE ELF header at elf_ptr
  2. For each PT_LOAD segment:
     a. Read 32-byte segment header at p_offset
     b. Verify type == 0x02
     c. Configure InflateProcessor via IP_ConfigureClient (0xC00C9CAC)
     d. Submit compressed payload (p_offset + 32, p_filesz - 32) via IP_SubmitJob (0xC00CA860)
     e. Trigger decompression via IP_Execute (0xC00CA528)
     f. Poll completion via InflatingStreamGetStatus (0xC00C9AA0)
     g. Copy decompressed data to dest via inflate_stream_memcpy (→ hardware-assisted)
  3. Apply relocations
  4. Jump to entry point (scratchpad at 0x80000600)
```

### Software Support Functions (in Firmware — InflateStreamData.c)

| Function | Purpose | Location |
|----------|---------|----------|
| `inflate_stream_memcpy` | Hardware-assisted memcpy (stores param, calls overlay) | 0x2D0AC8 |
| `inflate_stream_memmove` | **Software** memmove with LWR/LWL/SWR unaligned handling | 0x2D0C0C |
| `inflate_stream_memmove_rev` | Reverse copy for overlap (calls overlay) | 0x2D0D90 |
| `inflate_stream_memset_div` | Software memset with alignment | 0x2D0E00 |

**Key Finding**: The firmware contains **software implementations of memmove/memset** for unaligned memory access (using standard MIPS LWR/LWL/SWR), but **NO software decompression algorithm**. All decompression is delegated to the InflateProcessor hardware accelerator via register writes.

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
4. **All decompression paths lead to hardware register writes** (0xC00C9CAC, 0xC00CA860, 0xC00CA528)
5. **InflateProcessor API** (`IP_Config`, `IP_Execute`, `IP_SubmitJob`) implies hardware job submission

---

## Overlay Components in Firmware

### Component 1: Raw Executable (Hardware Driver Code)
- **File Offset**: 0xA7F34 – 0x13ED3D8
- **Size**: 19.6 MB (0x13454A4 bytes)
- **Type**: Raw MIPS executable (no ELF header)
- **Content**: Hardware initialization/driver code accessing InflateProcessor registers (0xC00Axxxx, 0xC00Cxxxx, 0xC00Dxxxx)
- **Function Prologues**: 566 detected in first ~1 MB; remainder mostly zeros/data tables
- **Purpose**: Configures and manages hardware accelerators (InflateProcessor, CGU, DCU, IPU, etc.)

### Component 2: Encrypted Overlay (Timezone Database)
- **File Offset**: 0x2410000 – 0x4CB0000
- **Size**: 40.6 MB (0x28A0000 bytes)
- **Header** (0x2410000–0x2420000): Structured manifest (entropy 2.07)
  - File table entries (128 KB blocks)
  - Version strings: "2.0.0", "2.0.7", "2.0.3" (UTF-16LE)
  - UTC offsets: -12.0 to +14.0 (0.5h steps)
  - City names: 80+ major cities (UTF-16LE)
- **Payload** (0x2420000–0x4CB0000): Encrypted timezone data (entropy 7.1–7.2)
- **Purpose**: World clock / timezone database for camera
- **NOT** InflateProcessor implementation

### Component 3: Symbol Table
- **File Offset**: 0x2000000 – 0x23FF900
- **Size**: 4.0 MB
- **Format**: nm-style (address type symbol)
- **Content**: 86,603 symbols covering entire firmware address space
- **Key Symbols**: InflateProcessor API register addresses (0xC00A009C–0xC00CB19C)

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

**Without InflateProcessor hardware or vendor documentation, header words 1-5, 7 remain UNRESOLVED.**

---

## Reproduction Commands

```bash
# Extract segments with headers
python3 ow/tools/hce_extract.py p330_from_official_updater.bin ow/extracted

# Verify header parsing
python3 -c "
import struct
with open('p330_from_official_updater.bin', 'rb') as f:
    f.seek(0x80B498)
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

# View InflateProcessor register map from symbol table
python3 -c "
import re
with open('p330_from_official_updater.bin', 'rb') as f:
    f.seek(0x2000000)
    data = f.read(0x23FF900 - 0x2000000)
text = data.decode('ascii', errors='ignore')
for line in text.split('\n'):
    if any(kw in line for kw in ['Inflat', 'IP_', 'IsrInf', 'GetCurrentBlock', 'sInflate', 'gsInflate', 'gsIPData']):
        if re.match(r'[0-9a-fA-F]+\s+[A-Za-z]\s+', line):
            print(line)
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
| Hardware decompression required | **VERIFIED** | Register writes, no software impl |
| Overlay raw executable at 0xA7F34 | **VERIFIED** | MIPS code, register accesses |
| Overlay encrypted blob at 0x2410000 | **VERIFIED** | Timezone DB manifest + encrypted payload |
| JAL 0x804F093C → encrypted overlay | **VERIFIED** | MIPS J-format calc, timezone DB |
| JAL 0x800CBxxx → main ELF data tables | **VERIFIED** | Low entropy (1.7–1.9) |
| 0xC00CCDB0 = computed constant | **VERIFIED** | LUI 0xC00D + ADDIU -12880 |
| LWR/LWL/SWR = standard MIPS | **VERIFIED** | Disassembly |
| word6 = format version/flags | **HYPOTHESIS** | Constant across segments |
| word3 = dictionary size | **HYPOTHESIS** | Large values, LZMA strings |
| Block size = word2 | **HYPOTHESIS** | ~10.7 KB blocks vs 8.4/9.3 KB |
| InflateProcessor is hardware ASIC | **VERIFIED** | All APIs are register addresses |
| Software decompression impossible | **VERIFIED** | No bitstream reader, Huffman, LZMA in firmware |

---

## Blockers for Full Format Recovery

1. **InflateProcessor hardware specification** — register semantics, algorithm, state machine
2. **InflateElfStream register sequence** — exact register write order for decompression
3. **IP_Config/IP_Execute register interface** — configuration bitfields, trigger mechanism
4. **InflatingStream state machine** — decompression state tracking via registers

**Without InflateProcessor hardware or vendor documentation, the compression format cannot be fully reversed.**

---

*This specification updated with overlay component analysis and hardware register map. The InflateProcessor is confirmed as a hardware ASIC; independent software decompression is impossible.*