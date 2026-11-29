# InflateProcessor API Specification

## Overview

The InflateProcessor is a hardware decompression accelerator in the Nikon P330 firmware, accessed via an overlay region at runtime PADDR 0xC0C00000+. The firmware contains only the API function names (in string table) and a software fallback for memory operations (InflateStreamData.c). The actual decompression implementation resides in the overlay region (0xC0C00000+) which is **not present in the supplied firmware image**.

---

## API Functions (from String Table)

| Function | String Offset | Runtime PADDR (Inferred) | Description |
|----------|---------------|--------------------------|-------------|
| `CreateInflater` | 0x1D66BC1 | 0xC00A009C | Create inflater instance |
| `InflateElfStream` | 0x1D66BE0 | 0xC00A0130 | Main ELF decompression entry |
| `InflateProcessorCreate` | 0x1D6B445 | — | Hardware accelerator init |
| `IP_Config` | 0x1D6B3D6 | — | Processor configuration |
| `IP_Execute` | 0x1D6B4BB | — | Hardware decompression trigger |
| `IP_SubmitJob` | 0x1D6B4C6 | — | Async job submission |
| `InflatingStreamCreate` | 0x1D6B3C0 | — | Stream creation |
| `InflatingStreamDecode` | 0x1D6B37A | — | Stream decompression |
| `InflatingStreamGetStatus` | 0x1D6B390 | — | Status polling |
| `InflatingStreamDestroy` | 0x1D6B3A9 | — | Stream cleanup |
| `InflateProcessorDestroy` | 0x1D6B492 | — | Cleanup |
| `InflateCguUnits` | 0x1D6B5DC | — | CGU management |

---

## InflateStreamData.c — Software Support (In Firmware)

The firmware contains a software implementation of memory operations used by the inflater, located at candidate offset 0x2D0A88 (InflateStreamData.c).

### Functions

| Function | Offset | Description |
|----------|--------|-------------|
| `inflate_stream_copy` | 0x2D0A88 | Wrapper → JAL 0x4F093C (overlay) |
| `inflate_stream_copy2` | 0x2D0AA8 | Wrapper → JAL 0x4F093C (overlay) |
| `inflate_stream_memcpy` | 0x2D0AC8 | Stores 0xC00CCDB0 param, JAL 0xCB7F8 (overlay) |
| `inflate_stream_memmove` | 0x2D0C0C | **Software** LWR/LWL/SWR unaligned memmove |
| `inflate_stream_memmove_rev` | 0x2D0D90 | Reverse copy + JAL 0xCB574 (overlay) |
| `inflate_stream_memset_div` | 0x2D0E00 | Software memset with alignment |

### inflate_stream_memmove — Software Implementation (Corrected)

```mips
# Main memmove with alignment handling using LWR/LWL/SWR
# Arguments: a0=dest, a1=src, a2=len
0x2D0C0C: (data/strings end here)
0x2D0C20: JR     ra                  # Early return if len=0
0x2D0C24: ADDU   v0, zero, zero
0x2D0C28: ADDU   v0, a0, zero        # v0 = dest
0x2D0C2C: BEQ    a2, zero, 0x2D0D88  # If len==0, return
0x2D0C30: SLTIU  t2, a2, 12          # t2 = (len < 12)
0x2D0C34: BNE    t2, zero, 0x2D0D6C  # Small copy path
0x2D0C38: XOR    v1, a1, a0          # Alignment check: src ^ dest
0x2D0C3C: ANDI   v1, v1, 3           # v1 = (src^dest) & 3
0x2D0C40: SUBU   a3, zero, a0
0x2D0C44: BEQ    v1, zero, 0x2D0CEC  # Aligned fast path
0x2D0C48: ANDI   a3, a3, 3           # a3 = dest & 3 (misalignment)
0x2D0C4C: BEQ    a3, zero, 0x2D0C68  # Dest aligned

# Unaligned preamble (byte-wise until aligned)
0x2D0C50: SUBU   a2, a2, a3
0x2D0C54: LWR    v1, 0(a1)           # LWR — Load Word Right
0x2D0C58: LWL    v1, 3(a1)           # LWL — Load Word Left
0x2D0C5C: ADDU   a1, a1, a3
0x2D0C60: SWR    v1, 0(a0)           # SWR — Store Word Right
0x2D0C64: ADDU   a0, a0, a3

# 16-byte aligned copy loop
0x2D0C68: ANDI   v1, a2, 15          # v1 = len & 15
0x2D0C6C: SUBU   a3, a2, v1          # a3 = len - remainder
0x2D0C70: BEQ    a3, zero, 0x2D0CB8
0x2D0C74: ADDU   a2, v1, zero
0x2D0C78: ADDU   a3, a3, a1
0x2D0C7C: LWR    v1, 0(a1)           # LWR
0x2D0C80: LWL    v1, 3(a1)           # LWL
...
0x2D0C9C: SW     v1, 0(a0)           # Aligned store
0x2D0CA0: SW     t0, 4(a0)
0x2D0CA4: SW     t1, 8(a0)
0x2D0CA8: ADDIU  a1, a1, 16
0x2D0CAC: ADDIU  a0, a0, 16
0x2D0CB0: BNE    a1, a3, 0x2D0C7C    # Loop
```

**Critical Correction**: The instructions previously identified as "COP2 custom coprocessor instructions" (0x98xxxxxx, 0x88xxxxxx, 0xB8xxxxxx) are **standard MIPS32R2 unaligned load/store instructions**:
- `0x98xxxxxx` = LWR (Load Word Right) — opcode 0x26
- `0x88xxxxxx` = LWL (Load Word Left) — opcode 0x22
- `0xB8xxxxxx` = SWR (Store Word Right) — opcode 0x2E

---

## InflateProcessor Hardware Interface (Inferred)

### API Flow
```
1. CreateInflater() → handle
2. InflateElfStream(elf_ptr, dest)
   a. Parse HCE ELF header
   b. For each PT_LOAD segment:
      i.   Read 32-byte segment header (type 0x02)
      ii.  IP_Config(handle, config)     → Configure hardware
      iii. IP_SubmitJob(handle, job)     → Submit compressed data
      iv.  IP_Execute(handle)            → Trigger decompression
      v.   Poll InflatingStreamGetStatus → Wait for completion
      vi.  inflate_stream_memcpy         → Copy decompressed data (→ overlay)
   c. Apply relocations
   d. Register module via ModInsertModuleFromElf
3. Jump to HCE entry point (0x80000600 in scratchpad)
```

### Hardware Register Interface (Inferred)

| Address | Register | Description |
|---------|----------|-------------|
| 0xC00CCDB0 | `IP_CTRL` | Control register (written in memcpy) |
| 0xC00D0000+ | `IP_CONFIG` | Configuration (via `IP_Config`) |
| 0xC00Dxxxx | `IP_EXEC` | Execution trigger (via `IP_Execute`) |
| 0xC00Dxxxx | `IP_JOB` | Job submission (via `IP_SubmitJob`) |

**Note**: 0xC00CCDB0 is a **computed constant** (`LUI 0xC00D` + `ADDIU -12880`), stored to stack at `s0+40`, NOT a hardware register MMIO address.

### Coprocessor Instructions (Corrected)

The following are **standard MIPS COP2 instructions** used for unaligned memory access, NOT custom decompression ops:

| Opcode | Instruction | Purpose |
|--------|-------------|---------|
| 0x26 | LWR (Load Word Right) | Unaligned load — right half |
| 0x22 | LWL (Load Word Left) | Unaligned load — left half |
| 0x2E | SWR (Store Word Right) | Unaligned store — right half |

These are **standard MIPS32R2 instructions for unaligned memory access**, NOT custom coprocessor operations.

---

## Decompression Flow (Reconstructed)

```
HCE Segment (type 0x02)
    │
    ├─ 32-byte header (8×uint32 LE)
    │   ├── word0: 0x02 (type)
    │   ├── word1-7: Format metadata (unresolved)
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

## Segment Header Format (Type 0x02)

```c
struct hce_segment_header {
    uint32_t type;          // 0x00000002
    uint32_t word1;         // Code: 0xB014, Data: 0xAF68
    uint32_t word2;         // Code: 0x2100, Data: 0x2480
    uint32_t word3;         // Code: 0x7805D0, Data: 0x8C05D4
    uint32_t word4;         // Code: 0x69001, Data: 0x1B004
    uint32_t word5;         // Code: 0x12840, Data: 0x80F
    uint32_t word6;         // 0x80F (constant)
    uint32_t word7;         // Code: 0x2BBD0, Data: 0x80F
};
```

### Segment Metadata

| Segment | ELF p_filesz | ELF p_memsz | Header | Compressed | Ratio | Entropy |
|---------|-------------|-------------|--------|------------|-------|---------|
| Code | 0x2715BC | 0x889400 | 32B | 0x27159C | 3.49:1 | 7.73 |
| Data | 0x69BF0 | 0xA67AC | 32B | 0x69BD0 | 1.57:1 | 7.71 |

---

## Unresolved Fields

| Word | Code | Data | Status |
|------|------|------|--------|
| word1 | 45,076 | 44,904 | UNRESOLVED |
| word2 | 8,448 | 9,344 | UNRESOLVED |
| word3 | 7,865,808 | 9,176,532 | UNRESOLVED |
| word4 | 430,081 | 110,596 | UNRESOLVED |
| word5 | 75,840 | 2,063 | UNRESOLVED |
| word6 | 2,063 | 2,063 | **CONSTANT** |
| word7 | 179,152 | 2,063 | UNRESOLVED |

---

## Evidence Classification

| Claim | Classification | Evidence |
|-------|----------------|----------|
| InflateStreamData.c at 0x2D0A88 | **VERIFIED** | String + aligned MIPS code |
| LWR/LWL/SWR used for unaligned | **VERIFIED** | Direct disassembly |
| Hardware InflateProcessor required | **STRONGLY INFERRED** | Overlay JALs, IP_Config/IP_Execute |
| 0xC00CCDB0 is hardware register | **DISPROVEN** | Computed constant stored to stack |
| "COP2 instructions" for decompression | **DISPROVEN** | Instructions are LWR/LWL/SWR |
| Software decompression exists | **UNRESOLVED** | No software fallback found |
| Overlay at 0xC0C00000+ | **STRONGLY INFERRED** | Function pointers, JAL targets |

---

## Blockers

| Missing | Required For |
|---------|--------------|
| Overlay image (0xC0C00000+) | Full decompression, API implementation |
| InflateProcessor register map | Hardware emulator |
| InflateElfStream implementation | Header parsing, block processing |
| IP_Config/IP_Execute register map | Hardware accelerator emulation |

---

*See HCE_DISASSEMBLY_AUDIT.md for complete instruction decoding audit*
*See HCE_COMPRESSION_FORMAT.md for type-0x02 format specification*
*See OVERLAY_RECOVERY.md for overlay search results*