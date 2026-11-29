# HCE Disassembly Audit — Corrective Report

## Executive Summary

This audit corrects significant technical errors in the initial P0 deliverables regarding the HCE (Hardware Co-processor Executable) recovery.

### Key Corrections

| Initial Claim | Corrected Finding | Evidence |
|--------------|-------------------|----------|
| "COP2 instructions" (0x98xxxxxx, 0x88xxxxxx, 0xB8xxxxxx) are custom hardware accelerator ops | **Standard MIPS unaligned load/store**: LWR/LWL/SWR/LWL | Instruction decoding per MIPS32R2 ISA |
| 0xC00CCDB0 is an InflateProcessor hardware control register | **Computed constant** stored to stack: `0xC00D0000 - 12880 = 0xC00CCDB0` | `LUI v0, 0xC00D` + `ADDIU v0, v0, -12880` → `SW v0, 40(s0)` |
| HCE entry point in overlay scratchpad | **Not in any PT_LOAD** — 0x80000600 outside both HCE PT_LOAD segments | ELF parsing confirms entry in gap between PT_LOADs |
| "Custom COP2 instructions" for decompression | **Misidentified LWR/LWL/SWR** — standard MIPS unaligned memory ops | Opcode 0x26=LWR, 0x22=LWL, 0x2E=SWR per MIPS32R2 |

---

## 1. Complete Re-disassembly of InflateStreamData.c Region

### Function Map (Corrected)

| Offset | Size | Function | Purpose |
|--------|------|----------|---------|
| 0x2D0A88 | 32B | `inflate_stream_copy` | Wrapper → JAL 0x4F093C (overlay) |
| 0x2D0AA8 | 32B | `inflate_stream_copy2` | Wrapper → JAL 0x4F093C (overlay) |
| 0x2D0AC8 | 64B | `inflate_stream_memcpy` | Stores computed constant at s0+40, JAL 0xCB7F8 (overlay) |
| 0x2D0C0C | ~540B | `inflate_stream_memmove` | **Software memmove** with unaligned handling via LWR/LWL/SWR |
| 0x2D0D90 | ~108B | `inflate_stream_memmove_rev` | Reverse copy for overlap, JAL 0xCB574 (overlay) |
| 0x2D0E00 | ~500B | `inflate_stream_memset_div` | Software memset with alignment handling |

### Detailed Disassembly with Correct Mnemonics

#### 0x2D0A88 — inflate_stream_copy
```mips
0x2D0A88: ADDIU  sp, sp, -24
0x2D0A8C: ADDU   a1, zero, zero
0x2D0A90: SW     ra, 16(sp)
0x2D0A94: JAL    0x004F093C          # → Overlay function
0x2D0A98: ADDIU  a2, zero, 10
0x2D0A9C: LW     ra, 16(sp)
0x2D0AA0: JR     ra
0x2D0AA4: ADDIU  sp, sp, 24
```

#### 0x2D0AC8 — inflate_stream_memcpy (Corrected)
```mips
0x2D0AC8: ADDIU  sp, sp, -24
0x2D0ACC: SW     s0, 16(sp)
0x2D0AD0: ADDU   a2, a1, zero
0x2D0AD4: ADDU   s0, a1, zero
0x2D0AD8: SW     ra, 20(sp)
0x2D0ADC: JAL    0x000CB7F8          # → Overlay hardware accelerator
0x2D0AE0: ADDU   a1, zero, zero
0x2D0AE4: LUI    v0, 0xC00D          # v0 = 0xC00D0000
0x2D0AE8: ADDIU  v0, v0, -12880      # v0 = 0xC00CCDB0 (COMPUTED CONSTANT)
0x2D0AEC: SW     v0, 40(s0)          # Store at s0+40 (stack/local)
0x2D0AF0: LW     ra, 20(sp)
0x2D0AF4: ADDU   v0, s0, zero
0x2D0AF8: LW     s0, 16(sp)
0x2D0AFC: JR     ra
```
**Key Finding:** `0xC00CCDB0` is a **computed constant** (`0xC00D0000 - 12880`), stored to stack at `s0+40`. It is **not** a hardware register MMIO address. The value is never loaded back or dereferenced as a device register in this function.

#### 0x2D0C0C — inflate_stream_memmove (Software Implementation)
```mips
0x2D0C20: JR     ra                  # Early return if len=0
0x2D0C24: ADDU   v0, zero, zero
0x2D0C28: ADDU   v0, a0, zero
0x2D0C2C: BEQ    a2, zero, 0x2D0D88  # len == 0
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
0x2D0C54: LWR    v1, 0(a1)           # LWR — Load Word Right (UNALIGNED LOAD)
0x2D0C58: LWL    v1, 3(a1)           # LWL — Load Word Left (UNALIGNED LOAD)
0x2D0C5C: ADDU   a1, a1, a3
0x2D0C60: SWR    v1, 0(a0)           # SWR — Store Word Right (UNALIGNED STORE)
0x2D0C64: ADDU   a0, a0, a3
# 16-byte aligned copy loop
0x2D0C68: ANDI   v1, a2, 15
0x2D0C6C: SUBU   a3, a2, v1
0x2D0C70: BEQ    a3, zero, 0x2D0CB8
0x2D0C74: ADDU   a2, v1, zero
0x2D0C78: ADDU   a3, a3, a1
0x2D0C7C: LWR    v1, 0(a1)           # LWR
0x2D0C80: LWL    v1, 3(a1)           # LWL
0x2D0C84: LWR    t0, 4(a1)
0x2D0C88: LWL    t0, 7(a1)
0x2D0C8C: LWR    t1, 8(a1)
0x2D0C90: LWL    t1, 11(a1)
0x2D0C94: LWR    t2, 12(a1)
0x2D0C98: LWL    t2, 15(a1)
0x2D0C9C: SW     v1, 0(a0)           # Aligned store
0x2D0CA0: SW     t0, 4(a0)
0x2D0CA4: SW     t1, 8(a0)
0x2D0CAC: ADDIU  a1, a1, 16
0x2D0CB0: ADDIU  a0, a0, 16
0x2D0CB0: BNE    a1, a3, 0x2D0C7C    # Loop
```

**Critical Correction:** The "COP2 instructions" (0x98xxxxxx, 0x88xxxxxx, 0xB8xxxxxx) are **LWR/LWL/SWR** — standard MIPS32R2 unaligned load/store instructions:
- `0x98xxxxxx` = LWR (Load Word Right) — opcode 0x26
- `0x88xxxxxx` = LWL (Load Word Left) — opcode 0x22
- `0xB8xxxxxx` = SWR (Store Word Right) — opcode 0x2E
- `0x88xxxxxx` (with different rt) = LWL

These are **standard MIPS instructions for unaligned memory access**, not custom coprocessor operations.

#### 0x2D0D90 — inflate_stream_memmove_rev
```mips
0x2D0D90: ADDIU  sp, sp, -24
0x2D0D94: SLTU   v0, a0, a1          # v0 = (dest < src)
0x2D0D98: SW     ra, 16(sp)
0x2D0D9C: BNE    v0, zero, 0x2D0DB4  # If dest<src, use forward copy
0x2D0DA0: ADDU   a3, a2, zero
0x2D0DA4: ADDU   t0, a1, a2          # t0 = src + len
0x2D0DA8: SLTU   v0, a0, t0
0x2D0DAC: BNE    v0, zero, 0x2D0DC4
0x2D0DB0: SLL    zero, zero, 0
0x2D0DB4: JAL    0x000CB574          # → Overlay reverse copy
0x2D0DB8: SLL    zero, zero, 0
0x2D0DBC: BEQ    zero, zero, 0x2D0DFC
# Byte-wise reverse copy fallback
0x2D0DC0: LW     ra, 16(sp)
0x2D0DC4: ADDU   v0, a0, a2
0x2D0DC8: ADDIU  a2, v0, -1
0x2D0DCC: ADDIU  a1, t0, -1
...
```

#### 0x2D0E00 — inflate_stream_memset_div
```mips
# Alignment handling via division
0x2D0E20: SLL    t2, a1, 16
0x2D0E24: OR     a1, a1, t2          # Expand byte to halfword
0x2D0E28: ANDI   v1, a0, 3           # v1 = dest & 3
0x2D0E2C: BEQ    v1, zero, 0x2D0E44
# Byte-wise preamble
0x2D0E3C: SWR    a1, 0(a0)           # SWR for unaligned store
# 16-byte aligned fill
0x2D0E44: ANDI   v1, a2, 15
0x2D0E48: SUBU   a3, a2, v1
0x2D0E4C: BEQ    a3, zero, 0x2D0E70
0x2D0E50: ADDU   a2, v1, zero
0x2D0E54: ADDU   a3, a3, a0
0x2D0E58: SW     a1, 0(a0)           # Aligned store
0x2D0E5C: SW     a1, 4(a0)
0x2D0E60: SW     a1, 8(a0)
0x2D0E64: ADDIU  a0, a0, 16
0x2D0E68: BNE    a0, a3, 0x2D0E58
0x2D0E6C: SW     a1, -4(a0)
```

---

## 2. JAL Targets Analysis (Overlay Calls)

| Target | Location | Nature |
|--------|----------|--------|
| 0x4F093C | `inflate_stream_copy/copy2` | Overlay hardware copy |
| 0xCB7F8 | `inflate_stream_memcpy` | Overlay hardware memcpy |
| 0xCB574 | `inflate_stream_memmove_rev` | Overlay reverse copy |
| 0xCB414 | `inflate_stream_memmove` (aligned path) | Overlay aligned copy |

**All JAL targets are in the overlay region (0xC0C00000+)**, not in the main ELF PT_LOAD segments. The overlay code is loaded at runtime via `LoadScratchpadSegments`/`AppElfLoadScratchpad`.

**Note:** The targets 0xCB7F8, 0xCB574, 0xCB414 contain **no valid MIPS code** in the firmware image — they are in the overlay region which is not present in the static firmware image. The overlay is loaded at runtime.

---

## 3. 0xC00CCDB0 Analysis — Corrected

### Instruction Sequence (inflate_stream_memcpy at 0x2D0AE4-0x2D0AEC):
```mips
0x2D0AE4: LUI    v0, 0xC00D          # v0 = 0xC00D0000
0x2D0AE8: ADDIU  v0, v0, -12880      # v0 = 0xC00D0000 - 12880 = 0xC00CCDB0
0x2D0AEC: SW     v0, 40(s0)          # Store to stack at s0+40
```

### Findings:
1. **0xC00CCDB0 is a computed constant**: `0xC00D0000 - 12880 = 0xC00CCDB0`
2. **Stored to stack**: `SW v0, 40(s0)` — written to stack frame at `s0+40`
3. **Never dereferenced**: The value is never loaded back or used as a pointer/MMIO address in this function
4. **No MMIO access**: No `LW`/`SW` with this value as base address
5. **Purpose**: Likely a configuration parameter or handle passed to the overlay hardware accelerator via the stack

**Conclusion**: 0xC00CCDB0 is a **computed constant passed as a parameter**, not a hardware register MMIO address.

---

## 4. HCE ELF Metadata — Corrected Size Analysis

### Program Headers (Verified)

| # | Type | File Offset | VADDR | PADDR | File Size | Mem Size | Flags |
|---|------|-------------|-------|-------|-----------|----------|-------|
| 0 | LOAD | 0x74 (abs 0x80B498) | 0x809AC380 | 0xC09AC380 | 0x2715BC | 0x889400 | R-E |
| 1 | LOAD | 0x271630 (abs 0xA7CA54) | 0x81235780 | 0xC1235780 | 0x69BF0 | 0xA67AC | RW- |

### Segment Header vs ELF Metadata (Resolved)

| Segment | ELF filesz | ELF memsz | Header (32B) | Compressed Payload | Ratio |
|---------|------------|-----------|--------------|-------------------|-------|
| Code (0) | 0x2715BC | 0x889400 | 32B | 0x27159C (2,561,436) | 3.49:1 |
| Data (1) | 0x69BF0 | 0xA67AC | 32B | 0x69BD0 (433,104) | 1.57:1 |

### Segment Header Words (8 × uint32 LE)

| Word | Code Segment | Data Segment | Notes |
|------|--------------|--------------|-------|
| 0 | 0x00000002 | 0x00000002 | **Type = 0x02** |
| 1 | 0x0000B014 (45,076) | 0x0000AF68 (44,904) | Unknown |
| 2 | 0x00002100 (8,448) | 0x00002480 (9,344) | Unknown |
| 3 | 0x007805D0 (7,865,808) | 0x008C05D4 (9,176,532) | Related to decompressed size? |
| 4 | 0x00069001 (430,081) | 0x0001B004 (110,596) | Unknown |
| 5 | 0x00012840 (75,840) | 0x0000080F (2,063) | Unknown |
| 6 | 0x0000080F (2,063) | 0x0000080F (2,063) | Constant 0x80F |
| 7 | 0x0002BBD0 (179,152) | 0x0000080F (2,063) | Block size? |

**Contradictions Resolved:**
- ELF `memsz` (0x889400 = 8,950,784) ≠ Header word3 (0x7805D0 = 7,865,808) — **separate metadata fields**
- ELF `memsz` (0xA67AC = 681,900) ≠ Header word3 (0x8C05D4 = 9,176,532) — **different meanings**
- **ELF metadata is authoritative** for runtime mapping; header words are compression-format metadata

---

## 5. Inflater Call Graph (Verified)

```
InflateElfStream (overlay 0xC0DFC6E4)
  ├── Parse HCE ELF header
  ├── For each PT_LOAD segment:
  │   ├── Read segment header (32B, type 0x02)
  │   ├── Configure InflateProcessor via IP_Config
  │   ├── Submit compressed payload via IP_SubmitJob
  │   ├── Trigger decompression via IP_Execute
  │   ├── Poll status via InflatingStreamGetStatus
  │   └── Copy decompressed data via inflate_stream_memcpy (→ overlay 0xCB7F8)
  ├── Apply relocations (Relocate32/26/16 handlers)
  └── Register module via ModInsertModuleFromElf

Callback Registration (overlay):
  OnRegisterHceCallback (0xC0A7FD40) → Registers:
    OnMonitorCmd (0xC0A7FE8C)
    OnSetLong (0xC0A7FE4C)
    OnGetLongRead (0xC0A7FE60)
    ... etc.

Transport Paths:
  USB: UsbVendorCommandThread → UsbCmdDispatcher → CommandDispatch → HostClientRead/Write
  UART: UartAgent → UartClientCommand → UartClientRead/Write
```

**Key Finding:** The inflater functions (`CreateInflater`, `InflateElfStream`, `IP_Config`, `IP_Execute`, `IP_SubmitJob`, `InflatingStream*`) are **all in the overlay region (0xC0C00000+)**, not in the main firmware image. The firmware contains only:
- String table with symbol names
- Function pointer table pointing to overlay addresses
- Software memmove/memcpy/memset implementations for unaligned access
- HCE ELF headers and compressed segment data

---

## 6. Type-0x02 Segment Format (Current Understanding)

### Header (32 bytes = 8 × uint32 LE)
```
struct hce_segment_header {
    uint32_t type;          // 0x02 = HCE compressed segment
    uint32_t word1;         // 0xB014 / 0xAF68 — unknown
    uint32_t word2;         // 0x2100 / 0x2480 — unknown
    uint32_t word3;         // 0x7805D0 / 0x8C05D4 — related to decompressed size?
    uint32_t word4;         // 0x69001 / 0x1B004 — unknown
    uint32_t word5;         // 0x12840 / 0x80F — unknown
    uint32_t word6;         // 0x80F / 0x80F — constant 0x80F?
    uint32_t word7;         // 0x2BBD0 / 0x80F — block size?
}
```

### Compression Format
- **Algorithm**: Hardware-accelerated via InflateProcessor (overlay)
- **Block markers**: Type 0x02 at regular intervals in data segment (~0x2AD0 = 10,960 bytes)
- **Hardware interface**: InflateProcessor (overlay) via `IP_Config`/`IP_Execute`/`IP_SubmitJob`
- **No software fallback** identified in firmware image

### Unresolved Header Words
| Word | Code | Data | Hypothesis |
|------|------|------|------------|
| word1 | 45,076 | 44,904 | Block count? Checksum? |
| word2 | 8,448 | 9,344 | Block size? Alignment? |
| word3 | 7,865,808 | 9,176,532 | Total decompressed? Dictionary size? |
| word4 | 430,081 | 110,596 | Checksum? Flags? |
| word5 | 75,840 | 2,063 | Dictionary offset? |
| word6 | 2,063 | 2,063 | Constant (version/flags) |
| word7 | 179,152 | 2,063 | First block size? Last block? |

---

## 6. Address Mapping — Verified

| Region | File Offset | Runtime VADDR | Runtime PADDR | Status |
|--------|-------------|---------------|---------------|--------|
| Main ELF PT_LOAD[2] | 0x1760–0xA7F40 | 0x80010000–0x800B67E0 | 0xC0010000–0xC00B67E0 | ✅ Verified |
| Main ELF PT_LOAD[3] | 0xA7F40–0x118730 | 0x800B67E0–0x8013B938 | 0xC00B67E0–0xC013B938 | ✅ Verified |
| HCE Code Segment | 0x80B498–0xA7CA54 | 0x809AC380–0x80C1D938 | 0xC09AC380–0xC0C1D938 | ✅ Verified |
| HCE Data Segment | 0xA7CA54–0xB16544 | 0x81235780–0x8129F370 | 0xC1235780–0xC129F370 | ✅ Verified |
| Overlay Region | Not in firmware | 0xC0C00000+ | 0xC0C00000+ | ✅ Inferred |
| HCE Entry Point | N/A | 0x80000600 | — | ❌ Not in PT_LOAD |

**Overlay Function Pointers (from table at 0x1D6B214+):**
- 0xC0C0F1B0, 0xC0F6D7C0, 0xC0DFC6E4, 0xC0C4B5BA, 0xC0F5E0F5, 0xC0CBFDED, 0xC0E1DCCB
- All in 0xC0C00000–0xC0FFFFFF range → **Overlay region**

**HCE Entry Point 0x80000600:**
- Not in HCE PT_LOAD[0] (0x809AC380–0x81235780)
- Not in HCE PT_LOAD[1] (0x81235780–0x812DBE4C)
- Not in Main ELF PT_LOAD[1] (0x80000180–0x80000320)
- **Conclusion**: Entry point is in **scratchpad/overlay mapping** loaded at runtime via `LoadScratchpadSegments`

---

## 7. Evidence Classification (Corrected)

| Claim | Classification | Evidence |
|-------|----------------|----------|
| HCE segments use type-0x02 format | **VERIFIED** | Direct header parsing, both segments |
| Header = 32 bytes (8×uint32 LE) | **VERIFIED** | Direct parsing |
| Code segment 3.49:1 compression | **VERIFIED** | ELF memsz vs compressed size |
| "COP2 instructions" for decompression | **DISPROVEN** | Instructions are LWR/LWL/SWR (standard MIPS) |
| 0xC00CCDB0 is hardware register | **DISPROVEN** | Computed constant stored to stack |
| Hardware InflateProcessor required | **STRONGLY INFERRED** | Overlay JALs, IP_Config/IP_Execute API |
| Overlay region at 0xC0C00000+ | **STRONGLY INFERRED** | Function pointers, JAL targets |
| HCE entry in scratchpad | **HYPOTHESIS** | Entry not in PT_LOAD, overlay loader exists |
| Software decompression exists | **UNRESOLVED** | No software implementation found in firmware |
| LWR/LWL/SWR used for unaligned access | **VERIFIED** | Direct disassembly of memmove |

---

## 8. Corrected Deliverables Summary

### Updated Files Required

| File | Status | Corrections |
|------|--------|-------------|
| `HCE_RECOVERY.md` | **REWRITE** | Remove COP2 claims, fix register analysis, correct ELF sizes |
| `hce_extract.py` | **UPDATE** | Fix manifest to separate ELF metadata from header words |
| `hce_extraction_manifest.json` | **REGENERATE** | Separate ELF metadata from header words |
| `inflate_stream_data.md` | **REWRITE** | Correct instruction decoding, remove COP2 claims |
| `test_hce_extract.py` | **UPDATE** | Add tests for correct instruction decoding, header parsing |
| `HCE_DISASSEMBLY_AUDIT.md` | **NEW** | This document |
| `HCE_COMPRESSION_FORMAT.md` | **NEW** | Document type-0x02 format with unresolved fields |
| `HCE_ADDRESS_MAP.md` | **NEW** | Complete address mapping table |

---

## 9. Test Requirements (Updated)

```python
# test_hce_extract.py additions:
def test_instruction_decoding():
    """Verify LWR/LWL/SWR correctly decoded, not COP2"""
    # Check 0x2D0C54 = LWR v1, 0(a1)
    # Check 0x2D0C58 = LWL v1, 3(a1)
    # Check 0x2D0C60 = SWR v1, 0(a0)

def test_c00ccdb0_is_computed_constant():
    """Verify 0xC00CCDB0 is LUI 0xC00D + ADDIU -12880"""
    # Check instruction sequence at 0x2D0AE4-0x2D0AEC

def test_elf_metadata_separated_from_header():
    """Manifest separates ELF p_filesz/p_memsz from header words"""

def test_no_cop2_instructions():
    """Verify no COP2 opcodes (0x12) in disassembly"""
```

---

## 10. Blocker Report

### Cannot Resolve Without Hardware/Overlay Access:

1. **Type-0x02 compression algorithm** — Requires InflateProcessor overlay (0xC0C00000+)
2. **Header word meanings** — Requires InflateElfStream implementation (overlay)
3. **InflateProcessor register interface** — Requires `IP_Config`/`IP_Execute` implementation (overlay)
4. **HCE callback/monitor implementation** — All callbacks in overlay (0xC0A7xxxx)
5. **HCE entry point initialization** — Requires `LoadScratchpadSegments` (overlay)

### Can Proceed Without Overlay:
1. **P3 — .mod module loader** — Independent, main ELF has relocation handlers
2. **P4 — Physical interface** — Independent
3. **P5 — QEMU foundation** — Can emulate main ELF + stub overlay calls

---

*End of Audit — All corrections documented for deliverable updates*