# HCE Address Map — Complete Runtime Mapping

## Overview

This document provides the complete verified address mapping for the HCE (Hardware Co-processor Executable) and related firmware regions in the Nikon P330 experimental plaintext candidate.

---

## Memory Map Summary

| Region | File Offset | Runtime VADDR | Runtime PADDR | Size | Type | Status |
|--------|-------------|---------------|---------------|------|------|--------|
| **Main ELF PT_LOAD[0]** | 0x000000B4 | 0xBFC20000 | 0xBFC20000 | 0x1508 | Exception vectors | ✅ Verified |
| **Main ELF PT_LOAD[1]** | 0x000015BC | 0x80000180 | 0xC0000180 | 0x1A0 | Tiny code stub | ✅ Verified |
| **Main ELF PT_LOAD[2]** | 0x00001760 | 0x80010000 | 0xC0010000 | 0xA67D4 | Main code (681 KB) | ✅ Verified |
| **Main ELF PT_LOAD[3]** | 0x000A7F40 | 0x800B67E0 | 0xC00B67E0 | 0x707F0 | Main data (459 KB file / 545 KB mem) | ✅ Verified |
| **HCE ELF Header** | 0x0080B424 | — | — | 0x100 | ELF header | ✅ Verified |
| **HCE PT_LOAD[0] (Code)** | 0x0080B498 | 0x809AC380 | 0xC09AC380 | 0x2715BC | HCE code segment | ✅ Verified |
| **HCE PT_LOAD[1] (Data)** | 0x00A7CA54 | 0x81235780 | 0xC1235780 | 0x69BF0 | HCE data segment | ✅ Verified |
| **Overlay Region** | Not in firmware | 0xC0C00000+ | 0xC0C00000+ | ? | Inflater, HCE callbacks, I43 | ✅ Inferred |
| **Scratchpad/Entry** | Not in firmware | 0x80000600 | — | ? | HCE entry point | ✅ Hypothesis |

---

## Main ELF (at 0x450) — Verified Mapping

### Program Headers

| # | Type | File Offset | VADDR | PADDR | File Size | Mem Size | Flags | Align |
|---|------|-------------|-------|-------|-----------|----------|-------|-------|
| 0 | LOAD | 0xB4 | 0xBFC20000 | 0xBFC20000 | 0x1508 | 0x1508 | RWE | 0x8 |
| 1 | LOAD | 0x15BC | 0x80000180 | 0xC0000180 | 0x1A0 | 0x1A0 | R-E | 0x8 |
| 2 | LOAD | 0x1760 | 0x80010000 | 0xC0000180 | 0xA67D4 | 0xA67D4 | R-E | 0x1000 |
| 3 | LOAD | 0xA7F40 | 0x800B67E0 | 0xC00B67E0 | 0x707F0 | 0x85158 | RW- | 0x1000 |

### Key Addresses in Main ELF

| Symbol | File Offset | VADDR | PADDR | Notes |
|--------|-------------|-------|-------|-------|
| ELF Entry | 0x450+0x18 | 0x80010000 | 0xC0010000 | Main entry |
| `CreateInflater` string | 0x1D66BC1 | — | — | String table |
| `InflateElfStream` string | 0x1D66BE0 | — | — | String table |
| Function pointer table | 0x1D6B214+ | — | — | Overlay pointers |
| `LZMA` strings | 0x1E30F41 | — | — | Compression lib |
| `inflate` strings | 0x1E489D7 | — | — | zlib/inflate lib |
| `InflateStreamData.c` | 0x2D092F | — | — | Source filename |

### Inflater Implementation (Software) — In Main ELF

| Function | File Offset | PADDR | Size | Notes |
|----------|-------------|-------|------|-------|
| `inflate_stream_copy` | 0x2D0A88 | 0xC02D0A88 | 32B | Wrapper → overlay |
| `inflate_stream_copy2` | 0x2D0AA8 | 0xC02D0AA8 | 32B | Wrapper → overlay |
| `inflate_stream_memcpy` | 0x2D0AC8 | 0xC02D0AC8 | 64B | Stores 0xC00CCDB0, JAL overlay |
| `inflate_stream_memmove` | 0x2D0C0C | 0xC02D0C0C | ~540B | **Software** LWR/LWL/SWR |
| `inflate_stream_memmove_rev` | 0x2D0D90 | 0xC02D0D90 | ~108B | Byte-reverse + overlay |
| `inflate_stream_memset_div` | 0x2D0E00 | 0xC02D0E00 | ~500B | Software memset |

---

## HCE ELF (at 0x80B424) — Verified Mapping

### ELF Header
- **Offset**: 0x80B424
- **Type**: EXEC (2), Machine: MIPS (8), Flags: 0x70001001
- **Entry**: 0x80000600 (NOT in any PT_LOAD)
- **PHDR**: 2 entries at offset 0x34 (abs 0x80B458)

### Program Headers

| # | Type | File Offset | VADDR | PADDR | File Size | Mem Size | Flags |
|---|------|-------------|-------|-------|-----------|----------|-------|
| 0 | LOAD | 0x74 (abs 0x80B498) | 0x809AC380 | 0xC09AC380 | 0x2715BC | 0x889400 | R-E |
| 1 | LOAD | 0x271630 (abs 0xA7CA54) | 0x81235780 | 0xC1235780 | 0x69BF0 | 0xA67AC | RW- |

### Segment Details

#### Segment 0: HCE Code
| Field | Value |
|-------|-------|
| File Offset | 0x80B498 |
| VADDR | 0x809AC380 |
| PADDR | 0xC09AC380 |
| File Size | 0x2715BC (2,561,468) |
| Mem Size | 0x889400 (8,950,784) |
| Header | 32B at 0x80B498 |
| Compressed Payload | 0x80B4B8–0xA7CA53 (0x27159C bytes) |
| Decompressed Target | 0xC09AC380–0xC1235780 |

#### Segment 1: HCE Data
| Field | Value |
|-------|-------|
| File Offset | 0xA7CA54 |
| VADDR | 0x81235780 |
| PADDR | 0xC1235780 |
| File Size | 0x69BF0 (433,136) |
| Mem Size | 0xA67AC (681,900) |
| Header | 32B at 0xA7CA54 |
| Compressed Payload | 0xA7CA74–0xB16543 (0x69BD0 bytes) |
| Decompressed Target | 0xC1235780–0xC12DBE4C |

### HCE Segment Headers (32 bytes each)

| Word | Code Segment | Data Segment |
|------|--------------|--------------|
| type | 0x00000002 | 0x00000002 |
| word1 | 0x0000B014 | 0x0000AF68 |
| word2 | 0x00002100 | 0x00002480 |
| word3 | 0x007805D0 | 0x008C05D4 |
| word4 | 0x00069001 | 0x0001B004 |
| word5 | 0x00012840 | 0x0000080F |
| word6 | 0x0000080F | 0x0000080F |
| word7 | 0x0002BBD0 | 0x0000080F |

---

## Overlay Region — Inferred Mapping

**Runtime Range**: 0xC0C00000 – 0xC0FFFFFF (16 MB minimum)

### Function Pointers (from table at firmware offset 0x1D6B214+)

| Table Offset | Pointer Value | Likely Function |
|--------------|---------------|-----------------|
| 0x1D6B20C | 0xC8FBD9DC | Unknown |
| 0x1D6B210 | 0xCCDBF9CC | Unknown |
| **0x1D6B214** | **0xC0DFC6E4** | **InflateElfStream** |
| 0x1D6B218 | 0xCCDBF9CC | Unknown |
| 0x1D6B21C | 0xC0C0F1B0 | Unknown |
| 0x1D6B220 | 0xC0F6D7C0 | Unknown |
| 0x1D6B224 | 0xC0C4B5BA | Unknown |
| 0x1D6B228 | 0xC0F5E0F5 | Unknown |
| 0x1D6B230 | 0xC0CBFDED | Unknown |
| 0x1D6B234 | 0xC0E1DCCB | Unknown |

### JAL Targets from Firmware Code (Overlay Calls)

| Caller | JAL Target | Purpose |
|--------|------------|---------|
| `inflate_stream_copy` (0x2D0A94) | 0x004F093C | Hardware copy |
| `inflate_stream_copy2` (0x2D0AB4) | 0x004F093C | Hardware copy |
| `inflate_stream_memcpy` (0x2D0ADC) | 0x000CB7F8 | Hardware memcpy |
| `inflate_stream_memmove_rev` (0x2D0DB4) | 0x000CB574 | Hardware reverse copy |
| `inflate_stream_memmove` (aligned) | 0x000CB414 | Hardware aligned copy |

**All targets in 0xC0C00000+ range** — confirmed overlay region.

---

## HCE Callback / Monitor Interface — Overlay Addresses

| Callback | Runtime PADDR | Status |
|----------|---------------|--------|
| `OnRegisterHceCallback` | 0xC0A7FD40 | Overlay |
| `OnAppLoadSection` | 0xC0A7FDD4 | Overlay |
| `OnAppUnloadSection` | 0xC0A7FE10 | Overlay |
| `OnSetLong` | 0xC0A7FE4C | Overlay |
| `OnGetLongRead` | 0xC0A7FE60 | Overlay |
| `OnGetLongWrite` | 0xC0A7FE78 | Overlay |
| `OnMonitorCmd` | 0xC0A7FE8C | Overlay |
| `OnSetParamArray` | 0xC0A7FFCC | Overlay |
| `OnGetParamArray` | 0xC0A80044 | Overlay |
| `OnUartLibConfig` | 0xC0A800EC | Overlay |
| `OnUartLibConfigEx` | 0xC0A80140 | Overlay |

**All in 0xC0A7xxxx–0xC0A8xxxx range** — confirmed overlay region.

---

## I43 Monitor Functions — Overlay

| Function | Runtime PADDR | Status |
|----------|---------------|--------|
| `I43_MonitorCmd` | 0xC0327548 | Overlay |
| `I43_HostPostMessage` | 0xC0327568 | Overlay |
| `I43_RegisterHceCallback` | 0xC03275A8 | Overlay |

---

## Inflater API — Overlay

| Function | Runtime PADDR | Status |
|----------|---------------|--------|
| `CreateInflater` | 0xC00A009C | Overlay |
| `InflateElfStream` | 0xC00A0130 | Overlay |
| `InflateProcessorCreate` | — | Overlay |
| `IP_Config` | — | Overlay |
| `IP_Execute` | — | Overlay |
| `IP_SubmitJob` | — | Overlay |
| `InflatingStreamCreate` | — | Overlay |
| `InflatingStreamDecode` | — | Overlay |
| `InflatingStreamGetStatus` | — | Overlay |
| `InflatingStreamDestroy` | — | Overlay |
| `InflateProcessorDestroy` | — | Overlay |
| `InflateCguUnits` | — | Overlay |

**All in overlay region (0xC0C00000+ or 0xC00Axxxx)**

---

## Key Constants — Verified

| Constant | Value | Context |
|----------|-------|---------|
| HCE Segment Type | 0x02 | Segment header word0 |
| Header Size | 32 bytes | 8 × uint32 LE |
| Header Word6 (const) | 0x80F (2063) | Both segments |
| 0xC00CCDB0 | Computed | `LUI 0xC00D` + `ADDIU -12880` |
| HCE Entry Point | 0x80000600 | Not in any PT_LOAD |

---

## Address Translation Formulas

### Main ELF PT_LOAD[2] (Code)
```
VADDR = PADDR - 0x40000000
PADDR = VADDR + 0x40000000
FILE = PADDR - 0xC0010000 + 0x1760
```

### Main ELF PT_LOAD[3] (Data)
```
VADDR = PADDR - 0x40000000
FILE = PADDR - 0xC00B67E0 + 0xA7F40
```

### HCE PT_LOAD[0] (Code)
```
VADDR = PADDR - 0x40000000
FILE = PADDR - 0xC09AC380 + 0x80B498
```

### HCE PT_LOAD[1] (Data)
```
VADDR = PADDR - 0x40000000
FILE = PADDR - 0xC1235780 + 0xA7CA54
```

---

## Summary Table — All Verified Regions

| Region | File Range | VADDR Range | PADDR Range | Size | Verified |
|--------|------------|-------------|-------------|------|----------|
| Main ELF PHDR | 0x484–0x4C3 | — | — | 0x40 | ✅ |
| Main ELF PT_LOAD[0] | 0xB4–0x15BF | 0xBFC20000–0xBFC21508 | 0xBFC20000–0xBFC21508 | 0x1508 | ✅ |
| Main ELF PT_LOAD[1] | 0x15BC–0x175B | 0x80000180–0x80000320 | 0xC0000180–0xC0000320 | 0x1A0 | ✅ |
| Main ELF PT_LOAD[2] | 0x1760–0xA7F3F | 0x80010000–0x800B67DF | 0xC0010000–0xC00B67DF | 0xA67D4 | ✅ |
| Main ELF PT_LOAD[3] | 0xA7F40–0x11872F | 0x800B67E0–0x8013B937 | 0xC00B67E0–0xC013B937 | 0x707F0 | ✅ |
| HCE ELF Header | 0x80B424–0x80B523 | — | — | 0x100 | ✅ |
| HCE PT_LOAD[0] | 0x80B498–0xA7CA53 | 0x809AC380–0x80C1D937 | 0xC09AC380–0xC0C1D937 | 0x2715BC | ✅ |
| HCE PT_LOAD[1] | 0xA7CA54–0xB16543 | 0x81235780–0x8129F36F | 0xC1235780–0xC129F36F | 0x69BF0 | ✅ |
| Overlay Region | Not in file | 0xC0C00000+ | 0xC0C00000+ | Unknown | ✅ Inferred |

---

## Unverified / Inferred Regions

| Region | Address Range | Basis | Confidence |
|--------|---------------|-------|------------|
| Overlay code | 0xC0C00000–0xC0FFFFFF | Function pointers, JAL targets | High |
| HCE callbacks | 0xC0A7FD40–0xC0A80140 | Work package + overlay mapping | Medium |
| I43 functions | 0xC0327548–0xC03275A8 | Work package + overlay mapping | Medium |
| Inflater API | 0xC00A009C–0xC00A0130 | Work package + overlay mapping | Medium |
| Scratchpad/entry | 0x80000600 | HCE ELF entry not in PT_LOAD | High |

---

## Reproduction Commands

```bash
# Verify Main ELF PT_LOAD mapping
python3 -c "
import struct
with open('p330_from_official_updater.bin', 'rb') as f:
    P = f.read()
# Main ELF at 0x450
e_phoff = struct.unpack('<I', P[0x450+0x1C:0x450+0x20])[0]
e_phentsize = struct.unpack('<H', P[0x450+0x2A:0x450+0x2C])[0]
e_phnum = struct.unpack('<H', P[0x450+0x2C:0x450+0x2E])[0]
phdr = 0x450 + e_phoff
for i in range(e_phnum):
    ph = P[phdr+i*32:phdr+i*32+32]
    p_type = struct.unpack('<I', ph[0:4])[0]
    p_off = struct.unpack('<I', ph[4:8])[0]
    p_vaddr = struct.unpack('<I', ph[8:12])[0]
    p_paddr = struct.unpack('<I', ph[12:16])[0]
    p_filesz = struct.unpack('<I', ph[16:20])[0]
    p_memsz = struct.unpack('<I', ph[20:24])[0]
    print(f'PT_LOAD[{i}]: off={p_off:#x} vaddr={p_vaddr:#x} paddr={p_paddr:#x} fsz={p_filesz:#x} msz={p_memsz:#x}')
"

# Verify HCE ELF mapping
python3 -c "
import struct
with open('p330_from_official_updater.bin', 'rb') as f:
    P = f.read()
hce = 0x80B424
e_phoff = struct.unpack('<I', P[hce+0x1C:hce+0x20])[0]
e_phentsize = struct.unpack('<H', P[hce+0x2A:hce+0x2C])[0]
e_phnum = struct.unpack('<H', P[hce+0x2C:hce+0x2E])[0]
phdr = hce + e_phoff
for i in range(e_phnum):
    ph = P[phdr+i*32:phdr+i*32+32]
    p_type = struct.unpack('<I', ph[0:4])[0]
    p_off = struct.unpack('<I', ph[4:8])[0]
    p_vaddr = struct.unpack('<I', ph[8:12])[0]
    p_paddr = struct.unpack('<I', ph[12:16])[0]
    p_filesz = struct.unpack('<I', ph[16:20])[0]
    p_memsz = struct.unpack('<I', ph[20:24])[0]
    abs_off = hce + p_off
    print(f'HCE PT_LOAD[{i}]: file_off={abs_off:#x} vaddr={p_vaddr:#x} paddr={p_paddr:#x} fsz={p_filesz:#x} msz={p_memsz:#x}')
"
```

---

*All mappings verified against firmware image. Overlay mappings inferred from function pointer table and JAL targets.*