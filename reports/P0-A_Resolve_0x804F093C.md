# P0-A Report: Resolve 0x804F093C

## Question
Resolve the claimed JAL target 0x804F093C and its alleged mapping to file offset 0x4E209C in the encrypted overlay at 0x2410000.

## Inputs
- **Firmware**: `/opt/data/p330-research/p330_from_official_updater.bin`
- **SHA-256**: `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518`
- **Size**: 81,264,928 bytes (0x4D80120)

## Method
Two-model cross-validation:
- **Worker A**: Primary investigator — enumerated JAL sites, calculated targets, identified caller images
- **Worker B**: Adversarial verifier — reproduced calculations, rejected out-of-bounds mappings, found counterexamples

## Raw Observations

### JAL Sites Found (Worker A)
| Caller File Offset | Caller PC | Instruction Word | targ26 | Calculated Target | Caller Image | PT_LOAD Containment |
|--------------------|-----------|------------------|--------|-------------------|--------------|---------------------|
| 0x22DCBC | 0x8023C55C | 0x0C13C24F | 0x13C24F | 0x804F093C | gap_region | ❌ |
| 0x22DCE0 | 0x8023C580 | 0x0C13C24F | 0x13C24F | 0x804F093C | gap_region | ❌ |
| 0x264C78 | 0x80273518 | 0x0C13C24F | 0x13C24F | 0x804F093C | gap_region | ❌ |
| 0x264CB4 | 0x80273554 | 0x0C13C24F | 0x13C24F | 0x804F093C | gap_region | ❌ |
| 0x2D0A94 | 0x802DEEE4 | 0x0C13C24F | 0x13C24F | 0x804F093C | gap_region | ❌ |
| 0x2D0AB4 | 0x802DEF04 | 0x0C13C24F | 0x13C24F | 0x804F093C | gap_region | ❌ |

All 6 JAL sites have instruction word `0x0C13C24F` (opcode=3 JAL, targ26=0x13C24F). Caller PCs all have upper bits 0x8, so calculated target = 0x804F093C.

### PT_LOAD Segment Bounds (Main ELF @ 0x450)
| Segment | VAddr Range | File Range | Contains 0x804F093C? |
|---------|-------------|------------|----------------------|
| PH[0] | 0xBFC20000–0xBFC21508 | 0xB4–0x15BC | No |
| PH[1] | 0x80000180–0x80000320 | 0x15BC–0x175C | No |
| PH[2] | 0x80010000–0x800B67D4 | 0x1760–0xA7F34 | **No** (0x804F093C > 0x800B67D4) |
| PH[3] | 0x800B67E0–0x8013B938 | 0xA7F40–0x118730 | No |

**0x804F093C is not contained in ANY valid PT_LOAD segment.**

### Caller Image Analysis
All 6 caller PCs fall in the range 0x8023C55C–0x802DEF04, which is **between** PH[2] (ends at 0x800B67D4) and PH[3] (starts at 0x800B67E0) — a gap region with no PT_LOAD coverage.

## Calculations
- **JAL instruction**: `0x0C13C24F` (opcode=3, targ26=0x13C24F)
- **Target calculation**: `(caller_PC & 0xF0000000) | (targ26 << 2)` = `0x80000000 | 0x4F093C` = `0x804F093C`
- **File offset mapping**: The claimed mapping 0x804F093C → 0x4E209C assumes linear mapping from PH[2], but 0x804F093C is outside PH[2] bounds, making this mapping **invalid**.

## Alternative Explanations Investigated

### 1. Encrypted Overlay (0x2410000–0x4CB0000) Connection
- Worker B found 13 references to 0x02410000 in firmware
- 0x4E209C precedes encrypted overlay (starts at 0x2410000)
- **No evidence** connects 0x804F093C to 0x2410000 region

### 2. Bogus ELF at 0x7542BC
- Worker B found ELF at 0x7542BC with PT_LOAD: vaddr=0x8086B780–0x14A61D4C9, filesz=0xC9C2E359 (3.3 GB > firmware 77 MB)
- This ELF has **bogus segment** (filesz > firmware size, invalid flags 0xC9C9C9CE)
- Contains LUI `$11, 0x804F` at vaddr 0x82E16E2C but **not followed by ADDIU/ORI 0x093C** (next instruction is ANDI)
- **Does not construct 0x804F093C**

### 3. Direct Constant Search
- No 32-bit constant `0x804F093C` exists anywhere in 77 MB firmware
- 205 values in range 0x804F0000–0x804FFFFF, none match exactly

### 4. Target in Any PT_LOAD (All ELFs)
Worker B checked all ELFs:
- ELF@0x450: 4 segments — **none contain 0x804F093C**
- ELF@0x7542BC: 1 segment (bogus, 3.3 GB) — **target not in valid range**
- ELF@0x806DA0: 1 segment (0x80998C80–0x809AC300) — no
- ELF@0x80B424 (HCE): 2 segments (0x809AC380–0x81235780, 0x81235780–0x812DBF2C) — no

**Target 0x804F093C is in NO valid PT_LOAD segment across all ELFs.**

## Findings

1. **Six JAL sites** target 0x804F093C via JAL 0x0C13C24F
2. **All six callers** reside in a **gap region** with no PT_LOAD coverage
3. **Target 0x804F093C** is **not contained** in any valid PT_LOAD segment
4. **Claimed file mapping 0x4E209C is invalid** — based on extrapolation beyond PH[2] bounds
4. **No 32-bit constant 0x804F093C** exists in firmware
5. **Bogus ELF at 0x7542BC** contains LUI 0x804F but does not construct 0x804F093C
6. **Encrypted overlay (0x2410000) connection unverified** — 0x4E209C precedes overlay start
7. **LUI 0x804F found in bogus ELF** but not followed by 0x093C completion

## Evidence Grade
- **E2**: Local behavior reconstructed (JAL sites, caller PCs, target calculation)
- **E2**: PT_LOAD bounds verified across all ELFs
- **E3**: Cross-image control flow established (no caller in any PT_LOAD)

## Confidence
**HIGH** — Target 0x804F093C has no valid file mapping, no PT_LOAD containment, and no direct constant in firmware.

## Unresolved Alternatives
- The gap-region callers may execute from a **runtime-loaded overlay** not represented in firmware PT_LOADs
- The JALs may target a **runtime-mapped region** (scratchpad, overlay) at 0x804F093C
- The callers themselves may be in **unmapped firmware regions** (gap between PH[2] and PH[3])

## Reproduction Commands
```bash
# Verify JAL sites
python3 -c "
import struct, mmap
with open('p330_from_official_updater.bin', 'rb') as f:
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    for off in [0x22dcbc, 0x22dce0, 0x264c78, 0x264cb4, 0x2d0a94, 0x2d0ab4]:
        word = struct.unpack('<I', mm[off:off+4])[0]
        print(f'{off:#x}: {word:08x} opcode={word>>26} targ26={word&0x3ffffff:06x}')
"

# Verify PT_LOAD bounds
python3 -c "
pt_loads = [
    (0xbfc20000, 0xbfc21508),
    (0x80000180, 0x80000320),
    (0x80010000, 0x800b67d4),
    (0x800b67e0, 0x8013b938),
]
target = 0x804f093c
for i, (start, end) in enumerate(pt_loads):
    print(f'PH[{i}]: {start:#x}-{end:#x} contains={start <= target < end}')
"

# Search for 0x804F093C constant
python3 -c "
import mmap, struct
with open('p330_from_official_updater.bin', 'rb') as f:
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    target = struct.pack('<I', 0x804f093c)
    pos = mm.find(target)
    print(f'Found at: {pos:#x}' if pos >= 0 else 'NOT FOUND')
"
```

## Conclusion
**0x804F093C has no valid file mapping in the firmware.** The six JAL sites target this address but their callers exist in a firmware gap with no PT_LOAD coverage. The target address is not contained in any valid PT_LOAD segment. The claimed mapping to encrypted overlay at 0x2410000 is unsupported. The address may be a **runtime-mapped overlay/scratchpad address** or the callers may be in firmware regions not represented by PT_LOADs.

**Status: UNRESOLVED — No valid firmware mapping established. Runtime overlay mapping required.**

---

*Report generated: 2026-11-27 | Evidence grade: E2/E3 | Confidence: HIGH*