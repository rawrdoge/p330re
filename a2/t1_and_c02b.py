#!/usr/bin/env python3
"""a2/t1_and_c02b.py — verify T1 record 6911 is a 256-permutation and re-derive
the 4 C02B JAL sites at candidate offsets 0x2BA4B4, 0x2BA5D8, 0x2BA6C0, 0x2BA74C."""
import struct

P = open('/workspace/p330re/p330_from_official_updater.bin','rb').read()
HEADER = 32
REC = 256

# === T1: record 6911 ===
# payload record 6911 starts at absolute offset = 32 + 6911*256
t1_off = HEADER + 6911 * REC
t1 = P[t1_off:t1_off+REC]
print(f"T1 at record 6911 (abs offset {hex(t1_off)}): {len(t1)} bytes")
print(f"  Distinct bytes: {len(set(t1))}/256")
print(f"  Is permutation: {len(set(t1))==256}")
print(f"  Min/max: {min(t1)}/{max(t1)}")
# Show first 32 bytes
print(f"  First 32: {t1[:32].hex()}")

# === C02B JAL sites (candidate offsets from brief) ===
# 4 JAL words at 0x2BA4B4, 0x2BA5D8, 0x2BA6C0, 0x2BA74C
# JAL encoding: 0x08000000 | (target >> 2)  where target is 26-bit (bits 27-2)
# So target = (word & 0x03FFFFFF) << 2  (with MSB implicit from PC upper bits)
# For MIPS32, JAL target = (PC & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
# The brief says they "conditionally target 0xC0327548 if the caller PC is in a 0xC... region"
# 0xC0327548 >> 2 = 0x300C9D52; JAL word = 0x08000000 | 0x300C9D52 = 0x380C9D52
# Wait: JAL is 0x08000000 + (target>>2) with target 28-bit.
# 0xC0327548 = 0b1100 0000 0011 0010 0111 0101 0100 1000
# >>2 = 0b0011 0000 0000 1100 1001 1101 0101 0010 = 0x300C9D52
# JAL = 0x08000000 | 0x300C9D52 = 0x380C9D52

print("\n=== C02B JAL sites in P ===")
sites = [0x2BA4B4, 0x2BA5D8, 0x2BA6C0, 0x2BA74C]
for off in sites:
    if off + 4 <= len(P):
        word = struct.unpack_from('<I', P, off)[0]
        # Decode as MIPS32 instruction
        opcode = word >> 26
        if opcode == 0x03:  # JAL
            targ26 = word & 0x03FFFFFF
            # The upper 4 bits come from PC[31:28] of the JAL instruction
            # PC of JAL = off + 4 (MIPS delay slot semantics, but target computed from PC of JAL)
            # For absolute target: (PC & 0xF0000000) | (targ26 << 2)
            pc = off + 4  # PC at which target is computed
            target = (pc & 0xF0000000) | (targ26 << 2)
            print(f"  {hex(off):10s}: JAL word={word:08X}  targ26={targ26:08X}  PC={pc:08X}  target={hex(target)}")
            if target == 0xC0327548:
                print(f"    -> MATCHES I43_MonitorCmd @ 0xC0327548")
            else:
                print(f"    -> TARGETS {hex(target)} (not 0xC0327548)")
        else:
            print(f"  {hex(off):10s}: word={word:08X}  NOT JAL (opcode={hex(opcode)})")
    else:
        print(f"  {hex(off):10s}: OUT OF BOUNDS")

# Also check if there are JALs to 0xC0327548 anywhere near
print("\n=== Searching for JAL to 0xC0327548 in P ===")
# JAL to 0xC0327548 has word = 0x08000000 | (0xC0327548 >> 2) with PC upper bits = 0xC
# But PC upper bits depend on where the JAL is.
# Let's just scan for JAL instructions and decode their targets.
matches = []
for off in range(0, len(P)-4, 4):
    word = struct.unpack_from('<I', P, off)[0]
    opcode = word >> 26
    if opcode == 0x03:  # JAL
        targ26 = word & 0x03FFFFFF
        pc = off + 4
        target = (pc & 0xF0000000) | (targ26 << 2)
        if target == 0xC0327548:
            matches.append((off, word, pc))
            if len(matches) <= 20:
                print(f"  {hex(off)}: JAL {word:08X} -> {hex(target)} (PC={hex(pc)})")
print(f"\nTotal JAL -> 0xC0327548 found: {len(matches)}")

# Also scan for JALR/JR to register targets (not relevant)
# And look for the specific function I43_MonitorCmd if it has a prologue
print("\n=== Checking P[0xC0327548 - 0x80000000] if mapped ===")
# The main ELF maps vaddr 0x80010000 at file offset 0x1BB0
# So file_offset = 0x1BB0 + (vaddr - 0x80010000)
# If I43_MonitorCmd is at 0xC0327548, that's NOT in the main ELF's 0x80010000 segment.
# The brief says "caller image mapping is unresolved" — 0xC... is likely HCE address space.
# The HCE ELF at 0x80b424 has LOAD at vaddr 0x809ac380 (file off 0x80b498)
# So HCE vaddr base 0x809ac380 maps to file 0x80b498
# 0xC0327548 - 0x809ac380 = 0x3F97B1C8 — way outside.
# 0xC0327548 is likely a different image/overlay (the "system symbol map" mentions it).
# So the JAL sites at 0x2BA4B4 etc. are in MAIN ELF (vaddr ~0x80010000) but target 0xC...
# which means they CANNOT be direct JAL (26-bit only reaches 256MB).
# The brief says "conditionally target 0xC0327548 if the caller PC is in a 0xC... region"
# This implies the code at 0x2BA4B4 is NOT in the main ELF — it's in a 0xC... overlay.
# But 0x2BA4B4 is in the main image (file offset). So either:
# - The offsets 0x2BA4B4 etc are VMA addresses, not file offsets
# - Or the "caller PC is in 0xC region" means the JAL is in an overlay mapped at 0xC...
# Let's check what P[0x2BA4B4] actually is in context.

print("\n=== Context around 0x2BA400 region ===")
for off in [0x2BA4B0, 0x2BA4B4, 0x2BA5D8, 0x2BA6C0, 0x2BA74C]:
    ctx = P[off-16:off+16]
    print(f"  {hex(off)}: {ctx.hex()}")

# Also check if the 4 JALs are actually something else (data, not code)
# The brief says "Four raw MIPS JAL words... outside the main ELF PT_LOAD range"
# The main ELF PT_LOAD[2] is vaddr 0x80010000, file off 0x1BB0, filesz 0xA67D4 -> ends at 0x1BB0+0xA67D4=0xA8384
# 0x2BA4B4 > 0xA8384 — yes, OUTSIDE main ELF PT_LOAD.
# So these are in the "gap" between main ELF and HCE ELF (0xA8384 to 0x806DA0).
# The brief says "caller image mapping is unresolved" — they might be in an overlay mapped at 0xC...
# But as file offsets, they're just bytes in the candidate P.