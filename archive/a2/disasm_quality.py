#!/usr/bin/env python3
"""a2/disasm_quality.py — assess disassembly quality of main/HCE code segments."""
import math, struct

P = open('/workspace/p330re/p330_from_official_updater.bin','rb').read()

def entropy(data):
    if not data: return 0.0
    from collections import Counter
    c = Counter(data)
    n = len(data)
    return -sum((cnt/n)*math.log2(cnt/n) for cnt in c.values())

def find_prologues(data, base_vaddr):
    """Find MIPS function prologues: addiu sp,sp,-X ; sw ra,off(sp) ; sw fp,off(sp)"""
    prologs = []
    i = 0
    while i < len(data) - 8:
        w0 = struct.unpack_from('<I', data, i)[0]
        w1 = struct.unpack_from('<I', data, i+4)[0] if i+4 < len(data) else 0
        # addiu sp,sp,-imm (sp=$29): 0x27BDXXXX where XXXX is signed imm16
        if (w0 & 0xFC000000) == 0x27BD0000:
            imm = struct.unpack_from('<h', struct.pack('<I', w0))[0]
            if imm < 0 and imm >= -32768:
                # check next for sw ra,off(sp) = 0xAFBFXXXX (ra=$31)
                if (w1 & 0xFC000000) == 0xAFBF0000:
                    prologs.append((base_vaddr + i, imm, 'addiu sp,sp,imm + sw ra'))
                    i += 8
                    continue
        i += 4
    return prologs

# Main ELF code: PT_LOAD[2] vaddr=0x80010000, file off=0x1BB0, filesz=0xA67D4
main_code = P[0x1BB0:0x1BB0+0xA67D4]
print(f"=== MAIN CODE SEGMENT (vaddr 0x80010000, {len(main_code)} bytes) ===")
print(f"  Entropy: {entropy(main_code):.4f} bits/byte")
print(f"  Zero bytes: {main_code.count(0)} ({100*main_code.count(0)/len(main_code):.2f}%)")
prologs = find_prologues(main_code, 0x80010000)
print(f"  MIPS prologues found: {len(prologs)}")
for vaddr, imm, desc in prologs[:20]:
    print(f"    0x{vaddr:08X}: {desc} (sp={imm})")
if len(prologs) > 20:
    print(f"    ... and {len(prologs)-20} more")

# Main ELF tiny code: PT_LOAD[1] vaddr=0x80000180, off=0x1A0C, filesz=0x1A0
tiny_code = P[0x1A0C:0x1A0C+0x1A0]
print(f"\n=== TINY CODE SEGMENT (vaddr 0x80000180, {len(tiny_code)} bytes) ===")
print(f"  Entropy: {entropy(tiny_code):.4f}")
prologs2 = find_prologues(tiny_code, 0x80000180)
print(f"  Prologues: {len(prologs2)}")

# Main ELF vector/table: PT_LOAD[0] vaddr=0xBFC20000, off=0x504, filesz=0x1508
vec = P[0x504:0x504+0x1508]
print(f"\n=== VECTOR/TABLE SEGMENT (vaddr 0xBFC20000, {len(vec)} bytes) ===")
print(f"  Entropy: {entropy(vec):.4f}")
# Check for exception vector content (MIPS reset at 0xBFC00000)
print(f"  First 64 bytes: {vec[:64].hex()}")

# HCE ELF code: PT_LOAD[0] vaddr=0x809AC380, file off=0x80B498, filesz=0x2715BC
hce_code = P[0x80B498:0x80B498+0x2715BC]
print(f"\n=== HCE CODE SEGMENT (vaddr 0x809AC380, {len(hce_code)} bytes) ===")
print(f"  Entropy: {entropy(hce_code):.4f}")
print(f"  Zero bytes: {hce_code.count(0)} ({100*hce_code.count(0)/len(hce_code):.2f}%)")
prologs3 = find_prologues(hce_code, 0x809AC380)
print(f"  MIPS prologues found: {len(prologs3)}")
for vaddr, imm, desc in prologs3[:20]:
    print(f"    0x{vaddr:08X}: {desc} (sp={imm})")
if len(prologs3) > 20:
    print(f"    ... and {len(prologs3)-20} more")

# HCE data: PT_LOAD[1] vaddr=0x81235780, off=0xA7CA54, filesz=0x69BF0
hce_data = P[0xA7CA54:0xA7CA54+0x69BF0]
print(f"\n=== HCE DATA SEGMENT (vaddr 0x81235780, {len(hce_data)} bytes) ===")
print(f"  Entropy: {entropy(hce_data):.4f}")
print(f"  Zero bytes: {hce_data.count(0)} ({100*hce_data.count(0)/len(hce_data):.2f}%)")

# Overall: check for MIPS instruction density (valid opcode distribution)
def mips_opcode_dist(data):
    dist = {}
    for i in range(0, len(data)-3, 4):
        w = struct.unpack_from('<I', data, i)[0]
        op = w >> 26
        dist[op] = dist.get(op, 0) + 1
    return dist

print(f"\n=== MAIN CODE OPCODE DISTRIBUTION (top 15) ===")
d = mips_opcode_dist(main_code)
for op, cnt in sorted(d.items(), key=lambda x: -x[1])[:15]:
    name = {0:'SPECIAL', 1:'REGIMM', 2:'J', 3:'JAL', 4:'BEQ', 5:'BNE', 6:'BLEZ', 7:'BGTZ',
            8:'ADDI', 9:'ADDIU', 10:'SLTI', 11:'SLTIU', 12:'ANDI', 13:'ORI', 14:'XORI', 15:'LUI',
            32:'LB', 33:'LH', 34:'LWL', 35:'LW', 36:'LBU', 37:'LHU', 38:'LWR', 40:'SB', 41:'SH', 43:'SW'}.get(op, hex(op))
    print(f"  {op:3d} ({name:6s}): {cnt:6d} ({100*cnt/sum(d.values()):.2f}%)")

print(f"\n=== HCE CODE OPCODE DISTRIBUTION (top 15) ===")
d = mips_opcode_dist(hce_code)
for op, cnt in sorted(d.items(), key=lambda x: -x[1])[:15]:
    name = {0:'SPECIAL', 1:'REGIMM', 2:'J', 3:'JAL', 4:'BEQ', 5:'BNE', 6:'BLEZ', 7:'BGTZ',
            8:'ADDI', 9:'ADDIU', 10:'SLTI', 11:'SLTIU', 12:'ANDI', 13:'ORI', 14:'XORI', 15:'LUI',
            32:'LB', 33:'LH', 34:'LWL', 35:'LW', 36:'LBU', 37:'LHU', 38:'LWR', 40:'SB', 41:'SH', 43:'SW'}.get(op, hex(op))
    print(f"  {op:3d} ({name:6s}): {cnt:6d} ({100*cnt/sum(d.values()):.2f}%)")