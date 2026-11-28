#!/usr/bin/env python3
"""a2/elf_audit.py — independent ELF/segment audit of the P330 plaintext candidate.
Parses every embedded ELF header in the candidate, dumps PT_LOAD segments, and
flags integrity problems (out-of-range file offsets, overlap, sanity). All offsets
are ABSOLUTE file offsets in the 77.5 MiB candidate."""
import struct, json, sys

P = open('/workspace/p330re/p330_from_official_updater.bin','rb').read()
N = len(P)

def parse_elf(base):
    """base = absolute file offset of this ELF's \\x7fELF magic. Returns dict."""
    e = P[base:base+52]
    assert e[:4]==b'\x7fELF', (hex(base), e[:4])
    e_class, e_data = e[4], e[5]
    e_type, e_machine = struct.unpack_from('<HH', e, 16)
    e_entry = struct.unpack_from('<I', e, 24)[0]
    e_phoff, e_shoff = struct.unpack_from('<II', e, 28)
    e_flags = struct.unpack_from('<I', e, 36)[0]
    e_ehsize, = struct.unpack_from('<H', e, 40)
    e_phentsize, e_phnum = struct.unpack_from('<HH', e, 42)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', e, 46)
    phdrs = []
    for i in range(e_phnum):
        b = base + e_phoff + i*e_phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from('<IIIIIIII', P, b)
        phdrs.append(dict(type=p_type, off=base+p_offset, off_rel=p_offset,
                          vaddr=p_vaddr, paddr=p_paddr, filesz=p_filesz, memsz=p_memsz,
                          flags=p_flags, align=p_align))
    return dict(base=base, base_hex=hex(base), eclass=e_class, data=e_data,
                type=e_type, machine=e_machine, entry=e_entry, phoff=e_phoff,
                shoff=e_shoff, flags=e_flags, phnum=e_phnum, shnum=e_shnum,
                shstrndx=e_shstrndx, phdrs=phdrs,
                problems=check(base, e_phnum, phdrs))

def check(base, phnum, phdrs):
    probs = []
    for i,h in enumerate(phdrs):
        if h['type']!=1:  # only LOAD has file mapping
            continue
        end = h['off'] + h['filesz']
        if h['off'] < base:
            probs.append(f"ph[{i}] p_offset underflows ELF base ({hex(h['off'])}<{hex(base)})")
        if end > N:
            probs.append(f"ph[{i}] file range exceeds image: {hex(h['off'])}+{hex(h['filesz'])}={hex(end)} > {hex(N)}")
    # overlap among LOAD segs
    loads=[h for h in phdrs if h['type']==1]
    for a in range(len(loads)):
        for b in range(a+1,len(loads)):
            A,B=loads[a],loads[b]
            if A['off'] < B['off']+B['filesz'] and B['off'] < A['off']+A['filesz']:
                probs.append(f"LOAD[{a}] and LOAD[{b}] file ranges overlap")
    return probs

def main():
    # find all \\x7fELF
    offs=[]; o=0
    while True:
        i=P.find(b'\x7fELF',o)
        if i<0: break
        offs.append(i); o=i+1
    print(f"embedded ELF headers: {len(offs)}  at {['%x'%o for o in offs]}\n")
    out=[]
    for o in offs:
        try:
            d=parse_elf(o)
        except Exception as ex:
            print(f"  ELF@{hex(o)}: PARSE FAILED {ex!r}")
            out.append(dict(base=hex(o), parse_failed=repr(ex))); continue
        print(f"ELF @ {hex(d['base'])}  ELF{d['eclass']}/LE  type={d['type']}(DYN)"
              f" mach=0x{d['machine']:x} entry={hex(d['entry'])} phnum={d['phnum']} shnum={d['shnum']} flags=0x{d['flags']:x}")
        for i,h in enumerate(d['phdrs']):
            fn = {1:'LOAD',2:'DYNAMIC',3:'INTERP',4:'NOTE',6:'PHDR',7:'TLS','8':'RELOC'}.get(h['type'], hex(h['type']))
            rwx=''.join([ 'R' if h['flags']&4 else '-', 'W' if h['flags']&2 else '-', 'X' if h['flags']&1 else '-' ])
            print(f"   [{i}] {fn:7s} vaddr={hex(h['vaddr'])} off={hex(h['off'])} filesz={hex(h['filesz'])} memsz={hex(h['memsz'])} {rwx} align={h['align']}")
        if d['problems']:
            print("   PROBLEMS:")
            for pr in d['problems']: print("     -",pr)
        else:
            print("   integrity: OK (LOAD ranges in-bounds, no overlap)")
        out.append({k:d[k] for k in ('base_hex','eclass','data','type','machine','entry','phoff','shoff','flags','phnum','shnum','shstrndx','problems')})
    json.dump(out, open('/workspace/p330re/a2/elf_audit.json','w'), indent=2)
    print(f"\nwrote a2/elf_audit.json")

if __name__=='__main__':
    main()
