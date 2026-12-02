#!/usr/bin/env python3
"""Independent ELF32-LE entrypoint audit for the P330 candidate image.

This tool deliberately distinguishes an ELF e_entry declaration from a
PT_LOAD-backed runtime address. It does not infer that an entry is executable,
loaded, or reachable merely because two ELF headers contain the same value.

Usage:
  python3 scripts/audit_elf_entrypoints.py p330_from_official_updater.bin
  python3 scripts/audit_elf_entrypoints.py IMAGE --allow-unpinned

All p_offset values are ELF-relative. absolute_file_offset = ELF base + p_offset.
PADDR is reported as an ELF field only; it is not interpreted as physical RAM.
"""
from __future__ import annotations
import argparse, hashlib, json, os, struct, sys
from dataclasses import dataclass, asdict
from typing import Any

EXPECTED_SHA256 = "39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518"
EXPECTED_SIZE = 81_264_928
IMAGES = {"small": 0x806DA0, "hce": 0x80B424}
ELF_MAGIC = b"\x7fELF"
PT_LOAD = 1
PF_X = 1

class AuditError(Exception):
    pass

@dataclass
class Segment:
    index: int
    p_type: int
    p_offset_elf_relative: int
    p_offset_file_absolute: int
    p_vaddr: int
    p_paddr_field: int
    p_filesz: int
    p_memsz: int
    p_flags: int
    p_align: int
    file_range_valid: bool
    memsz_ge_filesz: bool
    entry_in_memory: bool
    entry_in_file_backed_range: bool
    entry_segment_executable: bool

@dataclass
class Elf:
    name: str
    file_offset: int
    elf_class: int
    data_encoding: int
    e_type: int
    e_machine: int
    e_version: int
    e_entry: int
    e_phoff: int
    e_ehsize: int
    e_phentsize: int
    e_phnum: int
    phdr_table_valid: bool
    segments: list[Segment]
    entry_in_any_pt_load_memory: bool
    entry_in_any_file_backed_pt_load: bool
    entry_in_executable_pt_load: bool


def parse_elf(buf: bytes, name: str, base: int) -> Elf:
    if base < 0 or base + 52 > len(buf):
        raise AuditError(f"{name}: ELF header outside file at 0x{base:X}")
    if buf[base:base+4] != ELF_MAGIC:
        raise AuditError(f"{name}: no ELF magic at 0x{base:X}")
    ident = buf[base:base+16]
    elf_class, data, ident_version = ident[4], ident[5], ident[6]
    if (elf_class, data, ident_version) != (1, 1, 1):
        raise AuditError(f"{name}: expected ELF32 little-endian v1, got class={elf_class} data={data} ident_version={ident_version}")
    # ELF32 header, starting immediately after e_ident.
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
     e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from("<HHIIIIIHHHHHH", buf, base+16)
    if e_ehsize < 52:
        raise AuditError(f"{name}: invalid e_ehsize={e_ehsize}")
    if e_phentsize < 32:
        raise AuditError(f"{name}: invalid e_phentsize={e_phentsize}")
    ph_start = base + e_phoff
    ph_end = ph_start + e_phentsize * e_phnum
    table_valid = ph_start >= base and ph_end <= len(buf)
    if not table_valid:
        raise AuditError(f"{name}: program-header table out of file bounds [{ph_start:#x},{ph_end:#x})")
    segments: list[Segment] = []
    for i in range(e_phnum):
        off = ph_start + i * e_phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from("<IIIIIIII", buf, off)
        abs_start = base + p_offset
        abs_end = abs_start + p_filesz
        file_valid = abs_start >= base and abs_end <= len(buf)
        mem_ok = p_memsz >= p_filesz
        in_mem = p_type == PT_LOAD and p_vaddr <= e_entry < p_vaddr + p_memsz
        in_file = p_type == PT_LOAD and p_vaddr <= e_entry < p_vaddr + p_filesz
        executable = p_type == PT_LOAD and bool(p_flags & PF_X) and in_mem
        segments.append(Segment(i, p_type, p_offset, abs_start, p_vaddr, p_paddr,
                                p_filesz, p_memsz, p_flags, p_align, file_valid,
                                mem_ok, in_mem, in_file, executable))
    loads = [s for s in segments if s.p_type == PT_LOAD]
    return Elf(name, base, elf_class, data, e_type, e_machine, e_version,
               e_entry, e_phoff, e_ehsize, e_phentsize, e_phnum, table_valid,
               segments, any(s.entry_in_memory for s in loads),
               any(s.entry_in_file_backed_range for s in loads),
               any(s.entry_segment_executable for s in loads))


def overlaps(items: list[tuple[int, int, str]]) -> list[dict[str, Any]]:
    out = []
    for i, (a0, a1, an) in enumerate(items):
        for b0, b1, bn in items[i+1:]:
            if max(a0, b0) < min(a1, b1):
                out.append({"a": an, "b": bn, "overlap_start": hex(max(a0,b0)), "overlap_end_exclusive": hex(min(a1,b1))})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", nargs="?", default="p330_from_official_updater.bin")
    ap.add_argument("--allow-unpinned", action="store_true", help="analyze a non-pinned image, but report provenance mismatch")
    ap.add_argument("--json", dest="json_path", help="write machine-readable report")
    args = ap.parse_args()
    with open(args.image, "rb") as f:
        buf = f.read()
    sha = hashlib.sha256(buf).hexdigest()
    pin_ok = sha == EXPECTED_SHA256 and len(buf) == EXPECTED_SIZE
    if not pin_ok and not args.allow_unpinned:
        print(json.dumps({"status":"PROVENANCE_FAIL", "size":len(buf), "sha256":sha,
                          "expected_size":EXPECTED_SIZE, "expected_sha256":EXPECTED_SHA256}, indent=2))
        return 2
    try:
        parsed = [parse_elf(buf, name, base) for name, base in IMAGES.items()]
    except AuditError as exc:
        print(f"ELF_AUDIT_FAIL: {exc}", file=sys.stderr)
        return 1
    by_name = {e.name:e for e in parsed}
    all_seg = []
    for e in parsed:
        for s in e.segments:
            if s.p_type == PT_LOAD:
                all_seg.append((s.p_vaddr, s.p_vaddr+s.p_memsz, f"{e.name}.PT_LOAD[{s.index}]"))
    report: dict[str, Any] = {
        "id":"R8B-ELF-entrypoint-audit",
        "source":{"path":os.path.basename(args.image), "size":len(buf), "sha256":sha,
                  "expected_size":EXPECTED_SIZE, "expected_sha256":EXPECTED_SHA256,
                  "pinned_match":pin_ok},
        "conventions":{"p_offset":"ELF-relative; absolute file offset = ELF base + p_offset",
                        "p_paddr":"reported ELF field; not treated as physical address",
                        "entry_coverage":"PT_LOAD memory and file-backed coverage are separate tests"},
        "images":{},
        "cross_image":{},
        "cross_image_pt_load_vaddr_overlaps":overlaps(all_seg),
    }
    for e in parsed:
        report["images"][e.name] = {
            "elf_file_offset":hex(e.file_offset), "e_type":hex(e.e_type), "e_machine":hex(e.e_machine),
            "e_entry":hex(e.e_entry), "e_phoff":hex(e.e_phoff), "e_phnum":e.e_phnum,
            "entry_in_any_pt_load_memory":e.entry_in_any_pt_load_memory,
            "entry_in_any_file_backed_pt_load":e.entry_in_any_file_backed_pt_load,
            "entry_in_executable_pt_load":e.entry_in_executable_pt_load,
            "segments":[asdict(s) for s in e.segments],
        }
    small, hce = by_name["small"], by_name["hce"]
    report["cross_image"] = {
        "same_e_entry":small.e_entry == hce.e_entry,
        "small_e_entry":hex(small.e_entry), "hce_e_entry":hex(hce.e_entry),
        "same_entry_does_not_imply_same_image_or_runtime_backing":True,
        "both_entries_outside_their_own_pt_load_memory":not small.entry_in_any_pt_load_memory and not hce.entry_in_any_pt_load_memory,
        "both_entries_outside_their_own_file_backed_pt_load":not small.entry_in_any_file_backed_pt_load and not hce.entry_in_any_file_backed_pt_load,
    }
    report["status"] = "PASS" if pin_ok else "UNPINNED_ANALYSIS"
    report["interpretation"] = [
        "e_entry is a declared control-transfer address, not proof that the ELF itself supplies bytes at that address.",
        "If e_entry is outside every PT_LOAD memory range, an external loader, pre-existing trampoline, alias, or special loading convention is required; this tool does not choose among them.",
        "If two images share e_entry but their PT_LOAD ranges differ, that is a shared entry declaration, not proof of shared code or a common backing allocation.",
    ]
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.json_path:
        os.makedirs(os.path.dirname(args.json_path) or ".", exist_ok=True)
        with open(args.json_path, "w") as f:
            f.write(rendered + "\n")
    return 0 if pin_ok or args.allow_unpinned else 2

if __name__ == "__main__":
    raise SystemExit(main())
