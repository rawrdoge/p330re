#!/usr/bin/env python3
"""addr_map.py — segment/ownership map. SCALES ARE EXPLICIT ON EVERY ENTRY.

Constants below are ONLY those published in the R6 bootstrap / R6-audit.
Segment vaddrs for main.* are NOT statically known (R6 gives p_offset scale);
they are resolved from phdr bytes by probes.py phdr-dump and recorded as
generated evidence. Anything not byte-verified is None or an open question.

OPEN QUESTIONS RECORDED IN LEDGER (do not silently resolve here):
  R8-open-ph3-end:        audit end 0x8014AA58 vs derived end 0x8014EA58 (delta 0x4000)
  R8-open-ph3-provenance: main PT[3] is data@abs 0xA8390 (R6-addr-003), yet R6-img-002
                          'ph3 payload' starts at file 0x205EB4 -> ph3 cannot be main-ELF
                          phdr#3 under R6-addr-003; owning header unresolved.
  R8-open-own-A/B:        owners of 0x804F093C and 0x80000600 unresolved.
"""
from __future__ import annotations
import json, sys

MAIN_ELF_BASE = 0x450  # absolute file offset of main ELF header (R6-img-001)

# main.* entries: p_offset is ELF3-RELATIVE (R6-addr-003). abs_file = MAIN_ELF_BASE + p_offset.
# vaddr: None until parsed from bytes. DO NOT hand-fill.
MAIN_SEGMENTS = {
    "main.bootvec": {"scale": "ELF3_REL", "p_offset": 0xB4,    "abs_file": 0x504,   "vaddr": None},
    "main.pt1":     {"scale": "ELF3_REL", "p_offset": 0x15BC, "abs_file": 0x1A0C,  "vaddr": None},
    "main.code":    {"scale": "ELF3_REL", "p_offset": 0x1760, "abs_file": 0x1BB0,  "vaddr": None},
    "main.data":    {"scale": "ELF3_REL", "p_offset": 0xA7F40,"abs_file": 0xA8390, "vaddr": None},
}

# R6-img-002 published ph3 payload (provenance open, see above).
PH3 = {
    "scale_file": "FILE_ABS",
    "file_start": 0x205EB4,
    "file_end_exclusive": 0x35410C,
    "kseg0_base": 0x80000800,
    "fw_paddr_base": 0xC0000800,   # FIELD, not true phys (R6-addr-002)
    "published_end_audit": 0x8014AA58,
}
PH3_DERIVED_END = PH3["kseg0_base"] + (PH3["file_end_exclusive"] - PH3["file_start"])  # 0x8014EA58

HCE_ELF_FILE = 0x80B424          # R6-img-004 (file-absolute)
HCE_ENTRY_KSEG0 = 0x80000600     # R6-img-004 entry FIELD; runtime mapping UNPROVEN
CONTAINER_PHDR_FILE = 0x360344   # R6-img-005
VLC_MMIO = {"kseg1": 0xB9800000, "phys": 0x19800000}  # R6-vlc-001; real MMIO is KSEG1
MAIN_ENTRY = 0x80010000          # R6-img-001
THREADX_VECTORS = 0xBFC20000     # R6-img-001 (KSEG1)

class OutOfRange(ValueError):
    pass

def elf3_to_file(p_offset: int) -> int:
    return MAIN_ELF_BASE + p_offset

def file_to_elf3(abs_file: int) -> int:
    if abs_file < MAIN_ELF_BASE:
        raise OutOfRange("file offset 0x%X below main ELF base" % abs_file)
    return abs_file - MAIN_ELF_BASE

def ph3_file_to_kseg0(f: int) -> int:
    if not (PH3["file_start"] <= f < PH3["file_end_exclusive"]):
        raise OutOfRange("file 0x%X outside ph3 [0x%X,0x%X)" % (f, PH3["file_start"], PH3["file_end_exclusive"]))
    return PH3["kseg0_base"] + (f - PH3["file_start"])

def ph3_kseg0_to_file(a: int) -> int:
    if not (PH3["kseg0_base"] <= a < PH3_DERIVED_END):
        raise OutOfRange("kseg0 0x%X outside ph3 derived range" % a)
    return PH3["file_start"] + (a - PH3["kseg0_base"])

def ph3_fw_paddr_to_file(p: int) -> int:
    """fw_paddr is a FIELD (kseg0+0x40000000), not device memory."""
    return ph3_kseg0_to_file(p - 0x40000000)

def ownership_kseg0(a: int) -> dict:
    """Returns per-segment membership facts. NEVER asserts an unproven owner."""
    ph3_derived = PH3["kseg0_base"] <= a < PH3_DERIVED_END
    ph3_audit = PH3["kseg0_base"] <= a < PH3["published_end_audit"]
    return {
        "addr": a, "domain": "KSEG0",
        "ph3_member_derived_end": ph3_derived,
        "ph3_member_audit_end": ph3_audit,
        "ph3_ownership": "MEMBER" if (ph3_derived and ph3_audit) else "EXCLUDED",
        "resolved_owner": None,  # unresolved until R8-open-own-* closed with byte evidence
        "note": "membership != ownership; owner requires image/segment/translation/raw-bytes evidence",
    }

if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--ownership":
        print(json.dumps(ownership_kseg0(int(sys.argv[2], 0)), indent=2))
    else:
        print(json.dumps({"ph3_derived_end": hex(PH3_DERIVED_END),
                          "ph3_audit_end": hex(PH3["published_end_audit"]),
                          "discrepancy": hex(PH3_DERIVED_END - PH3["published_end_audit"])}, indent=2))