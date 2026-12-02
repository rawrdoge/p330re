#!/usr/bin/env python3
"""Audit candidate MIPS J-format call sites under the reported ph3 VMA mapping.

Important: this script does NOT establish that the proposed ph3 mapping is the
correct owner. It checks alignment/opcode/target arithmetic conditionally on:
  file 0x205EB4 <-> VMA 0x80000800
The mapping provenance remains an independent open claim.

Usage:
  python3 scripts/audit_mips_jal_sites.py p330_from_official_updater.bin
  python3 scripts/audit_mips_jal_sites.py IMAGE --allow-unpinned
"""
from __future__ import annotations
import argparse, hashlib, json, os, struct, sys

PIN = "39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518"
SIZE = 81_264_928
FILE_BASE = 0x205EB4
VMA_BASE = 0x80000800
FILE_END = 0x35410C
CANDIDATES = {
    "I43_MonitorCmd": [0x2BA4B4, 0x2BA5D8, 0x2BA6C0, 0x2BA74C],
    "inflate_target": [0x2D0A94, 0x2D0AB4],
}
EXPECTED_WORDS = {"I43_MonitorCmd": 0x0C0C9D52, "inflate_target": 0x0C13C24F}
EXPECTED_TARGETS = {"I43_MonitorCmd": 0x80327548, "inflate_target": 0x804F093C}


def decode_jal(word: int, pc: int) -> dict:
    opcode = (word >> 26) & 0x3F
    target = ((pc + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
    return {"opcode": opcode, "is_jal": opcode == 3, "target_kseg0": target}


def file_to_vma(off: int) -> int:
    if not (FILE_BASE <= off < FILE_END):
        raise ValueError(f"file offset 0x{off:X} outside proposed ph3 range")
    return VMA_BASE + (off - FILE_BASE)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", nargs="?", default="p330_from_official_updater.bin")
    ap.add_argument("--allow-unpinned", action="store_true")
    ap.add_argument("--json", dest="json_path")
    args = ap.parse_args()
    with open(args.image, "rb") as f:
        buf = f.read()
    digest = hashlib.sha256(buf).hexdigest()
    pin_ok = len(buf) == SIZE and digest == PIN
    if not pin_ok and not args.allow_unpinned:
        print(json.dumps({"status":"PROVENANCE_FAIL", "size":len(buf), "sha256":digest,
                          "expected_size":SIZE, "expected_sha256":PIN}, indent=2))
        return 2
    results = {}
    errors = []
    for group, offsets in CANDIDATES.items():
        entries = []
        for off in offsets:
            if off & 3:
                errors.append(f"unaligned candidate file offset 0x{off:X}")
                continue
            if off < 0 or off + 4 > len(buf):
                errors.append(f"candidate outside file 0x{off:X}")
                continue
            word = struct.unpack_from("<I", buf, off)[0]
            pc = file_to_vma(off)
            dec = decode_jal(word, pc)
            entries.append({"file_offset_abs":hex(off), "raw_word":hex(word),
                            "pc_vma_assuming_ph3":hex(pc), "opcode":dec["opcode"],
                            "is_jal":dec["is_jal"], "decoded_target_kseg0":hex(dec["target_kseg0"]),
                            "expected_word":hex(EXPECTED_WORDS[group]),
                            "word_matches_expected":word == EXPECTED_WORDS[group],
                            "target_matches_expected":dec["is_jal"] and dec["target_kseg0"] == EXPECTED_TARGETS[group],
                            "context_hex":buf[max(0,off-8):min(len(buf),off+12)].hex()})
        results[group] = entries
    # Scan only aligned words in the proposed ph3 file interval. These are
    # candidate instruction-word hits, not proven instructions until disassembled.
    scans = {}
    for group, target in EXPECTED_TARGETS.items():
        hits = []
        start = FILE_BASE + ((-FILE_BASE) & 3)
        for off in range(start, min(FILE_END, len(buf)-3), 4):
            word = struct.unpack_from("<I", buf, off)[0]
            if (word >> 26) != 3:
                continue
            pc = VMA_BASE + (off - FILE_BASE)
            if decode_jal(word, pc)["target_kseg0"] == target:
                hits.append({"file_offset_abs":hex(off), "pc_vma_assuming_ph3":hex(pc), "word":hex(word)})
        scans[group] = hits
    report = {
        "id":"EVID-R8B-mips-jal-audit",
        "source":{"path":os.path.basename(args.image), "size":len(buf), "sha256":digest,
                  "pinned_match":pin_ok, "expected_sha256":PIN},
        "mapping_assumption":{"file_start":hex(FILE_BASE), "file_end_exclusive":hex(FILE_END),
                               "vma_start":hex(VMA_BASE), "provenance":"UNRESOLVED; results are conditional"},
        "target_domain_note":"MIPS J-format target is computed from the caller's VMA PC. For this proposed KSEG0 mapping the targets are 0x80327548 and 0x804F093C. Symbol-table fw_paddr fields 0xC0327548/0xC04F093C are corresponding +0x40000000 fields, not the JAL's runtime PC-domain target.",
        "candidate_sites":results,
        "aligned_region_scan_candidate_hits":scans,
        "errors":errors,
        "status":"PASS_CONDITIONAL_MAPPING" if pin_ok and not errors else ("UNPINNED_ANALYSIS" if args.allow_unpinned else "FAIL"),
        "limitations":["The ph3 mapping provenance is unresolved.",
                       "Opcode/alignment/target arithmetic does not prove the word is executed code.",
                       "A disassembler and surrounding control-flow analysis are still required.",
                       "The aligned scan can include data words that happen to encode JAL."]
    }
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.json_path:
        os.makedirs(os.path.dirname(args.json_path) or ".", exist_ok=True)
        with open(args.json_path, "w") as f:
            f.write(rendered + "\n")
    return 0 if pin_ok and not errors else (0 if args.allow_unpinned else 1)

if __name__ == "__main__":
    raise SystemExit(main())
