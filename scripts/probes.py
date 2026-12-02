#!/usr/bin/env python3
"""Executable falsifier probes (cheap) + deep derivation scans (host-run).
Usage: probes.py {src-hash enc|cand | evid-fresh --id ID | phdr-offsets | own-range |
                 t1-record | hash-window | round-const-scan | phdr-dump}"""
from __future__ import annotations
import json, struct, sys
from pathlib import Path
from re_common import (PIN_ENC_SHA, PIN_CAND_SHA, PIN_SIZE, T1_FILE_OFF,
                       sha256_file, jload, parse_elf32, now, jwrite)

ROOT = Path(__file__).resolve().parent.parent
ENC = ROOT / "p330_unmodified_firmware.bin"
CAND = ROOT / "p330_from_official_updater.bin"

# REAL excerpt read by actual execution this session: cand[0x38F78:0x38FD8] (96 bytes).
HASH_WINDOW_OFF = 0x38F78
HASH_WINDOW_HEX = (
    "ffffe72400000dad0400c624f2ffe104040008252efd00104800b98f32100a3c"
    "4567083ccdef063cba98023c765449350123073589abc534fedc4334140089ac"
    "080087ac0c0085ac100083ac040080ac0800e003000080acd0ffbd272400b5af")

def _lui_ori_pairs(buf, start, end):
    """Yield (lui_off, ori_off, value, rt) for LUI/ORI constructions within [start,end)."""
    words = {}
    for o in range(start, end - 3, 4):
        words[o] = struct.unpack_from("<I", buf, o)[0]
    for o, w in words.items():
        if (w >> 26) == 0x0F:
            hi = w & 0xFFFF; rt = (w >> 16) & 31
            for o2 in range(o + 4, min(o + 40, end - 3), 4):
                w2 = words.get(o2, 0)
                if (w2 >> 26) == 0x0D and ((w2 >> 21) & 31) == rt:
                    yield o, o2, (hi << 16) | (w2 & 0xFFFF), (w2 >> 16) & 31

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "src-hash":
        which = sys.argv[2]
        p, pin = (ENC, PIN_ENC_SHA) if which == "enc" else (CAND, PIN_CAND_SHA)
        ok = p.exists() and p.stat().st_size == PIN_SIZE and sha256_file(p) == pin
        print(json.dumps({"file": p.name, "ok": ok})); sys.exit(0 if ok else 1)
    if cmd == "evid-fresh":
        eid = sys.argv[sys.argv.index("--id") + 1]
        e = jload(ROOT / "EVIDENCE_INDEX.json")[eid]
        outp = ROOT / e["output"]
        if not outp.exists():
            print("generated evidence absent"); sys.exit(1)
        data = jload(outp)
        src = ROOT / e["source"]["path"]
        if not src.exists() or sha256_file(src) != e["source"]["sha256_expected"]:
            print("source hash mismatch"); sys.exit(1)
        if data.get("source", {}).get("sha256") != e["source"]["sha256_expected"]:
            print("evidence stale"); sys.exit(1)
        for k, v in e.get("expected", {}).items():
            if data.get("measured", {}).get(k) != v:
                print("measured[%s] mismatch" % k); sys.exit(1)
        print("fresh"); sys.exit(0)
    if cmd == "phdr-offsets":
        buf = CAND.read_bytes()
        d = parse_elf32(buf, 0x450)
        offs = sorted(p["p_offset"] for p in d["phdrs"] if p["p_type"] == 1)
        pt3 = [p for p in d["phdrs"] if p["idx"] == 3]
        ok = offs == [0xB4, 0x15BC, 0x1760, 0xA7F40] and pt3 and pt3[0]["p_align"] == 0x95959585
        print(json.dumps({"pt_load_offsets": [hex(o) for o in offs],
                          "pt3_align": hex(pt3[0]["p_align"]) if pt3 else None, "ok": bool(ok)}))
        sys.exit(0 if ok else 1)
    if cmd == "own-range":
        start = 0x80000800
        ends = (0x8014AA58, 0x8014EA58)
        a, b = 0x804F093C, 0x80000600
        ok = all(a >= e for e in ends) and b < start
        print(json.dumps({"0x804F093C_above_both_ends": all(a >= e for e in ends),
                          "0x80000600_below_start": b < start, "ok": ok}))
        sys.exit(0 if ok else 1)
    if cmd == "t1-record":
        z = CAND.read_bytes()[T1_FILE_OFF:T1_FILE_OFF + 256]
        e = ENC.read_bytes()[T1_FILE_OFF:T1_FILE_OFF + 256]
        ok = z == b"\x00" * 256 and sorted(e) == list(range(256))
        print(json.dumps({"zero_record": z == b"\x00" * 256, "permutation": sorted(e) == list(range(256))}))
        sys.exit(0 if ok else 1)
    if cmd == "hash-window":
        buf = CAND.read_bytes()
        win = buf[HASH_WINDOW_OFF:HASH_WINDOW_OFF + 96]
        matches = win.hex() == HASH_WINDOW_HEX
        pairs = list(_lui_ori_pairs(buf, HASH_WINDOW_OFF, HASH_WINDOW_OFF + 96))
        vals = {v for _, _, v, _ in pairs}
        built = {0x67452301, 0xEFCDAB89, 0x10325476}
        fifth = any(v == 0xC3D2E1F0 for _, _, v, _ in pairs)
        jr = struct.unpack_from("<I", buf, HASH_WINDOW_OFF + 80)[0] == 0x03E00008
        ok = matches and built.issubset(vals) and not fifth and jr
        print(json.dumps({"excerpt_matches": matches, "constants_built_in_window": [hex(v) for v in sorted(vals)],
                          "sha1_fifth_word_in_window": fifth, "jr_ra_at_0x38FC8": jr, "ok": ok}))
        sys.exit(0 if ok else 1)
    if cmd == "round-const-scan":
        # DEEP derivation for R8-open-hash (host-run, ~tens of seconds). Measurement, not a gate.
        buf = CAND.read_bytes()
        targets = {"MD5_T0": 0xD76AA478, "MD5_T1": 0xE8C7B756,
                   "SHA1_K0": 0x5A827999, "SHA1_K1": 0x6ED9EBA1, "SHA1_K2": 0x8F1BBCDC, "SHA1_K3": 0xCA62C1D6,
                   "SHA256_K0": 0x428A2F98}
        result = {k: {"raw_le_offsets": [], "lui_ori_sites": []} for k in targets}
        for name, t in targets.items():
            needle = struct.pack("<I", t)
            i = buf.find(needle)
            while i != -1 and len(result[name]["raw_le_offsets"]) < 16:
                result[name]["raw_le_offsets"].append(hex(i)); i = buf.find(needle, i + 1)
        for o, o2, v, rt in _lui_ori_pairs(buf, 0, len(buf)):
            for name, t in targets.items():
                if v == t and len(result[name]["lui_ori_sites"]) < 16:
                    result[name]["lui_ori_sites"].append({"lui": hex(o), "ori": hex(o2)})
        outp = ROOT / "reports" / "hash_const_scan.json"
        jwrite(outp, {"timestamp": now(), "source_sha256": sha256_file(CAND), "measured": result})
        print(json.dumps(result, indent=2)); sys.exit(0)
    if cmd == "phdr-dump":
        buf = CAND.read_bytes()
        dump = {}
        for base in (0x450, 0x806DA0, 0x80B424):
            try:
                dump[hex(base)] = parse_elf32(buf, base)
            except ValueError as ex:
                dump[hex(base)] = {"error": str(ex)}
        outp = ROOT / "reports" / "phdr_dump.json"
        jwrite(outp, {"timestamp": now(), "source_sha256": sha256_file(CAND), "measured": dump})
        print(json.dumps(dump, indent=2)); sys.exit(0)
    print(__doc__); sys.exit(2)

if __name__ == "__main__":
    main()