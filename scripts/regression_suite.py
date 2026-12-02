#!/usr/bin/env python3
"""Round-8 spine. rc=0 GREEN: all six groups EXECUTED against real images and passed.
rc=2 YELLOW: images absent -> structural subsets only; image groups explicitly NOT RUN.
rc=1 RED: any executed check failed, any mutant survived, or any group BLOCKED.
The summary prints only what was measured this run. No claim is read from a register."""
from __future__ import annotations
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from re_common import jwrite, now, sha256_file
import re_groups

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--group", action="append", choices=list(re_groups.GROUPS))
    ap.add_argument("--timeout", type=int, default=1200)
    args = ap.parse_args()
    root = Path(__file__).resolve().parent.parent
    enc = root / "p330_unmodified_firmware.bin"
    cand = root / "p330_from_official_updater.bin"
    present = enc.exists() and cand.exists()
    out = root / "reports"
    ctx = {"root": root, "enc": enc, "cand": cand, "out": out,
           "images_present": present, "timeout": args.timeout,
           "structural_only": not present, "write_evidence": True}
    selected = args.group or list(re_groups.GROUPS)
    results = []
    for name in selected:
        if not present and name in re_groups.IMAGE_GROUPS:
            results.append({"group": name, "status": "NOT_RUN", "executed": False, "checks": [],
                            "check_count": 0, "failures": 0,
                            "measured": {"reason": "firmware images absent locally"}})
            print("[NOT_RUN] %s (images absent)" % name)
            continue
        r = re_groups.GROUPS[name](ctx)
        results.append(r)
        for c in r["checks"]:
            print("[%s] %s: %s" % ("PASS" if c["passed"] else "FAIL", c["id"], c["desc"]))
        print("GROUP %s: %s (%d checks, %d failures)" %
              (name, r["status"], r["check_count"], r["failures"]))
    executed = [r for r in results if r["executed"]]
    failed = [r for r in executed if r["status"] != "PASS"]
    total_checks = sum(r["check_count"] for r in results)
    total_fail = sum(r["failures"] for r in results)
    src = {}
    if present:
        src = {"enc_sha256": sha256_file(enc), "cand_sha256": sha256_file(cand)}
    report = {"timestamp": now(), "images_present": present, "source_hashes": src,
              "groups": results, "totals": {"checks": total_checks, "failures": total_fail,
                                           "groups_executed": len(executed), "groups_failed": len(failed)}}
    jwrite(out / "regression_results.json", report)
    print("-" * 72)
    if not present:
        notrun = [r["group"] for r in results if not r["executed"]]
        print("YELLOW (rc=2): spine self-consistency only. NOT RUN against firmware: %s" % ", ".join(notrun))
        print("Structural checks executed: %d, failures: %d. Obtain hash-pinned images and re-run." %
              (total_checks, total_fail))
        sys.exit(1 if total_fail else 2)
    if failed:
        print("RED (rc=1): %d executed checks failed across groups: %s" %
              (total_fail, ", ".join(r["group"] for r in failed)))
        print("Adjudicate in the ledger before building on the affected claims.")
        sys.exit(1)
    mut = next((r for r in results if r["group"] == "mutation_tests"), None)
    nc = next((r for r in results if r["group"] == "cipher_negative_control"), None)
    print("GREEN (rc=0): %d checks executed against real images, 0 failures." % total_checks)
    print("  sources: enc=%s cand=%s" % (src["enc_sha256"][:12], src["cand_sha256"][:12]))
    if mut:
        print("  mutation controls: %s mutants, %s killed (measured this run)" %
              (mut["measured"].get("mutants_total"), mut["measured"].get("killed")))
    if nc:
        m = nc["measured"]
        print("  cipher negative control: encrypted string hits=%s, valid ELF=%s (scanned this run);"
              " candidate control pinned=%s/%s, ELF=%s (partial-set snapshot)" %
              (m.get("enc_string_hits"), m.get("enc_valid_elf_headers"),
               m.get("candidate_pinned_found"), m.get("candidate_pinned_total"), m.get("candidate_elf_valid")))
    sys.exit(0)

if __name__ == "__main__":
    main()