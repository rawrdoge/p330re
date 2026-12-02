#!/usr/bin/env python3
"""Strict ledger CI: schema v2 + evidence freshness + dependency walk + executable falsifier probes.
rc=0 pass; rc=1 violations; rc=2 images absent (image-derived evidence unverifiable this run)."""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledger_schema
from re_common import jload

def main():
    root = Path(__file__).resolve().parent.parent
    present = (root / "p330_unmodified_firmware.bin").exists() and (root / "p330_from_official_updater.bin").exists()
    ledger = jload(root / "MASTER_CLAIMS_LEDGER.json")
    eindex = jload(root / "EVIDENCE_INDEX.json")
    opts = {"check_files": present, "run_probes": present,
            "allow_missing_generated": not present, "probe_timeout": 120}
    errs, warns = ledger_schema.validate(ledger, eindex, root, opts)
    for w in warns:
        print("WARN:", w)
    if errs:
        print("LEDGER CI FAILED (%d):" % len(errs))
        for e in errs:
            print("  [%s] %s: %s" % (e["code"], e["claim"], e["msg"]))
        sys.exit(1)
    if not present:
        print("LEDGER CI YELLOW (rc=2): structural invariants pass; image-derived evidence and")
        print("falsifier probes NOT EXECUTED (images absent). Not a fitness statement.")
        sys.exit(2)
    n_est = sum(1 for c in ledger["claims"] if c["status"] == "established")
    print("LEDGER CI PASS: %d claims, %d established — each with evidence, fresh source hashes," %
          (len(ledger["claims"]), n_est))
    print("dependency walk, and an executable falsifier probe that returned its expected rc this run.")
    sys.exit(0)

if __name__ == "__main__":
    main()