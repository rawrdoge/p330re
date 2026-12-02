#!/usr/bin/env python3
"""Generate docs views from the ledger (single source of truth). Views embed the ledger hash;
ledger_ci flags stale views. Never hand-edit generated views."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from re_common import jload, sha256_file

ROOT = Path(__file__).resolve().parent.parent
ledger = jload(ROOT / "MASTER_CLAIMS_LEDGER.json")
lsha = sha256_file(ROOT / "MASTER_CLAIMS_LEDGER.json")
header = "<!-- GENERATED from MASTER_CLAIMS_LEDGER.json sha256:%s — do not hand-edit -->\n" % lsha

rows = [c for c in ledger["claims"] if c["status"] in ("falsified", "retired", "superseded")]
lines = [header, "# Retired / falsified / superseded claims\n",
         "| ID | Status | Statement | Pointer / reason |", "|---|---|---|---|"]
for c in rows:
    ptr = ", ".join(c.get("falsified_by", [])) or c.get("superseded_by") or c.get("retired_reason", "")
    lines.append("| %s | %s | %s | %s |" % (c["id"], c["status"], c["statement"].replace("|", "\\|"), ptr.replace("|", "\\|")))
(ROOT / "docs").mkdir(exist_ok=True)
(ROOT / "docs" / "RETIRED_CLAIMS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

rr = ROOT / "reports" / "regression_results.json"
spine = jload(rr) if rr.exists() else None
open_rows = sorted([c for c in ledger["claims"] if c["status"] == "open"],
                   key=lambda c: c.get("priority", 99))
r8 = [header, "# Round 8 — status (generated)\n", "## Spine\n"]
if spine:
    r8.append("Last run: %s; images_present=%s; totals=%s\n" % (spine["timestamp"], spine["images_present"], spine["totals"]))
    for g in spine["groups"]:
        r8.append("- %s: %s (%d checks, %d failures)" % (g["group"], g["status"], g["check_count"], g["failures"]))
else:
    r8.append("NOT-RUN: no reports/regression_results.json on this host yet.\n")
r8.append("\n## Open questions (priority order)\n")
for c in open_rows:
    r8.append("- **%s** (priority %s): %s\n" % (c["id"], c.get("priority", "-"), c["statement"]))
r8.append("\n## Corrections carried from R7\nSee docs/RETIRED_CLAIMS.md — R7 'SHA-1 confirmed', ownership closure,")
r8.append("mod acceptance/reachability, VLC-159 resolution, and the QEMU harness plan were withdrawn.\n")
(ROOT / "docs" / "rounds").mkdir(parents=True, exist_ok=True)
(ROOT / "docs" / "rounds" / "R8.md").write_text("\n".join(r8), encoding="utf-8")
print("views generated (ledger sha256 %s)" % lsha[:16])