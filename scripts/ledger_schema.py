#!/usr/bin/env python3
"""Schema v2 validation. Pure logic + optional file freshness + optional probe execution.
Error codes are stable identifiers; mutation tests target them."""
from __future__ import annotations
from pathlib import Path
from re_common import sha256_file, jload, run_cmd

STATUSES = {"open", "established", "falsified", "superseded", "retired"}

def _err(code, claim, msg):
    return {"code": code, "claim": claim, "msg": msg}

def check_register_consistency(register, scan_evidence):
    errs = []
    r = register.get("R7-neg-004", {})
    m = scan_evidence.get("measured", {})
    measured_total = m.get("enc_string_hits", 0) + m.get("enc_valid_elf_headers", 0)
    if r.get("anchors_found_encrypted") != measured_total:
        errs.append("register anchors_found_encrypted=%r != measured %r" %
                    (r.get("anchors_found_encrypted"), measured_total))
    if r.get("source_sha256") != scan_evidence.get("source", {}).get("sha256"):
        errs.append("register source hash != scan evidence source hash")
    return errs

def validate(ledger, eindex, root: Path, opts):
    errs = []; warns = []
    claims = ledger.get("claims", [])
    by_id = {}
    for c in claims:
        cid = c.get("id")
        if not cid or cid in by_id:
            errs.append(_err("E_DUP_ID", cid, "missing or duplicate id"))
        by_id[cid] = c
        if c.get("status") not in STATUSES:
            errs.append(_err("E_BAD_STATUS", cid, "status %r invalid" % c.get("status")))
    hash_cache = {}

    def file_sha(path):
        if path not in hash_cache:
            hash_cache[path] = sha256_file(root / path)
        return hash_cache[path]

    for c in claims:
        cid = c["id"]; st = c["status"]
        for ref in c.get("depends_on", []) + c.get("falsified_by", []):
            if ref not in by_id:
                errs.append(_err("E_REF_MISSING", cid, "reference %s missing" % ref))
        for fb in c.get("falsified_by", []):
            if fb in by_id and by_id[fb]["status"] != "established":
                errs.append(_err("E_FALSIFIER_NOT_ESTABLISHED", cid,
                                 "falsifier %s status=%s (open questions cannot falsify)" % (fb, by_id[fb]["status"])))
        if st == "falsified" and not c.get("falsified_by"):
            errs.append(_err("E_FALSIFIED_NO_POINTER", cid, "falsified requires falsified_by"))
        if st == "superseded":
            sb = c.get("superseded_by")
            if not sb or sb not in by_id:
                errs.append(_err("E_SUPERSEDED_NO_POINTER", cid, "superseded requires valid superseded_by"))
        if st == "retired" and not c.get("retired_reason"):
            errs.append(_err("E_RETIRED_NO_REASON", cid, "retired requires retired_reason"))
        if st == "established":
            evs = c.get("evidence", [])
            if not evs:
                errs.append(_err("E_EST_NO_EVIDENCE", cid, "established requires >=1 evidence id"))
            if not c.get("falsifier", {}).get("cmd"):
                errs.append(_err("E_EST_NO_FALSIFIER", cid, "established requires executable falsifier cmd"))
            rv = c.get("review", {}).get("status")
            if rv in (None, "none"):
                errs.append(_err("E_EST_NO_REVIEW", cid, "established requires review status field"))
            elif rv == "pending":
                warns.append("%s: independent review PENDING (blind re-derivation outstanding)" % cid)
            for dep in c.get("depends_on", []):
                if dep in by_id and by_id[dep]["status"] != "established":
                    errs.append(_err("E_DEP_NOT_ESTABLISHED", cid,
                                     "dependency %s not established; downstream must reopen" % dep))
            for eid in evs:
                e = eindex.get(eid)
                if e is None:
                    errs.append(_err("E_EVID_MISSING", cid, "evidence %s not in index" % eid))
                    continue
                src = e.get("source", {})
                if not src.get("path") or not src.get("sha256_expected"):
                    errs.append(_err("E_EVID_NO_SOURCE", cid, "evidence %s lacks source path/hash" % eid))
                    continue
                if e.get("kind") == "generated":
                    outp = root / e.get("output", "")
                    if not outp.exists():
                        if not opts.get("allow_missing_generated"):
                            errs.append(_err("E_GEN_MISSING", cid,
                                             "generated evidence %s absent; run regression_suite.py first" % eid))
                        continue
                    if opts.get("check_files"):
                        data = jload(outp)
                        if data.get("source", {}).get("sha256") != file_sha(src["path"]):
                            errs.append(_err("E_GEN_STALE", cid, "evidence %s source hash stale" % eid))
                        for k, v in e.get("expected", {}).items():
                            if data.get("measured", {}).get(k) != v:
                                errs.append(_err("E_GEN_MEASURED_MISMATCH", cid,
                                                 "evidence %s measured[%s]=%r != expected %r" %
                                                 (eid, k, data.get("measured", {}).get(k), v)))
                if opts.get("check_files") and (root / src["path"]).exists():
                    if file_sha(src["path"]) != src["sha256_expected"]:
                        errs.append(_err("E_EVID_HASH_MISMATCH", cid, "evidence %s source hash mismatch" % eid))
                    rng = src.get("range")
                    if rng and not (0 <= rng[0] < rng[1] <= (root / src["path"]).stat().st_size):
                        errs.append(_err("E_EVID_RANGE", cid, "evidence %s range invalid" % eid))
    # dependency walk (Kahn)
    indeg = {cid: 0 for cid in by_id}
    adj = {cid: [] for cid in by_id}
    for c in claims:
        for d in c.get("depends_on", []):
            if d in by_id:
                adj[d].append(c["id"]); indeg[c["id"]] += 1
    queue = [x for x in indeg if indeg[x] == 0]; seen = 0
    while queue:
        n = queue.pop(); seen += 1
        for m2 in adj[n]:
            indeg[m2] -= 1
            if indeg[m2] == 0:
                queue.append(m2)
    if seen != len(by_id):
        errs.append(_err("E_DEP_CYCLE", "*", "dependency cycle detected in walk"))
    # register consistency (generated, never hand-typed)
    regp = root / "NEGATIVE_RESULTS_REGISTER.json"
    scanp = root / "reports" / "evidence" / "EVID-R8-neg-scan.json"
    if regp.exists():
        reg = jload(regp)
        r = reg.get("R7-neg-004", {})
        if r.get("status") != "MEASURED":
            if not opts.get("allow_missing_generated"):
                errs.append(_err("E_REGISTER_UNMEASURED", "R7-neg-004",
                                 "register unmeasured; run cipher_negative_control"))
        elif scanp.exists() and opts.get("check_files"):
            for msg in check_register_consistency(reg, jload(scanp)):
                errs.append(_err("E_REGISTER_MISMATCH", "R7-neg-004", msg))
    # generated-view staleness
    lsha = sha256_file(root / "MASTER_CLAIMS_LEDGER.json") if opts.get("check_files") or (root / "MASTER_CLAIMS_LEDGER.json").exists() else None
    for view in ("docs/RETIRED_CLAIMS.md", "docs/rounds/R8.md"):
        vp = root / view
        if vp.exists() and lsha:
            first = vp.read_text(encoding="utf-8").splitlines()[0]
            if lsha not in first:
                errs.append(_err("E_VIEW_STALE", view, "generated view stale; run scripts/gen_views.py"))
    # executable falsifier probes (CI mode)
    if opts.get("run_probes"):
        for c in claims:
            if c["status"] == "established" and c.get("falsifier", {}).get("cmd"):
                rc, _, _ = run_cmd(c["falsifier"]["cmd"], timeout=opts.get("probe_timeout", 120), cwd=root)
                if rc != c["falsifier"].get("expect_rc", 0):
                    errs.append(_err("E_FALSIFIER_PROBE", c["id"],
                                     "falsifier probe rc=%s (claim currently fails its own probe)" % rc))
    return errs, warns