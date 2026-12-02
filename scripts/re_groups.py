#!/usr/bin/env python3
"""Round-8 test groups. Each is independently runnable via regression_suite.py --group NAME.
All measurements are computed from bytes at run time. Registers are OUTPUTS, never inputs."""
from __future__ import annotations
import shutil, struct, sys, tempfile
from pathlib import Path
from re_common import (PIN_ENC_SHA, PIN_CAND_SHA, PIN_SIZE, HEADER_SIZE, BLOCK_SIZE,
                       T1_FILE_OFF, sha256_file, sha256_bytes, jload, jwrite, now,
                       check, group_result, xor_bytes, xor_const, run_cmd,
                       parse_elf32, valid_elf32_mips)

# ---------------------------------------------------------------- artifact_integrity
def artifact_integrity(ctx):
    checks = []
    enc_sha = sha256_file(ctx["enc"]); cand_sha = sha256_file(ctx["cand"])
    enc_sz = ctx["enc"].stat().st_size; cand_sz = ctx["cand"].stat().st_size
    checks.append(check("AI-1", "encrypted image SHA-256", enc_sha == PIN_ENC_SHA, enc_sha, PIN_ENC_SHA))
    checks.append(check("AI-2", "candidate image SHA-256", cand_sha == PIN_CAND_SHA, cand_sha, PIN_CAND_SHA))
    checks.append(check("AI-3", "encrypted size", enc_sz == PIN_SIZE, enc_sz, PIN_SIZE))
    checks.append(check("AI-4", "candidate size", cand_sz == PIN_SIZE, cand_sz, PIN_SIZE))
    ev = []
    if ctx.get("write_evidence", True):
        for eid, path, sha, sz in (("EVID-R8-src-enc", ctx["enc"], enc_sha, enc_sz),
                                   ("EVID-R8-src-cand", ctx["cand"], cand_sha, cand_sz)):
            p = ctx["out"] / "evidence" / (eid + ".json")
            jwrite(p, {"id": eid, "kind": "generated", "timestamp": now(),
                       "source": {"path": path.name, "sha256": sha, "size": sz},
                       "method": {"script": "scripts/re_groups.py", "group": "artifact_integrity"},
                       "measured": {"sha256": sha, "size": sz}})
            ev.append(str(p))
    return group_result("artifact_integrity", checks,
                        measured={"enc_sha256": enc_sha, "cand_sha256": cand_sha}, evidence_files=ev)

# ---------------------------------------------------------------- cipher helpers
def residual_model(enc_path: Path, cand_path: Path):
    """Full-image constant-residual verification, native, no T1/T2 needed:
    X = C_payload XOR P_payload must equal block0_pattern XOR delta_b per 64KiB block
    (equivalent to per-block S residual constancy). Tail handled separately.
    Also tests delta_b == delta_{b%256} (the S[b%256] periodicity claim)."""
    C = enc_path.read_bytes()[HEADER_SIZE:]
    P = cand_path.read_bytes()[HEADER_SIZE:]
    X = xor_bytes(C, P)
    n_full = len(X) // BLOCK_SIZE
    tail = X[n_full * BLOCK_SIZE:]
    pat = X[:BLOCK_SIZE]
    zones = []; deltas = []
    n_const_full = n_head_only = 0
    for b in range(n_full):
        blk = X[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE]
        d = blk[0] ^ pat[0]
        deltas.append(d)
        if xor_const(pat, d) == blk:
            n_const_full += 1
            continue
        Z = bytearray(xor_bytes(blk, pat))
        d2 = Z[0]
        for i in range(len(Z)):
            Z[i] ^= d2
        for r in range(BLOCK_SIZE // 256):
            Z[r * 256:r * 256 + 32] = b"\x00" * 32
        if not any(Z):
            n_head_only += 1
            zones.append({"block": b, "class": "record_head_only"})
        else:
            zones.append({"block": b, "class": "nonconstant"})
    tail_const = None
    if tail:
        dt = tail[0] ^ pat[0]
        deltas.append(dt)
        tail_const = xor_const(pat[:len(tail)], dt) == tail
    period_matches = sum(1 for b in range(len(deltas)) if deltas[b] == deltas[b % 256])
    return {"blocks_total": n_full, "tail_bytes": len(tail),
            "blocks_constant_full": n_const_full, "blocks_head_only": n_head_only,
            "blocks_nonconstant": n_full - n_const_full - n_head_only,
            "tail_constant": tail_const, "delta_periodicity_matches": period_matches,
            "delta_entries": len(deltas), "deltas_first_period": deltas[:256],
            "zones": zones}

def cipher_reproduction(ctx):
    checks = []; ev = []
    enc_sha = sha256_file(ctx["enc"])
    checks.append(check("CR-0", "gate: encrypted hash pinned", enc_sha == PIN_ENC_SHA, enc_sha, PIN_ENC_SHA))
    if enc_sha != PIN_ENC_SHA:
        return group_result("cipher_reproduction", checks, measured={"gate": "failed"})
    recover = ctx["root"] / "p330_recover.py"
    if not recover.exists():
        checks.append(check("CR-1", "p330_recover.py present", False, "missing", "present"))
        return group_result("cipher_reproduction", checks, status="BLOCKED")
    with tempfile.TemporaryDirectory(prefix="p330re_repro_") as td:
        outbin = Path(td) / "recovered.bin"
        rc, out, err = run_cmd([sys.executable, str(recover), str(ctx["enc"]), str(outbin)],
                               timeout=ctx.get("timeout", 1200),
                               log_path=ctx["out"] / "logs" / "recover.log")
        if rc != 0 and ("ImportError" in err or "ModuleNotFoundError" in err):
            checks.append(check("CR-1", "recover executes", False, "BLOCKED: %s" % err.strip()[-200:], "rc=0",
                                note="numpy or other dependency missing; group BLOCKED, not green"))
            return group_result("cipher_reproduction", checks, status="BLOCKED")
        checks.append(check("CR-1", "p330_recover.py rc=0", rc == 0, rc, 0))
        rep_sha = sha256_file(outbin) if outbin.exists() else None
        checks.append(check("CR-2", "recovered SHA == pinned candidate", rep_sha == PIN_CAND_SHA, rep_sha, PIN_CAND_SHA))
        disk_sha = sha256_file(ctx["cand"])
        checks.append(check("CR-3", "recovered SHA == on-disk candidate", rep_sha == disk_sha, rep_sha, disk_sha))
        rm = residual_model(ctx["enc"], ctx["cand"])
        checks.append(check("CR-4", "full-image constant residual (all blocks + tail)",
                            rm["blocks_constant_full"] == rm["blocks_total"] and rm["tail_constant"] is not False,
                            {"const": rm["blocks_constant_full"], "total": rm["blocks_total"],
                             "head_only": rm["blocks_head_only"], "nonconstant": rm["blocks_nonconstant"],
                             "tail": rm["tail_constant"]},
                            "all blocks constant (R6-audit claim; measured here, not assumed)"))
        checks.append(check("CR-5", "S[b%256] periodicity of block deltas",
                            rm["delta_periodicity_matches"] == rm["delta_entries"],
                            rm["delta_periodicity_matches"], rm["delta_entries"]))
        zrec = ctx["cand"].read_bytes()[T1_FILE_OFF:T1_FILE_OFF + 256]
        erec = ctx["enc"].read_bytes()[T1_FILE_OFF:T1_FILE_OFF + 256]
        checks.append(check("CR-6", "candidate record 6911 all-zero (R6-cipher-003)",
                            zrec == b"\x00" * 256, sha256_bytes(zrec), sha256_bytes(b"\x00" * 256)))
        checks.append(check("CR-7", "encrypted record 6911 is a 256-permutation",
                            sorted(erec) == list(range(256)), "sorted==range(256)", "sorted==range(256)"))
        if ctx.get("write_evidence", True):
            p1 = ctx["out"] / "evidence" / "EVID-R8-cipher-repro.json"
            jwrite(p1, {"id": "EVID-R8-cipher-repro", "kind": "generated", "timestamp": now(),
                        "source": {"path": ctx["enc"].name, "sha256": enc_sha, "size": PIN_SIZE},
                        "method": {"script": "p330_recover.py", "argv": [str(ctx["enc"]), "<tmp>/recovered.bin"], "rc": rc},
                        "measured": {"recovered_sha256": rep_sha, "disk_candidate_sha256": disk_sha,
                                     "recover_stdout_tail": out[-400:]}})
            p2 = ctx["out"] / "evidence" / "EVID-R8-residual-model.json"
            jwrite(p2, {"id": "EVID-R8-residual-model", "kind": "generated", "timestamp": now(),
                        "source": {"path": ctx["enc"].name, "sha256": enc_sha, "size": PIN_SIZE,
                                   "secondary": {"path": ctx["cand"].name, "sha256": disk_sha}},
                        "method": {"script": "scripts/re_groups.py", "fn": "residual_model"},
                        "measured": rm})
            p3 = ctx["out"] / "evidence" / "EVID-R8-t1-record.json"
            jwrite(p3, {"id": "EVID-R8-t1-record", "kind": "generated", "timestamp": now(),
                        "source": {"path": ctx["cand"].name, "sha256": disk_sha,
                                   "range": [T1_FILE_OFF, T1_FILE_OFF + 256]},
                        "method": {"script": "scripts/re_groups.py", "group": "cipher_reproduction"},
                        "measured": {"candidate_record_all_zero": zrec == b"\x00" * 256,
                                     "encrypted_record_is_permutation": sorted(erec) == list(range(256)),
                                     "encrypted_record_head_excerpt_hex": erec[:32].hex()}})
            ev = [str(p1), str(p2), str(p3)]
    return group_result("cipher_reproduction", checks, measured=rm, evidence_files=ev)

# ---------------------------------------------------------------- cipher_negative_control
def _find_all(buf, needle, cap=8):
    hits = []; i = buf.find(needle)
    while i != -1 and len(hits) < cap:
        hits.append(i); i = buf.find(needle, i + 1)
    return hits

def cipher_negative_control(ctx):
    A = jload(ctx["root"] / "scripts" / "anchors_r7.json")
    enc = ctx["enc"].read_bytes(); cand = ctx["cand"].read_bytes()
    enc_sha = sha256_bytes(enc); cand_sha = sha256_bytes(cand)
    checks = []
    strings = [a["string"] for a in A["pinned_string_anchors"]] + A["search_only_strings"]
    enc_hits = {s: _find_all(enc, s.encode()) for s in strings}
    enc_string_hits = sum(len(v) for v in enc_hits.values())
    checks.append(check("NC-1", "encrypted image: plaintext anchor strings found (must be 0)",
                        enc_string_hits == 0, enc_string_hits, 0,
                        note="measured by scan of encrypted bytes this run; register value is not an input"))
    raw_elf = _find_all(enc, b"\x7fELF", cap=64)
    valid_elf_enc = [o for o in raw_elf if valid_elf32_mips(enc, o)]
    checks.append(check("NC-2", "encrypted image: VALID ELF32/MIPS headers (must be 0)",
                        len(valid_elf_enc) == 0,
                        {"raw_magic_occurrences": len(raw_elf), "valid_headers": len(valid_elf_enc)}, 0,
                        note="raw magic occurrences reported separately from validated headers"))
    pinned_found = sum(1 for a in A["pinned_string_anchors"]
                       if cand[a["offset"]:a["offset"] + len(a["string"])] == a["string"].encode())
    checks.append(check("NC-3", "candidate control: pinned strings at offset (partial set snapshot)",
                        pinned_found == len(A["pinned_string_anchors"]),
                        pinned_found, len(A["pinned_string_anchors"]),
                        note="SNAPSHOT of partial 6-string set, not the 27-anchor bound; full set import pending"))
    elf_ok = sum(1 for o in A["elf_header_offsets"] if valid_elf32_mips(cand, o))
    checks.append(check("NC-4", "candidate control: valid ELF headers at pinned offsets",
                        elf_ok == len(A["elf_header_offsets"]), elf_ok, len(A["elf_header_offsets"])))
    search_cand = {s: len(_find_all(cand, s.encode())) for s in A["search_only_strings"]}
    absent_matrix = {}
    absent_expected_clean = True
    for img_name, buf in (("encrypted", enc), ("candidate", cand)):
        for s in A["absent_control_strings"]:
            for encname in A["absent_control_encodings"]:
                n = len(_find_all(buf, s.encode(encname)))
                absent_matrix["%s|%s|%s" % (img_name, s, encname)] = n
                if n:
                    absent_expected_clean = False
    checks.append(check("NC-5", "ADP5046/EN-EL12 absent in both images, all encodings (recorded negative)",
                        absent_expected_clean, absent_matrix, "all zero",
                        note="a nonzero cell is NEW EVIDENCE requiring ledger adjudication, not a silent pass"))
    measured = {"enc_sha256": enc_sha, "cand_sha256": cand_sha,
                "anchors_checked_strings": len(strings), "enc_string_hits": enc_string_hits,
                "enc_valid_elf_headers": len(valid_elf_enc), "enc_raw_elf_magic": len(raw_elf),
                "candidate_pinned_found": pinned_found, "candidate_pinned_total": len(A["pinned_string_anchors"]),
                "candidate_elf_valid": elf_ok, "candidate_search_only_counts": search_cand,
                "absent_control_matrix": absent_matrix,
                "anchor_set_status": A["provenance"]["status"]}
    ev = []
    if ctx.get("write_evidence", True):
        p = ctx["out"] / "evidence" / "EVID-R8-neg-scan.json"
        jwrite(p, {"id": "EVID-R8-neg-scan", "kind": "generated", "timestamp": now(),
                   "source": {"path": ctx["enc"].name, "sha256": enc_sha,
                              "secondary": {"path": ctx["cand"].name, "sha256": cand_sha}},
                   "method": {"script": "scripts/re_groups.py", "group": "cipher_negative_control"},
                   "measured": measured})
        reg = ctx["root"] / "NEGATIVE_RESULTS_REGISTER.json"
        jwrite(reg, {"_generated": True, "_generated_by": "scripts/re_groups.py cipher_negative_control",
                     "_timestamp": now(),
                     "R7-neg-004": {"status": "MEASURED", "evidence": "EVID-R8-neg-scan",
                                    "anchors_found_encrypted": enc_string_hits + len(valid_elf_enc),
                                    "enc_string_hits": enc_string_hits,
                                    "enc_valid_elf_headers": len(valid_elf_enc),
                                    "source_sha256": enc_sha,
                                    "control_run_candidate": {"pinned_found": pinned_found, "elf_valid": elf_ok},
                                    "absent_controls": absent_matrix}})
        ev = [str(p), str(reg)]
    return group_result("cipher_negative_control", checks, measured=measured, evidence_files=ev)

# ---------------------------------------------------------------- ledger_invariants
def ledger_invariants(ctx):
    import ledger_schema
    root = ctx["root"]
    ledger = jload(root / "MASTER_CLAIMS_LEDGER.json")
    eindex = jload(root / "EVIDENCE_INDEX.json")
    opts = {"check_files": ctx["images_present"] and not ctx.get("structural_only", False),
            "run_probes": False,
            "allow_missing_generated": ctx.get("structural_only", False) or not ctx["images_present"]}
    errors, warnings = ledger_schema.validate(ledger, eindex, root, opts)
    checks = [check("LI-schema", "ledger schema + invariants + dependency walk", not errors,
                    {"errors": errors, "warnings": warnings}, "0 errors")]
    return group_result("ledger_invariants", checks,
                        measured={"error_count": len(errors), "warning_count": len(warnings)})

# ---------------------------------------------------------------- addr_map
def addr_map_checks(ctx):
    import addr_map as M
    checks = []; ev = []
    rt_ok = all(M.file_to_elf3(M.elf3_to_file(o)) == o for o in
                (0, 0xB4, 0x15BC, 0x1760, 0xA7F40, 0x100000, 0x7FFFFF))
    checks.append(check("AM-1", "ELF3<->file round-trip", rt_ok, rt_ok, True))
    cons = all(s["abs_file"] == M.elf3_to_file(s["p_offset"]) for s in M.MAIN_SEGMENTS.values())
    checks.append(check("AM-2", "main.* abs_file == elf3_to_file(p_offset) (scale consistency)", cons, cons, True))
    checks.append(check("AM-3", "published absolute offsets",
                        [M.MAIN_SEGMENTS[k]["abs_file"] for k in ("main.bootvec", "main.pt1", "main.code", "main.data")]
                        == [0x504, 0x1A0C, 0x1BB0, 0xA8390], "measured", "R6-addr-003 values"))
    v1 = M.ph3_fw_paddr_to_file(0xC00CA528); v2 = M.ph3_fw_paddr_to_file(0xC00CA860)
    checks.append(check("AM-4", "R6-img-002 translation vectors (IP_Execute/IP_SubmitJob)",
                        v1 == 0x2CFBDC and v2 == 0x2CFF14, [hex(v1), hex(v2)], ["0x2cfbdc", "0x2cff14"]))
    guards = 0
    for fn, arg in ((M.ph3_file_to_kseg0, 0x35410C), (M.ph3_fw_paddr_to_file, 0xC01C5E14),
                    (M.ph3_kseg0_to_file, 0x804F093C), (M.ph3_kseg0_to_file, 0x80000600)):
        try:
            fn(arg)
        except M.OutOfRange:
            guards += 1
    checks.append(check("AM-5", "out-of-range translations RAISE (no silent wrap); Mod* outside ph3",
                        guards == 4, guards, 4))
    oA = M.ownership_kseg0(0x804F093C); oB = M.ownership_kseg0(0x80000600)
    checks.append(check("AM-6", "0x804F093C EXCLUDED from ph3 under BOTH published ends",
                        oA["ph3_ownership"] == "EXCLUDED" and not oA["ph3_member_audit_end"]
                        and not oA["ph3_member_derived_end"], oA, "EXCLUDED"))
    checks.append(check("AM-7", "0x80000600 below ph3 start (EXCLUDED)",
                        oB["ph3_ownership"] == "EXCLUDED", oB, "EXCLUDED"))
    checks.append(check("AM-8", "ph3 end discrepancy recorded (audit 0x8014AA58 vs derived 0x8014EA58)",
                        M.PH3_DERIVED_END == 0x8014EA58 and M.PH3["published_end_audit"] == 0x8014AA58,
                        {"derived": hex(M.PH3_DERIVED_END), "audit": hex(M.PH3["published_end_audit"])},
                        "both recorded; adjudication = R8-open-ph3-end"))
    phdr_dump = None
    if ctx["images_present"] and not ctx.get("structural_only", False):
        cand = ctx["cand"].read_bytes()
        phdr_dump = {}
        for base in (0x450, 0x806DA0, 0x80B424):
            try:
                phdr_dump[hex(base)] = parse_elf32(cand, base)
            except ValueError as e:
                phdr_dump[hex(base)] = {"error": str(e)}
        main = phdr_dump.get("0x450", {})
        offs = sorted(p["p_offset"] for p in main.get("phdrs", []) if p["p_type"] == 1)
        checks.append(check("AM-9", "main ELF PT_LOAD p_offsets from BYTES == R6-addr-003 set",
                            offs == [0xB4, 0x15BC, 0x1760, 0xA7F40], [hex(o) for o in offs],
                            ["0xb4", "0x15bc", "0x1760", "0xa7f40"]))
        pt3 = [p for p in main.get("phdrs", []) if p["idx"] == 3]
        checks.append(check("AM-10", "PT[3].p_align == 0x95959585 (R6-img-006, from bytes)",
                            bool(pt3) and pt3[0]["p_align"] == 0x95959585,
                            hex(pt3[0]["p_align"]) if pt3 else None, "0x95959585"))
        owners = [h for h, d in phdr_dump.items() if isinstance(d, dict) and
                  any(p["p_offset"] == 0x205EB4 for p in d.get("phdrs", []))]
        checks.append(check("AM-11", "ph3 provenance: some parsed header has phdr p_offset==0x205EB4",
                            len(owners) > 0, owners, ">=1 (else widen search; R8-open-ph3-provenance)"))
        if ctx.get("write_evidence", True):
            p = ctx["out"] / "evidence" / "EVID-R8-phdr-dump.json"
            jwrite(p, {"id": "EVID-R8-phdr-dump", "kind": "generated", "timestamp": now(),
                       "source": {"path": ctx["cand"].name, "sha256": sha256_bytes(cand)},
                       "method": {"script": "scripts/re_groups.py", "group": "addr_map"},
                       "measured": {"phdr_dump": phdr_dump, "ph3_provenance_candidates": owners}})
            ev.append(str(p))
    if ctx.get("write_evidence", True):
        p = ctx["out"] / "evidence" / "EVID-R8-addr-map.json"
        jwrite(p, {"id": "EVID-R8-addr-map", "kind": "generated", "timestamp": now(),
                   "source": {"path": "scripts/addr_map.py", "sha256": sha256_file(ctx["root"] / "scripts" / "addr_map.py")},
                   "method": {"script": "scripts/re_groups.py", "group": "addr_map"},
                   "measured": {"ownership_0x804F093C": oA, "ownership_0x80000600": oB,
                                "ph3_derived_end": hex(M.PH3_DERIVED_END),
                                "ph3_audit_end": hex(M.PH3["published_end_audit"]),
                                "translation_vectors": {"0xc00ca528": hex(v1), "0xc00ca860": hex(v2)}}})
        ev.append(str(p))
    return group_result("addr_map", checks, evidence_files=ev)

# ---------------------------------------------------------------- mutation_tests
def mutation_tests(ctx):
    import copy, ledger_schema
    import addr_map as M
    checks = []; mutants = []

    def record(mid, target, killed, detail=""):
        mutants.append({"mutant": mid, "target": target, "killed": killed, "detail": detail})
        checks.append(check("MUT-" + mid, "mutant killed: %s (%s)" % (mid, target), killed, killed, True))

    base_ledger = jload(ctx["root"] / "MASTER_CLAIMS_LEDGER.json")
    base_eindex = jload(ctx["root"] / "EVIDENCE_INDEX.json")
    sopts = {"check_files": False, "run_probes": False, "allow_missing_generated": True}

    def rejects(ledger, eindex, code):
        errs, _ = ledger_schema.validate(ledger, eindex, ctx["root"], sopts)
        return any(e["code"] == code for e in errs)

    m = copy.deepcopy(base_ledger)
    for c in m["claims"]:
        if c["status"] == "established":
            c["evidence"] = []; break
    record("L1", "established-without-evidence", rejects(m, base_eindex, "E_EST_NO_EVIDENCE"))

    m = copy.deepcopy(base_ledger)
    open_ids = [c["id"] for c in m["claims"] if c["status"] == "open"]
    tgt = next(c for c in m["claims"] if c["status"] == "falsified")
    tgt["falsified_by"] = [open_ids[0]]
    record("L2", "open-claim-as-falsifier", rejects(m, base_eindex, "E_FALSIFIER_NOT_ESTABLISHED"))

    m = copy.deepcopy(base_ledger)
    m["claims"][0]["depends_on"] = ["R8-NO-SUCH-CLAIM"]
    record("L3", "dangling-dependency", rejects(m, base_eindex, "E_REF_MISSING"))

    m = copy.deepcopy(base_ledger)
    est = [c for c in m["claims"] if c["status"] == "established"]
    est[0]["depends_on"] = [est[1]["id"]]; est[1]["depends_on"] = [est[0]["id"]]
    record("L4", "dependency-cycle", rejects(m, base_eindex, "E_DEP_CYCLE"))

    m = copy.deepcopy(base_ledger)
    est = [c for c in m["claims"] if c["status"] == "established"]
    opener = next(c for c in m["claims"] if c["status"] == "open")
    est[0]["depends_on"] = [opener["id"]]
    record("L5", "established-on-open-dependency (downstream reopen rule)",
           rejects(m, base_eindex, "E_DEP_NOT_ESTABLISHED"))

    saved = M.MAIN_ELF_BASE
    try:
        M.MAIN_ELF_BASE = 0x451
        killed = M.elf3_to_file(0xB4) != 0x504
    finally:
        M.MAIN_ELF_BASE = saved
    record("A1", "addr_map base corruption detected by scale check", killed)

    if ctx["images_present"]:
        with tempfile.TemporaryDirectory(prefix="p330re_mut_") as td:
            td = Path(td)
            menc = td / "enc_mut.bin"; mcand = td / "cand_mut.bin"
            shutil.copyfile(ctx["enc"], menc); shutil.copyfile(ctx["cand"], mcand)
            with open(menc, "r+b") as f:
                f.seek(0x100000); b = f.read(1); f.seek(0x100000); f.write(bytes([b[0] ^ 0x01]))
            child = dict(ctx); child.update(enc=menc, cand=mcand, out=td, write_evidence=False)
            r = artifact_integrity(child)
            record("I1", "1-byte encrypted corruption fails artifact_integrity",
                   any(c["id"] == "AI-1" and not c["passed"] for c in r["checks"]))
            with open(mcand, "r+b") as f:
                f.seek(0x200000); b = f.read(1); f.seek(0x200000); f.write(bytes([b[0] ^ 0x01]))
            rm = residual_model(ctx["enc"], mcand)
            record("I2", "1-byte candidate corruption breaks residual constancy",
                   rm["blocks_constant_full"] < rm["blocks_total"])
            rep = sha256_file(mcand)
            record("I3", "1-byte candidate corruption fails hash comparison", rep != PIN_CAND_SHA)
            tampered = {"R7-neg-004": {"status": "MEASURED", "anchors_found_encrypted": 999,
                                       "evidence": "EVID-R8-neg-scan",
                                       "source_sha256": sha256_file(ctx["enc"])}}
            evp = ctx["out"] / "evidence" / "EVID-R8-neg-scan.json"
            if evp.exists():
                errs = ledger_schema.check_register_consistency(tampered, jload(evp))
                record("N1", "tampered register (999) rejected vs measured scan evidence", bool(errs),
                       "register is cross-checked against fresh scan output, never trusted")
            else:
                record("N1", "tampered register rejected", False, "neg-scan evidence missing; run negative control first")
    else:
        checks.append(check("MUT-image-subset", "image-based mutants", True, "NOT_RUN", "images present",
                            note="structural mutants only this run; image mutants NOT RUN"))
    killed_n = sum(1 for x in mutants if x["killed"])
    ev = []
    if ctx.get("write_evidence", True):
        p = ctx["out"] / "evidence" / "EVID-R8-mutations.json"
        jwrite(p, {"id": "EVID-R8-mutations", "kind": "generated", "timestamp": now(),
                   "source": {"path": "scripts/re_groups.py", "sha256": sha256_file(ctx["root"] / "scripts" / "re_groups.py")},
                   "method": {"script": "scripts/re_groups.py", "group": "mutation_tests"},
                   "measured": {"mutants_total": len(mutants), "killed": killed_n, "mutants": mutants}})
        ev.append(str(p))
    return group_result("mutation_tests", checks,
                        measured={"mutants_total": len(mutants), "killed": killed_n}, evidence_files=ev)

GROUPS = {"artifact_integrity": artifact_integrity,
          "cipher_reproduction": cipher_reproduction,
          "cipher_negative_control": cipher_negative_control,
          "ledger_invariants": ledger_invariants,
          "addr_map": addr_map_checks,
          "mutation_tests": mutation_tests}
IMAGE_GROUPS = ("artifact_integrity", "cipher_reproduction", "cipher_negative_control")