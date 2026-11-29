#!/usr/bin/env python3
"""organize.py — idempotent project-file organizer for p330re (post-Round-6).

Safety model:
  * Pre-flight: abort before ANY move if a source path is not writable/readable.
  * Directories: os.rename; on failure copy -> verify -> prune. Never shutil.move
    on a directory (its copy+rmtree fallback can partially delete a source).
  * Files: never clobber. If the destination holds a byte-identical copy
    (size + SHA-256) the redundant source is pruned; if it differs, hand-resolve.
  * Only verified-redundant files and empty directories are removed.
  * All text I/O is UTF-8. images.manifest.json holds ONLY canonical hashes;
    local verification is printed, never committed.

Usage:  python3 organize.py [--root PATH] [--dry-run] [--ci]
"""
import os, sys, json, shutil, argparse, hashlib, subprocess

GENERATED_MARKER = "generated from MASTER_CLAIMS_LEDGER.json"
ARCHIVE_DIRS = ["a1", "a2", "a3", "ow", "reports", "tools", "disassembly", "evidence"]
TRACKA_FILES = [
    "MERGED_REPORT.md", "P330_COMPLETE_DELIVERABLES.md", "P330_P0_COMPLETE_FINDINGS.md",
    "P330_P0_CONTINUATION.md", "P330_Parallel_Investigation_Agent_Briefs_2026-11-27_v2.md",
    "P330_TrackA_Consolidated_Report.md", "P330_TrackA_Round2_Findings_Report.md",
    "P330_TrackA_Round3_Corrections_Report.md", "P330_TrackA_Round4_Monolith_Report.md",
    "P330_TrackA_Round5_Monolith_Report.md", "P330_WORKSPACE_VIRTUAL_ATTACHMENT.md",
    "P330_reverse_engineering_notes.md", "P330_transparency_report_audit.md",
    "AUDIT_REPORT.md", "INDEPENDENT_VERIFICATION.md", "MOD_SEARCH_FINAL_REPORT.md",
    "outstandingwork.md",
]
DERIVED_FILES = [
    "agent_a_final_report.json", "analysis_result.json", "final_output.json", "output.json",
    "verification_output.json", "mod_search_results.json", "search_mod_objects.py",
    "candidate_strings.txt", "p330_mips_entry_disassembly.txt",
]
LEGACY_REGISTERS = ["EVIDENCE_REGISTER.json"]
NARRATIVE_VIEWS = ["MASTER_STATUS.md", "ACCEPTANCE_MATRIX.md", "TASK_QUEUE.md", "OPEN_QUESTIONS.md"]
SPINE = ["MASTER_CLAIMS_LEDGER.json", "EVIDENCE_INDEX.json", "NEGATIVE_RESULTS_REGISTER.json"]
GITIGNORE_LINES = [
    "# local-only full images (canonical hashes in images.manifest.json)",
    "*.bin", "images/", "regen_candidate.bin*", "regen_keys.npz",
    "_r6_regen.bin", "*.part", "fw_prog.json",
    "# python", "__pycache__/", "*.pyc",
]
KNOWN_HASHES = {
    "p330_unmodified_firmware.bin": {"sha256": "97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3", "size": 81264928, "role": "original encrypted firmware"},
    "p330_from_official_updater.bin": {"sha256": "39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518", "size": 81264928, "role": "decrypted candidate (experimental, not boot-validated)"},
    "F-P330-V11W.exe": {"sha256": "9a0e8bf8b11bc068e128eb059dbce393352ef2394f87988a0b0392be57a5f74b", "size": 74552920, "role": "PC updater"},
}

actions = []
def log(kind, msg):
    actions.append((kind, msg)); print(f"  [{kind}] {msg}")

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:                      # binary: no encoding
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def md_escape(s):
    return str(s).replace("|", "\\|").replace("\r", " ").replace("\n", " ")

def _copy_verify(src, dst):
    """Copy a tree, then verify every file landed with matching size."""
    shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
    missing = []
    for base, _dirs, files in os.walk(src):
        rel = os.path.relpath(base, src)
        for fn in files:
            s = os.path.join(base, fn)
            d = os.path.join(dst, fn) if rel == "." else os.path.join(dst, rel, fn)
            try:
                if not os.path.exists(d) or os.path.getsize(s) != os.path.getsize(d):
                    missing.append(os.path.relpath(s, src))
            except OSError:
                missing.append(os.path.relpath(s, src))
    return missing

def _prune(src):
    """Remove a source only after a verified copy. Tolerate failures; report them."""
    failed = []
    for base, _dirs, files in os.walk(src, topdown=False):
        for fn in files:
            p = os.path.join(base, fn)
            try:
                os.unlink(p)
            except OSError:
                failed.append(p)
        try:
            os.rmdir(base)
        except OSError:
            pass
    return failed

def preflight(root, rels):
    """Paths that would break a move. Checked BEFORE anything is moved."""
    bad = []
    if not os.access(root, os.W_OK):
        bad.append(".")
    for rel in rels:
        p = os.path.join(root, rel)
        if not os.path.exists(p):
            continue
        if not os.access(p, os.W_OK | os.R_OK):
            bad.append(rel)
        if os.path.isdir(p):
            for base, _d, _f in os.walk(p):
                if not os.access(base, os.W_OK | os.R_OK):
                    bad.append(os.path.relpath(base, root))
    return sorted(set(bad))

def move(root, src_rel, dst_rel, dry):
    src = os.path.join(root, src_rel)
    dst = os.path.join(root, dst_rel)
    if not os.path.exists(src):
        return

    if os.path.isdir(src):
        if os.path.exists(dst) and not os.path.isdir(dst):
            log("skip-conflict", f"{src_rel} -> {dst_rel} (dest is a file)")
            return
        if not os.path.exists(dst):
            if dry:
                log("would-move", f"{src_rel}/ -> {dst_rel}/")
                return
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            try:
                os.rename(src, dst)
                log("moved", f"{src_rel}/ -> {dst_rel}/")
            except OSError:
                missing = _copy_verify(src, dst)
                if missing:
                    log("ERROR-incomplete",
                        f"{src_rel}: {len(missing)} file(s) not copied; source kept")
                    return
                failed = _prune(src)
                if failed:
                    log("warn-retained",
                        f"{src_rel}/ copied+verified; {len(failed)} source file(s) "
                        f"undeletable (fix perms, re-run)")
                else:
                    log("moved", f"{src_rel}/ -> {dst_rel}/ (copy+prune)")
            return
        # destination dir exists: merge children, then drop the empty source
        for name in sorted(os.listdir(src)):
            move(root, os.path.join(src_rel, name), os.path.join(dst_rel, name), dry)
        if not dry and os.path.exists(src):
            if not os.listdir(src):
                try:
                    os.rmdir(src); log("removed-empty", src_rel + "/")
                except OSError as e:
                    log("warn-retained", f"{src_rel}/ empty but not removable: {e}")
            else:
                log("warn-retained",
                    f"{src_rel}/ still has {len(os.listdir(src))} entries (perms?)")
        return

    # plain file
    if os.path.exists(dst):
        try:
            same = (os.path.getsize(src) == os.path.getsize(dst)
                    and sha256_file(src) == sha256_file(dst))
        except OSError:
            same = False
        if same:
            if dry:
                log("would-prune-dup", src_rel)
                return
            try:
                os.unlink(src)
                log("pruned-dup", f"{src_rel} (identical copy at {dst_rel})")
            except OSError:
                log("warn-retained",
                    f"{src_rel} duplicate of {dst_rel}; undeletable, fix perms")
            return
        log("skip-conflict", f"{src_rel} -> {dst_rel} (dest DIFFERS; resolve by hand)")
        return

    if dry:
        log("would-move", f"{src_rel} -> {dst_rel}")
        return
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    try:
        shutil.move(src, dst); log("moved", f"{src_rel} -> {dst_rel}")
    except OSError as e:
        log("ERROR-perm", f"{src_rel}: {e}")

def write_if_absent(root, rel, content, dry):
    p = os.path.join(root, rel)
    if os.path.exists(p):
        return
    if dry:
        log("would-create", rel); return
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w", encoding="utf-8").write(content); log("created", rel)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.getcwd())
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--ci", action="store_true")
    a = ap.parse_args(); root = os.path.abspath(a.root); dry = a.dry_run
    if not os.path.isdir(root):
        print("root not a directory:", root); sys.exit(2)
    have_ledger = os.path.exists(os.path.join(root, "MASTER_CLAIMS_LEDGER.json"))
    print(f"Organizing {root}  (ledger present: {have_ledger}, dry-run: {dry})")
    miss = [s for s in SPINE if not os.path.exists(os.path.join(root, s))]
    if miss:
        print("  note: spine not yet present (Round-6 deliverables):", ", ".join(miss))

    targets = ARCHIVE_DIRS + TRACKA_FILES + DERIVED_FILES + LEGACY_REGISTERS + NARRATIVE_VIEWS
    bad = preflight(root, targets)
    if bad:
        print(f"\n  PERMISSION BLOCKER: {len(bad)} path(s) not writable/readable:")
        for b in bad[:20]:
            print("     ", b)
        print("  Fix, e.g.:  sudo chown -R $(id -un):$(id -gn) " +
              " ".join(os.path.join(root, b) for b in bad[:3]))
        if not dry:
            print("ABORT: nothing was moved.")
            sys.exit(3)
        print("  (dry-run continues so you can see the rest of the plan)")

    for d in ARCHIVE_DIRS:
        move(root, d, os.path.join("archive", d), dry)
    for f in TRACKA_FILES:
        move(root, f, os.path.join("archive", "trackA", f), dry)
    for f in DERIVED_FILES:
        move(root, f, os.path.join("archive", "derived", f), dry)
    for f in LEGACY_REGISTERS:
        move(root, f, os.path.join("archive", "legacy_registers", f), dry)
    for f in NARRATIVE_VIEWS:
        p = os.path.join(root, f)
        if not os.path.exists(p):
            continue
        if have_ledger or GENERATED_MARKER in open(p, encoding="utf-8", errors="replace").read():
            continue
        move(root, f, os.path.join("archive", "legacy_narrative", f), dry)

    for d in ["archive", "docs", "docs/rounds"]:
        if not dry:
            os.makedirs(os.path.join(root, d), exist_ok=True)
    write_if_absent(root, "archive/README.md",
        "# Archive — frozen history (READ-ONLY)\n\n"
        "Authority is the root ledger spine: MASTER_CLAIMS_LEDGER.json, EVIDENCE_INDEX.json,\n"
        "NEGATIVE_RESULTS_REGISTER.json. Files here are prior-lineage artifacts for provenance.\n"
        "Do NOT cite as current authority. Derailed claims retired under R6-adj-001..005.\n", dry)
    write_if_absent(root, "docs/ARCHITECTURE.md",
        "# Connected architecture model (hand-authored; cite ledger IDs)\n\n"
        "See scripts/addr_map.py for the tested coordinate/segment map.\n\n"
        "- Boot/main: main ELF @0x450, ThreadX, entry 0x80010000 (R6-img-001).\n"
        "- Runtime/loader: ph3 payload file[0x205eb4,0x35410c) @ KSEG0 0x80000800 (R6-img-002).\n"
        "- HCE app + container chain: type-0x02 compressed containers (R6-img-004/005).\n"
        "- VLC: hardware-accelerated-with-software-driver, KSEG1 MMIO 0xb9800000 (R6-vlc-001).\n"
        "- Domains: fw_paddr=kseg0+0x40000000 is a field, not true phys; MMIO is KSEG1 (R6-addr-002).\n", dry)

    gi = os.path.join(root, ".gitignore")
    existing = open(gi, encoding="utf-8").read().splitlines() if os.path.exists(gi) else []
    missing = [l for l in GITIGNORE_LINES if l not in existing]
    if missing:
        if dry:
            log("would-update", ".gitignore (+%d lines)" % len(missing))
        else:
            with open(gi, "a", encoding="utf-8") as f:
                if existing and existing[-1] != "":
                    f.write("\n")
                f.write("\n".join(missing) + "\n")
            log("updated", ".gitignore (+%d lines)" % len(missing))

    # Canonical-only manifest: never overwrite expected hashes, never commit local state.
    man = {"note": "Canonical hashes. Full images are local-only (gitignored). Verify before use.",
           "images": {}}
    print("  image verification (local only, not committed):")
    for name, meta in KNOWN_HASHES.items():
        man["images"][name] = dict(meta)
        p = os.path.join(root, name)
        if not os.path.exists(p):
            print(f"    {name}: ABSENT locally"); continue
        actual = sha256_file(p)
        if actual == meta["sha256"]:
            print(f"    {name}: VERIFIED")
        else:
            print(f"    {name}: MISMATCH actual={actual} size={os.path.getsize(p)} "
                  f"(canonical kept; do NOT use this file)")
    mp = os.path.join(root, "images.manifest.json")
    new = json.dumps(man, indent=1, ensure_ascii=False)
    old = open(mp, encoding="utf-8").read() if os.path.exists(mp) else None
    if not dry and new != old:
        open(mp, "w", encoding="utf-8").write(new); log("wrote", "images.manifest.json")

    if have_ledger:
        led = json.load(open(os.path.join(root, "MASTER_CLAIMS_LEDGER.json"), encoding="utf-8"))
        retired = [c for c in led["claims"] if c["status"] in ("falsified", "superseded")]
        md = "# Retired claims (generated from MASTER_CLAIMS_LEDGER.json — do not hand-edit)\n\n"
        md += "| ID | Status | Retired statement | Falsified/superseded by |\n|---|---|---|---|\n"
        for c in retired:
            fb = c.get("falsified_by", [])
            if isinstance(fb, str):
                fb = [fb]
            by = ",".join(fb) or c.get("superseded_by") or "-"
            md += f"| {c['id']} | {c['status']} | {md_escape(c['statement'])} | {md_escape(by)} |\n"
        if not dry:
            open(os.path.join(root, "docs", "RETIRED_CLAIMS.md"), "w", encoding="utf-8").write(md)
            log("generated", "docs/RETIRED_CLAIMS.md (%d retired)" % len(retired))

    if a.ci and have_ledger and not dry:
        ci = os.path.join(root, "scripts", "ledger_ci.py")
        if os.path.exists(ci):
            r = subprocess.run([sys.executable, ci], cwd=root, capture_output=True, text=True)
            log("ci", "rc=%d" % r.returncode); print(r.stdout[-400:])

    moved = sum(1 for k, _ in actions if k == "moved")
    skips = [m for k, m in actions if k.startswith("skip-")]
    errs = [m for k, m in actions if k.startswith("ERROR-")]
    print(f"\nDone. {moved} moved, {len(actions)} total actions. Idempotent: re-run moves nothing new.")
    if skips:
        print(f"WARNING: {len(skips)} skip-* line(s) — those paths stay put; resolve by hand.")
    if errs:
        print(f"ERROR: {len(errs)} failure(s) above — nothing was deleted for those.")
    print("Next: git add -A && git commit -m 'Round 7: consolidate canonical tree'")

if __name__ == "__main__":
    main()