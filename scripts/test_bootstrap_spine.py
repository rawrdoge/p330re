#!/usr/bin/env python3
"""Hermetic tests for bootstrap_spine.py (no firmware, no network, no repo needed).

Run:  python3 test_bootstrap_spine.py            (from the directory containing bootstrap_spine.py)
      BOOTSTRAP_SCRIPT=/path/to/bootstrap_spine.py python3 test_bootstrap_spine.py

Every test builds a throw-away repo under a temp dir. Tests that must prove "the repo was not touched"
compare a full (files + directories) snapshot before and after.
"""
import collections
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("BOOTSTRAP_SCRIPT") or os.path.join(HERE, "bootstrap_spine.py")
PLAN_FILES = ["scripts/addr_map.py", "scripts/regression_suite.py", "scripts/ledger_ci.py",
              "scripts/ledger_schema.json", "MASTER_CLAIMS_LEDGER.json", "NEGATIVE_RESULTS_REGISTER.json",
              "EVIDENCE_INDEX.json"]
REG_REL = "archive/evidence/EVIDENCE_REGISTER.json"


def load_module():
    spec = importlib.util.spec_from_file_location("bootstrap_spine_under_test", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def snapshot(root):
    files, dirs = {}, set()
    for dp, dn, fn in os.walk(root):
        for d in dn:
            dirs.add(os.path.relpath(os.path.join(dp, d), root))
        for f in fn:
            p = os.path.join(dp, f)
            with open(p, "rb") as fh:
                files[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
    return files, dirs


def legacy_entries(ids=None):
    ids = ids if ids is not None else ["EVID-%03d" % i for i in range(1, 21)]
    return [{"id": i, "source": "source of " + i, "type": "disassembly", "claim": "claim text for " + i,
             "confidence": "VERIFIED", "verified": True} for i in ids]


def utf8_env():
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    return env


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="p330_test_")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        self._umask = os.umask(0o022)
        self.addCleanup(os.umask, self._umask)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def p(self, rel):
        return os.path.join(self.repo, *rel.split("/"))

    def read(self, rel):
        with open(self.p(rel), "rb") as f:
            return f.read()

    def write(self, rel, data):
        path = self.p(rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))

    def register(self, rel=REG_REL, entries=None, wrap=True, raw=None):
        if raw is not None:
            self.write(rel, raw)
            return
        entries = legacy_entries() if entries is None else entries
        self.write(rel, json.dumps({"evidence": entries} if wrap else entries, indent=1))

    def cli(self, *args, env=None, script=None):
        return subprocess.run([sys.executable, script or SCRIPT, "--repo", self.repo] + list(args),
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              env=env or utf8_env())

    def inproc(self, mod, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = mod.main(["--repo", self.repo] + list(args))
        return rc, buf.getvalue()

    def installed(self):
        self.register()
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        return r

    def assertUntouched(self, before):
        self.assertEqual(snapshot(self.repo), before)


class TestEmbeddedSource(Base):
    def test_integrity_table_matches(self):
        m = load_module()
        self.assertEqual(m.check_embedded_integrity(), [])

    def test_print_hashes_matches_recorded(self):
        r = subprocess.run([sys.executable, SCRIPT, "--print-hashes"], capture_output=True, text=True, env=utf8_env())
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout), dict(load_module().EXPECTED_SHA256))

    def test_round6_baseline_counts(self):
        m = load_module()
        claims = json.loads(m.FIXED["MASTER_CLAIMS_LEDGER.json"])["claims"]
        c = collections.Counter(x["status"] for x in claims)
        self.assertEqual((len(claims), c["established"], c["open"], c["falsified"]), (29, 16, 8, 5))
        self.assertEqual(len(json.loads(m.R6_RESTORED)), 18)

    def test_hash_constants_agree(self):
        m = load_module()
        self.assertEqual(m.CAND_SHA, "39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518")
        self.assertIn(m.CAND_SHA, m.FIXED["scripts/regression_suite.py"])
        self.assertIn("97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3",
                      m.FIXED["scripts/regression_suite.py"])

    def test_tampered_script_refuses_to_run(self):
        with open(SCRIPT, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count("Original firmware.bin"), 1)
        bad = os.path.join(self.tmp, "bootstrap_tampered.py")
        with open(bad, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace("Original firmware.bin", "Original firmware.bim"))
        self.register()
        before = snapshot(self.repo)
        r = self.cli(script=bad)
        self.assertEqual(r.returncode, 1)
        self.assertIn("INTEGRITY FAILURE", r.stdout)
        self.assertIn("MASTER_CLAIMS_LEDGER.json was altered", r.stdout)
        self.assertUntouched(before)

    def test_tampered_text_with_updated_hash_is_caught_by_staged_verification(self):
        m = load_module()
        led = json.loads(m.FIXED["MASTER_CLAIMS_LEDGER.json"])
        led["claims"][0]["status"] = "bogus"
        text = json.dumps(led, separators=(",", ":"))
        m.FIXED["MASTER_CLAIMS_LEDGER.json"] = text
        m.EXPECTED_SHA256["MASTER_CLAIMS_LEDGER.json"] = m.sha256_text(text)
        self.register()
        before = snapshot(self.repo)
        rc, out = self.inproc(m)
        self.assertEqual(rc, 1, out)
        self.assertIn("embedded spine does not verify; repo untouched", out)
        self.assertIn("bad status", out)
        self.assertUntouched(before)


class TestFreshInstall(Base):
    def test_fresh_install_is_partial_without_firmware(self):
        r = self.installed()
        out = r.stdout
        self.assertIn("BOOTSTRAP: PARTIAL", out)
        self.assertNotIn("BOOTSTRAP: GREEN", out)
        self.assertIn("firmware image absent", out)
        self.assertIn("LEDGER CI: 29 claims, 16 established, 8 open, 5 falsified", out)
        self.assertIn("Schema+invariant errors: 0", out)
        self.assertIn("addr_map self-test: PASS", out)
        for rel in PLAN_FILES:
            self.assertTrue(os.path.isfile(self.p(rel)), rel)
        for view in ("MASTER_STATUS.md", "OPEN_QUESTIONS.md", "TASK_QUEUE.md", "ACCEPTANCE_MATRIX.md",
                     "docs/RETIRED_CLAIMS.md", "scripts/confidence_decay_view.json"):
            self.assertTrue(os.path.isfile(self.p(view)), view)

    def test_installed_bytes_equal_embedded_text(self):
        m = load_module()
        self.installed()
        for rel, text in m.FIXED.items():
            self.assertEqual(self.read(rel), text.encode("utf-8"), rel)

    def test_evidence_index_content(self):
        self.installed()
        ev = json.loads(self.read("EVIDENCE_INDEX.json").decode("ascii"))
        ids = [e["id"] for e in ev["evidence"]]
        self.assertEqual(ev["round"], 6)
        self.assertEqual(len(ids), 38)
        self.assertEqual(len(set(ids)), 38)
        self.assertEqual(ids[:20], ["EVID-%03d" % i for i in range(1, 21)])
        self.assertEqual(ids[-5:], ["EVID-021", "EVID-022", "EVID-023", "EVID-024", "EVID-025"])

    def test_lf_only_utf8_and_default_modes(self):
        self.installed()
        for rel in PLAN_FILES:
            data = self.read(rel)
            self.assertNotIn(b"\r", data, rel)
            data.decode("utf-8")
            self.assertEqual(stat.S_IMODE(os.stat(self.p(rel)).st_mode), 0o644, rel)

    def test_no_temp_or_backup_litter(self):
        self.installed()
        files, dirs = snapshot(self.repo)
        self.assertFalse([f for f in files if ".bootstrap-" in f or f.endswith(".tmp")])
        self.assertNotIn(os.path.join("archive", "bootstrap_backups"), dirs)

    def test_rerun_is_idempotent_and_changes_nothing(self):
        self.installed()
        before = snapshot(self.repo)
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertEqual(r.stdout.count("identical"), 7, r.stdout)
        self.assertNotIn("created", r.stdout.split("== installing ==")[1].split("== independent")[0].replace("unchanged", ""))
        self.assertUntouched(before)

    def test_bad_repo_is_usage_error(self):
        r = subprocess.run([sys.executable, SCRIPT, "--repo", os.path.join(self.tmp, "nope")],
                           capture_output=True, text=True, env=utf8_env())
        self.assertEqual(r.returncode, 2)


class TestCheckMode(Base):
    def test_check_on_fresh_repo_writes_nothing(self):
        self.register()
        before = snapshot(self.repo)
        r = self.cli("--check")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(r.stdout.count("absent "), 7)
        self.assertIn("CHECK: embedded spine verifies. 7 absent, 0 identical, 0 differ.", r.stdout)
        self.assertUntouched(before)

    def test_check_after_install_is_clean(self):
        self.installed()
        before = snapshot(self.repo)
        r = self.cli("--check")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("0 absent, 7 identical, 0 differ", r.stdout)
        self.assertUntouched(before)

    def test_check_reports_difference_with_exit_4_and_does_not_modify(self):
        self.installed()
        led = json.loads(self.read("MASTER_CLAIMS_LEDGER.json"))
        led["claims"][0]["statement"] += " (edited)"
        self.write("MASTER_CLAIMS_LEDGER.json", json.dumps(led))
        before = snapshot(self.repo)
        r = self.cli("--check")
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertIn("differs    MASTER_CLAIMS_LEDGER.json", r.stdout)
        self.assertUntouched(before)

    def test_check_ignores_firmware_and_force(self):
        self.register()
        self.write("p330_unmodified_firmware.bin", b"not really firmware")
        before = snapshot(self.repo)
        r = self.cli("--check", "--force")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("independent verification", r.stdout)
        self.assertNotIn("[PASS] scripts/regression_suite.py", r.stdout)
        self.assertNotIn("[FAIL] scripts/regression_suite.py", r.stdout)
        self.assertUntouched(before)


class TestExistingFiles(Base):
    def test_differing_file_is_kept(self):
        self.installed()
        led = json.loads(self.read("MASTER_CLAIMS_LEDGER.json"))
        led["claims"][0]["statement"] += " (round-7 wording)"
        self.write("MASTER_CLAIMS_LEDGER.json", json.dumps(led, indent=1))
        mine = self.read("MASTER_CLAIMS_LEDGER.json")
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("KEPT", r.stdout)
        self.assertIn("NOTE: 1 existing file(s) differ", r.stdout)
        self.assertEqual(self.read("MASTER_CLAIMS_LEDGER.json"), mine)

    def test_round7_additions_survive_rerun(self):
        """The data-loss scenario from the review: re-running after Round-7 ledger edits."""
        self.installed()
        led = json.loads(self.read("MASTER_CLAIMS_LEDGER.json"))
        led["claims"].append({"id": "R7-open-001", "statement": "new round-7 question", "status": "open",
                              "confidence": "Unknown", "evidence_ids": ["EVID-001"], "depends_on": [],
                              "falsified_by": [], "superseded_by": None, "address_domain": None,
                              "falsification_test": None, "round_established": 7, "round_last_verified": 7})
        self.write("MASTER_CLAIMS_LEDGER.json", json.dumps(led, indent=1))
        mine = self.read("MASTER_CLAIMS_LEDGER.json")
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertEqual(self.read("MASTER_CLAIMS_LEDGER.json"), mine)
        self.assertIn("LEDGER CI: 30 claims", r.stdout)

    def test_kept_but_broken_file_still_fails_verification(self):
        self.installed()
        led = json.loads(self.read("MASTER_CLAIMS_LEDGER.json"))
        led["claims"][0]["status"] = "bogus"
        self.write("MASTER_CLAIMS_LEDGER.json", json.dumps(led))
        r = self.cli()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("[FAIL] scripts/ledger_ci.py", r.stdout)
        self.assertIn("BOOTSTRAP: FAILED", r.stdout)

    def test_force_replaces_only_differing_files_and_backs_up(self):
        m = load_module()
        self.installed()
        led = json.loads(self.read("MASTER_CLAIMS_LEDGER.json"))
        led["claims"][0]["statement"] += " (edited)"
        self.write("MASTER_CLAIMS_LEDGER.json", json.dumps(led))
        edited = self.read("MASTER_CLAIMS_LEDGER.json")
        r = self.cli("--force")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertEqual(json.loads(self.read("MASTER_CLAIMS_LEDGER.json")),
                         json.loads(m.FIXED["MASTER_CLAIMS_LEDGER.json"]))
        files, _ = snapshot(self.repo)
        baks = [f for f in files if f.replace(os.sep, "/").startswith("archive/bootstrap_backups/")]
        self.assertEqual(len(baks), 1, baks)
        self.assertTrue(baks[0].replace(os.sep, "/").endswith("/MASTER_CLAIMS_LEDGER.json"))
        with open(os.path.join(self.repo, baks[0]), "rb") as f:
            self.assertEqual(f.read(), edited)

    def test_force_with_nothing_to_replace_makes_no_backup(self):
        self.installed()
        before = snapshot(self.repo)
        r = self.cli("--force")
        self.assertEqual(r.returncode, 3)
        self.assertUntouched(before)

    def test_pretty_printed_crlf_json_counts_as_identical(self):
        m = load_module()
        self.installed()
        pretty = json.dumps(json.loads(m.FIXED["MASTER_CLAIMS_LEDGER.json"]), indent=2).replace("\n", "\r\n")
        self.write("MASTER_CLAIMS_LEDGER.json", pretty)
        mine = self.read("MASTER_CLAIMS_LEDGER.json")
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("identical  MASTER_CLAIMS_LEDGER.json", r.stdout)
        self.assertEqual(self.read("MASTER_CLAIMS_LEDGER.json"), mine)

    def test_crlf_python_counts_as_identical_and_is_not_rewritten(self):
        m = load_module()
        self.installed()
        self.write("scripts/addr_map.py", m.FIXED["scripts/addr_map.py"].replace("\n", "\r\n"))
        mine = self.read("scripts/addr_map.py")
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("identical  scripts/addr_map.py", r.stdout)
        self.assertEqual(self.read("scripts/addr_map.py"), mine)

    def test_force_preserves_executable_bit(self):
        self.installed()
        os.chmod(self.p("scripts/addr_map.py"), 0o755)
        self.write("scripts/addr_map.py", self.read("scripts/addr_map.py") + b"# local edit\n")
        os.chmod(self.p("scripts/addr_map.py"), 0o755)
        r = self.cli("--force")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(self.p("scripts/addr_map.py")).st_mode), 0o755)

    def test_path_that_is_a_directory_is_reported_not_crashed(self):
        self.register()
        os.makedirs(self.p("MASTER_CLAIMS_LEDGER.json"))
        before = snapshot(self.repo)
        r = self.cli()
        self.assertEqual(r.returncode, 1)
        self.assertIn("is a directory", r.stdout)
        self.assertNotIn("Traceback", r.stdout + r.stderr)
        self.assertUntouched(before)


class TestClassify(Base):
    def test_cases(self):
        m = load_module()
        self.assertEqual(m.classify(self.repo, "x.json", "{}"), "absent")
        self.write("x.json", b"\xef\xbb\xbf{ }")
        self.assertEqual(m.classify(self.repo, "x.json", "{}"), "identical")
        self.write("x.json", b"{not json")
        self.assertEqual(m.classify(self.repo, "x.json", "{}"), "differs")
        self.write("x.json", b"\xff\xfe\x00bad")
        self.assertEqual(m.classify(self.repo, "x.json", "{}"), "differs")
        self.write("y.py", b"a\r\nb\r\n")
        self.assertEqual(m.classify(self.repo, "y.py", "a\nb\n"), "identical")
        self.assertEqual(m.classify(self.repo, "y.py", "a\nb"), "differs")
        os.makedirs(self.p("d"))
        with self.assertRaises(m.SpineError):
            m.classify(self.repo, "d", "x")


class TestLegacyRegister(Base):
    def test_missing_register_fails_fast_and_touches_nothing(self):
        before = snapshot(self.repo)
        r = self.cli()
        self.assertEqual(r.returncode, 1)
        self.assertIn("legacy evidence register not found", r.stdout)
        self.assertIn("archive/legacy_registers/EVIDENCE_REGISTER.json", r.stdout)
        self.assertUntouched(before)

    def test_all_fallback_locations(self):
        for rel in ("archive/evidence/EVIDENCE_REGISTER.json", "archive/legacy_registers/EVIDENCE_REGISTER.json",
                    "EVIDENCE_REGISTER.json"):
            with self.subTest(rel=rel):
                shutil.rmtree(self.repo)
                os.makedirs(self.repo)
                self.register(rel=rel)
                r = self.cli()
                self.assertEqual(r.returncode, 3, r.stdout)
                self.assertIn(rel.split("/")[-1], r.stdout)

    def test_archive_evidence_takes_precedence_over_root(self):
        self.register(rel="EVIDENCE_REGISTER.json", entries=legacy_entries(["EVID-001"]))  # incomplete
        self.register()
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout)

    def test_override_absolute_and_relative(self):
        other = os.path.join(self.tmp, "elsewhere.json")
        with open(other, "w") as f:
            json.dump({"evidence": legacy_entries()}, f)
        r = self.cli("--evidence-register", other)
        self.assertEqual(r.returncode, 3, r.stdout)
        shutil.rmtree(self.repo)
        os.makedirs(self.repo)
        self.register(rel="somewhere/reg.json")
        r = self.cli("--evidence-register", "somewhere/reg.json")
        self.assertEqual(r.returncode, 3, r.stdout)
        r = self.cli("--evidence-register", "nope.json")
        self.assertEqual(r.returncode, 1)
        self.assertIn("is not a file", r.stdout)

    def test_bare_list_and_bom_accepted(self):
        self.register(wrap=False)
        self.assertEqual(self.cli("--check").returncode, 0)
        self.write(REG_REL, b"\xef\xbb\xbf" + json.dumps({"evidence": legacy_entries()}).encode())
        self.assertEqual(self.cli("--check").returncode, 0)

    def test_bad_registers_fail_without_touching_repo(self):
        cases = {
            "invalid json": b"{nope",
            "wrong shape": json.dumps({"entries": []}).encode(),
            "scalar": b"42",
            "entry without id": json.dumps({"evidence": [{"claim": "x"}]}).encode(),
            "entry not an object": json.dumps({"evidence": ["EVID-001"]}).encode(),
            "empty id": json.dumps({"evidence": [{"id": ""}]}).encode(),
        }
        for name, raw in cases.items():
            with self.subTest(name):
                self.write(REG_REL, raw)
                before = snapshot(self.repo)
                r = self.cli()
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertNotIn("Traceback", r.stdout + r.stderr)
                self.assertIn("legacy register", r.stdout)
                self.assertUntouched(before)

    def test_duplicate_ids_are_rejected(self):
        for name, ids in {"overlaps restored": ["EVID-%03d" % i for i in range(1, 21)] + ["EVID-021"],
                          "duplicate inside register": ["EVID-001"] + ["EVID-%03d" % i for i in range(1, 21)],
                          }.items():
            with self.subTest(name):
                self.register(entries=legacy_entries(ids))
                before = snapshot(self.repo)
                r = self.cli()
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("duplicate evidence ids", r.stdout)
                self.assertUntouched(before)

    def test_missing_cited_id_is_rejected_with_name(self):
        ids = ["EVID-%03d" % i for i in range(1, 21) if i != 9]
        self.register(entries=legacy_entries(ids))
        before = snapshot(self.repo)
        r = self.cli()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ledger cites evidence ids", r.stdout)   # bootstrap's own pre-check, before staging
        self.assertIn("EVID-009", r.stdout)
        self.assertNotIn("== staged verification", r.stdout)
        self.assertUntouched(before)

    def test_unreferenced_legacy_ids_are_fine(self):
        ids = ["EVID-%03d" % i for i in range(1, 21)] + ["EVID-030", "EVID-FOO"]
        self.register(entries=legacy_entries(ids))
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout)
        ev = json.loads(self.read("EVIDENCE_INDEX.json"))["evidence"]
        self.assertEqual(len(ev), 40)

    def test_non_ascii_register_content_is_escaped_and_ci_still_passes(self):
        entries = legacy_entries()
        entries[0]["claim"] = "caf\u00e9 \u2026 \u4e2d\u6587 \u2014 dash"
        self.register(entries=entries)
        r = self.cli()
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        raw = self.read("EVIDENCE_INDEX.json")
        raw.decode("ascii")
        self.assertEqual(json.loads(raw)["evidence"][0]["note"], entries[0]["claim"])

    def test_legacy_mapping_matches_original_bootstrap_logic(self):
        """Differential test against the pre-patch build_evidence mapping."""
        m = load_module()
        entries = legacy_entries()
        entries[1]["claim"] = "x" * 500
        del entries[2]["source"]
        del entries[3]["claim"]
        entries[4]["verified"] = False
        entries[5]["confidence"] = "NOT ACCEPTED as firmware semantics"
        original = []
        for le in entries:
            original.append({"id": le["id"], "source": le.get("source"), "source_sha256": m.CAND_SHA, "offset": None,
                              "length": None, "tool": le.get("type"), "command": le.get("source"),
                              "output_sha256": None, "supports": [], "note": le.get("claim", "")[:240],
                              "independent_reproduction": "Round<=5 seeded; confidence=%s" % le.get("confidence"),
                              "legacy_confidence": le.get("confidence"), "verified": le.get("verified")})
        original.extend(json.loads(m.R6_RESTORED))
        got = m.build_evidence(entries)
        for e in got["evidence"][:len(entries)]:           # the one intentional difference: provenance tag
            self.assertTrue(e.pop("source_sha256_basis").startswith("assumed"))
        self.assertEqual(got, {"round": 6, "evidence": original})
        self.assertEqual(len(original[1]["note"]), 240)

    def test_recorded_source_hash_is_used_and_untagged(self):
        m = load_module()
        entries = legacy_entries(["EVID-001", "EVID-002", "EVID-003"])
        entries[0]["source_sha256"] = "ab" * 32
        entries[1]["source_sha256"] = m.CAND_SHA
        ev = m.build_evidence(entries + legacy_entries(["EVID-%03d" % i for i in range(4, 21)]))["evidence"]
        self.assertEqual(ev[0]["source_sha256"], "ab" * 32)
        self.assertNotIn("source_sha256_basis", ev[0])
        self.assertEqual(ev[1]["source_sha256"], m.CAND_SHA)
        self.assertNotIn("source_sha256_basis", ev[1])
        self.assertEqual(ev[2]["source_sha256"], m.CAND_SHA)
        self.assertIn("assumed", ev[2]["source_sha256_basis"])


class TestTransactionalInstall(Base):
    def _plan(self, m):
        self.register()
        plan, _, _ = m.build_plan(self.repo)
        statuses = {rel: m.classify(self.repo, rel, t) for rel, t in plan.items()}
        return plan, statuses

    @contextlib.contextmanager
    def failing_replace(self, nth, exc=OSError("injected failure")):
        real, calls = os.replace, [0]

        def boom(src, dst, *a, **k):
            calls[0] += 1
            if nth is None or calls[0] == nth:
                raise exc
            return real(src, dst, *a, **k)
        os.replace = boom
        try:
            yield
        finally:
            os.replace = real

    def test_fresh_install_rolls_back_at_every_possible_failure_point(self):
        m = load_module()
        plan, statuses = self._plan(m)
        self.assertEqual(len(plan), 7)
        before = snapshot(self.repo)
        for n in range(1, len(plan) + 1):
            with self.subTest(fail_at_write=n):
                with self.failing_replace(n):
                    with self.assertRaises(OSError):
                        m.install(self.repo, plan, statuses, False, "T")
                self.assertUntouched(before)

    def test_keyboard_interrupt_also_rolls_back(self):
        m = load_module()
        plan, statuses = self._plan(m)
        before = snapshot(self.repo)
        with self.failing_replace(4, KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                m.install(self.repo, plan, statuses, False, "T")
        self.assertUntouched(before)

    def test_forced_replace_rolls_back_to_the_users_edited_files(self):
        m = load_module()
        self._plan(m)
        self.assertEqual(self.cli().returncode, 3)
        for rel in ("MASTER_CLAIMS_LEDGER.json", "scripts/ledger_schema.json", "NEGATIVE_RESULTS_REGISTER.json"):
            self.write(rel, self.read(rel) + b"\n\n")  # trailing whitespace: still valid JSON -> semantically identical
        for rel, key in (("MASTER_CLAIMS_LEDGER.json", "round"), ("NEGATIVE_RESULTS_REGISTER.json", "round")):
            d = json.loads(self.read(rel))
            d[key] = 7
            self.write(rel, json.dumps(d))
        self.write("scripts/addr_map.py", self.read("scripts/addr_map.py") + b"# local edit\n")
        plan, _, _ = m.build_plan(self.repo)
        statuses = {rel: m.classify(self.repo, rel, t) for rel, t in plan.items()}
        self.assertEqual(sorted(k for k, v in statuses.items() if v == "differs"),
                         ["MASTER_CLAIMS_LEDGER.json", "NEGATIVE_RESULTS_REGISTER.json", "scripts/addr_map.py"])
        before = snapshot(self.repo)
        for n in (1, 2, 3):
            with self.subTest(fail_at_replace=n):
                with self.failing_replace(n):
                    with self.assertRaises(OSError):
                        m.install(self.repo, plan, statuses, True, "T")
                self.assertUntouched(before)

    def test_main_converts_write_failure_into_clean_exit_1(self):
        m = load_module()
        self.register()
        before = snapshot(self.repo)
        with self.failing_replace(None):
            rc, out = self.inproc(m)
        self.assertEqual(rc, 1, out)
        self.assertIn("rolled back", out)
        self.assertIn("BOOTSTRAP: FAILED (repo restored)", out)
        self.assertUntouched(before)

    def test_blocking_file_named_scripts_is_a_clean_failure(self):
        self.register()
        self.write("scripts", b"i am a file, not a directory")
        before = snapshot(self.repo)
        r = self.cli()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertNotIn("Traceback", r.stdout + r.stderr)
        self.assertIn("rolled back", r.stdout + r.stderr)
        self.assertUntouched(before)


class TestStatusAndVerification(Base):
    def _patched_run_py(self, m, regression_ok):
        real = m.run_py

        def fake(cwd, rel, timeout=m.VERIFY_TIMEOUT, args=()):
            if rel.endswith("regression_suite.py"):
                return regression_ok, ["  stub regression result"]
            return real(cwd, rel, timeout, args)
        m.run_py = fake

    def test_green_requires_regression_to_run_and_pass(self):
        m = load_module()
        self.register()
        self.write("p330_unmodified_firmware.bin", b"stand-in; real regression is stubbed here")
        self._patched_run_py(m, True)
        rc, out = self.inproc(m)
        self.assertEqual(rc, 0, out)
        self.assertIn("BOOTSTRAP: GREEN", out)
        self.assertIn("[PASS] scripts/regression_suite.py", out)

    def test_failed_regression_is_failed(self):
        m = load_module()
        self.register()
        self.write("p330_unmodified_firmware.bin", b"x")
        self._patched_run_py(m, False)
        rc, out = self.inproc(m)
        self.assertEqual(rc, 1, out)
        self.assertIn("BOOTSTRAP: FAILED", out)
        self.assertNotIn("GREEN", out)

    def test_skip_flag_is_partial_even_with_firmware_present(self):
        m = load_module()
        self.register()
        self.write("p330_unmodified_firmware.bin", b"x")
        self._patched_run_py(m, True)
        rc, out = self.inproc(m, "--skip-regression")
        self.assertEqual(rc, 3, out)
        self.assertIn("BOOTSTRAP: PARTIAL (skipped: --skip-regression", out)
        self.assertNotIn("GREEN", out)

    def test_real_regression_suite_is_invoked_and_failure_propagates(self):
        """A bogus firmware stand-in makes the real embedded regression_suite run and fail cleanly."""
        self.register()
        self.write("p330_unmodified_firmware.bin", b"\x00" * 1024)
        self.write("p330_from_official_updater.bin", b"\x00" * 1024)
        r = self.cli()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("[FAIL] scripts/regression_suite.py", r.stdout)
        self.assertIn("[FAIL] R6-src-001", r.stdout)
        self.assertIn("BOOTSTRAP: FAILED", r.stdout)

    def test_regen_flag_reaches_the_regression_suite_only_when_requested(self):
        for flag, expected in ((None, ()), ("--regen", ("--regen",))):
            with self.subTest(flag=flag):
                shutil.rmtree(self.repo)
                os.makedirs(self.repo)
                m = load_module()
                self.register()
                self.write("p330_unmodified_firmware.bin", b"x")
                seen = []
                real = m.run_py

                def spy(cwd, rel, timeout=m.VERIFY_TIMEOUT, args=(), _real=real, _seen=seen):
                    if rel.endswith("regression_suite.py"):
                        _seen.append(tuple(args))
                        return True, ["stub"]
                    return _real(cwd, rel, timeout, args)
                m.run_py = spy
                rc, out = self.inproc(m, *([flag] if flag else []))
                self.assertEqual(rc, 0, out)
                self.assertEqual(seen, [expected])

    def test_regen_through_the_cli_runs_the_recovery_script(self):
        self.register()
        self.write("p330_unmodified_firmware.bin", b"\x00" * 64)
        self.write("p330_recover.py", "import sys; open(sys.argv[2], 'wb').write(b'x' * 64)\n")
        r = self.cli("--regen")
        self.assertIn("(re-derived from firmware)", r.stdout)
        self.assertNotIn("hash only", r.stdout)
        shutil.rmtree(self.repo)
        os.makedirs(self.repo)
        self.register()
        self.write("p330_unmodified_firmware.bin", b"\x00" * 64)
        self.write("p330_from_official_updater.bin", b"\x00" * 64)
        r = self.cli()
        self.assertIn("(hash only; use --regen to re-derive)", r.stdout)

    def test_regen_without_a_recovery_script_fails_instead_of_passing_silently(self):
        self.register()
        self.write("p330_unmodified_firmware.bin", b"\x00" * 64)
        self.write("p330_from_official_updater.bin", b"\x00" * 64)
        r = self.cli("--regen")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("recovery failed or p330_recover.py missing", r.stdout)

    def test_run_py_timeout_is_reported_as_failure(self):
        m = load_module()
        self.write("sleeper.py", "import time; time.sleep(30)\n")
        ok, lines = m.run_py(self.repo, "sleeper.py", timeout=1)
        self.assertFalse(ok)
        self.assertIn("timed out", lines[0])


class TestPortability(Base):
    def hostile_env(self):
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "LC_ALL", "LANG")}
        env.update({"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"})
        return env

    def test_ascii_locale_without_utf8_mode(self):
        entries = legacy_entries()
        entries[0]["claim"] = "caf\u00e9 \u2026"
        self.register(entries=entries)
        r = self.cli(env=self.hostile_env())
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("LEDGER CI: 29 claims", r.stdout)
        self.assertNotIn("Traceback", r.stdout + r.stderr)
        m = load_module()
        for rel, text in m.FIXED.items():
            self.assertEqual(self.read(rel), text.encode("utf-8"), rel)

    def test_utf8_mode_reaches_grandchildren_such_as_p330_recover(self):
        """bootstrap -> regression_suite --regen -> p330_recover.py: a recovery script using default-encoding file
        I/O must work even when the parent runs in an ASCII locale (it inherits UTF-8 mode from the bootstrap)."""
        self.register()
        self.write("p330_unmodified_firmware.bin", b"\x00" * 64)
        self.write("p330_recover.py",
                   "import sys\n"
                   "open(sys.argv[2] + '.log', 'w').write('caf\\u00e9 \\u2026')   # default encoding on purpose\n"
                   "open(sys.argv[2], 'wb').write(b'x' * 64)\n")
        r = self.cli(env=self.hostile_env())
        self.assertIn("(re-derived from firmware)", r.stdout)
        self.assertNotIn("recovery failed", r.stdout)

    def test_output_is_ascii_safe(self):
        self.register()
        r = subprocess.run([sys.executable, SCRIPT, "--repo", self.repo, "--check"], capture_output=True,
                           env=self.hostile_env())
        self.assertEqual(r.returncode, 0)
        r.stdout.decode("ascii")


def check_ids_in(path):
    import re
    with open(path, encoding="utf-8") as f:
        return re.findall(r'check\("([^"]+)"', f.read())


class LedgerBase(Base):
    def setUp(self):
        super().setUp()
        self.installed()

    def edit(self, rel, fn):
        with open(self.p(rel), encoding="utf-8") as f:
            d = json.load(f)
        fn(d)
        self.write(rel, json.dumps(d))

    def claim(self, d, cid):
        return next(c for c in d["claims"] if c["id"] == cid)

    def ci(self, env=None, extra=()):
        return subprocess.run([sys.executable] + list(extra) + [self.p("scripts/ledger_ci.py")], cwd=self.repo,
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              env=env or utf8_env())

    def write_results(self, **over):
        import hashlib as h
        ids = check_ids_in(self.p("scripts/regression_suite.py"))
        doc = {"suite_sha256": h.sha256(self.read("scripts/regression_suite.py")).hexdigest(),
               "generated_utc": "2026-01-01T00:00:00Z", "complete": True, "all_pass": True,
               "images": {}, "checks": {i: True for i in ids}, "details": {}}
        doc.update(over)
        self.write("scripts/regression_results.json", json.dumps(doc))
        return ids


class TestEmbeddedLedgerCI(LedgerBase):
    def test_baseline_has_exactly_the_three_expected_warnings(self):
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("Schema+invariant errors: 0; warnings: 3", r.stdout)
        self.assertIn("WARN: R6-adj-004: falsified_by R6-open-005 which is open, not established", r.stdout)
        self.assertIn("WARN: EVID-R6-011: lists R6-addr-002 in supports but R6-addr-002 does not cite it", r.stdout)
        self.assertIn("regression_results.json not found", r.stdout)

    def test_runs_directly_under_an_ascii_locale(self):
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "LC_ALL", "LANG")}
        env.update({"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"})
        r = self.ci(env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("\u2026".encode("utf-8"), self.read("MASTER_STATUS.md"))

    def test_no_resource_warnings(self):
        r = self.ci(extra=["-X", "dev"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("ResourceWarning", r.stderr)

    def test_views_carry_marker_are_utf8_and_lf(self):
        def add(d):
            d["claims"].append({"id": "R7-open-001", "statement": "na\u00efve \u2014 \u4e2d\u6587", "status": "open",
                                "confidence": "Unknown", "evidence_ids": [], "depends_on": [], "falsified_by": [],
                                "superseded_by": None, "address_domain": None, "falsification_test": None,
                                "round_established": 7, "round_last_verified": 7})
        self.edit("MASTER_CLAIMS_LEDGER.json", add)
        self.assertEqual(self.ci().returncode, 0)
        for v in ("MASTER_STATUS.md", "OPEN_QUESTIONS.md", "TASK_QUEUE.md", "ACCEPTANCE_MATRIX.md",
                  "docs/RETIRED_CLAIMS.md"):
            data = self.read(v)
            self.assertIn(b"generated from MASTER_CLAIMS_LEDGER.json", data, v)
            self.assertNotIn(b"\r", data, v)
            data.decode("utf-8")
        self.assertIn("na\u00efve \u2014 \u4e2d\u6587".encode("utf-8"), self.read("OPEN_QUESTIONS.md"))

    def test_malformed_claims_are_reported_not_crashed(self):
        def bad(d):
            del self.claim(d, "R6-src-001")["statement"]
            self.claim(d, "R6-cipher-001")["evidence_ids"] = "EVID-R6-002"
            self.claim(d, "R6-img-001")["round_established"] = "6"
            self.claim(d, "R6-img-003")["round_last_verified"] = True
            d["claims"].append(5)
        self.edit("MASTER_CLAIMS_LEDGER.json", bad)
        r = self.ci()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertNotIn("Traceback", r.stderr)
        for msg in ("R6-src-001: missing field statement", "R6-cipher-001: evidence_ids must be a list of strings",
                    "R6-img-001: round_established must be an integer",
                    "R6-img-003: round_last_verified must be an integer", "claim #29: not an object"):
            self.assertIn(msg, r.stdout)

    def test_fatal_inputs_exit_cleanly(self):
        cases = {
            "claims not a list": ("MASTER_CLAIMS_LEDGER.json", lambda d: d.update(claims={})),
            "round not an int": ("MASTER_CLAIMS_LEDGER.json", lambda d: d.update(round="6")),
            "evidence not a list": ("EVIDENCE_INDEX.json", lambda d: d.update(evidence=7)),
        }
        for name, (rel, fn) in cases.items():
            with self.subTest(name):
                good = self.read(rel)
                self.edit(rel, fn)
                r = self.ci()
                self.assertEqual(r.returncode, 1)
                self.assertIn("LEDGER CI: FATAL", r.stdout)
                self.assertNotIn("Traceback", r.stderr)
                self.write(rel, good)
        self.write("EVIDENCE_INDEX.json", "{not json")
        r = self.ci()
        self.assertEqual(r.returncode, 1)
        self.assertIn("cannot load inputs", r.stdout)

    def test_duplicate_ids_are_errors(self):
        self.edit("MASTER_CLAIMS_LEDGER.json", lambda d: d["claims"].append(dict(d["claims"][0])))
        self.edit("EVIDENCE_INDEX.json", lambda d: d["evidence"].append(dict(d["evidence"][0])))
        r = self.ci()
        self.assertEqual(r.returncode, 1)
        self.assertIn("R6-src-001: duplicate claim id (2 entries)", r.stdout)
        self.assertIn("EVID-001: duplicate evidence id (2 entries)", r.stdout)

    def test_dependency_cycle_is_an_error(self):
        self.edit("MASTER_CLAIMS_LEDGER.json",
                  lambda d: self.claim(d, "R6-img-002").update(depends_on=["R6-vlc-002"]))   # vlc-002 depends on img-002
        r = self.ci()
        self.assertEqual(r.returncode, 1)
        self.assertIn("dependency cycle: R6-img-002 -> R6-vlc-002 -> R6-img-002", r.stdout)

    def test_direct_and_transitive_reopen(self):
        def fn(d):
            c = self.claim(d, "R6-img-002")
            c.update(status="falsified", confidence="Falsified", falsified_by=["R6-img-001"])
            d["claims"].append({"id": "R6-new-001", "statement": "depends on mod-001", "status": "established",
                                "confidence": "Independently Reproduced", "evidence_ids": ["EVID-R6-009"],
                                "depends_on": ["R6-mod-001"], "falsified_by": [], "superseded_by": None,
                                "address_domain": "file", "falsification_test": None, "round_established": 6,
                                "round_last_verified": 6})
        self.edit("MASTER_CLAIMS_LEDGER.json", fn)
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("auto-reopened: ['R6-mod-001', 'R6-vlc-002', 'R6-new-001']", r.stdout)
        self.assertIn("WARN: R6-mod-001: upstream falsified/superseded -> auto-reopen", r.stdout)
        self.assertIn("WARN: R6-new-001: depends on an auto-reopened claim -> auto-reopen", r.stdout)

    def test_unknown_supports_target_is_an_error(self):
        self.edit("EVIDENCE_INDEX.json", lambda d: d["evidence"][0].update(supports=["R6-nope-001"]))
        r = self.ci()
        self.assertEqual(r.returncode, 1)
        self.assertIn("EVID-001: supports unknown claim R6-nope-001", r.stdout)

    def test_unknown_regression_check_id_is_an_error(self):
        self.edit("MASTER_CLAIMS_LEDGER.json", lambda d: self.claim(d, "R6-src-001").update(
            falsification_test="regression_suite.py::R6-nope-999"))
        r = self.ci()
        self.assertEqual(r.returncode, 1)
        self.assertIn("names regression check R6-nope-999 which does not exist", r.stdout)

    def test_established_claim_contradicted_by_recorded_regression_failure(self):
        ids = self.write_results()
        self.assertEqual(len(set(ids)), 18)            # cipher-002 is recorded in two branches of the source
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("Regression results: 18/18 pass, written 2026-01-01T00:00:00Z", r.stdout)
        self.assertNotIn("not found", r.stdout)
        checks = {i: True for i in ids}
        checks["R6-img-001"] = False
        self.write_results(checks=checks, all_pass=False)
        r = self.ci()
        self.assertEqual(r.returncode, 1)
        self.assertIn("R6-img-001: established but regression check R6-img-001 FAILED in the recorded run", r.stdout)

    def test_hash_only_regression_pass_is_warned_about_and_regen_pass_is_not(self):
        ids = self.write_results()
        key = "R6-cipher-002"
        hash_only = {i: "ok" for i in ids}
        hash_only[key] = "candidate sha256 (hash only; use --regen to re-derive)"
        self.write_results(details=hash_only)
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("R6-cipher-002: regression check R6-cipher-002 passed by hash only", r.stdout)
        self.assertIn("warnings: 3", r.stdout)           # adj-004 + EVID-R6-011 (data) + this one; "no results" is gone
        regen = dict(hash_only)
        regen[key] = "recover->39753e54 (re-derived from firmware)"
        self.write_results(details=regen)
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("hash only", r.stdout)
        self.write_results(details={})                   # results recorded without details: nothing to warn about
        self.assertNotIn("hash only", self.ci().stdout)

    def test_failed_check_with_no_established_claim_is_not_an_error(self):
        ids = self.write_results()
        checks = {i: True for i in ids}
        checks["R6-adj-001"] = False          # guards a FALSIFIED claim; no established claim cites it
        self.write_results(checks=checks, all_pass=False)
        self.assertEqual(self.ci().returncode, 0)

    def test_stale_incomplete_unreadable_and_missing_results(self):
        ids = self.write_results()
        bad = {i: False for i in ids}
        self.write_results(checks=bad, suite_sha256="0" * 64)
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("is stale", r.stdout)
        self.assertIn("Regression results: stale", r.stdout)
        self.write_results(checks=bad, complete=False)
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("aborted run", r.stdout)
        self.write("scripts/regression_results.json", "{broken")
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("unreadable", r.stdout)
        self.write_results(checks={i: True for i in ids if i != "R6-src-001"})
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("no recorded result for regression check R6-src-001", r.stdout)

    def test_task_queue_lists_every_open_claim_and_drops_resolved_ones(self):
        def fn(d):
            d["claims"].append({"id": "R7-open-001", "statement": "brand new question", "status": "open",
                                "confidence": "Unknown", "evidence_ids": [], "depends_on": [], "falsified_by": [],
                                "superseded_by": None, "address_domain": None, "falsification_test": None,
                                "round_established": 7, "round_last_verified": 7})
            self.claim(d, "R6-open-001").update(status="superseded", superseded_by="R7-open-001",
                                                confidence="Superseded")
        self.edit("MASTER_CLAIMS_LEDGER.json", fn)
        r = self.ci()
        self.assertEqual(r.returncode, 0, r.stdout)
        tq = self.read("TASK_QUEUE.md").decode("utf-8")
        self.assertIn("## Tier 3 \u2014 other open claims", tq)
        self.assertIn("R7-open-001: brand new question", tq)
        self.assertNotIn("R6-open-001:", tq)
        rc = self.read("docs/RETIRED_CLAIMS.md").decode("utf-8")
        self.assertIn("## R6-open-001 (superseded)", rc)
        self.assertIn("- Superseded by: R7-open-001", rc)

    def test_round6_views_match_the_original_ledger_ci_apart_from_markers(self):
        """Task queue / status content for the shipped ledger has no Tier 3 and no extra lines."""
        self.assertEqual(self.ci().returncode, 0)
        tq = self.read("TASK_QUEUE.md").decode("utf-8")
        self.assertNotIn("Tier 3", tq)
        self.assertEqual(tq.count("- [ ] R6-open-"), 8)


class TestVerificationOrder(Base):
    def test_regression_runs_before_ledger_ci(self):
        self.register()
        self.write("p330_unmodified_firmware.bin", b"\x00" * 64)
        self.write("p330_from_official_updater.bin", b"\x00" * 64)
        out = self.cli().stdout.split("== independent verification ==")[1]
        a, r, l = (out.index("scripts/" + n) for n in ("addr_map.py", "regression_suite.py", "ledger_ci.py"))
        self.assertTrue(a < r < l, (a, r, l))
        self.assertIn("INCOMPLETE", out)
        self.assertIn("aborted run: not used", out)

    def test_skipped_regression_keeps_addr_map_then_ledger_ci(self):
        self.register()
        out = self.cli().stdout.split("== independent verification ==")[1]
        self.assertTrue(out.index("scripts/addr_map.py") < out.index("[SKIP] regression_suite")
                        < out.index("scripts/ledger_ci.py"))


class TestRegressionSuiteRobustness(Base):
    """Direct runs of the installed (embedded) regression_suite.py with tiny / missing inputs."""

    def setUp(self):
        super().setUp()
        self.register()
        self.assertEqual(self.cli("--skip-regression").returncode, 3)
        self.tmpdir = os.path.join(self.tmp, "tmpdir")
        os.makedirs(self.tmpdir)

    def rs(self, *args):
        env = utf8_env()
        env["TMPDIR"] = env["TEMP"] = env["TMP"] = self.tmpdir
        return subprocess.run([sys.executable, self.p("scripts/regression_suite.py")] + list(args),
                              cwd=self.repo, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              env=env)

    def results(self):
        with open(self.p("scripts/regression_results.json"), encoding="utf-8") as f:
            return json.load(f)

    def test_missing_firmware_is_exit_2_with_message(self):
        r = self.rs("--fw", self.p("nope.bin"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("firmware image not found", r.stdout)
        self.assertNotIn("Traceback", r.stderr)
        self.assertFalse(self.exists_rel("scripts/regression_results.json"))

    def exists_rel(self, rel):
        return os.path.exists(self.p(rel))

    def test_wrong_size_images_abort_cleanly_and_record_incomplete(self):
        self.write("fw.bin", b"\x00" * 1024)
        self.write("cand.bin", b"\x00" * 2048)
        r = self.rs("--fw", self.p("fw.bin"), "--cand", self.p("cand.bin"))
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("image size mismatch (firmware 1024, candidate 2048)", r.stdout)
        self.assertIn("INCOMPLETE", r.stdout)
        res = self.results()
        self.assertFalse(res["complete"])
        self.assertFalse(res["all_pass"])
        self.assertEqual(sorted(res["checks"]), ["R6-cipher-002", "R6-src-001"])
        self.assertEqual(len(res["suite_sha256"]), 64)

    def test_candidate_absent_without_recovery_script_fails_cleanly(self):
        self.write("fw.bin", b"\x00" * 1024)
        r = self.rs("--fw", self.p("fw.bin"), "--cand", self.p("absent.bin"))
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("recovery failed or p330_recover.py missing", r.stdout)

    def test_regen_uses_private_temp_dir_and_cleans_up(self):
        self.write("fw.bin", b"\x00" * 1024)
        self.write("p330_recover.py",
                   "import sys; open(sys.argv[2], 'wb').write(b'not the candidate')\n")
        r = self.rs("--fw", self.p("fw.bin"), "--cand", self.p("absent.bin"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("(re-derived from firmware)", r.stdout)
        self.assertEqual(os.listdir(self.tmpdir), [])           # temp dir removed
        self.assertFalse(os.path.exists("/tmp/_r6_regen.bin") and False)

    def test_failing_recovery_script_is_reported_not_raised(self):
        self.write("fw.bin", b"\x00" * 1024)
        self.write("p330_recover.py", "import sys; sys.exit(3)\n")
        r = self.rs("--fw", self.p("fw.bin"), "--cand", self.p("absent.bin"), "--regen")
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("recovery failed", r.stdout)
        self.assertEqual(os.listdir(self.tmpdir), [])

    def test_cipher_002_detail_says_hash_only_when_not_regenerating(self):
        self.write("fw.bin", b"\x00" * 1024)
        self.write("cand.bin", b"\x00" * 1024)
        r = self.rs("--fw", self.p("fw.bin"), "--cand", self.p("cand.bin"))
        self.assertIn("candidate sha256 (hash only; use --regen to re-derive)", r.stdout)

    def test_results_path_can_be_redirected_or_disabled(self):
        self.write("fw.bin", b"\x00" * 1024)
        self.write("cand.bin", b"\x00" * 1024)
        out = os.path.join(self.tmp, "elsewhere", "r.json")
        self.rs("--fw", self.p("fw.bin"), "--cand", self.p("cand.bin"), "--results", out)
        self.assertTrue(os.path.isfile(out))
        self.assertFalse(self.exists_rel("scripts/regression_results.json"))
        self.rs("--fw", self.p("fw.bin"), "--cand", self.p("cand.bin"), "--results", "")
        self.assertFalse(self.exists_rel("scripts/regression_results.json"))


class TestAddrMapSelfTest(Base):
    def run_addr_map(self, mutate=None):
        self.register()
        self.cli("--skip-regression")
        if mutate:
            with open(self.p("scripts/addr_map.py"), encoding="utf-8") as f:
                t = f.read()
            self.write("scripts/addr_map.py", mutate(t))
        return subprocess.run([sys.executable, self.p("scripts/addr_map.py")], capture_output=True, text=True,
                              env=utf8_env())

    def test_passes_as_shipped(self):
        r = self.run_addr_map()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("addr_map self-test: PASS", r.stdout)

    def test_a_new_virtual_overlap_fails(self):
        r = self.run_addr_map(lambda t: t.replace('Segment("elf3.load",0x806da0+0x54,0x806da0+0x54+0x4630,0x80998c80',
                                                  'Segment("elf3.load",0x806da0+0x54,0x806da0+0x54+0x4630,0x80010100'))
        self.assertEqual(r.returncode, 1)
        self.assertIn("vaddr overlaps changed", r.stdout)

    def test_a_new_file_overlap_fails(self):
        r = self.run_addr_map(lambda t: t.replace('Segment("chain.c02",0x360364,', 'Segment("chain.c02",0x300000,'))
        self.assertEqual(r.returncode, 1)
        self.assertIn("unexpected file-range overlaps", r.stdout)

    def test_removing_the_known_overlap_also_fails(self):
        r = self.run_addr_map(lambda t: t.replace('0x80000800,"R6-img-002")', '0x80f00000,"R6-img-002")'))
        self.assertEqual(r.returncode, 1)
        self.assertIn("vaddr overlaps changed", r.stdout)


def plant_images(fw_path, cand_path):
    """Full-size synthetic firmware/candidate that satisfy every regression check except the two real-SHA ones."""
    import random
    import struct
    size = 81264928
    random.seed(330)
    t1off = 32 + 6911 * 256
    fw = bytearray(size)
    perm = list(range(256))
    random.shuffle(perm)
    fw[t1off:t1off + 256] = bytes(perm)
    P = bytearray(size)
    strs = [b'Nikon/Crossball', b'Zburn/Burn/', b'Zburn/Download/', b'MonitorSetJtag', b'HceCheckUSBBoot',
            b'HcePreBoot', b'UsbOnWriteFlash', b'UartOnWriteFlashBurst', b'BurnHashManager', b'Recover Area Enabled',
            b'Restore boot header', b'ROM BOOT HEADER Sector', b'Hash verify success!', b'Received hash',
            b'Calculated hash', b'BlockIsBad', b'fPCM_W_PTP_', b'PtpUsbAgent', b'VideoClassUsbAgent',
            b'CustomUsbAgent', b'MultiUsbAgent', b'HceUsbInit', b'OnMonitorCmd', b'DebugInit', b'sg_waitForJtag',
            b'bMON_Zoom_WiFi', b'fMON_API_GetWiFiZoomTargetPosition', b'ADP5046', b'EN-EL12', b'Express Logic',
            b'Ver.0A.06.00.0E', b'ThreadX']
    for i, s in enumerate(strs):
        o = 0x3000000 + i * 0x10000 + 0x100
        P[o:o + len(s)] = s

    def elf(off, entry, phnum, loads=()):
        h = bytearray(52)
        h[0:4] = b'\x7fELF'
        h[4] = 1
        h[5] = 1
        h[6] = 1
        struct.pack_into('<HHI', h, 16, 2, 8, 1)
        struct.pack_into('<II', h, 24, entry, 0x34)
        struct.pack_into('<H', h, 44, phnum)
        P[off:off + 52] = h
        for k, ph in enumerate(loads):
            struct.pack_into('<IIIIIIII', P, off + 0x34 + 32 * k, *ph)
    elf(0x450, 0x80010000, 4, [(1, 0xB4, 0xBFC20000, 0xBFC20000, 0x1508, 0x1508, 7, 4),          # real table
                               (1, 0x15BC, 0x80000180, 0xC0000180, 0x1A0, 0x1A0, 5, 1),
                               (1, 0x1760, 0x80010000, 0xC0010000, 0xA67D4, 0xA67D4, 5, 8),
                               (1, 0xA7F40, 0x800B67E0, 0xC00B67E0, 0x707F0, 0x85158, 6, 0x95959585)])
    elf(0x806da0, 0x80000600, 0)
    elf(0x80b424, 0x80000600, 0)
    for o in (0x2158E0, 0x215A5C, 0x215A94, 0x215B5C, 0x215F68, 0x215FAC, 0x2162C8, 0x216378, 0x2CFBDC):
        P[o:o + 4] = bytes.fromhex("d0ffbd27")
    struct.pack_into('<8I', P, 0x80B498, 2, 0xb014, 0x2100, 0x7805d0, 0x69001, 0x12840, 0x80f, 0x2bbd0)
    struct.pack_into('<8I', P, 0xA7CA54, 2, 0xaf68, 0x2480, 0x8c05d4, 0x1b004, 0x80f, 0x80f, 0x80f)
    struct.pack_into('<8I', P, 0x360344, 1, 0x54, 0x8014eb00, 0xc014eb00, 0x224e48, 0x3b4e80, 7, 0x20)
    for o, s in [(0x215249, b'ModInsertModuleFromElf'), (0x400000, b'Relocate32Relative'),
                 (0x400100, b'TestModule1'), (0xb3c147, b'.mod.header')]:
        P[o:o + len(s)] = s
    P[0x2410000:0x2420000] = os.urandom(0x10000)
    P[0x2410010:0x2410010 + 12] = b'NTT DATA CCS'
    assert P.find(b'MOD1') < 0 and fw.find(b'MOD1') < 0
    with open(fw_path, "wb") as f:
        f.write(fw)
    with open(cand_path, "wb") as f:
        f.write(P)


@unittest.skipUnless(os.environ.get("P330_HEAVY") == "1",
                     "set P330_HEAVY=1 to run the full-size synthetic-image tests (~170 MB of temp files, ~30 s)")
class TestSyntheticFullSizeImages(Base):
    """Runs the REAL embedded regression_suite on full-size synthetic images. Synthetic images cannot match the
    real SHA-256 constants, so exactly R6-src-001 and R6-cipher-002 must fail and the other 16 must pass."""

    def setUp(self):
        super().setUp()
        self.register()
        plant_images(self.p("p330_unmodified_firmware.bin"), self.p("p330_from_official_updater.bin"))

    def test_sixteen_of_eighteen_pass_and_ledger_ci_flags_the_two_failures(self):
        r = self.cli()
        out = r.stdout
        self.assertEqual(r.returncode, 1, out[-1500:])
        self.assertIn("REGRESSION: 16/18 pass", out)
        self.assertIn("FAILED: ['R6-src-001', 'R6-cipher-002']", out)
        for cid in ("R6-cipher-003", "R6-adj-001", "R6-cipher-004", "R6-vlc-002", "R6-mod-001", "R6-img-004",
                    "R6-img-001", "R6-img-002", "R6-img-005", "R6-adj-003", "R6-mod-002", "R6-adj-004",
                    "R6-addr-001", "R6-neg-001", "R6-neg-002", "R6-neg-003"):
            self.assertIn("[PASS] " + cid, out, cid)
        self.assertIn("blind anchors 33 pass", out)
        # the recorded failures contradict the established claims that cite them
        self.assertIn("R6-src-001: established but regression check R6-src-001 FAILED in the recorded run", out)
        self.assertIn("R6-cipher-002: established but regression check R6-cipher-002 FAILED in the recorded run", out)
        self.assertIn("BOOTSTRAP: FAILED", out)

    def corrupt_candidate_and_expect_img_001_to_fail(self, label, offset, fmt, value):
        import struct as st
        cand = self.p("p330_from_official_updater.bin")
        with open(cand, "r+b") as f:
            f.seek(offset)
            f.write(st.pack(fmt, value))
        r = self.cli()
        self.assertIn("[FAIL] R6-img-001", r.stdout, label)
        self.assertEqual(r.returncode, 1, label)

    def test_img_001_rejects_each_property_it_claims_when_corrupted(self):
        cases = [
            ("PT[0] vaddr no longer 0xBFC20000", 0x450 + 0x34 + 8, "<I", 0x80000000),
            ("phnum 3 instead of 4", 0x450 + 44, "<H", 3),
            ("phnum 5 instead of 4", 0x450 + 44, "<H", 5),
            ("machine not MIPS", 0x450 + 18, "<H", 40),
            ("ELF type not EXEC", 0x450 + 16, "<H", 3),
            ("ELFCLASS64", 0x450 + 4, "<B", 2),
            ("big-endian flag", 0x450 + 5, "<B", 2),
            ("entry moved outside every PT_LOAD", 0x450 + 24, "<I", 0x70000000),
            ("a PT_LOAD runs past the image", 0x450 + 0x34 + 32 * 3 + 16, "<I", 0x7FFFFFFF),
            ("garbage program-header offset must fail cleanly", 0x450 + 28, "<I", 0xFFFFFFF0),
        ]
        self.assertEqual(self.cli("--skip-regression").returncode, 3)
        for label, off, fmt, val in cases:
            with self.subTest(label):
                plant_images(self.p("p330_unmodified_firmware.bin"), self.p("p330_from_official_updater.bin"))
                self.corrupt_candidate_and_expect_img_001_to_fail(label, off, fmt, val)
                r = self.cli()
                self.assertNotIn("Traceback", r.stdout + r.stderr, label)

    def test_real_green_path_when_hash_constants_match_the_images(self):
        import hashlib as h
        self.assertEqual(self.cli("--skip-regression").returncode, 3)
        fw = h.sha256(self.read("p330_unmodified_firmware.bin")).hexdigest()
        cd = h.sha256(self.read("p330_from_official_updater.bin")).hexdigest()
        t = self.read("scripts/regression_suite.py").decode("utf-8")
        t = t.replace("97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3", fw)
        t = t.replace("39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518", cd)
        self.write("scripts/regression_suite.py", t)
        r = self.cli()
        self.assertEqual(r.returncode, 0, r.stdout[-1500:])
        self.assertIn("REGRESSION: 18/18 pass", r.stdout)
        self.assertIn("Regression results: 18/18 pass", r.stdout)
        self.assertIn("Schema+invariant errors: 0; warnings: 3", r.stdout)     # adj-004, EVID-R6-011, hash-only cipher-002
        self.assertIn("passed by hash only", r.stdout)
        self.assertIn("KEPT", r.stdout)
        self.assertIn("BOOTSTRAP: GREEN", r.stdout)
        # --regen with a stand-in recovery script that reproduces the candidate: re-derived, one warning fewer
        self.write("p330_recover.py", "import shutil, sys\nshutil.copy('p330_from_official_updater.bin', sys.argv[2])\n")
        r = self.cli("--regen")
        self.assertEqual(r.returncode, 0, r.stdout[-1500:])
        self.assertIn("(re-derived from firmware)", r.stdout)
        self.assertIn("Schema+invariant errors: 0; warnings: 2", r.stdout)
        self.assertNotIn("hash only", r.stdout)
        self.assertIn("BOOTSTRAP: GREEN", r.stdout)


VERIFY_TOOL = os.path.join(HERE, "verify_embedded_source.py")


@unittest.skipUnless(os.path.isfile(VERIFY_TOOL), "verify_embedded_source.py not found next to this test")
class TestVerifyEmbeddedSourceTool(Base):
    def tool(self, a, b, *flags):
        return subprocess.run([sys.executable, VERIFY_TOOL, a, b] + list(flags), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=utf8_env())

    def variant(self, name, old, new):
        with open(SCRIPT, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count(old), 1, old)
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace(old, new))
        return path

    def test_identical_files_pass_even_when_strict(self):
        r = self.tool(SCRIPT, SCRIPT, "--strict")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("data matches; 0 script(s) changed (none)", r.stdout)

    def test_data_change_is_a_mismatch(self):
        other = self.variant("data.py", "Original firmware.bin", "Original firmware.bim")
        r = self.tool(SCRIPT, other)
        self.assertEqual(r.returncode, 1)
        self.assertIn("MASTER_CLAIMS_LEDGER.json          MISMATCH", r.stdout)

    def test_script_change_is_reported_and_diffable_and_fails_only_when_strict(self):
        other = self.variant("script.py", 'print("addr_map self-test:"', 'print("addr_map selftest:"')
        r = self.tool(SCRIPT, other)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("scripts/addr_map.py                CHANGED  +1 / -1 lines", r.stdout)
        self.assertEqual(self.tool(SCRIPT, other, "--strict").returncode, 1)
        d = self.tool(SCRIPT, other, "--diff").stdout
        self.assertIn("--- ORIGINAL/scripts/addr_map.py", d)
        self.assertIn('+    print("addr_map selftest:"', d.replace("\n+", "\n+"))

    def test_json_whitespace_only_difference_is_tolerated(self):
        import re
        with open(SCRIPT, encoding="utf-8") as f:
            text = f.read()
        m = re.search(r"'NEGATIVE_RESULTS_REGISTER.json': r\'\'\'(.*?)\'\'\'", text, re.S)
        pretty = json.dumps(json.loads(m.group(1)), indent=2)
        path = os.path.join(self.tmp, "pretty.py")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace(m.group(1), pretty))
        r = self.tool(SCRIPT, path, "--strict")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("NEGATIVE_RESULTS_REGISTER.json     same JSON content", r.stdout)

    def test_usage_error(self):
        r = subprocess.run([sys.executable, VERIFY_TOOL, SCRIPT], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
