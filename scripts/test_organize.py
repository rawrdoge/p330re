#!/usr/bin/env python3
"""Hermetic tests for organize.py (no repo, no firmware, no network needed).

Run:  python3 test_organize.py                       (from the directory containing organize.py)
Optional environment:
  ORGANIZE_SCRIPT=/path/organize.py     script under test (default: ./organize.py)
  ORGANIZE_ORIGINAL=/path/organize.py   your pre-revision script: enables the differential test
  BOOTSTRAP_SCRIPT=/path/bootstrap_spine.py   enables the organize -> bootstrap -> ledger_ci integration tests
"""
import hashlib
import importlib.util
import io
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("ORGANIZE_SCRIPT") or os.path.join(HERE, "organize.py")
ORIGINAL = os.environ.get("ORGANIZE_ORIGINAL")
BOOTSTRAP = os.environ.get("BOOTSTRAP_SCRIPT") or os.path.join(HERE, "bootstrap_spine.py")
HAVE_GIT = shutil.which("git") is not None


def utf8_env():
    return dict(os.environ, PYTHONUTF8="1")


def load_module():
    spec = importlib.util.spec_from_file_location("organize_under_test", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def snapshot(root, skip_git=True):
    files, dirs = {}, set()
    for dp, dn, fn in os.walk(root):
        if skip_git and ".git" in dn:
            dn.remove(".git")
        for d in dn:
            dirs.add(os.path.relpath(os.path.join(dp, d), root).replace(os.sep, "/"))
        for f in fn:
            p = os.path.join(dp, f)
            with open(p, "rb") as fh:
                files[os.path.relpath(p, root).replace(os.sep, "/")] = hashlib.sha256(fh.read()).hexdigest()
    return files, dirs


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="p330_org_")
        self.root = os.path.join(self.tmp, "repo")
        os.makedirs(self.root)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def p(self, rel):
        return os.path.join(self.root, *rel.split("/"))

    def put(self, rel, data="x\n"):
        path = self.p(rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))

    def exists(self, rel):
        return os.path.exists(self.p(rel))

    def run_org(self, *args, env=None, script=None, root=None):
        return subprocess.run([sys.executable, script or SCRIPT, "--root", root or self.root] + list(args),
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              env=env or utf8_env())

    def layout(self):
        """A representative pre-organize tree."""
        for d in ("a1", "a2", "a3", "ow", "reports", "tools", "disassembly", "evidence"):
            self.put(d + "/file.txt", d)
            self.put(d + "/sub/deep.txt", d + "-deep")
        self.put("evidence/EVIDENCE_REGISTER.json", json.dumps({"evidence": []}))
        for f in ("MERGED_REPORT.md", "AUDIT_REPORT.md", "outstandingwork.md"):
            self.put(f)
        for f in ("output.json", "final_output.json", "search_mod_objects.py", "candidate_strings.txt"):
            self.put(f)
        self.put("MASTER_STATUS.md", "hand written status\n")
        self.put("TASK_QUEUE.md", "# TASK QUEUE (generated from MASTER_CLAIMS_LEDGER.json)\n")
        self.put("scripts/keep.py", "print('stays')\n")
        self.put("README.md", "# readme\n")


class TestMoves(Base):
    def test_layout_is_archived(self):
        self.layout()
        r = self.run_org()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for d in ("a1", "a2", "a3", "ow", "reports", "tools", "disassembly", "evidence"):
            self.assertFalse(self.exists(d), d)
            self.assertTrue(self.exists("archive/%s/file.txt" % d), d)
            self.assertTrue(self.exists("archive/%s/sub/deep.txt" % d), d)
        self.assertTrue(self.exists("archive/evidence/EVIDENCE_REGISTER.json"))
        for f in ("MERGED_REPORT.md", "AUDIT_REPORT.md", "outstandingwork.md"):
            self.assertTrue(self.exists("archive/trackA/" + f), f)
        for f in ("output.json", "final_output.json", "search_mod_objects.py", "candidate_strings.txt"):
            self.assertTrue(self.exists("archive/derived/" + f), f)
        self.assertTrue(self.exists("scripts/keep.py"))
        self.assertTrue(self.exists("README.md"))
        # hand-written status (no ledger, no marker) is archived; the generated one is kept
        self.assertTrue(self.exists("archive/legacy_narrative/MASTER_STATUS.md"))
        self.assertTrue(self.exists("TASK_QUEUE.md"))
        self.assertTrue(self.exists("archive/README.md") and self.exists("docs/ARCHITECTURE.md"))
        self.assertTrue(os.path.isdir(self.p("docs/rounds")))

    def test_root_level_register_goes_to_legacy_registers(self):
        self.put("EVIDENCE_REGISTER.json", "{}")
        self.assertEqual(self.run_org().returncode, 0)
        self.assertTrue(self.exists("archive/legacy_registers/EVIDENCE_REGISTER.json"))
        self.assertFalse(self.exists("EVIDENCE_REGISTER.json"))

    def test_dry_run_changes_nothing(self):
        self.layout()
        before = snapshot(self.root)
        r = self.run_org("--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("would-move", r.stdout)
        self.assertEqual(snapshot(self.root), before)

    def test_rerun_is_idempotent(self):
        self.layout()
        self.run_org()
        before = snapshot(self.root)
        r = self.run_org()
        self.assertEqual(r.returncode, 0)
        self.assertIn("0 moved", r.stdout)
        self.assertEqual(snapshot(self.root), before)

    def test_interrupted_move_is_completed_by_merge(self):
        self.put("a1/one.txt", "1")
        self.put("a1/two.txt", "2")
        self.put("archive/a1/one.txt", "1")          # a previous run moved only one file
        self.assertEqual(self.run_org().returncode, 0)
        self.assertTrue(self.exists("archive/a1/two.txt"))
        self.assertFalse(self.exists("a1/two.txt"))

    def test_existing_destination_file_is_never_clobbered_and_is_reported(self):
        self.put("a1/one.txt", "NEW")
        self.put("archive/a1/one.txt", "OLD")
        r = self.run_org()
        self.assertEqual(r.returncode, 0)
        with open(self.p("archive/a1/one.txt")) as f:
            self.assertEqual(f.read(), "OLD")
        self.assertTrue(self.exists("a1/one.txt"))           # source kept: nothing deleted
        self.assertIn("ATTENTION: 1 item(s) were NOT moved", r.stdout)

    def test_destination_that_is_a_file_is_a_reported_conflict(self):
        self.put("a1/one.txt", "1")
        self.put("archive/a1", "i am a file")
        r = self.run_org()
        self.assertEqual(r.returncode, 0)
        self.assertIn("skip-conflict", r.stdout)
        self.assertIn("ATTENTION", r.stdout)
        self.assertTrue(self.exists("a1/one.txt"))

    def test_narrative_views_rules(self):
        self.put("OPEN_QUESTIONS.md", "hand written")
        self.put("MASTER_CLAIMS_LEDGER.json", json.dumps({"round": 6, "claims": []}))
        self.run_org()
        self.assertTrue(self.exists("OPEN_QUESTIONS.md"))     # ledger present => views stay for ledger_ci
        shutil.rmtree(self.root)
        os.makedirs(self.root)
        self.put("OPEN_QUESTIONS.md", "hand written")
        self.run_org()
        self.assertTrue(self.exists("archive/legacy_narrative/OPEN_QUESTIONS.md"))

    def test_bad_root_is_exit_2(self):
        r = self.run_org(root=os.path.join(self.tmp, "nope"))
        self.assertEqual(r.returncode, 2)


class TestGitignore(Base):
    def test_lines_added_once_and_existing_content_kept(self):
        self.put(".gitignore", "node_modules/\n*.bin\n")
        self.run_org()
        self.run_org()
        with open(self.p(".gitignore"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual(lines[:2], ["node_modules/", "*.bin"])
        self.assertEqual(lines.count("*.bin"), 1)
        self.assertEqual(lines.count("images/"), 1)
        self.assertEqual(lines.count("__pycache__/"), 1)

    @unittest.skipUnless(HAVE_GIT, "git not installed")
    def test_tracked_but_ignored_files_are_reported(self):
        subprocess.run(["git", "init", "-q", self.root], check=True)
        self.put("p330_unmodified_firmware.bin", b"\x00" * 16)
        self.put("notes.txt", "n")
        subprocess.run(["git", "-C", self.root, "add", "-A"], check=True)
        subprocess.run(["git", "-C", self.root, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"],
                       check=True)
        r = self.run_org()
        self.assertIn("already tracked by git", r.stdout)
        self.assertIn("p330_unmodified_firmware.bin", r.stdout)
        self.assertIn("git rm --cached", r.stdout)

    def test_no_git_directory_means_no_warning(self):
        self.put("p330_unmodified_firmware.bin", b"\x00" * 16)
        self.assertNotIn("already tracked", self.run_org().stdout)


class TestManifest(Base):
    def manifest(self):
        with open(self.p("images.manifest.json"), encoding="utf-8") as f:
            return json.load(f)

    def test_manifest_is_machine_independent(self):
        self.run_org()
        absent = open(self.p("images.manifest.json"), "rb").read()
        self.put("p330_unmodified_firmware.bin", b"\x00" * 1000)      # present but WRONG
        self.run_org()
        self.assertEqual(open(self.p("images.manifest.json"), "rb").read(), absent)

    def test_expected_hash_is_never_replaced_by_the_local_hash(self):
        self.put("p330_unmodified_firmware.bin", b"\x00" * 1000)
        r = self.run_org()
        m = self.manifest()["images"]["p330_unmodified_firmware.bin"]
        self.assertTrue(m["sha256"].startswith("97a72756"))
        self.assertEqual(m["size"], 81264928)
        self.assertNotIn("present_locally", m)
        self.assertIn("p330_unmodified_firmware.bin: MISMATCH", r.stdout)
        self.assertIn("F-P330-V11W.exe: not present locally", r.stdout)

    def test_matching_image_is_reported_ok(self):
        m = load_module()
        self.put("img.bin", b"abc" * 10)
        m.KNOWN_HASHES["img.bin"] = {"sha256": hashlib.sha256(b"abc" * 10).hexdigest(), "size": 30, "role": "t"}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(self._call(m), 0)
        self.assertIn("image img.bin: sha256 OK", buf.getvalue())

    def _call(self, m):
        old = sys.argv
        sys.argv = ["organize.py", "--root", self.root]
        try:
            return m.main()
        finally:
            sys.argv = old

    def test_dry_run_writes_no_manifest(self):
        self.run_org("--dry-run")
        self.assertFalse(self.exists("images.manifest.json"))


class TestRetiredClaimsOwnership(Base):
    def test_organize_no_longer_writes_retired_claims(self):
        self.put("MASTER_CLAIMS_LEDGER.json", json.dumps({"round": 6, "claims": [
            {"id": "R6-adj-009", "statement": "LOST: a|b", "status": "falsified", "falsified_by": ["R6-x-001"]}]}))
        r = self.run_org()
        self.assertFalse(self.exists("docs/RETIRED_CLAIMS.md"))
        self.assertIn("produced by scripts/ledger_ci.py", r.stdout)

    def test_ci_flag_runs_ledger_ci_and_propagates_status(self):
        self.put("MASTER_CLAIMS_LEDGER.json", json.dumps({"round": 6, "claims": []}))
        for rc in (0, 3):
            with self.subTest(rc=rc):
                self.put("scripts/ledger_ci.py", "import sys; print('stub ci'); sys.exit(%d)\n" % rc)
                r = self.run_org("--ci")
                self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
                self.assertIn("[ci] rc=%d" % rc, r.stdout)


class TestReferenceScan(Base):
    def test_references_to_moved_directories_are_reported(self):
        self.put("evidence/x.json", "{}")
        self.put("tools/t.py", "")
        self.put("reports/r.txt", "")
        self.put("scripts/uses.py", 'P = "evidence/EVIDENCE_REGISTER.json"\nQ = "archive/evidence/ok.json"\nR = "mytools/z"\n'
                                    'import tools/foo\n')
        self.put("EVIDENCE_INDEX.json", json.dumps({"note": "see reports/test_monitor_protocol.py"}))
        self.put("archive/old.py", 'X = "evidence/never-scanned"\n')
        r = self.run_org()
        self.assertIn("WARNING: 3 reference(s)", r.stdout)
        self.assertIn("scripts/uses.py:1:", r.stdout)
        self.assertIn("scripts/uses.py:4:", r.stdout)
        self.assertNotIn("scripts/uses.py:2:", r.stdout)       # archive/evidence/ is already fine
        self.assertNotIn("scripts/uses.py:3:", r.stdout)       # mytools/ is a different name
        self.assertNotIn("archive/old.py", r.stdout)
        self.assertNotIn("organize.py:", r.stdout)

    def test_dry_run_also_warns(self):
        self.put("evidence/x.json", "{}")
        self.put("scripts/uses.py", 'P = "evidence/x.json"\n')
        self.assertIn("WARNING: 1 reference(s)", self.run_org("--dry-run").stdout)

    def test_no_warning_when_nothing_will_move(self):
        self.put("scripts/uses.py", 'P = "evidence/x.json"\n')
        self.assertNotIn("WARNING", self.run_org().stdout)

    def test_unreadable_or_binary_files_do_not_crash_the_scan(self):
        self.put("evidence/x.json", "{}")
        self.put("scripts/blob.py", b"\xff\xfe\x00bad bytes evidence/z\n")
        r = self.run_org()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)


class TestPortability(Base):
    def test_ascii_locale_without_utf8_mode_succeeds(self):
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "LC_ALL", "LANG")}
        env.update({"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"})
        self.layout()
        r = self.run_org(env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        with open(self.p("archive/README.md"), "rb") as f:
            self.assertIn("\u2014".encode("utf-8"), f.read())

    def test_written_files_use_lf(self):
        self.run_org()
        for rel in ("archive/README.md", "docs/ARCHITECTURE.md", ".gitignore", "images.manifest.json"):
            with open(self.p(rel), "rb") as f:
                self.assertNotIn(b"\r", f.read(), rel)


@unittest.skipUnless(ORIGINAL and os.path.isfile(ORIGINAL), "set ORGANIZE_ORIGINAL to enable the differential test")
class TestDifferentialAgainstOriginal(Base):
    def test_same_final_tree_except_documented_differences(self):
        def build(root):
            self.root = root
            os.makedirs(root)
            self.layout()
            self.put("archive/a1/file.txt", "pre-existing")       # skip-exists case
            self.put("archive/a2", "a file blocks the dir")        # skip-conflict case
            self.put("EVIDENCE_REGISTER.json", "{}")
            self.put(".gitignore", "keep-me\n")
        a, b = os.path.join(self.tmp, "orig"), os.path.join(self.tmp, "new")
        build(a)
        build(b)
        ra = self.run_org(script=ORIGINAL, root=a)
        rb = self.run_org(script=SCRIPT, root=b)
        self.assertEqual((ra.returncode, rb.returncode), (0, 0), ra.stderr + rb.stderr)
        fa, da = snapshot(a)
        fb, db = snapshot(b)
        for name in ("images.manifest.json",):
            fa.pop(name, None)
            fb.pop(name, None)
        self.assertEqual(sorted(fa), sorted(fb))
        self.assertEqual(da, db)
        self.assertEqual({k: v for k, v in fa.items()}, {k: v for k, v in fb.items()})


@unittest.skipUnless(os.path.isfile(BOOTSTRAP), "bootstrap_spine.py not found next to this test")
class TestPipelineWithBootstrap(Base):
    """organize.py -> bootstrap_spine.py -> ledger_ci.py, in the order the docstrings prescribe."""

    def bootstrap(self, *args):
        return subprocess.run([sys.executable, BOOTSTRAP, "--repo", self.root] + list(args), capture_output=True,
                              text=True, encoding="utf-8", errors="replace", env=utf8_env())

    def register(self, rel):
        self.put(rel, json.dumps({"evidence": [{"id": "EVID-%03d" % i, "source": "s", "type": "t", "claim": "c",
                                                "confidence": "VERIFIED", "verified": True} for i in range(1, 21)]}))

    def test_register_inside_evidence_dir_is_found_after_organize(self):
        self.register("evidence/EVIDENCE_REGISTER.json")
        self.assertEqual(self.run_org().returncode, 0)
        r = self.bootstrap()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("archive/evidence/EVIDENCE_REGISTER.json", r.stdout.replace(os.sep, "/"))

    def test_root_level_register_is_found_after_organize(self):
        self.register("EVIDENCE_REGISTER.json")
        self.assertEqual(self.run_org().returncode, 0)
        r = self.bootstrap()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("archive/legacy_registers/EVIDENCE_REGISTER.json", r.stdout.replace(os.sep, "/"))

    def test_full_pipeline_is_stable_and_single_writer(self):
        self.layout()
        self.register("evidence/EVIDENCE_REGISTER.json")
        self.assertEqual(self.run_org().returncode, 0)
        self.assertEqual(self.bootstrap().returncode, 3)
        self.assertTrue(self.exists("docs/RETIRED_CLAIMS.md"))
        settled = snapshot(self.root)
        # everything is now in place: both tools must be no-ops
        self.assertEqual(self.run_org().returncode, 0)
        self.assertEqual(snapshot(self.root), settled)
        self.assertEqual(self.bootstrap().returncode, 3)
        self.assertEqual(snapshot(self.root), settled)
        with open(self.p("docs/RETIRED_CLAIMS.md"), encoding="utf-8") as f:
            self.assertIn("## R6-adj-001", f.read())

    def test_organize_keeps_ledger_generated_views_at_root(self):
        self.register("evidence/EVIDENCE_REGISTER.json")
        self.run_org()
        self.bootstrap()
        self.run_org()
        for v in ("MASTER_STATUS.md", "OPEN_QUESTIONS.md", "TASK_QUEUE.md", "ACCEPTANCE_MATRIX.md"):
            self.assertTrue(self.exists(v), v)
        self.assertFalse(self.exists("archive/legacy_narrative"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
