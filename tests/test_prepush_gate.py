"""Local pre-push gate: fail closed, scan everything, never print private values.

Only synthetic values; repositories are created in temporary directories.
"""
import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import prepush_gate as gate  # noqa: E402

MARK = "synthetic-private-marker-q7"
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]


def sh(repo, *args):
    subprocess.run([*GIT, "-C", str(repo), *args], check=True, capture_output=True)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name, "repo")
        self.repo.mkdir()
        sh(self.repo, "init", "-q")
        (self.repo / "README.md").write_text("public\n")
        sh(self.repo, "add", "-A"); sh(self.repo, "commit", "-qm", "init")
        self.deny_file = Path(self.tmp.name, "denylist.txt")
        self.deny_file.write_text("# synthetic\n" + re.escape(MARK) + "\n")
        self.deny = gate.load_denylist(str(self.deny_file), self.repo.resolve())

    def test_denylist_must_exist_outside_the_repository_and_be_valid(self):
        inside = self.repo / "deny.txt"
        inside.write_text(MARK + "\n")
        self.assertIn("outside", gate.load_denylist(str(inside), self.repo.resolve()))
        self.assertIn("no denylist", gate.load_denylist(None, self.repo.resolve()))
        self.assertIn("not found", gate.load_denylist(str(Path(self.tmp.name, "missing")), self.repo.resolve()))
        empty = Path(self.tmp.name, "empty.txt"); empty.write_text("# only a comment\n")
        self.assertIn("empty", gate.load_denylist(str(empty), self.repo.resolve()))
        bad = Path(self.tmp.name, "bad.txt"); bad.write_text("(\n")
        self.assertIn("not a valid", gate.load_denylist(str(bad), self.repo.resolve()))

    def test_default_denylist_path_and_environment_precedence(self):
        from unittest import mock
        cfg = Path(self.tmp.name, "xdg")
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(cfg)}, clear=False):
            os.environ.pop("PRIVACY_DENYLIST", None)
            self.assertIsNone(gate.default_denylist())  # absent default: the gate reports MISSING
            target = cfg / "homelab-mcp" / "privacy-denylist.txt"
            target.parent.mkdir(parents=True)
            target.write_text(re.escape(MARK) + "\n")
            self.assertEqual(gate.default_denylist(), str(target))
            os.environ["PRIVACY_DENYLIST"] = str(self.deny_file)
            self.assertEqual(gate.default_denylist(), str(self.deny_file))

    def test_value_removed_from_tree_is_still_found_in_history(self):
        (self.repo / "a.txt").write_text(f"host {MARK}\n")
        sh(self.repo, "add", "-A"); sh(self.repo, "commit", "-qm", "add")
        (self.repo / "a.txt").write_text("host example\n")
        sh(self.repo, "add", "-A"); sh(self.repo, "commit", "-qm", "remove")
        self.assertEqual(gate.tree_hits(self.repo, self.deny), [])
        self.assertTrue(gate.history_hits(self.repo, self.deny))

    def test_commit_message_tag_message_and_branch_name_are_scanned(self):
        sh(self.repo, "commit", "-q", "--allow-empty", "-m", f"note {MARK}")
        self.assertTrue(gate.history_hits(self.repo, self.deny))
        sh(self.repo, "reset", "-q", "--hard", "HEAD~1")
        sh(self.repo, "reflog", "expire", "--expire=now", "--all")
        sh(self.repo, "gc", "-q", "--prune=now")
        self.assertEqual(gate.history_hits(self.repo, self.deny), [])
        sh(self.repo, "tag", "-a", "v0", "-m", f"release {MARK}")
        self.assertTrue(gate.history_hits(self.repo, self.deny))
        sh(self.repo, "tag", "-d", "v0")
        sh(self.repo, "branch", f"feature-{MARK}")
        self.assertTrue(gate.history_hits(self.repo, self.deny))

    def test_binary_and_skipped_files_are_scanned(self):
        (self.repo / "blob.pyc").write_bytes(b"\x00\xff\x01" + MARK.encode() + b"\x00")
        (self.repo / "package-lock.json").write_text('{"resolved": "%s"}\n' % MARK)
        sh(self.repo, "add", "-A"); sh(self.repo, "commit", "-qm", "bin")
        hits = gate.tree_hits(self.repo, self.deny)
        self.assertEqual({h.split(":")[0] for h in hits}, {"blob.pyc", "package-lock.json"})
        self.assertTrue(gate.history_hits(self.repo, self.deny))

    def test_output_never_contains_the_private_value(self):
        (self.repo / "a.txt").write_text(f"{MARK}\n")
        sh(self.repo, "add", "-A"); sh(self.repo, "commit", "-qm", "x")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = gate.main([str(self.repo), "--denylist", str(self.deny_file), "--gitleaks", "missing-gitleaks-binary"])
        self.assertEqual(code, 1)
        self.assertNotIn(MARK, out.getvalue())
        self.assertIn("a.txt:1: denylist", out.getvalue())
        self.assertIn("GATE: FAIL", out.getvalue())

    def test_missing_tool_or_dirty_tree_fails_closed(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = gate.main([str(self.repo), "--denylist", str(self.deny_file), "--gitleaks", "missing-gitleaks-binary"])
        self.assertEqual(code, 1)
        self.assertIn("MISSING", out.getvalue())
        (self.repo / "untracked.txt").write_text("x\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gate.main([str(self.repo), "--private", "--gitleaks", "missing-gitleaks-binary"]), 1)

    def test_gitleaks_version_matches_the_privacy_workflow(self):
        workflow = (ROOT / ".github/workflows/privacy.yml").read_text()
        self.assertIn(f"GITLEAKS_VERSION: {gate.GITLEAKS_VERSION}", workflow)

    def test_forbidden_build_context_names(self):
        for name in (".git", ".env", ".env.local", "homelab.yaml", "x/id_ed25519", "a.pem", "state.db",
                     "known_hosts", "privacy-denylist.txt"):
            self.assertTrue(gate.FORBIDDEN.search(name), name)
        for name in ("server.py", "tests/fixtures/homelab.json", "docs/CONFIGURATION.md"):
            self.assertFalse(gate.FORBIDDEN.search(name), name)

    def test_hook_runs_the_gate_and_needs_no_private_path(self):
        hook = (ROOT / "scripts/git-hooks/pre-push").read_text()
        self.assertIn("prepush_gate.py", hook)
        self.assertTrue(os.access(ROOT / "scripts/git-hooks/pre-push", os.X_OK))
        self.assertNotRegex(hook, r"/(home|root|Users)/")


if __name__ == "__main__":
    unittest.main()
