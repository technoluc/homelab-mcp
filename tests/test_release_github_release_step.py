"""Integration test: run the real `GitHub Release` step script of release.yml with a stub `gh`.

Synthetic data only. Guards: an existing tag must name the release commit, an existing
published release is left alone, a draft is published, a refused tag creation falls back to
a draft, and the workflow has no tag trigger.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SHA, OTHER = "a" * 40, "c" * 40


def step_script():
    text = (ROOT / ".github/workflows/release.yml").read_text()
    m = re.search(r"      - name: GitHub Release\n(?:.*\n)*?        run: \|\n((?:          .*\n|\n)+)", text)
    assert m, "GitHub Release step not found"
    return textwrap.dedent(m.group(1))


@unittest.skipUnless(shutil.which("bash"), "bash required")
class GitHubReleaseStepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "scripts").mkdir()
        (self.tmp / "scripts/release_notes.py").write_text("print('notes')\n")
        self.bin = self.tmp / "bin"; self.bin.mkdir()
        self.log = self.tmp / "gh.log"

    def gh(self, refs="", releases="", post_ok=True, patch_ok=True):
        # Logs every call; answers from the scenario. --jq filters are emulated by fixed output.
        body = f"""echo "$*" >> {self.log}
case "$*" in
  *matching-refs*) printf '%s' {json.dumps(refs)} ;;
  *"git/tags/"*) echo {OTHER} ;;
  "api repos/example/homelab-mcp/releases?per_page=100"*) printf '%s' {json.dumps(releases)} ;;
  *"-X PATCH"*) {"echo https://example.com/r" if patch_ok else "exit 1"} ;;
  *"-X POST"*)
    if grep -q '"draft": true' "$(echo "$*" | sed -n 's/.*--input \\([^ ]*\\).*/\\1/p')"; then echo https://example.com/draft
    else {"echo https://example.com/r" if post_ok else "exit 1"}; fi ;;
esac
"""
        p = self.bin / "gh"; p.write_text("#!/bin/bash\n" + body); p.chmod(0o755)

    def run_step(self):
        summary = self.tmp / "summary"; summary.write_text("")
        rt = self.tmp / "rt"; rt.mkdir(exist_ok=True)
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "SHA": SHA, "TAG": "v0.15.1",
               "VERSION": "0.15.1", "DIGEST": "sha256:" + "b" * 64, "IMAGE": "ghcr.io/example/homelab-mcp",
               "GITHUB_REPOSITORY": "example/homelab-mcp", "GITHUB_SERVER_URL": "https://github.com",
               "GITHUB_RUN_ID": "1", "GITHUB_STEP_SUMMARY": str(summary), "RUNNER_TEMP": str(rt), "GH_TOKEN": "x"}
        r = subprocess.run(["bash", "-eo", "pipefail", "-c", step_script()], cwd=self.tmp, env=env,
                           capture_output=True, text=True, timeout=60)
        calls = self.log.read_text() if self.log.exists() else ""
        return r.returncode, summary.read_text(), calls, r.stderr

    def test_creates_release_and_tag_at_the_commit(self):
        self.gh()
        rc, summary, calls, err = self.run_step()
        self.assertEqual(rc, 0, err)
        self.assertIn("GitHub Release and tag v0.15.1 created", summary)
        self.assertEqual(calls.count("-X POST"), 1)
        self.assertEqual(json.loads((self.tmp / "rt/release.json").read_text())["target_commitish"], SHA)

    def test_refused_tag_creation_falls_back_to_a_draft(self):
        self.gh(post_ok=False)
        rc, summary, calls, err = self.run_step()
        self.assertEqual(rc, 0, err)
        self.assertIn("Tag creation refused: draft", summary)
        self.assertTrue(json.loads((self.tmp / "rt/release.json").read_text())["draft"])

    def test_tag_at_another_commit_is_refused(self):
        self.gh(refs=f"{OTHER} commit")
        rc, summary, calls, err = self.run_step()
        self.assertEqual(rc, 1)
        self.assertIn("not at the release commit", summary)
        self.assertNotIn("-X POST", calls)

    def test_annotated_tag_is_peeled(self):
        self.gh(refs="d" * 40 + " tag")  # stub peels to OTHER
        rc, summary, calls, err = self.run_step()
        self.assertEqual(rc, 1)
        self.assertNotIn("-X POST", calls)

    def test_tag_at_this_commit_and_published_release_is_left_alone(self):
        self.gh(refs=f"{SHA} commit", releases="7 false")
        rc, summary, calls, err = self.run_step()
        self.assertEqual(rc, 0, err)
        self.assertIn("already exists; nothing to do", summary)
        self.assertNotIn("-X POST", calls); self.assertNotIn("-X PATCH", calls)

    def test_an_earlier_draft_is_published(self):
        self.gh(releases="7 true")
        rc, summary, calls, err = self.run_step()
        self.assertEqual(rc, 0, err)
        self.assertIn("Published the draft", summary)
        self.assertIn("releases/7", calls)

    def test_a_refused_draft_publication_leaves_it_to_the_owner(self):
        self.gh(releases="7 true", patch_ok=False)
        rc, summary, calls, err = self.run_step()
        self.assertEqual(rc, 0, err)
        self.assertIn("the owner publishes it", summary)


class TriggerTests(unittest.TestCase):
    """Text checks (no YAML parser on the CI runner): triggers and least privilege per job."""

    def setUp(self):
        # Comments removed: they may mention permissions in prose.
        self.t = "\n".join(l for l in (ROOT / ".github/workflows/release.yml").read_text().splitlines()
                           if not l.lstrip().startswith("#")) + "\n"

    def job(self, name, nxt=None):
        start = self.t.index("\n  " + name + ":\n")
        end = self.t.index("\n  " + nxt + ":\n") if nxt else len(self.t)
        return self.t[start:end]

    def test_no_tag_trigger(self):
        on = self.t[self.t.index("\non:\n"):self.t.index("\npermissions:\n")]
        self.assertEqual(on, "\non:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\n    branches: [main]")
        self.assertNotIn("push", on)
        self.assertNotIn("tags", on)
        self.assertNotIn("workflow_dispatch", on)

    def test_least_privilege_per_job(self):
        plan, pub, rel = self.job("plan", "publish"), self.job("publish", "github_release"), self.job("github_release")
        self.assertIn("    permissions:\n      contents: read\n      checks: read\n      pull-requests: read\n", plan)
        self.assertIn("    permissions:\n      contents: read\n      packages: write\n", pub)
        self.assertIn("    environment:\n      name: release\n", pub)
        self.assertIn("    permissions:\n      contents: write\n    steps:", rel)
        self.assertNotIn("environment:", rel)
        self.assertNotIn("packages:", plan + rel)
        self.assertNotIn("contents: write", plan + pub)
        self.assertEqual(self.t.count("packages: write"), 1)
        self.assertEqual(self.t.count("contents: write"), 1)


if __name__ == "__main__":
    unittest.main()
