"""Integration test: run the real `Plan` step script of release.yml (stdlib + git + bash).

A throwaway git repository with an origin, the real scripts, and stub `gh` / `docker` commands.
Guards the actual arguments the workflow passes to release_plan.py (for example that a tag run
keeps --tag-ref next to --image-state).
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


def plan_script():
    text = (ROOT / ".github/workflows/release.yml").read_text()
    m = re.search(r"      - name: Plan\n        id: plan\n(?:.*\n)*?        run: \|\n((?:          .*\n|\n)+?)      - name:", text)
    assert m, "Plan step not found"
    return textwrap.dedent(m.group(1))


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "git and bash required")
class PlanStepIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        origin, work = self.tmp / "origin.git", self.tmp / "work"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
        for k, v in (("user.name", "t"), ("user.email", "t@example.com"), ("commit.gpgsign", "false"), ("tag.gpgsign", "false")):
            git(work, "config", k, v)
        shutil.copytree(ROOT / "scripts", work / "scripts", ignore=shutil.ignore_patterns("__pycache__", "git-hooks"))
        (work / "plugin.json").write_text(json.dumps({"version": "0.13.1"}))
        git(work, "add", "-A"); git(work, "commit", "-qm", "base")
        (work / "plugin.json").write_text(json.dumps({"version": "0.13.2"}))
        git(work, "commit", "-qam", "bump")
        self.sha = git(work, "rev-parse", "HEAD")
        git(work, "remote", "add", "origin", str(origin))
        git(work, "push", "-q", "origin", "main")
        self.work, self.origin = work, origin
        self.bin = self.tmp / "bin"; self.bin.mkdir()
        checks = {"check_runs": [{"name": n, "status": "completed", "conclusion": "success"} for n in ("checks", "scan")]}
        pulls = [{"number": 7, "merged_at": "2026-01-01T00:00:00Z", "merge_commit_sha": self.sha,
                  "base": {"ref": "main"}, "head": {"sha": "d" * 40}}]
        self.stub("gh", f"case \"$*\" in\n  */pulls*) cat <<'J'\n{json.dumps(pulls)}\nJ\n;;\n"
                        f"  *) cat <<'J'\n{json.dumps(checks)}\nJ\n;;\nesac\n")

    def stub(self, name, body):
        p = self.bin / name
        p.write_text("#!/bin/bash\n" + body)
        p.chmod(0o755)

    def image(self, revision):
        manifest = json.dumps({"digest": "sha256:" + "b" * 64})
        image = json.dumps({"linux/amd64": {"config": {"Labels": {"org.opencontainers.image.revision": revision}}}})
        self.stub("docker", f'case "$*" in *"json .Manifest"*) echo \'{manifest}\';; *) echo \'{image}\';; esac\n')

    def no_image(self):
        self.stub("docker", 'echo "ERROR: ghcr.io/x: not found" >&2; exit 1\n')

    def run_plan(self, event, ref_name):
        out = self.tmp / "out"; out.write_text("")
        rt = self.tmp / "rt"; rt.mkdir(exist_ok=True)
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "SHA": self.sha, "EVENT": event,
               "TAG_REF": ref_name, "IMAGE": "ghcr.io/example/homelab-mcp", "GITHUB_OUTPUT": str(out),
               "RUNNER_TEMP": str(rt), "GITHUB_REPOSITORY": "example/homelab-mcp", "GH_TOKEN": "x"}
        r = subprocess.run(["bash", "-eo", "pipefail", "-c", plan_script()], cwd=self.work, env=env,
                           capture_output=True, text=True, timeout=120)
        result = dict(l.split("=", 1) for l in out.read_text().splitlines() if "=" in l)
        return r.returncode, result, r.stderr

    def test_owner_tag_run_with_verified_image_only_verifies(self):
        git(self.work, "tag", "v0.13.2", self.sha); git(self.work, "push", "-q", "origin", "v0.13.2")
        self.image(self.sha)
        rc, out, err = self.run_plan("push", "v0.13.2")
        self.assertEqual((rc, out.get("action"), out.get("reason")), (0, "skip", "already_released"), err)

    def test_tag_run_keeps_the_tag_ref(self):
        # Regression: --image-state must not replace --tag-ref (tag_does_not_match_version).
        # A tag without a release image is refused: a tag never publishes on its own.
        git(self.work, "tag", "v0.13.2", self.sha); git(self.work, "push", "-q", "origin", "v0.13.2")
        self.no_image()
        rc, out, err = self.run_plan("push", "v0.13.2")
        self.assertEqual((rc, out.get("action"), out.get("reason")), (1, "refuse", "tag_without_release_image"), err)

    def test_tag_run_with_image_of_another_commit_is_refused(self):
        git(self.work, "tag", "v0.13.2", self.sha); git(self.work, "push", "-q", "origin", "v0.13.2")
        self.image("c" * 40)
        rc, out, err = self.run_plan("push", "v0.13.2")
        self.assertEqual((rc, out.get("action"), out.get("reason")), (1, "refuse", "tag_and_image_disagree"), err)

    def test_merge_run_without_image_releases(self):
        self.no_image()
        rc, out, err = self.run_plan("workflow_run", "main")
        self.assertEqual((rc, out.get("action"), out.get("reason"), out.get("tag")), (0, "release", "ready", "v0.13.2"), err)
        self.assertEqual((out.get("pull"), out.get("pull_head")), ("7", "d" * 40))

    def test_merge_run_without_a_merged_pull_request_is_refused(self):
        self.no_image()
        self.stub("gh", "case \"$*\" in */pulls*) echo '[]';; *) echo '{\"check_runs\": ["
                        + ",".join('{"name": "%s", "status": "completed", "conclusion": "success"}' % n for n in ("checks", "scan"))
                        + "]}';; esac\n")
        rc, out, err = self.run_plan("workflow_run", "main")
        self.assertEqual((rc, out.get("action"), out.get("reason")), (1, "refuse", "not_a_merged_pull_request"), err)

    def test_merge_run_with_verified_image_skips(self):
        self.image(self.sha)
        rc, out, err = self.run_plan("workflow_run", "main")
        self.assertEqual((out.get("action"), out.get("reason")), ("skip", "already_released"), err)


if __name__ == "__main__":
    unittest.main()
