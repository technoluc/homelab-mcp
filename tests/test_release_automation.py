"""E6a release automation: decision, image verification and probe housekeeping.

Synthetic data only: fictional SHAs and digests, a throwaway local git remote.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import release_plan as rp  # noqa: E402
import stale_probe_refs as sp  # noqa: E402
import verify_release_image as vi  # noqa: E402

A, B, C = "a" * 40, "b" * 40, "c" * 40
GREEN = {"checks": ["success"], "scan": ["success", "success"]}


def plan(**kw):
    args = dict(version="0.13.2", sha=A, main_head=A, tags={"v0.13.1": B, "v0.13.0": C}, checks=GREEN,
                event="workflow_run", tag_ref=None, on_main=True)
    args.update(kw)
    return rp.decide(**args)


class ReleasePlanTests(unittest.TestCase):
    def test_version_bump_on_main_with_green_checks_releases(self):
        self.assertEqual(plan(), {"action": "release", "reason": "ready", "tag": "v0.13.2"})

    def test_ordinary_main_push_is_skipped_not_refused(self):
        self.assertEqual(plan(version="0.13.1")["action"], "skip")
        self.assertEqual(plan(version="0.13.1")["reason"], "no_version_bump")
        self.assertEqual(plan(version="0.13.1", sha=B, main_head=B)["reason"], "already_released")

    def test_fail_closed_cases(self):
        for kw, reason in (
            ({"main_head": B}, "main_moved"),
            ({"version": "0.12.9"}, "version_not_newer"),
            ({"version": "0.13.1-rc1"}, "invalid_version"),
            ({"version": "v0.13.2"}, "invalid_version"),
            ({"sha": "abc"}, "invalid_sha"),
            ({"on_main": False}, "commit_not_on_main"),
            ({"checks": {"checks": ["success"]}}, "check_missing:scan"),
            ({"checks": {"checks": ["success"], "scan": ["success", "failure"]}}, "check_not_green:scan"),
            ({"checks": {"checks": ["pending"], "scan": ["success"]}}, "check_not_green:checks"),
            ({"event": "schedule"}, "unsupported_event"),
        ):
            with self.subTest(reason=reason):
                d = plan(**kw)
                self.assertEqual((d["action"], d["reason"]), ("refuse", reason))

    def test_manual_tag_fallback_must_match_exactly(self):
        tags = {"v0.13.2": A, "v0.13.1": B}
        self.assertEqual(plan(event="push", tag_ref="v0.13.2", tags=tags)["action"], "release")
        self.assertEqual(plan(event="push", tag_ref="v0.13.3", tags=tags)["reason"], "tag_does_not_match_version")
        self.assertEqual(plan(event="push", tag_ref="v0.13.2", tags={"v0.13.2": C})["reason"], "tag_not_at_commit")


def index(platforms=("amd64", "arm64"), attest=True):
    manifests = []
    for i, arch in enumerate(platforms):
        d = "sha256:" + str(i + 1) * 64
        manifests.append({"digest": d, "platform": {"os": "linux", "architecture": arch}})
        if attest:
            manifests.append({"digest": "sha256:" + "e" * 63 + str(i), "platform": {"os": "unknown", "architecture": "unknown"},
                              "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                                              "vnd.docker.reference.digest": d}})
    return {"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": manifests}


def images(sha=A):
    cfg = {"config": {"Labels": {"org.opencontainers.image.revision": sha}, "Env": ["HOMELAB_SOFTWARE_COMMIT=" + sha]}}
    return {"linux/amd64": cfg, "linux/arm64": cfg}


class VerifyImageTests(unittest.TestCase):
    D = "sha256:" + "d" * 64

    def test_exact_release_passes(self):
        r = vi.check(sha=A, digest=self.D, tag_digest=self.D, index=index(), images=images())
        self.assertTrue(r["ok"], r)

    def test_mismatches_fail(self):
        cases = (
            (dict(tag_digest="sha256:" + "f" * 64), "tag_digest_differs"),
            (dict(index=index(platforms=("amd64",))), "missing_platform:linux/arm64"),
            (dict(index=index(attest=False)), "missing_provenance:linux/amd64"),
            (dict(index=index(platforms=("amd64", "arm64", "386"))), "unexpected_platforms:linux/386"),
            (dict(images=images(sha=B)), "revision_label_mismatch:linux/amd64"),
            (dict(digest="latest", tag_digest="latest"), "invalid_digest"),
            (dict(index={"mediaType": "application/vnd.oci.image.manifest.v1+json"}), "not_an_index"),
        )
        for override, problem in cases:
            args = dict(sha=A, digest=self.D, tag_digest=self.D, index=index(), images=images())
            args.update(override)
            with self.subTest(problem=problem):
                r = vi.check(**args)
                self.assertFalse(r["ok"])
                self.assertIn(problem, r["problems"])


class ProbeHousekeepingTests(unittest.TestCase):
    """A throwaway remote with main, a real feature branch and three kinds of probe branches."""

    def git(self, *args, cwd=None):
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": os.devnull}
        return subprocess.run(["git", *args], cwd=cwd or self.work, check=True, capture_output=True, text=True, env=env).stdout

    def commit(self, path, text, message):
        p = Path(self.work, path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        self.git("add", path)
        self.git("commit", "-qm", message)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.remote, self.work = Path(tmp.name, "remote.git"), Path(tmp.name, "work")
        subprocess.run(["git", "init", "-q", "--bare", str(self.remote)], check=True)
        self.work.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", str(self.remote))
        ci = "on:\n  push:\n    branches: [main, develop]\n"
        self.commit(".github/workflows/ci.yml", ci, "ci")
        self.commit("app.py", "x = 1\n", "app")
        self.git("push", "-q", "origin", "main")
        # Real feature branch with a feature commit.
        self.git("checkout", "-qb", "claude/feature")
        self.commit("app.py", "x = 2\n", "feature")
        self.git("push", "-q", "origin", "claude/feature")
        # Probe 1: feature + trigger-only commit (redundant).
        self.git("checkout", "-qb", "claude/ci-probe-one")
        self.commit(".github/workflows/ci.yml", ci.replace("develop]", "develop, claude/ci-probe-one]"), "probe")
        self.git("push", "-q", "origin", "claude/ci-probe-one")
        # Probe 2: an old rebased copy of the feature (patch-identical) + trigger line (redundant).
        self.git("checkout", "-q", "main")
        self.git("checkout", "-qb", "claude/ci-probe-two")
        self.git("cherry-pick", "claude/feature")
        self.commit(".github/workflows/ci.yml", ci.replace("develop]", "develop, claude/ci-probe-two]"), "probe")
        self.git("push", "-q", "origin", "claude/ci-probe-two")
        # Probe 5: like two, but on an extra base commit that exists nowhere else (must stay).
        self.git("checkout", "-q", "main")
        self.git("checkout", "-qb", "claude/ci-probe-five")
        self.commit("other.txt", "base\n", "older base")
        self.git("cherry-pick", "claude/feature")
        self.commit(".github/workflows/ci.yml", ci.replace("develop]", "develop, claude/ci-probe-five]"), "probe")
        self.git("push", "-q", "origin", "claude/ci-probe-five")
        # Probe 3: carries a unique functional change (must stay).
        self.git("checkout", "-q", "main")
        self.git("checkout", "-qb", "claude/ci-probe-three")
        self.commit("app.py", "x = 3\n", "unique work")
        self.git("push", "-q", "origin", "claude/ci-probe-three")
        # Probe 4: trigger edit that also changes a step (must stay).
        self.git("checkout", "-q", "main")
        self.git("checkout", "-qb", "claude/ci-probe-four")
        self.commit(".github/workflows/ci.yml", ci.replace("develop]", "develop, claude/ci-probe-four]") + "jobs: {}\n", "probe+")
        self.git("push", "-q", "origin", "claude/ci-probe-four")
        self.git("fetch", "-q", "origin")

    def test_only_provably_redundant_probes_are_listed(self):
        cwd = os.getcwd()
        os.chdir(self.work)
        try:
            got = dict(sp.redundant("origin", "claude/ci-probe-"))
        finally:
            os.chdir(cwd)
        self.assertEqual(sorted(got), ["claude/ci-probe-one", "claude/ci-probe-two"])
        # "five" carries an extra base commit that exists nowhere else: kept, not guessed.
        self.assertNotIn("claude/ci-probe-five", got)
        self.assertNotIn("claude/ci-probe-three", got)
        self.assertNotIn("claude/ci-probe-four", got)
        self.assertNotIn("claude/feature", got)

    def test_broad_prefix_refused(self):
        self.assertEqual(sp.main(["--prefix", "claude/"]), 2)


if __name__ == "__main__":
    unittest.main()
