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
import registry_state as rs  # noqa: E402
import release_plan as rp  # noqa: E402
import stale_probe_refs as sp  # noqa: E402
import verify_release_image as vi  # noqa: E402

A, B, C = "a" * 40, "b" * 40, "c" * 40
GREEN = {"checks": ["success"], "scan": ["success", "success"]}


def plan(**kw):
    args = dict(version="0.13.2", sha=A, main_head=A, tags={"v0.13.1": B, "v0.13.0": C}, checks=GREEN,
                event="workflow_run", tag_ref=None, on_main=True, pull={"number": 7, "head": B})
    args.update(kw)
    return rp.decide(**args)


class ReleasePlanTests(unittest.TestCase):
    def test_version_bump_on_main_with_green_checks_releases(self):
        self.assertEqual(plan(), {"action": "release", "reason": "ready", "tag": "v0.13.2"})

    def test_ordinary_main_push_is_skipped_not_refused(self):
        self.assertEqual(plan(version="0.13.1", bumped=False)["action"], "skip")
        self.assertEqual(plan(version="0.13.1", bumped=False)["reason"], "no_version_bump")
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

    def test_existing_tag_on_another_commit_never_hides_a_version_bump(self):
        tags = {"v0.13.2": C, "v0.13.1": B}
        # A bump commit whose tag already names another commit (squatted/stale): refused, never "nothing to do".
        self.assertEqual(plan(tags=tags), {"action": "refuse", "reason": "tag_exists_at_another_commit", "tag": "v0.13.2"})
        # A later ordinary commit with the same, released version stays a quiet skip.
        self.assertEqual(plan(tags=tags, bumped=False)["reason"], "no_version_bump")
        # The same commit: already released; the workflow then verifies the existing image's identity.
        self.assertEqual(plan(tags={"v0.13.2": A, "v0.13.1": B})["reason"], "already_released")

    def test_the_release_image_is_the_release_record(self):
        # The automation creates no git tags: a verified image vX.Y.Z of this commit means released.
        self.assertEqual(plan(image={"state": "present", "revision": A})["reason"], "already_released")
        # A bump commit whose version already has an image of another commit: refused, never a quiet skip.
        self.assertEqual(plan(image={"state": "present", "revision": C})["reason"], "tag_exists_at_another_commit")
        # A later ordinary commit with the released version: quiet skip.
        self.assertEqual(plan(image={"state": "present", "revision": C}, bumped=False)["reason"], "no_version_bump")
        self.assertEqual(plan(image={"state": "absent", "revision": None})["action"], "release")
        for image, reason in (({"state": "uncertain", "revision": None}, "registry_uncertain"),
                              ({"state": "present", "revision": None}, "release_image_without_identity"),
                              ({"state": "present", "revision": "x"}, "release_image_without_identity")):
            with self.subTest(image=image):
                self.assertEqual(plan(image=image), {"action": "refuse", "reason": reason, "tag": "v0.13.2"})
        # A git tag and an image naming different commits never pass.
        self.assertEqual(plan(tags={"v0.13.2": A, "v0.13.1": B}, image={"state": "present", "revision": C})["reason"],
                         "tag_and_image_disagree")

    def test_only_the_version_bump_commit_is_released(self):
        # A later commit on main that still carries the unreleased version is refused (review M4).
        self.assertEqual(plan(bumped=False), {"action": "refuse", "reason": "not_the_version_bump_commit", "tag": "v0.13.2"})
        self.assertEqual(plan(bumped=False, version="0.13.1")["action"], "skip")  # ordinary push stays a quiet skip

    def test_manual_tag_fallback_must_match_exactly(self):
        tags = {"v0.13.2": A, "v0.13.1": B}
        self.assertEqual(plan(event="push", tag_ref="v0.13.2", tags=tags)["reason"], "registry_uncertain")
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


class OwnerTagRunTests(unittest.TestCase):
    """Publishing the draft GitHub Release creates the tag as the owner: that run only verifies."""

    def tag_plan(self, image, tags=None):
        return plan(event="push", tag_ref="v0.13.2", tags=tags or {"v0.13.2": A, "v0.13.1": B}, image=image)

    def test_existing_verified_image_is_skipped_without_publication(self):
        self.assertEqual(self.tag_plan({"state": "present", "revision": A}),
                         {"action": "skip", "reason": "already_released", "tag": "v0.13.2"})

    def test_image_of_another_commit_or_unclear_lookup_is_refused(self):
        self.assertEqual(self.tag_plan({"state": "present", "revision": C})["reason"], "tag_and_image_disagree")
        self.assertEqual(self.tag_plan({"state": "present", "revision": None})["reason"], "tag_and_image_disagree")
        self.assertEqual(self.tag_plan({"state": "uncertain", "revision": None})["reason"], "registry_uncertain")

    def test_a_tag_never_publishes_on_its_own(self):
        # Without a release image of the tagged commit a tag run is refused, never a publication.
        self.assertEqual(self.tag_plan({"state": "absent", "revision": None}),
                         {"action": "refuse", "reason": "tag_without_release_image", "tag": "v0.13.2"})
        self.assertEqual(self.tag_plan(None)["reason"], "registry_uncertain")
        for image in ({"state": "absent"}, {"state": "present", "revision": A}, {"state": "uncertain"}, None):
            self.assertNotEqual(self.tag_plan(image)["action"], "release")

    def test_tag_rules_still_come_first(self):
        self.assertEqual(plan(event="push", tag_ref="v0.13.2", tags={"v0.13.2": C},
                              image={"state": "present", "revision": A})["reason"], "tag_not_at_commit")


class MergedPullRequestTests(unittest.TestCase):
    """The owner's release decision is the merge of the release pull request."""

    def pr(self, **kw):
        p = {"number": 7, "merged_at": "2026-01-01T00:00:00Z", "merge_commit_sha": A,
             "base": {"ref": "main"}, "head": {"sha": B}}
        p.update(kw)
        return p

    def test_only_the_merge_commit_of_a_merged_pull_request_into_main(self):
        self.assertEqual(rp.merged_pull([self.pr()], A), {"number": 7, "head": B})
        for bad in ({"merged_at": None}, {"merge_commit_sha": C}, {"base": {"ref": "other"}},
                    {"head": {"sha": "x"}}, {"number": "7"}):
            self.assertIsNone(rp.merged_pull([self.pr(**bad)], A), bad)
        self.assertIsNone(rp.merged_pull({"message": "Not Found"}, A))
        self.assertIsNone(rp.merged_pull([], A))

    def test_a_merge_run_without_a_merged_pull_request_is_refused(self):
        self.assertEqual(plan(pull=None)["reason"], "not_a_merged_pull_request")
        # Skips stay skips: an ordinary main commit needs no pull request record.
        self.assertEqual(plan(pull=None, version="0.13.1", tags={"v0.13.1": B}, bumped=False)["reason"],
                         "no_version_bump")


class ReleaseNotesTests(unittest.TestCase):
    CHANGELOG = "# Changelog\n\n## 0.13.3\n\nNew thing.\n\n## 0.13.2\n\nOld thing.\n"
    DIG = "sha256:" + "a" * 64

    def test_section_and_record(self):
        import release_notes as rn
        text = rn.notes(version="0.13.3", commit=A, digest=self.DIG, image="ghcr.io/example/homelab-mcp",
                        run_url="https://github.com/example/homelab-mcp/actions/runs/1", changelog=self.CHANGELOG)
        self.assertIn("New thing.", text)
        self.assertNotIn("Old thing.", text)
        self.assertIn("`" + A + "`", text)
        self.assertIn("ghcr.io/example/homelab-mcp@" + self.DIG, text)

    def test_refuses_bad_input(self):
        import release_notes as rn
        good = dict(version="0.13.3", commit=A, digest=self.DIG, image="ghcr.io/example/homelab-mcp", run_url="",
                    changelog=self.CHANGELOG)
        for key, bad in (("version", "1.2"), ("commit", "abc"), ("digest", "sha256:xyz"), ("image", "docker.io/x/y"),
                         ("run_url", "https://evil.example/runs/1"), ("version", "9.9.9")):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    rn.notes(**{**good, key: bad})


class RegistryStateTests(unittest.TestCase):
    """An unclear registry lookup must never look like "absent" (that would rebuild and overwrite)."""
    D = "sha256:" + "d" * 64

    def test_classification(self):
        self.assertEqual(rs.classify(0, '{"digest": "%s"}' % self.D, ""), ("present", self.D))
        self.assertEqual(rs.classify(1, "", "ERROR: ghcr.io/o/homelab-mcp:v0.13.2: not found"), ("absent", None))
        self.assertEqual(rs.classify(1, "", "MANIFEST_UNKNOWN: manifest unknown"), ("absent", None))
        for stderr in ("unauthorized: authentication required", "denied: not found or denied", "dial tcp: i/o timeout",
                       "toomanyrequests: rate limit", "", "unexpected EOF"):
            with self.subTest(stderr=stderr):
                self.assertEqual(rs.classify(1, "", stderr)[0], "uncertain")
        for stdout in ("", "{}", '{"digest": "latest"}', "not json"):
            with self.subTest(stdout=stdout):
                self.assertEqual(rs.classify(0, stdout, "")[0], "uncertain")

    def test_revision_must_be_identical_on_every_platform(self):
        def img(rev):
            return {"config": {"Labels": {"org.opencontainers.image.revision": rev}}}
        self.assertEqual(rs.revision_of({"linux/amd64": img(A), "linux/arm64": img(A)}), A)
        self.assertIsNone(rs.revision_of({"linux/amd64": img(A), "linux/arm64": img(B)}))
        self.assertIsNone(rs.revision_of({"linux/amd64": img("short")}))
        self.assertIsNone(rs.revision_of({}))

    def test_refuses_odd_references(self):
        self.assertEqual(rs.main(["ghcr.io/o/x:v1;rm -rf /"]), 2)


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

    def test_two_probes_never_vouch_for_each_other(self):
        # Review H1: probe A and B on the same unique commit; neither may be listed.
        self.git("checkout", "-q", "main")
        self.git("checkout", "-qb", "claude/ci-probe-a")
        self.commit("work.txt", "unique\n", "unique work on probes only")
        self.git("push", "-q", "origin", "claude/ci-probe-a")
        self.git("push", "-q", "origin", "claude/ci-probe-a:claude/ci-probe-b")
        self.git("fetch", "-q", "origin")
        cwd = os.getcwd()
        os.chdir(self.work)
        try:
            got = dict(sp.redundant("origin", "claude/ci-probe-"))
        finally:
            os.chdir(cwd)
        self.assertNotIn("claude/ci-probe-a", got)
        self.assertNotIn("claude/ci-probe-b", got)
        self.assertIn("claude/ci-probe-one", got)

    def test_unsafe_branch_names_are_never_listed(self):
        for name in ("claude/ci-probe-x&state=closed", "claude/ci-probe-x#y", "claude/ci-probe- x"):
            self.assertIsNone(sp.SAFE_BRANCH.fullmatch(name))

    def test_broad_prefix_refused(self):
        self.assertEqual(sp.main(["--prefix", "claude/"]), 2)



class WorkflowHardeningTests(unittest.TestCase):
    def test_release_job_is_separate_least_privilege_and_never_pushes_refs(self):
        t = (self.ROOT / ".github/workflows/release.yml").read_text()
        job = t[t.index("  github_release:"):]
        self.assertIn("needs: [plan, publish]", job)
        self.assertIn("needs.publish.result == 'success'", job)
        self.assertIn("contents: write", job)
        self.assertNotIn("environment:", job)  # no second approval
        self.assertNotIn("packages:", job)
        self.assertIn('"draft": sys.argv[2] == "draft"', job)  # draft only as fallback
        self.assertIn('"target_commitish": os.environ["SHA"]', job)
        self.assertIn("not at the release commit", job)  # existing tag must name this commit
        self.assertIn("group: release-draft-${{ needs.plan.outputs.tag }}", job)
        self.assertIn("already exists; nothing to do", job)  # idempotent re-run
        self.assertNotIn("git/refs", t)  # tags only through the Releases API, never written as refs
        import re
        self.assertIsNone(re.search(r"^\s*git (push|tag)\b", t, re.M))
        # The protected publish job keeps read-only contents.
        pub = t[t.index("  publish:"):t.index("  # GitHub Release and tag")]
        self.assertIn("contents: read", pub)
        self.assertNotIn("contents: write", pub)
        self.assertIn('if [ -n "$version" ]; then', t)

    """Review C1/M1/M3/M4/L1: properties of the workflow files themselves."""
    ROOT = Path(__file__).resolve().parent.parent

    def text(self, name):
        return (self.ROOT / ".github/workflows" / name).read_text(encoding="utf-8")

    def test_every_step_fails_on_a_failing_pipeline(self):
        for name in ("release.yml", "housekeeping.yml"):
            with self.subTest(name=name):
                self.assertIn("defaults:\n  run:\n    shell: bash\n", self.text(name))  # bash -eo pipefail

    def test_manifest_requires_a_passed_verification(self):
        self.assertIn('if v.get("ok") is not True:', self.text("release.yml"))

    def test_a_rerun_never_rebuilds_or_moves_an_existing_image_tag(self):
        t = self.text("release.yml")
        self.assertIn("if: steps.existing.outputs.digest == ''", t)
        self.assertIn("steps.build.outputs.digest || steps.existing.outputs.digest", t)

    def test_annotated_tags_are_peeled(self):
        t = self.text("release.yml")
        self.assertNotIn("| head -1", t)
        self.assertEqual(t.count('git ls-remote origin "refs/tags/${TAG}^{}"'), 1)

    def test_plan_is_per_commit_and_publish_is_serialised(self):
        t = self.text("release.yml")
        self.assertIn("group: release-plan-${{ github.event.workflow_run.head_sha || github.sha }}", t)
        self.assertIn("group: release-publish", t)

    def test_a_tag_without_a_verified_release_image_fails_the_plan(self):
        t = self.text("release.yml")
        plan = t[t.index("  plan:"):t.index("  publish:")]
        self.assertIn("steps.plan.outputs.reason == 'already_released'", plan)
        self.assertIn('registry_state.py "$IMAGE:$TAG"', plan)
        self.assertIn('if [ "$state" != present ]; then', plan)
        self.assertIn('verify_release_image.py --sha "$SHA"', plan)  # wrong identity fails too

    def test_the_plan_binds_the_merged_pull_request(self):
        t = self.text("release.yml")
        plan = t[t.index("  plan:"):t.index("  publish:")]
        self.assertIn("pull-requests: read", plan)
        self.assertIn('commits/${SHA}/pulls', plan)
        self.assertIn('extra="--pulls $RUNNER_TEMP/pulls.json"', plan)
        self.assertIn('"reviewed_head": os.environ["PULL_HEAD"]', t)

    def test_an_uncertain_lookup_never_builds(self):
        t = self.text("release.yml")
        publish = t[t.index("  publish:"):]
        step = publish[publish.index("id: existing"):publish.index("id: build")]
        self.assertIn('registry_state.py "$IMAGE:$TAG"', step)
        self.assertIn("absent) ;;", step)
        self.assertIn("exit 1 ;;", step)

    def test_housekeeping_deletes_only_after_owner_acceptance(self):
        t = self.text("housekeeping.yml")
        self.assertIn("DELETE_ACCEPTED: ${{ vars.HOUSEKEEPING_DELETE }}", t)
        self.assertIn("DRY_RUN=true", t)
        self.assertIn('if [ "$DELETE_ACCEPTED" = true ]; then', t)

    def test_actions_are_pinned_to_commits(self):
        import re
        for name in ("release.yml", "housekeeping.yml"):
            for ref in re.findall(r"uses: ([^\s]+)", self.text(name)):
                with self.subTest(name=name, ref=ref):
                    self.assertRegex(ref, r"@[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
