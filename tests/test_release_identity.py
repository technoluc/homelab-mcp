"""R2.1: the image records which software commit it was built from (v0.13.1).

Static checks of the build wiring; the reported values are covered by
runtime_cross_client (release identity) against the real server.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ReleaseIdentityWiringTests(unittest.TestCase):
    def setUp(self):
        self.dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")

    def production_base(self):
        start = self.dockerfile.index("AS production-base")
        return self.dockerfile[start:self.dockerfile.index("\nFROM ", start)]

    def test_production_image_records_software_commit(self):
        stage = self.production_base()
        self.assertRegex(stage, r"\nARG HOMELAB_SOFTWARE_COMMIT=\n")
        self.assertIn("ENV HOMELAB_SOFTWARE_COMMIT=${HOMELAB_SOFTWARE_COMMIT}", stage)
        self.assertIn('LABEL org.opencontainers.image.revision="${HOMELAB_SOFTWARE_COMMIT}"', stage)
        # Late in the stage: a new commit must not invalidate the dependency layers.
        self.assertGreater(stage.index("ARG HOMELAB_SOFTWARE_COMMIT"), stage.index("pip check"))

    def test_release_passes_the_released_commit(self):
        # One planned commit everywhere: checkout, build argument, verification and tag.
        publish = self.release[self.release.index("  publish:"):]
        self.assertIn("ref: ${{ needs.plan.outputs.sha }}", publish)
        self.assertIn("HOMELAB_SOFTWARE_COMMIT=${{ needs.plan.outputs.sha }}", publish)
        self.assertIn('verify_release_image.py --sha "$SHA"', publish)
        self.assertNotIn("git/refs", publish)  # tags only through the Releases API in github_release
        self.assertIn("SHA: ${{ needs.plan.outputs.sha }}", publish)
        self.assertNotRegex(self.release, r"\n    tags:")  # no tag trigger: a tag never builds or publishes

    def test_release_build_args_are_inside_the_build_step(self):
        step = self.release[self.release.index("id: build"):self.release.index("name: Verify the published image")]
        self.assertIn("build-args:", step)
        self.assertIn("provenance: true", step)
        self.assertIn("platforms: linux/amd64,linux/arm64", step)

    def test_publish_is_gated_and_least_privilege(self):
        plan = self.release[self.release.index("  plan:"):self.release.index("  publish:")]
        publish = self.release[self.release.index("  publish:"):]
        self.assertIn("environment:\n      name: release\n", publish)
        self.assertNotIn("write", plan)
        self.assertIn("contents: read\n", self.release[:self.release.index("jobs:")])
        self.assertIn("contents: read\n      packages: write", publish)  # least privilege: no contents write
        self.assertNotIn("--force", publish)


if __name__ == "__main__":
    unittest.main()
