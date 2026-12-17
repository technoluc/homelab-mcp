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

    def test_release_passes_the_tagged_commit(self):
        self.assertIn("HOMELAB_SOFTWARE_COMMIT=${{ github.sha }}", self.release)
        self.assertRegex(self.release, r"tags: \['v\*\.\*\.\*'\]")

    def test_release_build_args_are_inside_the_build_step(self):
        step = self.release[self.release.index("id: build"):self.release.index("name: Digest")]
        self.assertIn("build-args:", step)


if __name__ == "__main__":
    unittest.main()
