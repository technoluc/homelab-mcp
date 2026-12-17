"""Static packaging regression; actual permissions are asserted inside each build."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SdkBuildDirectoryTests(unittest.TestCase):
    def test_explicit_searchable_directories_precede_file_copies(self):
        for name in ('Dockerfile',):
            with self.subTest(recipe=name):
                lines = (ROOT / name).read_text().splitlines()
                user = lines.index('USER node')
                mkdir = next(i for i, line in enumerate(lines) if line.startswith('RUN mkdir -p -m 0755 src'))
                self.assertGreater(mkdir, user)
                for dest in ('src/', 'native-center/', 'native-approval/prepare.mjs'):
                    copies = [i for i, line in enumerate(lines) if line.startswith('COPY ') and line.endswith('./' + dest)]
                    self.assertTrue(copies)
                    self.assertTrue(all(i > mkdir for i in copies))
                self.assertTrue(any(line.startswith('RUN --network=none test -x src && test -r src/main.jsx') for line in lines))
                self.assertTrue(any('test -x native-approval && test -r native-approval/prepare.mjs && test -x native-center' in line for line in lines))

    def test_production_skill_directories_are_created_before_copy(self):
        lines = (ROOT / 'Dockerfile').read_text().splitlines()
        mkdir = next(i for i, line in enumerate(lines) if line.startswith('RUN mkdir -p -m 0755 skills/'))
        copy = next(i for i, line in enumerate(lines) if line.startswith('COPY ') and 'skills/homelab-mcp/SKILL.md' in line)
        self.assertLess(mkdir, copy)
        self.assertTrue(lines[lines.index('USER app') + 1].startswith('RUN --network=none test -r skills/homelab-mcp/SKILL.md'))
