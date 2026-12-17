"""Static source boundary checks; no Docker, SDK, network or runtime startup."""
import ast
import shlex
import unittest
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
RECIPES = ('Dockerfile',)
EXPERIMENTS = ('resumable_transfer', 'task_cancellation', 'migration_checklist_preview')


def context_sources(recipe):
    """Current recipes use one-line shell-form COPY with explicit sources."""
    for line in (ROOT / recipe).read_text().splitlines():
        line = line.strip()
        if not line or line.split(None, 1)[0].upper() not in ('COPY', 'ADD'):
            continue
        if line.endswith(chr(92)):
            raise AssertionError('Review multiline COPY explicitly')
        words = shlex.split(line, comments=True)
        if any(word.startswith('--from=') for word in words[1:]):
            continue  # Generated artifacts from an earlier stage, not context paths.
        paths = [word for word in words[1:] if not word.startswith('--')]
        if len(paths) < 2 or any('[' in p or ']' in p for p in paths):
            raise AssertionError('Review changed COPY format explicitly')
        yield from paths[:-1]


class ExperimentIsolationTests(unittest.TestCase):
    def test_explicit_context_copy_never_includes_experiments(self):
        for recipe in RECIPES:
            with self.subTest(recipe=recipe):
                sources = list(context_sources(recipe))
                self.assertTrue(sources)
                for source in sources:
                    p = PurePosixPath(source)
                    self.assertTrue(p.parts and not p.is_absolute(), source)
                    self.assertNotIn('..', p.parts, source)
                    self.assertNotEqual(p.parts[0], 'experiments', source)
                    self.assertFalse(any(c in source for c in '*?'), source)
                ignore = ROOT / (recipe+'.dockerignore' if recipe != 'Dockerfile' else '.dockerignore')
                rules = [line.strip() for line in ignore.read_text().splitlines() if line.strip() and not line.startswith('#')]
                self.assertEqual(rules[0], '**')
                for rule in rules:
                    if rule.startswith('!'):
                        include = rule[1:].lstrip('/')
                        self.assertFalse(include.startswith('experiments') or include.startswith(('*', '?', '[')), rule)

    def test_copied_python_sources_do_not_import_local_experiments(self):
        names = {'experiments', *EXPERIMENTS}
        sources = {source for recipe in RECIPES for source in context_sources(recipe) if source.endswith('.py')}
        self.assertIn('server.py', sources)
        for source in sorted(sources):
            with self.subTest(source=source):
                tree = ast.parse((ROOT / source).read_text(), filename=source)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imported = [alias.name for alias in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        imported = [node.module or '', *(alias.name for alias in node.names)]
                    else:
                        continue
                    self.assertTrue(all(not names.intersection(name.split('.')) for name in imported), imported)

    def test_transfer_and_cancellation_proofs_have_no_runtime_imports(self):
        for name in ('resumable_transfer', 'task_cancellation'):
            tree = ast.parse((ROOT / 'experiments' / (name+'.py')).read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.level, 0)
                    imported = [node.module]
                else:
                    continue
                self.assertTrue(set(imported) <= {'hashlib','os','re','sqlite3','stat','secrets','tempfile','contextlib','pathlib','dataclasses'}, imported)
