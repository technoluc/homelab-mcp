"""CUP freshness contract (v0.13.0): who scans fresh, who reads the cache.

- Update workflows (coolify_update postflight, batch plan and discovery) and
  cup_list_updates always run a fresh scan; they never read the cache.
- Background/automatic refreshes and the native service runtime read the
  cache and never start a CUP scan.
- Every inventory result carries provenance: scan mode, last scan time,
  age and staleness.
"""
import ast
import unittest
from pathlib import Path
from unittest.mock import patch

import infra_ops

ROOT = Path(__file__).resolve().parents[1]
FRESH, CACHED = "list_updates", "read_cached_updates"


def references():
    """{(module, enclosing top-level function or '<module>'): {fresh/cached references}}."""
    found = {}
    for path in sorted(ROOT.glob("*.py")):
        tree = ast.parse(path.read_text())
        for top in tree.body:
            owner = top.name if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)) else "<module>"
            for node in ast.walk(top):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "cup_ops" \
                        and node.attr in (FRESH, CACHED):
                    found.setdefault((path.stem, owner), set()).add(node.attr)
    return found


class CupFreshnessTests(unittest.TestCase):
    def test_call_sites_are_pinned(self):
        self.assertEqual(references(), {
            ("server", "cup_list_updates"): {FRESH},          # explicit fresh scan tool
            ("server", "<module>"): {CACHED},                  # native service runtime (cup_read=read_cached_updates)
            ("infra_ops", "cup_inventory"): {FRESH, CACHED},   # chosen by refresh_cup
            ("coolify_ops", "execute_update"): {FRESH},        # post-deployment verification
            ("batch_ops", "collect_plan"): {FRESH},            # batch plan
            ("batch_ops", "discover_candidates"): {FRESH},     # batch discovery
        })

    def test_automatic_refresh_never_scans(self):
        tree = ast.parse((ROOT / "infra_ops.py").read_text())
        auto = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and "infra_auto_refresh" in ast.unparse(n))
        calls = [c for c in ast.walk(auto) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "refresh"]
        self.assertTrue(calls)
        for c in calls:
            self.assertEqual([(k.arg, ast.literal_eval(k.value)) for k in c.keywords], [("refresh_cup", False)])

    def test_inventory_reports_provenance_and_staleness(self):
        scan = {"refresh_confirmed": False, "last_updated": "2026-12-01T00:00:00Z", "host_mapping_complete": True,
                "monitored_images": [], "updates": []}
        with patch.object(infra_ops.cup_ops, "read_cached_updates", return_value=scan) as cached, \
             patch.object(infra_ops.cup_ops, "list_updates", side_effect=AssertionError("no fresh scan")):
            got = infra_ops.cup_inventory(refresh_cup=False)
        cached.assert_called_once_with()
        self.assertEqual(got["scan_mode"], "cached_read")
        self.assertIs(got["refresh_confirmed"], False)
        self.assertEqual(got["last_updated"], scan["last_updated"])
        self.assertIn("scan_age_seconds_at_collection", got)
        self.assertIs(got["stale_at_collection"], True)
        self.assertEqual(got["status"], "unknown")  # an old scan is reported as unknown, not current

    def test_provenance_mismatch_is_refused(self):
        scan = {"refresh_confirmed": True, "last_updated": "2026-12-01T00:00:00Z", "monitored_images": [], "updates": []}
        with patch.object(infra_ops.cup_ops, "read_cached_updates", return_value=scan):
            with self.assertRaisesRegex(ValueError, "provenance"):
                infra_ops.cup_inventory(refresh_cup=False)


if __name__ == "__main__":
    unittest.main()
