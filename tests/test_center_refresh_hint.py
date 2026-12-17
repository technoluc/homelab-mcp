"""Stale control-center snapshots name the read-only refresh; fresh ones stay unchanged."""
import unittest

from native_center import with_refresh_hint


class RefreshHintTests(unittest.TestCase):
    def test_stale_snapshot_gets_hint_and_fresh_does_not(self):
        stale = with_refresh_hint({"stale": True, "age_seconds": 2880})
        self.assertIn("48 min", stale["refresh_hint"])
        self.assertIn("infra_refresh", stale["refresh_hint"])
        self.assertIn("refresh_cup=false", stale["refresh_hint"])
        self.assertNotIn("refresh_hint", with_refresh_hint({"stale": False, "age_seconds": 30}))
        self.assertIn("unknown age", with_refresh_hint({"stale": True, "age_seconds": None})["refresh_hint"])
        self.assertEqual(with_refresh_hint({"status": "unavailable"}), {"status": "unavailable"})


if __name__ == "__main__":
    unittest.main()
