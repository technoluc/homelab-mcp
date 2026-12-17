"""Offline regression checks: every rendered widget change invalidates its URI."""
import re
import tempfile
import unittest
from pathlib import Path
from widget_resources import MARKER, load_widgets, render_widget

ROOT = Path(__file__).resolve().parents[1]


class WidgetResourcesTests(unittest.TestCase):
    def test_current_resources_are_content_addressed(self):
        widgets = load_widgets(ROOT)
        self.assertEqual(set(widgets), {"approval", "dashboard", "mobile-probe"})
        self.assertEqual(len({w.uri for w in widgets.values()}), 3)
        self.assertEqual(len({w.build for w in widgets.values()}), 3)
        for kind, widget in widgets.items():
            self.assertRegex(widget.uri, rf"^ui://homelab/{kind}-[a-f0-9]{{64}}\.html$")
            self.assertIn(widget.digest, widget.uri)
            self.assertIn("Widgetbuild: " + widget.build, widget.html)
            self.assertNotIn(MARKER, widget.html)
        self.assertIn("const DASHBOARD_ONLY=false;", widgets["approval"].html)
        self.assertIn("const DASHBOARD_ONLY=true;", widgets["dashboard"].html)

    def test_changes_invalidate_uri_and_unchanged_resources_keep_identity(self):
        original = load_widgets(ROOT)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("approval.html", "mobile_probe.html"):
                (root / name).write_text((ROOT / name).read_text(encoding="utf-8"), encoding="utf-8")
            self.assertEqual(load_widgets(root), original)
            with (root / "approval.html").open("a", encoding="utf-8") as f:
                f.write("\n<!-- regression mutation -->")
            changed = load_widgets(root)
            for kind in ("approval", "dashboard"):
                self.assertNotEqual(changed[kind].uri, original[kind].uri)
                self.assertNotEqual(changed[kind].build, original[kind].build)
            self.assertEqual(changed["mobile-probe"], original["mobile-probe"])
            self.assertNotIn("regression mutation", original["approval"].html)
            with (root / "mobile_probe.html").open("a", encoding="utf-8") as f:
                f.write("\n<!-- probe mutation -->")
            latest = load_widgets(root)
            self.assertNotEqual(latest["mobile-probe"].uri, changed["mobile-probe"].uri)
            self.assertEqual(latest["approval"], changed["approval"])

    def test_missing_or_ambiguous_markers_fail_closed(self):
        for template in ("no marker", MARKER + MARKER, MARKER):
            with self.assertRaises(ValueError):
                render_widget("approval", template)
        with self.assertRaises(ValueError):
            render_widget("unexpected", MARKER)
