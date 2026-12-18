"""Runtime gate: the public MCP surface still matches the v0.13.0 behavior contract.

Runs inside the image (or an image-equivalent tree) next to behavior_contract.py.
The golden file sits beside the configuration fixture (tests/fixtures).
"""
import json
import os
import unittest
from pathlib import Path

import behavior_contract

GOLDEN = Path(os.environ.get("HOMELAB_CONFIG", "tests/fixtures/homelab.json")).parent / "behavior_contract_v0.13.0.json"


class BehaviorContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
        cls.current = behavior_contract.compact(behavior_contract.capture())

    def test_public_surface_matches_contract(self):
        problems = behavior_contract.compare(self.golden, self.current)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_contract_covers_every_client_and_era(self):
        expected = {f"{label}@{era}" for era in behavior_contract.ERAS for label, _, _ in behavior_contract.CLIENTS}
        self.assertEqual(set(self.current["clients"]), expected)

    def test_core_follow_up_paths(self):
        clients = self.current["clients"]
        for era in behavior_contract.ERAS:
            chatgpt = clients[f"chatgpt_ui@{era}"]["approval"]
            self.assertEqual(chatgpt["approval_primary"], "widget")
            self.assertTrue(chatgpt["report_default"])
            self.assertIn("END YOUR TURN", chatgpt["approval"])
            self.assertNotIn("call job_wait with", chatgpt["approval"])
            for label in ("claude_code", "codex", "unknown"):
                text_only = clients[f"{label}@{era}"]["approval"]
                self.assertEqual(text_only["approval_primary"], "owner_web_review")
                self.assertFalse(text_only["report_default"])
                self.assertFalse(text_only["nonce_in_meta"], "text-only clients never receive a widget nonce")
                self.assertIn("call job_wait", text_only["approval"])
            claude_web = clients[f"claude_web_ui@{era}"]["approval"]
            self.assertEqual(claude_web["approval_primary"], "widget")
            self.assertFalse(claude_web["report_default"])
            self.assertIn("call job_wait", claude_web["approval"])

    def test_text_only_clients_never_see_app_only_tools(self):
        defs = self.current["tool_definitions"]
        app_only = {n for n, t in defs.items() if (t["meta"] or {}).get("ui", {}).get("visibility") == ["app"]}
        self.assertTrue(app_only)
        for era in behavior_contract.ERAS:
            for label in ("claude_code", "codex", "unknown"):
                self.assertFalse(app_only & set(self.current["clients"][f"{label}@{era}"]["visible_tools"]))


if __name__ == "__main__":
    unittest.main()
