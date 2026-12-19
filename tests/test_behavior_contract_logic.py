"""The behavior contract's comparison itself must not let regressions through (stdlib only)."""
import copy
import unittest

import behavior_contract as bc

TOOL = {"title": None, "description": "d", "inputSchema": {"type": "object"}, "outputSchema": None,
        "annotations": {"readOnlyHint": True}, "meta": None}
VIEW = {"visible_tools": ["a"], "resources": ["r://x"], "resource_templates": [], "prompts": {"p": {"arguments": [], "text": "t"}},
        "auth_check": {"shape": {"build": "NoneType", "list": ["str"]}, "client_profile": {"client": "codex"},
                       "tool_catalog": {"app_only_count": 0, "schema_markers": {}}},
        "approval": {"approval": "x", "approval_primary": "owner_web_review", "report_default": False}}
GOLDEN = {"tool_definitions": {"a": TOOL}, "clients": {"codex@legacy": VIEW}, "approval_matrix": {}}


class CompareTests(unittest.TestCase):
    def changed(self, mutate):
        current = copy.deepcopy(GOLDEN)
        mutate(current)
        return bc.compare(GOLDEN, current)

    def test_identical_passes(self):
        self.assertEqual(self.changed(lambda c: None), [])

    def test_new_tool_prompt_or_resource_needs_review(self):
        def add(c):
            c["tool_definitions"]["mutate_all"] = TOOL
            c["clients"]["codex@legacy"]["visible_tools"].append("mutate_all")
        self.assertTrue(any("tool added" in p for p in self.changed(add)))
        self.assertTrue(any("prompt added" in p for p in self.changed(
            lambda c: c["clients"]["codex@legacy"]["prompts"].update(q={"arguments": [], "text": "t"}))))
        self.assertTrue(any("resources added" in p for p in self.changed(
            lambda c: c["clients"]["codex@legacy"]["resources"].append("r://new"))))

    def test_annotation_schema_and_routing_changes_fail(self):
        self.assertTrue(self.changed(lambda c: c["tool_definitions"]["a"]["annotations"].update(readOnlyHint=False)))
        self.assertTrue(self.changed(lambda c: c["tool_definitions"]["a"]["inputSchema"].update(required=["x"])))
        self.assertTrue(self.changed(lambda c: c["clients"]["codex@legacy"]["approval"].update(report_default=True)))

    def test_client_profile_existing_fields_exact_and_additions_reviewed(self):
        prof = lambda c: c["clients"]["codex@legacy"]["auth_check"]["client_profile"]
        self.assertTrue(any("client profile changed" in p for p in self.changed(lambda c: prof(c).update(client="claude-code"))))
        self.assertTrue(any("client profile changed" in p for p in self.changed(lambda c: prof(c).pop("client"))))
        self.assertTrue(any("added without ADDITIONS_ALLOWED" in p for p in self.changed(lambda c: prof(c).update(sneaky=True))))
        self.assertEqual(self.changed(lambda c: prof(c).update(oauth_client="loopback", oauth_client_basis="oauth_registration")), [])

    def test_shape_retyping_fails(self):
        self.assertTrue(self.changed(lambda c: c["clients"]["codex@legacy"]["auth_check"]["shape"].update(build={"x": "str"})))
        self.assertTrue(self.changed(lambda c: c["clients"]["codex@legacy"]["auth_check"]["shape"].update(list=[])))
        self.assertEqual(self.changed(lambda c: c["clients"]["codex@legacy"]["auth_check"]["shape"].update(build="str")), [])
        self.assertEqual(self.changed(lambda c: c["clients"]["codex@legacy"]["auth_check"]["shape"].update(extra="str")), [])

    def test_unreviewed_or_further_edited_text_fails(self):
        self.assertTrue(self.changed(lambda c: c["tool_definitions"]["a"].update(description="other")))
        self.assertTrue(self.changed(lambda c: c["clients"]["codex@legacy"]["prompts"]["p"].update(text="other")))


if __name__ == "__main__":
    unittest.main()
