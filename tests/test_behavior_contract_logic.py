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


class ParamAdditionTests(unittest.TestCase):
    """v0.15 E3: an optional, reviewed input property is the only schema change that passes."""
    G = {"type": "object", "properties": {"action_id": {"type": "string"}}, "required": ["action_id"]}

    def cur(self, **prop):
        c = copy.deepcopy(self.G)
        c["properties"].update(prop)
        return c

    def test_reviewed_optional_property_passes(self):
        c = self.cur(detail={"enum": ["full", "compact"], "default": "full", "type": "string"})
        self.assertTrue(bc._input_schema_ok("job_progress", self.G, c))

    def test_unreviewed_required_or_defaultless_fails(self):
        p = {"enum": ["full", "compact"], "default": "full", "type": "string"}
        self.assertFalse(bc._input_schema_ok("job_progress", self.G, self.cur(other=p)))
        self.assertFalse(bc._input_schema_ok("some_tool", self.G, self.cur(detail=p)))
        req = self.cur(detail=p); req["required"] = ["action_id", "detail"]
        self.assertFalse(bc._input_schema_ok("job_progress", self.G, req))
        nodef = self.cur(detail={"enum": ["full", "compact"], "type": "string"})
        self.assertFalse(bc._input_schema_ok("job_progress", self.G, nodef))

    def test_changed_existing_property_still_fails(self):
        c = self.cur(detail={"enum": ["full", "compact"], "default": "full", "type": "string"})
        c["properties"]["action_id"] = {"type": "integer"}
        self.assertFalse(bc._input_schema_ok("job_progress", self.G, c))
        c = self.cur(detail={"enum": ["full", "compact"], "default": "full", "type": "string"})
        c["additionalProperties"] = True
        self.assertFalse(bc._input_schema_ok("job_progress", self.G, c))

    def test_compare_reports_unreviewed_schema_change(self):
        golden = copy.deepcopy(GOLDEN); golden["tool_definitions"] = {"job_wait": dict(TOOL, inputSchema=self.G)}
        current = copy.deepcopy(golden)
        current["tool_definitions"]["job_wait"]["inputSchema"] = self.cur(detail={"type": "string", "default": "full"})
        self.assertEqual(bc.compare(golden, current), [])
        current["tool_definitions"]["job_wait"]["inputSchema"] = self.cur(verbose={"type": "string", "default": "x"})
        self.assertTrue(any("inputSchema changed" in p for p in bc.compare(golden, current)))
