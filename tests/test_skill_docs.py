"""Static checks for the skill package and public tool contract."""
import ast
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "homelab-mcp"


class SkillDocsTests(unittest.TestCase):
    def test_package(self):
        manifest = json.loads((ROOT / "plugin.json").read_text())
        self.assertEqual(manifest["name"], "homelab-mcp-skill")
        self.assertRegex(manifest["version"], r"^\d+\.\d+\.\d+$")
        body = (SKILL / "SKILL.md").read_text()
        self.assertTrue(body.startswith("---\nname: homelab-mcp\ndescription: "))
        refs = set(re.findall(r"\]\((references/[\w-]+\.md)\)", body))
        self.assertEqual(refs, {p.relative_to(SKILL).as_posix() for p in (SKILL / "references").glob("*.md")})
        self.assertEqual(len(refs), 6)
        self.assertTrue((SKILL / "agents" / "openai.yaml").is_file())

    def test_public_tool_catalog(self):
        public = set()
        for node in ast.parse((ROOT / "server.py").read_text()).body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and ast.unparse(dec.func) == "mcp.tool":
                    if any(k.arg == "meta" and "openai/visibility" in ast.unparse(k.value) and "'private'" in ast.unparse(k.value) for k in dec.keywords):
                        continue
                    public.add(node.name)
        catalog = (SKILL / "references" / "tool-selection.md").read_text()
        documented = set(re.findall(r"`([a-z][a-z0-9_]+)`", catalog))
        self.assertEqual(public, documented)
        self.assertNotIn("approval_decide", documented)
        self.assertNotIn("job_notification_claim", documented)
        self.assertNotIn("job_notification_result", documented)

    def test_native_first_diagnostic_policy(self):
        body = (SKILL / "SKILL.md").read_text()
        for required in ("Native first, discovery first, configuration last", "Never issue an approval card for hostname/id", "never assign or prepend PATH", "owner-requested approval-chain test"):
            self.assertIn(required, body)
