"""R2.4/R2.5: instructions must not contradict the server's actual behaviour (v0.13.1).

Text corrections only; execution is unchanged (runtime_behavior_contract guards that).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def rendered_prompts():
    """The prompt functions as registered, without a server."""
    import prompts
    found = {}

    class Registry:
        def prompt(self, name, **_):
            def keep(fn):
                found[name] = fn
                return fn
            return keep
    prompts.register(Registry())
    return found


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class FollowUpPathTests(unittest.TestCase):
    def test_prompt_rules_defer_to_the_per_action_approval_instruction(self):
        import prompts
        rules = prompts.RULES
        # One follow-up path per action: ChatGPT's report_default card ends the turn, others loop job_wait.
        self.assertIn("report_default", rules)
        self.assertIn("end your turn", rules.lower())
        self.assertIn("job_wait", rules)
        self.assertNotRegex(rules, r"then call job_wait with the action_id until the state is terminal")
        self.assertIn("approval instruction", rules)

    def test_follow_job_prompt_keeps_its_explicit_job_wait_loop(self):
        # Following an existing action by ID is a separate, owner-requested path; unchanged.
        self.assertIn("job_wait \"\n                \"(timeout 50) repeatedly", read("prompts.py"))


class RefreshSemanticsTests(unittest.TestCase):
    def test_refresh_hint_matches_auto_refresh_age(self):
        infra = read("infra_ops.py")
        self.assertIn("AUTO_REFRESH_AGE=TTL", infra)
        self.assertRegex(infra, r"\nTTL=300\n")
        hint = read("native_center.py")
        self.assertNotIn("Over an hour old", hint)
        self.assertIn("past its TTL, a read-only background refresh", hint)

    def test_skill_reference_matches_auto_refresh_age(self):
        ref = read("skills/homelab-mcp/references/infrastructure.md")
        self.assertNotIn("Snapshots over an hour old", ref)
        self.assertIn("Snapshots past their TTL (5 minutes) start a read-only background refresh", ref)


class CupSemanticsTests(unittest.TestCase):
    def test_cup_list_updates_is_described_as_a_fresh_scan_without_phantom_parameters(self):
        server = read("server.py")
        doc = re.search(r"def cup_list_updates\(\)->dict:\n    \"\"\"(.*?)\"\"\"", server, re.S).group(1)
        self.assertIn("fresh scan", doc)
        self.assertNotIn("Use host:", doc)  # the tool has no host parameter
        self.assertIn("infra_inventory(section='cup_updates')", doc)
        self.assertIn("return cup_ops.list_updates()", server)  # behaviour unchanged

    def test_skill_deployments_reference_matches_cached_read_first(self):
        ref = read("skills/homelab-mcp/references/deployments.md")
        self.assertNotIn("Call cup_list_updates directly", ref)
        self.assertNotIn("Never substitute cached scan", ref)
        self.assertIn("For a review read the cached CUP results (infra_inventory section cup_updates", ref)

    def test_upload_prompt_has_one_follow_up_path(self):
        text = rendered_prompts()["homelab_upload"]("node-a", "~/notes.txt")
        self.assertNotIn("with job_wait", text.split("Rules:")[0])
        self.assertIn("per its approval instruction", text)

    def test_updates_prompt_reads_cached_results_unless_a_scan_is_requested(self):
        text = rendered_prompts()["homelab_updates"]()
        self.assertIn("infra_inventory with section cup_updates", text)
        self.assertIn("refresh_cup=false reads CUP without a new scan", text)
        self.assertIn("Call cup_list_updates only when I ask for a fresh CUP scan", text)
        self.assertNotIn("call cup_list_updates and do not start a new CUP scan", text)


class StaleOrInstallationTextTests(unittest.TestCase):
    def test_no_release_history_in_tool_results(self):
        self.assertNotIn("Added in skill 0.11.24", read("diagnostics.py"))

    def test_skill_has_no_installation_specific_host_count(self):
        skill = read("skills/homelab-mcp/SKILL.md")
        self.assertNotIn("six Docker hosts", skill)
        self.assertNotIn("node_diagnostic_batch when available", skill)


if __name__ == "__main__":
    unittest.main()
