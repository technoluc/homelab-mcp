"""Operational contract (v0.13.0 golden): card-free versus card-bound decisions.

See tests/operational_contract.py. A difference fails unless it is an
explicitly allowed addition; changing a baseline decision needs an owner decision.
"""
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import operational_contract as oc  # noqa: E402

GOLDEN = HERE / "fixtures" / "operational_contract_v0.13.0.json"
BEHAVIOR = HERE / "fixtures" / "behavior_contract_v0.13.0.json"


class OperationalContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.golden = json.loads(GOLDEN.read_text())
        cls.current = json.loads(json.dumps(oc.capture(HERE.parent)))

    def test_matches_v0_13_0_baseline(self):
        self.assertEqual(oc.filtered(oc.compare(self.golden, self.current)), [])

    def test_covers_every_tool_of_the_behavior_contract(self):
        tools = set(json.loads(BEHAVIOR.read_text())["tool_definitions"])
        self.assertEqual(set(self.golden["approval_path"]), tools)

    def test_corpus_exercises_both_outcomes_on_every_host_kind(self):
        for host, elevate, container in oc.HOST_CASES:
            prefix = f"{host}|elevate={elevate}|container={container}|"
            outcomes = {next(iter(v)) for k, v in self.golden["readonly_profile"].items() if k.startswith(prefix)}
            # Unknown hosts and QNAP with elevation are always refused (no sudo on the NAS).
            expected = {"refused"} if host == "unknown-host" or (host == "qnap" and elevate) else {"accepted", "refused"}
            self.assertEqual(outcomes, expected, prefix)

    def test_comparator_reports_changes_removals_and_additions(self):
        golden = {"approval_path": {"a": "card", "b": "direct"}}
        diffs = oc.compare(golden, {"approval_path": {"a": "direct", "c": "direct"}})
        self.assertEqual(diffs, ["approval_path: changed a", "approval_path: removed b",
                                 "approval_path: added c (record it in ADDITIONS_ALLOWED)"])


if __name__ == "__main__":
    unittest.main()
