import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import core
import container_cleanup as cleanup

HOST = "node-a"
CID = "a" * 64


def inspect(state="exited", name="/old-app", image="example/app:1", labels=None):
    return {"exit_code": 0, "output": json.dumps([CID, name, state, image, labels or {"com.docker.compose.project": "stack1", "coolify.managed": "true", "secret": "x"}])}


GONE = {"exit_code": 1, "output": "Error: No such container: " + CID}
OK = {"exit_code": 0, "output": CID}


class CleanupTests(unittest.TestCase):
    def setUp(self):
        sandbox = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(core, "DATA", Path(sandbox)))
        self.enterContext(patch.object(core, "HOSTS", {HOST: "user@fixture", "paas-2": "user@home"}))

    def prepare(self, observation=None, host=HOST):
        with patch.object(core, "run", return_value=observation or inspect()):
            return cleanup.prepare(host, CID)

    def approve(self, action):
        core.ui_decide(action["id"], core.issue_card(action), "approve")

    def test_card_scope_and_labels_never_leak(self):
        action = self.prepare()
        self.assertEqual(action["action"], "container_remove")
        self.assertEqual(action["target"]["name"], "old-app")
        self.assertTrue(action["target"]["coolify_managed"])
        self.assertNotIn("secret", json.dumps(action))
        self.assertIn("zonder -f en zonder volumes", action["impact"])
        self.assertIn("opnieuw aanmaken", action["impact"])
        self.assertEqual(core.pending_approval(action["id"])["script"], action["script"])
        self.assertIn("irreversible", core.risk_for(action))

    def test_refuses_running_missing_and_bad_input(self):
        for state in ("running", "paused", "restarting"):
            with self.assertRaises(ValueError):
                self.prepare(inspect(state))
        with self.assertRaises(ValueError):
            self.prepare(GONE)
        with self.assertRaises(ValueError):
            cleanup.prepare("unknown-host", CID)
        with self.assertRaises(ValueError):
            cleanup.prepare(HOST, "short")

    def test_approved_removal_is_verified(self):
        action = self.prepare()
        with patch.object(core, "run", side_effect=[inspect(), OK, GONE]) as run:
            self.assertFalse(core.worker_once())
            run.assert_not_called()
            self.approve(action)
            self.assertTrue(core.worker_once())
        self.assertEqual(run.call_args_list[1].args[1], ["docker", "rm", CID])
        result = core.job_status(action["id"])
        self.assertEqual((result["state"], result["result"]["outcome"]), ("succeeded", "removed_verified"))

    def test_scope_change_or_restart_blocks_removal(self):
        for changed, outcome in ((inspect("running"), "blocked_scope_changed"), (inspect(image="example/app:2"), "blocked_scope_changed"),
                                 (GONE, "already_absent")):
            with self.subTest(outcome=outcome):
                action = self.prepare()
                self.approve(action)
                with patch.object(core, "run", side_effect=[changed]) as run:
                    self.assertTrue(core.worker_once())
                self.assertEqual(run.call_count, 1)
                self.assertEqual(core.job_status(action["id"])["result"]["outcome"], outcome)

    def test_rejected_card_never_runs_and_failed_rm_is_reported(self):
        rejected = self.prepare()
        core.ui_decide(rejected["id"], core.issue_card(rejected), "reject")
        with patch.object(core, "run") as run:
            self.assertFalse(core.worker_once())
            run.assert_not_called()
        action = self.prepare()
        self.approve(action)
        with patch.object(core, "run", side_effect=[inspect(), {"exit_code": 1, "output": "conflict"}]):
            self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(action["id"])["result"]["outcome"], "remove_failed")


if __name__ == "__main__":
    unittest.main()
