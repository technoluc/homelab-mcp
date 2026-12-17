"""Local security regression tests; never connect to a real host."""
import os
import ast
import concurrent.futures
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
import core


class ApprovalBoundaryTests(unittest.TestCase):
    def setUp(self):
        sudo_secrets = patch.dict(os.environ, {'SUDO_PASSWORD_NODE_A': 'test-secret', 'SUDO_PASSWORD_PAAS_1': 'test-secret'})
        sudo_secrets.start()
        self.addCleanup(sudo_secrets.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        data = patch.object(core, "DATA", Path(directory.name))
        data.start()
        self.addCleanup(data.stop)

    def test_capability_is_bound_to_exact_action(self):
        first = core.prepare_shell("node-a", "id", False, 120)
        second = core.prepare_shell("node-a", "hostname", True, 120)
        nonce = core.issue_card(first)
        other = core.issue_card(second)
        with self.assertRaises(ValueError):
            core.ui_decide(second["id"], nonce, "approve")
        self.assertEqual(core.status(second["id"])["state"], "pending")
        self.assertEqual(core.ui_decide(second["id"], other, "reject")["state"], "rejected")
        self.assertEqual(core.status(first["id"])["state"], "pending")

    def test_preview_mutation_does_not_change_stored_command(self):
        action = core.prepare_shell("node-a", "id", False, 120)
        token = action["id"]
        original = core.status(token)
        nonce = core.issue_card(action)
        action.update(script="hostname", host="paas-1", elevated=True, timeout=3600)
        self.assertEqual(core.status(token), original)
        core.ui_decide(token, nonce, "approve")
        with patch.object(core, "run", return_value={"exit_code": 0, "output": "test"}) as run:
            self.assertTrue(core.worker_once())
            run.assert_called_once_with("node-a", ["bash", "-c", "id"], elevate=False, timeout=120)

    def test_simultaneous_approve_and_reject_only_one_wins(self):
        action = core.prepare_shell("node-a", "id")
        token, nonce = action["id"], core.issue_card(action)
        start = threading.Barrier(2)
        def decide(decision):
            start.wait(timeout=5)
            try:
                return core.ui_decide(token, nonce, decision)["state"]
            except ValueError:
                return "denied"
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(decide, ["approve", "reject"]))
        self.assertEqual(results.count("denied"), 1)
        self.assertIn(core.status(token)["state"], ("queued", "rejected"))
        self.assertIn(core.status(token)["state"], results)
        with self.assertRaises(ValueError):
            core.ui_decide(token, nonce, "approve")

    def test_concurrent_workers_claim_only_once(self):
        action = core.prepare_shell("node-a", "id")
        core.ui_decide(action["id"], core.issue_card(action), "approve")
        start = threading.Barrier(2)
        def worker(_):
            start.wait(timeout=5)
            return core.worker_once()
        with patch.object(core, "execute_claimed") as execute:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(worker, range(2)))
            self.assertEqual(sorted(results), [False, True])
            execute.assert_called_once()
            self.assertEqual(execute.call_args.args[0], action["id"])

    def test_expired_queued_action_never_executes(self):
        action = core.prepare_shell("node-a", "id")
        core.ui_decide(action["id"], core.issue_card(action), "approve")
        with core.transaction() as db:
            db.execute("UPDATE actions SET expires=0 WHERE id=?", (action["id"],))
        with patch.object(core, "execute_claimed") as execute:
            self.assertFalse(core.worker_once())
            execute.assert_not_called()
        self.assertEqual(core.status(action["id"])["state"], "expired")


    def test_sudo_without_configured_secret_is_refused_before_a_card(self):
        with patch.dict(os.environ, {"SUDO_PASSWORD_NODE_A": ""}):
            with self.assertRaises(ValueError) as refused:
                core.prepare_shell("node-a", "reboot", True, 120)
        self.assertIn("SUDO_PASSWORD_NODE_A", str(refused.exception))
        self.assertIn("Nothing was prepared", str(refused.exception))
        with core.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM actions").fetchone()[0], 0)

    def test_sudo_without_password_host_needs_no_secret(self):
        with patch.dict(os.environ, {"SUDO_PASSWORD_NODE_A": ""}):
            self.assertTrue(core.sudo_secret_ok("some-other-host"))
            self.assertFalse(core.sudo_secret_ok("node-a"))
        with patch.dict(os.environ, {"SUDO_PASSWORD_NODE_A": "two\nlines"}):
            self.assertFalse(core.sudo_secret_ok("node-a"))

    def test_proxmox_node_shell_is_root_without_sudo_and_needs_a_card(self):
        with self.assertRaises(ValueError):
            core.prepare_shell("hv-2", "id", True, 120)
        action = core.prepare_shell("hv-2", "pct list", False, 120)
        self.assertEqual(core.status(action["id"])["state"], "pending")
        self.assertEqual(core.ssh_target("hv-2"), "root@192.168.40.12")
        with self.assertRaises(ValueError):
            core.ssh_target("hv-6")

class PrivateToolContractTests(unittest.TestCase):
    def test_sensitive_callbacks_have_both_private_visibility_markers(self):
        root = Path(__file__).resolve().parents[1]
        nodes = ast.parse((root / "server.py").read_text()).body
        callbacks = {"approval_decide", "job_notification_claim", "job_notification_result"}
        for name in callbacks:
            node = next(n for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)
            decorators = [d for d in node.decorator_list if isinstance(d, ast.Call) and ast.unparse(d.func) == "mcp.tool"]
            self.assertEqual(len(decorators), 1)
            meta = next(k.value for k in decorators[0].keywords if k.arg == "meta")
            fields = {k.value: ast.literal_eval(v) for k, v in zip(meta.keys, meta.values) if isinstance(k, ast.Constant)}
            self.assertEqual(fields["openai/visibility"], "private")
            self.assertEqual(fields["ui"]["visibility"], ["app"])
            self.assertTrue(fields["openai/widgetAccessible"])
