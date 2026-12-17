from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import core
import proxmox_power as power


TARGET = {"slot": "1", "cluster": "fixture", "endpoint": "hv-4", "vmid": 123,
          "node": "hv-2", "type": "qemu", "name": "fixture-vm", "state": "running", "digest": "a" * 40}
TASK = "UPID:hv-2:00000001:00000002:00000003:qmreboot:123:homelab-mcp-power@pve!lifecycle:"
READ = {"token_id": "inventory"}
POWER = {"token_id": power.POWER_TOKEN_ID}


class PowerTests(unittest.TestCase):
    def setUp(self):
        sandbox = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(core, "DATA", Path(sandbox)))
        self.enterContext(patch.object(power, "configs", return_value=(READ, POWER)))

    def prepare(self, observation=TARGET):
        with patch.object(power, "observe", return_value=observation):
            return power.prepare("1", 123, "reboot")

    def queued(self, action):
        nonce = core.issue_card(action)
        core.ui_decide(action["id"], nonce, "approve")

    def test_proxmox_risk_labels_cover_all_operations(self):
        expected = {
            "start": "wijziging / Proxmox-gast starten",
            "shutdown": "onderbreking / Proxmox-gast",
            "reboot": "onderbreking / Proxmox-gast",
            "stop": "hoog / Proxmox-gast hard stoppen",
        }
        for operation, risk in expected.items():
            with self.subTest(operation=operation):
                target = {**TARGET, "state": "stopped" if operation == "start" else "running"}
                with patch.object(power, "observe", return_value=target):
                    action = power.prepare("1", 123, operation)
                self.assertEqual(core.risk_for(action), risk)
                self.assertEqual(core.risk_for(core.pending_approval(action["id"])), risk)
        self.assertEqual(core.risk_for({"action": "proxmox_power", "operation": "unknown"}),
                         "high / arbitrary shell")

    def test_card_requires_one_human_approval_then_tracks_exact_task(self):
        action = self.prepare()
        path = "/api2/json/nodes/hv-2/qemu/123/status/reboot"
        with patch.object(power, "observe", return_value=TARGET), patch.object(power.pve, "_request", side_effect=[
            {"status": "ok", "data": TASK},
            {"status": "ok", "data": {"upid": TASK, "status": "stopped", "exitstatus": "OK"}},
        ]) as request:
            self.assertFalse(core.worker_once())
            request.assert_not_called()
            self.assertNotIn("digest", action["target"])
            self.assertIn("Status bij voorbereiding running", action["script"])
            self.assertEqual(core.pending_approval(action["id"])["script"], action["script"])
            self.queued(action)
            self.assertTrue(core.worker_once())
            self.assertFalse(core.worker_once())
        self.assertEqual(request.call_count, 2)
        self.assertEqual(request.call_args_list[0].args, (POWER, "POST", path))
        self.assertIn("/nodes/hv-2/tasks/UPID%3Ahv-2%3A", request.call_args_list[1].args[-1])
        result = core.job_status(action["id"])
        self.assertEqual(result["state"], "succeeded")
        self.assertEqual(result["result"]["verification"]["final_state"], "running")

    def test_rejection_and_guest_changes_do_not_dispatch(self):
        rejected = self.prepare()
        core.ui_decide(rejected["id"], core.issue_card(rejected), "reject")
        with patch.object(power.pve, "_request") as request:
            self.assertFalse(core.worker_once())
            for change in ({"node": "hv-5"}, {"digest": "b" * 40}, {"state": "stopped"}):
                action = self.prepare()
                self.queued(action)
                with patch.object(power, "observe", return_value={**TARGET, **change}):
                    self.assertTrue(core.worker_once())
                self.assertEqual(core.job_status(action["id"])["result"]["outcome"], "blocked_scope_changed")
            request.assert_not_called()

    def test_unconfirmed_post_is_never_retried(self):
        for value in ({"status": "failed", "reason": "connection_timeout"},
                      {"status": "ok", "data": TASK.replace(":123:", ":124:")},
                      {"status": "ok", "data": TASK.replace(":qmreboot:", ":qmstop:")}):
            action = self.prepare()
            self.queued(action)
            with patch.object(power, "observe", return_value=TARGET), \
                    patch.object(power.pve, "_request", return_value=value) as request:
                self.assertTrue(core.worker_once())
                self.assertFalse(core.worker_once())
            request.assert_called_once()
            self.assertEqual(core.job_status(action["id"])["result"]["outcome"], "submission_unconfirmed")

    def test_lxc_hard_stop_carries_impact_and_checks_final_state(self):
        target = {**TARGET, "type": "lxc"}
        with patch.object(power, "observe", return_value=target):
            action = power.prepare("1", 123, "stop")
        self.assertIn("gegevens kunnen verloren gaan", action["impact"])
        self.queued(action)
        task = TASK.replace("qmreboot", "vzstop")
        with patch.object(power, "observe", return_value=target), patch.object(power.pve, "_request", side_effect=[
            {"status": "ok", "data": task},
            {"status": "ok", "data": {"upid": task, "status": "stopped", "exitstatus": "OK"}},
        ]) as request:
            self.assertTrue(core.worker_once())
        self.assertEqual(request.call_args_list[0].args[-1], "/api2/json/nodes/hv-2/lxc/123/status/stop")
        self.assertEqual(core.job_status(action["id"])["result"]["outcome"], "task_succeeded_state_unverified")

    def test_uses_live_guest_state_when_cluster_summary_lags(self):
        config = {"name": "fixture", "node": "hv-4"}
        cluster = [{"type": "cluster", "name": "fixture", "quorate": 1},
                   {"type": "node", "name": "hv-4", "online": 1},
                   {"type": "node", "name": "hv-2", "online": 1}]
        for kind in ("qemu", "lxc"):
            resources = [{"vmid": 123, "type": kind, "node": "hv-2", "name": "fixture-vm", "status": "running"}]
            with self.subTest(kind=kind), patch.object(power.pve, "get", side_effect=[
                {"status": "ok", "rows": cluster}, {"status": "ok", "rows": resources},
            ]), patch.object(power.pve, "_request", side_effect=[
                {"status": "ok", "data": {"digest": "a" * 40}},
                {"status": "ok", "data": {"vmid": 123, "name": "fixture-vm", "status": "stopped"}},
            ]) as request:
                target = power.observe(config, "1", 123)
                self.assertEqual(target["state"], "stopped")
                request.assert_called_with(config, "GET", f"/api2/json/nodes/hv-2/{kind}/123/status/current")

    def test_ha_stop_task_belongs_to_shutdown_but_not_reboot(self):
        task = TASK.replace(":qmreboot:", ":hastop:")
        self.assertTrue(power.owned_task(task, TARGET, POWER["token_id"], "shutdown"))
        self.assertFalse(power.owned_task(task, TARGET, POWER["token_id"], "reboot"))


class SshPowerTests(unittest.TestCase):
    def test_root_ssh_needs_the_power_switch_but_no_token(self):
        import os
        with patch.dict(os.environ, {"PVE_CLUSTER_1_ENABLED": "true"}, clear=True):
            with self.assertRaises(ValueError):
                power.configs("1")
        with patch.dict(os.environ, {"PVE_CLUSTER_1_ENABLED": "true", "PVE_CLUSTER_1_POWER_ENABLED": "true"}, clear=True), \
             patch.object(power, "read_secret") as secret:
            read, act = power.configs("1")
        secret.assert_not_called()
        self.assertEqual((read["transport"], act["token_id"]), ("ssh", "root@pam"))
        task = "UPID:hv-2:00000001:00000002:00000003:vzreboot:307:root@pam:"
        self.assertTrue(power.owned_task(task, {"node": "hv-2", "type": "lxc", "vmid": 307}, act["token_id"], "reboot"))
        self.assertFalse(power.owned_task(task.replace("root@pam", "other@pam"), {"node": "hv-2", "type": "lxc", "vmid": 307}, act["token_id"], "reboot"))
