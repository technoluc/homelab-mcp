"""Synthetic, network-free checks for typed Ubuntu VM provisioning."""
import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import quote

import core
import proxmox_provision as prov
import proxmox_transport as transport


def public_key(seed=1, comment="owner@laptop"):
    kind = b"ssh-ed25519"
    blob = len(kind).to_bytes(4, "big") + kind + (32).to_bytes(4, "big") + bytes([seed]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode() + (" " + comment if comment else "")


KEY = public_key()
REAL_CONFIGS = prov.configs
READ = {"name": "fixture", "node": "hv-4", "token_id": "inventory@pve!read"}
PROV = {**READ, "token_id": prov.PROVISION_TOKEN_ID}
DIGEST = "a" * 40


class FakePVE:
    """Fixed fixture of one quorate cluster; records every request."""

    def __init__(self):
        self.nodes = [("hv-4", 1), ("hv-2", 1)]
        self.quorate = 1
        self.guests = [
            {"vmid": 100, "type": "qemu", "node": "hv-2", "name": "existing", "status": "running"},
            {"vmid": 9000, "type": "qemu", "node": "hv-2", "name": "ubuntu-2404-cloud", "template": 1, "status": "stopped"},
        ]
        self.configs = {9000: {"digest": DIGEST, "template": 1, "name": "ubuntu-2404-cloud"},
                        100: {"digest": "b" * 40, "name": "existing"}}
        self.storages = [{"storage": "local-lvm", "active": 1, "enabled": 1, "content": "images,rootdir"},
                         {"storage": "iso", "active": 1, "enabled": 1, "content": "iso"}]
        self.bridges = [{"iface": "vmbr0", "type": "bridge", "active": 1}]
        self.calls = []
        self.clone = "task"          # task | lost | lost_created | denied
        self.task_exit = "OK"
        self.task_done = True
        self.config_put = {"status": "ok", "data": None}
        self.applied = True
        self.locked_reads = 0

    def task(self, vmid=9000):
        return f"UPID:hv-2:0000A1B2:00C3D4E5:6789ABCD:qmclone:{vmid}:{prov.PROVISION_TOKEN_ID}:"

    def get(self, c, path):
        self.calls.append((c["token_id"], "GET", path, None))
        if path == "/api2/json/cluster/status":
            rows = [{"type": "cluster", "name": "fixture", "quorate": self.quorate}]
            rows += [{"type": "node", "name": n, "online": o} for n, o in self.nodes]
            return {"status": "ok", "rows": rows}
        return {"status": "ok", "rows": [dict(g) for g in self.guests]}

    def create(self, form):
        vmid = int(form["newid"])
        self.guests.append({"vmid": vmid, "type": "qemu", "node": "hv-2", "name": form["name"], "status": "stopped"})
        self.configs[vmid] = {"digest": "c" * 40, "name": form["name"], "description": form["description"] + "\n",
                              "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr9", "cores": 1, "memory": "1024"}

    def request(self, c, method, path, form=None):
        self.calls.append((c["token_id"], method, path, form))
        prefix = "/api2/json/nodes/hv-2/"
        if method == "GET" and path.endswith("/storage?content=images&enabled=1"):
            return {"status": "ok", "data": self.storages}
        if method == "GET" and path.endswith("/network?type=any_bridge"):
            return {"status": "ok", "data": self.bridges}
        if method == "GET" and "/tasks/" in path:
            if not self.task_done:
                return {"status": "ok", "data": {"upid": self.task(), "status": "running"}}
            return {"status": "ok", "data": {"upid": self.task(), "status": "stopped", "exitstatus": self.task_exit}}
        if method == "POST" and path == prefix + "qemu/9000/clone":
            if self.clone == "denied":
                return {"status": "failed", "reason": "permission_denied", "http_status": 403}
            self.create(form)
            if self.clone in ("lost", "lost_created"):
                if self.clone == "lost":
                    self.guests.pop()
                return {"status": "failed", "reason": "connection_timeout"}
            return {"status": "ok", "data": self.task()}
        if path.startswith(prefix + "qemu/"):
            vmid = int(path[len(prefix) + 5:].split("/")[0])
            if method == "PUT" and path.endswith("/config"):
                if self.applied and self.config_put["status"] == "ok":
                    cfg = self.configs[vmid]
                    cfg.update({"cores": form["cores"], "memory": str(form["memory"]), "ciuser": form["ciuser"],
                                "sshkeys": form["sshkeys"], "ipconfig0": form["ipconfig0"],
                                "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=" + form["net0"].split("bridge=")[1]})
                return self.config_put
            if method == "GET" and path.endswith("/config?current=1"):
                if vmid not in self.configs:
                    return {"status": "failed", "reason": "unexpected_http_status", "http_status": 500}
                cfg = dict(self.configs[vmid])
                if self.locked_reads:
                    self.locked_reads -= 1
                    cfg["lock"] = "clone"
                return {"status": "ok", "data": cfg}
            if method == "GET" and path.endswith("/status/current"):
                return {"status": "ok", "data": {"vmid": vmid, "status": "stopped"}}
        raise AssertionError("unexpected request " + method + " " + path)

    def writes(self):
        return [c for c in self.calls if c[1] in ("POST", "PUT")]


class ProvisionBase(unittest.TestCase):
    def setUp(self):
        sandbox = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(core, "DATA", Path(sandbox)))
        self.api = FakePVE()
        self.configs = self.enterContext(patch.object(prov, "configs", return_value=(READ, PROV)))
        self.enterContext(patch.object(prov.pve, "get", side_effect=self.api.get))
        self.enterContext(patch.object(prov.pve, "_request", side_effect=self.api.request))
        # Deterministic clock: every sleep advances monotonic time.
        self.clock = [0.0]
        self.enterContext(patch.object(prov.time, "sleep", side_effect=lambda s: self.clock.__setitem__(0, self.clock[0] + s)))
        self.enterContext(patch.object(prov.time, "monotonic", side_effect=lambda: self.clock[0]))

    def preflight(self, **kw):
        return prov.preflight(kw.pop("slot", "1"), kw.pop("node", "hv-2"), kw.pop("name", "web-01"),
                              ssh_public_key=kw.pop("ssh_public_key", KEY), **kw)

    def run_approved(self, **kw):
        action = prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY, **kw)
        core.ui_decide(action["id"], core.issue_card(action), "approve")
        self.api.calls.clear()
        self.assertTrue(core.worker_once())
        self.assertFalse(core.worker_once())
        return action, core.job_status(action["id"])


class ProvisionTests(ProvisionBase):
    # --- preflight -----------------------------------------------------------

    def test_ready_uses_documented_defaults_and_unique_choices(self):
        result = self.preflight()
        self.assertEqual(result["status"], "ready", result)
        self.assertEqual(result["questions"], [])
        resolved = result["resolved"]
        self.assertEqual((resolved["vmid"], resolved["template_vmid"], resolved["storage"], resolved["bridge"]),
                         (101, 9000, "local-lvm", "vmbr0"))
        self.assertEqual((resolved["cores"], resolved["memory_mib"], resolved["ciuser"], resolved["ipconfig0"]),
                         (2, 2048, "ubuntu", "ip=dhcp"))
        self.assertFalse(resolved["start_after_create"])
        self.assertTrue(resolved["ssh_key_fingerprint"].startswith("SHA256:"))
        self.assertNotIn(KEY.split()[1], str(resolved))
        self.assertEqual(result["plan"]["template_digest"], DIGEST)
        for field in ("vmid", "template_vmid", "storage", "bridge", "cores", "memory_mib", "ciuser"):
            self.assertIn(field, result["defaults_used"])
        self.assertEqual(self.api.writes(), [])

    def test_only_material_questions_are_asked(self):
        self.api.storages.append({"storage": "ceph", "active": 1, "enabled": 1, "content": "images"})
        result = self.preflight(ssh_public_key=None)
        self.assertEqual(result["status"], "needs_input")
        fields = {q["field"]: q for q in result["questions"]}
        self.assertEqual(set(fields), {"ssh_public_key", "storage"})
        self.assertEqual(fields["storage"]["options"], ["ceph", "local-lvm"])
        self.assertIn("wachtwoorden worden niet ondersteund", fields["ssh_public_key"]["reason"])
        self.assertNotIn("plan", result)
        self.assertEqual(self.preflight(storage="ceph")["status"], "ready")

    def test_multiple_ubuntu_templates_need_choice(self):
        self.api.guests.append({"vmid": 9001, "type": "qemu", "node": "hv-2", "name": "ubuntu-2204", "template": 1})
        result = self.preflight()
        self.assertEqual(result["status"], "needs_input")
        self.assertEqual(result["questions"][0]["field"], "template_vmid")
        self.assertEqual(self.preflight(template_vmid=9000)["status"], "ready")

    def test_rejects_private_keys_passwords_and_malformed_keys(self):
        private = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
        mismatched = "ssh-rsa " + KEY.split()[1]
        for value in (private, "hunter2-password", mismatched, KEY + "\n" + KEY, "ssh-ed25519 !!!"):
            with self.subTest(value=value[:20]):
                result = self.preflight(ssh_public_key=value)
                self.assertEqual(result["status"], "blocked")
                self.assertNotIn(value, repr(result))
        self.assertIsNotNone(prov.ssh_key(public_key(comment=None)))

    def test_blockers_never_overwrite_guests(self):
        cases = {
            "invalid name": dict(name="Web_01"),
            "vmid in use": dict(vmid=100),
            "name in use": dict(name="existing"),
            "template not on node": dict(template_vmid=100),
            "storage unavailable": dict(storage="iso"),
            "cores out of range": dict(cores=64),
            "memory out of range": dict(memory_mib=128),
        }
        for label, kw in cases.items():
            with self.subTest(label):
                result = self.preflight(**kw)
                self.assertEqual(result["status"], "blocked", result)
                self.assertNotIn("plan", result)
        self.assertEqual(self.api.writes(), [])

    def test_cluster_quorum_and_node_state_block(self):
        self.api.quorate = 0
        self.assertIn("quorum", self.preflight()["blockers"][0])
        self.api.quorate = 1
        self.api.nodes = [("hv-4", 1), ("hv-2", 0)]
        self.assertIn("niet online", self.preflight()["blockers"][0])
        self.assertEqual(self.preflight(node="pve9")["status"], "blocked")
        self.assertEqual(self.preflight(node="../hv-2")["blockers"], ["Ongeldig clusterslot, node of route"])

    def test_template_digest_must_be_confirmed(self):
        self.api.configs[9000]["digest"] = "not-a-digest"
        result = self.preflight()
        self.assertEqual(result["status"], "blocked")
        self.assertIn("Templateconfiguratie kon niet worden bevestigd", result["blockers"])

    def test_route_unavailable_without_inventory_or_provisioning(self):
        self.configs.side_effect = prov.RouteUnavailable("inventory_unavailable")
        self.assertEqual(self.preflight()["status"], "route_unavailable")
        self.configs.side_effect = None
        self.configs.return_value = (READ, None)
        result = self.preflight(storage="local-lvm", bridge="vmbr0")
        self.assertEqual(result["status"], "needs_input")
        self.assertEqual(result["route"]["provisioning"], "disabled")
        self.assertTrue(all("eigenaarbeslissing" in q["reason"] for q in result["questions"]))
        with self.assertRaisesRegex(ValueError, "niet gereed"):
            prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY)

    def test_configs_requires_explicit_flag_and_valid_secret_file(self):
        secret = "12345678-1234-1234-1234-123456789abc"
        with patch.object(prov.pve, "config", return_value=READ), \
                patch.object(prov, "read_secret", return_value=secret) as read:
            with patch.dict("os.environ", {"PVE_CLUSTER_1_PROVISION_ENABLED": "false"}):
                self.assertEqual(REAL_CONFIGS("1"), (READ, None))
                read.assert_not_called()
            with patch.dict("os.environ", {"PVE_CLUSTER_1_PROVISION_ENABLED": "true"}):
                read_config, provision = REAL_CONFIGS("1")
                self.assertEqual(provision["token_id"], prov.PROVISION_TOKEN_ID)
                read.assert_called_once_with("file", "", "pve-cluster-1.provision-token")
                read.return_value = "not-a-token"
                self.assertEqual(REAL_CONFIGS("1"), (READ, None))
        with patch.object(prov.pve, "config", return_value=None):
            with self.assertRaises(prov.RouteUnavailable):
                REAL_CONFIGS("1")
        with self.assertRaises(ValueError):
            REAL_CONFIGS("3")

    # --- card and ledger ------------------------------------------------------

    def test_prepare_records_pending_action_with_fingerprint_only_in_card(self):
        action = prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY)
        self.assertEqual(action["action"], "proxmox_vm_create")
        self.assertEqual(action["title"], "Ubuntu-VM aanmaken · web-01 (101)")
        self.assertNotIn(KEY.split()[1], action["script"])
        self.assertIn("SHA256:", action["script"])
        self.assertIn("Niet starten na aanmaken", action["script"])
        self.assertEqual(core.risk_for(action), "wijziging / nieuwe Proxmox-VM aanmaken")
        pending = core.pending_approval(action["id"])
        self.assertEqual(pending["script"], action["script"])
        self.assertEqual(core.risk_for(pending), "wijziging / nieuwe Proxmox-VM aanmaken")
        self.assertEqual(self.api.writes(), [])
        # Without a human decision nothing executes.
        self.assertFalse(core.worker_once())
        self.assertEqual(self.api.writes(), [])

    def test_rejected_card_never_executes(self):
        action = prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY)
        core.ui_decide(action["id"], core.issue_card(action), "reject")
        self.assertFalse(core.worker_once())
        self.assertEqual(self.api.writes(), [])

    # --- execution ------------------------------------------------------------

    def test_happy_path_clones_configures_and_verifies_without_start(self):
        action, job = self.run_approved()
        result = job["result"]
        self.assertEqual(job["state"], "succeeded", result)
        self.assertEqual(result["outcome"], "verified_created_not_started")
        self.assertEqual(result["claims"], {"boot": "not_verified", "cloud_init": "not_verified", "ssh_reachable": "not_verified"})
        writes = self.api.writes()
        self.assertEqual([(w[0], w[1], w[2]) for w in writes], [
            (prov.PROVISION_TOKEN_ID, "POST", "/api2/json/nodes/hv-2/qemu/9000/clone"),
            (prov.PROVISION_TOKEN_ID, "PUT", "/api2/json/nodes/hv-2/qemu/101/config")])
        clone, config = writes[0][3], writes[1][3]
        self.assertEqual(clone, {"newid": 101, "name": "web-01", "storage": "local-lvm", "full": 1,
                                 "description": "homelab-mcp-action:" + action["id"]})
        self.assertEqual(config["sshkeys"], quote(KEY + "\n", safe=""))
        self.assertEqual(config["net0"], "virtio,bridge=vmbr0")
        self.assertFalse(any("/status/start" in c[2] for c in self.api.calls))
        self.assertTrue(all(c[0] == READ["token_id"] for c in self.api.calls
                            if c[1] == "GET" and "/qemu/" in c[2]))
        self.assertTrue(all(result["verification"]["checks"].values()))

    def test_permission_denial_stops_without_retry_or_fallback(self):
        self.api.clone = "denied"
        _, job = self.run_approved()
        self.assertEqual(job["result"]["outcome"], "rejected_by_proxmox")
        self.assertEqual(len(self.api.writes()), 1)

    def test_lost_response_without_vm_is_never_resubmitted(self):
        self.api.clone = "lost"
        _, job = self.run_approved()
        self.assertEqual(job["result"]["outcome"], "submission_unconfirmed")
        self.assertEqual(len(self.api.writes()), 1)
        self.assertEqual(job["state"], "failed_or_unknown")

    def test_lost_response_with_own_marker_is_reconciled_once(self):
        self.api.clone = "lost_created"
        self.api.locked_reads = 3
        _, job = self.run_approved()
        result = job["result"]
        self.assertEqual(result["outcome"], "verified_created_not_started", result)
        self.assertIn("reconciled_by_marker", result["verification"]["stage_evidence"])
        self.assertEqual([w[1] for w in self.api.writes()], ["POST", "PUT"])

    def test_vmid_taken_after_approval_is_not_overwritten(self):
        action = prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY)
        core.ui_decide(action["id"], core.issue_card(action), "approve")
        self.api.guests.append({"vmid": 101, "type": "qemu", "node": "hv-2", "name": "intruder"})
        self.api.configs[101] = {"digest": "d" * 40, "name": "intruder", "description": "someone else"}
        self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(action["id"])["result"]["outcome"], "blocked_vmid_taken")
        self.assertEqual(self.api.writes(), [])

    def test_template_change_after_approval_blocks(self):
        action = prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY)
        core.ui_decide(action["id"], core.issue_card(action), "approve")
        self.api.configs[9000]["digest"] = "e" * 40
        self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(action["id"])["result"]["outcome"], "blocked_scope_changed")
        self.assertEqual(self.api.writes(), [])

    def test_provisioning_disabled_at_execution_blocks(self):
        action = prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY)
        core.ui_decide(action["id"], core.issue_card(action), "approve")
        self.configs.return_value = (READ, None)
        self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(action["id"])["result"]["outcome"], "blocked_route_unavailable")
        self.assertEqual(self.api.writes(), [])

    def test_task_timeout_and_failure_do_not_configure(self):
        for setting, outcome in (("timeout", "task_unconfirmed"), ("failed", "task_failed")):
            with self.subTest(setting):
                self.setUp()
                if setting == "timeout":
                    self.api.task_done = False
                else:
                    self.api.task_exit = "clone failed"
                _, job = self.run_approved()
                self.assertEqual(job["result"]["outcome"], outcome)
                self.assertEqual([w[1] for w in self.api.writes()], ["POST"])

    def test_config_mismatch_is_reported_not_claimed(self):
        self.api.applied = False
        _, job = self.run_approved()
        result = job["result"]
        self.assertEqual(result["outcome"], "created_config_mismatch")
        self.assertIn("sshkeys", result["output"])
        self.assertEqual(job["state"], "failed_or_unknown")
        self.assertEqual([w[1] for w in self.api.writes()], ["POST", "PUT"])

    def test_config_denial_is_not_retried(self):
        self.api.config_put = {"status": "failed", "reason": "permission_denied", "http_status": 403}
        _, job = self.run_approved()
        self.assertEqual(job["result"]["outcome"], "created_config_rejected")
        self.assertEqual([w[1] for w in self.api.writes()], ["POST", "PUT"])

    def test_owned_task_requires_exact_node_type_vmid_and_token(self):
        task = self.api.task()
        self.assertTrue(prov.owned_task(task, "hv-2", prov.PROVISION_TOKEN_ID, ("qmclone",), (9000, 101)))
        for bad in (task.replace(":hv-2:", ":hv-4:"), task.replace("qmclone", "qmstart"),
                    task.replace(":9000:", ":9001:"), task.replace("provision@pve", "power@pve"), task + "x"):
            self.assertFalse(prov.owned_task(bad, "hv-2", prov.PROVISION_TOKEN_ID, ("qmclone",), (9000, 101)))


class FakeRunner:
    """Synthetic qm/pvesh endpoint backed by FakePVE; records every argv."""

    def __init__(self, api, clone_exit=0, create_on_failure=False, set_exit=0):
        self.api, self.clone_exit, self.create_on_failure, self.set_exit = api, clone_exit, create_on_failure, set_exit
        self.calls = []

    def __call__(self, argv, stdin, timeout):
        self.calls.append((list(argv), stdin))
        if argv[:2] == ["pvesh", "get"]:
            data = self.api.storages if argv[2].endswith("/storage") else self.api.bridges
            return {"exit_code": 0, "output": json.dumps(data)}
        if argv[:2] == ["qm", "clone"]:
            form = {"newid": int(argv[3]), "name": argv[argv.index("--name") + 1],
                    "description": argv[argv.index("--description") + 1]}
            if self.clone_exit == 0 or self.create_on_failure:
                self.api.create(form)
            return {"exit_code": self.clone_exit, "output": "Permission denied" if self.clone_exit == 255 else ""}
        if argv[:2] == ["qm", "set"]:
            if self.set_exit == 0:
                cfg = self.api.configs[int(argv[2])]
                cfg.update({"cores": int(argv[argv.index("--cores") + 1]), "memory": argv[argv.index("--memory") + 1],
                            "ciuser": argv[argv.index("--ciuser") + 1], "ipconfig0": argv[argv.index("--ipconfig0") + 1],
                            "sshkeys": quote(stdin, safe=""),
                            "net0": "virtio=AA:BB:CC:DD:EE:FF," + argv[argv.index("--net0") + 1].split(",")[1]})
            return {"exit_code": self.set_exit, "output": ""}
        raise AssertionError("unexpected argv " + repr(argv))

    def writes(self):
        return [a for a, _ in self.calls if a[0] == "qm"]


class SshTransportTests(ProvisionBase):
    """SSH write route is a dummy: tests unlock it only inside the test."""

    def authorize(self, runner):
        self.enterContext(patch.object(transport, "SSH_WRITE_AUTHORIZED", True))
        self.enterContext(patch.dict(core.HOSTS, {"hv-2": "fixture@hv-2.invalid"}))
        self.enterContext(patch.object(transport, "production_ssh_runner", return_value=runner))

    def test_production_has_no_authorized_ssh_route(self):
        self.assertEqual(transport.ssh_route("hv-2"), {"status": "unavailable", "missing": [
            "ssh_host_identity", "network_route", "pinned_host_key", "application_authorization"]})
        self.assertIsNone(transport.production_ssh_runner("hv-2"))
        result = self.preflight(route="ssh", storage="local-lvm", bridge="vmbr0")
        self.assertEqual(result["route"]["write"], "unavailable")
        self.assertIn("application_authorization", result["route"]["missing"])
        self.assertNotEqual(result["status"], "ready")
        with self.assertRaisesRegex(ValueError, "niet gereed"):
            prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY, route="ssh")
        self.assertEqual(self.preflight()["status"], "ready")  # API path intact
        self.assertEqual(self.preflight(route="root")["status"], "blocked")
        self.assertEqual(self.api.writes(), [])

    def test_ssh_route_happy_path_one_claim_key_on_stdin_and_api_postflight(self):
        runner = FakeRunner(self.api)
        self.authorize(runner)
        self.configs.return_value = (READ, None)  # no provisioning token needed or used
        action, job = self.run_approved(route="ssh")
        result = job["result"]
        self.assertEqual(result["outcome"], "verified_created_not_started", result)
        self.assertEqual(result["verification"]["route"], "ssh")
        clone, config = runner.writes()
        self.assertEqual(clone, ["qm", "clone", "9000", "101", "--name", "web-01", "--full", "1", "--storage", "local-lvm",
                                 "--description", "homelab-mcp-action:" + action["id"]])
        self.assertEqual(config[:3], ["qm", "set", "101"])
        self.assertNotIn(KEY.split()[1], " ".join(config))
        self.assertEqual(runner.calls[-1][1], KEY + "\n")
        self.assertEqual(self.api.writes(), [])  # no API write at all
        self.assertTrue(all(c[0] == READ["token_id"] for c in self.api.calls))  # postflight via inventory token
        self.assertIn("vaste qm-opdrachten via SSH", action["script"])

    def test_ssh_uncertain_clone_without_vm_is_not_retried_or_rerouted(self):
        runner = FakeRunner(self.api, clone_exit=255)
        self.authorize(runner)
        _, job = self.run_approved(route="ssh")
        self.assertEqual(job["result"]["outcome"], "submission_unconfirmed")
        self.assertEqual(len(runner.writes()), 1)
        self.assertEqual(self.api.writes(), [])  # provisioning token present, never used as fallback

    def test_ssh_uncertain_clone_with_own_marker_is_reconciled(self):
        runner = FakeRunner(self.api, clone_exit=124, create_on_failure=True)
        self.authorize(runner)
        _, job = self.run_approved(route="ssh")
        self.assertEqual(job["result"]["outcome"], "verified_created_not_started")
        self.assertIn("reconciled_by_marker", job["result"]["verification"]["stage_evidence"])
        self.assertEqual([a[1] for a in runner.writes()], ["clone", "set"])

    def test_ssh_route_revoked_after_approval_blocks_without_fallback(self):
        runner = FakeRunner(self.api)
        self.authorize(runner)
        action = prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY, route="ssh")
        core.ui_decide(action["id"], core.issue_card(action), "approve")
        with patch.object(transport, "SSH_WRITE_AUTHORIZED", False):
            self.assertTrue(core.worker_once())
        result = core.job_status(action["id"])["result"]
        self.assertEqual(result["outcome"], "blocked_route_unavailable")
        self.assertIn("geen andere route", result["output"])
        self.assertEqual(runner.writes(), [])
        self.assertEqual(self.api.writes(), [])

    def test_ssh_foreign_vmid_is_never_overwritten(self):
        runner = FakeRunner(self.api)
        self.authorize(runner)
        action = prov.prepare("1", "hv-2", "web-01", ssh_public_key=KEY, route="ssh")
        core.ui_decide(action["id"], core.issue_card(action), "approve")
        self.api.guests.append({"vmid": 101, "type": "qemu", "node": "hv-2", "name": "intruder"})
        self.api.configs[101] = {"digest": "d" * 40, "name": "intruder", "description": "someone else"}
        self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(action["id"])["result"]["outcome"], "blocked_vmid_taken")
        self.assertEqual(runner.writes(), [])

    def test_ssh_config_failure_is_reported_not_retried(self):
        runner = FakeRunner(self.api, set_exit=1)
        self.authorize(runner)
        _, job = self.run_approved(route="ssh")
        self.assertEqual(job["result"]["outcome"], "created_config_mismatch")
        self.assertEqual([a[1] for a in runner.writes()], ["clone", "set"])

    def test_argv_builders_accept_only_validated_values(self):
        mark = "homelab-mcp-action:" + "A" * 32
        self.assertEqual(transport.clone_argv(9000, 101, "web-01", "local-lvm", mark)[:4], ["qm", "clone", "9000", "101"])
        for bad in ((9000, 101, "web;rm", "local-lvm", mark), (9000, 101, "web-01", "lvm --pool x", mark),
                    (9000, 101, "web-01", "local-lvm", "x; reboot"), (9000, "101", "web-01", "local-lvm", mark), (9000, 50, "web-01", "local-lvm", mark)):
            with self.assertRaises(ValueError):
                transport.clone_argv(*bad)
        with self.assertRaises(ValueError):
            transport.set_argv(101, 2, 2048, "ubuntu", "ip=dhcp", "vmbr0;reboot")
        with self.assertRaises(ValueError):
            transport.set_argv(101, 2, 2048, "root", "ip=dhcp", "vmbr0")
        with self.assertRaises(ValueError):
            transport.list_argv("../hv-2", "storage")


class RequestFormTests(unittest.TestCase):
    def test_form_body_only_for_post_or_put(self):
        import proxmox_ops
        config = {"token_id": "a@pve!b", "secret": "s", "ca_file": None, "tls_name": "pve", "address": "127.0.0.1"}
        with patch.object(proxmox_ops, "FixedTLSConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.getheader.return_value = "identity"
            response.read.return_value = b'{"data":"UPID:x"}'
            self.assertEqual(proxmox_ops._request(config, "POST", "/p", form={"a": "b c", "n": 1}),
                             {"status": "ok", "data": "UPID:x"})
            kwargs = conn.return_value.request.call_args.kwargs
            self.assertEqual(kwargs["body"], b"a=b+c&n=1")
            self.assertEqual(kwargs["headers"]["Content-Type"], "application/x-www-form-urlencoded")
            conn.return_value.request.reset_mock()
            self.assertEqual(proxmox_ops._request(config, "GET", "/p", form={"a": 1})["reason"], "invalid_request")
            conn.return_value.request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
