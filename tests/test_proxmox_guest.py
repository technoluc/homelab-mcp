"""A1 (v0.14 candidate): read-only QEMU guest agent info on fixed endpoints only.

Synthetic data only (fixture cluster, RFC 5737 addresses, example MACs).
"""
import json
import unittest
from unittest.mock import patch

import proxmox_ops as p
import proxmox_guest as g

import tempfile
from pathlib import Path as _Path
from unittest.mock import patch as _patch

import core

_LEDGER = []


def setUpModule():
    # Claims and identity bindings live in the ledger: a private temporary one, never /data.
    tmp = tempfile.TemporaryDirectory()
    _LEDGER.extend([tmp, _patch.object(core, "DATA", _Path(tmp.name))])
    _LEDGER[1].start()


def tearDownModule():
    _LEDGER[1].stop()
    _LEDGER[0].cleanup()
    _LEDGER.clear()
from test_proxmox_ops import CFG, ROWS, GUEST

LXC = {"type": "lxc", "vmid": 307, "name": "node-d", "node": "hv-4", "status": "running", "template": 0}
OS = {"result": {"id": "ubuntu", "name": "Ubuntu", "pretty-name": "Ubuntu 24.04 LTS", "version-id": "24.04",
                 "kernel-release": "6.8.0-1-generic", "machine": "x86_64", "secret": "omit"}}
NET = {"result": [
    {"name": "lo", "hardware-address": "00:00:00:00:00:00", "ip-addresses": [{"ip-address": "127.0.0.1", "prefix": 8, "ip-address-type": "ipv4"}]},
    {"name": "eth0", "hardware-address": "52:54:00:12:34:56", "statistics": {"rx-bytes": 1},
     "ip-addresses": [{"ip-address": "192.0.2.10", "prefix": 24, "ip-address-type": "ipv4"},
                      {"ip-address": "2001:db8::10", "prefix": 64, "ip-address-type": "ipv6"}]}]}
FS = {"result": [{"name": "sda1", "mountpoint": "/", "type": "ext4", "used-bytes": 10, "total-bytes": 100,
                  "disk": [{"serial": "SERIAL-OMIT", "bus-type": "scsi"}]}]}


def responder(config="agent: 1", agent=None, guests=(GUEST,)):
    agent = agent or {}
    def request(c, method, path, form=None):
        assert method == "GET" and form is None, (method, path)
        if path == p.PATHS[0]: return {"status": "ok", "data": ROWS}
        if path == p.PATHS[1]: return {"status": "ok", "data": list(guests)}
        if path.endswith("/config"):
            key, _, value = config.partition(": ")
            return {"status": "ok", "data": {key: value} if config else {}}
        endpoint = path.rsplit("/agent/", 1)[1]
        return agent.get(endpoint, {"status": "failed", "reason": "agent_not_running"})
    return request


class AllowlistTests(unittest.TestCase):
    def test_only_fixed_agent_reads_reach_pvesh(self):
        for endpoint in g.ENDPOINTS.values():
            args = p.pvesh_args("GET", "/api2/json/nodes/hv-2/qemu/118/agent/" + endpoint)
            self.assertEqual(args[:3], ["pvesh", "get", "/nodes/hv-2/qemu/118/agent/" + endpoint])
        for endpoint in ("file-read", "file-read?file=/etc/shadow", "exec", "exec-status", "exec-status?pid=1&x=2", "get-users",
                         "file-write", "set-user-password", "fsfreeze-freeze", "shutdown", "suspend-disk",
                         "network-get-interfaces/../exec", "info?x=1"):
            for method in ("GET", "POST"):
                with self.subTest(endpoint=endpoint, method=method), self.assertRaises(ValueError):
                    p.pvesh_args(method, "/api2/json/nodes/hv-2/qemu/118/agent/" + endpoint)
        # A2 allows only the status poll of a profile started through qga_exec_args, never via info.
        self.assertNotIn("exec-status", g.ENDPOINTS.values())
        with self.assertRaises(ValueError):  # no LXC agent, no path tricks
            p.pvesh_args("GET", "/api2/json/nodes/hv-2/lxc/307/agent/info")

    def test_catalog_has_no_file_or_exec_capability(self):
        self.assertFalse({"file-read", "exec", "exec-status", "get-users"} & set(g.ENDPOINTS.values()))


class GuestInfoTests(unittest.TestCase):
    def run_info(self, request, vmid=118, sections=None):
        with patch.dict(p.os.environ, {**CFG, "HOMELAB_QGA_INFO": "on"}, clear=True), patch.object(p, "_request", side_effect=request) as req:
            return g.guest_info("1", vmid, sections), req

    def test_off_by_default_and_deny_tag_is_respected(self):
        for value in (None, "", "off", "yes"):
            env = {**CFG, **({} if value is None else {"HOMELAB_QGA_INFO": value})}
            with self.subTest(value=value), patch.dict(p.os.environ, env, clear=True), \
                 patch.object(p, "_request", side_effect=AssertionError("no Proxmox contact")) as req:
                result = g.guest_info("1", 118)
            self.assertEqual(result["status"], "policy_disabled")
            req.assert_not_called()
        agent = {"get-osinfo": {"status": "ok", "data": OS}}
        result, req = self.run_info(responder(agent=agent, guests=({**GUEST, "tags": "web;mcp-qga-deny"},)))
        self.assertEqual(result["status"], "target_not_authorized")
        self.assertFalse(any("/agent/" in str(c) for c in req.call_args_list))

    def test_projects_bounded_untrusted_info_with_provenance(self):
        agent = {"get-osinfo": {"status": "ok", "data": OS}, "network-get-interfaces": {"status": "ok", "data": NET},
                 "get-fsinfo": {"status": "ok", "data": FS}, "get-host-name": {"status": "ok", "data": {"result": {"host-name": "node-c"}}},
                 "info": {"status": "ok", "data": {"result": {"version": "8.2.2", "supported_commands": [{"name": "guest-ping", "enabled": True}]}}}}
        result, req = self.run_info(responder(agent=agent))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["resource_id"], "pve:1:118")
        self.assertEqual(result["node"], "hv-2")
        self.assertEqual(result["trust"], "guest_reported_untrusted")
        self.assertEqual(result["sections"]["os"]["data"]["pretty_name"], "Ubuntu 24.04 LTS")
        ifaces = result["sections"]["network"]["data"]["interfaces"]
        self.assertEqual([i["name"] for i in ifaces], ["eth0"])  # loopback omitted
        self.assertEqual(ifaces[0]["mac"], "52:54:00:12:34:56")
        self.assertEqual(ifaces[0]["addresses"][0], {"address": "192.0.2.10", "prefix": 24, "family": "ipv4"})
        self.assertEqual(result["sections"]["filesystems"]["data"]["filesystems"][0],
                         {"mountpoint": "/", "type": "ext4", "used_bytes": 10, "total_bytes": 100})
        raw = json.dumps(result)
        for leaked in ("SERIAL-OMIT", "secret", "statistics", "supported_commands", "omit"):
            self.assertNotIn(leaked, raw)
        paths = [c.args[2] for c in req.call_args_list]
        self.assertTrue(all("/agent/" not in x or x.split("/agent/")[1] in g.ENDPOINTS.values() for x in paths))

    def test_node_comes_from_proxmox_not_the_caller(self):
        import inspect
        self.assertEqual(list(inspect.signature(g.guest_info).parameters), ["cluster_slot", "vmid", "sections"])
        _, req = self.run_info(responder(agent={"get-osinfo": {"status": "ok", "data": OS}}), sections=["os"])
        self.assertIn("/api2/json/nodes/hv-2/qemu/118/agent/get-osinfo", [c.args[2] for c in req.call_args_list])

    def test_status_ladder(self):
        cases = (
            (dict(guests=()), 118, "unknown_guest"),
            (dict(guests=(LXC,)), 307, "not_applicable"),
            (dict(guests=({**GUEST, "template": 1},)), 118, "not_applicable"),
            (dict(guests=({**GUEST, "status": "stopped"},)), 118, "guest_not_running"),
            (dict(config="agent: 0"), 118, "agent_not_enabled"),
            (dict(config="agent: enabled=0,fstrim_cloned_disks=1"), 118, "agent_not_enabled"),
            (dict(config=""), 118, "agent_not_enabled"),
            (dict(), 118, "agent_not_responding"),
        )
        for kwargs, vmid, status in cases:
            with self.subTest(status=status, kwargs=kwargs):
                result, _ = self.run_info(responder(**kwargs), vmid=vmid, sections=["os"])
                self.assertEqual(result["status"], status)
                self.assertNotIn("sections", result) if status != "agent_not_responding" else None

    def test_agent_enabled_forms(self):
        for config in ("agent: 1", "agent: enabled=1", "agent: 1,fstrim_cloned_disks=1", "agent: enabled=1,type=virtio"):
            with self.subTest(config=config):
                result, _ = self.run_info(responder(config=config, agent={"get-osinfo": {"status": "ok", "data": OS}}), sections=["os"])
                self.assertEqual(result["status"], "ok")

    def test_partial_when_one_section_fails(self):
        agent = {"get-osinfo": {"status": "ok", "data": OS}}
        result, _ = self.run_info(responder(agent=agent), sections=["os", "network"])
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["sections"]["network"]["status"], "agent_not_responding")

    def test_cluster_identity_and_configuration_fail_closed(self):
        with patch.dict(p.os.environ, {"HOMELAB_QGA_INFO": "on"}, clear=True):
            self.assertEqual(g.guest_info("1", 118)["status"], "not_configured")
        bad = lambda c, m, path, form=None: {"status": "ok", "data": [{"type": "cluster", "name": "other"}]}
        result, _ = self.run_info(bad)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "cluster_identity_mismatch")

    def test_arguments_are_validated(self):
        for vmid in (0, 99, -1, 10**10, True, "118"):
            with self.subTest(vmid=vmid), self.assertRaises(ValueError):
                g.guest_info("1", vmid)
        for sections in (["exec"], ["file-read"], "os", [], ["os"] * 9):
            with self.subTest(sections=sections), self.assertRaises(ValueError):
                g.guest_info("1", 118, sections)
        with self.assertRaises(ValueError):
            g.guest_info("3", 118)

    def test_untrusted_strings_are_bounded(self):
        evil = {"result": {"pretty-name": "x" * 5000 + "\x1b[31m", "id": "ubuntu"}}
        result, _ = self.run_info(responder(agent={"get-osinfo": {"status": "ok", "data": evil}}), sections=["os"])
        name = result["sections"]["os"]["data"]["pretty_name"]
        self.assertLessEqual(len(name), 128)
        self.assertNotIn("\x1b", name)


if __name__ == "__main__":
    unittest.main()
