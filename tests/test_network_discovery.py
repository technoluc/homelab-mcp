import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import network_discovery as n
import topology_correlation as t

CIDRS = ["192.0.2.0/24", "198.51.100.0/24"]
MAC_HOST = "02:00:00:00:00:01"
MAC_GUEST = "02:00:00:00:00:02"
MAC_OTHER = "02:00:00:00:00:03"


HOME_GW = [["02:00:00:00:00:99", "eth0"], ["02:00:00:00:00:99", "eth1"]]


def probe_output(neigh=None, ts=None, neigh_state="ok", ts_state="ok", gw=None):
    out = {"neigh_state": neigh_state, "neigh": neigh or [], "ts_state": ts_state, "ts": ts}
    if gw:
        out["gw"] = gw
    return out


def ts(self_row, peers, magic=True):
    return {"magic_dns": magic, "backend": "Running", "self": self_row, "peers": peers}


class ProbeTests(unittest.TestCase):
    """Run the host-side probe against fake `ip` and `tailscale` binaries."""

    def run_probe(self, neigh, status):
        with tempfile.TemporaryDirectory() as d:
            for name, payload in (("ip", neigh), ("tailscale", status)):
                path = os.path.join(d, name)
                with open(path, "w") as f:
                    f.write("#!/bin/sh\ncat <<'EOF'\n" + json.dumps(payload) + "\nEOF\n")
                os.chmod(path, stat.S_IRWXU)
            env = {**os.environ, "PATH": d + os.pathsep + os.environ.get("PATH", "")}
            out = subprocess.run([sys.executable, "-I", "-c", n.PROBE, json.dumps(CIDRS), n.LOCAL_BRIDGE.pattern],
                                 capture_output=True, text=True, env=env, timeout=30, check=True).stdout
        return json.loads(out)

    def test_probe_projects_only_needed_fields(self):
        neigh = [{"dst": "192.0.2.10", "dev": "eth0", "lladdr": "02:00:00:00:00:0A", "state": ["REACHABLE"]},
                 {"dst": "192.0.2.15", "dev": "docker0", "lladdr": MAC_OTHER, "state": ["REACHABLE"]},
                 {"dst": "192.0.2.11", "dev": "eth0", "state": ["FAILED"]},
                 {"dst": "203.0.113.5", "dev": "eth0", "lladdr": MAC_OTHER, "state": ["STALE"]},
                 {"dst": "2001:db8::1", "dev": "eth0", "lladdr": MAC_OTHER, "state": ["STALE"]}]
        status = {"BackendState": "Running", "CurrentTailnet": {"Name": "owner@example.com", "MagicDNSEnabled": True},
                  "User": {"1": {"LoginName": "owner@example.com"}},
                  "Self": {"HostName": "node-a", "DNSName": "node-a.example.ts.net.", "TailscaleIPs": ["100.64.0.1"],
                           "OS": "linux", "UserID": 1, "PublicKey": "nodekey:abc", "Addrs": ["203.0.113.7:41641"]},
                  "Peer": {"nodekey:def": {"HostName": "router", "DNSName": "router.example.ts.net.",
                                           "TailscaleIPs": ["100.64.0.2", "fd7a:115c:a1e0::2"], "OS": "linux",
                                           "Online": True, "PrimaryRoutes": ["198.51.100.0/24"], "UserID": 1}}}
        out = self.run_probe(neigh, status)
        self.assertEqual(out["neigh"], [["192.0.2.10", "02:00:00:00:00:0a", "eth0"]])
        text = json.dumps(out)
        for secret in ("owner@example.com", "nodekey", "203.0.113.7", "LoginName", "UserID"):
            self.assertNotIn(secret, text)
        self.assertEqual(out["ts"]["self"], ["node-a", "node-a.example.ts.net", ["100.64.0.1"], "linux", True, []])
        self.assertEqual(out["ts"]["peers"][0][5], ["198.51.100.0/24"])
        self.assertTrue(out["ts"]["magic_dns"])

    def test_probe_reports_the_default_gateway_mac_per_interface(self):
        neigh = [{"dst": "192.0.2.1", "dev": "eth0", "lladdr": "02:00:00:00:00:AA", "state": ["REACHABLE"]},
                 {"dst": "192.0.2.10", "dev": "eth0", "lladdr": MAC_HOST, "state": ["REACHABLE"]}]
        routes = [{"dst": "default", "gateway": "192.0.2.1", "dev": "eth0"}]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ip"), "w") as f:
                f.write("#!/bin/sh\nif [ \"$2\" = route ]; then cat <<'EOF'\n" + json.dumps(routes) +
                        "\nEOF\nelse cat <<'EOF'\n" + json.dumps(neigh) + "\nEOF\nfi\n")
            os.chmod(os.path.join(d, "ip"), stat.S_IRWXU)
            env = {**os.environ, "PATH": d + os.pathsep + os.environ.get("PATH", "")}
            out = json.loads(subprocess.run([sys.executable, "-I", "-c", n.PROBE, json.dumps(CIDRS), n.LOCAL_BRIDGE.pattern],
                                            capture_output=True, text=True, env=env, timeout=30, check=True).stdout)
        self.assertEqual(out["gw"], [["02:00:00:00:00:aa", "eth0"]])
        self.assertEqual(n.parse(out, CIDRS)["gateways"], [{"mac": "02:00:00:00:00:aa", "dev": "eth0"}])

    def test_probe_without_tailscale(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ip")
            with open(path, "w") as f:
                f.write("#!/bin/sh\necho '[]'\n")
            os.chmod(path, stat.S_IRWXU)
            env = {**os.environ, "PATH": d}
            out = json.loads(subprocess.run([sys.executable, "-I", "-c", n.PROBE, json.dumps(CIDRS), n.LOCAL_BRIDGE.pattern],
                                            capture_output=True, text=True, env=env, timeout=30, check=True).stdout)
        self.assertEqual(out["ts_state"], "absent")
        self.assertIsNone(out["ts"])


class ParseTests(unittest.TestCase):
    def test_server_revalidates_host_output(self):
        raw = probe_output(
            neigh=[["192.0.2.10", "02:00:00:00:00:0a", "eth0"], ["203.0.113.5", MAC_OTHER, "eth0"],
                   ["192.0.2.12", "not-a-mac", "eth0"], ["192.0.2.13", "00:00:00:00:00:00", "eth0"],
                   ["192.0.2.14", MAC_OTHER, "bad dev name!"]],
            ts=ts(["node-a", "node-a.example.ts.net", ["100.64.0.1"], "linux", True, []],
                  [["router", "router.example.ts.net", ["100.64.0.2"], "linux", True,
                    ["198.51.100.0/24", "100.64.0.0/24", "0.0.0.0/0", "::/0", "203.0.113.0/24"]],
                   ["bad", "x", [], "linux", True, []],
                   ["$(id)", "Not_A_DNS..name", ["100.64.0.3"], "a" * 40, "yes", []]]))
        out = n.parse(raw, CIDRS)
        self.assertEqual([x["ip"] for x in out["neigh"]], ["192.0.2.10", "192.0.2.14"])
        self.assertIsNone(out["neigh"][1]["dev"])
        peers = out["tailscale"]["peers"]
        self.assertEqual(len(peers), 2)
        self.assertEqual(peers[0]["subnet_routes"], [{"cidr": "198.51.100.0/24", "authorised": True},
                                                     {"cidr": "100.64.0.0/24", "authorised": False}])
        self.assertEqual((peers[1]["hostname"], peers[1]["dns_name"], peers[1]["os"], peers[1]["online"]),
                         (None, None, None, False))

    def test_container_bridge_neighbours_are_not_lan_devices(self):
        rows = [["192.0.2.10", MAC_OTHER, dev] for dev in ("docker0", "br-0123456789ab", "veth1a2b3c", "docker_gwbridge", "cni0")]
        rows.append(["192.0.2.11", MAC_OTHER, "eth0"])
        rows.append(["192.0.2.12", MAC_OTHER, "br0"])  # a real LAN bridge stays
        out = n.parse(probe_output(neigh=rows), CIDRS)
        self.assertEqual([x["ip"] for x in out["neigh"]], ["192.0.2.11", "192.0.2.12"])

    def test_invalid_projection(self):
        with self.assertRaises(ValueError):
            n.parse([], CIDRS)


class CollectTests(unittest.TestCase):
    def test_switched_off_sends_nothing(self):
        with patch.dict(os.environ, {n.ENV: "off"}), patch.object(n.core, "run") as run:
            self.assertEqual(n.collect({"node-a"})["status"], "not_configured")
        run.assert_not_called()

    def test_unknown_switch_value_fails_closed(self):
        with patch.dict(os.environ, {n.ENV: "maybe"}), patch.object(n.core, "run") as run:
            self.assertEqual(n.collect({"node-a"})["status"], "not_configured")
        run.assert_not_called()

    def test_only_configured_hosts_and_partial(self):
        hosts = sorted(n.core.HOSTS)[:2]
        self.assertEqual(len(hosts), 2)
        ok = {"exit_code": 0, "output": json.dumps(probe_output()), "truncated": False}
        calls = []

        def run(host, args, **kw):
            calls.append((host, args[:3]))
            if host == hosts[1]:
                return {"exit_code": 255, "output": "", "truncated": False}
            return ok
        with patch.dict(os.environ, {n.ENV: ""}), patch.object(n.diagnostics, "policy", return_value=(CIDRS, [])), \
                patch.object(n.core, "run", side_effect=run):
            out = n.collect(set(hosts) | {"not-configured.example"})
        self.assertEqual(out["status"], "partial")
        self.assertEqual(sorted(h for h, _ in calls), hosts)
        self.assertTrue(all(a == ["python3", "-I", "-c"] for _, a in calls))
        self.assertEqual(out["reads"][hosts[1]], {"error": "read_unavailable"})


class MergeTests(unittest.TestCase):
    def reads(self, magic=True):
        a = n.parse(probe_output(
            neigh=[["192.0.2.10", MAC_HOST, "eth0"], ["192.0.2.20", MAC_GUEST, "eth0"],
                   ["192.0.2.30", MAC_OTHER, "eth0"], ["192.0.2.40", "02:00:00:00:00:04", "eth0"]],
            ts=ts(["node-a", "node-a.example.ts.net", ["100.64.0.1"], "linux", True, []],
                  [["router", "router.example.ts.net", ["100.64.0.2"], "linux", False, ["198.51.100.0/24"]],
                   ["phone", "phone.example.ts.net", ["100.64.0.3"], "ios", True, []],
                   ["guest", "guest.example.ts.net", ["100.64.0.4"], "linux", True, []]], magic), gw=HOME_GW), CIDRS)
        b = n.parse(probe_output(neigh=[["192.0.2.30", MAC_OTHER, "eth1"], ["192.0.2.40", "02:00:00:00:00:05", "eth0"]],
                                 ts=ts(["router", "router.example.ts.net", ["100.64.0.2"], "linux", True,
                                        ["198.51.100.0/24"]], [], magic), gw=HOME_GW), CIDRS)
        return {"status": "ok", "reads": {"node-a": a, "node-b": b}}

    def test_management_states_and_edges(self):
        hosts = {"node-a": {"addresses": ["192.0.2.10", "100.64.0.1"], "macs": [MAC_HOST]},
                 "node-b": {"addresses": ["192.0.2.50"], "macs": []}}
        guests = {MAC_GUEST: ("pve:1:120", "app-vm", "discovered")}
        nodes, edges, summary = n.merge(self.reads(), hosts, guests, {"100.64.0.4": "guest-alias"})
        by = {x["id"]: x for x in nodes}
        self.assertEqual(by["tailscale:100.64.0.1"]["management"], "configured")
        # The router's own status names it: self report wins, online merges across observers.
        self.assertEqual((by["tailscale:100.64.0.2"]["host"], by["tailscale:100.64.0.2"]["online"]), ("node-b", True))
        self.assertEqual(by["tailscale:100.64.0.3"]["management"], "discovered")
        self.assertEqual(by["tailscale:100.64.0.3"]["address"], "phone.example.ts.net")
        self.assertEqual(by["tailscale:100.64.0.4"]["onboarded_alias"], "guest-alias")
        self.assertEqual(by["lan:192.0.2.10"]["management"], "configured")
        self.assertEqual((by["lan:192.0.2.20"]["guest"], by["lan:192.0.2.20"]["name"]), ("pve:1:120", "app-vm"))
        self.assertEqual(by["lan:192.0.2.30"]["seen_from"], ["node-a", "node-b"])
        self.assertEqual(by["lan:192.0.2.30"]["management"], "discovered")
        self.assertEqual(by["subnet:198.51.100.0/24"]["authorised"], True)
        kinds = {(e["from"], e["kind"], e["confidence"]) for e in edges}
        self.assertIn(("tailscale:100.64.0.2", "tailscale_identity", "self_report"), kinds)
        self.assertIn(("tailscale:100.64.0.1", "tailscale_identity", "self_report"), kinds)
        self.assertIn(("lan:192.0.2.20", "lan_guest_identity", "mac_match"), kinds)
        self.assertIn(("tailscale:100.64.0.2", "subnet_route", "api_reported"), kinds)
        self.assertEqual(summary["address_mac_conflicts"], 1)
        self.assertEqual((summary["tailscale_peers"], summary["lan_neighbours"], summary["subnet_routes"]), (4, 4, 1))
        self.assertEqual(summary["management"], {"configured": 3, "onboarded": 1, "discovered": 4})
        # Discovery never grants anything: no field names a user, key, credential or scope.
        text = json.dumps(nodes)
        for word in ("user", "key", "credential", "sudo", "scope"):
            self.assertNotIn(word, text)

    def test_same_subnet_on_another_network_is_a_separate_segment(self):
        # Live finding B (2026-12-19): a cloud VCN uses the same CIDR as the home LAN; its gateway and hosts
        # must not merge with home neighbours, collide with them or borrow a home host's identity.
        home_gw, cloud_gw = "02:00:00:00:01:01", "02:00:00:00:02:01"
        def read(gw, neigh):
            return n.parse({**probe_output(neigh=neigh), "gw": [[gw, "eth0"]]}, CIDRS)
        reads = {"status": "ok", "reads": {
            "node-a": read(home_gw, [["192.0.2.1", home_gw, "eth0"], ["192.0.2.10", MAC_HOST, "eth0"]]),
            "node-b": read(home_gw, [["192.0.2.1", home_gw, "eth0"], ["192.0.2.20", MAC_GUEST, "eth0"]]),
            "cloud-1": read(cloud_gw, [["192.0.2.1", cloud_gw, "eth0"], ["192.0.2.10", MAC_OTHER, "eth0"]]),
            "legacy": n.parse(probe_output(neigh=[["192.0.2.20", MAC_GUEST, "eth0"], ["192.0.2.10", MAC_OTHER, "eth0"]]), CIDRS)}}
        hosts = {"node-a": {"addresses": ["192.0.2.10"], "macs": [MAC_HOST]}, "cloud-1": {"addresses": ["192.0.2.50"], "macs": []}}
        nodes, _, summary = n.merge(reads, hosts, {}, {})
        by = {x["id"]: x for x in nodes}
        self.assertEqual(summary["address_mac_conflicts"], 0)
        self.assertEqual(by["lan:192.0.2.1"]["mac"], home_gw)
        self.assertEqual((by["lan:segment-2:192.0.2.1"]["mac"], by["lan:segment-2:192.0.2.1"]["segment"]), (cloud_gw, "segment-2"))
        self.assertEqual(by["lan:192.0.2.10"]["host"], "node-a")
        self.assertIsNone(by["lan:segment-2:192.0.2.10"]["host"])  # same address in the VCN is someone else
        # Review 2026-12-20: no gateway data is a provisional segment, kept visible but never merged or linked by address.
        self.assertEqual(by["lan:192.0.2.20"]["seen_from"], ["node-b"])
        legacy = by["lan:unverified-3:192.0.2.10"]
        self.assertEqual((legacy["host"], legacy["segment_proven"], legacy["seen_from"]), (None, False, ["legacy"]))
        self.assertTrue(by["lan:192.0.2.10"]["segment_proven"])
        self.assertEqual(by["lan:unverified-3:192.0.2.20"]["mac"], MAC_GUEST)
        self.assertEqual([(s["id"], s["observers"], s["basis"]) for s in summary["segments"]],
                         [("lan", ["node-a", "node-b"], "default_gateway_mac"), ("segment-2", ["cloud-1"], "default_gateway_mac"),
                          ("unverified-3", ["legacy"], "unknown_gateway_provisional")])

    def test_nas_is_configured_not_onboarded(self):
        # 0.16.2 live regression: the configured NAS (not in core.HOSTS) was counted as onboarded.
        hosts = {"qnap": {"addresses": ["192.0.2.30"], "macs": []}}
        nodes, _, summary = n.merge(self.reads(), hosts, {}, {})
        by = {x["id"]: x for x in nodes}
        self.assertEqual((by["lan:192.0.2.30"]["management"], by["lan:192.0.2.30"]["onboarded_alias"]), ("configured", None))
        self.assertEqual(summary["management"]["onboarded"], 0)

    def test_ip_address_without_magic_dns(self):
        nodes, _, summary = n.merge(self.reads(magic=False), {}, {}, {})
        by = {x["id"]: x for x in nodes}
        self.assertFalse(summary["magic_dns"])
        self.assertEqual(by["tailscale:100.64.0.3"]["address"], "100.64.0.3")
        self.assertEqual(by["tailscale:100.64.0.3"]["dns_name"], "phone.example.ts.net")


class TopologyIntegrationTests(unittest.TestCase):
    def test_network_overlay_is_additive(self):
        snap = {"hosts": [{"host": "node-d", "docker_status": "ok", "addresses": ["192.0.2.10"], "macs": [MAC_HOST]}],
                "containers": []}
        pve = {"status": "ok", "clusters": [{"cluster_slot": "1", "cluster": {"name": "c", "quorate": True,
                "nodes": [{"name": "hv-2", "online": True}]},
                "guests": [{"id": "pve:1:120", "name": "app-vm", "vmid": 120, "type": "qemu", "state": "running",
                            "node": "hv-2", "template": False, "host_candidate": None, "macs": [MAC_GUEST]}]}]}
        net = {"status": "ok", "reads": {"node-d": n.parse(probe_output(neigh=[["192.0.2.20", MAC_GUEST, "eth0"]]), CIDRS)}}
        base = t.build(snap, pve, {"status": "not_configured"})
        x = t.build(snap, pve, {"status": "not_configured"}, network=net)
        self.assertEqual(base["status"], x["status"])
        self.assertEqual(base["discovery"], x["discovery"])
        self.assertNotIn("network", base)
        self.assertEqual(x["network"]["lan_neighbours"], 1)
        lan = [y for y in x["nodes"] if y["kind"] == "lan_neighbour"][0]
        self.assertEqual((lan["guest"], lan["management"]), ("pve:1:120", "discovered"))
        off = t.build(snap, pve, {"status": "not_configured"}, network={"status": "not_configured", "reads": {}})
        self.assertNotIn("network", off)

    def test_network_hosts_need_a_working_read(self):
        snap = {"hosts": [{"host": "a", "mount_status": "ok"}, {"host": "b", "mount_status": "unknown"},
                          {"host": "nas", "mount_status": "not_applicable"}]}
        self.assertEqual(t.network_hosts(snap), {"a"})


if __name__ == "__main__":
    unittest.main()
