import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

import homelab_config as hc

BASE = {
    "schema_version": 1,
    "instance": {"id": "lab", "label_prefix": "org.example.homelab"},
    "hosts": {
        "paas-2": {"ssh": "ops@paas-2.example.net", "role": "coolify", "sudo": "password"},
        "node-c": {"ssh": "ops@192.0.2.11", "role": "arcane_docker_vm", "docker_requires_sudo": True},
    },
    "nas": {"nas-01": {"kind": "qnap", "ssh": "admin@192.0.2.50", "label": "Example NAS",
                       "rom_share": "/share/Library", "igir_root": "/share/Library/igir",
                       "read_roots": {"inbox": "/share/Library/incoming"}}},
    "proxmox": {"nodes": [{"name": "hv-4", "address": "192.0.2.21", "cluster": "cluster-a"}],
                "guests": [{"host": "node-c", "node": "hv-4", "kind": "qemu", "vmid": 120}]},
    "coolify": {"control_host": "paas-2", "servers": {"paas-2": "a" * 24}},
    "cup": {"control_host": "paas-2"},
    "arcane": {"manager_host": "node-c", "endpoints": [{"address": "100.64.0.10", "tls_name": "node-c.example.ts.net"}],
               "tls_suffixes": ["example.org"], "agent_hosts": ["node-c"]},
    "topology": {"origins": ["paas-2"]},
    "diagnostics": {"cidrs": ["192.0.2.0/24", "100.64.0.0/10", "127.0.0.1/32"], "dns_suffixes": ["example.org"]},
}


def variant(**changes):
    data = copy.deepcopy(BASE)
    for dotted, value in changes.items():
        node = data
        *parents, leaf = dotted.split("__")
        for key in parents:
            node = node[int(key)] if isinstance(node, list) else node[key]
        if value is KeyError:
            del node[leaf]
        else:
            node[leaf] = value
    return data


class ValidateTests(unittest.TestCase):
    def test_valid_example_normalizes(self):
        c = hc.validate(copy.deepcopy(BASE))
        self.assertEqual(c["hosts"]["paas-2"]["sudo"], "password")
        self.assertEqual(c["hosts"]["node-c"]["sudo"], "nopasswd")
        self.assertTrue(c["hosts"]["node-c"]["docker_requires_sudo"])
        self.assertEqual(c["nas"]["nas-01"]["address"], "192.0.2.50")
        self.assertEqual(c["proxmox"]["ssh_user"], "root")
        self.assertEqual(c["arcane"]["agent_hosts"], ["node-c"])

    def test_empty_configuration_disables_everything(self):
        c = hc.validate({"schema_version": 1})
        self.assertEqual((c["hosts"], c["nas"], c["proxmox"]["nodes"]), ({}, {}, []))
        self.assertIsNone(c["coolify"]["control_host"])
        self.assertIsNone(c["arcane"]["manager_host"])
        self.assertEqual(c["instance"]["label_prefix"], "io.homelab-mcp")

    def test_fails_closed(self):
        bad = {
            "unsupported schema": variant(schema_version=2),
            "schema as text": variant(schema_version="1"),
            "unknown top-level key": variant(extra={}),
            "unknown host key": variant(**{"hosts__paas-2__password": "x"}),
            "ssh without user": variant(**{"hosts__paas-2__ssh": "paas-2.example.net"}),
            "ssh option injection": variant(**{"hosts__paas-2__ssh": "ops@-oProxyCommand=x"}),
            "uppercase host name": variant(hosts={"App": {"ssh": "ops@192.0.2.1"}}),
            "unknown role": variant(**{"hosts__paas-2__role": "root"}),
            "unknown sudo profile": variant(**{"hosts__paas-2__sudo": "always"}),
            "name reused across sections": variant(nas={"paas-2": BASE["nas"]["nas-01"]}),
            "guest on unknown host": variant(proxmox__guests__0__host="ghost"),
            "guest on unknown node": variant(proxmox__guests__0__node="pve-x"),
            "duplicate node address": variant(proxmox__nodes=[BASE["proxmox"]["nodes"][0], {"name": "hv-2", "address": "192.0.2.21", "cluster": "cluster-a"}]),
            "control host not configured": variant(coolify__control_host="ghost"),
            "coolify server not a host": variant(coolify__servers={"ghost": "b" * 24}),
            "duplicate coolify uuid": variant(coolify__servers={"paas-2": "c" * 24, "node-c": "c" * 24}),
            "arcane agent not a host": variant(arcane__agent_hosts=["ghost"]),
            "arcane endpoint not an IP": variant(arcane__endpoints=[{"address": "arcane.example.org"}]),
            "single-label tls suffix": variant(arcane__tls_suffixes=["org"]),
            "public diagnostic range": variant(diagnostics__cidrs=["0.0.0.0/0"]),
            "public diagnostic host": variant(diagnostics__cidrs=["8.8.8.8/32"]),
            "non-strict cidr": variant(diagnostics__cidrs=["192.0.2.1/24"]),
            "relative igir root": variant(**{"nas__nas-01__igir_root": "share/Roms"}),
            "traversal in igir root": variant(**{"nas__nas-01__igir_root": "/share/../etc"}),
            "root as read root": variant(**{"nas__nas-01__read_roots": {"all": "/"}}),
            "shell metacharacter in path": variant(**{"nas__nas-01__rom_share": "/share/$(id)"}),
            "label prefix with spaces": variant(instance__label_prefix="my label"),
            "vmid out of range": variant(proxmox__guests__0__vmid=5),
            "boolean as text": variant(**{"hosts__node-c__docker_requires_sudo": "yes"}),
            "cup container without network": variant(cup={"control_host": "paas-2", "container": "cup"}),
            "cup container option injection": variant(cup={"control_host": "paas-2", "container": "-v", "network": "n"}),
            "cup network with slash": variant(cup={"control_host": "paas-2", "container": "cup", "network": "a/b"}),
        }
        for reason, data in bad.items():
            with self.subTest(reason):
                with self.assertRaises(hc.ConfigError):
                    hc.validate(data)

    def test_cup_identity_is_optional_but_paired(self):
        c = hc.validate(variant(cup={"control_host": "paas-2", "container": "cup", "network": "cup_default"}))
        self.assertEqual((c["cup"]["container"], c["cup"]["network"]), ("cup", "cup_default"))
        c = hc.validate(BASE)
        self.assertEqual((c["cup"]["container"], c["cup"]["network"]), (None, None))

    def test_error_names_the_offending_path(self):
        with self.assertRaisesRegex(hc.ConfigError, r"hosts\.paas-2\.role"):
            hc.validate(variant(**{"hosts__paas-2__role": "root"}))


class LoadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_explicit_json_file(self):
        path = self.dir / "homelab.json"
        path.write_text(json.dumps(BASE))
        config, source = hc.load({"HOMELAB_CONFIG": str(path)})
        self.assertEqual(source, "file")
        self.assertEqual(set(config["hosts"]), {"paas-2", "node-c"})

    def test_legacy_hosts_file_maps_hosts_only(self):
        path = self.dir / "hosts.json"
        path.write_text(json.dumps({"paas-2": "ops@paas-2.example.net"}))
        config, source = hc.load({"HOSTS_FILE": str(path)})
        self.assertEqual(source, "legacy_hosts_file")
        self.assertEqual(config["hosts"]["paas-2"]["ssh"], "ops@paas-2.example.net")
        self.assertEqual(config["nas"], {})

    def test_explicit_file_wins_and_is_never_merged_with_legacy(self):
        cfg = self.dir / "homelab.json"
        cfg.write_text(json.dumps({"schema_version": 1}))
        legacy = self.dir / "hosts.json"
        legacy.write_text(json.dumps({"paas-2": "ops@192.0.2.1"}))
        config, source = hc.load({"HOMELAB_CONFIG": str(cfg), "HOSTS_FILE": str(legacy)})
        self.assertEqual((source, config["hosts"]), ("file", {}))

    def test_invalid_file_raises(self):
        path = self.dir / "homelab.json"
        path.write_text(json.dumps(variant(schema_version=99)))
        with self.assertRaises(hc.ConfigError):
            hc.load({"HOMELAB_CONFIG": str(path)})

    def test_missing_file_raises(self):
        with self.assertRaises(OSError):
            hc.load({"HOMELAB_CONFIG": str(self.dir / "absent.json")})

    def test_summary_has_counts_not_addresses(self):
        text = json.dumps(hc.summary(hc.validate(copy.deepcopy(BASE))))
        for secretish in ("192.0.2", "example", "ops@"):
            self.assertNotIn(secretish, text)

    def test_public_example_is_valid(self):
        try:
            import yaml  # noqa: F401  (stdlib-only CI step skips; the image ships PyYAML)
        except ImportError:
            self.skipTest("PyYAML not installed")
        example = Path(__file__).resolve().parent.parent / "examples" / "homelab.example.yaml"
        hc.validate(hc.read(example))

    def test_repository_fixture_is_valid(self):
        fixture = Path(__file__).with_name("fixtures") / "homelab.json"
        hc.validate(json.loads(fixture.read_text()))


if __name__ == "__main__":
    unittest.main()
