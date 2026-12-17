import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import arcane_ops
import inventory_secrets
import proxmox_ops


class InventorySecretsTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.directory = Path(temp)
        self.enterContext(patch.object(inventory_secrets, "SECRET_DIRECTORY", self.directory))

    def write(self, name, value, mode=0o400):
        path = self.directory / name
        path.write_bytes(value)
        path.chmod(mode)
        return path

    def test_both_adapters_read_only_their_fixed_files(self):
        first = "1aaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        second = "2aaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        arcane = "arc_" + "a" * 32
        self.write("pve-cluster-1.token", (first + "\n").encode())
        self.write("pve-cluster-2.token", second.encode())
        self.write("arcane.key", arcane.encode())
        env = {}
        for slot, node in (("1", "hv-4"), ("2", "hv-1")):
            prefix = f"PVE_CLUSTER_{slot}_"
            env.update({prefix + name: value for name, value in {
                "TRANSPORT": "api", "ENABLED": "true", "NODE": node, "EXPECTED_NAME": "lab",
                "TLS_NAME": f"{node}.example.test", "TOKEN_ID": "homelab@pve!inventory",
                "SECRET_SOURCE": "file",
            }.items()})
        env.update(ARCANE_INVENTORY_ENABLED="true", ARCANE_INVENTORY_SECRET_SOURCE="file",
                   ARCANE_INVENTORY_ADDRESS="100.80.0.31",
                   ARCANE_INVENTORY_TLS_NAME="node-d.example.ts.net")
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(proxmox_ops.config("1")["secret"], first)
            self.assertEqual(proxmox_ops.config("2")["secret"], second)
            self.assertEqual(arcane_ops.config()["key"], arcane)

    def test_disabled_adapters_do_not_open_files(self):
        with patch.dict(os.environ, {"ARCANE_INVENTORY_SECRET_SOURCE": "file",
                                     "PVE_CLUSTER_1_SECRET_SOURCE": "file"}, clear=True), \
                patch.object(inventory_secrets.os, "open") as open_file:
            self.assertIsNone(arcane_ops.config())
            self.assertIsNone(proxmox_ops.config("1"))
        open_file.assert_not_called()

    def test_file_mode_does_not_fall_back_to_environment(self):
        with patch.dict(os.environ, {"CONF_TEST": "valid-env-value"}):
            with self.assertRaises(ValueError):
                inventory_secrets.read_secret("file", "CONF_TEST", "arcane.key")

    def test_unsafe_files_fail_closed(self):
        test_names = ("readable", "symlink", "hardlink", "fifo", "oversize", "empty")
        self.write("readable", b"fixture", mode=0o440)
        (self.directory / "symlink").symlink_to("readable")
        private = self.write("private", b"fixture")
        os.link(private, self.directory / "hardlink")
        os.mkfifo(self.directory / "fifo", 0o400)
        self.write("oversize", b"x" * (inventory_secrets.MAX_SECRET_BYTES + 1))
        self.write("empty", b"")
        for name in test_names:
            with self.subTest(name=name), self.assertRaises(ValueError):
                inventory_secrets.read_secret("file", "CONF_TEST", name)

    def test_writable_directory_is_rejected(self):
        self.write("arcane.key", b"fixture")
        self.directory.chmod(0o770)
        with self.assertRaises(ValueError):
            inventory_secrets.read_secret("file", "CONF_TEST", "arcane.key")
