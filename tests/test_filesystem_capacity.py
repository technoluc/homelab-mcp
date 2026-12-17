"""Inert fixtures for the typed mount capacity read. No SSH is performed."""
import unittest
from unittest.mock import patch

import readonly_ops

GNU = """Filesystem     1K-blocks     Used Available Use% Mounted on
udev             4007532        0   4007532   0% /dev
/dev/sda1      102687672 41234567  56211212  43% /
/dev/sdb1      515928320 92233720 397463624  19% /data
qnap:/share/backup/very-long-export-name-for-wrapping
               976762584 488381292 488381292  50% /mnt/backup
tmpfs             819200     1200    818000   1% /run/user/1000
df: /mnt/private: Permission denied
df: /mnt/media: Stale file handle
"""
EXPECTED_ARGV = ["sh", "-c", "df -k", "readonly"]


def fake(output, exit_code=0, truncated=False):
    return patch.object(readonly_ops.core, "run", return_value={"exit_code": exit_code, "output": output, "truncated": truncated})


class CapacityTests(unittest.TestCase):
    def test_exact_mount_returns_only_capacity_metadata_from_existing_read(self):
        with fake(GNU, exit_code=1) as run:
            result = readonly_ops.filesystem_capacity("node-a", "/data")
        run.assert_called_once()
        self.assertEqual(run.call_args.args, ("node-a", EXPECTED_ARGV))
        # Identical remote command to node_diagnostic(host, "storage"); the selector is not sent.
        with fake(GNU) as run:
            readonly_ops.diagnostic("node-a", "storage")
        self.assertEqual(run.call_args.args[1], EXPECTED_ARGV)
        self.assertEqual(result["status"], "partial_other_mounts_failed")
        self.assertEqual((result["size_bytes"], result["used_bytes"], result["available_bytes"], result["use_percent"]),
                         (515928320 * 1024, 92233720 * 1024, 397463624 * 1024, 19))
        self.assertEqual(set(result), {"host", "mount", "observed_at", "source", "duration_ms", "status",
                                       "size_bytes", "used_bytes", "available_bytes", "use_percent"})
        self.assertNotIn("/dev/sdb1", repr(result))
        self.assertNotIn("output", result)

    def test_root_wrapped_and_clean_runs(self):
        with fake(GNU.split("df: ")[0]):
            self.assertEqual(readonly_ops.filesystem_capacity("node-a", "/")["status"], "ok")
            backup = readonly_ops.filesystem_capacity("node-a", "/mnt/backup")
        self.assertEqual(backup["available_bytes"], 488381292 * 1024)
        self.assertNotIn("qnap:/share", repr(backup))

    def test_rejected_scope_never_reaches_the_host(self):
        for bad in ("data", "/data/", "/data/../etc", "/./data", "//data", "/data; rm -rf /", "/data;id", "/data\n", "$(id)", "/da\\ta", "/" + "a" * 1100, None, 5):
            with self.subTest(bad=bad), fake(GNU) as run:
                if bad == "/data;id":
                    # Shell text that looks like a path is only a selector: never sent, never matched.
                    result = readonly_ops.filesystem_capacity("node-a", bad)
                    self.assertEqual(result["status"], "not_reported")
                    self.assertEqual(run.call_args.args[1], EXPECTED_ARGV)
                    continue
                with self.assertRaises(ValueError):
                    readonly_ops.filesystem_capacity("node-a", bad)
                run.assert_not_called()
        with fake(GNU) as run, self.assertRaises(ValueError):
            readonly_ops.filesystem_capacity("unknown-host", "/data")
        run.assert_not_called()

    def test_no_prefix_or_path_resolution(self):
        with fake(GNU):
            result = readonly_ops.filesystem_capacity("node-a", "/data/projects")
        self.assertEqual(result["status"], "not_reported")
        self.assertNotIn("size_bytes", result)
        self.assertIn("/data", result["reported_mounts"])

    def test_access_denied_and_stale_are_explicit_without_numbers(self):
        with fake(GNU, exit_code=1):
            denied = readonly_ops.filesystem_capacity("node-a", "/mnt/private")
            stale = readonly_ops.filesystem_capacity("node-a", "/mnt/media")
        self.assertEqual(denied["status"], "access_denied")
        self.assertIn("geen sudo-fallback", denied["message"])
        self.assertEqual(stale["status"], "stale")
        for result in (denied, stale):
            self.assertFalse(set(readonly_ops.CAPACITY_FIELDS) & set(result))

    def test_missing_measurement_on_timeout_or_empty_output(self):
        for output, code in (("", 124), ("ssh: connect to host: timed out", 255), ("Filesystem 1K-blocks Used Available Use% Mounted on\n", 0)):
            with self.subTest(code=code), fake(output, exit_code=code):
                result = readonly_ops.filesystem_capacity("node-a", "/data")
            self.assertEqual(result["status"], "measurement_unavailable")
            self.assertFalse(set(readonly_ops.CAPACITY_FIELDS) & set(result))

    def test_qnap_busybox_layout(self):
        busybox = "Filesystem           1K-blocks      Used Available Use% Mounted on\n/dev/md9                493855    143008    350847  29% /mnt/HDA_ROOT\n/dev/mapper/cachedev1 7752859328 5000000000 2752859328  64% /share/CACHEDEV1_DATA\n"
        with fake(busybox):
            result = readonly_ops.filesystem_capacity("qnap", "/share/CACHEDEV1_DATA")
        self.assertEqual(result["use_percent"], 64)
        self.assertEqual(result["status"], "ok")


if __name__ == "__main__":
    unittest.main()
