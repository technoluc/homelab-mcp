import json
import os
import re
import subprocess
import tempfile
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import app_routines as ar

APP = "bpopyeela1yfxj7ms83rxoze"
HOST = "paas-1"


class QueueTests(unittest.TestCase):
    def setUp(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(core, "DATA", Path(d)))
        self.enterContext(patch.object(core, "HOSTS", {HOST: "u@x"}))
        self.enterContext(patch.object(ar, "resolve", return_value=(HOST, "example-app:staging", "application")))

    def finish(self, rid, proof, code=0):
        with patch.object(core, "run", return_value={"exit_code": code, "output": json.dumps(proof)}) as run:
            self.assertTrue(core.worker_once())
        return run, core.job_status(rid)

    def test_backup_runs_without_card_and_is_queued_directly(self):
        job = ar.request_backup(APP)
        self.assertEqual((job["state"], job["approval"]), ("queued", "none_required"))
        self.assertEqual(core.status(job["id"])["state"], "queued")
        proof = {"ok": True, "mode": "backup", "directory": "/var/backups/homelab-mcp/" + APP + "/x", "measurement": [],
                 "items": [{"file": "a.tar.gz", "kind": "mount_archive", "bytes": 3, "sha256": "f" * 64, "consistency": "live_not_quiesced"}]}
        run, status = self.finish(job["id"], proof)
        self.assertEqual(status["result"]["outcome"], "backup_verified_written")
        self.assertTrue(run.call_args.kwargs["elevate"])
        self.assertEqual(run.call_args.args[1][:2], ["python3", "-c"])
        payload = json.loads(run.call_args.args[1][3])
        self.assertEqual(payload["root"], ar.DEFAULT_ROOT)
        self.assertEqual(core.risk_for({"action": "app_routine"}), "routine / additive backup or read-only check (no card)")
        verify = ar.request_verify(job["id"])
        vproof = {"ok": True, "results": [{"file": "a.tar.gz", "present": True, "bytes_match": True, "sha256_match": True, "gzip_ok": True,
                                           "restore_files_match": True}], "restore_scratch_removed": True}
        run, status = self.finish(verify["id"], vproof)
        self.assertEqual(json.loads(run.call_args.args[1][3])["items"][0]["file"], "a.tar.gz")
        self.assertEqual(status["result"]["outcome"], "backup_verified")

    def test_baseline_and_retention_compare(self):
        m1 = [{"container": "example-" + APP + "-20261216T154726", "mounts": [{"name": "data", "files": 4, "sqlite": {"app.db": {"users": 5, "orders": 2}}}]}]
        m2 = [{"container": "example-" + APP + "-20261217T101010", "mounts": [{"name": "data", "files": 5, "sqlite": {"app.db": {"users": 6, "orders": 2}}}]}]
        base = ar.request_baseline(APP, "voor deploy")
        self.finish(base["id"], {"ok": True, "measurement": m1})
        after = ar.request_compare(base["id"])
        self.assertEqual((after["mode"], after["compared_with"]), ("compare", base["id"]))
        _, status = self.finish(after["id"], {"ok": True, "measurement": m2})
        self.assertEqual(status["result"]["outcome"], "retention_retained")
        self.assertEqual(status["result"]["verification"]["mode"], "compare")
        self.assertEqual(status["result"]["verification"]["retention"]["compared"],
                         [{"where": ["example-" + APP, "mount", "data"], "files": 4, "sqlite_databases": 1, "sqlite_tables": 2}])
        lossy = ar.request_compare(base["id"])
        m3 = [{"container": "example-" + APP + "-20261217T111111", "mounts": [{"name": "data", "files": 4, "sqlite": {"app.db": {"users": 1}}}]}]
        _, status = self.finish(lossy["id"], {"ok": True, "measurement": m3})
        self.assertEqual(status["state"], "failed_or_unknown")
        self.assertEqual(status["result"]["outcome"], "retention_data_loss_suspected")
        self.assertIn("orders", json.dumps(status["result"]["verification"]["retention"]["findings"]))

    def test_validation_and_scope_change(self):
        with self.assertRaises(ValueError):
            ar.request_baseline(APP, "bad;label")
        with self.assertRaises(ValueError):
            ar.request_verify("x" * 32)
        job = ar.request_backup(APP)
        with patch.object(ar, "resolve", return_value=("other", "x", "application")), patch.object(core, "run") as run:
            self.assertTrue(core.worker_once())
            run.assert_not_called()
        self.assertEqual(core.job_status(job["id"])["result"]["outcome"], "blocked_scope_changed")
        with patch.dict(os.environ, {"HOMELAB_BACKUP_ROOTS": json.dumps({HOST: "/srv/../etc"})}):
            with self.assertRaises(ValueError):
                ar.backup_root(HOST)


class HostProgramTests(unittest.TestCase):
    """Run the fixed host program against a fake docker CLI and a temp volume."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.tmp / "bin").mkdir(); (self.tmp / "vol" / "sub").mkdir(parents=True); (self.tmp / "root").mkdir()
        con = sqlite3.connect(self.tmp / "vol" / "app.db"); con.execute("create table users(id)"); con.executemany("insert into users values(?)", [(i,) for i in range(5)]); con.commit(); con.close()
        (self.tmp / "vol" / "sub" / "a.txt").write_text("hello")
        (self.tmp / "vol" / "backups").mkdir()
        con = sqlite3.connect(self.tmp / "vol" / "backups" / "old.db"); con.execute("create table t(id)"); con.commit(); con.close()
        inspect = [{"Name": "/example-" + APP + "-20261216T154726", "Config": {"Env": ["SECRET=x"], "Image": "example_app:abc"},
                    "State": {"Status": "running"}, "Mounts": [{"Type": "volume", "Name": APP + "_data", "Driver": "local",
                                                                "Source": str(self.tmp / "vol"), "Destination": "/app/data"}]}]
        (self.tmp / "inspect.json").write_text(json.dumps(inspect))
        docker = self.tmp / "bin" / "docker"
        docker.write_text("#!/bin/sh\ncase \"$1\" in ps) echo cid1;; inspect) cat " + str(self.tmp / "inspect.json") + ";; *) exit 1;; esac\n")
        docker.chmod(0o755)
        self.env = {**os.environ, "PATH": str(self.tmp / "bin") + ":" + os.environ["PATH"]}

    def program(self, payload):
        r = subprocess.run(["python3", "-c", ar.PROGRAM, json.dumps(payload)], capture_output=True, text=True, env=self.env, timeout=60)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_backup_verify_baseline_end_to_end(self):
        root = str(self.tmp / "root")
        b = self.program({"mode": "backup", "app": APP, "root": root, "id": "A" * 32})
        self.assertTrue(b["ok"], b)
        self.assertEqual(sorted(i["kind"] for i in b["items"]), ["mount_archive", "sqlite_copy"])
        self.assertEqual([i.get("sqlite_in_backup_dirs_not_copied") for i in b["items"] if i["kind"] == "mount_archive"], [1])
        self.assertNotIn("SECRET", json.dumps(b))
        self.assertTrue(os.path.isfile(os.path.join(b["directory"], "manifest.json")))
        v = self.program({"mode": "verify", "app": APP, "root": root, "id": "B" * 32, "directory": b["directory"], "items": b["items"], "restore_test": True})
        self.assertTrue(v["ok"], v)
        self.assertTrue(all(r["sha256_match"] for r in v["results"]))
        self.assertTrue(v["restore_scratch_removed"])
        self.assertEqual(os.listdir(os.path.join(root, ".restore-tests")), [])
        # Same id again never overwrites: a second backup gets a new directory.
        b2 = self.program({"mode": "backup", "app": APP, "root": root, "id": "C" * 32})
        self.assertNotEqual(b2["directory"], b["directory"])
        base = self.program({"mode": "baseline", "app": APP, "root": root, "id": "D" * 32})
        self.assertEqual(base["measurement"][0]["mounts"][0]["sqlite"], {"app.db": {"users": 5}, "backups/old.db": {"t": 0}})
        bad = self.program({"mode": "verify", "app": APP, "root": root, "id": "E" * 32, "directory": "/etc", "items": [], "restore_test": False})
        self.assertFalse(bad["ok"])

    def test_refuses_backup_when_root_lacks_space(self):
        # Shadow shutil.disk_usage via a sitecustomize-free wrapper: run the program with a tiny fake free size.
        program = ar.PROGRAM.replace("free = shutil.disk_usage(path).free", "free = 1024")
        r = subprocess.run(["python3", "-c", program, json.dumps({"mode": "backup", "app": APP, "root": str(self.tmp / "root"), "id": "F" * 32})],
                           capture_output=True, text=True, env=self.env, timeout=60)
        out = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertFalse(out["ok"])
        self.assertIn("insufficient free space", out["detail"])
        self.assertEqual(os.listdir(self.tmp / "root" / APP), [])  # nothing written


if __name__ == "__main__":
    unittest.main()


class NameLookupTests(unittest.TestCase):
    ROWS = [{"uuid": APP, "name": "example-app:staging", "kind": "application"},
            {"uuid": "izfepsycyfsyec17c7p3uh85", "name": "example-app:main", "kind": "application"},
            {"uuid": "auavqooc71s7mg3f400tsrba", "name": "twin", "kind": "application"},
            {"uuid": "2srn4yie4hnrypcs049f5ca0", "name": "Twin", "kind": "service"}]

    def test_exact_name_and_uuid_resolve_to_uuid(self):
        self.assertEqual(ar.lookup_uuid("example-app:staging", self.ROWS), APP)
        self.assertEqual(ar.lookup_uuid(" Example-App:Staging ", self.ROWS), APP)
        self.assertEqual(ar.lookup_uuid(APP, self.ROWS), APP)

    def test_no_prefix_fuzzy_or_ambiguous_match(self):
        # 0.12.4: the refusal starts with the suggestions and lists no unrelated names.
        with self.assertRaisesRegex(ValueError, "^Did you mean: example-app:main, example-app:staging\\? 'example-app' is not a known"):
            ar.lookup_uuid("example-app", self.ROWS)
        msg = ar.unknown_name_message("example-app", self.ROWS)
        self.assertNotIn("Twin", msg); self.assertNotIn("Other known names", msg)
        with self.assertRaisesRegex(ValueError, "^Did you mean: example-app:staging, example-app:main\\?"):
            ar.lookup_uuid("example-ap:staging", self.ROWS)
        msg = ar.unknown_name_message("zzz", self.ROWS)
        self.assertNotIn("Did you mean", msg)
        self.assertTrue(msg.startswith("Unknown Coolify application or service 'zzz'."))
        self.assertIn("Known names (first 4 of 4): Twin, example-app:main", msg)
        many = [{"uuid": "a" * 24, "name": "app-%02d" % i, "kind": "application"} for i in range(30)]
        self.assertIn("Known names (first 10 of 30)", ar.unknown_name_message("zzz", many))
        with self.assertRaisesRegex(ValueError, "ambiguous.*auavqooc71s7mg3f400tsrba.*2srn4yie4hnrypcs049f5ca0"):
            ar.lookup_uuid("twin", self.ROWS)
        for bad in (None, "", " ", "x" * 201):
            with self.assertRaises(ValueError):
                ar.lookup_uuid(bad, self.ROWS)

    def test_queue_by_name_stores_the_uuid(self):
        with tempfile.TemporaryDirectory() as d, patch.object(core, "DATA", Path(d)), \
                patch.object(core, "HOSTS", {HOST: "u@x"}), \
                patch.object(ar, "_inventory", return_value=self.ROWS), \
                patch.object(ar, "resolve", return_value=(HOST, "example-app:staging", "application")) as resolve:
            result = ar.request_baseline("example-app:staging")
            resolve.assert_called_once_with(APP)
            self.assertEqual(result["state"], "queued")
