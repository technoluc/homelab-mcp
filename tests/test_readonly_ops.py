import unittest
import threading
import time
import tempfile
import subprocess
import sys
from pathlib import Path
import json
import hashlib
from unittest.mock import patch
import readonly_ops

class ReadOnlyTests(unittest.TestCase):
    @patch("readonly_ops.core.ssh_target")
    @patch("readonly_ops.core.run")
    def test_native_path(self, run, target):
        run.return_value = {"exit_code":0,"output":"/usr/bin/rsync"}
        result = readonly_ops.binary_info("qnap","rsync")
        run.assert_called_once_with("qnap",["sh","-c",'command -v "$1"',"readonly","rsync"],timeout=20)
        self.assertEqual(result["collection_status"],"ok")

    @patch("readonly_ops.core.run")
    def test_invalid_inputs(self, run):
        for fn, arg in [(readonly_ops.binary_info,"rsync; id"),(readonly_ops.diagnostic,"rm"),(readonly_ops.process_inspect,"1; id"),(readonly_ops.process_inspect,True)]:
            with self.assertRaises(ValueError):
                fn("qnap",arg)
        run.assert_not_called()

    @patch("readonly_ops.core.ssh_target")
    @patch("readonly_ops.core.run")
    def test_partial(self, run, target):
        run.return_value = {"exit_code":124,"output":"timeout"}
        self.assertEqual(readonly_ops.process_inspect("qnap",123)["collection_status"],"partial")

    def test_file_probe_local_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/"sample.bin").write_bytes(b"ROM")
            (root/"link").symlink_to(root/"sample.bin")
            (root/"dirlink").symlink_to(root, target_is_directory=True)
            (root/"large").touch()
            with (root/"large").open("r+b") as f:
                f.truncate(64*1024*1024+1)
            def probe(relative, mode="sha256"):
                return subprocess.run([sys.executable,"-I","-c",readonly_ops.FILE_PROBE,d,relative,mode],capture_output=True,text=True,timeout=5)
            p=probe("sample.bin")
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(json.loads(p.stdout)["sha256"],hashlib.sha256(b"ROM").hexdigest())
            for path in ("link","dirlink/sample.bin","large"):
                self.assertNotEqual(probe(path).returncode,0)

    @patch("readonly_ops.core.run")
    def test_file_scope(self, run):
        for path in ("../secret","/etc/passwd",".env","a/.secret","a//b"):
            with self.assertRaises(ValueError):
                readonly_ops.file_probe("qnap","sorted",path)
        with self.assertRaises(ValueError):
            readonly_ops.file_probe("qnap","arbitrary","file")
        run.assert_not_called()


    def test_batch_order_concurrency_metrics(self):
        hosts=["qnap","paas-1","node-d","node-c","node-a"]
        active=peak=0
        lock=threading.Lock()
        def fixture(host, args, timeout):
            nonlocal active,peak
            with lock:
                active+=1
                peak=max(peak,active)
            try:
                time.sleep(.025)
                return {"exit_code":124 if host=="qnap" else 0,"output":"bounded","truncated":False}
            finally:
                with lock:
                    active-=1
        with patch.object(readonly_ops.core,"run",side_effect=fixture):
            result=readonly_ops.diagnostic_batch(hosts,"identity")
        self.assertEqual([x["host"] for x in result["items"]],hosts)
        self.assertLessEqual(peak,3)
        self.assertGreater(peak,1)
        self.assertEqual(active,0)
        self.assertEqual(result["collection_status"],"partial")
        self.assertEqual(result["metrics"]["success_count"],4)
        self.assertEqual(result["metrics"]["timeout_count"],1)
        self.assertEqual(result["metrics"]["partial_count"],1)
        self.assertIsNotNone(result["metrics"]["p95_ms"])

    def test_batch_prevalidation_and_busy(self):
        with patch.object(readonly_ops.core,"run") as run:
            for hosts,check,budget in [(["qnap","qnap"],"identity",30),(["qnap","bad-host"],"identity",30),(["qnap"],"rm",30),(["qnap"],"identity",True),([],"identity",30)]:
                with self.assertRaises(ValueError):
                    readonly_ops.diagnostic_batch(hosts,check,budget)
            with readonly_ops._BATCH_GATE:
                result=readonly_ops.diagnostic_batch(["qnap"],"identity")
                self.assertEqual(result["collection_status"],"busy")
            run.assert_not_called()

    def test_batch_output_bound_and_error_redaction(self):
        def fixture(host,args,timeout):
            if host=="qnap":
                raise RuntimeError("sensitive error fixture")
            return {"exit_code":0,"output":"a"*20000,"truncated":False}
        with patch.object(readonly_ops.core,"run",side_effect=fixture):
            result=readonly_ops.diagnostic_batch(["qnap","node-a"],"memory")
        self.assertNotIn("sensitive error fixture",str(result))
        self.assertEqual(result["items"][0]["reason"],"collection_error")
        self.assertTrue(result["items"][1]["truncated"])
        self.assertLessEqual(len(result["items"][1]["output"].encode()),8192)
        self.assertIsNone(result["metrics"]["p50_ms"])

    def test_native_transfer_scope_without_configuration(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            transfer = home / "homelab-transfers"
            transfer.mkdir()
            (transfer / "fixture.txt").write_bytes(b"fixture")
            env = {**os.environ, "HOME": d}
            def run_local(host, args, timeout):
                p = subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout)
                return {"exit_code": p.returncode, "output": p.stdout}
            with patch.dict(os.environ, {"READONLY_FILE_ROOTS": "{}"}), patch.object(readonly_ops.core, "run", side_effect=run_local) as run:
                res = readonly_ops.file_probe("node-a", "transfers", "fixture.txt", "sha256")
                self.assertEqual(res["collection_status"], "ok")
                self.assertEqual(json.loads(res["output"])["sha256"], hashlib.sha256(b"fixture").hexdigest())
                for host, root, rel in [("qnap", "transfers", "fixture.txt"), ("node-a", "transfers", "../fixture.txt"), ("node-a", "/etc", "passwd")]:
                    with self.assertRaises(ValueError):
                        readonly_ops.file_probe(host, root, rel)
                self.assertEqual(run.call_count, 1)
                transfer.rename(home / "other")
                transfer.symlink_to(home / "other", target_is_directory=True)
                self.assertEqual(readonly_ops.file_probe("node-a", "transfers", "fixture.txt")["collection_status"], "partial")
            with patch.dict(os.environ, {"READONLY_FILE_ROOTS": '{"node-a":{}}'}), patch.object(readonly_ops.core, "run") as run:
                with self.assertRaises(ValueError):
                    readonly_ops.file_probe("node-a", "transfers", "fixture.txt")
                run.assert_not_called()


    def test_batch_progress_preserves_order_and_partial_outcomes(self):
        hosts=["qnap","node-a","paas-1"]
        def fixture(host,args,timeout):
            if host=="qnap":
                time.sleep(.025)
            return {"exit_code":124 if host=="qnap" else 0,"output":"fixture"}
        events=[]
        with patch.object(readonly_ops.core,"run",side_effect=fixture) as run:
            result=readonly_ops.diagnostic_batch(hosts,"identity",on_progress=lambda done,total: events.append((done,total)))
            self.assertEqual(run.call_count,3)
        self.assertEqual(events,[(1,3),(2,3),(3,3)])
        self.assertEqual([x["host"] for x in result["items"]],hosts)
        self.assertEqual(result["collection_status"],"partial")
        self.assertEqual(result["metrics"]["timeout_count"],1)

    def test_batch_progress_failure_does_not_repeat_or_change_results(self):
        events=[]
        def notify(done,total):
            events.append((done,total))
            raise RuntimeError("unavailable notification transport")
        with patch.object(readonly_ops.core,"run",return_value={"exit_code":0,"output":"fixture"}) as run:
            with readonly_ops._BATCH_GATE:
                busy=readonly_ops.diagnostic_batch(["qnap"],"identity",on_progress=notify)
            self.assertEqual(busy["collection_status"],"busy")
            self.assertEqual(events,[])
            with self.assertRaises(ValueError):
                readonly_ops.diagnostic_batch(["qnap"],"invalid",on_progress=notify)
            result=readonly_ops.diagnostic_batch(["qnap","node-a"],"identity",on_progress=notify)
            self.assertEqual(run.call_count,2)
        self.assertEqual(events,[(1,2)])
        self.assertEqual(result["collection_status"],"ok")
