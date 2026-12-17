import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import container_tests as tc

HOST = "node-a"


class TestContainerTests(unittest.TestCase):
    def setUp(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(core, "DATA", Path(d)))
        self.enterContext(patch.object(core, "HOSTS", {HOST: "u@x"}))

    def run_job(self, rid, first):
        calls = []

        def fake(host, args, **kw):
            calls.append(args)
            if args[:2] == ["docker", "run"]:
                return first
            return {"exit_code": 0, "output": ""}
        with patch.object(core, "run", side_effect=fake):
            self.assertTrue(core.worker_once())
        return calls, core.job_status(rid)

    def test_isolated_run_without_card_and_cleanup(self):
        r = tc.request(HOST, "python:3.12-slim", ["python", "-c", "print('ok'); import os"], network="none", timeout=60)
        self.assertEqual((r["state"], r["approval"]), ("queued", "none_required"))
        calls, status = self.run_job(r["id"], {"exit_code": 0, "output": "ok\ntoken=abc"})
        run = calls[0]
        for flag in ("--rm", "--read-only", "--cap-drop", "no-new-privileges", "--network", "none", "--pull", "never", "--pids-limit"):
            self.assertIn(flag, run)
        self.assertNotIn("-v", run); self.assertNotIn("--volume", run); self.assertNotIn("--privileged", run); self.assertNotIn("--mount", run)
        self.assertEqual(run[run.index("--") + 1:], ["python:3.12-slim", "python", "-c", "print('ok'); import os"])
        self.assertEqual(calls[1][:3], ["docker", "rm", "-f"])
        self.assertEqual(status["result"]["outcome"], "test_passed")
        self.assertTrue(status["result"]["verification"]["container_removed"])
        self.assertIn("[REDACTED]", status["result"]["output"])

    def test_failure_timeout_and_validation(self):
        r = tc.request(HOST, "alpine:3", ["false"])
        _, status = self.run_job(r["id"], {"exit_code": 1, "output": ""})
        self.assertEqual(status["result"]["outcome"], "test_failed")
        r = tc.request(HOST, "alpine:3", ["true"], pull=False)
        _, status = self.run_job(r["id"], {"exit_code": 125, "output": "Unable to find image: No such image: alpine:3"})
        self.assertEqual(status["result"]["outcome"], "image_not_available")
        for bad in (dict(host="nope"), dict(image="Bad Image"), dict(command="sh -c x"), dict(network="host"), dict(timeout=5000),
                    dict(entrypoint="sh -c")):
            args = {"host": HOST, "image": "alpine:3", "command": ["true"], **bad}
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tc.request(**args)


if __name__ == "__main__":
    unittest.main()
