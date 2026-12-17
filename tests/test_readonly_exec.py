import unittest
from unittest.mock import patch

import core
import readonly_exec as ro


class ReadOnlyGrammarTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core, "HOSTS", {"node-a": "u@x", "paas-2": "u@h"}))

    def run_ok(self, command, host="node-a", **kw):
        with patch.object(core, "run", return_value={"exit_code": 0, "output": "token=abc\nfine", "truncated": False}) as run:
            r = ro.run(host, command, **kw)
        return r, run.call_args

    def test_allowed_pipelines_run_without_card(self):
        for cmd in ("journalctl -u docker --since today | grep -i error | tail -n 50", "docker ps -a", "ls -la /var/log/*.log",
                    "find /data -name '*.db' -size +1M", "systemctl status docker", "docker logs --tail 100 abc",
                    "df -h", "ip -br addr", "git -C /opt/app log --oneline -5", "docker stats --no-stream",
                    "docker inspect --format '{{.State.Status}}' abc", "timeout 10 du -sh /var/lib/docker/volumes",
                    "cat /var/log/syslog | grep 'x y'", "zpool status"):
            with self.subTest(cmd=cmd):
                r, call = self.run_ok(cmd)
                self.assertEqual(r["approval"], "none_required")
                self.assertEqual(call.args[1][:2], ["bash", "-c"])
                self.assertTrue(call.args[1][2].startswith("set -o pipefail; "))
        self.assertIn("[REDACTED]", r["output"])

    def test_refuses_writes_shell_syntax_and_secrets(self):
        for cmd in ("rm -rf /tmp/x", "cat a > b", "ls; reboot", "echo $(id)", "cat `x`", "ls && rm x", "tee /etc/x",
                    "find / -delete", "find / -exec rm {} +", "sed -i s/a/b/ f", "tail -f /var/log/syslog", "tail -fn 5 x",
                    "docker rm abc", "docker exec abc sh", "docker inspect abc", "docker inspect --format '{{.Config.Env}}' abc",
                    "systemctl restart docker", "journalctl --vacuum-size=1M", "cat /etc/shadow", "cat /app/.env",
                    "cat ~/.ssh/id_ed25519", "ip addr add 1.2.3.4 dev eth0", "git push", "/bin/rm x", "sort -o out in",
                    "awk '{system(\"rm x\")}'", "xargs rm", "docker stats", "mount -o remount,rw /", "dmesg -C",
                    "cat a\nrm b", "pvesh set /nodes", "qm stop 100", "a | | b", "ps eww", "getent shadow", "git -c core.pager=rm log", "git blame f"):
            with self.subTest(cmd=cmd), patch.object(core, "run") as run:
                with self.assertRaises(ValueError):
                    ro.run("node-a", cmd)
                run.assert_not_called()

    def test_hosts_and_elevation(self):
        _, call = self.run_ok("docker ps", host="paas-2")
        self.assertTrue(call.kwargs["elevate"])
        with self.assertRaises(ValueError):
            ro.run("nope", "ls")
        with patch.object(core, "run", return_value={"exit_code": 0, "output": "", "truncated": False}) as run:
            ro.run("qnap", "df -h")
        self.assertEqual(run.call_args.args[1][0], "sh")
        self.assertFalse(run.call_args.args[1][2].startswith("set -o pipefail"))
        with patch.object(core, "run", return_value={"exit_code": 0, "output": "-- No entries --", "truncated": False}):
            self.assertIn("elevate=true", ro.run("node-a", "journalctl -u docker --since today")["hint"])
            self.assertNotIn("hint", ro.run("node-a", "journalctl -u docker", elevate=True))

    def test_inside_container(self):
        r, call = self.run_ok("ls -la /app/data | head -n 20", container="example-abc")
        self.assertEqual(call.args[1][:5], ["docker", "exec", "example-abc", "sh", "-c"])
        self.assertEqual(r["container"], "example-abc")
        for cmd, c in (("rm -rf /app", "x"), ("cat /app/.env", "x"), ("docker ps", "x"), ("ls", "bad name;x"), ("ls", "-it")):
            with self.subTest(cmd=cmd, c=c), patch.object(core, "run") as run, self.assertRaises(ValueError):
                ro.run("node-a", cmd, container=c)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
