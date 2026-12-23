import contextlib
import io
import json
import unittest
from unittest.mock import patch
import diagnostics as d

HOST="paas-2"
OTHER="node-c"
ID="a"*64
def result(output="", code=0, truncated=False):
    return {"exit_code":code,"output":output,"truncated":truncated}

class DiagnosticTests(unittest.TestCase):
    def test_same_page_compares_public_and_own_answer(self):
        def answer(status, body, extra=""):
            return f"HTTP/1.1 {status} X\r\nConnection: close\r\n{extra}\r\n{body}".encode()
        def compare(public, own, address="8.8.8.8"):
            class Conn:
                def __init__(self, data): self.data = data
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def sendall(self, data): pass
                def makefile(self, *a, **k): return io.BytesIO(self.data)
            out = io.StringIO()
            with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", (address, 443))]), \
                    patch("socket.create_connection", lambda a, timeout: Conn(own if a[0] == "127.0.0.1" else public)), \
                    patch("ssl.SSLContext.wrap_socket", lambda self, raw, server_hostname: raw), \
                    patch("sys.argv", ["-c", "app.example.org"]), contextlib.redirect_stdout(out):
                exec(d.SAME_PAGE, {})
            return json.loads(out.getvalue())
        app = answer(200, "<title>App</title>nonce-1")
        login = "Location: https://auth.example.org/?rd=app\r\n"
        for want, public, own in ((True, app, answer(200, "<title>App</title>nonce-2")), (False, answer(200, "<title>Default Site</title>"), app),
                                  (False, answer(502, "<title>App</title>"), app), (False, answer(200, ""), answer(200, "")),
                                  (True, answer(302, "", login), answer(302, "", login)), (False, answer(302, "", login), answer(302, ""))):
            with self.subTest(public=public, own=own): self.assertIs(compare(public, own), want)
        self.assertIs(compare(app, app, "192.0.2.1"), False)
        for r, want in ((result("true\n"), True), (result("false\n"), False), (result("true\n", 1), False)):
            with patch.object(d, "run", return_value=r): self.assertIs(d.same_page(HOST, "app.example.org"), want)

    def test_name_and_target_injection(self):
        for name in ("--help","a;id","a b","$(id)","a\nb"):
            with self.assertRaises(ValueError): d.checked_name(name)
        for target in ("169.254.169.254","100.100.100.200","8.8.8.8","evil.example","example.org.evil.example","https://owner.example.net","example.org\n"):
            with self.assertRaises(ValueError): d.validate_target(target,443)
        with self.assertRaises(ValueError): d.validate_target("example.org",0)
        with self.assertRaises(ValueError): d.http_probe(HOST,"example.org",443,path="/?token=x")

    @patch("diagnostics.run")
    def test_host_clock_reports_utc_zone_and_skew(self,run):
        import time
        now=int(time.time())
        run.return_value=result(f"{now} +0100 CET\n")
        c=d.host_clock(OTHER)
        self.assertEqual((c["status"],c["utc_offset"],c["zone"],c["skew_suspect"]),("ok","+0100","CET",False))
        run.return_value=result(f"{now-3600} +0000 UTC\n")
        self.assertTrue(d.host_clock(OTHER)["skew_suspect"])
        run.return_value=result("garbage; rm -rf /",0)
        self.assertEqual(d.host_clock(OTHER)["status"],"unknown")

    @patch("diagnostics.run")
    def test_managed_host_alias_is_a_host_to_host_target(self,run):
        fqdn=d.HOSTS["node-c"].rsplit("@",1)[-1]
        self.assertEqual(d.validate_target("node-c",22)[0],fqdn)
        run.return_value=result(json.dumps({"target":fqdn,"port":22,"status":"ok","tcp_ms":3,"route":{"exit_code":0}}))
        r=d.network_diagnose("node-a","node-c",22)
        self.assertEqual((r["target_host"],r["health"]),("node-c","healthy"))
        self.assertEqual(json.loads(run.call_args.args[1][4])[1],fqdn)
        # Unknown aliases are still refused by the allowlist.
        with self.assertRaises(ValueError): d.validate_target("lab-guest-99",22)

    @patch("diagnostics.run")
    def test_service_diagnose_names_missing_container_without_raw_output(self,run):
        run.side_effect=[result("Error response from daemon: No such container: secret-ish-name\n",1),result("uptime-kuma-1\nkuma-db\njellyfin2\n")]
        r=d.service_diagnose(OTHER,"uptime-kuma")
        run.side_effect=None
        self.assertEqual(r["container_reason"],"not_found")
        self.assertEqual(r["similar_containers"],["uptime-kuma-1"])
        self.assertIn("docker_containers",r["hint"])
        self.assertNotIn("secret-ish-name",json.dumps(r))
        run.return_value=result("some unexpected failure",1)
        r=d.service_diagnose(OTHER,"uptime-kuma")
        self.assertNotIn("container_reason",r)
        self.assertEqual(r["checks"]["container"]["identity"]["status"],"failed")

    @patch("diagnostics.run")
    def test_home_uses_sudo(self,run):
        run.return_value=result()
        r=d.docker_read(HOST,["docker","ps"])
        self.assertTrue(r["elevated"])
        self.assertTrue(run.call_args.kwargs["elevate"])

    @patch("diagnostics.run")
    def test_permission_retry_only(self,run):
        run.side_effect=[result("permission denied connecting to docker daemon socket",1),result()]
        self.assertTrue(d.docker_read(OTHER,["docker","ps"])["elevated"])
        self.assertEqual([c.kwargs["elevate"] for c in run.call_args_list],[False,True])
        for code,msg in [(1,"No such container"),(124,"permission denied docker.sock"),(255,"permission denied docker.sock")]:
            run.reset_mock(side_effect=True)
            run.return_value=result(msg,code)
            d.docker_read(OTHER,["docker","ps"])
            self.assertEqual(run.call_count,1)

    @patch("diagnostics.run")
    def test_container_projection_and_partial(self,run):
        row=[ID,"/test","example:latest","sha256:x","running",True,0,0,None,False,"time",{}]
        run.side_effect=[result(json.dumps(row)),result("missing",1)]
        r=d.docker_inspect(HOST,"test")
        self.assertEqual(r["status"],"partial")
        self.assertIsNone(r["container"]["health"])
        self.assertEqual(run.call_args.args[1][-1],ID)
        for secret in (".Config.Env",".Config.Labels",".State.Health.Log",".Mounts",".Config.Cmd"):
            self.assertNotIn(secret,d.CONTAINER)

    @patch("diagnostics.run")
    def test_truncated_output_not_success(self,run):
        run.return_value=result("[]",truncated=True)
        self.assertEqual(d.docker_inspect(HOST,"test")["status"],"unknown")

    @patch("diagnostics.docker_inspect")
    @patch("diagnostics.docker_read")
    def test_exec_fixed_nonroot(self,read,inspect):
        inspect.return_value={"status":"ok","container":{"id":ID,"running":True}}
        read.return_value={**result("uid=65534"),"elevated":True}
        d.docker_exec_diagnostic(HOST,"test","identity")
        self.assertEqual(read.call_args.args[1],["docker","exec","--user","65534:65534","--",ID,"id"])
        with self.assertRaises(ValueError): d.docker_exec_diagnostic(HOST,"test","sh")

    @patch("diagnostics.run")
    def test_probe_fixed_argv_and_failure(self,run):
        run.return_value=result('{"status":"ok","http_status":502}')
        r=d.http_probe(HOST,"ether.example.org",443)
        self.assertEqual(r["http_status"],502)
        args=run.call_args.args[1]
        self.assertEqual(args[:3],["python3","-I","-c"])
        self.assertEqual(args[3],d.PROBE)
        self.assertNotIn("elevate",run.call_args.kwargs)
        self.assertEqual(json.loads(args[4])[:5],["http","ether.example.org",443,"/","https"])
        run.return_value=result("timeout",124)
        self.assertEqual(d.tls_check(HOST,"example.org")["status"],"unknown")

    def test_aggregate_preserves_partial(self):
        self.assertEqual(d.aggregate({"a":{"status":"partial"},"b":{"status":"failed"}}),"partial")
        self.assertEqual(d.aggregate({"a":{"status":"unknown"},"b":{"status":"failed"}}),"unknown")
        self.assertEqual(d.aggregate({"a":{"status":"ok"},"b":{"status":"ok"}}),"ok")

    def test_embedded_scripts_compile(self):
        compile(d.PROBE,"probe","exec")
        compile(d.HEALTH,"health","exec")

if __name__=="__main__":
    unittest.main()


class EmptyEnvironmentPolicyTests(unittest.TestCase):
    """Live finding (2026-12-19): an empty platform variable emptied the IP allowlist."""
    def test_empty_or_blank_value_falls_back_to_the_configuration(self):
        import diagnostics as dg
        with patch.dict(dg.os.environ, {}, clear=True):
            expected = dg.policy()
        for value in ("", "  ", " , "):
            with self.subTest(value=value), patch.dict(dg.os.environ, {"DIAGNOSTIC_CIDRS": value, "DIAGNOSTIC_DNS_SUFFIXES": value}, clear=True):
                self.assertEqual(dg.policy(), expected if value.strip() in ("",) else ([], []))

    def test_none_is_an_explicit_empty_list_and_values_still_override(self):
        import diagnostics as dg
        with patch.dict(dg.os.environ, {"DIAGNOSTIC_CIDRS": "none", "DIAGNOSTIC_DNS_SUFFIXES": "NONE"}, clear=True):
            self.assertEqual(dg.policy(), ([], []))
        with patch.dict(dg.os.environ, {"DIAGNOSTIC_CIDRS": "198.51.100.0/24", "DIAGNOSTIC_DNS_SUFFIXES": "example.test"}, clear=True):
            self.assertEqual(dg.policy(), (["198.51.100.0/24"], ["example.test"]))
