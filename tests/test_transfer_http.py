"""Loopback HTTP regression of the real transfer script, not a Tailscale test."""
import hashlib
import http.client
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit

SCRIPT = Path(__file__).resolve().parent / "transfer_page.py"
if not SCRIPT.exists():
    SCRIPT = SCRIPT.parent.parent / "transfer_page.py"
LAUNCH = '''import http.server, runpy, subprocess, sys
from unittest.mock import patch
real_server = http.server.HTTPServer
def loopback(address, handler):
    assert address[0] == "100.64.0.1"
    return real_server(("127.0.0.1", address[1]), handler)
sys.argv = sys.argv[1:]
with patch.object(subprocess,"check_output",return_value="100.64.0.1\\n"), patch.object(http.server,"HTTPServer",side_effect=loopback):
    runpy.run_path(sys.argv[0],run_name="__main__")
'''


class TransferHTTPTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.a = self.root / 'rom"é.bin'
        self.a.write_bytes(b"abc" * 1000)
        self.b = self.root / "empty.bin"
        self.b.write_bytes(b"")

    def launch(self, auto_close):
        config = {"mode": "download", "paths": [str(self.a), str(self.b)],
                  "minutes": 1, "close_after_downloads": auto_close}
        p = subprocess.Popen([sys.executable, "-u", "-c", LAUNCH, str(SCRIPT), json.dumps(config)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def cleanup():
            if p.poll() is None:
                p.kill()
            p.communicate(timeout=5)
        self.addCleanup(cleanup)
        # The child binds only loopback; a timeout also bounds a failed startup.
        import select
        self.assertTrue(select.select([p.stdout], [], [], 5)[0], "transfer startup timeout")
        first = p.stdout.readline()
        self.assertTrue(first.startswith("TRANSFER_URL: "), first)
        u = urlsplit(first.split(" ", 1)[1].strip())
        self.port, self.route = u.port, u.path
        self.origin = f"http://100.64.0.1:{self.port}"
        return p

    def request(self, method, suffix="", body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, self.route + suffix, body=body, headers=headers or {})
            r = conn.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            conn.close()

    def finish(self, p, success):
        out, err = p.communicate(timeout=5)
        self.assertEqual(p.returncode == 0, success, err)
        lines = [line for line in out.splitlines() if line.startswith("TRANSFER_EVIDENCE: ")]
        self.assertEqual(len(lines), 1, out)
        self.assertIn("TRANSFER_CLOSED", out)
        result = json.loads(lines[0].split(" ", 1)[1])
        self.assertEqual(result["client_receipt"], "unverified")
        return result

    def test_auto_close_head_not_counted_and_hashes_match_received_bytes(self):
        p = self.launch(True)
        self.assertEqual(self.request("HEAD", "1")[0], 200)
        code, headers, data = self.request("GET", "0")
        self.assertEqual(code, 200)
        self.assertEqual(data, self.a.read_bytes())
        self.assertIn("filename*=UTF-8''rom%22%C3%A9.bin", headers["Content-Disposition"])
        self.assertIsNone(p.poll())
        self.assertEqual(self.request("GET", "1")[2], b"")
        result = self.finish(p, True)
        self.assertEqual(result["reason"], "transfer_complete")
        self.assertEqual(result["requested"], 2)
        self.assertEqual(result["served"], [{"index": 0, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()},
                                            {"index": 1, "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()}])

    def close_token(self):
        status, _, page = self.request("GET")
        self.assertEqual(status, 200)
        m = re.search(rb'body:"([A-Za-z0-9_-]{32})"', page)
        self.assertIsNotNone(m)
        return m.group(1)

    def test_repeat_download_then_exact_owner_close(self):
        p = self.launch(False)
        token = self.close_token()
        self.assertEqual(self.request("GET", "0")[2], self.a.read_bytes())
        self.assertEqual(self.request("GET", "0")[2], self.a.read_bytes())
        self.assertEqual(self.request("GET", "1")[2], b"")
        self.assertIsNone(p.poll())
        self.assertEqual(self.request("POST", "close", token, {"Origin": "http://wrong", "Content-Type": "text/plain"})[0], 403)
        self.assertEqual(self.request("POST", "close", b"x"*32, {"Origin": self.origin, "Content-Type": "text/plain"})[0], 403)
        self.assertEqual(self.request("POST", "close", token, {"Origin": self.origin, "Content-Type": "text/plain"})[0], 200)
        result = self.finish(p, True)
        self.assertEqual(result["reason"], "owner_request")
        self.assertEqual(len(result["served"]), 2)

    def test_truncated_file_not_recorded_as_complete(self):
        p = self.launch(True)
        token = self.close_token()
        self.a.write_bytes(b"short")
        with self.assertRaises(http.client.IncompleteRead):
            self.request("GET", "0")
        self.assertEqual(self.request("GET", "1")[2], b"")
        self.assertEqual(self.request("POST", "close", token, {"Origin": self.origin, "Content-Type": "text/plain"})[0], 200)
        result = self.finish(p, False)
        self.assertEqual(result["reason"], "owner_request")
        self.assertEqual([x["index"] for x in result["served"]], [1])
