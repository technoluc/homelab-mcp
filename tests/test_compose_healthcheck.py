"""R2.3: a safe container healthcheck (v0.13.1).

The probe only reads the fixed, unauthenticated /healthz on loopback with the
image's own Python: no shell, curl, credentials, version or state. Timings are
conservative so a slow start never fails a deployment; a 10 s interval keeps
the Traefik routing gap after a (re)start short without start_interval, which
older Docker engines reject. The probe ignores proxy variables.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE = ["CMD", "python", "-c",
         "import urllib.request as u; u.build_opener(u.ProxyHandler({})).open('http://127.0.0.1:8000/healthz', timeout=4).close()"]
# Exact block under services.homelab-mcp (no YAML dependency in the unit-test job).
BLOCK = """    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request as u; u.build_opener(u.ProxyHandler({})).open('http://127.0.0.1:8000/healthz', timeout=4).close()"]
      interval: 10s
      timeout: 5s
      retries: 3
      start_period: 60s
"""


class ComposeHealthcheckTests(unittest.TestCase):
    def test_public_compose_probe(self):
        compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertEqual(compose.count(BLOCK), 1)
        self.assertEqual(compose.count("healthcheck:"), 1)
        self.assertNotIn("start_interval", compose)
        import json
        self.assertIn("      test: " + json.dumps(PROBE) + "\n", BLOCK)

    def test_probe_is_loopback_healthz_only(self):
        code = PROBE[-1]
        self.assertIn("http://127.0.0.1:8000/healthz", code)
        self.assertIn("ProxyHandler({})", code)
        for forbidden in ("Authorization", "token", "os.environ", "/mcp", "https://", "subprocess"):
            self.assertNotIn(forbidden, code)
        self.assertEqual(PROBE[0], "CMD")  # exec form, no shell

    def test_healthz_route_is_unauthenticated_fixed_and_on_the_probe_port(self):
        server = (ROOT / "server.py").read_text(encoding="utf-8")
        self.assertIn("@mcp.custom_route('/healthz',methods=['GET'])", server)
        self.assertIn("JSONResponse({'status':'ok'}", server)
        self.assertIn("port=8000", server)


if __name__ == "__main__":
    unittest.main()
