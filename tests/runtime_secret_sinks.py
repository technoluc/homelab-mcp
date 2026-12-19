"""Owner entry into a centrally enabled secret sink against the real FastMCP routes.

Disposable ledger; core.run is replaced by a local runner so the real writer
program stores into a temporary directory, as the target host would. The
Authentik login is replaced by the same owner web session the callback creates.
"""
import contextlib
import hashlib
import json
import logging
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
from runtime_security import ENV

ORIGIN = ENV["PUBLIC_URL"]
VALUE = "synthetic-sink-value-that-must-not-leak"


class SecretSinkRouteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        env = patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": self.directory.name, "WEB_APPROVALS_ENABLED": "true",
                                      "HOMELAB_SECRET_SINKS": "host_credstore"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        data = patch.object(core, "DATA", Path(self.directory.name) / "ledger")
        data.start()
        self.addCleanup(data.stop)
        import server
        import secret_sinks
        self.server = server
        self.ss = secret_sinks
        self.store_dir = Path(self.directory.name) / "host" / "credstore"
        self.store_dir.parent.mkdir(mode=0o700)
        patch.dict(secret_sinks.TEMPLATES["host_credstore"], {"dir": str(self.store_dir)}).start()
        self.calls = []

        def run(host, args, *, elevate=False, timeout=30, input_data=None, **kw):
            self.calls.append({"host": host, "args": list(args), "elevate": elevate})
            p = subprocess.run(args, input=input_data, capture_output=True, timeout=10)
            return {"exit_code": p.returncode, "output": p.stdout.decode()}

        patch.object(core, "run", side_effect=run).start()
        self.addCleanup(patch.stopall)

    def client(self):
        from fastmcp import Client
        from mcp.types import Implementation
        return Client(self.server.mcp, client_info=Implementation(name="claude-code", version="0.0.0-test"))

    @contextlib.asynccontextmanager
    async def http(self):
        import httpx
        a = self.server.mcp.http_app(path="/mcp")
        async with a.router.lifespan_context(a):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=a), base_url=ORIGIN) as http:
                yield http

    def owner_session(self, http, slot_id):
        import mobile_review as m
        sid, _ = m.create_session(time.time() + 300, slot_id)
        http.cookies.set(m.COOKIE, sid, domain="mcp.example.invalid", path="/approvals")
        return self.ss.csrf(m.session(sid, slot_id)[0], slot_id)

    async def create(self, name="svc.token"):
        async with self.client() as client:
            return (await client.call_tool("secret_sink_link", {"sink": "host_credstore", "host": "node-b", "name": name})).structured_content

    @unittest.skipUnless(os.geteuid() == 0, "writer checks root ownership")
    async def test_value_reaches_the_sink_only_and_is_verified(self):
        slot = await self.create()
        self.assertEqual(slot["state"], "awaiting_value")
        self.assertEqual(slot["secret_url"], ORIGIN + "/approvals/sink/" + slot["slot_id"])
        import mobile_review as m
        self.assertEqual(m.after_login_url(slot["slot_id"]), slot["secret_url"])
        async with self.http() as http:
            login = await http.get("/approvals/sink/" + slot["slot_id"])
            self.assertEqual(login.status_code, 303)
            csrf = self.owner_session(http, slot["slot_id"])
            page = await http.get("/approvals/sink/" + slot["slot_id"])
            self.assertEqual(page.status_code, 200)
            self.assertIn('type="password"', page.text)
            with self.assertLogs(level=logging.DEBUG) as logs:
                logging.getLogger("probe").debug("start")
                r = await http.post("/approvals/sink/" + slot["slot_id"] + "/value", content="csrf=" + csrf + "&value=" + VALUE,
                                    headers={"origin": ORIGIN, "content-type": "application/x-www-form-urlencoded"})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertNotIn(VALUE, r.text)
            self.assertNotIn(VALUE, "\n".join(logs.output))
        self.assertEqual((self.store_dir / "svc.token").read_text(), VALUE)
        for c in self.calls:
            self.assertTrue(c["elevate"])
            self.assertNotIn(VALUE, json.dumps(c["args"]))
        async with self.client() as client:
            seen = (await client.call_tool("secret_sink_status", {"slot_id": slot["slot_id"]})).structured_content
        self.assertEqual(seen["state"], "stored_verified")
        self.assertNotIn(VALUE, json.dumps(seen))
        for f in (Path(self.directory.name) / "ledger").rglob("*"):
            if f.is_file():
                self.assertNotIn(VALUE.encode(), f.read_bytes(), f.name)

    @unittest.skipUnless(os.geteuid() == 0, "writer checks root ownership")
    async def test_forged_posts_write_nothing_and_slot_is_single_use(self):
        slot = await self.create()
        url = "/approvals/sink/" + slot["slot_id"] + "/value"
        async with self.http() as http:
            csrf = self.owner_session(http, slot["slot_id"])
            good = {"origin": ORIGIN, "content-type": "application/x-www-form-urlencoded"}
            for headers, body, code in (({**good, "origin": "https://evil.example"}, "csrf=" + csrf + "&value=x", 403),
                                        (good, "csrf=" + "0" * 64 + "&value=x", 403),
                                        (good, "csrf=" + csrf + "&value=x&extra=1", 403),
                                        ({**good, "content-type": "multipart/form-data"}, "csrf=" + csrf + "&value=x", 415),
                                        (good, "csrf=" + csrf + "&value=a%0Ab", 400)):
                with self.subTest(body=body[-12:], code=code):
                    self.assertEqual((await http.post(url, content=body, headers=headers)).status_code, code)
            self.assertFalse((self.store_dir / "svc.token").exists())
            ok = await http.post(url, content="csrf=" + csrf + "&value=fine", headers=good)
            self.assertEqual(ok.status_code, 200, ok.text)
            again = await http.post(url, content="csrf=" + csrf + "&value=other", headers=good)
            self.assertEqual(again.status_code, 410)
        self.assertEqual((self.store_dir / "svc.token").read_text(), "fine")

    async def test_session_for_one_slot_cannot_post_to_another(self):
        a = await self.create("a.token")
        b = await self.create("b.token")
        async with self.http() as http:
            csrf = self.owner_session(http, a["slot_id"])
            r = await http.post("/approvals/sink/" + b["slot_id"] + "/value", content="csrf=" + csrf + "&value=x",
                                headers={"origin": ORIGIN, "content-type": "application/x-www-form-urlencoded"})
            self.assertEqual(r.status_code, 403)
        self.assertFalse((self.store_dir / "b.token").exists())

    async def test_link_refusals(self):
        async with self.client() as client:
            for args in ({"sink": "host_credstore", "host": "qnap", "name": "x"},
                         {"sink": "host_credstore", "host": "tools-1", "name": "x"},
                         {"sink": "host_credstore", "host": "node-b", "name": "../x"},
                         {"sink": "/etc", "host": "node-b", "name": "x"}):
                with self.subTest(args=args), self.assertRaises(Exception):
                    await client.call_tool("secret_sink_link", args)
            with patch.dict(os.environ, {"HOMELAB_SECRET_SINKS": ""}), self.assertRaises(Exception):
                await client.call_tool("secret_sink_link", {"sink": "host_credstore", "host": "node-b", "name": "x"})
        self.assertEqual(self.calls, [])

    async def test_provider_delivery_tool_returns_a_pending_card_only(self):
        import provider_delivery as pd
        account, tunnel = "0" * 32, "1a2b3c4d-2222-4333-8444-5555deadbeef"
        api_token = "synthetic-api-token-" + "z" * 20
        seen = []

        def http(path, token):
            seen.append(path)
            return {"id": tunnel, "name": "fixture-tunnel", "status": "inactive", "deleted_at": None}

        with patch.object(pd, "credentials", return_value=(account, api_token)), patch.object(pd, "_http", side_effect=http):
            async with self.client() as client:
                r = (await client.call_tool("prepare_secret_delivery", {"provider": "cloudflare_tunnel", "tunnel_id": tunnel,
                                                                        "host": "node-b"})).structured_content
        self.assertEqual((r["action"], r["state"]), ("provider_secret_delivery", "pending"))
        self.assertTrue(r["risk"].startswith("security / credential delivery"))
        self.assertEqual(seen, ["/accounts/" + account + "/cfd_tunnel/" + tunnel])
        self.assertNotIn(api_token, json.dumps(r))
        self.assertFalse((self.store_dir / "cloudflared.token").exists())
        self.assertEqual(core.status(r["id"])["state"], "pending")


if __name__ == "__main__":
    unittest.main()
