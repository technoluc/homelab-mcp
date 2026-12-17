"""Owner web entry of one Coolify secret against the real FastMCP routes.

Disposable ledger; Coolify observation and API are mocked. The Authentik login
is replaced by the same owner web session the callback creates.
"""
import contextlib
import hashlib
import json
import logging
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
from runtime_security import ENV

ORIGIN = ENV["PUBLIC_URL"]
APP = "a" * 24
VALUE = "s3cr3t-value-that-must-not-leak"


def app(rows=None, other="d1"):
    return {"uuid": APP, "name": "mini-qr", "env": rows or [], "other_digest": other, "domains": [], "status": "running"}


class SecretEntryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        env = patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": self.directory.name, "WEB_APPROVALS_ENABLED": "true"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        data = patch.object(core, "DATA", Path(self.directory.name))
        data.start()
        self.addCleanup(data.stop)
        import server
        import secret_entry
        self.server = server
        self.se = secret_entry
        self.observe = patch.object(secret_entry.cac, "observe").start()
        self.request = patch.object(secret_entry.provision, "request").start()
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
        return self.se.csrf(m.session(sid, slot_id)[0], slot_id)

    async def create(self, key="API_TOKEN"):
        self.observe.side_effect = None
        self.observe.return_value = app()
        async with self.client() as client:
            return (await client.call_tool("coolify_app_secret_link", {"application_uuid": APP, "key": key})).structured_content

    async def test_value_goes_to_coolify_only_and_is_verified_by_hash(self):
        slot = await self.create()
        self.assertEqual(slot["state"], "awaiting_value")
        self.assertEqual(slot["secret_url"], ORIGIN + "/approvals/secret/" + slot["slot_id"])
        digest = hashlib.sha256(VALUE.encode()).hexdigest()
        stored = {"key": "API_TOKEN", "value": None, "value_hidden": True, "matches_requested": True}
        self.observe.side_effect = [app(), app([stored])]
        async with self.http() as http:
            login = await http.get("/approvals/secret/" + slot["slot_id"])
            self.assertEqual(login.status_code, 303)
            csrf = self.owner_session(http, slot["slot_id"])
            page = await http.get("/approvals/secret/" + slot["slot_id"])
            self.assertEqual(page.status_code, 200)
            self.assertIn('type="password"', page.text)
            self.assertIn("API_TOKEN", page.text)
            with self.assertLogs(level=logging.DEBUG) as logs:
                logging.getLogger("probe").debug("start")
                r = await http.post("/approvals/secret/" + slot["slot_id"] + "/value",
                                    content="csrf=" + csrf + "&value=" + VALUE,
                                    headers={"origin": ORIGIN, "content-type": "application/x-www-form-urlencoded"})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertNotIn(VALUE, r.text)
            self.assertNotIn(VALUE, "\n".join(logs.output))
        self.request.assert_called_once_with("PATCH", "/applications/" + APP + "/envs/bulk",
                                             {"data": [{"key": "API_TOKEN", "value": VALUE, "is_literal": True, "is_preview": False}]})
        self.assertEqual(self.observe.call_args_list[-1].args, (APP, {"API_TOKEN": {"sha256": digest}}))
        async with self.client() as client:
            seen = (await client.call_tool("coolify_app_secret_status", {"slot_id": slot["slot_id"]})).structured_content
        self.assertEqual(seen["state"], "stored_verified")
        self.assertNotIn(VALUE, json.dumps(seen))
        for f in Path(self.directory.name).rglob("*"):
            if f.is_file():
                self.assertNotIn(VALUE.encode(), f.read_bytes(), f.name)

    async def test_forged_posts_write_nothing_and_slot_is_single_use(self):
        slot = await self.create()
        url = "/approvals/secret/" + slot["slot_id"] + "/value"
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
            self.request.assert_not_called()
            self.observe.side_effect = [app(), app([{"key": "API_TOKEN", "matches_requested": True}])]
            ok = await http.post(url, content="csrf=" + csrf + "&value=fine", headers=good)
            self.assertEqual(ok.status_code, 200, ok.text)
            again = await http.post(url, content="csrf=" + csrf + "&value=fine", headers=good)
            self.assertEqual(again.status_code, 410)
        self.assertEqual(self.request.call_count, 1)

    async def test_refusals_and_unverified_outcomes(self):
        self.observe.return_value = app()
        async with self.client() as client:
            for key in ("PUBLIC_URL", "SERVICE_FQDN_APP", "bad-key"):
                with self.subTest(key=key), self.assertRaises(Exception):
                    await client.call_tool("coolify_app_secret_link", {"application_uuid": APP, "key": key})
        slot = await self.create("DB_PASSWORD")
        self.observe.side_effect = [app(), app([{"key": "DB_PASSWORD", "matches_requested": False}])]
        self.assertEqual(self.se.store(slot["slot_id"], "x"), "stored_unverified")
        slot = await self.create("DB_PASSWORD")
        self.observe.side_effect = [app([{"key": "DB_PASSWORD"}])]
        self.assertEqual(self.se.store(slot["slot_id"], "x"), "blocked_scope_changed")
        slot = await self.create("DB_PASSWORD")
        self.observe.side_effect = None
        self.observe.return_value = app()
        self.request.side_effect = self.se.provision.ApiError(403)
        self.assertEqual(self.se.store(slot["slot_id"], "x"), "write_refused_permission")
        self.assertEqual(self.se.status(slot["slot_id"])["outcome"], "write_refused_permission")


if __name__ == "__main__":
    unittest.main()
