"""Owner web upload slots against the real FastMCP app routes.

Disposable ledger and staging directory; no worker, SSH, Authentik or network.
The Authentik login is replaced by creating the same owner web session the
callback creates after a verified owner token.
"""
import contextlib
import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
from runtime_security import ENV

ORIGIN = ENV["PUBLIC_URL"]


class WebUploadTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        env = patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": self.directory.name, "WEB_APPROVALS_ENABLED": "true",
                                      "HOMELAB_NATIVE_UPLOAD_MAX_BYTES": "4096"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        data = patch.object(core, "DATA", Path(self.directory.name))
        data.start()
        self.addCleanup(data.stop)
        import server
        self.server = server

    def client(self, name="claude-code"):
        from fastmcp import Client
        from mcp.types import Implementation
        return Client(self.server.mcp, client_info=Implementation(name=name, version="0.0.0-test"))

    @contextlib.asynccontextmanager
    async def http(self):
        import httpx
        app = self.server.mcp.http_app(path="/mcp")
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as http:
                yield http

    def owner_session(self, http, slot_id):
        import mobile_review as m
        sid, _ = m.create_session(time.time() + 300, slot_id)
        http.cookies.set(m.COOKIE, sid, domain="mcp.example.invalid", path="/approvals")
        import web_upload
        return web_upload.csrf(m.session(sid, slot_id)[0], slot_id)

    async def create_slot(self, **kwargs):
        async with self.client() as client:
            return (await client.call_tool("file_upload_link", {"host": "node-a", "destination_name": "notes.txt", **kwargs})).structured_content

    async def test_public_healthz_is_fixed_and_reveals_nothing(self):
        async with self.http() as http:
            for method in ("GET", "HEAD"):
                r = await http.request(method, "/healthz")
                self.assertEqual(r.status_code, 200, method)
                self.assertEqual(r.headers["cache-control"], "no-store")
            self.assertEqual((await http.get("/healthz")).json(), {"status": "ok"})
            # The MCP endpoint itself stays protected.
            self.assertEqual((await http.post("/mcp", json={})).status_code, 401)

    async def test_upload_stages_exact_bytes_as_pending_action_needing_approval(self):
        slot = await self.create_slot()
        self.assertEqual(slot["state"], "awaiting_upload")
        self.assertEqual(slot["upload_url"], ORIGIN + "/approvals/upload/" + slot["slot_id"])
        self.assertEqual(slot["destination"], "~/homelab-transfers/notes.txt")
        async with self.http() as http:
            # Without an owner session the page starts the Authentik login, nothing else.
            login = await http.get("/approvals/upload/" + slot["slot_id"])
            self.assertEqual(login.status_code, 303)
            self.assertTrue(login.headers["location"].startswith(ENV["OIDC_AUTH_URL"] + "?"))
            csrf = self.owner_session(http, slot["slot_id"])
            page = await http.get("/approvals/upload/" + slot["slot_id"])
            self.assertEqual(page.status_code, 200)
            self.assertIn("node-a", page.text)
            self.assertIn("script-src 'nonce-", page.headers["content-security-policy"])
            script_src = [d for d in page.headers["content-security-policy"].split(";") if d.strip().startswith("script-src")][0]
            self.assertNotIn("unsafe", script_src)
            body = b"hello from a coding client\n\x00\xff"
            put = await http.put("/approvals/upload/" + slot["slot_id"] + "/file", content=body,
                                 headers={"origin": ORIGIN, "content-type": "application/octet-stream", "x-homelab-csrf": csrf})
            self.assertEqual(put.status_code, 200, put.text)
            action_id = put.json()["action_id"]
            self.assertEqual(put.json()["review_url"], ORIGIN + "/approvals/" + action_id)
            status = core.status(action_id)
            self.assertEqual((status["state"], status["action"]), ("pending", "file_upload"))
            staged = Path(self.directory.name) / "file-staging" / action_id
            self.assertEqual(staged.read_bytes(), body)
            approval = core.pending_approval(action_id)
            self.assertIn(hashlib.sha256(body).hexdigest(), approval["script"])
            # The owner lands on the review of the exact new action with a fresh session.
            review = await http.get("/approvals/" + action_id)
            self.assertEqual(review.status_code, 200)
            self.assertIn("Goedkeuren", review.text)
            async with self.client() as client:
                seen = (await client.call_tool("file_upload_link_status", {"slot_id": slot["slot_id"]})).structured_content
            self.assertEqual((seen["state"], seen["action_id"]), ("staged", action_id))
            # One file per slot.
            again = await http.put("/approvals/upload/" + slot["slot_id"] + "/file", content=b"x",
                                   headers={"origin": ORIGIN, "content-type": "application/octet-stream", "x-homelab-csrf": csrf})
            self.assertIn(again.status_code, (403, 410))

    async def test_rejects_forged_or_oversized_uploads_without_staging(self):
        slot = await self.create_slot()
        async with self.http() as http:
            csrf = self.owner_session(http, slot["slot_id"])
            url = "/approvals/upload/" + slot["slot_id"] + "/file"
            good = {"origin": ORIGIN, "content-type": "application/octet-stream", "x-homelab-csrf": csrf}
            cases = {
                "cross-origin": ({**good, "origin": "https://evil.example"}, b"x", 403),
                "wrong csrf": ({**good, "x-homelab-csrf": "0" * 64}, b"x", 403),
                "form post": ({**good, "content-type": "multipart/form-data"}, b"x", 415),
                "oversized": (good, b"y" * 5000, 400),
            }
            for name, (headers, body, code) in cases.items():
                with self.subTest(case=name):
                    r = await http.put(url, content=body, headers=headers)
                    self.assertEqual(r.status_code, code, r.text)
            with core.transaction() as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM actions").fetchone()[0], 0)
            staging = Path(self.directory.name) / "file-staging"
            self.assertEqual([p for p in staging.iterdir() if not p.name.startswith(".")] if staging.exists() else [], [])
            # A failed transfer reopens the slot; a correct upload still works.
            ok = await http.put(url, content=b"ok", headers=good)
            self.assertEqual(ok.status_code, 200, ok.text)

    async def test_slot_validation_expiry_and_disabled_web_review(self):
        async with self.client() as client:
            for args in ({"host": "node-a"}, {"host": "unknown-host", "destination_name": "a.txt"},
                         {"host": "node-a", "destination_name": "../a"},
                         {"host": "node-a", "destination_path": "/tmp/../etc/passwd"}):
                with self.subTest(args=args), self.assertRaises(Exception):
                    await client.call_tool("file_upload_link", args)
        slot = await self.create_slot()
        with core.transaction() as db:
            db.execute("UPDATE web_upload_slots SET expires=0 WHERE id=?", (slot["slot_id"],))
        async with self.http() as http:
            csrf = self.owner_session(http, slot["slot_id"])
            r = await http.put("/approvals/upload/" + slot["slot_id"] + "/file", content=b"x",
                               headers={"origin": ORIGIN, "content-type": "application/octet-stream", "x-homelab-csrf": csrf})
            self.assertEqual(r.status_code, 410)
            async with self.client() as client:
                seen = (await client.call_tool("file_upload_link_status", {"slot_id": slot["slot_id"]})).structured_content
            self.assertEqual(seen["state"], "expired")
            with patch.dict(os.environ, {"WEB_APPROVALS_ENABLED": "false"}):
                async with self.client() as client:
                    with self.assertRaises(Exception):
                        await client.call_tool("file_upload_link", {"host": "node-a", "destination_name": "a.txt"})

    async def test_login_callback_returns_to_upload_page(self):
        import mobile_review as m
        slot = await self.create_slot()
        self.assertEqual(m.after_login_url(slot["slot_id"]), slot["upload_url"])
        action = core.prepare_shell("node-a", "id")
        self.assertEqual(m.after_login_url(action["id"]), m.review_url(action["id"]))


    async def test_owner_can_withdraw_queued_action_on_web_review(self):
        import mobile_review as m
        action = core.prepare_shell("node-a", "id")
        token = action["id"]
        sid, _ = m.create_session(time.time() + 300, token)
        secret = m.session(sid, token)[0]
        with core.transaction() as db:
            _, fingerprint = core._approval_fingerprint(db, token)
            fingerprint = core.queue_policy.fingerprint(db, token, fingerprint)
        self.assertEqual(m.web_decide(sid, token, m.csrf_for(secret, token, fingerprint), "approve")["state"], "queued")
        async with self.http() as http:
            http.cookies.set(m.COOKIE, sid, domain="mcp.example.invalid", path="/approvals")
            status_page = await http.get("/approvals/" + token)
            self.assertIn("/withdraw", status_page.text)
            self.assertEqual(status_page.headers["referrer-policy"], "strict-origin")
            form = {"origin": ORIGIN, "content-type": "application/x-www-form-urlencoded"}
            for name, headers, body in (
                    ("cross-origin", {**form, "origin": "https://evil.example"}, "csrf=" + m.csrf_for(secret, token, "withdraw") + "&decision=withdraw"),
                    ("approval csrf reused", form, "csrf=" + m.csrf_for(secret, token, fingerprint) + "&decision=withdraw"),
                    ("wrong decision", form, "csrf=" + m.csrf_for(secret, token, "withdraw") + "&decision=approve")):
                with self.subTest(case=name):
                    r = await http.post("/approvals/" + token + "/withdraw", content=body, headers=headers)
                    self.assertEqual(r.status_code, 403)
                    self.assertEqual(core.status(token)["state"], "queued")
            ok = await http.post("/approvals/" + token + "/withdraw", content="csrf=" + m.csrf_for(secret, token, "withdraw") + "&decision=withdraw", headers=form)
            self.assertEqual(ok.status_code, 303)
        self.assertEqual(core.status(token)["state"], "rejected")
        self.assertEqual(core.job_status(token)["result"]["outcome"], "cancelled_before_execution")
        with self.assertRaises(ValueError):
            m.web_withdraw(token)
        executing = core.prepare_shell("node-a", "hostname")
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='executing' WHERE id=?", (executing["id"],))
        with self.assertRaises(ValueError):
            m.web_withdraw(executing["id"])


if __name__ == "__main__":
    unittest.main()
