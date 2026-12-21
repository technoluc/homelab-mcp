"""Cross-client contract with the real FastMCP runtime, in-memory transport only.

Text-only clients (Codex, Claude Code, generic MCP clients) and widget clients
(ChatGPT) use the same backend, ledger and human-only approval paths. Only the
presentation differs. Disposable ledger; no worker, SSH or network.
"""
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
from runtime_security import ENV

UI = "io.modelcontextprotocol/ui"
APP_ONLY = {"approval_decide", "job_notification_claim", "job_notification_result",
            "homelab_center_page", "homelab_transfer_cancel_confirm", "homelab_action_cancel_confirm"}


def approval_tokens(token):
    with core.transaction() as db:
        db.execute('CREATE TABLE IF NOT EXISTS approval_tokens (id TEXT PRIMARY KEY, digest TEXT NOT NULL)')
        return db.execute('SELECT COUNT(*) FROM approval_tokens WHERE id=?', (token,)).fetchone()[0]


class CrossClientTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.env = patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": self.directory.name}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.data = patch.object(core, "DATA", Path(self.directory.name))
        self.data.start()
        self.addCleanup(self.data.stop)
        import server
        self.server = server

    def client(self, name=None, ui=False, mode="auto"):
        from fastmcp import Client
        from mcp.client import advertise
        from mcp.types import Implementation
        kwargs = {"mode": mode}
        if name:
            kwargs["client_info"] = Implementation(name=name, version="0.0.0-test")
        if ui:
            kwargs["extensions"] = [advertise(UI, {"mimeTypes": ["text/html;profile=mcp-app"]})]
        return Client(self.server.mcp, **kwargs)

    def _concurrency_probe(self, value, state=None):
        state = state if state is not None else {"active": 0, "peak": 0, "lock": threading.Lock()}
        lock = state["lock"]
        def call(*args, **kwargs):
            with lock:
                state["active"] += 1
                state["peak"] = max(state["peak"], state["active"])
            time.sleep(0.05)
            with lock:
                state["active"] -= 1
            return value(*args)
        return call, state

    async def test_homelab_overview_is_compact_read_only_and_cardless_for_every_client(self):
        # v0.15 E4: one call instead of auth_check + infra_health + infra_inventory + approval_inbox + jobs_list.
        import core
        for name, ui in (("claude-code", False), ("codex-mcp-client", False), ("openai-mcp", True)):
            with self.subTest(client=name):
                async with self.client(name, ui=ui) as client:
                    tool = next(t for t in await client.list_tools() if t.name == "homelab_overview")
                    self.assertTrue(tool.annotations.readOnlyHint)
                    self.assertEqual(set(tool.inputSchema.get("properties", {})), set())
                    with patch.object(core, "run", side_effect=AssertionError("no SSH")):
                        result = (await client.call_tool("homelab_overview", {})).structured_content
                    self.assertEqual(set(result), {"schema", "identity", "note", "snapshot", "work"} | ({"cup"} if "cup" in result else set()))
                    self.assertIn(result["snapshot"]["status"], ("unavailable", "ok", "partial"))
                    self.assertEqual(set(result["work"]), {"pending_approvals", "queued", "executing", "open_approvals", "more_open_approvals"})
                    self.assertNotIn("approval_url", str(result))
                    self.assertLess(len(json.dumps(result)), 4000)

    async def test_v015_parallel_reads_keep_results_and_sequential_fallback(self):
        """E2: managed-host reads run concurrently with identical results; other hosts stay sequential."""
        run, state = self._concurrency_probe(lambda host, argv: {"host": host, "argv": argv, "exit_code": 0})
        clock, _ = self._concurrency_probe(lambda host: {"utc": 1, "host": host}, state)
        sequential = {}
        with patch.object(self.server, "run", side_effect=run), \
             patch.object(self.server.diagnostics, "host_clock", side_effect=clock):
            async with self.client("claude-code") as client:
                managed = (await client.call_tool("server_status", {"host": "node-a"})).structured_content
                self.assertGreater(state["peak"], 1)
                state["peak"] = 0
                sequential = (await client.call_tool("server_status", {"host": "qnap"})).structured_content
                self.assertEqual(state["peak"], 1)
        self.assertEqual(list(managed), ["uptime", "memory", "disk", "clock"])
        self.assertEqual(managed["memory"], {"host": "node-a", "argv": ["free", "-h"], "exit_code": 0})
        self.assertEqual(managed["clock"], {"utc": 1, "host": "node-a"})
        self.assertEqual(list(sequential), list(managed))
        # Real NAS path (host_clock not patched) still fails as before, after the same three reads.
        run, state = self._concurrency_probe(lambda host, argv: {"host": host, "argv": argv, "exit_code": 0})
        with patch.object(self.server, "run", side_effect=run):
            async with self.client("claude-code") as client:
                with self.assertRaises(Exception):
                    await client.call_tool("server_status", {"host": "qnap"})
        self.assertEqual(state["peak"], 1)

        uuid = "abcdefghijklmnopqrstuvwx"
        svc, state = self._concurrency_probe(lambda u: {"uuid": u})
        snap, _ = self._concurrency_probe(lambda h, u: [{"host": h, "uuid": u}], state)
        with patch.object(self.server.coolify_ops, "service", side_effect=svc), \
             patch.object(self.server.coolify_ops, "snapshot", side_effect=snap):
            async with self.client("claude-code") as client:
                result = (await client.call_tool("coolify_service_status", {"host": "paas-1", "service_uuid": uuid})).structured_content
                self.assertGreater(state["peak"], 1)
                state["peak"] = 0
                await client.call_tool("coolify_service_status", {"host": "not-configured", "service_uuid": uuid})
                self.assertEqual(state["peak"], 1)
        self.assertEqual(result, {"service": {"uuid": uuid}, "containers": [{"host": "paas-1", "uuid": uuid}]})
        # 0.16.5 acceptance: placement says whether the service is on this host's Coolify server.
        mapped = self.server.batch_ops.COOLIFY_SERVERS["paas-1"]
        for server_uuid, placement in ((mapped, "match"), ("z" * 24, "server_mismatch")):
            with patch.object(self.server.coolify_ops, "service", return_value={"uuid": uuid, "server_uuid": server_uuid}), \
                 patch.object(self.server.coolify_ops, "snapshot", return_value=[]):
                async with self.client("claude-code") as client:
                    r = (await client.call_tool("coolify_service_status", {"host": "paas-1", "service_uuid": uuid})).structured_content
            self.assertEqual(r["placement"], placement)

    async def test_release_identity_separates_software_and_config(self):
        software = "0123456789abcdef0123456789abcdef01234567"
        cases = (
            ({}, None, None),
            ({"HOMELAB_SOFTWARE_COMMIT": software, "SOURCE_COMMIT": "89abcdef0123"}, software[:12], "89abcdef0123"),
            ({"HOMELAB_SOFTWARE_COMMIT": "not-a-commit", "SOURCE_COMMIT": "zz"}, None, None),
            ({"HOMELAB_SOFTWARE_COMMIT": software[:12]}, None, None),  # release builds pass the full SHA
        )
        for extra, expected_software, expected_config in cases:
            with self.subTest(extra=sorted(extra)), patch.dict(os.environ, extra):
                async with self.client("codex-mcp-client") as client:
                    result = (await client.call_tool("auth_check", {})).structured_content
                identity = result["identity"]
                self.assertEqual(identity["software_version"], result["version"])
                self.assertEqual(identity["software_commit"], expected_software)
                self.assertEqual(identity["config_commit"], expected_config)
                self.assertIn("build", result)  # unchanged field, kept for existing readers

    async def test_proxmox_guest_info_is_read_only_for_every_client(self):
        for name, ui in (("claude-code", False), ("codex-mcp-client", False), ("openai-mcp", True)):
            with self.subTest(client=name):
                async with self.client(name, ui=ui) as client:
                    tool = next(t for t in await client.list_tools() if t.name == "proxmox_guest_info")
                    self.assertTrue(tool.annotations.readOnlyHint)
                    self.assertEqual(set(tool.inputSchema["properties"]), {"cluster_slot", "vmid", "sections"})
                    self.assertNotIn("exec", str(tool.inputSchema))
                    args = {"cluster_slot": "1", "vmid": 118}
                    with patch.dict(os.environ, {"HOMELAB_QGA_INFO": ""}):
                        result = (await client.call_tool("proxmox_guest_info", args)).structured_content
                    self.assertEqual(result["status"], "policy_disabled")  # off until enabled centrally
                    with patch.dict(os.environ, {"HOMELAB_QGA_INFO": "on"}):
                        result = (await client.call_tool("proxmox_guest_info", args)).structured_content
                    self.assertEqual(result["status"], "not_configured")  # no Proxmox slot in this environment
                    for bad in ({"cluster_slot": "1", "vmid": 118, "sections": ["file-read"]},
                                {"cluster_slot": "1", "vmid": 5}, {"cluster_slot": "1", "vmid": 118, "node": "hv-2"}):
                        with self.assertRaises(Exception):
                            await client.call_tool("proxmox_guest_info", bad)

    async def test_proxmox_guest_check_is_policy_gated_for_every_client(self):
        for name, ui in (("claude-code", False), ("codex-mcp-client", False), ("openai-mcp", True)):
            with self.subTest(client=name):
                async with self.client(name, ui=ui) as client:
                    tool = next(t for t in await client.list_tools() if t.name == "proxmox_guest_check")
                    self.assertTrue(tool.annotations.readOnlyHint)
                    self.assertEqual(set(tool.inputSchema["properties"]), {"cluster_slot", "vmid", "profile", "unit", "lines"})
                    args = {"cluster_slot": "1", "vmid": 118, "profile": "failed_units"}
                    # Default: off (new guest-root capability). Nothing sent, no card.
                    with patch.dict(os.environ, {"HOMELAB_QGA_PROFILES": ""}):
                        result = (await client.call_tool("proxmox_guest_check", args)).structured_content
                    self.assertEqual(result["status"], "policy_disabled")
                    self.assertNotIn("approval_url", result)
                    # Enabled centrally with one word; no cluster is configured here: still nothing sent, no card.
                    with patch.dict(os.environ, {"HOMELAB_QGA_PROFILES": "default"}):
                        result = (await client.call_tool("proxmox_guest_check", args)).structured_content
                    self.assertEqual(result["status"], "not_configured")
                    self.assertNotIn("approval_url", result)
                    for bad in ({"cluster_slot": "1", "vmid": 118, "profile": "exec"},
                                {"cluster_slot": "1", "vmid": 118, "profile": "service_status", "unit": "x;id"},
                                {"cluster_slot": "1", "vmid": 118, "profile": "journal_tail", "unit": "a.service", "lines": 500},
                                {"cluster_slot": "1", "vmid": 118, "profile": "failed_units", "argv": ["sh"]}):
                        with self.assertRaises(Exception):
                            await client.call_tool("proxmox_guest_check", bad)

    async def test_text_only_clients_get_web_review_and_no_capability(self):
        for name, family in (("codex-mcp-client", "codex"), ("claude-code", "claude-code"), (None, "unknown")):
            for mode in ("legacy", "2026-07-28"):
                with self.subTest(client=family, mode=mode):
                    async with self.client(name, mode=mode) as client:
                        profile = (await client.call_tool("auth_check", {})).structured_content["client_profile"]
                        self.assertIs(profile["ui"], False)
                        if name and mode == "legacy":
                            self.assertEqual(profile["client"], family)
                        if mode != "legacy":
                            self.assertEqual((profile["elicitation"], profile["elicitation_basis"]), (False, "unavailable_in_protocol"))
                        self.assertIsInstance(profile["elicitation_modes_declared"], list)
                        names = {t.name for t in await client.list_tools()}
                        self.assertFalse(APP_ONLY & names, "private widget callback offered to a text-only client")
                        self.assertTrue({"ssh_exec", "job_wait", "job_progress", "approval_link"} <= names)
                        result = await client.call_tool("ssh_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test"})
                        action = result.structured_content
                        self.assertEqual(action["approval_primary"], "owner_web_review")
                        self.assertTrue(action["approval_url"].startswith(ENV["PUBLIC_URL"] + "/approvals/"))
                        self.assertIn("approval_url", action["approval"])
                        self.assertNotIn("approval_nonce", result.meta or {})
                        self.assertNotIn("mobile_hint", action)
                        self.assertEqual(approval_tokens(action["id"]), 0)
                        self.assertEqual(core.status(action["id"])["state"], "pending")
                        with self.assertRaises(Exception):
                            await client.call_tool("approval_decide", {"action_id": action["id"],
                                                   "approval_token": "x" * 43, "decision": "approve"})
                        self.assertEqual(core.status(action["id"])["state"], "pending")
                        # Reopening for review never leaks a capability either.
                        reopened = await client.call_tool("approval_card", {"action_id": action["id"]})
                        self.assertNotIn("approval_nonce", reopened.meta or {})
                        self.assertEqual(approval_tokens(action["id"]), 0)

    async def test_widget_client_keeps_native_card(self):
        for mode in ("legacy", "2026-07-28"):
            with self.subTest(mode=mode):
                async with self.client("openai-mcp", ui=True, mode=mode) as client:
                    names = {t.name for t in await client.list_tools()}
                    self.assertTrue(APP_ONLY <= names)
                    result = await client.call_tool("ssh_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test"})
                    action = result.structured_content
                    self.assertEqual(action["approval_primary"], "widget")
                    nonce = result.meta["approval_nonce"]
                    self.assertEqual(len(nonce), 43)
                    self.assertNotIn(nonce, str(result.content))
                    self.assertNotIn(nonce, str(action))
                    self.assertEqual(approval_tokens(action["id"]), 1)
                    self.assertIn("approval_url", action)

    async def test_text_only_without_web_review_reports_no_channel(self):
        with patch.dict(os.environ, {"WEB_APPROVALS_ENABLED": "false"}):
            async with self.client("codex-mcp-client") as client:
                result = await client.call_tool("ssh_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test"})
                action = result.structured_content
                self.assertEqual(action["approval_primary"], "server_cli")
                self.assertNotIn("approval_url", action)
                self.assertNotIn("approval_nonce", result.meta or {})
                self.assertEqual(core.status(action["id"])["state"], "pending")

    async def test_job_wait_observes_change_and_elapsed_window(self):
        async with self.client("claude-code") as client:
            action = (await client.call_tool("ssh_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test"})).structured_content
            token = action["id"]
            def reject_later():
                time.sleep(1.2)
                with core.transaction() as db:
                    db.execute("UPDATE actions SET state='rejected' WHERE id=?", (token,))
            worker = threading.Thread(target=reject_later)
            worker.start()
            started = time.monotonic()
            waited = (await client.call_tool("job_wait", {"action_id": token, "timeout": 10})).structured_content
            worker.join()
            self.assertLess(time.monotonic() - started, 8)
            self.assertEqual(waited["state"], "rejected")
            self.assertEqual(waited["wait"], {"changed": True, "from_state": "pending", "from_stage": "pending"})
            other = (await client.call_tool("ssh_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test"})).structured_content
            with core.transaction() as db:
                db.execute("UPDATE actions SET expires=? WHERE id=?", (int(time.time()) - 1, other["id"]))
            lapsed = (await client.call_tool("job_wait", {"action_id": other["id"], "timeout": 5})).structured_content
            self.assertTrue(lapsed["wait"]["approval_window_elapsed"])
            started = time.monotonic()
            final = (await client.call_tool("job_wait", {"action_id": token, "timeout": 10})).structured_content
            self.assertLess(time.monotonic() - started, 3)
            self.assertFalse(final["wait"]["changed"])
            self.assertTrue(final["wait"]["terminal"])
            # 0.12.4: a transition between two calls is reported when the client passes its last seen state.
            missed = (await client.call_tool("job_wait", {"action_id": token, "timeout": 10, "last_seen_state": "pending"})).structured_content
            self.assertEqual(missed["state"], "rejected")
            self.assertEqual(missed["wait"], {"changed": True, "from_state": "pending", "from_stage": None, "changed_before_call": True, "terminal": True})
            same = (await client.call_tool("job_wait", {"action_id": token, "timeout": 10, "last_seen_state": "rejected"})).structured_content
            self.assertFalse(same["wait"]["changed"])
            with self.assertRaises(Exception):
                await client.call_tool("job_wait", {"action_id": token, "timeout": 5, "last_seen_state": "bogus"})
            for bad in (0, 51, -1):
                with self.subTest(timeout=bad), self.assertRaises(Exception):
                    await client.call_tool("job_wait", {"action_id": token, "timeout": bad})
            # v0.15 E3: detail defaults to full (unchanged); compact keeps state, stage, result, report and wait.
            progress_default = (await client.call_tool("job_progress", {"action_id": token})).structured_content
            progress_full = (await client.call_tool("job_progress", {"action_id": token, "detail": "full"})).structured_content
            self.assertNotIn("detail", progress_default)
            self.assertEqual(progress_default.keys(), progress_full.keys())
            compact = (await client.call_tool("job_progress", {"action_id": token, "detail": "compact"})).structured_content
            for key in ("state", "stage", "result", "report", "details", "expires"):
                self.assertEqual(compact[key], progress_default[key], key)
            self.assertEqual(compact["detail"]["level"], "compact")
            waited_compact = (await client.call_tool("job_wait", {"action_id": token, "timeout": 5, "detail": "compact"})).structured_content
            self.assertTrue(waited_compact["wait"]["terminal"])
            self.assertEqual(waited_compact["detail"]["level"], "compact")
            for tool in ("job_wait", "job_progress"):
                with self.subTest(detail_tool=tool), self.assertRaises(Exception):
                    await client.call_tool(tool, {"action_id": token, "timeout": 5, "detail": "raw"} if tool == "job_wait" else {"action_id": token, "detail": "raw"})

    async def test_prompts_reference_only_public_tools_for_every_client(self):
        import re
        expected = {"homelab_status", "homelab_diagnose", "homelab_updates", "homelab_follow_job", "homelab_upload"}
        for name, ui in (("claude-code", False), ("codex-mcp-client", False), ("openai-mcp", True)):
            with self.subTest(client=name):
                async with self.client(name, ui=ui) as client:
                    tools = {t.name for t in await client.list_tools()}
                    prompts = {p.name: p for p in await client.list_prompts()}
                    self.assertEqual(set(prompts), expected)
                    args = {"homelab_diagnose": {"target": "jellyfin"}, "homelab_follow_job": {"action_id": "x" * 32},
                            "homelab_upload": {"host": "node-a", "destination": "~/notes.txt"}}
                    for prompt in expected:
                        text = (await client.get_prompt(prompt, args.get(prompt, {}))).messages[0].content.text
                        mentioned = set(re.findall(r"\b([a-z]+(?:_[a-z]+)+)\b", text)) - {"action_id", "approval_url", "destination_path", "destination_name", "next_offset", "refresh_cup", "upload_url", "in_use", "report_default", "cup_updates"}
                        self.assertTrue(mentioned, prompt)
                        self.assertLessEqual(mentioned, tools, (prompt, mentioned - tools))
                        self.assertIn("human approval", text)
                # Result fields named in prompts must be real fields of a preparation result.
                async with self.client("codex-mcp-client") as client:
                    prepared = (await client.call_tool("ssh_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test"})).structured_content
                    inventory = next(t for t in await client.list_tools() if t.name == "infra_inventory")
                self.assertTrue({"approval_url", "report_default"} <= set(prepared))
                self.assertIn("cup_updates", inventory.inputSchema["properties"]["section"]["enum"])

    async def test_job_wait_reports_wait_progress_without_claiming_completion(self):
        async with self.client("claude-code") as client:
            action = (await client.call_tool("ssh_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test"})).structured_content
            seen = []
            async def on_progress(progress, total, message):
                seen.append((progress, total, message))
            waited = (await client.call_tool("job_wait", {"action_id": action["id"], "timeout": 6},
                                             progress_handler=on_progress)).structured_content
            self.assertFalse(waited["wait"]["changed"])
            self.assertEqual(waited["state"], "pending")
            self.assertTrue(seen)
            for progress, total, message in seen:
                self.assertEqual(total, 6)
                self.assertTrue(0 < progress <= 6)
                self.assertIn("state pending", message)


class CodingClientOAuthRouteTests(unittest.IsolatedAsyncioTestCase):
    """Real HTTP routes of the production app: discovery, DCR and authorize."""

    async def test_discovery_registration_and_authorize_for_coding_clients(self):
        import base64, hashlib, secrets
        import httpx
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": directory}, clear=True), patch.object(core, "DATA", Path(directory)):
                import server
                app = server.mcp.http_app(path="/mcp")
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ENV["PUBLIC_URL"]) as http:
                        unauth = await http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                                                 headers={"accept": "application/json, text/event-stream"})
                        self.assertEqual(unauth.status_code, 401)
                        self.assertIn("resource_metadata", unauth.headers.get("www-authenticate", ""))
                        prm = (await http.get("/.well-known/oauth-protected-resource/mcp")).json()
                        self.assertEqual(prm["authorization_servers"][0].rstrip("/"), ENV["PUBLIC_URL"])
                        meta = (await http.get("/.well-known/oauth-authorization-server")).json()
                        self.assertIn("S256", meta["code_challenge_methods_supported"])
                        self.assertIn("none", meta["token_endpoint_auth_methods_supported"])
                        cases = {"claude-code": "http://localhost:53682/callback",
                                 "codex": "http://127.0.0.1:41234/callback/XuuuHAzzHOni"}
                        for family, redirect in cases.items():
                            with self.subTest(client=family):
                                reg = await http.post("/register", json={
                                    "client_name": family, "redirect_uris": [redirect],
                                    "grant_types": ["authorization_code", "refresh_token"],
                                    "response_types": ["code"], "token_endpoint_auth_method": "none"})
                                self.assertEqual(reg.status_code, 201, reg.text)
                                client_id = reg.json()["client_id"]
                                verifier = secrets.token_urlsafe(48)
                                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                                auth = await http.get("/authorize", params={
                                    "response_type": "code", "client_id": client_id, "redirect_uri": redirect,
                                    "code_challenge": challenge, "code_challenge_method": "S256",
                                    "state": "s" * 32, "scope": "openid offline_access",
                                    "resource": ENV["PUBLIC_URL"] + "/mcp"})
                                # Explicit owner consent first; never straight back to the client.
                                self.assertEqual(auth.status_code, 302, auth.text[:300])
                                self.assertTrue(auth.headers["location"].startswith(ENV["PUBLIC_URL"] + "/consent?"))
                        bad = await http.post("/register", json={
                            "client_name": "elsewhere", "redirect_uris": ["http://198.51.100.10:8080/callback"],
                            "grant_types": ["authorization_code"], "response_types": ["code"],
                            "token_endpoint_auth_method": "none"})
                        self.assertEqual(bad.status_code, 400)


if __name__ == "__main__":
    unittest.main()
