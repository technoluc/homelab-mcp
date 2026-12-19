"""Pure client-compatibility policy; stdlib-only, no FastMCP runtime."""
import unittest
from types import SimpleNamespace

import client_compat as cc


class ClientFamilyTests(unittest.TestCase):
    def test_fixed_labels_never_echo_raw_names(self):
        for raw, family in (("codex-mcp-client", "codex"), ("Codex", "codex"), ("claude-code", "claude-code"),
                            ("openai-mcp", "chatgpt"), ("ChatGPT", "chatgpt"), ("claude-ai", "claude"),
                            ("my <script>", "other"), ("openbot", "openbot"), ("OpenBot-probe", "openbot"), ("", "unknown"), (None, "unknown"), (42, "unknown")):
            with self.subTest(raw=raw):
                self.assertEqual(cc.client_family(raw), family)


class OAuthFamilyTests(unittest.TestCase):
    def test_default_and_explicit_families(self):
        self.assertEqual(cc.oauth_clients(""), cc.DEFAULT_OAUTH_CLIENTS)
        self.assertEqual(cc.oauth_clients(" Codex , chatgpt,codex "), ("codex", "chatgpt"))
        default = cc.oauth_redirect_patterns("")
        self.assertEqual(len(default), len(set(default)))
        self.assertNotIn("https://claude.ai/api/mcp/auth_callback", default)
        self.assertIn("https://claude.ai/api/mcp/auth_callback", cc.oauth_redirect_patterns("claude"))
        for pattern in default:
            self.assertFalse(pattern.startswith("http://") and "localhost" not in pattern and "127.0.0.1" not in pattern)

    def test_openbot_family_is_opt_in_and_exact(self):
        self.assertNotIn("openbot", cc.DEFAULT_OAUTH_CLIENTS)
        default = cc.oauth_redirect_patterns("")
        self.assertNotIn("http://127.0.0.1/mcp-auth", default)
        patterns = cc.oauth_redirect_patterns("openbot")
        self.assertIn("http://127.0.0.1/mcp-auth", patterns)
        for pattern in patterns:
            self.assertNotIn("*", pattern)
            self.assertTrue(pattern.startswith(("http://127.0.0.1/", "http://localhost/")))  # loopback only

    def test_unknown_or_empty_explicit_value_fails_closed(self):
        for value in ("chatgpt,unknown", "*", ",", "localhost"):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                cc.oauth_clients(value)


class ProfileTests(unittest.TestCase):
    def ctx(self, *, name=None, ui=False, meta=None, elicitation=False, version=None):
        info = SimpleNamespace(name=name) if name else None
        session = SimpleNamespace(client_params=SimpleNamespace(client_info=info),
                                  client_capabilities=SimpleNamespace(elicitation=object() if elicitation else None))
        return SimpleNamespace(session=session, request_context=SimpleNamespace(meta=meta or {}, protocol_version=version),
                               client_supports_extension=lambda ident: ui and ident == cc.UI_EXTENSION,
                               client_extension_settings=lambda ident: None)

    def test_ui_detection(self):
        self.assertEqual(cc.profile(self.ctx(ui=True))["ui_basis"], "ui_extension_announced")
        self.assertEqual(cc.profile(self.ctx(meta={"openai/locale": "nl-NL"}))["ui_basis"], "chatgpt_host_metadata")
        self.assertEqual(cc.profile(self.ctx(name="openai-mcp"))["ui_basis"], "chatgpt_client")
        text = cc.profile(self.ctx(name="codex-mcp-client", elicitation=True))
        self.assertEqual((text["client"], text["ui"], text["elicitation"]), ("codex", False, True))
        self.assertEqual(text["elicitation_basis"], "client_capability_declared")
        modern = cc.profile(self.ctx(name="claude-code", elicitation=True, version="2026-07-28"))
        self.assertEqual((modern["elicitation"], modern["elicitation_basis"]), (False, "unavailable_in_protocol"))
        self.assertEqual(modern["client_basis"], "self_reported_client_info")
        self.assertIs(modern["tasks"], False)
        none = cc.profile(SimpleNamespace(request_context=None))
        self.assertIsNone(none["ui"])

    def test_declared_elicitation_modes_are_evidence_only(self):
        modes = cc.declared_elicitation_modes
        self.assertEqual(modes(None), [])
        self.assertEqual(modes(SimpleNamespace(elicitation=None)), [])
        # An empty elicitation object means form only (spec backwards compatibility).
        self.assertEqual(modes(SimpleNamespace(elicitation=SimpleNamespace(form=None, url=None))), ["form"])
        self.assertEqual(modes(SimpleNamespace(elicitation=SimpleNamespace(form=None, url=object()))), ["url"])
        self.assertEqual(modes(SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=object()))), ["form", "url"])
        url_modern = self.ctx(name="claude-code", version="2026-07-28")
        url_modern.session.client_capabilities = SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=object()))
        profile = cc.profile(url_modern)
        self.assertEqual(profile["elicitation_modes_declared"], ["form", "url"])
        # The usable-channel fields are unchanged: nothing branches on the declaration.
        self.assertEqual((profile["elicitation"], profile["elicitation_basis"]), (False, "unavailable_in_protocol"))
        self.assertEqual(cc.profile(self.ctx(name="codex-mcp-client"))["elicitation_modes_declared"], [])
        self.assertNotIn("elicitation_modes_declared", cc.profile(SimpleNamespace(request_context=None)))

    def test_chatgpt_report_default_characterisation(self):
        """Characterises the unchanged report default (no behaviour change). A widget client gets the
        card-driven chat report only when it is recognised as ChatGPT by clientInfo, or by openai/*
        request metadata when it does not announce the UI extension itself. A client that announces
        the UI extension with an unrecognised clientInfo gets the job_wait instruction instead
        (observed with ChatGPT on 2026-12-18: auto_report false, job_wait used, one follow-up path).
        Fourth value: the card asks the chat to end its turn (card-driven report) instead of job_wait."""
        def present(ctx):
            prof = cc.profile(ctx)
            out = cc.approval_presentation("a" * 32, prof, ui_enabled=True, web_enabled=True,
                                           approval_url="https://mcp.example.invalid/approvals/x")
            return prof["client"], prof["ui_basis"], out["report_default"], "END YOUR TURN" in out["approval"]
        meta = {"openai/locale": "nl-NL"}
        self.assertEqual(present(self.ctx(name="openai-mcp", ui=True)), ("chatgpt", "ui_extension_announced", True, True))
        self.assertEqual(present(self.ctx(name=None, meta=meta)), ("unknown", "chatgpt_host_metadata", True, True))
        self.assertEqual(present(self.ctx(name="openai-mcp")), ("chatgpt", "chatgpt_client", True, True))
        # The observed case: UI extension announced, clientInfo not recognisable, openai/* metadata present.
        self.assertEqual(present(self.ctx(name=None, ui=True, meta=meta)), ("unknown", "ui_extension_announced", False, False))
        self.assertEqual(present(self.ctx(name="some-host", ui=True, meta=meta)), ("other", "ui_extension_announced", False, False))
        # Observed with ChatGPT on 2026-12-18 (auth_check): clientInfo maps to codex and the UI
        # extension is announced. Codex-family clients keep the job_wait path (one follow-up path;
        # autonomous continuation was confirmed live), the card's report box stays available.
        self.assertEqual(present(self.ctx(name="codex-mcp-client", ui=True)), ("codex", "ui_extension_announced", False, False))
        self.assertEqual(present(self.ctx(name="codex-mcp-client", ui=True, meta=meta)), ("codex", "ui_extension_announced", False, False))
        # Text-only clients keep the link plus job_wait.
        self.assertEqual(present(self.ctx(name="claude-code"))[2:], (False, False))

    def test_app_only_marker(self):
        self.assertTrue(cc.is_app_only({"ui": {"visibility": ["app"]}}))
        for meta in (None, {}, {"ui": {"visibility": ["model", "app"]}}, {"ui": {"resourceUri": "ui://x"}}, {"ui": "app"}):
            self.assertFalse(cc.is_app_only(meta))


class PresentationTests(unittest.TestCase):
    def test_channels(self):
        url = "https://mcp.example.invalid/approvals/abc"
        widget = cc.approval_presentation("abc", {"ui": True}, ui_enabled=True, web_enabled=True, approval_url=url)
        self.assertEqual(widget["approval_primary"], "widget")
        self.assertIn("job_wait", widget["approval"])
        self.assertIn("abc", widget["approval"])
        unknown = cc.approval_presentation("abc", {"ui": None}, ui_enabled=True, web_enabled=True, approval_url=url)
        self.assertEqual(unknown["approval_primary"], "widget")
        text = cc.approval_presentation("abc", {"ui": False, "client": "codex"}, ui_enabled=True, web_enabled=True, approval_url=url)
        self.assertEqual(text["approval_primary"], "owner_web_review")
        self.assertIn("abc", text["approval"])
        self.assertEqual(text["approval_channels"][1], {"kind": "owner_web_review", "available": True, "url": url})
        self.assertFalse(text["approval_channels"][0]["available"])
        none = cc.approval_presentation("abc", {"ui": False}, ui_enabled=True, web_enabled=False, approval_url=None)
        self.assertEqual(none["approval_primary"], "server_cli")
        disabled = cc.approval_presentation("abc", {"ui": True}, ui_enabled=False, web_enabled=True, approval_url=url)
        self.assertEqual(disabled["approval_primary"], "owner_web_review")
        for result in (widget, text, none):
            self.assertNotIn("nonce", str(result).lower())

    def test_report_default_only_for_chatgpt_widget(self):
        # 0.12.4 DEF-01: ChatGPT ends its turn while job_wait is pending, so the card
        # asks for the report itself by default; Claude keeps the job_wait loop.
        url = "https://mcp.example.invalid/approvals/abc"
        chatgpt = cc.approval_presentation("abc", {"ui": True, "client": "chatgpt"}, ui_enabled=True, web_enabled=True, approval_url=url)
        self.assertIs(chatgpt["report_default"], True)
        # 0.12.5: one continuation path; the card's report turn continues, no job_wait loop.
        self.assertIn("END YOUR TURN", chatgpt["approval"])
        self.assertIn("do not call job_wait in a loop", chatgpt["approval"])
        # Without clientInfo, openai/* metadata still identifies ChatGPT (0.12.4 step 1).
        meta_only = cc.approval_presentation("abc", {"ui": True, "client": "unknown", "ui_basis": "chatgpt_host_metadata"},
                                             ui_enabled=True, web_enabled=True, approval_url=url)
        self.assertIs(meta_only["report_default"], True)
        mcp_apps = cc.approval_presentation("abc", {"ui": True, "client": "unknown", "ui_basis": "ui_extension_announced"},
                                            ui_enabled=True, web_enabled=True, approval_url=url)
        self.assertIs(mcp_apps["report_default"], False)
        for client in ("claude", "claude-code", "codex", "unknown"):
            with self.subTest(client=client):
                other = cc.approval_presentation("abc", {"ui": True, "client": client}, ui_enabled=True, web_enabled=True, approval_url=url)
                self.assertIs(other["report_default"], False)
                self.assertIn("no chat report by default", other["approval"])
                self.assertIn("if your job_wait schema has that parameter", other["approval"])
        web_only = cc.approval_presentation("abc", {"ui": False, "client": "chatgpt"}, ui_enabled=True, web_enabled=True, approval_url=url)
        self.assertIs(web_only["report_default"], False)


if __name__ == "__main__":
    unittest.main()


class OAuthRegistrationIdentityTests(unittest.TestCase):
    """0.13.3: the OAuth registration, not clientInfo, labels OpenBot (its Claude Code CLI says claude-code)."""

    def test_registration_labels(self):
        for client_id, uris, family in (
                ("https://chatgpt.com/oauth/abc/client.json", (), "chatgpt"),
                ("https://claude.ai/oauth/mcp-oauth-client-metadata", (), "claude"),
                ("https://example.com/client.json", (), "other"),
                ("uuid-1", ("http://127.0.0.1:28417/mcp-auth",), "openbot"),
                ("uuid-2", ("http://localhost:9/mcp-auth", "http://127.0.0.1:9/mcp-auth"), "openbot"),
                ("uuid-3", ("http://localhost:33418/callback",), "loopback"),
                ("uuid-4", ("http://127.0.0.1:9/mcp-auth", "http://127.0.0.1:9/callback"), "openbot"),
                ("uuid-4b", ("http://localhost:9/callback", "http://127.0.0.1:9/callback"), "loopback"),
                ("uuid-5", ("https://chatgpt.com/connector_platform_oauth_redirect",), "chatgpt"),
                ("uuid-6", ("https://attacker.example/mcp-auth",), "other"),
                ("uuid-7", ("http://192.0.2.1/mcp-auth",), "other"),
                ("uuid-8", (), "unknown"), ("", (), "unknown"), (None, (), "unknown")):
            with self.subTest(client_id=client_id, uris=uris):
                self.assertEqual(cc.oauth_client_family(client_id, uris), family)

    def test_default_outside_a_request_is_unknown(self):
        self.assertEqual(cc.oauth_client(), "unknown")

    def text(self, oauth_client, client="claude-code"):
        prof = {"client": client, "ui": False, "ui_basis": "not_announced", "oauth_client": oauth_client}
        return cc.approval_presentation("A1", prof, ui_enabled=True, web_enabled=True,
                                        approval_url="https://mcp.example/approvals/A1")

    def test_openbot_gets_one_explicit_job_wait_sentence_and_nothing_else_changes(self):
        base = self.text("loopback")
        openbot = self.text("openbot")
        self.assertTrue(openbot["approval"].startswith(base["approval"]))
        self.assertIn("do not end your turn", openbot["approval"])
        self.assertIn("call job_wait now", openbot["approval"])
        self.assertIn("complete approval_url as plain text", openbot["approval"])
        self.assertNotIn("END YOUR TURN", openbot["approval"])
        for key in ("approval_primary", "approval_channels", "report_default", "client_profile"):
            self.assertEqual(openbot[key], base[key], key)
        self.assertFalse(openbot["report_default"])
        # Other registrations keep the exact 0.13.2 text.
        for other in ("loopback", "chatgpt", "claude", "other", "unknown", None):
            self.assertEqual(self.text(other)["approval"], base["approval"])

    def test_widget_clients_are_untouched_by_the_openbot_label(self):
        prof = {"client": "chatgpt", "ui": True, "ui_basis": "chatgpt_client", "oauth_client": "openbot"}
        plain = dict(prof, oauth_client="chatgpt")
        a = cc.approval_presentation("A1", prof, ui_enabled=True, web_enabled=True, approval_url="https://x.example/a")
        b = cc.approval_presentation("A1", plain, ui_enabled=True, web_enabled=True, approval_url="https://x.example/a")
        self.assertEqual(a, b)


class OAuthClientIdentityMiddlewareTests(unittest.TestCase):
    def test_label_is_set_for_the_request_only_and_failures_stay_unknown(self):
        import asyncio, sys, types
        seen = []

        class Provider:
            calls = 0
            async def get_client(self, client_id):
                Provider.calls += 1
                if client_id == "boom":
                    raise RuntimeError("store down")
                return SimpleNamespace(redirect_uris=["http://127.0.0.1:5/mcp-auth"])

        token = SimpleNamespace(client_id="uuid-ob")
        deps = types.ModuleType("fastmcp.server.dependencies")
        deps.get_access_token = lambda: token
        saved = {k: sys.modules.get(k) for k in ("fastmcp", "fastmcp.server", "fastmcp.server.dependencies")}
        sys.modules.setdefault("fastmcp", types.ModuleType("fastmcp"))
        sys.modules.setdefault("fastmcp.server", types.ModuleType("fastmcp.server"))
        sys.modules["fastmcp.server.dependencies"] = deps
        cc._OAUTH_CLIENT_CACHE.clear()
        try:
            mw = cc.OAuthClientIdentity(Provider())

            async def call_next(ctx):
                seen.append(cc.oauth_client())
                return "ok"

            self.assertEqual(asyncio.run(mw.on_request(None, call_next)), "ok")
            asyncio.run(mw.on_request(None, call_next))
            token.client_id = "boom"
            asyncio.run(mw.on_request(None, call_next))
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
            cc._OAUTH_CLIENT_CACHE.clear()
        self.assertEqual(seen, ["openbot", "openbot", "unknown"])
        self.assertEqual(Provider.calls, 2)  # cached once per client_id
        self.assertEqual(cc.oauth_client(), "unknown")


class PresentedRegistrationTests(unittest.TestCase):
    """0.14.0 live finding: the label must follow the client's own JWT, not the upstream identity."""
    def run_resolve(self, header, upstream="upstream-app", reference=None):
        import asyncio, sys, types
        class Provider:
            _upstream_client_id = "upstream-app"
            def _signed_reference(self, raw, use):
                return reference(raw, use) if reference else None
            async def get_client(self, client_id):
                if client_id == "uuid-ob":
                    return SimpleNamespace(redirect_uris=["http://127.0.0.1:28417/mcp-auth", "http://127.0.0.1:28417/callback"])
                if client_id == "upstream-app":
                    return SimpleNamespace(redirect_uris=["http://localhost"])
                return None
        deps = types.ModuleType("fastmcp.server.dependencies")
        deps.get_access_token = lambda: SimpleNamespace(client_id=upstream)
        deps.get_http_request = lambda: SimpleNamespace(headers={"authorization": header} if header else {})
        saved = {k: sys.modules.get(k) for k in ("fastmcp", "fastmcp.server", "fastmcp.server.dependencies")}
        sys.modules.setdefault("fastmcp", types.ModuleType("fastmcp"))
        sys.modules.setdefault("fastmcp.server", types.ModuleType("fastmcp.server"))
        sys.modules["fastmcp.server.dependencies"] = deps
        cc._OAUTH_CLIENT_CACHE.clear()
        try:
            return asyncio.run(cc.OAuthClientIdentity(Provider())._resolve())
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
            cc._OAUTH_CLIENT_CACHE.clear()

    def test_openbot_registration_behind_the_proxy(self):
        ref = lambda raw, use: {"client_id": "uuid-ob", "jti": "j"} if raw == "jwt-ob" and use == "access" else None
        self.assertEqual(self.run_resolve("Bearer jwt-ob", reference=ref), "openbot")

    def test_upstream_identity_alone_is_unknown_not_loopback(self):
        self.assertEqual(self.run_resolve("Bearer forged"), "unknown")
        self.assertEqual(self.run_resolve(""), "unknown")
        self.assertEqual(self.run_resolve("Basic abc"), "unknown")

    def test_reference_check_failure_is_unknown(self):
        def boom(raw, use):
            raise RuntimeError("bad")
        self.assertEqual(self.run_resolve("Bearer x", reference=boom), "unknown")
