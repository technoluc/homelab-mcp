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
