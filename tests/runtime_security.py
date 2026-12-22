"""Run inside the CI image with its real FastMCP dependency, not production."""
import base64
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import auth_config
import core
import mobile_review


ENV = {
    "PUBLIC_URL": "https://mcp.example.invalid",
    "OIDC_ISSUER": "https://id.example.invalid/",
    "OIDC_JWKS_URI": "https://id.example.invalid/jwks",
    "OIDC_AUTH_URL": "https://id.example.invalid/authorize",
    "OIDC_TOKEN_URL": "https://id.example.invalid/token",
    "OIDC_CLIENT_ID": "disposable-client",
    "OIDC_CLIENT_SECRET": "disposable-test-placeholder",
    "OIDC_OWNER_SUB": "disposable-owner",
    "MCP_JWT_SIGNING_KEY": "0123456789abcdef" * 4,  # gitleaks:allow synthetic
    "UI_APPROVALS_ENABLED": "true",
    "WEB_APPROVALS_ENABLED": "true",
}


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


class SignedTokenTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.pem = cls.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()

    def token(self, changes=None, key=None):
        now = int(time.time())
        claims = {"sub": ENV["OIDC_OWNER_SUB"], "iss": ENV["OIDC_ISSUER"],
                  "aud": ENV["OIDC_CLIENT_ID"], "iat": now, "exp": now + 300,
                  "scope": "openid offline_access"}
        claims.update(changes or {})
        message = b".".join(encoded(json.dumps(v).encode()) for v in ({"alg": "RS256", "typ": "JWT"}, claims))
        signature = (key or self.key).sign(message, padding.PKCS1v15(), hashes.SHA256())
        return (message + b"." + encoded(signature)).decode()

    def verifier(self):
        # Static ephemeral key deliberately avoids any real Authentik or JWKS requests.
        return auth_config.OwnerVerifier(owner_sub=ENV["OIDC_OWNER_SUB"], public_key=self.pem,
            issuer=ENV["OIDC_ISSUER"], audience=ENV["OIDC_CLIENT_ID"], algorithm="RS256",
            required_scopes=auth_config.SCOPES)

    async def test_valid_owner(self):
        self.assertIsNotNone(await self.verifier().verify_token(self.token()))

    async def test_negative_claims_signature_and_malformed_token(self):
        cases = [
            ("wrong subject", self.token({"sub": "another-user"})),
            ("missing subject", self.token({"sub": None})),
            ("wrong issuer", self.token({"iss": "https://other.example.invalid/"})),
            ("wrong audience", self.token({"aud": "other-client"})),
            ("expired", self.token({"exp": int(time.time()) - 600})),
            ("missing scope", self.token({"scope": "openid"})),
            ("wrong signature", self.token(key=self.other_key)),
            ("malformed", "not-a-jwt"),
        ]
        for name, token in cases:
            with self.subTest(case=name):
                self.assertIsNone(await self.verifier().verify_token(token))


class ConfigurationTests(unittest.TestCase):
    def test_fail_closed_for_missing_owner_and_bad_urls(self):
        for name, value in [
            ("OIDC_OWNER_SUB", ""), ("OIDC_CLIENT_ID", ""),
            ("OIDC_CLIENT_SECRET", ""), ("MCP_JWT_SIGNING_KEY", "short"),
            ("PUBLIC_URL", "https://mcp.example.invalid/mcp"),
            ("OIDC_ISSUER", "http://id.example.invalid/"),
            ("OIDC_JWKS_URI", "https://user:pass@id.example.invalid/jwks"),
            ("OIDC_TOKEN_URL", "https://id.example.invalid/token?bad=1"),
            ("OIDC_AUTH_URL", "https://id.example.invalid/authorize#fragment"),
        ]:
            with self.subTest(setting=name), patch.dict(os.environ, {**ENV, name: value}, clear=True):
                with self.assertRaises(RuntimeError):
                    auth_config.build_auth()

    def test_proxy_configuration_passes_owner_and_pkce_constraints(self):
        with patch.dict(os.environ, ENV, clear=True), patch.object(auth_config, "FamilyOAuthProxy") as proxy:
            auth_config.build_auth()
            options = proxy.call_args.kwargs
            self.assertIsInstance(options["token_verifier"], auth_config.OwnerVerifier)
            self.assertEqual(options["token_verifier"].owner_sub, ENV["OIDC_OWNER_SUB"])
            self.assertTrue(options["forward_pkce"])
            self.assertTrue(options["require_authorization_consent"])
            self.assertFalse(options["forward_resource"])
            self.assertEqual(options["allowed_client_redirect_uris"], [
                "https://chatgpt.com/connector_platform_oauth_redirect",
                "https://chatgpt.com/connector/oauth/*",
                "http://localhost/callback",
                "http://127.0.0.1/callback",
                "http://127.0.0.1/callback/*",
                "http://localhost/callback/*",
            ])

    def test_oauth_client_families_narrow_and_fail_closed(self):
        with patch.dict(os.environ, {**ENV, "HOMELAB_OAUTH_CLIENTS": "chatgpt"}, clear=True), \
             patch.object(auth_config, "FamilyOAuthProxy") as proxy:
            auth_config.build_auth()
            self.assertEqual(proxy.call_args.kwargs["allowed_client_redirect_uris"], [
                "https://chatgpt.com/connector_platform_oauth_redirect",
                "https://chatgpt.com/connector/oauth/*",
            ])
        for value in ("chatgpt,unknown", "*", " , "):
            with self.subTest(value=value), patch.dict(os.environ, {**ENV, "HOMELAB_OAUTH_CLIENTS": value}, clear=True), \
                 patch.object(auth_config, "FamilyOAuthProxy"):
                # An explicit setting without a known family never widens or silently defaults.
                with self.assertRaises(RuntimeError):
                    auth_config.build_auth()


class OpenBotRegistrationTests(unittest.TestCase):
    """OpenBot 0.92.x registers by DCR with http://127.0.0.1:<port>/mcp-auth (then localhost).
    Opt-in family, loopback only; existing clients unchanged."""
    OPENBOT_OK = ("http://127.0.0.1:28417/mcp-auth", "http://localhost:51234/mcp-auth",
                  "http://127.0.0.1:28417/callback")
    NEVER = ("openbot://mcp-auth", "https://openbot.run/oauth/mcp-callback", "https://openbot.run/mcp-sign-in/web",
             "https://openbot.run/mcp-sign-in/app", "http://192.0.2.5:3000/mcp-sign-in/web",
             "https://evil.example/mcp-auth", "https://openbot.run.evil.example/mcp-sign-in/web",
             "http://127.0.0.1:28417/mcp-auth/../admin", "https://openbot.run/mcp-sign-in/web/extra")
    EXISTING_OK = ("https://chatgpt.com/connector_platform_oauth_redirect", "http://localhost:33418/callback",
                   "http://127.0.0.1:1455/callback/x1", "https://claude.ai/api/mcp/auth_callback")

    def client(self, families):
        from types import SimpleNamespace
        from starlette.applications import Starlette
        from starlette.testclient import TestClient
        verifier = SimpleNamespace(required_scopes=list(auth_config.SCOPES), verify_token=None)
        with patch.dict(os.environ, {**ENV, "HOMELAB_OAUTH_CLIENTS": families, "HOME": tempfile.mkdtemp(),
                                      "XDG_DATA_HOME": tempfile.mkdtemp()}, clear=True), \
             patch.object(auth_config, "owner_verifier", return_value=verifier):
            proxy = auth_config.build_auth()
        proxy.set_mcp_path("/mcp")
        return TestClient(Starlette(routes=proxy.get_routes("/mcp")), base_url=ENV["PUBLIC_URL"])

    @staticmethod
    def body(uri):
        # Exactly the client metadata OpenBot builds (mcp-oauth-provider.ts clientMetadata).
        return {"client_name": "OpenBot", "client_uri": "https://openbot.run", "logo_uri": "https://openbot.run/icon-512x512.png",
                "redirect_uris": [uri], "application_type": "native", "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"], "token_endpoint_auth_method": "none"}

    def test_refused_without_the_family_and_logged_redacted(self):
        c = self.client("chatgpt,claude-code,codex,claude")
        with self.assertLogs("homelab_mcp.oauth", "WARNING") as logs:
            r = c.post("/register", json=self.body("http://127.0.0.1:28417/mcp-auth"))
        self.assertEqual((r.status_code, r.json()["error"]), (400, "invalid_redirect_uri"))
        self.assertEqual(logs.output, ["WARNING:homelab_mcp.oauth:OAuth client registration refused: "
                                       "error=invalid_redirect_uri redirect=loopback /mcp-auth"])
        for uri in self.EXISTING_OK:
            self.assertEqual(c.post("/register", json=self.body(uri)).status_code, 201, uri)

    def test_openbot_family_allows_only_its_exact_redirects(self):
        c = self.client("chatgpt,claude-code,codex,claude,openbot")
        for uri in self.OPENBOT_OK + self.EXISTING_OK:
            with self.subTest(uri=uri):
                r = c.post("/register", json=self.body(uri))
                self.assertEqual(r.status_code, 201, r.text)
                self.assertEqual(r.json()["token_endpoint_auth_method"], "none")
        for uri in self.NEVER:
            with self.subTest(uri=uri), self.assertLogs("homelab_mcp.oauth", "WARNING"):
                self.assertEqual(c.post("/register", json=self.body(uri)).status_code, 400)

    def test_openbot_alone_does_not_admit_other_clients(self):
        c = self.client("openbot")
        for uri in ("https://chatgpt.com/connector_platform_oauth_redirect", "https://claude.ai/api/mcp/auth_callback",
                    "http://127.0.0.1:1455/callback/x1"):
            with self.subTest(uri=uri), self.assertLogs("homelab_mcp.oauth", "WARNING"):
                self.assertEqual(c.post("/register", json=self.body(uri)).status_code, 400)

    def test_redirect_class_never_echoes_secrets_or_private_addresses(self):
        rc = auth_config.redirect_class
        self.assertEqual(rc("http://127.0.0.1:28417/mcp-auth?code=SECRET"), "loopback /mcp-auth")
        self.assertEqual(rc("https://user:pw@192.0.2.9/x"), "https <address> /x")
        self.assertEqual(rc("https://nas.local/cb"), "https <private-name> /cb")
        self.assertEqual(rc("http://198.51.100.5:3000/mcp-sign-in/web"), "http <non-loopback> /mcp-sign-in/web")
        self.assertEqual(rc("myapp://cb"), "custom-scheme")
        self.assertEqual(rc("https://openbot.run/%0aINJECT"), "https openbot.run <path>")
        for bad in (None, 42, "x" * 3000):
            self.assertEqual(rc(bad), "invalid")


class WebRouteTests(unittest.IsolatedAsyncioTestCase):
    async def test_cross_origin_and_missing_origin_denied_before_decision(self):
        routes = {}
        class Collector:
            def custom_route(self, path, methods):
                def register(fn):
                    routes[(path, tuple(methods))] = fn
                    return fn
                return register
        mobile_review.register(Collector())
        route = routes[("/approvals/{action_id}/decision", ("POST",))]
        with patch.dict(os.environ, ENV, clear=True), patch.object(mobile_review, "web_decide") as decide:
            for origin in (None, "https://other.example.invalid", "null", "https://mcp.example.invalid.evil.invalid"):
                headers = {"content-type": "application/x-www-form-urlencoded"}
                if origin is not None:
                    headers["origin"] = origin
                response = await route(SimpleNamespace(headers=headers))
                self.assertEqual(response.status_code, 403)
            decide.assert_not_called()


    async def test_real_review_form_preserves_origin_and_decision_guards(self):
        from urllib.parse import urlencode
        routes = {}
        class Collector:
            def custom_route(self, path, methods):
                def register(fn):
                    routes[(path, tuple(methods))] = fn
                    return fn
                return register
        mobile_review.register(Collector())
        review = routes[("/approvals/{action_id}", ("GET",))]
        decide = routes[("/approvals/{action_id}/decision", ("POST",))]
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, ENV, clear=True), patch.object(core, "DATA", Path(directory)):
                for decision, expected in (("reject", "rejected"), ("approve", "queued")):
                    with self.subTest(decision=decision):
                        action = core.prepare_shell("node-a", "id")
                        token = action["id"]
                        nonce = core.issue_card(action)
                        sid, _ = mobile_review.create_session(time.time() + 120, token)
                        legacy = mobile_review.csrf_for(mobile_review.session(sid, token)[0], token)
                        context = dict(path_params={"action_id": token}, query_params={},
                                       cookies={mobile_review.COOKIE: sid})
                        form = await review(SimpleNamespace(**context))
                        # Use the token the reviewer actually received: it is bound to
                        # the exact reviewed scope and queue terms rendered on this page.
                        rendered = re.findall(rb'name="csrf" value="([0-9a-f]{64})"', form.body)
                        self.assertEqual(len(rendered), 1)
                        csrf = rendered[0].decode()
                        self.assertEqual(form.status_code, 200)
                        self.assertEqual(form.headers["referrer-policy"], "strict-origin")
                        self.assertEqual(form.headers["cache-control"], "no-store")
                        self.assertEqual(form.headers["x-frame-options"], "DENY")
                        self.assertIn("form-action 'self'", form.headers["content-security-policy"])
                        self.assertIn(csrf.encode(), form.body)
                        self.assertEqual(mobile_review.deny().headers["referrer-policy"], "no-referrer")
                        self.assertEqual(mobile_review.redirect(ENV["PUBLIC_URL"]).headers["referrer-policy"], "no-referrer")

                        async def submit(origin, supplied_csrf):
                            raw = urlencode({"decision": decision, "csrf": supplied_csrf}).encode()
                            async def body():
                                return raw
                            headers = {"origin": origin, "content-type": "application/x-www-form-urlencoded",
                                       "content-length": str(len(raw))}
                            return await decide(SimpleNamespace(headers=headers, body=body, **context))

                        self.assertEqual((await submit("null", csrf)).status_code, 403)
                        self.assertEqual((await submit("https://other.example.invalid", csrf)).status_code, 403)
                        self.assertEqual((await submit(ENV["PUBLIC_URL"], "bad-csrf")).status_code, 403)
                        # A token not bound to the rendered review terms is refused.
                        self.assertNotEqual(legacy, csrf)
                        self.assertEqual((await submit(ENV["PUBLIC_URL"], legacy)).status_code, 403)
                        self.assertEqual(core.status(token)["state"], "pending")
                        self.assertEqual((await submit(ENV["PUBLIC_URL"], csrf)).status_code, 303)
                        self.assertEqual(core.status(token)["state"], expected)
                        self.assertEqual((await submit(ENV["PUBLIC_URL"], csrf)).status_code, 403)
                        with self.assertRaises(ValueError):
                            core.ui_decide(token, nonce, "approve")
                        status = await review(SimpleNamespace(**context))
                        # Origin-only referrers only where a same-origin owner form is shown
                        # (queued: withdraw before execution); never the full action path.
                        self.assertEqual(status.headers["referrer-policy"], "strict-origin" if expected == "queued" else "no-referrer")


class CardMetadataTests(unittest.TestCase):
    def test_approval_nonce_only_in_private_result_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": directory}, clear=True), patch.object(core, "DATA", Path(directory)):
                import server
                action = core.prepare_shell("node-a", "id")
                result = server.card(action)
                nonce = result.meta["approval_nonce"]
                self.assertEqual(len(nonce), 43)
                self.assertNotIn(nonce, str(result.content))
                self.assertNotIn(nonce, str(result.structured_content))
                self.assertNotIn(nonce, str(core.status(action["id"])))
                self.assertEqual(core.status(action["id"])["state"], "pending")


class IntentCardTests(unittest.IsolatedAsyncioTestCase):
    async def test_fixed_diagnostic_refused_without_card_and_intent_is_unverified_on_card(self):
        from fastmcp import Client
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": directory, "SUDO_PASSWORD_NODE_A": "test-secret"}, clear=True), patch.object(core, "DATA", Path(directory)), \
                    patch.object(core, "_run", side_effect=AssertionError("must not execute")):
                import server
                # Widget client (announces MCP Apps UI), so the card nonce is issued.
                from mcp.client import advertise
                async with Client(server.mcp, extensions=[advertise("io.modelcontextprotocol/ui", {"mimeTypes": ["text/html;profile=mcp-app"]})]) as client:
                    tools = {tool.name: tool for tool in await client.list_tools()}
                    for name in ("ssh_exec", "sudo_exec"):
                        self.assertIn("intent", tools[name].inputSchema["properties"])
                        self.assertIn("unverified AI estimate", tools[name].description)
                    with self.assertRaisesRegex(Exception, "diagnostic_exec"):
                        await client.call_tool("sudo_exec", {"host": "node-a", "script": "df -h"})
                    self.assertEqual(core.recent_jobs(), [])
                    # 0.16.2 redirect: a line the read-only profile covers gets readonly_exec back, no card, nothing ran.
                    with self.assertRaisesRegex(Exception, "readonly_exec"):
                        await client.call_tool("sudo_exec", {"host": "node-a", "script": "df -h /data"})
                    self.assertEqual(core.recent_jobs(), [])
                    intent = {"purpose": "Testbestand aanmaken", "expected_impact": "read_only", "reversibility": "reversible"}
                    result = await client.call_tool("sudo_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test", "intent": intent})
                    action = result.structured_content
                    self.assertEqual(action["risk"], "high / arbitrary shell")
                    basis = action["review_basis"]
                    self.assertEqual(basis["facts"]["source"], "backend")
                    self.assertEqual(basis["facts"]["privilege"]["label"], "sudo/root")
                    self.assertEqual(basis["ai_expectation"]["source"], "ai")
                    self.assertIs(basis["ai_expectation"]["verified"], False)
                    self.assertIs(basis["approval"]["required"], True)
                    self.assertIn("approval_nonce", result.meta)
                    reopened = await client.call_tool("approval_card", {"action_id": action["id"]})
                    self.assertEqual(reopened.structured_content["review_basis"]["ai_expectation"]["purpose"], intent["purpose"])
                    with self.assertRaisesRegex(Exception, "geheime"):
                        await client.call_tool("ssh_exec", {"host": "node-a", "script": "touch /tmp/homelab-approval-test", "intent": {"purpose": "password=hunter2"}})
                    self.assertEqual([j["id"] for j in core.recent_jobs()], [action["id"]])


    async def test_redirect_names_a_registered_tool_and_runs_the_same_command(self):
        # Owner 2026-12-20: the redirect must name the real MCP tool and be followable as given.
        from fastmcp import Client
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": directory}, clear=True), patch.object(core, "DATA", Path(directory)):
                import server
                async with Client(server.mcp) as client:
                    tools = {tool.name for tool in await client.list_tools()}
                    cases = [("ssh_exec", "journalctl -u ssh -n 50 | tail -n 5", False),
                             ("ssh_exec", "sudo journalctl -u ssh -n 5", True),
                             ("sudo_exec", "grep -c sshd /var/log/auth.log", True)]
                    for tool, script, elevated in cases:
                        with self.assertRaises(Exception) as caught:
                            await client.call_tool(tool, {"host": "node-a", "script": script, "timeout": 30})
                        message = str(caught.exception)
                        name, args = re.search(r"call (\w+)\((.*)\) directly", message).groups()
                        self.assertIn(name, tools)
                        kwargs = {k: json.loads(v) for k, v in re.findall(r'(\w+)=("(?:[^"\\]|\\.)*"|true|false|\d+)', args)}
                        self.assertEqual(kwargs["timeout"], 30)
                        self.assertEqual(kwargs["elevate"], elevated)
                        self.assertEqual(core.recent_jobs(), [])  # no card, nothing queued
                        calls = []
                        def fake(host, argv, elevate=False, timeout=None, **kw):
                            calls.append((host, argv, elevate, timeout))
                            return {"exit_code": 0, "output": "ok\n"}
                        with patch.object(core, "_run", side_effect=fake):
                            result = (await client.call_tool(name, kwargs)).structured_content
                        self.assertEqual(result["approval"], "none_required")
                        host, argv, elevate, timeout = calls[-1]
                        # The card would have run [shell, -c, script] with this elevation and timeout.
                        self.assertEqual((host, argv[:2], elevate, timeout), ("node-a", [core.shell_for_host("node-a"), "-c"], elevated, 30))
                        self.assertEqual(argv[2], "set -o pipefail; " + script.removeprefix("sudo "))

class ReleaseVersionTests(unittest.IsolatedAsyncioTestCase):
    async def test_reported_server_release_version(self):
        from fastmcp import Client
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": directory}, clear=True), patch.object(core, "DATA", Path(directory)):
                import server
                self.assertEqual(server.VERSION, server.skill_catalog.SKILL_VERSION)
                # Announce MCP Apps UI like ChatGPT so the widget callback registry is exercised.
                from mcp.client import advertise
                async with Client(server.mcp, extensions=[advertise("io.modelcontextprotocol/ui", {"mimeTypes": ["text/html;profile=mcp-app"]})]) as client:
                    result = await client.call_tool("auth_check", {})
                    self.assertEqual(result.structured_content["client_profile"]["ui"], True)
                    self.assertEqual(result.structured_content["version"], server.VERSION)
                    self.assertTrue(result.structured_content["authenticated"])
                    self.assertEqual(result.structured_content["service"], "Homelab MCP")
                    expected = {kind: w.build for kind, w in server.WIDGETS.items()}
                    # This suite runs inside the normal production image, not the fixture.
                    self.assertIsNotNone(server.CENTER_WIDGET_URI)
                    expected["control-center"] = server.CENTER_WIDGET_URI.rsplit("-",1)[1][:16]
                    self.assertEqual(result.structured_content["widget_builds"], expected)
                    for kind in ("approval","dashboard"):
                        packaged = Path(server.__file__).with_name(f"native_{kind}.sha256").read_text().strip()
                        self.assertEqual(server.WIDGETS[kind].digest, packaged)
                    resources = {str(resource.uri) for resource in await client.list_resources()}
                    tools = {tool.name: tool for tool in await client.list_tools()}
                    infra = {"infra_refresh", "infra_inventory", "infra_find_service",
                             "infra_dependencies", "infra_impact", "infra_health"}
                    self.assertEqual({n for n in tools if n.startswith("infra_")}, infra)
                    for n in infra:
                        self.assertTrue(tools[n].annotations.read_only_hint)
                        self.assertEqual(tools[n].meta["securitySchemes"], server.AUTH_META["securitySchemes"])
                        self.assertNotEqual(tools[n].meta.get("openai/visibility"), "private")
                    public = {n for n,t in tools.items() if (t.meta or {}).get("openai/visibility") != "private"}
                    baseline = ["action_status","approval_card","approval_decide","approval_link","arcane_inventory","audit_log","auth_check","binary_info","coolify_app_configure","coolify_app_env","coolify_batch_discover","coolify_batch_prepare","coolify_configure_service","coolify_create_service","coolify_deploy_service","coolify_deployment_logs","coolify_deployment_status","coolify_list_applications","coolify_list_deployments","coolify_list_services","coolify_list_targets","coolify_provision_status","coolify_service_status","coolify_update","cup_list_updates","diagnostic_exec","docker_containers","docker_exec_diagnostic","docker_inspect","docker_logs","docker_network_inspect","docker_stats","file_download","file_download_page","file_download_result","file_ingress_probe","file_upload","file_upload_page","filesystem_probe","http_probe","infra_dependencies","infra_find_service","infra_health","infra_impact","infra_inventory","infra_refresh","job_dashboard","job_notification_claim","job_notification_result","job_progress","jobs_list","list_servers","mobile_native_check","mobile_ui_check","mount_diagnose","network_diagnose","node_diagnostic","node_diagnostic_batch","performance_summary","prepare_container_action","prepare_proxmox_power","process_inspect","proxmox_inventory","proxmox_node_io","proxy_diagnose","qnap_igir_list","qnap_igir_read","qnap_igir_status","qnap_status","server_capabilities","server_status","service_diagnose","ssh_check","ssh_exec","sudo_exec","system_health","tls_check","topology_discover","traefik_config","workflow_collect","workflow_control","workflow_list","workflow_open","workflow_status"]
                    self.assertFalse(set(baseline) - set(tools), "Existing tool disappeared")
                    catalog = result.structured_content["tool_catalog"]
                    self.assertEqual((catalog["status"], catalog["count"]), ("ok", len(tools)))
                    self.assertTrue(catalog["recent_tools"]["proxmox_node_io"])
                    # 0.12.5: the published client schema carries the new parameters and limits,
                    # and auth_check exposes them so a cached client schema is recognisable.
                    def schema_of(tool):
                        return getattr(tool, "input_schema", None) or tool.inputSchema
                    self.assertIn("last_seen_state", schema_of(tools["job_wait"])["properties"])
                    for name in ("job_wait", "job_progress"):
                        prop = schema_of(tools[name])["properties"]["detail"]
                        self.assertEqual(prop["default"], "full")
                        self.assertNotIn("detail", schema_of(tools[name]).get("required", []))
                    self.assertEqual(schema_of(tools["job_wait"])["properties"]["timeout"]["maximum"], 50)
                    for n in ("infra_inventory", "infra_dependencies", "infra_impact"):
                        self.assertEqual(schema_of(tools[n])["properties"]["limit"]["maximum"], 50)
                    self.assertEqual(catalog["schema_markers"], {"job_wait.last_seen_state": True, "job_wait.timeout.maximum": 50,
                                                                 "infra_inventory.limit.maximum": 50})
                    self.assertRegex(catalog["schema_sha256_16"], r"^[0-9a-f]{16}$")
                    self.assertEqual(catalog["model_visible_count"], len(public))
                    self.assertEqual(catalog["model_visible_count"] + catalog["app_only_count"], catalog["count"])
                    added={"proxmox_guest_info", "proxmox_guest_check",  # v0.14 A1/A2 candidates (read-only)
                           "coolify_app_sources", "coolify_app_inspect", "coolify_app_provision", "coolify_app_clone", "coolify_app_delete",  # v0.17
                           "dns_record_status", "coolify_app_dns_create",  # v0.18
                           "secret_sink_link", "secret_sink_status", "prepare_secret_delivery", "prepare_guest_service_action",  # v0.14 A3-A6
                           "prepare_host_onboarding", "prepare_host_offboarding", "onboarded_hosts", "onboarded_host_check",
                           "approval_inbox","routine_policy_status","routine_backup_volume","routine_verify_backup","routine_test_restore","routine_test_image",
                           "transfer_session_status","job_output_runs","job_output_page","job_output_download","file_download_part","approval_renew_shell","ssh_exec_file","filesystem_capacity","proxmox_vm_preflight","prepare_proxmox_vm","readonly_exec_command","app_backup","app_backup_verify","app_data_baseline","app_data_compare","test_container_run","job_wait","file_upload_link","file_upload_link_status","prepare_container_remove","coolify_app_secret_link","coolify_app_secret_status","homelab_overview"}
                    expected_public=(set(baseline)-{"approval_decide","job_notification_claim","job_notification_result"})|added|{"homelab_control_center","homelab_service_manager"}
                    self.assertEqual(public,expected_public)
                    for name in added:
                        self.assertEqual(tools[name].meta["securitySchemes"],server.AUTH_META["securitySchemes"])
                    for name in ("homelab_control_center", "homelab_service_manager"):
                        self.assertIn(name, public)
                        self.assertTrue(tools[name].annotations.read_only_hint)
                        self.assertEqual(tools[name].meta["ui"]["resourceUri"], server.CENTER_WIDGET_URI)
                        self.assertEqual(tools[name].meta["securitySchemes"], server.AUTH_META["securitySchemes"])
                    self.assertIn(server.CENTER_WIDGET_URI, resources)
                    center = await client.read_resource(server.CENTER_WIDGET_URI)
                    self.assertIn("Widgetbuild: " + expected["control-center"], center[0].text)
                    self.assertEqual(center[0].model_dump(by_alias=True, exclude_none=True)["_meta"]["ui"]["csp"], {"connectDomains": [], "resourceDomains": []})
                    for name in ("homelab_center_page","homelab_center_refresh","homelab_specialist_page","homelab_host_health","homelab_service_detail","homelab_migration_evidence","homelab_batch_candidates","homelab_service_runtime","homelab_service_endpoint","homelab_job_evidence","homelab_job_output_page","homelab_job_postflight","homelab_igir_browse","homelab_igir_read","homelab_igir_latest"):
                        self.assertNotIn(name, public)
                        self.assertTrue(tools[name].annotations.read_only_hint)
                    for name in ('homelab_transfer_cancel_offer','homelab_transfer_cancel_confirm','homelab_action_cancel_offer','homelab_action_cancel_confirm','homelab_active_transfer_stop_offer','homelab_active_transfer_stop_confirm'):
                        self.assertNotIn(name,public)
                        self.assertFalse(tools[name].annotations.read_only_hint)
                        self.assertEqual(tools[name].meta['ui']['visibility'],['app'])
                    # Exercise the actual production callback registry and private result metadata.
                    # Disposable ledger only; no worker, remote execution or production data.
                    cancel_id = "c"*32
                    with core.transaction() as db:
                        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                                   (cancel_id,"node-a",'{"mode":"download","paths":["~/a"]}',"file_page",
                                    int(time.time())+600,"queued",""))
                    offer = await client.call_tool("homelab_transfer_cancel_offer", {"action_id": cancel_id})
                    self.assertEqual(offer.structured_content["status"], "ready")
                    nonce = offer.meta["cancel_nonce"]
                    self.assertEqual(len(nonce),43)
                    self.assertNotIn(nonce,str(offer.content))
                    self.assertNotIn(nonce,str(offer.structured_content))
                    self.assertEqual(core.status(cancel_id)["state"],"queued")
                    outcome = await client.call_tool("homelab_transfer_cancel_confirm",
                                                     {"action_id":cancel_id,"cancel_token":nonce})
                    self.assertEqual(outcome.structured_content["status"],"cancelled_before_execution")
                    self.assertEqual(core.job_status(cancel_id)["result"]["outcome"],"cancelled_before_execution")
                    self.assertTrue(tools['coolify_provision_status'].annotations.read_only_hint)
                    self.assertTrue(tools['coolify_app_env'].annotations.read_only_hint)
                    for n in ('coolify_app_sources','coolify_app_inspect','dns_record_status'):
                        self.assertIn(n,public)
                        self.assertTrue(tools[n].annotations.read_only_hint)
                    for n in ('coolify_create_service','coolify_deploy_service','coolify_configure_service','coolify_app_configure','coolify_app_provision','coolify_app_clone','coolify_app_delete','coolify_app_dns_create'):
                        self.assertIn(n,public)
                        self.assertFalse(tools[n].annotations.read_only_hint)
                        self.assertEqual(tools[n].meta['securitySchemes'],server.AUTH_META['securitySchemes'])
                    self.assertIn('coolify_list_targets', public)
                    self.assertTrue(tools['coolify_list_targets'].annotations.read_only_hint)
                    self.assertEqual(tools['coolify_list_targets'].meta['securitySchemes'], server.AUTH_META['securitySchemes'])
                    for name in ('qnap_status','qnap_igir_status','qnap_igir_list','qnap_igir_read','node_diagnostic','binary_info','process_inspect','filesystem_probe','workflow_status','workflow_list','node_diagnostic_batch','performance_summary'):
                        self.assertIn(name,public)
                        self.assertTrue(tools[name].annotations.read_only_hint)
                        self.assertEqual(tools[name].meta['securitySchemes'],server.AUTH_META['securitySchemes'])
                    workflow = tools['workflow_open']
                    self.assertFalse(workflow.annotations.read_only_hint)
                    self.assertFalse(workflow.annotations.destructive_hint)
                    self.assertTrue(workflow.annotations.idempotent_hint)
                    self.assertEqual(workflow.meta['securitySchemes'],server.AUTH_META['securitySchemes'])
                    task = await client.call_tool('workflow_open', {
                        'request_key':'a2b2b030-1a14-4d5a-85f0-5db03e0f3189',  # gitleaks:allow synthetic
                        'kind':'diagnostic',
                        'steps':[{'key':'identity','host':'qnap','operation':'ssh'}]})
                    task_id = task.structured_content['workflow_id']
                    args = {'host':'qnap','script':'id','workflow_id':task_id,'step_key':'identity'}
                    action = await client.call_tool('ssh_exec',args)
                    action_id = action.structured_content['id']
                    self.assertEqual(core.status(action_id)['state'],'pending')
                    with self.assertRaises(Exception):
                        await client.call_tool('ssh_exec',args)
                    recovered = await client.call_tool('workflow_status',{'workflow_id':task_id})
                    self.assertEqual(recovered.structured_content['steps'][0]['action_id'],action_id)
                    self.assertEqual(recovered.structured_content['state'],'awaiting_approval')
                    # Cancellation intentionally retains its terminal ledger row.
                    # Verify exact identities and states, not just a stale total.
                    self.assertEqual(
                        {j["id"]: (j["action"], j["state"]) for j in core.recent_jobs()},
                        {cancel_id: ("file_page", "rejected"), action_id: ("shell", "pending")})
                    collector = tools['workflow_collect']
                    self.assertFalse(collector.annotations.read_only_hint)
                    self.assertFalse(collector.annotations.destructive_hint)
                    self.assertTrue(collector.annotations.idempotent_hint)
                    self.assertEqual(collector.meta['securitySchemes'],server.AUTH_META['securitySchemes'])
                    control = tools['workflow_control']
                    self.assertFalse(control.annotations.read_only_hint)
                    self.assertTrue(control.annotations.destructive_hint)
                    self.assertEqual(control.meta['securitySchemes'],server.AUTH_META['securitySchemes'])
                    stopped = await client.call_tool('workflow_control',{'workflow_id':task_id,'operation':'stop'})
                    self.assertEqual(stopped.structured_content['control'],'stopped')
                    self.assertFalse(stopped.structured_content['can_prepare'])
                    self.assertEqual(core.status(action_id)['state'],'pending')
                    power = tools['prepare_proxmox_power']
                    self.assertFalse(power.annotations.read_only_hint)
                    self.assertTrue(power.annotations.destructive_hint)
                    self.assertEqual(power.meta['securitySchemes'], server.AUTH_META['securitySchemes'])
                    self.assertTrue(tools['arcane_inventory'].annotations.read_only_hint)
                    self.assertEqual(tools['arcane_inventory'].meta['securitySchemes'], server.AUTH_META['securitySchemes'])
                    arcane = await client.call_tool('arcane_inventory', {})
                    self.assertEqual(arcane.structured_content['status'], 'not_configured')
                    self.assertTrue(tools['proxmox_inventory'].annotations.read_only_hint)
                    self.assertEqual(tools['proxmox_inventory'].meta['securitySchemes'], server.AUTH_META['securitySchemes'])
                    pve = await client.call_tool('proxmox_inventory', {})
                    self.assertEqual(pve.structured_content['status'], 'not_configured')
                    self.assertTrue(tools['topology_discover'].annotations.read_only_hint)
                    self.assertEqual(tools['topology_discover'].meta['securitySchemes'], server.AUTH_META['securitySchemes'])
                    for name in ("prepare_container_action","prepare_proxmox_power","coolify_update","coolify_batch_prepare","file_upload","file_download","file_upload_page","file_download_page","ssh_exec_file"):
                        props = tools[name].input_schema["properties"]
                        self.assertIn("workflow_id",props)
                        self.assertIn("step_key",props)
                        self.assertNotIn("workflow_id",tools[name].input_schema.get("required",[]))
                        self.assertEqual(tools[name].meta["securitySchemes"],server.AUTH_META["securitySchemes"])
                        self.assertEqual(tools[name].meta["ui"]["resourceUri"],server.WIDGETS["approval"].uri)
                    self.assertEqual(tools["file_upload"].meta["openai/fileParams"],["file"])
                    self.assertEqual(tools["ssh_exec_file"].meta["openai/fileParams"],["file"])
                    metrics = await client.call_tool("performance_summary",{"limit":100})
                    measured = metrics.structured_content
                    self.assertEqual(measured["collection_status"],"ok")
                    self.assertGreater(measured["samples"],0)
                    self.assertTrue(any(g["operation"]=="auth_check" for g in measured["groups"]))
                    self.assertTrue(any(g["operation"]=="ssh_exec" and g["outcomes"].get("raised")==1 for g in measured["groups"]))
                    self.assertNotIn(action_id,str(measured))
                    print("MCP public catalog verified:",len(public),"including",sorted(infra))
                    for kind, name in (("approval", "ssh_exec"), ("approval", "prepare_proxmox_power"),
                                       ("dashboard", "job_dashboard"),
                                       ("mobile-probe", "mobile_ui_check")):
                        widget = server.WIDGETS[kind]
                        self.assertIn(widget.uri, resources)
                        meta = tools[name].meta
                        self.assertEqual(meta["ui"]["resourceUri"], widget.uri)
                        self.assertEqual(meta["openai/outputTemplate"], widget.uri)
                        payload = await client.read_resource(widget.uri)
                        self.assertEqual(payload[0].text, widget.html)
                        wire = payload[0].model_dump(by_alias=True, exclude_none=True)
                        self.assertEqual(wire['mimeType'], 'text/html;profile=mcp-app')
                        self.assertEqual(str(wire['uri']), widget.uri)
                        self.assertEqual(wire['_meta']['ui']['csp'], {'connectDomains': [], 'resourceDomains': []})
                        self.assertIn("Widgetbuild: " + widget.build, payload[0].text)
                    expected_sdk = Path(server.__file__).with_name("sdk_probe.sha256").read_text(encoding="utf-8").split()[0]
                    self.assertEqual(server.WIDGETS["mobile-probe"].digest, expected_sdk)
                    self.assertTrue(tools["mobile_ui_check"].annotations.read_only_hint)
                    self.assertEqual(tools["mobile_ui_check"].meta["securitySchemes"], server.AUTH_META["securitySchemes"])
                    sdk_probe = (await client.call_tool("mobile_ui_check", {})).structured_content
                    self.assertEqual(sdk_probe["widget_build"], expected_sdk[:16])
                    self.assertNotIn("ui://homelab/approval-v070.html", resources)
                    self.assertNotIn("ui://homelab/dashboard-v070.html", resources)



class ResourceAuthorizationRegressionTests(unittest.IsolatedAsyncioTestCase):
    """Synthetic in-process fixtures for upstream FastMCP #7056, no network."""

    async def test_forwarded_resource_authorization(self):
        from fastmcp import Client, FastMCP
        from fastmcp.server import create_proxy
        from fastmcp.server.auth import AccessToken, restrict_tag
        from fastmcp.server.middleware.authorization import AuthMiddleware
        from mcp import MCPError
        from mcp.server.auth.middleware.auth_context import auth_context_var
        from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

        for placement in ("mount", "namespace", "proxy"):
            for gate in ("middleware", "visibility"):
                with self.subTest(placement=placement, gate=gate):
                    backend = FastMCP()

                    @backend.resource("fixture://reports/private-item", tags={"restricted"})
                    def protected() -> str:
                        return "synthetic restricted fixture"

                    @backend.resource("fixture://reports/{name}")
                    def public(name: str) -> str:
                        return "public " + name

                    prefix = "fixture://reports/"
                    if placement == "proxy":
                        gateway = create_proxy(backend)
                    else:
                        gateway = FastMCP()
                        if placement == "namespace":
                            gateway.mount(backend, namespace="test")
                            prefix = "fixture://test/reports/"
                        else:
                            gateway.mount(backend)
                    if gate == "middleware":
                        gateway.add_middleware(AuthMiddleware(
                            auth=restrict_tag("restricted", scopes=["fixture-admin"])))
                    else:
                        gateway.disable(tags={"restricted"})

                    token = auth_context_var.set(AuthenticatedUser(AccessToken(
                        token="synthetic", client_id="fixture", scopes=[])))
                    try:
                        async with Client(gateway) as client:
                            for spelling in ("private-item", "private-ite%6D",
                                             "private%2Ditem", "private%2ditem"):
                                with self.subTest(spelling=spelling):
                                    with self.assertRaises(MCPError):
                                        await client.read_resource(prefix + spelling)
                            result = await client.read_resource(prefix + "public-item")
                            self.assertEqual(result[0].text, "public public-item")
                    finally:
                        auth_context_var.reset(token)
                    if gate == "middleware":
                        token = auth_context_var.set(AuthenticatedUser(AccessToken(
                            token="synthetic", client_id="fixture",
                            scopes=["fixture-admin"])))
                        try:
                            async with Client(gateway) as client:
                                result = await client.read_resource(prefix + "private-ite%6D")
                                self.assertEqual(result[0].text, "synthetic restricted fixture")
                        finally:
                            auth_context_var.reset(token)


class ProtocolEraRegressionTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_homelab_catalog_and_native_probe_both_eras(self):
        from fastmcp import Client
        from fastmcp.client.elicitation import ElicitResult

        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": directory}, clear=True), patch.object(core, "DATA", Path(directory)):
                import server
                snapshots = []
                for mode in ("legacy", "auto", "2026-07-28"):
                    with self.subTest(mode=mode):
                        calls = []
                        async def decline(message, response_type, params, ctx):
                            calls.append(message)
                            return ElicitResult(action="decline")
                        async with Client(server.mcp, mode=mode, elicitation_handler=decline) as client:
                            if mode == "legacy":
                                self.assertNotEqual(client.protocol_version, "2026-07-28")
                            else:
                                self.assertEqual(client.protocol_version, "2026-07-28")
                            tools = await client.list_tools()
                            resources = await client.list_resources()
                            snapshots.append((
                                {t.name: t.model_dump(by_alias=True, exclude_none=True) for t in tools},
                                {str(r.uri): r.model_dump(by_alias=True, exclude_none=True) for r in resources},
                            ))
                            result = await client.call_tool("auth_check", {})
                            self.assertTrue(result.structured_content["authenticated"])
                            evidence = result.structured_content["capabilities"]
                            self.assertEqual(evidence["protocol"]["version"], client.protocol_version)
                            self.assertEqual(evidence["protocol"]["era"], "legacy" if mode == "legacy" else "modern")
                            self.assertEqual(evidence["elicitation"], "unknown" if mode == "legacy" else "unavailable_in_protocol")
                            # A client with an elicitation handler declares form mode; on 2026-07-28 the
                            # declaration rides the request _meta and must still reach the profile.
                            self.assertIn("form", result.structured_content["client_profile"]["elicitation_modes_declared"])
                            self.assertEqual(evidence["resource_link"], "unknown")
                            self.assertFalse(evidence["extensions"]["tasks"]["server_enabled"])
                            self.assertTrue(evidence["extensions"]["skills"]["server_enabled"])
                            self.assertNotIn("progressToken", str(evidence))
                            probe = (await client.call_tool("mobile_native_check", {})).structured_content
                            self.assertFalse(probe["executed"])
                            if mode == "legacy":
                                self.assertTrue(probe["supported"])
                                self.assertEqual(probe["action"], "decline")
                                self.assertEqual(len(calls), 1)
                            else:
                                self.assertFalse(probe["supported"])
                                self.assertEqual(calls, [])
                                self.assertNotIn("selection", probe)
                            expected_sdk = Path(server.__file__).with_name("sdk_probe.sha256").read_text(encoding="utf-8").split()[0]
                            self.assertEqual(server.WIDGETS["mobile-probe"].digest, expected_sdk)
                            sdk_probe = (await client.call_tool("mobile_ui_check", {})).structured_content
                            self.assertEqual(sdk_probe["widget_build"], expected_sdk[:16])
                            for widget in server.WIDGETS.values():
                                payload = await client.read_resource(widget.uri)
                                self.assertEqual(payload[0].text, widget.html)
                                wire = payload[0].model_dump(by_alias=True, exclude_none=True)
                                self.assertEqual(wire['mimeType'], 'text/html;profile=mcp-app')
                                self.assertEqual(str(wire['uri']), widget.uri)
                                self.assertEqual(wire['_meta']['ui']['csp'], {'connectDomains': [], 'resourceDomains': []})
                self.assertEqual(snapshots[0], snapshots[1])
                self.assertEqual(snapshots[0], snapshots[2])


class CapabilityProjectionTests(unittest.TestCase):
    def test_request_local_projection(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        with patch.dict(os.environ, ENV, clear=True):
            from server import capability_evidence
        ctx = Mock()
        ctx.request_context = SimpleNamespace(protocol_version="2026-07-28", meta={"progressToken":"private-token","untrusted":"private-data"})
        ctx.client_supports_extension.side_effect = lambda name: name.endswith("/ui")
        ctx.client_extension_settings.side_effect = lambda name: {"secret":"private-settings"} if name.endswith("/tasks") else None
        result = capability_evidence(ctx)
        self.assertEqual(result["progress"], "announced")
        self.assertEqual(result["extensions"]["ui"]["announced"], "announced")
        self.assertEqual(result["extensions"]["tasks"]["request_opt_in"], "announced")
        self.assertFalse(result["extensions"]["tasks"]["server_enabled"])
        self.assertNotIn("private-", str(result))
        ctx.request_context = None
        result = capability_evidence(ctx)
        self.assertEqual(result["protocol"]["era"], "unknown")
        self.assertEqual(result["progress"], "unknown")


class NativeSkillTests(unittest.IsolatedAsyncioTestCase):
    async def test_native_skill_resources_and_extension(self):
        from fastmcp import Client
        from fastmcp.skills import SkillsClientExtension
        from mcp import MCPError
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": directory}, clear=True), patch.object(core, "DATA", Path(directory)):
                import server
                import skill_catalog
                expected = {name:(skill_catalog.SKILL_ROOT / name).read_bytes() for name in skill_catalog.SKILL_FILES}
                self.assertEqual(len(expected), 8)
                # Auto performs server/discover; a directly pinned modern version
                # intentionally skips discovery without prior_discover (SDK contract).
                for mode in ("legacy", "auto", "2026-07-28"):
                    with self.subTest(mode=mode):
                        extensions = [SkillsClientExtension()] if mode != "legacy" else []
                        async with Client(server.mcp, mode=mode, extensions=extensions) as client:
                            if mode != "legacy":
                                self.assertEqual(client.protocol_version, "2026-07-28")
                            evidence = (await client.call_tool("auth_check", {})).structured_content
                            self.assertEqual(evidence["skill_package"]["version"], skill_catalog.SKILL_VERSION)
                            self.assertEqual(evidence["skill_package"]["uri"], skill_catalog.SKILL_URI)
                            self.assertTrue(evidence["capabilities"]["extensions"]["skills"]["server_enabled"])
                            if mode == "auto":
                                self.assertIn("io.modelcontextprotocol/skills", client.server_capabilities.extensions)
                                entries = await client.list_skills()
                                self.assertEqual([entry.uri for entry in entries], [skill_catalog.SKILL_URI])
                                entry = await client.get_skill(skill_catalog.SKILL_URI)
                                self.assertEqual(entry.uri, skill_catalog.SKILL_URI)
                            else:
                                if mode == "2026-07-28":
                                    with self.assertRaisesRegex(RuntimeError, "server does not advertise"):
                                        await client.list_skills()
                                resources = await client.list_skill_resources()
                                self.assertEqual([str(r.uri) for r in resources], [skill_catalog.SKILL_URI])
                            received = await client.read_skill(skill_catalog.SKILL_URI)
                            self.assertEqual(received.files, expected)
                            for name, content in expected.items():
                                self.assertEqual(received.manifest.files[name].digest, "sha256:"+hashlib.sha256(content).hexdigest())
                            for uri in ("skill://homelab-mcp/hosts.json","skill://homelab-mcp/.env","skill://homelab-mcp/%2e%2e/plugin.json"):
                                with self.assertRaises((MCPError, ValueError)):
                                    await client.read_resource(uri)

    async def test_skill_http_requires_bearer_auth(self):
        import httpx
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {**ENV, "XDG_DATA_HOME": directory}, clear=True), patch.object(core, "DATA", Path(directory)):
                import server
                app = server.mcp.http_app(path="/mcp", stateless_http=True, json_response=True)
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ENV["PUBLIC_URL"]) as client:
                        for method, params in (("resources/list", {}), ("resources/read", {"uri":"skill://homelab-mcp/SKILL.md"}), ("skills/list", {}), ("skills/get", {"uri":"skill://homelab-mcp/SKILL.md"})):
                            for auth in ({}, {"Authorization":"Bearer not-a-real-token"}):
                                headers = {"Accept":"application/json, text/event-stream", "MCP-Protocol-Version":"2026-07-28", **auth}
                                response = await client.post("/mcp", json={"jsonrpc":"2.0","id":1,"method":method,"params":params}, headers=headers)
                                self.assertEqual(response.status_code, 401)


class NativeProgressTests(unittest.IsolatedAsyncioTestCase):
    async def test_native_progress_actual_client_both_eras(self):
        from fastmcp import Client
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ,{**ENV,"XDG_DATA_HOME":directory},clear=True),patch.object(core,"DATA",Path(directory)):
                import server
                for mode in ("legacy","auto"):
                    with self.subTest(mode=mode):
                        events=[]
                        async def progress(done,total,message):
                            events.append((done,total,message))
                        def fixture(host,args,timeout):
                            return {"exit_code":124 if host=="qnap" else 0,"output":"synthetic-private-output"}
                        async with Client(server.mcp,mode=mode,progress_handler=progress) as client:
                            with patch.object(core,"run",side_effect=fixture) as run:
                                result=(await client.call_tool("node_diagnostic_batch",{"hosts":["qnap","node-a"],"check":"identity"})).structured_content
                                self.assertEqual(run.call_count,2)
                            self.assertEqual(result["collection_status"],"partial")
                            self.assertEqual(result["native_progress"],{"status":"send_returned","attempted":2,"send_returned":2})
                            self.assertEqual([(x[0],x[1]) for x in events],[(1,2),(2,2)])
                            self.assertNotIn("synthetic-private-output",str(events))
                            self.assertNotIn("qnap",str(events))
                            self.assertEqual([x["host"] for x in result["items"]],["qnap","node-a"])

    async def test_missing_token_failure_timeout_and_busy(self):
        from unittest.mock import AsyncMock, Mock
        import anyio
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ,{**ENV,"XDG_DATA_HOME":directory},clear=True),patch.object(core,"DATA",Path(directory)):
                import server
                ctx=Mock()
                ctx.report_progress=AsyncMock()
                ctx.request_context=SimpleNamespace(meta={})
                hosts=["qnap","node-a"]
                with patch.object(core,"run",return_value={"exit_code":0,"output":"fixture"}) as run:
                    missing=await server.collect_batch_with_progress(ctx,hosts,"identity",30)
                    self.assertEqual(missing["native_progress"],{"status":"not_requested","attempted":0,"send_returned":0})
                    ctx.report_progress.assert_not_called()
                    ctx.request_context=SimpleNamespace(meta={"progressToken":"synthetic-token"})
                    ctx.report_progress.side_effect=RuntimeError("private transport error")
                    failed=await server.collect_batch_with_progress(ctx,hosts,"identity",30)
                    self.assertEqual(failed["native_progress"],{"status":"send_failed_or_timeout","attempted":1,"send_returned":0})
                    self.assertNotIn("private transport error",str(failed))
                    async def blocked(*args,**kwargs):
                        await anyio.sleep_forever()
                    ctx.report_progress.side_effect=blocked
                    timed=await server.collect_batch_with_progress(ctx,hosts,"identity",30)
                    self.assertEqual(timed["native_progress"],{"status":"send_failed_or_timeout","attempted":1,"send_returned":0})
                    with server.readonly_ops._BATCH_GATE:
                        busy=await server.collect_batch_with_progress(ctx,hosts,"identity",30)
                    self.assertEqual(busy["native_progress"],{"status":"not_started","attempted":0,"send_returned":0})
                    self.assertEqual(run.call_count,6)
                    for result in (missing,failed,timed):
                        self.assertEqual(result["collection_status"],"ok")
