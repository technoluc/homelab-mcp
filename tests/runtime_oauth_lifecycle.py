"""Isolated lifecycle tests for the pinned FastMCP OAuth proxy.

Real signature verification, token storage, FastMCP upstream OAuth HTTP requests and
Starlette routes; simulated IdP only. CI container has no network or secrets.
"""
import asyncio
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx
import httpx2
from fastmcp.server.auth.oauth_proxy.upstream import AsyncOAuth2Client
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from joserfc import jwk
from key_value.aio.stores.memory import MemoryStore
from mcp.server.auth.provider import TokenError, RegistrationError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl
from starlette.applications import Starlette
from starlette.routing import Route

import auth_config
import core
import mobile_review
from auth_config import FamilyOAuthProxy
from fastmcp.server.auth.oauth_proxy.models import ClientCode
from runtime_security import ENV, encoded

REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
SCOPES = list(auth_config.SCOPES)


class SimulatedIssuer:
    def __init__(self):
        self.keys = {name: rsa.generate_private_key(public_exponent=65537, key_size=2048)
                     for name in ("first", "next")}
        self.published = ["first"]
        self.fail_jwks = False
        self.requests = []
        self.refresh = {}
        self.refresh_calls = []
        self.codes = {}

    def token(self, kid="first", signer=None, omit=(), **changes):
        now = int(time.time())
        claims = {"sub": ENV["OIDC_OWNER_SUB"], "iss": ENV["OIDC_ISSUER"],
                  "aud": ENV["OIDC_CLIENT_ID"], "scope": " ".join(SCOPES),
                  "iat": now, "exp": now + 300}
        claims.update(changes)
        for field in omit:
            claims.pop(field, None)
        parts = ({"alg": "RS256", "typ": "JWT", "kid": kid}, claims)
        msg = b".".join(encoded(json.dumps(x).encode()) for x in parts)
        signature = self.keys[signer or kid].sign(msg, padding.PKCS1v15(), hashes.SHA256())
        return (msg + b"." + encoded(signature)).decode()

    def response(self, access=None, refresh="initial-refresh"):
        return {"access_token": access or self.token(), "refresh_token": refresh,
                "expires_in": 300, "refresh_expires_in": 900, "token_type": "Bearer",
                "scope": " ".join(SCOPES)}

    def http(self, request):
        self.requests.append((request.method, str(request.url)))
        if str(request.url) == ENV["OIDC_JWKS_URI"] and request.method == "GET":
            if self.fail_jwks:
                return httpx.Response(503)
            return httpx.Response(200, json={"keys": [
                {**jwk.import_key(self.keys[kid].public_key(), "RSA").as_dict(), "kid": kid}
                for kid in self.published]})
        if str(request.url) == ENV["OIDC_TOKEN_URL"] and request.method == "POST":
            form = parse_qs(request.content.decode())
            if form.get("grant_type") == ["refresh_token"]:
                token = form["refresh_token"][0]
                self.refresh_calls.append(token)
                result = self.refresh.pop(token, None)
            elif form.get("grant_type") == ["authorization_code"]:
                entry = self.codes.pop(form.get("code", [""])[0], None)
                result = None
                if entry:
                    verifier, response = entry
                    if form.get("code_verifier") == [verifier] and form.get("redirect_uri") == [mobile_review.callback_url()]:
                        result = response
            else:
                result = None
            return httpx.Response(200, json=result) if result else httpx.Response(400, json={"error": "invalid_grant"})
        raise AssertionError("Unexpected HTTP destination")

    def http2(self, request):
        # Same simulated issuer and request assertions for both HTTP stacks.
        # Construct a response of the correct transport's type.
        response = self.http(request)
        return httpx2.Response(response.status_code, content=response.content,
                               headers=dict(response.headers))

    def verifier(self, client):
        return auth_config.OwnerVerifier(owner_sub=ENV["OIDC_OWNER_SUB"],
            jwks_uri=ENV["OIDC_JWKS_URI"], issuer=ENV["OIDC_ISSUER"],
            audience=ENV["OIDC_CLIENT_ID"], algorithm="RS256",
            required_scopes=SCOPES, http_client=client)


class OAuthLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.idp = SimulatedIssuer()
        self.http = httpx2.AsyncClient(transport=httpx2.MockTransport(self.idp.http2))
        self.addAsyncCleanup(self.http.aclose)
        self.verifier = self.idp.verifier(self.http)
        env = patch.dict(os.environ, ENV, clear=True)
        env.start()
        self.addCleanup(env.stop)
        # Keep the real app's configuration; inject only temporary storage and
        # the HTTP transport at its boundary. Never read production OAuth data.
        with patch.object(auth_config, "owner_verifier", return_value=self.verifier), \
             patch.object(auth_config, "FamilyOAuthProxy", side_effect=lambda **kw: FamilyOAuthProxy(**kw, client_storage=MemoryStore())):
            self.proxy = auth_config.build_auth()
        self.proxy.set_mcp_path("/mcp")
        self.client = OAuthClientInformationFull(client_id="isolated-client", redirect_uris=[AnyUrl(REDIRECT)])
        self.other = OAuthClientInformationFull(client_id="other-client", redirect_uris=[AnyUrl(REDIRECT)])
        await self.proxy.register_client(self.client)
        await self.proxy.register_client(self.other)
        original_http_client = httpx2.AsyncClient
        def factory_client():
            # Exercise the actual upstream OAuth client, replacing only HTTP transport.
            # The constructor creates its client synchronously; do not mock token logic.
            with patch("fastmcp.server.auth.oauth_proxy.upstream.httpx2.AsyncClient",
                       side_effect=lambda **kw: original_http_client(
                           transport=httpx2.MockTransport(self.idp.http2), **kw)):
                return AsyncOAuth2Client(client_id=ENV["OIDC_CLIENT_ID"],
                                         client_secret=ENV["OIDC_CLIENT_SECRET"])
        factory = patch.object(self.proxy, "_create_upstream_oauth_client",
                               side_effect=factory_client)
        factory.start()
        self.addCleanup(factory.stop)

    async def issue(self, access=None, lifetime=300):
        # Seed ONLY the post-IdP-callback authorization code. The real proxy
        # issues and persists its own tokens; this is not a full browser login.
        response = self.idp.response(access)
        response["expires_in"] = lifetime
        code = ClientCode(code="disposable-code", client_id=self.client.client_id,
            redirect_uri=REDIRECT, code_challenge="test-challenge", code_challenge_method="S256",
            scopes=SCOPES, idp_tokens=response, expires_at=time.time()+60, created_at=time.time())
        await self.proxy._code_store.put(key=code.code, value=code)
        self.assertIsNone(await self.proxy.load_authorization_code(self.other, code.code))
        auth_code = await self.proxy.load_authorization_code(self.client, code.code)
        result = await self.proxy.exchange_authorization_code(self.client, auth_code)
        self.assertIsNone(await self.proxy.load_authorization_code(self.client, code.code))
        return result

    async def test_refresh_rotation_replay_client_binding_and_bearer_type(self):
        pair = await self.issue()
        self.assertIsNotNone(await self.proxy.load_access_token(pair.access_token))
        self.assertIsNone(await self.proxy.load_access_token(pair.refresh_token))
        self.assertIsNone(await self.proxy.load_refresh_token(self.other, pair.refresh_token))
        self.assertIsNone(await self.proxy.load_refresh_token(self.client, pair.access_token))
        refresh = await self.proxy.load_refresh_token(self.client, pair.refresh_token)
        self.assertIsNotNone(refresh)
        self.idp.refresh["initial-refresh"] = self.idp.response(refresh="rotated-upstream")
        updated = await self.proxy.exchange_refresh_token(self.client, refresh, SCOPES)
        self.assertNotEqual(updated.refresh_token, pair.refresh_token)
        self.assertIsNone(await self.proxy.load_refresh_token(self.client, pair.refresh_token))
        with self.assertRaises(TokenError):
            await self.proxy.exchange_refresh_token(self.client, refresh, SCOPES)
        self.assertEqual(self.idp.refresh_calls, ["initial-refresh"])
        self.assertIsNotNone(await self.proxy.load_access_token(updated.access_token))
        next_refresh = await self.proxy.load_refresh_token(self.client, updated.refresh_token)
        self.idp.refresh["rotated-upstream"] = self.idp.response(refresh="next-upstream")
        final = await self.proxy.exchange_refresh_token(self.client, next_refresh, SCOPES)
        self.assertIsNotNone(await self.proxy.load_access_token(final.access_token))
        self.assertEqual(self.idp.refresh_calls, ["initial-refresh", "rotated-upstream"])

    async def test_refresh_with_wrong_owner_or_reduced_scopes_cannot_authorize(self):
        for access in (self.idp.token(sub="wrong-owner"), self.idp.token(scope="openid")):
            with self.subTest(case="invalid upstream identity or scope"):
                pair = await self.issue()
                refresh = await self.proxy.load_refresh_token(self.client, pair.refresh_token)
                self.idp.refresh["initial-refresh"] = self.idp.response(access)
                updated = await self.proxy.exchange_refresh_token(self.client, refresh, SCOPES)
                # A minted proxy JWT is not authorization: the real upstream
                # verifier is consulted again before access is granted.
                self.assertIsNone(await self.proxy.load_access_token(updated.access_token))
                self.assertIsNone(await self.proxy.load_access_token(pair.access_token))

    async def test_upstream_refresh_rejection_and_local_revocation(self):
        pair = await self.issue()
        refresh = await self.proxy.load_refresh_token(self.client, pair.refresh_token)
        with self.assertRaises(TokenError) as error:
            await self.proxy.exchange_refresh_token(self.client, refresh, SCOPES)
        self.assertEqual(error.exception.error, "invalid_grant")
        self.assertEqual(self.idp.refresh_calls, ["initial-refresh"])
        await self.proxy.revoke_token(refresh)
        self.assertIsNone(await self.proxy.load_refresh_token(self.client, pair.refresh_token))
        # Local revocation now invalidates the family, not the upstream IdP grant.
        self.assertIsNone(await self.proxy.load_access_token(pair.access_token))
        self.assertTrue(self.proxy.revocation_options.enabled)

    async def test_connection_observations_preserve_auth_and_redact(self):
        import performance_ops as metrics
        import core
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(core,"DATA",Path(directory)):
                pair=await self.issue()
                self.assertIsNotNone(await self.proxy.load_access_token(pair.access_token))
                self.assertIsNone(await self.proxy.load_access_token("PRIVATE_INVALID_TOKEN"))
                refresh=await self.proxy.load_refresh_token(self.client,pair.refresh_token)
                with self.assertRaises(TokenError):
                    await self.proxy.exchange_refresh_token(self.client,refresh,SCOPES)
                await self.proxy.revoke_token(refresh)
                self.assertIsNone(await self.proxy.load_access_token(pair.access_token))
                view=metrics.auth_summary()
                by_op={group["operation"]:group["outcomes"] for group in view["groups"]}
                self.assertEqual(by_op["access"],{"validated":1,"local_reference_rejected":1,"family_unavailable":1})
                self.assertEqual(by_op["explicit_refresh"],{"upstream_grant_rejected":1})
                self.assertEqual(by_op["refresh_lookup"],{"available":1})
                self.assertGreaterEqual(by_op["owner_verifier"]["validated"],1)
                raw=(Path(directory)/"performance.db").read_bytes()
                for secret in ("PRIVATE_INVALID_TOKEN",pair.access_token,pair.refresh_token,"initial-refresh",self.client.client_id,ENV["OIDC_OWNER_SUB"]):
                    self.assertNotIn(secret,str(view))
                    self.assertNotIn(secret.encode(),raw)

    async def test_oauth_client_label_comes_from_the_presented_registration(self):
        """0.14.0 live finding: behind the proxy the authenticated token carries the upstream
        application id, which the proxy maps to a synthesized localhost client, so every client
        was labelled 'loopback'. The label must come from the registration in our own JWT."""
        import client_compat
        from types import SimpleNamespace
        import fastmcp.server.dependencies as deps
        pair = await self.issue()
        validated = await self.proxy.load_access_token(pair.access_token)
        self.assertNotEqual(validated.client_id, self.client.client_id)  # upstream identity, never the DCR client
        mw = client_compat.OAuthClientIdentity(self.proxy)
        cases = {"Bearer " + pair.access_token: "chatgpt",   # isolated-client registered the ChatGPT redirect
                 "Bearer " + pair.refresh_token: "unknown",  # a refresh token is no access reference
                 "Bearer not-a-jwt": "unknown", "": "unknown"}
        for header, expected in cases.items():
            client_compat._OAUTH_CLIENT_CACHE.clear()
            request = SimpleNamespace(headers={"authorization": header} if header else {})
            with self.subTest(header=header[:12]), patch.object(deps, "get_http_request", return_value=request), \
                 patch.object(deps, "get_access_token", return_value=validated):
                self.assertEqual(await mw._resolve(), expected)
        # Before the fix the label followed validated.client_id. With an IdP that sets azp/client_id
        # (Authentik), that is the upstream application id, which the proxy maps to a synthesized
        # localhost client: 'loopback' for every client. Without the presented JWT it is now 'unknown'.
        synthesized = await self.proxy.get_client(ENV["OIDC_CLIENT_ID"])
        self.assertEqual(client_compat.oauth_client_family(ENV["OIDC_CLIENT_ID"], [str(u) for u in synthesized.redirect_uris]), "loopback")
        client_compat._OAUTH_CLIENT_CACHE.clear()
        upstream_token = SimpleNamespace(client_id=ENV["OIDC_CLIENT_ID"])
        with patch.object(deps, "get_http_request", return_value=SimpleNamespace(headers={})), \
             patch.object(deps, "get_access_token", return_value=upstream_token):
            self.assertEqual(await mw._resolve(), "unknown")
        client_compat._OAUTH_CLIENT_CACHE.clear()

    async def test_registration_accepts_coding_client_loopback_redirects(self):
        # Claude Code (localhost, random or fixed port) and Codex (127.0.0.1, optional suffix).
        for index, uri in enumerate(("http://localhost:53682/callback", "http://localhost:8080/callback",
                                     "http://127.0.0.1:41234/callback", "http://127.0.0.1:5555/callback/XuuuHAzzHOni")):
            with self.subTest(uri=uri):
                client = OAuthClientInformationFull(client_id="coding-"+str(index), redirect_uris=[AnyUrl(uri)])
                await self.proxy.register_client(client)
                self.assertIsNotNone(await self.proxy.get_client("coding-"+str(index)))

    async def test_registration_rejects_unapproved_redirects(self):
        for uri in ("https://chatgpt.com.example.invalid/connector_platform_oauth_redirect",
                    "https://example.invalid/callback", "http://chatgpt.com/connector_platform_oauth_redirect",
                    "http://localhost.example.invalid/callback", "http://localhost:8080/other",
                    "http://198.51.100.10:8080/callback", "https://localhost:8080/callback",
                    "http://user@localhost:8080/callback", "http://127.0.0.1:8080/callback/../steal",
                    "https://claude.ai/api/mcp/auth_callback"):
            with self.subTest(uri=uri), self.assertRaises(RegistrationError):
                await self.proxy.register_client(OAuthClientInformationFull(client_id="blocked", redirect_uris=[AnyUrl(uri)]))


class JWKSLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.idp = SimulatedIssuer()
        self.http = httpx2.AsyncClient(transport=httpx2.MockTransport(self.idp.http2))
        self.addAsyncCleanup(self.http.aclose)
        self.verifier = self.idp.verifier(self.http)
        self.clock = time.monotonic()
        self.timing = patch("fastmcp.server.auth.providers.jwt.time",
            SimpleNamespace(time=time.time, monotonic=lambda: self.clock))
        self.timing.start()
        self.addCleanup(self.timing.stop)

    async def test_rotation_unknown_kid_and_removed_key(self):
        old = self.idp.token()
        new = self.idp.token(kid="next")
        self.assertIsNotNone(await self.verifier.verify_token(old))
        self.assertIsNone(await self.verifier.verify_token(new))
        self.assertIsNone(await self.verifier.verify_token(self.idp.token(kid="first", signer="next")))
        self.assertEqual(len(self.idp.requests), 1)
        self.idp.published = ["first", "next"]
        self.clock += 31
        self.assertIsNotNone(await self.verifier.verify_token(new))
        self.assertIsNotNone(await self.verifier.verify_token(old))
        self.idp.published = ["next"]
        self.clock += 3601
        self.assertIsNone(await self.verifier.verify_token(old))
        self.assertIsNotNone(await self.verifier.verify_token(new))
        self.assertEqual(len(self.idp.requests), 3)

    async def test_outage_expired_cache_fails_closed_and_recovers(self):
        token = self.idp.token()
        self.assertIsNotNone(await self.verifier.verify_token(token))
        self.idp.fail_jwks = True
        self.clock += 3601
        self.assertIsNone(await self.verifier.verify_token(token))
        self.assertIsNone(await self.verifier.verify_token(token))
        self.assertEqual(len(self.idp.requests), 2)
        self.idp.fail_jwks = False
        self.clock += 31
        self.assertIsNotNone(await self.verifier.verify_token(token))

    async def test_numeric_date_required_and_not_before(self):
        self.assertIsNotNone(await self.verifier.verify_token(self.idp.token(nbf=int(time.time())-1)))
        for token in (self.idp.token(omit=("exp",)), self.idp.token(exp=None),
                      self.idp.token(exp=True), self.idp.token(exp="9999999999"),
                      self.idp.token(nbf=int(time.time())+600),
                      self.idp.token(nbf="0"), self.idp.token(nbf=None)):
            self.assertIsNone(await self.verifier.verify_token(token))


class WebCallbackLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        for p in (patch.dict(os.environ, ENV, clear=True),
                  patch.object(core, "DATA", Path(self.temp.name))):
            p.start()
            self.addCleanup(p.stop)
        self.idp = SimulatedIssuer()
        self.http = httpx2.AsyncClient(transport=httpx2.MockTransport(self.idp.http2))
        self.addAsyncCleanup(self.http.aclose)
        self.verifier = self.idp.verifier(self.http)
        routes = []
        class Collector:
            def custom_route(self, path, methods):
                def register(fn):
                    routes.append(Route(path, fn, methods=methods))
                    return fn
                return register
        mobile_review.register(Collector())
        self.browser = httpx.AsyncClient(transport=httpx.ASGITransport(app=Starlette(routes=routes)),
            base_url=ENV["PUBLIC_URL"], follow_redirects=False)
        self.addAsyncCleanup(self.browser.aclose)
        self.real_client = httpx.AsyncClient
        self.action = core.prepare_shell("node-a", "id")
        self.url = "/approvals/" + self.action["id"]

    async def begin(self, code, access):
        page = await self.browser.get(self.url)
        self.assertEqual(page.status_code, 303)
        query = parse_qs(urlsplit(page.headers["location"]).query)
        self.assertEqual(query["code_challenge_method"], ["S256"])
        state = query["state"][0]
        with core.transaction() as db:
            verifier = db.execute("SELECT verifier FROM web_login WHERE state_hash=?",
                (mobile_review.digest(state),)).fetchone()[0]
        import hashlib
        self.assertEqual(query["code_challenge"], [encoded(hashlib.sha256(verifier.encode()).digest()).decode()])
        self.idp.codes[code] = (verifier, self.idp.response(access))
        return state

    async def callback(self, state, code):
        with patch.object(mobile_review, "owner_verifier", return_value=self.verifier), \
             patch.object(mobile_review.httpx, "AsyncClient", side_effect=lambda **kw:
                          self.real_client(transport=httpx.MockTransport(self.idp.http), **kw)):
            return await self.browser.get("/approvals/callback", params={"state": state, "code": code})

    async def test_real_http_callback_owner_state_pkce_replay_and_csrf(self):
        state = await self.begin("valid-code", self.idp.token())
        failed = await self.callback("x"*43, "valid-code")
        self.assertEqual(failed.status_code, 403)
        self.assertEqual(self.idp.requests, [])
        # Re-start after the invalid callback cleared the login cookie.
        state = await self.begin("valid-code-2", self.idp.token())
        result = await self.callback(state, "valid-code-2")
        self.assertEqual(result.status_code, 303)
        self.assertIn("HttpOnly", result.headers["set-cookie"])
        self.assertIn("Secure", result.headers["set-cookie"])
        view = await self.browser.get(self.url)
        self.assertEqual(view.status_code, 200)
        self.assertIn("Goedkeuren", view.text)
        replay = await self.callback(state, "valid-code-2")
        self.assertEqual(replay.status_code, 403)
        sid = self.browser.cookies.get(mobile_review.COOKIE)
        secret = mobile_review.session(sid, self.action["id"])[0]
        legacy = mobile_review.csrf_for(secret, self.action["id"])
        # The browser submits the token rendered on the review page; it is bound to
        # the exact reviewed scope and queue terms, unlike the unbound legacy value.
        rendered = re.findall(r'name="csrf" value="([0-9a-f]{64})"', view.text)
        self.assertEqual(len(rendered), 1)
        csrf = rendered[0]
        with patch.object(core, "run") as run:
            wrong = await self.browser.post(self.url+"/decision", data={"csrf": "bad", "decision": "approve"}, headers={"origin": ENV["PUBLIC_URL"]})
            self.assertEqual(wrong.status_code, 403)
            self.assertNotEqual(legacy, csrf)
            unbound = await self.browser.post(self.url+"/decision", data={"csrf": legacy, "decision": "approve"}, headers={"origin": ENV["PUBLIC_URL"]})
            self.assertEqual(unbound.status_code, 403)
            self.assertEqual(core.status(self.action["id"])["state"], "pending")
            good = await self.browser.post(self.url+"/decision", data={"csrf": csrf, "decision": "reject"}, headers={"origin": ENV["PUBLIC_URL"]})
            self.assertEqual(good.status_code, 303)
            self.assertEqual(core.status(self.action["id"])["state"], "rejected")
            self.assertFalse(core.worker_once())
            run.assert_not_called()

    async def test_callback_wrong_owner_expired_token_and_missing_code_denied(self):
        for index, access in enumerate((self.idp.token(sub="other-user"), self.idp.token(exp=int(time.time())-100), self.idp.token(omit=("exp",)))):
            state = await self.begin("code-"+str(index), access)
            response = await self.callback(state, "code-"+str(index))
            self.assertEqual(response.status_code, 403)
            self.assertIsNone(self.browser.cookies.get(mobile_review.COOKIE))
        state = await self.begin("unused", self.idp.token())
        response = await self.callback(state, "missing-code")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(core.status(self.action["id"])["state"], "pending")
