"""Real FastMCP and SDK routes; no production state, credentials or network."""
import asyncio
import hashlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from cryptography.fernet import Fernet
from key_value.aio.stores.filetree import (
    FileTreeStore, FileTreeV1KeySanitizationStrategy,
    FileTreeV1CollectionSanitizationStrategy,
)
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper
from starlette.applications import Starlette
from fastmcp.server.auth.oauth_proxy.models import ClientCode
from mcp.server.auth.provider import TokenError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

import auth_config
from runtime_security import ENV, encoded
import runtime_oauth_lifecycle as lifecycle
from runtime_oauth_lifecycle import REDIRECT, SCOPES


class RevocationTests(lifecycle.OAuthLifecycleTests):
    # Inherits prior lifecycle regression tests to check the same configuration.
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.browser = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=Starlette(routes=self.proxy.get_routes("/mcp"))),
            base_url=ENV["PUBLIC_URL"],
        )
        self.addAsyncCleanup(self.browser.aclose)

    async def revoke(self, raw, client=None, **extra):
        return await self.browser.post("/revoke", data={
            "client_id": client or self.client.client_id, "token": raw, **extra,
        })

    async def refresh(self, raw, client=None):
        return await self.browser.post("/token", data={
            "grant_type": "refresh_token", "client_id": client or self.client.client_id,
            "refresh_token": raw,
        })

    async def test_discovery_and_actual_endpoint_access_revoke(self):
        metadata = (await self.browser.get("/.well-known/oauth-authorization-server")).json()
        self.assertEqual(metadata["revocation_endpoint"], ENV["PUBLIC_URL"] + "/revoke")
        self.assertIn("none", metadata["revocation_endpoint_auth_methods_supported"])
        self.assertEqual((await self.browser.get("/revoke")).status_code, 405)
        first = await self.issue()
        second = await self.issue()
        self.assertIsNotNone(await self.proxy.verify_token(first.access_token))
        response = await self.revoke(first.access_token, token_type_hint="refresh_token")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.content, b"")
        self.assertIsNone(await self.proxy.verify_token(first.access_token))
        self.assertIsNone(await self.proxy.load_refresh_token(self.client, first.refresh_token))
        self.assertEqual((await self.refresh(first.refresh_token)).json()["error"], "invalid_grant")
        self.assertIsNotNone(await self.proxy.verify_token(second.access_token))
        self.assertEqual((await self.revoke(first.access_token)).status_code, 200)
        self.assertEqual(self.idp.refresh_calls, [])

    async def test_endpoint_refresh_revokes_all_siblings_including_rotated_alias(self):
        first = await self.issue()
        self.idp.refresh["initial-refresh"] = self.idp.response(refresh="rotated")
        response = await self.refresh(first.refresh_token)
        self.assertEqual(response.status_code, 200, response.text)
        second = response.json()
        self.assertIsNotNone(await self.proxy.verify_token(first.access_token))
        self.assertIsNotNone(await self.proxy.verify_token(second["access_token"]))
        self.assertIsNone(await self.proxy.load_refresh_token(self.client, first.refresh_token))
        self.assertEqual((await self.revoke(first.refresh_token)).status_code, 200)
        self.assertIsNone(await self.proxy.verify_token(first.access_token))
        self.assertIsNone(await self.proxy.verify_token(second["access_token"]))
        self.assertEqual((await self.refresh(second["refresh_token"])).json()["error"], "invalid_grant")
        self.assertEqual(self.idp.refresh_calls, ["initial-refresh"])

    async def test_cross_client_invalid_tokens_and_malformed_requests(self):
        pair = await self.issue()
        for raw in (pair.access_token, pair.refresh_token):
            self.assertEqual((await self.revoke(raw, client=self.other.client_id)).status_code, 200)
        self.assertEqual((await self.revoke("not-a-token")).status_code, 200)
        self.assertEqual((await self.revoke(self.idp.token())).status_code, 200)
        self.assertEqual((await self.revoke(pair.access_token, client="not-registered")).status_code, 401)
        self.assertEqual((await self.browser.post("/revoke", json={"token": pair.access_token})).status_code, 400)
        self.assertEqual((await self.browser.post("/revoke", data={"client_id": self.client.client_id})).status_code, 400)
        self.assertEqual((await self.browser.post("/revoke",
            content="client_id=isolated-client&token=one&token=two",
            headers={"content-type": "application/x-www-form-urlencoded"})).status_code, 400)
        self.assertEqual((await self.browser.post("/revoke",
            content="x"*32769, headers={"content-type": "application/x-www-form-urlencoded"})).status_code, 413)
        self.assertIsNotNone(await self.proxy.verify_token(pair.access_token))
        self.assertIsNotNone(await self.proxy.load_refresh_token(self.client, pair.refresh_token))

    async def test_refresh_wins_then_waiting_revocation_invalidates_rotated_family(self):
        pair = await self.issue()
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.proxy._create_upstream_oauth_client
        def factory():
            client = original()
            refresh = client.refresh_token
            async def delayed(*args, **kwargs):
                entered.set()
                await release.wait()
                return await refresh(*args, **kwargs)
            client.refresh_token = delayed
            return client
        self.idp.refresh["initial-refresh"] = self.idp.response(refresh="rotated")
        with patch.object(self.proxy, "_create_upstream_oauth_client", side_effect=factory):
            refresh_task = asyncio.create_task(self.refresh(pair.refresh_token))
            revoke_task = None
            try:
                await asyncio.wait_for(entered.wait(), 3)
                revoke_task = asyncio.create_task(self.revoke(pair.refresh_token))
                await asyncio.sleep(0)
                self.assertFalse(revoke_task.done())
            finally:
                release.set()
                tasks = [refresh_task] + ([revoke_task] if revoke_task else [])
                await asyncio.wait_for(asyncio.gather(*tasks), 5)
        rotated = refresh_task.result()
        self.assertEqual(rotated.status_code, 200, rotated.text)
        self.assertEqual(revoke_task.result().status_code, 200)
        self.assertIsNone(await self.proxy.verify_token(rotated.json()["access_token"]))
        self.assertIsNone(await self.proxy.load_refresh_token(self.client, rotated.json()["refresh_token"]))
        self.assertIsNone(await self.proxy.verify_token(pair.access_token))

    async def test_revocation_wins_stale_refresh_object_cannot_recreate_family(self):
        pair = await self.issue()
        stale = await self.proxy.load_refresh_token(self.client, pair.refresh_token)
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.proxy._upstream_token_store.delete
        async def delayed(*args, **kwargs):
            entered.set()
            await release.wait()
            return await original(*args, **kwargs)
        with patch.object(self.proxy._upstream_token_store, "delete", side_effect=delayed):
            revoke_task = asyncio.create_task(self.revoke(pair.access_token))
            refresh_task = None
            try:
                await asyncio.wait_for(entered.wait(), 3)
                refresh_task = asyncio.create_task(self.proxy.exchange_refresh_token(self.client, stale, SCOPES))
                await asyncio.sleep(0)
                self.assertFalse(refresh_task.done())
            finally:
                release.set()
                tasks = [revoke_task] + ([refresh_task] if refresh_task else [])
                results = await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 5)
        self.assertEqual(results[0].status_code, 200)
        self.assertIsInstance(results[1], TokenError)
        self.assertEqual(results[1].error, "invalid_grant")
        self.assertEqual(self.idp.refresh_calls, [])
        self.assertIsNone(await self.proxy.verify_token(pair.access_token))

    async def test_concurrent_refresh_replay_only_one_upstream_exchange(self):
        pair = await self.issue()
        stale = await self.proxy.load_refresh_token(self.client, pair.refresh_token)
        self.idp.refresh["initial-refresh"] = self.idp.response(refresh="rotated")
        results = await asyncio.gather(*(
            self.proxy.exchange_refresh_token(self.client, stale, SCOPES) for _ in range(2)
        ), return_exceptions=True)
        self.assertEqual(sum(isinstance(x, TokenError) for x in results), 1)
        self.assertEqual(self.idp.refresh_calls, ["initial-refresh"])
        good = next(x for x in results if not isinstance(x, Exception))
        self.assertIsNotNone(await self.proxy.verify_token(good.access_token))

    async def test_storage_failure_not_reported_as_success(self):
        pair = await self.issue()
        with patch.object(self.proxy._upstream_token_store, "delete", side_effect=OSError("test storage unavailable")):
            response = await self.revoke(pair.access_token)
            self.assertEqual(response.status_code, 503)
        self.assertIsNotNone(await self.proxy.verify_token(pair.access_token))
        self.assertEqual((await self.revoke(pair.access_token)).status_code, 200)
        self.assertIsNone(await self.proxy.verify_token(pair.access_token))

    async def test_legacy_encrypted_store_migration_and_restart(self):
        # Construct the old upstream class with the same format and signing key.
        from fastmcp.server.auth import OAuthProxy
        with tempfile.TemporaryDirectory() as td:
            path, key = Path(td), Fernet.generate_key()
            def store():
                return FernetEncryptionWrapper(
                    key_value=FileTreeStore(data_directory=path,
                        key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(path),
                        collection_sanitization_strategy=FileTreeV1CollectionSanitizationStrategy(path)),
                    fernet=Fernet(key), raise_on_decryption_error=False)
            def make(cls):
                with patch.object(auth_config, "owner_verifier", return_value=self.verifier), \
                     patch.object(auth_config, "FamilyOAuthProxy", side_effect=lambda **kw: cls(**kw, client_storage=store())):
                    proxy = auth_config.build_auth()
                proxy.set_mcp_path("/mcp")
                return proxy
            legacy = make(OAuthProxy)
            await legacy.register_client(self.client)
            code = ClientCode(code="legacy-code", client_id=self.client.client_id,
                redirect_uri=REDIRECT, code_challenge="test", code_challenge_method="S256",
                scopes=SCOPES, idp_tokens=self.idp.response(), expires_at=time.time()+60, created_at=time.time())
            await legacy._code_store.put(key=code.code, value=code)
            pair = await legacy.exchange_authorization_code(self.client,
                await legacy.load_authorization_code(self.client, code.code))
            upgraded = make(auth_config.FamilyOAuthProxy)
            self.assertIsNotNone(await upgraded.verify_token(pair.access_token))
            self.assertIsNotNone(await upgraded.load_refresh_token(self.client, pair.refresh_token))
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=Starlette(routes=upgraded.get_routes("/mcp"))),
                    base_url=ENV["PUBLIC_URL"]) as client:
                response = await client.post("/revoke", data={"client_id": self.client.client_id, "token": pair.refresh_token})
                self.assertEqual(response.status_code, 200)
            restarted = make(auth_config.FamilyOAuthProxy)
            self.assertIsNone(await restarted.verify_token(pair.access_token))
            self.assertIsNone(await restarted.load_refresh_token(self.client, pair.refresh_token))
            # A rollback cannot recover a deleted upstream family from old JTI.
            old_again = make(OAuthProxy)
            self.assertIsNone(await old_again.verify_token(pair.access_token))

    async def test_real_mcp_http_endpoint_rejects_revoked_bearer(self):
        from fastmcp import FastMCP
        mcp = FastMCP("disposable-revocation-test", auth=self.proxy)

        @mcp.tool
        def harmless():
            return "test only"

        first, second = await self.issue(), await self.issue()
        app = mcp.http_app(path="/mcp", stateless_http=True, json_response=True)
        def headers(raw):
            return {"Authorization": "Bearer " + raw,
                    "Accept": "application/json, text/event-stream"}
        request = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                              "clientInfo": {"name": "isolated-ci", "version": "1"}}}
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                    base_url=ENV["PUBLIC_URL"]) as client:
                before = await client.post("/mcp", json=request, headers=headers(first.access_token))
                self.assertEqual(before.status_code, 200, before.text)
                self.assertIn("result", before.json())
                revoke = await client.post("/revoke", data={"client_id": self.client.client_id,
                                                           "token": first.access_token})
                self.assertEqual(revoke.status_code, 200)
                after = await client.post("/mcp", json=request, headers=headers(first.access_token))
                self.assertEqual(after.status_code, 401)
                self.assertIn("invalid_token", after.headers["www-authenticate"])
                unaffected = await client.post("/mcp", json=request, headers=headers(second.access_token))
                self.assertEqual(unaffected.status_code, 200, unaffected.text)
                self.assertIn("result", unaffected.json())

    async def test_transparent_refresh_cannot_resurrect_revoked_family(self):
        # Upstream access expires while the signed downstream reference stays
        # valid. Exercise actual provider transparent refresh, not a mocked
        # authorization result or real IdP network.
        pair = await self.issue(access=self.idp.token(exp=int(time.time())-60))
        claims = self.proxy.jwt_issuer.verify_token(pair.access_token)
        mapping = await self.proxy._jti_mapping_store.get(key=claims["jti"])
        family = await self.proxy._upstream_token_store.get(key=mapping.upstream_token_id)
        family.expires_at = time.time()-60
        await self.proxy._upstream_token_store.put(key=mapping.upstream_token_id, value=family, ttl=900)
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.proxy._create_upstream_oauth_client
        def factory():
            client = original()
            refresh = client.refresh_token
            async def delayed(*args, **kwargs):
                entered.set()
                await release.wait()
                return await refresh(*args, **kwargs)
            client.refresh_token = delayed
            return client
        self.idp.refresh["initial-refresh"] = self.idp.response(refresh="rotated-upstream")
        with patch.object(self.proxy, "_create_upstream_oauth_client", side_effect=factory):
            access_task = asyncio.create_task(self.proxy.verify_token(pair.access_token))
            revoke_task = None
            try:
                await asyncio.wait_for(entered.wait(), 3)
                revoke_task = asyncio.create_task(self.revoke(pair.refresh_token))
                await asyncio.sleep(0)
                self.assertFalse(revoke_task.done())
            finally:
                release.set()
                tasks = [access_task] + ([revoke_task] if revoke_task else [])
                await asyncio.wait_for(asyncio.gather(*tasks), 5)
        # The already-authorized request may finish, but subsequent access
        # and refresh fail; the shared upstream family cannot be recreated.
        self.assertIsNotNone(access_task.result())
        self.assertEqual(revoke_task.result().status_code, 200)
        self.assertIsNone(await self.proxy.verify_token(pair.access_token))
        self.assertIsNone(await self.proxy.load_refresh_token(self.client, pair.refresh_token))
        self.assertEqual(self.idp.refresh_calls, ["initial-refresh"])

    async def test_actual_token_route_pkce_and_code_replay(self):
        verifier = "a"*43
        challenge = encoded(hashlib.sha256(verifier.encode()).digest()).decode()
        code = ClientCode(code="pkce-code", client_id=self.client.client_id,
            redirect_uri=REDIRECT, code_challenge=challenge, code_challenge_method="S256",
            scopes=SCOPES, idp_tokens=self.idp.response(), expires_at=time.time()+60, created_at=time.time())
        await self.proxy._code_store.put(key=code.code, value=code)
        fields = {"grant_type": "authorization_code", "client_id": self.client.client_id,
                  "code": code.code, "redirect_uri": REDIRECT, "code_verifier": verifier}
        bad = await self.browser.post("/token", data={**fields, "code_verifier": "b"*43})
        self.assertEqual(bad.json()["error"], "invalid_grant")
        valid = await self.browser.post("/token", data=fields)
        self.assertEqual(valid.status_code, 200, valid.text)
        self.assertIsNotNone(await self.proxy.verify_token(valid.json()["access_token"]))
        self.assertEqual((await self.browser.post("/token", data=fields)).json()["error"], "invalid_grant")
