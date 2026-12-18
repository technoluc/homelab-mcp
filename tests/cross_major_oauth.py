"""Cross-release OAuth store test: seed and roll back in the previous release image, upgrade in the candidate.

Only synthetic fixtures; shared temporary encrypted store; no external network.
"""
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet
from key_value.aio.stores.filetree import (
    FileTreeStore, FileTreeV1KeySanitizationStrategy,
    FileTreeV1CollectionSanitizationStrategy,
)
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper
from fastmcp.server.auth.oauth_proxy.models import ClientCode
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl
import auth_config
from runtime_security import ENV
from runtime_oauth_lifecycle import SimulatedIssuer, REDIRECT, SCOPES

def upstream_client_factory(issuer):
    """Upstream OAuth client of the FastMCP major in this image, wired to the simulated issuer
    (no network): FastMCP 4 on httpx2, FastMCP 3 on authlib/httpx."""
    try:
        from fastmcp.server.auth.oauth_proxy.upstream import AsyncOAuth2Client
        import httpx2
    except ImportError:
        from authlib.integrations.httpx_client import AsyncOAuth2Client
        import httpx
        return lambda: AsyncOAuth2Client(client_id=ENV["OIDC_CLIENT_ID"], client_secret=ENV["OIDC_CLIENT_SECRET"],
                                         transport=httpx.MockTransport(issuer.http))
    original_http_client = httpx2.AsyncClient

    def factory():
        with patch("fastmcp.server.auth.oauth_proxy.upstream.httpx2.AsyncClient",
                   side_effect=lambda **kw: original_http_client(transport=httpx2.MockTransport(issuer.http2), **kw)):
            return AsyncOAuth2Client(client_id=ENV["OIDC_CLIENT_ID"], client_secret=ENV["OIDC_CLIENT_SECRET"])
    return factory


async def main():
    phase, directory = sys.argv[1:]
    root = Path(directory)
    state = root / "fixture.json"
    if phase == "seed":
        # Persist only a synthetic issuer private key in an ephemeral CI directory.
        from cryptography.hazmat.primitives import serialization
        issuer = SimulatedIssuer()
        data = {"key": Fernet.generate_key().decode(), "issuer_key": issuer.keys["first"].private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()}
    else:
        from cryptography.hazmat.primitives import serialization
        issuer = SimulatedIssuer()
        data = json.loads(state.read_text())
        issuer.keys["first"] = serialization.load_pem_private_key(data["issuer_key"].encode(), password=None)
    # Static ephemeral issuer key avoids network and isolates real store compatibility.
    from cryptography.hazmat.primitives import serialization
    verifier = auth_config.OwnerVerifier(owner_sub=ENV["OIDC_OWNER_SUB"],
        public_key=issuer.keys["first"].public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
        issuer=ENV["OIDC_ISSUER"], audience=ENV["OIDC_CLIENT_ID"], algorithm="RS256",
        required_scopes=SCOPES)
    path = root / "store"
    path.mkdir(exist_ok=True)
    store = FernetEncryptionWrapper(key_value=FileTreeStore(data_directory=path,
        key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(path),
        collection_sanitization_strategy=FileTreeV1CollectionSanitizationStrategy(path)),
        fernet=Fernet(data["key"].encode()), raise_on_decryption_error=False)
    with patch.dict(os.environ, ENV, clear=True), patch.object(auth_config, "owner_verifier", return_value=verifier), patch.object(auth_config, "FamilyOAuthProxy", wraps=auth_config.FamilyOAuthProxy) as factory:
        original = factory._mock_wraps
        factory.side_effect = lambda **kw: original(**kw, client_storage=store)
        proxy = auth_config.build_auth()
    proxy.set_mcp_path("/mcp")
    client = OAuthClientInformationFull(client_id="cross-major-client", redirect_uris=[AnyUrl(REDIRECT)])
    if phase == "seed":
        await proxy.register_client(client)
        for label in ("revoked", "live", "revoke_after_upgrade", "rotate"):
            code = ClientCode(code="code-"+label, client_id=client.client_id, redirect_uri=REDIRECT,
                code_challenge="test", code_challenge_method="S256", scopes=SCOPES,
                idp_tokens=issuer.response(refresh="upstream-"+label), expires_at=time.time()+60, created_at=time.time())
            await proxy._code_store.put(key=code.code, value=code)
            pair = await proxy.exchange_authorization_code(client, await proxy.load_authorization_code(client, code.code))
            assert await proxy.verify_token(pair.access_token) is not None
            data[label] = {"access": pair.access_token, "refresh": pair.refresh_token}
        await proxy._revoke_reference(data["revoked"]["access"], client.client_id)
        state.write_text(json.dumps(data))
    else:
        assert await proxy.get_client(client.client_id) is not None
        for label in ("revoked", "revoke_after_upgrade", "live"):
            pair = data[label]
            denied = label == "revoked" or (phase == "rollback" and label == "revoke_after_upgrade")
            assert (await proxy.verify_token(pair["access"]) is None) == denied, (phase, label, "access")
            assert (await proxy.load_refresh_token(client, pair["refresh"]) is None) == denied, (phase, label, "refresh")
        if phase == "upgrade":
            await proxy._revoke_reference(data["revoke_after_upgrade"]["access"], client.client_id)
            assert await proxy.verify_token(data["revoke_after_upgrade"]["access"]) is None
            assert await proxy.load_refresh_token(client, data["revoke_after_upgrade"]["refresh"]) is None
    if phase == "upgrade":
        old = data["rotate"]
        issuer.refresh["upstream-rotate"] = issuer.response(refresh="upstream-rotated")
        factory = upstream_client_factory(issuer)
        refresh = await proxy.load_refresh_token(client, old["refresh"])
        assert refresh is not None
        with patch.object(proxy, "_create_upstream_oauth_client", side_effect=factory):
            pair = await proxy.exchange_refresh_token(client, refresh, SCOPES)
        assert issuer.refresh_calls == ["upstream-rotate"]
        assert pair.refresh_token != old["refresh"]
        assert await proxy.load_refresh_token(client, old["refresh"]) is None
        assert await proxy.verify_token(pair.access_token) is not None
        assert await proxy.load_refresh_token(client, pair.refresh_token) is not None
        data["rotated"] = {"access": pair.access_token, "refresh": pair.refresh_token}
        state.write_text(json.dumps(data))
    elif phase == "rollback":
        old, rotated = data["rotate"], data["rotated"]
        assert await proxy.load_refresh_token(client, old["refresh"]) is None
        assert await proxy.verify_token(rotated["access"]) is not None
        refresh = await proxy.load_refresh_token(client, rotated["refresh"])
        assert refresh is not None
        issuer.refresh["upstream-rotated"] = issuer.response(refresh="upstream-rollback")
        with patch.object(proxy, "_create_upstream_oauth_client", side_effect=upstream_client_factory(issuer)):
            pair = await proxy.exchange_refresh_token(client, refresh, SCOPES)
        assert issuer.refresh_calls == ["upstream-rotated"]
        assert await proxy.load_refresh_token(client, rotated["refresh"]) is None
        assert await proxy.verify_token(pair.access_token) is not None
        await proxy._revoke_reference(old["refresh"], client.client_id)
        assert await proxy.verify_token(pair.access_token) is None
        assert await proxy.load_refresh_token(client, pair.refresh_token) is None
        assert await proxy.verify_token(data["live"]["access"]) is not None
    print("Cross-major OAuth fixture passed:", phase, flush=True)

if __name__ == "__main__":
    asyncio.run(main())
