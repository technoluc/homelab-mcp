"""Dedicated Authentik OAuth configuration. Fail closed on missing settings."""
import os
import time
import math
import anyio
import httpx2
import performance_ops
import client_compat
from fastmcp.server.auth.oauth_proxy.upstream import OAuthError
from urllib.parse import urlsplit
from fastmcp.server.auth import OAuthProxy
from fastmcp.server.auth.auth import PrivateKeyJWTClientAuthenticator
from fastmcp.server.auth.oauth_proxy.models import JTIMapping
from key_value.aio.adapters.pydantic import PydanticAdapter
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.provider import TokenError
from mcp.server.auth.routes import build_metadata, cors_middleware
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import RequestBodyLimitMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse, Response
from starlette.routing import Route, request_response
from fastmcp.server.auth.providers.jwt import JWTVerifier

SCOPES = ['openid', 'offline_access']

def required(name):
    value = os.environ.get(name, '').strip()
    if not value:
        raise RuntimeError(f'Missing required configuration: {name}')
    return value

def https_url(name):
    value = required(name)
    p = urlsplit(value)
    if p.scheme != 'https' or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise RuntimeError(f'{name} must be an HTTPS URL without credentials, query or fragment')
    return value

class OwnerVerifier(JWTVerifier):
    def __init__(self, *, owner_sub, **kwargs):
        super().__init__(**kwargs)
        self.owner_sub = owner_sub

    async def verify_token(self, token):
        started=time.monotonic()
        outcome="interrupted"
        try:
            try:
                verified = await super().verify_token(token)
            except OverflowError:
                # Non-finite NumericDate can fail conversion in the upstream verifier.
                outcome="time_claim_rejected"
                return None
            claims = getattr(verified, 'claims', None) or {}
            if verified is None:
                outcome="jwt_not_validated"
                return None
            if claims.get('sub') != self.owner_sub:
                outcome="owner_rejected"
                return None
            now = time.time()
            exp = claims.get('exp')
            if type(exp) not in (int, float) or not now < exp < float('inf'):
                outcome="time_claim_rejected"
                return None
            if 'nbf' in claims:
                nbf = claims['nbf']
                if type(nbf) not in (int, float) or not -float('inf') < nbf <= now:
                    outcome="time_claim_rejected"
                    return None
            outcome="validated"
            return verified
        except Exception:
            outcome="verification_error"
            raise
        finally:
            performance_ops.record_auth("owner_verifier",outcome,time.monotonic()-started)


def owner_verifier():
    return OwnerVerifier(owner_sub=required('OIDC_OWNER_SUB'),
        jwks_uri=https_url('OIDC_JWKS_URI'), issuer=https_url('OIDC_ISSUER'),
        audience=required('OIDC_CLIENT_ID'), algorithm='RS256', required_scopes=SCOPES)

class FamilyOAuthProxy(OAuthProxy):
    """Local grant-family revocation; current dependency lock governs FastMCP.

    Each authorization creates one upstream_token_id; all access/refresh JTI
    mappings point to that record. Removing it invalidates the entire family.
    One lock covers validation (including transparent refresh), explicit refresh
    and revocation. This service runs ONE process/replica, not a distributed lock.
    The existing encrypted stores, signing key and token format are unchanged.
    """

    def __init__(self, **kwargs):
        if kwargs.get("upstream_revocation_endpoint"):
            raise ValueError("Upstream revocation requires a separately reviewed design")
        super().__init__(**kwargs)
        self.revocation_options = RevocationOptions(enabled=True)
        self._family_lock = anyio.Lock()
        # A rotated refresh token can still identify its family for revocation,
        # but never for access or refresh. Keep only the mapping, until JWT expiry.
        self._retired_refresh_store = PydanticAdapter(
            key_value=self._client_storage, pydantic_model=JTIMapping,
            default_collection="homelab-retired-refresh-jti-v1",
            raise_on_validation_error=True,
        )

    def _signed_reference(self, raw, use):
        if not isinstance(raw, str) or len(raw) > 16384:
            return None
        try:
            claims = self.jwt_issuer.verify_token(raw, expected_token_use=use)
            exp = claims.get("exp")
            if type(exp) not in (int, float) or not time.time() < exp < float("inf"):
                return None
            if not all(isinstance(claims.get(k), str) and claims[k] for k in ("jti", "client_id")):
                return None
            return claims
        except Exception:
            # Malformed or incorrectly signed reference; no store or upstream lookup.
            return None

    async def _family(self, claims, *, retired=False):
        mapping = await self._jti_mapping_store.get(key=claims["jti"])
        if mapping is None and retired:
            mapping = await self._retired_refresh_store.get(key=claims["jti"])
        if mapping is None or mapping.jti != claims["jti"]:
            return None
        family = await self._upstream_token_store.get(key=mapping.upstream_token_id)
        if family is None or family.client_id != claims["client_id"] or family.upstream_token_id != mapping.upstream_token_id:
            return None
        return mapping

    async def load_access_token(self, token):
        started=time.monotonic()
        outcome="interrupted"
        try:
            async with self._family_lock:
                claims = self._signed_reference(token, "access")
                if claims is None:
                    outcome="local_reference_rejected"
                    return None
                try:
                    if await self._family(claims) is None:
                        outcome="family_unavailable"
                        return None
                    verified=await super().load_access_token(token)
                    outcome="upstream_not_validated" if verified is None else "validated"
                    return verified
                except Exception:
                    # Storage or verifier failure must not authorize access.
                    outcome="validation_error"
                    return None
        finally:
            performance_ops.record_auth("access",outcome,time.monotonic()-started)

    async def _load_live_refresh(self, client, raw):
        claims = self._signed_reference(raw, "refresh")
        if claims is None or claims["client_id"] != client.client_id:
            return None
        if await self._family(claims) is None:
            return None
        token = await super().load_refresh_token(client, raw)
        if token is None or (token.expires_at is not None and token.expires_at <= time.time()):
            return None
        return token

    async def load_refresh_token(self, client, refresh_token):
        started=time.monotonic()
        outcome="interrupted"
        try:
            async with self._family_lock:
                token=await self._load_live_refresh(client, refresh_token)
                outcome="reference_unavailable" if token is None else "available"
                return token
        except Exception:
            outcome="lookup_error"
            raise
        finally:
            performance_ops.record_auth("refresh_lookup",outcome,time.monotonic()-started)

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        started=time.monotonic()
        outcome="interrupted"
        try:
            async with self._family_lock:
                # SDK loads metadata before calling exchange; recheck inside lock
                # so a stale object cannot refresh after rotation or revocation.
                current = await self._load_live_refresh(client, refresh_token.token)
                if current is None:
                    outcome="local_grant_rejected"
                    raise TokenError("invalid_grant", "Refresh token unavailable")
                if not set(scopes).issubset(current.scopes):
                    outcome="scope_rejected"
                    raise TokenError("invalid_scope", "Refresh scope not granted")
                claims = self._signed_reference(current.token, "refresh")
                if claims is None:
                    outcome="local_grant_rejected"
                    raise TokenError("invalid_grant", "Refresh token expired")
                mapping = await self._family(claims)
                if mapping is None:
                    outcome="local_grant_rejected"
                    raise TokenError("invalid_grant", "Refresh family unavailable")
                await self._retired_refresh_store.put(
                    key=claims["jti"], value=mapping,
                    ttl=max(1, math.ceil(claims["exp"] - time.time())),
                )
                try:
                    result=await super().exchange_refresh_token(client, current, scopes)
                except TokenError as exc:
                    # Upstream wraps invalid_grant as TokenError; classify only
                    # the typed cause, never untrusted error descriptions.
                    cause=exc.__cause__
                    if isinstance(cause,OAuthError) and cause.error=="invalid_grant":
                        outcome="upstream_grant_rejected"
                    else:
                        outcome="exchange_error"
                    raise
                outcome="exchanged"
                return result
        except httpx2.TransportError:
            outcome="upstream_transport_error"
            raise
        except OAuthError as exc:
            outcome="upstream_grant_rejected" if exc.error=="invalid_grant" else "exchange_error"
            raise
        except Exception:
            if outcome=="interrupted":
                outcome="exchange_error"
            raise
        finally:
            performance_ops.record_auth("explicit_refresh",outcome,time.monotonic()-started)

    async def _try_transparent_refresh(self, upstream_token_set):
        # Same upstream call, same return/exception semantics. No new refresh.
        started=time.monotonic()
        outcome="interrupted"
        try:
            result=await super()._try_transparent_refresh(upstream_token_set)
            outcome="refreshed"
            return result
        except httpx2.TransportError:
            outcome="upstream_transport_error"
            raise
        except OAuthError as exc:
            outcome="upstream_grant_rejected" if exc.error=="invalid_grant" else "refresh_error"
            raise
        except Exception:
            outcome="refresh_error"
            raise
        finally:
            performance_ops.record_auth("transparent_refresh",outcome,time.monotonic()-started)

    async def _revoke_reference(self, raw, client_id):
        async with self._family_lock:
            claims = self._signed_reference(raw, "access")
            refresh = False
            if claims is None:
                claims = self._signed_reference(raw, "refresh")
                refresh = True
            if claims is None or claims["client_id"] != client_id:
                return
            mapping = await self._family(claims, retired=refresh)
            if mapping is None:
                return
            # All siblings, including existing access tokens, lose the shared
            # upstream record. Old JTI/refresh metadata can expire naturally;
            # they cannot grant access without the family record.
            await self._upstream_token_store.delete(key=mapping.upstream_token_id)
            if await self._upstream_token_store.get(key=mapping.upstream_token_id) is not None:
                raise RuntimeError("Token family deletion not confirmed")

    async def revoke_token(self, token):
        # Direct provider hook accepts a local reference only. The stock SDK
        # revoke handler is NOT used: load_access_token returns upstream identity.
        await self._revoke_reference(token.token, token.client_id)

    def get_routes(self, mcp_path=None):
        routes = super().get_routes(mcp_path)
        revoke_url = str(self.base_url).rstrip("/") + "/revoke"
        authenticator = (
            PrivateKeyJWTClientAuthenticator(
                provider=self, cimd_manager=self._cimd_manager,
                token_endpoint_url=revoke_url,
            ) if self._cimd_manager is not None else ClientAuthenticator(self)
        )

        async def revoke(request):
            headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}
            def error(status, code):
                return JSONResponse({"error": code}, status_code=status, headers=headers)
            if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
                return error(400, "invalid_request")
            try:
                form = await request.form()
                if any(len(form.getlist(key)) != 1 for key in form):
                    return error(400, "invalid_request")
                raw = form.get("token")
                if not isinstance(raw, str) or not raw or len(raw) > 16384:
                    return error(400, "invalid_request")
                client = await authenticator.authenticate_request(request)
            except AuthenticationError:
                return error(401, "unauthorized_client")
            except (ValueError, TypeError):
                return error(400, "invalid_request")
            try:
                # Ignore token_type_hint: the signed token use is authoritative.
                await self._revoke_reference(raw, client.client_id)
            except Exception:
                # Do not promise successful revocation on a storage failure.
                return error(503, "temporarily_unavailable")
            # RFC 7009: unknown/invalid/other-client token is indistinguishable
            # from an already revoked token to an authenticated requester.
            return Response(status_code=200, headers=headers)

        metadata = build_metadata(
            self.base_url, self.service_documentation_url,
            self.client_registration_options or ClientRegistrationOptions(),
            self.revocation_options,
        )
        methods = ["client_secret_post", "client_secret_basic", "none"]
        if self._cimd_manager is not None:
            metadata.client_id_metadata_document_supported = True
            methods.append("private_key_jwt")
        metadata.token_endpoint_auth_methods_supported = methods
        metadata.revocation_endpoint_auth_methods_supported = methods
        handler = MetadataHandler(metadata)
        out = []
        replaced = 0
        for route in routes:
            if getattr(route, "path", None) == "/revoke":
                replaced += 1
                app = RequestBodyLimitMiddleware(request_response(revoke), 32768)
                app = CORSMiddleware(app, allow_origins=["*"],
                    allow_methods=["POST", "OPTIONS"], allow_headers=["MCP-Protocol-Version"])
                out.append(Route("/revoke", app, methods=["POST", "OPTIONS"]))
            elif getattr(route, "path", "").startswith("/.well-known/oauth-authorization-server"):
                out.append(Route(route.path, cors_middleware(handler.handle, ["GET", "OPTIONS"]),
                    methods=route.methods or ["GET", "OPTIONS"], name=route.name,
                    include_in_schema=route.include_in_schema))
            else:
                out.append(route)
        if replaced != 1:
            raise RuntimeError("Unexpected FastMCP revocation route contract")
        return out


def build_auth():
    base = https_url('PUBLIC_URL').rstrip('/')
    if urlsplit(base).path:
        raise RuntimeError('PUBLIC_URL must be the origin, without /mcp')
    client_id = required('OIDC_CLIENT_ID')
    key = required('MCP_JWT_SIGNING_KEY')
    if len(key) < 43:
        raise RuntimeError('MCP_JWT_SIGNING_KEY must be a strong random secret (at least 43 characters)')
    verifier = owner_verifier()
    return FamilyOAuthProxy(
        upstream_authorization_endpoint=https_url('OIDC_AUTH_URL'),
        upstream_token_endpoint=https_url('OIDC_TOKEN_URL'),
        upstream_client_id=client_id,
        upstream_client_secret=required('OIDC_CLIENT_SECRET'),
        token_verifier=verifier, base_url=base,
        jwt_signing_key=key, valid_scopes=SCOPES,
        forward_resource=False, forward_pkce=True,
        require_authorization_consent=True,
        # ChatGPT, Codex and Claude Code by default; HOMELAB_OAUTH_CLIENTS narrows or adds families.
        allowed_client_redirect_uris=client_compat.oauth_redirect_patterns(),
    )
