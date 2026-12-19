"""Client-agnostic capability profile and presentation policy.

One backend serves ChatGPT, Codex, Claude Code and other MCP clients. Server-side
authorization, approval, ledger and execution never depend on the client; this
module only decides which *presentation* channel a client can use.

Rules:
- Detection is fail-closed for anything carrying authority: a single-use approval
  card capability is only issued to a client that can render the approval widget.
- Detection is display-only otherwise: hiding app-only callbacks from text-only
  clients is defense in depth, not the security boundary (the nonce is).
- Only fixed labels are returned; raw client metadata is never echoed.
"""
import contextvars
import os
from typing import Any
from urllib.parse import urlsplit

UI_EXTENSION = 'io.modelcontextprotocol/ui'
TASKS_EXTENSION = 'io.modelcontextprotocol/tasks'
OPENAI_META_PREFIX = 'openai/'

# OAuth redirect patterns per client family. Loopback patterns without a port
# match any port (RFC 8252 section 7.3, FastMCP redirect validation); they only
# reach a process on the owner's own machine, and Authentik owner login plus the
# explicit consent screen remain mandatory.
OAUTH_CLIENT_PROFILES = {
    # ChatGPT apps/connectors (also used by Codex cloud through ChatGPT connectors).
    'chatgpt': ('https://chatgpt.com/connector_platform_oauth_redirect',
                'https://chatgpt.com/connector/oauth/*'),
    # Claude Code: http://localhost:<random or --callback-port>/callback
    # (v2.1.229 briefly used 127.0.0.1, so accept both spellings).
    'claude-code': ('http://localhost/callback', 'http://127.0.0.1/callback'),
    # Codex CLI/IDE: http://127.0.0.1:<port>/callback, optionally with a
    # server-specific suffix /callback/<id> when no issuer support is advertised.
    'codex': ('http://127.0.0.1/callback', 'http://127.0.0.1/callback/*',
              'http://localhost/callback', 'http://localhost/callback/*'),
    # Claude web/desktop custom connectors. Not enabled by default.
    'claude': ('https://claude.ai/api/mcp/auth_callback',
               'https://claude.com/api/mcp/auth_callback'),
    # OpenBot (desktop/server app, 0.92.x) as an outgoing Streamable HTTP MCP client.
    # It registers by DCR with its loopback listener http://127.0.0.1:<port>/mcp-auth
    # (retrying localhost) or falls back to /callback. Not enabled by default.
    # Loopback only: OpenBot's web/app return pages, the openbot:// scheme, the
    # vendor relay and any private-address or wildcard host stay refused until a
    # need is shown.
    'openbot': ('http://127.0.0.1/mcp-auth', 'http://localhost/mcp-auth',
                'http://127.0.0.1/callback', 'http://localhost/callback'),
}
DEFAULT_OAUTH_CLIENTS = ('chatgpt', 'claude-code', 'codex')
OAUTH_CLIENTS_SETTING = 'HOMELAB_OAUTH_CLIENTS'


def oauth_clients(value: str | None = None) -> tuple[str, ...]:
    """Parse the enabled OAuth client families. Unknown names fail closed."""
    raw = os.environ.get(OAUTH_CLIENTS_SETTING) if value is None else value
    if raw is None or not raw.strip():
        return DEFAULT_OAUTH_CLIENTS
    names = tuple(dict.fromkeys(n.strip().lower() for n in raw.split(',') if n.strip()))
    unknown = [n for n in names if n not in OAUTH_CLIENT_PROFILES]
    if unknown or not names:
        raise RuntimeError(OAUTH_CLIENTS_SETTING + ' contains an unknown client family; allowed: '
                           + ', '.join(sorted(OAUTH_CLIENT_PROFILES)))
    return names


def oauth_redirect_patterns(value: str | None = None) -> list[str]:
    patterns = []
    for name in oauth_clients(value):
        for pattern in OAUTH_CLIENT_PROFILES[name]:
            if pattern not in patterns:
                patterns.append(pattern)
    return patterns


def client_family(name: Any) -> str:
    """Map an untrusted clientInfo.name to a fixed label; never echo the raw name."""
    if not isinstance(name, str):
        return 'unknown'
    n = name.strip().lower()
    if not n:
        return 'unknown'
    if 'codex' in n:
        return 'codex'
    if 'claude-code' in n or 'claude code' in n or n == 'claude_code':
        return 'claude-code'
    if 'openai' in n or 'chatgpt' in n:
        return 'chatgpt'
    if 'claude' in n or 'anthropic' in n:
        return 'claude'
    if 'openbot' in n:
        return 'openbot'
    return 'other'


# OAuth client family of the current request, from the server-side OAuth
# registration behind the access token (not from self-reported clientInfo).
# Set per request by OAuthClientIdentity; 'unknown' outside a tool call.
_OAUTH_CLIENT = contextvars.ContextVar('homelab_oauth_client', default='unknown')
_OAUTH_CLIENT_CACHE: dict[str, str] = {}
_OAUTH_CLIENT_CACHE_MAX = 256


def _loopback_path(uri: str):
    try:
        parts = urlsplit(uri)
    except Exception:
        return None
    if parts.scheme != 'http' or (parts.hostname or '') not in ('127.0.0.1', 'localhost'):
        return None
    return parts.path or '/'


def oauth_client_family(client_id: Any, redirect_uris: Any = ()) -> str:
    """Map an OAuth registration to a fixed label; never echo raw values.

    CIMD clients are identified by their metadata URL host. DCR clients by
    the redirect URIs the server accepted at registration: /mcp-auth is used
    only by OpenBot (also next to its /callback fallback). A registration with
    only loopback /callback is shared by Claude Code, Codex and OpenBot and
    stays 'loopback'. This labels a registration; it grants
    nothing and never changes authorization.
    """
    if not isinstance(client_id, str) or not client_id:
        return 'unknown'
    if client_id.startswith('https://'):
        host = (urlsplit(client_id).hostname or '').lower()
        if host == 'chatgpt.com':
            return 'chatgpt'
        if host in ('claude.ai', 'claude.com'):
            return 'claude'
        return 'other'
    uris = [u for u in (redirect_uris or ()) if isinstance(u, str)]
    if not uris:
        return 'unknown'
    paths = {_loopback_path(u) for u in uris}
    if None in paths:
        hosts = {(urlsplit(u).hostname or '').lower() for u in uris}
        if hosts == {'chatgpt.com'}:
            return 'chatgpt'
        if hosts <= {'claude.ai', 'claude.com'}:
            return 'claude'
        return 'other'
    # /mcp-auth is OpenBot's own loopback listener; Claude Code and Codex never register it.
    # OpenBot registers it together with its /callback fallback (0.13.3 live test), so any
    # registration that contains it is OpenBot.
    if '/mcp-auth' in paths:
        return 'openbot'
    return 'loopback'


def oauth_client() -> str:
    return _OAUTH_CLIENT.get()


def _session(ctx):
    try:
        return ctx.session
    except Exception:
        return None


def _request_context(ctx):
    try:
        return ctx.request_context
    except Exception:
        return None


def current_context():
    try:
        from fastmcp.server.dependencies import get_context
        return get_context()
    except Exception:
        return None


# The server does not enable the MCP tasks extension (yet).
TASKS_SERVER_ENABLED = False

# Used only when the MCP runtime package is absent (stdlib unit tests).
MODERN_PROTOCOL_FALLBACK = frozenset({'2026-07-28'})


def declared_elicitation_modes(caps: Any) -> list:
    """Elicitation modes a client capability object declares: [], ['form'], ['url'] or ['form', 'url']."""
    declared = getattr(caps, 'elicitation', None) if caps is not None else None
    if declared is None:
        return []
    modes = [mode for mode in ('form', 'url') if getattr(declared, mode, None) is not None]
    return modes or ['form']


def profile(ctx=None) -> dict:
    """Fixed-label capability profile for the current request.

    ui is True (widget-capable), False (text-only) or None (no request context,
    e.g. direct internal calls and unit tests). Callers decide how to treat None.
    """
    ctx = current_context() if ctx is None else ctx
    rc = _request_context(ctx) if ctx is not None else None
    if ctx is None or rc is None:
        return {'client': 'unknown', 'client_basis': 'no_request_context', 'ui': None, 'ui_basis': 'no_request_context',
                'elicitation': None, 'elicitation_basis': 'no_request_context', 'tasks': None}
    session = _session(ctx)
    params = getattr(session, 'client_params', None) if session is not None else None
    info = getattr(params, 'client_info', None) or getattr(params, 'clientInfo', None)
    family = client_family(getattr(info, 'name', None))
    meta = rc.meta if isinstance(getattr(rc, 'meta', None), dict) else {}

    def announced(identifier):
        try:
            if ctx.client_supports_extension(identifier):
                return True
        except Exception:
            pass
        try:
            return ctx.client_extension_settings(identifier) is not None
        except Exception:
            return False

    if announced(UI_EXTENSION):
        ui, basis = True, 'ui_extension_announced'
    elif any(isinstance(k, str) and k.startswith(OPENAI_META_PREFIX) for k in meta):
        ui, basis = True, 'chatgpt_host_metadata'
    elif family == 'chatgpt':
        ui, basis = True, 'chatgpt_client'
    else:
        ui, basis = False, 'not_announced'
    caps = getattr(session, 'client_capabilities', None) if session is not None else None
    declared = getattr(caps, 'elicitation', None) is not None if caps is not None else False
    # A capability flag alone is not a usable channel: the modern stateless
    # protocol has no server-initiated elicitation request, so report what the
    # server can actually use, with the basis, instead of a contradiction.
    try:
        from mcp_types.version import MODERN_PROTOCOL_VERSIONS
    except ImportError:  # stdlib-only unit environment
        MODERN_PROTOCOL_VERSIONS = MODERN_PROTOCOL_FALLBACK
    modern = getattr(rc, 'protocol_version', None) in MODERN_PROTOCOL_VERSIONS
    if modern:
        elicitation, e_basis = False, 'unavailable_in_protocol'
    else:
        elicitation, e_basis = declared, 'client_capability_declared' if declared else 'not_declared'
    tasks_announced = announced(TASKS_EXTENSION)
    # Evidence only (v0.16 approval-link research): the elicitation modes this
    # request declares. On 2026-07-28 they ride the request's _meta, on older
    # versions the session; an empty elicitation object means form only (spec
    # backwards compatibility). Nothing branches on this field.
    modes = declared_elicitation_modes(caps)
    # clientInfo is whatever the client says about itself (claude.ai reports
    # claude-code); tasks is usable only if both sides enable it.
    return {'client': family, 'client_basis': 'self_reported_client_info', 'ui': ui, 'ui_basis': basis,
            'elicitation': elicitation, 'elicitation_basis': e_basis,
            'elicitation_modes_declared': modes,
            'tasks': bool(tasks_announced and TASKS_SERVER_ENABLED), 'tasks_client_announced': tasks_announced,
            'tasks_server_enabled': TASKS_SERVER_ENABLED,
            'oauth_client': _OAUTH_CLIENT.get(), 'oauth_client_basis': 'oauth_registration'}


def is_app_only(meta: Any) -> bool:
    """True for private widget callbacks (MCP Apps visibility ['app'])."""
    if not isinstance(meta, dict):
        return False
    ui = meta.get('ui')
    visibility = ui.get('visibility') if isinstance(ui, dict) else None
    return isinstance(visibility, (list, tuple)) and list(visibility) == ['app']


def approval_presentation(action_id: str, prof: dict, *, ui_enabled: bool,
                          web_enabled: bool, approval_url: str | None) -> dict:
    """Describe how the owner can review this exact action from the current client.

    Never grants authority: every channel ends in the existing human-only
    decision paths (widget nonce, Authentik owner web review or approve.py).
    """
    widget = bool(ui_enabled) and prof.get('ui') is not False
    web = bool(web_enabled) and bool(approval_url)
    channels = [
        {'kind': 'widget', 'available': widget},
        {'kind': 'owner_web_review', 'available': web, **({'url': approval_url} if web else {})},
        {'kind': 'server_cli', 'available': True, 'note': 'approve.py on the Homelab MCP host'},
    ]
    # ChatGPT ends a turn while job_wait is still pending (0.12.3 acceptance, DEF-01):
    # there the card asks the chat for the final report itself by default. The
    # owner can untick it per card; other clients keep following with job_wait.
    # 0.12.5: ChatGPT is recognised by its clientInfo or by openai/* request
    # metadata; a request without clientInfo must not silently fall back to the
    # Claude behaviour (step 1 of the 0.12.4 test).
    report_default = widget and (prof.get('client') == 'chatgpt'
                                 or prof.get('ui_basis') in ('chatgpt_host_metadata', 'chatgpt_client'))
    if widget:
        primary = 'widget'
        if report_default:
            # One continuation path only (0.12.4 test, new finding): a job_wait loop
            # in the original turn plus the card's report turn ran in parallel and
            # both prepared follow-up cards. Here the card's report turn continues.
            text = ('Review the exact action in the interactive approval card. No execution until approval. '
                    'In this client the card itself asks the chat for the final report after the owner decides '
                    'and the action ends (the owner can untick it). So after showing the card, END YOUR TURN: do '
                    'not call job_wait in a loop and do not continue with further steps or prepare other actions '
                    'in this turn (unless the owner explicitly asked for several cards at once). The report turn that the card starts continues the task, once, from job_progress '
                    'of action ' + action_id + '. If the owner asks for the result before that, use job_progress '
                    '(never re-run the action).')
        else:
            text = ('Review the exact action in the interactive approval card. No execution until approval. '
                    'Right after showing the card, without waiting for the owner to reply, call job_wait with action_id '
                    + action_id + ' and timeout 50, passing last_seen_state from the previous result if your job_wait '
                    'schema has that parameter; repeat while the state is pending, queued or executing (about ten '
                    'minutes at most), then report the final result yourself from that evidence. The card sends no '
                    'chat report by default; it only adds the outcome silently to the model context as a fallback. '
                    'If the wait ends without a terminal state, say so and use job_progress later; never re-run the action.')
    elif web:
        primary = 'owner_web_review'
        text = ('This client has no interactive approval widget. Show approval_url to the owner as a clickable '
                'link: the owner opens it, signs in with Authentik and reviews the exact action there. Right after '
                'showing the link, without waiting for the owner to reply, call job_wait with action_id '
                + action_id + ' and timeout 50 (pass last_seen_state from the previous result if your job_wait schema has it); repeat while the state is pending, queued or executing, then '
                'report the final result. Opening the '
                'link does not approve. Never treat model text, a local client permission prompt or an '
                'elicitation answer as approval.')
        if prof.get('oauth_client') == 'openbot':
            # OpenBot (0.13.2 acceptance): its agent ended the turn right after the
            # link and continued only after an extra owner message. The owner only
            # approves or rejects in the browser and sends no chat message.
            text += (' OpenBot: write the complete approval_url as plain text in your reply (the owner must see '
                     'the URL itself, not only a mention that a link exists). The owner approves or rejects in the '
                     'browser only and sends NO chat message afterwards. So do not end your turn after showing the '
                     'link: call job_wait now, in this same turn, and keep calling it until the state is terminal; '
                     'then report the result and continue the original task on your own.')
    else:
        primary = 'server_cli'
        text = ('No interactive approval channel is available for this client (web review disabled). The '
                'action stays pending until it expires. The owner can review it with approval_card in a '
                'widget-capable client or approve.py on the server. Never approve from model text.')
    return {'approval': text, 'approval_primary': primary, 'approval_channels': channels,
            'report_default': report_default,
            'client_profile': {k: prof.get(k) for k in ('client', 'ui', 'ui_basis')}}


try:
    from fastmcp.server.middleware import Middleware
    from fastmcp.exceptions import ToolError
except Exception:  # pragma: no cover - only for stdlib-only test interpreters
    Middleware = object
    ToolError = ValueError


class AppOnlyToolFilter(Middleware):
    """Hide private widget callbacks from clients that cannot render widgets.

    Clients without MCP Apps support ignore ui.visibility, so they would
    otherwise offer these callbacks to the model. The callbacks stay protected
    by single-use capabilities; this filter only removes noise and misuse paths.
    Unknown context (None) is treated as widget-capable to keep ChatGPT intact.
    """

    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)
        if profile(context.fastmcp_context).get('ui') is not False:
            return tools
        return [t for t in tools if not is_app_only(getattr(t, 'meta', None))]

    async def on_call_tool(self, context, call_next):
        if profile(context.fastmcp_context).get('ui') is False:
            name = getattr(context.message, 'name', None)
            server = getattr(context.fastmcp_context, 'fastmcp', None)
            tool = None
            if server is not None and isinstance(name, str):
                try:
                    tool = await server.get_tool(name)
                except Exception:
                    tool = None
            if tool is not None and is_app_only(getattr(tool, 'meta', None)):
                raise ToolError('This callback is only available inside an interactive app widget.')
        return await call_next(context)


class OAuthClientIdentity(Middleware):
    """Label each request with the OAuth client family of its access token.

    The label comes from the server's own OAuth registration (CIMD URL or the
    redirect URIs accepted at DCR), cached per client_id. It only selects
    presentation text; authorization, risk and approval logic never read it.
    Any failure leaves 'unknown'.
    """

    def __init__(self, provider=None):
        self._provider = provider

    def _presented_client_id(self):
        """Downstream client_id from the bearer token the client presented (our own signed JWT).

        The authenticated AccessToken carries the upstream identity: behind the OAuth proxy its
        client_id is the upstream application's id, the same for every client (0.14.0 live
        acceptance: every client was labelled 'loopback' through the proxy's synthesized upstream
        client). The registration that matters is the one in our JWT. Signature and expiry are
        checked by the provider's own reference check; anything else yields None."""
        check = getattr(self._provider, '_signed_reference', None)
        if check is None:
            return None
        try:
            from fastmcp.server.dependencies import get_http_request
            header = get_http_request().headers.get('authorization') or ''
        except Exception:
            return None
        scheme, _, raw = header.partition(' ')
        if scheme.lower() != 'bearer' or not raw.strip():
            return None
        try:
            claims = check(raw.strip(), 'access')
        except Exception:
            return None
        client_id = claims.get('client_id') if isinstance(claims, dict) else None
        return client_id if isinstance(client_id, str) and client_id else None

    async def _resolve(self):
        client_id = self._presented_client_id()
        if client_id is None:
            try:
                from fastmcp.server.dependencies import get_access_token
                token = get_access_token()
            except Exception:
                return 'unknown'
            client_id = getattr(token, 'client_id', None)
            # The upstream application's id names no downstream registration.
            if client_id is not None and client_id == getattr(self._provider, '_upstream_client_id', None):
                return 'unknown'
        if not isinstance(client_id, str) or not client_id:
            return 'unknown'
        cached = _OAUTH_CLIENT_CACHE.get(client_id)
        if cached is not None:
            return cached
        uris = ()
        if not client_id.startswith('https://') and self._provider is not None:
            try:
                client = await self._provider.get_client(client_id)
                uris = tuple(str(u) for u in (getattr(client, 'redirect_uris', None) or ()))
            except Exception:
                return 'unknown'
        family = oauth_client_family(client_id, uris)
        if len(_OAUTH_CLIENT_CACHE) >= _OAUTH_CLIENT_CACHE_MAX:
            _OAUTH_CLIENT_CACHE.clear()
        _OAUTH_CLIENT_CACHE[client_id] = family
        return family

    async def on_request(self, context, call_next):
        reset = _OAUTH_CLIENT.set(await self._resolve())
        try:
            return await call_next(context)
        finally:
            _OAUTH_CLIENT.reset(reset)
