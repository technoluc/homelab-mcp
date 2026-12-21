"""Provider-to-host secret delivery behind one approval card.

The secret never exists in the conversation: the server fetches it from the
provider at execution time, after the owner approved the exact provider
resource, host and sink entry, and hands the bytes straight to the secret sink
writer (secret_sinks.deliver), which verifies them on the host.

Built-in provider: ``cloudflare_tunnel`` fetches the connector token of one
Cloudflare Tunnel. Fixed API host; the account comes from the central
CLOUDFLARE_ACCOUNT_ID; the API token is a server-side secret file (or, with CLOUDFLARE_API_TOKEN_SOURCE=env, the Coolify secret CLOUDFLARE_API_TOKEN)
(``/run/secrets/homelab-inventory/cloudflare.api-token``, mode 0400) and is
never passed through tool arguments. Without that file the provider is off.
A tool argument only selects a tunnel (UUID) within that account and a
configured managed host; neither adds credentials, hosts or scopes.

Delivering a credential to a host is a security change: always a card, the
target is re-observed at execution, and outcomes are never retried.
"""
import json
import os
import re
import secrets
import ssl
import time
import urllib.error
import urllib.request

import core
import secret_sinks as ss
from inventory_secrets import read_secret

KIND = 'provider_secret_delivery'
API = 'https://api.cloudflare.com/client/v4'
ACCOUNT = re.compile(r'[0-9a-f]{32}\Z')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
TOKEN_FILE = 'cloudflare.api-token'
API_TOKEN = re.compile(r'[A-Za-z0-9_-]{20,200}\Z')
TUNNEL_TOKEN = re.compile(r'[A-Za-z0-9+/=_-]{32,4096}\Z')
MAX_RESPONSE = 65536
DEFAULT_NAME = 'cloudflared.token'
PROVIDERS = {
    'cloudflare_tunnel': {'title': 'Cloudflare Tunnel-connectortoken', 'sink': 'host_credstore'},
}


class ProviderError(Exception):
    def __init__(self, outcome):
        super().__init__(outcome)
        self.outcome = outcome


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _http(path, token):
    """GET one fixed Cloudflare API path. Returns the decoded JSON ``result``; never echoes the token."""
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(API + path, method='GET',
                                 headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
    try:
        with opener.open(req, timeout=15) as r:
            raw = r.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as e:
        raise ProviderError('provider_refused_permission' if e.code in (401, 403) else
                            'provider_not_found' if e.code == 404 else 'provider_refused') from None
    except (urllib.error.URLError, OSError, ValueError):
        raise ProviderError('provider_unavailable') from None
    if len(raw) > MAX_RESPONSE:
        raise ProviderError('provider_response_invalid')
    try:
        body = json.loads(raw)
    except ValueError:
        raise ProviderError('provider_response_invalid') from None
    if not isinstance(body, dict) or body.get('success') is not True or 'result' not in body:
        raise ProviderError('provider_response_invalid')
    return body['result']


def credentials():
    account = os.getenv('CLOUDFLARE_ACCOUNT_ID', '')
    if not ACCOUNT.fullmatch(account):
        raise ValueError('Cloudflare-levering is uitgeschakeld: CLOUDFLARE_ACCOUNT_ID ontbreekt of is ongeldig')
    try:
        # file (default, 0400) or env: the owner enters CLOUDFLARE_API_TOKEN with coolify_app_secret_link, no SSH step.
        token = read_secret(os.getenv('CLOUDFLARE_API_TOKEN_SOURCE', 'file'), 'CLOUDFLARE_API_TOKEN', TOKEN_FILE)
    except ValueError:
        raise ValueError('Cloudflare-levering is uitgeschakeld: geen serverzijdig API-token') from None
    if not API_TOKEN.fullmatch(token):
        raise ValueError('Cloudflare-levering is uitgeschakeld: API-token heeft een onverwacht formaat')
    return account, token


def observe_tunnel(account, token, tunnel_id):
    data = _http('/accounts/' + account + '/cfd_tunnel/' + tunnel_id, token)
    if (not isinstance(data, dict) or data.get('id') != tunnel_id or data.get('deleted_at')
            or not isinstance(data.get('name'), str) or not re.fullmatch(r'[\x20-\x7e]{1,100}', data['name'])):
        raise ProviderError('provider_response_invalid')
    return {'id': tunnel_id, 'name': data['name'], 'status': str(data.get('status', 'unknown'))[:40]}


def _check(provider, tunnel_id, host, name):
    if provider not in PROVIDERS:
        raise ValueError('Onbekende provider; ingebouwd: ' + ', '.join(sorted(PROVIDERS)))
    if not isinstance(tunnel_id, str) or not UUID.fullmatch(tunnel_id):
        raise ValueError('tunnel_id moet een UUID in kleine letters zijn')
    ss.check_sink(PROVIDERS[provider]['sink'])
    ss.check_host(host)
    ss.check_name(name)


def review(action_id, plan):
    t = plan['tunnel']
    verb = 'vervangen' if plan['expect'] == 'replace' else 'aanmaken'
    location = ss.TEMPLATES[plan['sink']]['dir'] + '/' + plan['name']
    title = 'Cloudflare-tunneltoken leveren · ' + plan['host']
    scope = ('Provider Cloudflare (vaste API-host)\nTunnel ' + t['name'] + ' (' + t['id'] + ')\n'
             'Host ' + plan['host'] + '\nBestand ' + location + ' (' + verb + ', root 0600)\n'
             'De server haalt het token pas na goedkeuring op en levert het rechtstreeks; het verschijnt niet in de chat.')
    impact = ('Wie dit token heeft kan deze tunnel laten draaien en verkeer ervan ontvangen. '
              + ('Het bestaande bestand wordt overschreven. ' if plan['expect'] == 'replace' else '')
              + 'Er wordt geen dienst herstart; niet automatisch opnieuw geprobeerd.')
    return {'id': action_id, 'host': plan['host'], 'action': KIND, 'title': title, 'script': scope, 'impact': impact,
            'operation': plan['expect'], 'provider': plan['provider'],
            'target': {'tunnel_id': t['id'], 'tunnel_name': t['name'], 'host': plan['host'], 'location': location}}


def risk(action):
    if action.get('operation') == 'replace':
        return 'security / credential delivery to host, overwrites existing file'
    return 'security / credential delivery to host'


def prepare(provider, tunnel_id, host, name=DEFAULT_NAME):
    _check(provider, tunnel_id, host, name)
    account, token = credentials()
    try:
        tunnel = observe_tunnel(account, token, tunnel_id)
    except ProviderError as e:
        raise ValueError('Cloudflare-tunnel kon niet worden bevestigd (' + e.outcome + ')') from None
    finally:
        token = None
    sink = PROVIDERS[provider]['sink']
    seen = ss.probe_state(sink, host, name)
    expect = 'replace' if seen['state'] == 'present' else 'new'
    plan = {'provider': provider, 'account': account, 'tunnel': tunnel, 'host': host, 'sink': sink, 'name': name,
            'expect': expect, 'generation': seen['generation']}
    action_id = secrets.token_urlsafe(24)
    expires = int(time.time()) + 600
    with core.transaction() as db:
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)', (action_id, host, json.dumps(plan), KIND, expires, 'pending', ''))
    return {**review(action_id, plan), 'expires': expires}


def execute(action_id, plan):
    card = review(action_id, plan)
    details = {'title': card['title'], 'target': card['target']}

    def result(code, message, outcome):
        return {'exit_code': code, 'output': message, 'outcome': outcome, 'verification': details}

    core.job_update(action_id, 'preflight', details)
    try:
        _check(plan['provider'], plan['tunnel']['id'], plan['host'], plan['name'])
        account, token = credentials()
        if account != plan['account']:
            return result(1, 'Cloudflare-account is gewijzigd sinds goedkeuring.', 'blocked_scope_changed')
        current = observe_tunnel(account, token, plan['tunnel']['id'])
        if current['name'] != plan['tunnel']['name']:
            return result(1, 'Cloudflare-tunnel is gewijzigd sinds goedkeuring.', 'blocked_scope_changed')
    except ValueError:
        return result(1, 'Levering kon bij uitvoering niet opnieuw worden bevestigd.', 'blocked_preflight')
    except ProviderError as e:
        return result(1, 'Cloudflare-tunnel kon bij uitvoering niet worden bevestigd.', e.outcome)
    core.job_update(action_id, 'fetching', details)
    value = None
    try:
        value = _http('/accounts/' + account + '/cfd_tunnel/' + plan['tunnel']['id'] + '/token', token)
        token = None
        if not isinstance(value, str) or not TUNNEL_TOKEN.fullmatch(value):
            return result(1, 'Cloudflare gaf geen geldig tunneltoken terug. Er is niets geschreven.', 'provider_response_invalid')
        core.job_update(action_id, 'delivering', details)
        outcome = ss.deliver(plan['sink'], plan['host'], plan['name'], value.encode('ascii'), plan['expect'],
                             plan.get('generation') if plan['expect'] == 'replace' else None)
    except ProviderError as e:
        return result(1, 'Cloudflare weigerde het tunneltoken. Er is niets geschreven.', e.outcome)
    finally:
        value = None
        token = None
    details['sink_outcome'] = outcome
    if outcome == 'stored_verified':
        return result(0, 'Tunneltoken geleverd en op de host gecontroleerd (root, 0600). Geen dienst herstart.', 'verified')
    if outcome == 'blocked_scope_changed':
        return result(1, 'Het doelbestand is gewijzigd sinds goedkeuring. Er is niets geschreven.', outcome)
    code = 124 if outcome == 'outcome_unknown' else 1
    return result(code, 'Levering niet bevestigd (' + outcome + '). Controleer de host; niet automatisch opnieuw geprobeerd.', outcome)
