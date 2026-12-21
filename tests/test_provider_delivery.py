"""Provider-to-host delivery with a synthetic Cloudflare fixture; no network, real ledger and writer."""
import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import core
import inventory_secrets
import provider_delivery as pd
import secret_sinks as ss

ACCOUNT = '0123456789abcdef0123456789abcdef'
TUNNEL = '1a2b3c4d-2222-4333-8444-5555deadbeef'
API_TOKEN = 'synthetic-api-token-' + 'a' * 20
TUNNEL_TOKEN = 'synthetic-tunnel-token-' + 'B' * 40


class Provider:
    """Synthetic Cloudflare API: fixed paths only, records what was asked."""

    def __init__(self):
        self.paths = []
        self.name = 'fixture-tunnel'
        self.token = TUNNEL_TOKEN
        self.fail = {}

    def __call__(self, path, token):
        self.paths.append(path)
        assert token == API_TOKEN
        if path in self.fail:
            raise pd.ProviderError(self.fail[path])
        if path == '/accounts/' + ACCOUNT + '/cfd_tunnel/' + TUNNEL:
            return {'id': TUNNEL, 'name': self.name, 'status': 'inactive', 'deleted_at': None}
        if path == '/accounts/' + ACCOUNT + '/cfd_tunnel/' + TUNNEL + '/token':
            return self.token
        raise pd.ProviderError('provider_not_found')


class DeliveryLedgerTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        secrets_dir = tmp / 'secrets'
        secrets_dir.mkdir(mode=0o700)
        (secrets_dir / pd.TOKEN_FILE).write_text(API_TOKEN + '\n')
        os.chmod(secrets_dir / pd.TOKEN_FILE, 0o400)
        self.enterContext(patch.object(inventory_secrets, 'SECRET_DIRECTORY', str(secrets_dir)))
        self.enterContext(patch.dict(os.environ, {'CLOUDFLARE_ACCOUNT_ID': ACCOUNT, ss.SINKS_ENV: 'host_credstore'}))
        self.enterContext(patch.object(core, 'DATA', tmp / 'ledger'))
        self.d = tmp / 'host' / 'credstore'
        self.d.parent.mkdir(mode=0o700)
        self.enterContext(patch.dict(ss.TEMPLATES['host_credstore'], {'dir': str(self.d)}))
        self.provider = Provider()
        self.enterContext(patch.object(pd, '_http', side_effect=self.provider))
        self.calls = []

        def run(host, args, *, elevate=False, timeout=30, input_data=None, **kw):
            self.calls.append({'host': host, 'args': list(args), 'input': input_data})
            p = subprocess.run(args, input=input_data, capture_output=True, timeout=10)
            return {'exit_code': p.returncode, 'output': p.stdout.decode()}
        self.enterContext(patch.object(core, 'run', side_effect=run))

    def approve_and_run(self, a):
        reopened = core.pending_approval(a['id'])
        self.assertEqual(reopened['action'], pd.KIND)
        self.assertEqual(core.ui_decide(a['id'], core.issue_card(reopened), 'approve')['state'], 'queued')
        self.assertTrue(core.worker_once())
        return core.job_status(a['id'])

    def assert_no_secret_anywhere(self):
        for f in (Path(core.DATA)).rglob('*'):
            if f.is_file():
                data = f.read_bytes()
                self.assertNotIn(TUNNEL_TOKEN.encode(), data, f.name)
                self.assertNotIn(API_TOKEN.encode(), data, f.name)
        for c in self.calls:
            self.assertNotIn(TUNNEL_TOKEN, ' '.join(c['args']))

    def test_prepare_fetches_nothing_secret_and_writes_nothing(self):
        a = pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
        self.assertEqual(self.provider.paths, ['/accounts/' + ACCOUNT + '/cfd_tunnel/' + TUNNEL])
        self.assertEqual(a['operation'], 'new')
        self.assertIn('fixture-tunnel', a['script'])
        self.assertEqual(core.risk_for(a), 'security / credential delivery to host')
        self.assertFalse(self.d.exists() and any(self.d.iterdir()))
        self.assertEqual(core.status(a['id'])['state'], 'pending')
        self.assertNotIn(API_TOKEN, json.dumps(a))

    @unittest.skipUnless(os.geteuid() == 0, 'writer checks root ownership')
    def test_approved_delivery_is_verified_on_the_host(self):
        a = pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
        job = self.approve_and_run(a)
        self.assertEqual((job['state'], job['result']['outcome']), ('succeeded', 'verified'), job)
        self.assertEqual((self.d / 'cloudflared.token').read_text(), TUNNEL_TOKEN)
        self.assertEqual(self.provider.paths[-1], '/accounts/' + ACCOUNT + '/cfd_tunnel/' + TUNNEL + '/token')
        self.assertEqual(self.calls[-1]['input'], hashlib.sha256(TUNNEL_TOKEN.encode()).hexdigest().encode() + b'\n' + TUNNEL_TOKEN.encode())
        self.assertNotIn(TUNNEL_TOKEN, json.dumps(job))
        self.assert_no_secret_anywhere()
        b = pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
        self.assertEqual(b['operation'], 'replace')
        self.assertIn('overwrites', core.risk_for(b))

    @unittest.skipUnless(os.geteuid() == 0, 'writer checks root ownership')
    def test_scope_changes_after_approval_block_without_fetching_token(self):
        a = pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
        self.provider.name = 'renamed'
        job = self.approve_and_run(a)
        self.assertEqual((job['state'], job['result']['outcome']), ('failed_or_unknown', 'blocked_scope_changed'))
        self.assertNotIn('/token', ' '.join(self.provider.paths))
        b = pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b', 'other.token')
        ss.deliver('host_credstore', 'node-b', 'other.token', b'raced', 'new')
        job = self.approve_and_run(b)
        self.assertEqual((job['state'], job['result']['outcome']), ('failed_or_unknown', 'blocked_scope_changed'))
        self.assertEqual((self.d / 'other.token').read_bytes(), b'raced')
        c = pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b', 'third.token')
        with patch.dict(os.environ, {ss.SINKS_ENV: ''}):
            job = self.approve_and_run(c)
        self.assertEqual((job['state'], job['result']['outcome']), ('failed_or_unknown', 'blocked_preflight'))
        self.assertFalse((self.d / 'third.token').exists())

    def test_provider_failures_and_bad_tokens_write_nothing_and_never_retry(self):
        token_path = '/accounts/' + ACCOUNT + '/cfd_tunnel/' + TUNNEL + '/token'
        for setup in (lambda: self.provider.fail.__setitem__(token_path, 'provider_refused_permission'),
                      lambda: setattr(self.provider, 'token', 'short'),
                      lambda: setattr(self.provider, 'token', 'has space ' + 'x' * 40),
                      lambda: setattr(self.provider, 'token', {'not': 'a string'})):
            with self.subTest(setup=setup):
                self.provider.fail.clear()
                self.provider.token = TUNNEL_TOKEN
                a = pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
                setup()
                before = len(self.provider.paths)
                job = self.approve_and_run(a)
                self.assertEqual(job['state'], 'failed_or_unknown')
                self.assertIn(job['result']['outcome'], ('provider_refused_permission', 'provider_response_invalid'))
                self.assertEqual(self.provider.paths[before:].count(token_path), 1)
        self.assertFalse(self.d.exists() and any(self.d.iterdir()))

    def test_tunnel_name_cannot_spoof_card_lines(self):
        for name in ('ok\nHost node-a', 'x' * 101, '', 'tab\there'):
            with self.subTest(name=name[:12]):
                self.provider.name = name
                with self.assertRaisesRegex(ValueError, 'provider_response_invalid'):
                    pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
        self.assertEqual(self.calls, [])

    def test_api_token_can_come_from_the_coolify_secret_instead_of_a_file(self):
        # Phase 8 preparation: the owner enters CLOUDFLARE_API_TOKEN with coolify_app_secret_link (no SSH step).
        import output_store
        with patch.object(inventory_secrets, 'SECRET_DIRECTORY', '/nonexistent'), \
                patch.dict(os.environ, {'CLOUDFLARE_API_TOKEN_SOURCE': 'env', 'CLOUDFLARE_API_TOKEN': API_TOKEN}):
            self.assertEqual(pd.credentials(), (ACCOUNT, API_TOKEN))
            self.assertIn(API_TOKEN, output_store.known_secrets())  # redacted from every output
        with patch.dict(os.environ, {'CLOUDFLARE_API_TOKEN_SOURCE': 'env', 'CLOUDFLARE_API_TOKEN': ''}):
            with self.assertRaisesRegex(ValueError, 'uitgeschakeld'):
                pd.credentials()

    def test_disabled_and_invalid_arguments(self):
        with patch.dict(os.environ, {'CLOUDFLARE_ACCOUNT_ID': ''}):
            with self.assertRaisesRegex(ValueError, 'uitgeschakeld'):
                pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
        with patch.object(inventory_secrets, 'SECRET_DIRECTORY', '/nonexistent'):
            with self.assertRaisesRegex(ValueError, 'uitgeschakeld'):
                pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
        with patch.dict(os.environ, {ss.SINKS_ENV: ''}):
            with self.assertRaisesRegex(ValueError, 'disabled'):
                pd.prepare('cloudflare_tunnel', TUNNEL, 'node-b')
        for args in (('other', TUNNEL, 'node-b'), ('cloudflare_tunnel', TUNNEL.upper(), 'node-b'),
                     ('cloudflare_tunnel', '../x', 'node-b'), ('cloudflare_tunnel', TUNNEL, 'qnap'),
                     ('cloudflare_tunnel', TUNNEL, 'node-b', '../etc/passwd')):
            with self.subTest(args=args), self.assertRaises(ValueError):
                pd.prepare(*args)
        self.assertEqual(self.provider.paths, [])
        self.assertEqual(self.calls, [])


class HttpTests(unittest.TestCase):
    """_http: fixed host, no redirects, bounded response, token never in errors."""

    def opener(self, behaviour):
        seen = []

        class Opener:
            def open(self, req, timeout):
                seen.append(req)
                return behaviour()
        return Opener(), seen

    def response(self, body):
        class R(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False
        return R(body)

    def test_success_and_request_shape(self):
        op, seen = self.opener(lambda: self.response(b'{"success":true,"result":"ok"}'))
        with patch.object(pd.urllib.request, 'build_opener', return_value=op):
            self.assertEqual(pd._http('/accounts/x', API_TOKEN), 'ok')
        self.assertEqual(seen[0].full_url, 'https://api.cloudflare.com/client/v4/accounts/x')
        self.assertEqual(seen[0].get_method(), 'GET')

    def test_errors_map_to_outcomes_without_token(self):
        def http_error(code):
            def raise_():
                raise urllib.error.HTTPError('https://api.cloudflare.com/x', code, 'x', {}, io.BytesIO(b''))
            return raise_
        cases = ((http_error(403), 'provider_refused_permission'), (http_error(404), 'provider_not_found'),
                 (http_error(500), 'provider_refused'), (http_error(302), 'provider_refused'),
                 (lambda: (_ for _ in ()).throw(urllib.error.URLError('down')), 'provider_unavailable'),
                 (lambda: self.response(b'not json'), 'provider_response_invalid'),
                 (lambda: self.response(b'{"success":false,"result":"x"}'), 'provider_response_invalid'),
                 (lambda: self.response(b'x' * (pd.MAX_RESPONSE + 2)), 'provider_response_invalid'))
        for behaviour, outcome in cases:
            op, _ = self.opener(behaviour)
            with self.subTest(outcome=outcome), patch.object(pd.urllib.request, 'build_opener', return_value=op):
                with self.assertRaises(pd.ProviderError) as e:
                    pd._http('/x', API_TOKEN)
                self.assertEqual(e.exception.outcome, outcome)
                self.assertNotIn(API_TOKEN, str(e.exception))

    def test_redirects_are_refused(self):
        self.assertIsNone(pd._NoRedirect().redirect_request(None, None, 302, 'x', {}, 'https://evil.example'))


if __name__ == '__main__':
    unittest.main()
