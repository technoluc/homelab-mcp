"""Stdin-only data transport for fixed programs: no network, local child only."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core


class InputDataTransportTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core,'DATA',Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.enterContext(patch.dict(os.environ,{'SUDO_PASSWORD_NODE_A':'test-secret'}))
        self.seen=[]
        def local(host,args):
            self.seen.append((host,list(args)))
            # Echo stdin back so the test can see exactly what was delivered.
            return ['sh','-c','cat']
        self.enterContext(patch.object(core,'ssh_command',side_effect=local))

    def test_data_goes_to_stdin_only(self):
        value=b'synthetic-value-\x00\xff\n'
        r=core._run('node-b',['sh','-c','true','sh','name'],input_data=value)
        self.assertEqual(r['exit_code'],0)
        self.assertEqual(r['output'].encode('utf-8','replace'),value.decode('utf-8','replace').encode())
        host,argv=self.seen[0]
        self.assertNotIn('synthetic-value',' '.join(argv))

    def test_password_sudo_refuses_input_data(self):
        # A wrong sudo password would make sudo read the data as further password attempts.
        self.assertIn('node-a', core.PASSWORD_HOSTS)
        with patch.object(core, 'sudo_secret_ok', return_value=True), self.assertRaisesRegex(ValueError, 'passwordless'):
            core._run('node-a', ['sh', '-c', 'true'], elevate=True, input_data=b'DATA')
        self.assertEqual(self.seen, [])

    def test_refusals(self):
        for kwargs in ({'input_data':'text'},{'input_data':b'x','stream_script':True}):
            with self.assertRaises(ValueError):
                core._run('node-b',['bash','-c','true'],**kwargs)
        if core.NAS_HOSTS:
            nas=sorted(core.NAS_HOSTS)[0]
            with self.assertRaises(ValueError):
                core._run(nas,['sh','-c','true'],input_data=b'x')
        self.assertEqual(self.seen,[])

    def test_a_write_outside_a_card_is_never_audited_as_a_read(self):
        # Review M3 (v0.14): the owner secret entry page writes through core.run outside a job.
        core.run('node-b', ['sh', '-c', 'cat >/dev/null', 'sh'], input_data=b'DATA', audit_label='secret_sink_write')
        core.run('node-b', ['sh', '-c', 'cat >/dev/null', 'sh'], input_data=b'DATA')
        rows = core.audit_events(limit=5) if hasattr(core, 'audit_events') else core._audit_rows(5)
        self.assertEqual([r['origin'] for r in rows[:2]], ['owner_entry', 'owner_entry'])
        self.assertEqual(rows[1]['command'], '[owner-authorised write outside a card: secret_sink_write]')
        self.assertNotIn('DATA', str(rows))
        with self.assertRaises(ValueError):
            core.run('node-b', ['true'], audit_label='Bad Label!')

    def test_audit_digest_covers_argv_only(self):
        argv=['sh','-c','true','sh','name']
        core.run('node-b',argv,input_data=b'first-secret')
        core.run('node-b',argv,input_data=b'second-secret')
        with core.transaction() as db:
            rows=[tuple(r) for r in db.execute('SELECT * FROM audit ORDER BY rowid DESC LIMIT 2')]
        text=repr(rows)
        self.assertNotIn('first-secret',text)
        self.assertNotIn('second-secret',text)
        digests={c for r in rows for c in r if isinstance(c,str) and len(c)==64}
        self.assertEqual(len(digests),1)


if __name__=='__main__':
    unittest.main()


class CentralSudoPasswordTests(unittest.TestCase):
    """v0.16 Option S1: per-host secret wins, central default otherwise; every value is redacted."""
    def test_per_host_wins_then_default(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(core.sudo_secret_ok('node-a'))
            self.assertEqual(core.sudo_secret_source('node-a'), 'missing')
        with patch.dict(os.environ, {'HOMELAB_SUDO_PASSWORD_DEFAULT': 'central-synthetic'}, clear=True):
            self.assertTrue(core.sudo_secret_ok('node-a'))
            self.assertEqual((core.sudo_password('node-a'), core.sudo_secret_source('node-a')), ('central-synthetic', 'default'))
        with patch.dict(os.environ, {'HOMELAB_SUDO_PASSWORD_DEFAULT': 'central-synthetic', 'SUDO_PASSWORD_NODE_A': 'host-synthetic'}, clear=True):
            self.assertEqual((core.sudo_password('node-a'), core.sudo_secret_source('node-a')), ('host-synthetic', 'host'))
        self.assertEqual(core.sudo_secret_source('node-b'), 'not_needed')

    def test_every_sudo_secret_is_redacted(self):
        import output_store
        env = {'HOMELAB_SUDO_PASSWORD_DEFAULT': 'central-synthetic', 'SUDO_PASSWORD_ANY_OTHER_ALIAS': 'other-synthetic'}
        with patch.dict(os.environ, env):
            out = core.redact('a central-synthetic b other-synthetic c')
            self.assertNotIn('synthetic', out)
            self.assertTrue({'central-synthetic', 'other-synthetic'} <= set(output_store.known_secrets()))
