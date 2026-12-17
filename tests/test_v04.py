import os
import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import core
class V04Tests(unittest.TestCase):
    def setUp(self):
        sudo_secrets = patch.dict(os.environ, {'SUDO_PASSWORD_NODE_A': 'test-secret', 'SUDO_PASSWORD_PAAS_1': 'test-secret'})
        sudo_secrets.start()
        self.addCleanup(sudo_secrets.stop)
        self.tmp=tempfile.TemporaryDirectory()
        self.p=patch.object(core,'DATA',Path(self.tmp.name))
        self.p.start()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.p.stop)
    def test_diagnostic_exact(self):
        with patch.object(core,'run') as run:
            core.safe_diagnostic('paas-1','id',True)
            run.assert_called_once_with('paas-1',['id'],elevate=True)
            for cmd in ('id; whoami','id\nwhoami','id $(touch /tmp/x)','id > file'):
                with self.assertRaises(ValueError): core.safe_diagnostic('paas-1',cmd)
            self.assertEqual(run.call_count,1)
    def test_approval_queue_replay(self):
        a=core.prepare_shell('paas-1','id',True,3600)
        nonce=core.issue_card(a)
        self.assertNotIn(nonce,str(core.status(a['id'])))
        with patch.object(core,'run') as run:
            with self.assertRaises(ValueError): core.ui_decide(a['id'],'x'*43,'approve')
            self.assertEqual(core.ui_decide(a['id'],nonce,'approve')['state'],'queued')
            run.assert_not_called()
            with self.assertRaises(ValueError): core.ui_decide(a['id'],nonce,'approve')
            run.return_value={'exit_code':0,'output':'uid=0'}
            self.assertTrue(core.worker_once())
            self.assertFalse(core.worker_once())
            run.assert_called_once_with('paas-1',['bash','-c','id'],elevate=True,timeout=3600)
            self.assertEqual(core.status(a['id'])['state'],'succeeded')
    def test_reject(self):
        a=core.prepare_shell('node-a','id',True)
        n=core.issue_card(a)
        self.assertEqual(core.ui_decide(a['id'],n,'reject')['state'],'rejected')
        self.assertFalse(core.worker_once())
    def test_expired(self):
        a=core.prepare_shell('node-a','id')
        n=core.issue_card(a)
        with core.transaction() as db: db.execute('UPDATE actions SET expires=0 WHERE id=?',(a['id'],))
        with self.assertRaises(ValueError): core.ui_decide(a['id'],n,'approve')
        self.assertFalse(core.worker_once())
    def test_preview(self):
        self.assertEqual(core.command_preview(['id']),'id')
        self.assertNotIn('secret123',core.command_preview(['bash','-c','echo secret123']))
    def test_audit_migration(self):
        with patch.object(core,'_run',return_value={'exit_code':0,'output':'ok'}):
            core.run('paas-1',['id'],elevate=True)
        self.assertEqual(core.audit_recent(1)[0]['command'],'id')

    def test_risk_for_shell_and_container(self):
        a=core.prepare_shell('paas-2','id')
        self.assertEqual(core.risk_for(a),'high / arbitrary shell')
        self.assertEqual(core.risk_for({'action':'start'}),'change')
        self.assertEqual(core.risk_for({'action':'restart'}),'disruptive')
