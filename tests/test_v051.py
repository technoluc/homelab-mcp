import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import core

class ApprovalRecoveryTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        p=patch.object(core,'DATA',Path(t.name))
        p.start()
        self.addCleanup(p.stop)

    def test_reopen_immutable_and_rotate(self):
        a=core.prepare_shell('node-a','sleep 15; id',False,120)
        original=core.status(a['id'])
        first=core.issue_card(a)
        with patch.object(core,'run') as run:
            reopened=core.pending_approval(a['id'])
            self.assertEqual(reopened['script'],'sleep 15; id')
            self.assertEqual(reopened['expires'],original['expires'])
            second=core.issue_card(reopened)
            self.assertNotEqual(first,second)
            with self.assertRaises(ValueError): core.ui_decide(a['id'],first,'approve')
            self.assertEqual(core.status(a['id'])['state'],'pending')
            run.assert_not_called()
            self.assertEqual(core.ui_decide(a['id'],second,'reject')['state'],'rejected')
            with self.assertRaises(ValueError): core.pending_approval(a['id'])

    def test_expired_not_reopened(self):
        a=core.prepare_shell('node-a','id')
        with core.transaction() as db: db.execute('UPDATE actions SET expires=0 WHERE id=?',(a['id'],))
        with self.assertRaises(ValueError): core.pending_approval(a['id'])

    def test_coolify_recovery_preserves_scope(self):
        import json
        p={'host':'paas-2','uuid':'service123','service':{'name':'Ether'},'before':[{'name':'ether'}],'timeout':1200}
        a=core.prepare_shell('paas-2','id')
        with core.transaction() as db: db.execute("UPDATE actions SET action='coolify_update',container=? WHERE id=?",(json.dumps(p),a['id']))
        r=core.pending_approval(a['id'])
        self.assertEqual(r['service_uuid'],'service123')
        self.assertEqual(r['before'],p['before'])
        self.assertEqual(r['timeout'],1200)
