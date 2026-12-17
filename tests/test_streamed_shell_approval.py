"""No real network or host mutation: exact ledger/transport integration."""
import os
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import shell_transport as s


class StreamApprovalTests(unittest.TestCase):
    def setUp(self):
        sudo_secrets = patch.dict(os.environ, {'SUDO_PASSWORD_NODE_A': 'test-secret', 'SUDO_PASSWORD_PAAS_1': 'test-secret'})
        sudo_secrets.start()
        self.addCleanup(sudo_secrets.stop)
        self.enterContext(patch.object(core,'DATA',Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.script='printf fixture\n#'+('x'*200000)+'\n'

    def test_full_review_reopen_and_execution_compatibility(self):
        a=core.prepare_shell('node-a',self.script,True)
        self.assertEqual(a['script'],self.script)
        self.assertEqual(a['script_transport'],s.TRANSPORT)
        self.assertEqual(core.job_status(a['id'])['details']['shell_fingerprint'],a['shell_fingerprint'])
        reopened=core.pending_approval(a['id'])
        for key in ('script','script_bytes','script_sha256','shell_fingerprint','script_interpreter'):
            self.assertEqual(a[key],reopened[key])
        self.assertEqual(core.ui_decide(a['id'],core.issue_card(reopened),'approve')['state'],'queued')
        with patch.object(core,'run',return_value={'exit_code':0,'output':'fixture'}) as run:
            self.assertTrue(core.worker_once())
            run.assert_called_once_with('node-a',['bash','-c',self.script],elevate=True,timeout=120,stream_script=True)

    def test_mutated_review_or_stored_scope_cannot_approve(self):
        a=core.prepare_shell('node-a',self.script)
        with self.assertRaises(ValueError):
            core.issue_card(dict(a,script=self.script+'id'))
        nonce=core.issue_card(a)
        with core.transaction() as db:
            raw=json.loads(core.status(a['id'])['container'])
            raw['script']+='id'
            db.execute('UPDATE actions SET container=? WHERE id=?',(json.dumps(raw),a['id']))
        with self.assertRaises(ValueError):
            core.ui_decide(a['id'],nonce,'approve')
        self.assertEqual(core.status(a['id'])['state'],'pending')

    def test_mutation_after_approval_never_reaches_executor(self):
        a=core.prepare_shell('qnap',self.script)
        core.ui_decide(a['id'],core.issue_card(a),'approve')
        raw=json.loads(core.status(a['id'])['container'])
        raw.pop('script_transport')
        with core.transaction() as db:
            db.execute('UPDATE actions SET container=? WHERE id=?',(json.dumps(raw),a['id']))
        with patch.object(core,'run') as run:
            self.assertTrue(core.worker_once())
            run.assert_not_called()
        self.assertEqual(core.status(a['id'])['state'],'failed_or_unknown')
