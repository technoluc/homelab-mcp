import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import core
import routine_ops as r


class RoutineLedgerTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core,'DATA',Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.rule=dict(id='fixture-policy',host='node-a',volumes=['fixture'],root='/approved/backup',timeout=7200,queue_seconds=3600)
        self.env=self.enterContext(patch.dict('os.environ',{r.ENV:json.dumps([self.rule])}))
        self.key=str(uuid.uuid4())

    def request(self):
        return r.request_backup('node-a','fixture',self.key)

    def test_durable_once_and_verified_evidence(self):
        a=self.request()
        b=self.request()
        self.assertEqual(a['id'],b['id'])
        self.assertTrue(b['existing'])
        self.assertEqual(core.job_status(a['id'])['details']['authorization']['mode'],'owner_policy')
        self.assertEqual(core.status(a['id'])['state'],'queued')
        with self.assertRaises(ValueError):
            r.request_backup('node-a','different',self.key)
        proof=dict(archive='/approved/backup/volume-'+a['id']+'.tar.gz',bytes=20,sha256='a'*64,verification='archive_readable_and_hashed',source_consistency='live_not_quiesced',restore_tested=False)
        with patch.object(core,'run',return_value={'exit_code':0,'output':json.dumps(proof)}) as run:
            self.assertTrue(core.worker_once())
            self.assertFalse(core.worker_once())
            run.assert_called_once_with('node-a',['python3','-c',r.BACKUP_PROGRAM,'fixture','/approved/backup',a['id']],elevate=True,timeout=7200)
        self.assertEqual(core.job_status(a['id'])['result']['verification'],proof)

    def test_revocation_before_execution(self):
        a=self.request()
        with patch.dict('os.environ',{r.ENV:''}):
            self.assertTrue(self.request()['existing'])
            with self.assertRaises(ValueError):
                r.request_backup('node-a','fixture',str(uuid.uuid4()))
            with patch.object(core,'run') as run:
                self.assertTrue(core.worker_once())
                run.assert_not_called()
        self.assertEqual(core.job_status(a['id'])['result']['outcome'],'policy_not_confirmed_before_execution')

    def test_scope_tamper_after_admission(self):
        a=self.request()
        with core.transaction() as db:
            body=json.loads(core.status(a['id'])['container'])
            body['root']='/different'
            db.execute('UPDATE actions SET container=? WHERE id=?',(json.dumps(body),a['id']))
        with patch.object(core,'run') as run:
            self.assertTrue(core.worker_once())
            run.assert_not_called()
        self.assertEqual(core.status(a['id'])['state'],'failed_or_unknown')

    def test_free_shell_cannot_inherit_routine_policy(self):
        a=core.prepare_shell('node-a','echo backup')
        self.assertEqual(core.status(a['id'])['state'],'pending')
        with patch.object(core,'run') as run:
            self.assertFalse(core.worker_once())
            run.assert_not_called()
