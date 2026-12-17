import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import core
import routine_ops as b
import routine_archive_ops as a


class ArchiveLedgerTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core,'DATA',Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.rule=dict(id='fixture-policy',host='node-a',volumes=['fixture','other'],root='/approved/backup',timeout=7200,queue_seconds=3600,
                       restore_test_root='/approved/scratch',restore_min_free_bytes=1024)
        self.enterContext(patch.dict('os.environ',{b.ENV:json.dumps([self.rule]),b.PAIR_ENV:''}))
        original=b.request_backup('node-a','fixture',str(uuid.uuid4()))
        self.source=original['id']
        proof=dict(archive='/approved/backup/volume-'+self.source+'.tar.gz',bytes=20,sha256='a'*64,verification='archive_readable_and_hashed',source_consistency='live_not_quiesced',restore_tested=False)
        with patch.object(core,'run',return_value={'exit_code':0,'output':json.dumps(proof)}):
            self.assertTrue(core.worker_once())

    def request(self,kind,key=None):
        return a.request(self.source,kind,key or str(uuid.uuid4()))

    def test_verify_idempotent_exact_source_and_proof(self):
        key=str(uuid.uuid4())
        job=self.request(a.VERIFY,key)
        self.assertEqual(self.request(a.VERIFY,key)['id'],job['id'])
        with self.assertRaises(ValueError): self.request(a.RESTORE,key)
        proof=dict(source_backup_id=self.source,archive='/approved/backup/volume-'+self.source+'.tar.gz',bytes=20,sha256='a'*64,
                   archive_verified=True,filesystem_smoke_test=False,application_restore_tested=False,live_restore_performed=False)
        with patch.object(core,'run',return_value={'exit_code':0,'output':json.dumps(proof)}) as run:
            self.assertTrue(core.worker_once())
            run.assert_called_once_with('node-a',['python3','-c',a.PROGRAM,'verify','fixture','/approved/backup',self.source,'20','a'*64,'','0'],elevate=True,timeout=7200)
        self.assertEqual(core.job_status(job['id'])['result']['outcome'],'archive_reverified')

    def test_revocation_and_source_proof_change_deny_execution(self):
        job=self.request(a.RESTORE)
        with patch.dict('os.environ',{b.ENV:''}),patch.object(core,'run') as run:
            self.assertTrue(core.worker_once())
            run.assert_not_called()
        self.assertEqual(core.job_status(job['id'])['result']['outcome'],'policy_not_confirmed_before_execution')
        job=self.request(a.VERIFY)
        with core.transaction() as db:
            result=json.loads(core.status(self.source)['result']);result['verification']['sha256']='b'*64
            db.execute('UPDATE actions SET result=? WHERE id=?',(json.dumps(result),self.source))
        with patch.object(core,'run') as run:
            self.assertTrue(core.worker_once())
            run.assert_not_called()
        self.assertEqual(core.job_status(job['id'])['state'],'failed_or_unknown')

    def test_old_policy_verify_but_not_restore(self):
        old={k:v for k,v in self.rule.items() if not k.startswith('restore_')}
        with patch.dict('os.environ',{b.ENV:json.dumps([old])}):
            self.assertEqual(self.request(a.VERIFY)['state'],'queued')
            with self.assertRaises(ValueError): self.request(a.RESTORE)

    def test_explicit_same_host_disjoint_scope_and_conflict(self):
        left=('node-a',b.ACTION,json.dumps(b.scope('node-a','fixture',core.HOSTS)))
        right=('node-a',b.ACTION,json.dumps(b.scope('node-a','other',core.HOSTS)))
        self.assertFalse(core.job_pair_compatible(left,right,frozenset()))
        pairs=json.dumps([[['node-a','fixture'],['node-a','other']]])
        with patch.dict('os.environ',{b.PAIR_ENV:pairs}):
            self.assertTrue(core.job_pair_compatible(left,right,frozenset()))
            self.assertTrue(core.job_pair_compatible(right,left,frozenset()))
            self.assertFalse(core.job_pair_compatible(left,left,frozenset()))
            self.assertFalse(core.job_pair_compatible(left,('node-a','shell','{}'),frozenset()))
            tampered=json.loads(right[2]);tampered['root']='/elsewhere'
            self.assertFalse(core.job_pair_compatible(left,(right[0],right[1],json.dumps(tampered)),frozenset()))
