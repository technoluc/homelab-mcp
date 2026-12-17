"""Local exact ledger and web authorization integration; no real SSH."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import queue_policy as q


class QueueReviewTests(unittest.TestCase):
    def setUp(self):
        sudo_secrets = patch.dict(os.environ, {'SUDO_PASSWORD_NODE_A': 'test-secret', 'SUDO_PASSWORD_PAAS_1': 'test-secret'})
        sudo_secrets.start()
        self.addCleanup(sudo_secrets.stop)
        self.enterContext(patch.object(core,'DATA',Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.enterContext(patch.dict('os.environ',{q.ENV:'3600'}))

    def test_widget_new_terms_invalidate_legacy_nonce_and_bind_scope(self):
        a=core.prepare_shell('node-a','id')
        old=core.issue_card(a)
        a['queue_review'],_=core.review_queue(a['id'])
        self.assertEqual(core.job_status(a['id'])['details']['queue_review'],a['queue_review'])
        with self.assertRaises(ValueError): core.ui_decide(a['id'],old,'approve')
        with self.assertRaises(ValueError): core.issue_card(dict(a,queue_review=dict(a['queue_review'],queue_seconds=9999)))
        nonce=core.issue_card(a)
        core.ui_decide(a['id'],nonce,'approve')
        s=core.job_status(a['id'])
        self.assertEqual(s['expires'],s['details']['queue_review']['approved_at']+3600)
        self.assertGreater(s['expires'],a['queue_review']['review_expires'])
        with patch.object(core,'run',return_value={'exit_code':0,'output':'fixture'}) as run:
            self.assertTrue(core.worker_once())
            run.assert_called_once()

    def test_expired_review_renewal_is_exact_and_idempotent(self):
        from concurrent.futures import ThreadPoolExecutor
        now=int(time.time())
        with patch('time.time',return_value=now-601):
            old=core.prepare_shell('node-a','echo fixture',True,86400)
            old['queue_review'],_=core.review_queue(old['id'])
            nonce=core.issue_card(old)
        self.assertFalse(core.worker_once()) # persists expiration
        with patch.object(core,'run') as run, ThreadPoolExecutor(max_workers=4) as pool:
            ids=list(pool.map(lambda _:core.renew_shell(old['id'])['id'],range(8)))
            self.assertEqual(len(set(ids)),1)
            run.assert_not_called()
        new=core.pending_approval(ids[0])
        self.assertEqual(new['renewed_from'],old['id'])
        self.assertEqual(core.job_status(old['id'])['details']['renewed_to'],new['id'])
        self.assertEqual(core.status(old['id'])['container'],core.status(new['id'])['container'])
        self.assertEqual(core.status(old['id'])['state'],'expired')
        with self.assertRaises(ValueError): core.ui_decide(old['id'],nonce,'approve')
        new['queue_review'],_=core.review_queue(new['id'])
        core.ui_decide(new['id'],core.issue_card(new),'approve')
        with self.assertRaisesRegex(ValueError,new['id']): core.renew_shell(old['id'])
        with patch.object(core,'run',return_value={'exit_code':0,'output':'fixture'}) as run:
            self.assertTrue(core.worker_once());run.assert_called_once()
        self.assertEqual(core.job_status(new['id'])['state'],'succeeded')

    def test_renewal_rejects_approved_and_ambiguous_expiry_and_current_policy(self):
        now=int(time.time())
        with patch('time.time',return_value=now-4000):
            queued=core.prepare_shell('node-a','echo queued')
            queued['queue_review'],_=core.review_queue(queued['id'])
            core.ui_decide(queued['id'],core.issue_card(queued),'approve')
            legacy=core.prepare_shell('node-a','echo legacy')
        self.assertFalse(core.worker_once())
        for action in (queued,legacy):
            with self.assertRaises(ValueError): core.renew_shell(action['id'])
        with patch('time.time',return_value=now-601):
            pending=core.prepare_shell('node-a','echo pending',timeout=86400)
        with patch.dict('os.environ',{'HOMELAB_SHELL_MAX_TIMEOUT_SECONDS':'120'}):
            with self.assertRaises(ValueError): core.renew_shell(pending['id'])
        self.assertEqual(core.status(pending['id'])['state'],'pending')

    def test_streamed_renewal_retains_exact_transport_and_rejects_tamper(self):
        now=int(time.time())
        with patch('time.time',return_value=now-601):
            old=core.prepare_shell('node-a','echo '+'x'*20000)
            old['queue_review'],_=core.review_queue(old['id'])
        new=core.renew_shell(old['id'])
        self.assertEqual(new['shell_fingerprint'],old['shell_fingerprint'])
        self.assertEqual(new['script_sha256'],old['script_sha256'])
        with core.transaction() as db:
            db.execute("UPDATE actions SET container='{}' WHERE id=?",(new['id'],))
        with self.assertRaises(ValueError): core.renew_shell(old['id'])

    def test_worker_denies_post_approval_scope_change(self):
        a=core.prepare_shell('node-a','id')
        a['queue_review'],_=core.review_queue(a['id'])
        core.ui_decide(a['id'],core.issue_card(a),'approve')
        with core.transaction() as db:
            db.execute("UPDATE actions SET host='paas-1' WHERE id=?",(a['id'],))
        with patch.object(core,'run') as run:
            self.assertTrue(core.worker_once())
            run.assert_not_called()
        self.assertEqual(core.job_status(a['id'])['state'],'failed_or_unknown')
