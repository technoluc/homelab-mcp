"""Decision channel evidence and audit origin; disposable ledger, no SSH."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import mobile_review as m


class DecisionLogTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        p = patch.object(core, 'DATA', Path(t.name))
        p.start()
        self.addCleanup(p.stop)
        e = patch.dict(os.environ, {'PUBLIC_URL': 'https://mcp.example.invalid', 'OIDC_AUTH_URL': 'https://auth.example.invalid/authorize', 'OIDC_CLIENT_ID': 'client'})
        e.start()
        self.addCleanup(e.stop)

    def test_each_human_channel_is_recorded(self):
        widget = core.prepare_shell('node-a', 'id')
        nonce = core.issue_card(widget)
        core.ui_decide(widget['id'], nonce, 'reject')
        d = core.job_status(widget['id'])['details']['decision']
        self.assertEqual((d['decision'], d['channel']), ('reject', 'widget'))
        self.assertLessEqual(abs(d['decided_at'] - time.time()), 5)
        view = core.action_view(widget['id'])
        self.assertEqual((view['decision']['channel'], view['container'], view['shell']['script']), ('widget', None, 'id'))
        self.assertEqual(len(view['shell']['script_sha256']), 64)
        self.assertEqual(view['report']['automatic_report'], {'applies': False, 'reason': 'nothing_ran_rejected'})
        self.assertEqual(core.job_status(widget['id'])['report']['automatic_report'], {'applies': False, 'reason': 'nothing_ran_rejected'})

        web = core.prepare_shell('node-a', 'hostname')
        sid, _ = m.create_session(time.time() + 120, web['id'])
        secret = m.session(sid, web['id'])[0]
        with core.transaction() as db:
            _, fp = core._approval_fingerprint(db, web['id'])
            fp = core.queue_policy.fingerprint(db, web['id'], fp)
        m.web_decide(sid, web['id'], m.csrf_for(secret, web['id'], fp), 'approve')
        d = core.job_status(web['id'])['details']['decision']
        self.assertEqual((d['decision'], d['channel']), ('approve', 'web_review'))
        # Withdrawal keeps the earlier approval in the history.
        m.web_withdraw(web['id'])
        d = core.job_status(web['id'])['details']['decision']
        self.assertEqual((d['decision'], d['channel']), ('withdraw', 'web_review'))
        self.assertEqual([h['decision'] for h in d['history']], ['approve', 'withdraw'])

        cli = core.prepare_shell('node-a', 'uptime')
        core._local_decide(cli['id'], False)
        d = core.job_status(cli['id'])['details']['decision']
        self.assertEqual((d['decision'], d['channel']), ('reject', 'server_cli'))

        pending = core.prepare_shell('node-a', 'whoami')
        self.assertNotIn('decision', core.job_status(pending['id'])['details'])

    def test_audit_separates_direct_reads_from_approved_actions(self):
        action = core.prepare_shell('node-a', 'id')
        nonce = core.issue_card(action)
        core.ui_decide(action['id'], nonce, 'approve')
        fake = {'exit_code': 0, 'output': 'ok'}
        with patch.object(core, '_run', return_value=fake):
            core.run('node-a', ['hostname'])
            core.JOB.live_id = action['id']
            try:
                core.run('node-a', ['sh', '-c', 'id'])
            finally:
                core.JOB.live_id = None
        linked, direct = core.audit_recent(10)
        self.assertEqual(direct['origin'], 'direct_read_only')
        self.assertNotIn('action_id', direct)
        self.assertEqual(linked['origin'], 'approved_action')
        self.assertEqual(linked['action_id'], action['id'])
        self.assertEqual(linked['decision']['channel'], 'widget')


if __name__ == '__main__':
    unittest.main()
