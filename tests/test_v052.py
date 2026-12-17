import tempfile, unittest, json
from pathlib import Path
from unittest.mock import patch
import core

class TerminalStageTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        p=patch.object(core,'DATA',Path(t.name))
        p.start()
        self.addCleanup(p.stop)
    def queued(self):
        a=core.prepare_shell('node-a','id')
        core.ui_decide(a['id'],core.issue_card(a),'approve')
        return a['id']
    def test_success_atomic_terminal_stage_and_logs(self):
        token=self.queued()
        with patch.object(core,'run',return_value={'exit_code':0,'output':'last line\n','truncated':False}):
            self.assertTrue(core.worker_once())
        s=core.job_status(token)
        self.assertEqual((s['state'],s['stage']),('succeeded','completed'))
        self.assertEqual(s['logs'],'last line\n')
        with core.transaction() as db:
            self.assertEqual(db.execute('SELECT stage FROM job_progress WHERE id=?',(token,)).fetchone()[0],'completed')
    def test_failure_and_timeout(self):
        for code in (1,124):
            token=self.queued()
            with patch.object(core,'run',return_value={'exit_code':code,'output':'failed'}):
                core.worker_once()
            s=core.job_status(token)
            self.assertEqual((s['state'],s['stage']),('failed_or_unknown','failed_or_unknown'))
            self.assertEqual(s['details']['last_stage'],'running')
    def test_restart_keeps_last_stage_and_never_replays(self):
        token=self.queued()
        with core.transaction() as db: db.execute("UPDATE actions SET state='executing' WHERE id=?",(token,))
        core.job_update(token,'deployment',{'activity_id':470},'pulling')
        core.recover_interrupted_jobs()
        s=core.job_status(token)
        self.assertEqual(s['stage'],'failed_or_unknown')
        self.assertEqual(s['details']['last_stage'],'deployment')
        self.assertEqual(s['details']['activity_id'],470)
        self.assertFalse(core.worker_once())
    def test_old_record_normalized_without_execution(self):
        token=self.queued()
        core.job_update(token,'running',logs='old output')
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='succeeded',result=? WHERE id=?",(json.dumps({'exit_code':0}),token))
        s=core.job_status(token)
        self.assertEqual(s['stage'],'completed')
        self.assertEqual(s['details']['last_stage'],'running')
        self.assertEqual(s['logs'],'old output')
    def test_coolify_terminal_keeps_verification_and_activity_log(self):
        token=self.queued()
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='executing',action='coolify_update' WHERE id=?",(token,))
        core.job_update(token,'verified',{'activity_id':470,'checks':[{'ok':True}]},'deployment log')
        core.finish_job(token,'succeeded',{'exit_code':0,'output':'verified'})
        s=core.job_status(token)
        self.assertEqual(s['stage'],'completed')
        self.assertEqual(s['details']['last_stage'],'verified')
        self.assertEqual(s['details']['checks'],[{'ok':True}])
        self.assertEqual(s['logs'],'deployment log')
