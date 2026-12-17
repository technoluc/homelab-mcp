import unittest
import os
import tempfile
from pathlib import Path
from unittest.mock import patch
import core
import preview_fixture as fixture


class PreviewFixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.patch=patch.multiple(core,DATA=Path(self.tmp.name),HOSTS={fixture.HOST:'fixture.invalid'},NAS_HOSTS={},PASSWORD_HOSTS=set(),run=core.run,_run=core._run,ssh_command=core.ssh_command,ssh_target=core.ssh_target,execute_claimed=core.execute_claimed)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        fixture.configure_core(core)

    def test_real_nonce_single_use_and_worker(self):
        token=fixture.prepare(core,'success')
        review=core.pending_approval(token)
        nonce=core.issue_card(review)
        with self.assertRaises(ValueError):core.ui_decide(token,'a'*43,'approve')
        self.assertFalse(core.worker_once())
        core.ui_decide(token,nonce,'approve',False)
        with self.assertRaises(ValueError):core.ui_decide(token,nonce,'approve')
        self.assertTrue(core.worker_once())
        result=core.job_status(token)
        self.assertEqual(result['state'],'succeeded')
        self.assertTrue(result['result']['fixture'])
        self.assertFalse(core.worker_once())

    def test_reject_and_refuse_remote(self):
        token=fixture.prepare(core,'failure')
        core.ui_decide(token,core.issue_card(core.pending_approval(token)),'reject')
        self.assertFalse(core.worker_once())
        self.assertEqual(core.job_status(token)['state'],'rejected')
        with self.assertRaises(ValueError):core.run('qnap',['sh','-c','id'])
        with self.assertRaises(RuntimeError):core.ssh_target(fixture.HOST)
        with self.assertRaises(ValueError):core.run(fixture.HOST,['bash','-c','id'])

    def test_unknown_action_does_not_execute(self):
        token=core.prepare_shell(fixture.HOST,'id')['id']
        with self.assertRaises(ValueError):fixture.action(core,token)
        core.ui_decide(token,core.issue_card(core.pending_approval(token)),'approve')
        self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(token)['state'],'failed_or_unknown')
        self.assertTrue(core.job_status(token)['result']['fixture'])


    def test_fixed_container_uses_actual_audited_ledger(self):
        token=fixture.prepare_container(core,'restart')
        review=core.pending_approval(token)
        self.assertEqual(review['action'],'restart')
        self.assertEqual(review['container'],fixture.CONTAINER)
        self.assertFalse(core.worker_once())
        core.ui_decide(token,core.issue_card(review),'approve')
        self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(token)['state'],'succeeded')
        self.assertTrue(core.job_status(token)['result']['fixture'])
        with core.transaction() as db:
            rows=db.execute("SELECT host,state FROM audit ORDER BY rowid").fetchall()
        self.assertEqual(rows,[(fixture.HOST,'finished'),(fixture.HOST,'finished')])
        self.assertFalse(core.worker_once())

    def test_container_scope_cannot_be_substituted(self):
        self.assertFalse(fixture.valid_scope(fixture.HOST,'restart','e'*64))
        self.assertFalse(fixture.valid_scope('qnap','restart',fixture.CONTAINER))
        self.assertFalse(fixture.valid_scope(fixture.HOST,'remove',fixture.CONTAINER))
        with self.assertRaises(ValueError):
            core.run(fixture.HOST,['docker','restart','e'*64])


    def test_service_and_igir_fixture_sources_have_no_production_target(self):
        from native_specialists import read_service_detail, read_specialist
        r=read_service_detail(fixture.fixture_service_lookup,fixture.fixture_deployments,fixture.fixture_configuration,"coolify:git:preview-app","f"*64)
        self.assertEqual(r["status"],"ok")
        self.assertEqual(r["rows"][0]["deployment_uuid"],"preview-deploy-1")
        self.assertEqual(read_service_detail(fixture.fixture_service_lookup,fixture.fixture_deployments,fixture.fixture_configuration,"coolify:git:real-app","f"*64)["status"],"unavailable")
        self.assertEqual(read_specialist({"igir_reports":fixture.fixture_igir_reports},"igir_reports")["rows"],[{"kind":"file","path":"reports/preview-report.json"}])
