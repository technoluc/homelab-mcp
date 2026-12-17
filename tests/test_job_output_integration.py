"""Real local subprocess plus ledger, never connect to a real SSH host."""
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import output_store as o


class JobOutputTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core,'DATA',Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.enterContext(patch.dict(os.environ,{'HOMELAB_OUTPUT_MIN_FREE_BYTES':'0','HOMELAB_OUTPUT_MAX_BYTES':'0','OIDC_CLIENT_SECRET':'synthetic-test-secret'}))

    def test_worker_stores_full_output_and_legacy_preview(self):
        a=core.prepare_shell('node-a','echo fixture')
        core.ui_decide(a['id'],core.issue_card(a),'approve')
        program="import sys; sys.stdout.buffer.write(('é🚀\\n'*300000+'synthetic-test-secret\\n').encode())"
        with patch.object(core,'ssh_command',return_value=[sys.executable,'-c',program]):
            self.assertTrue(core.worker_once())
        status=core.job_status(a['id'])
        result=status['result']
        self.assertEqual(status['state'],'succeeded')
        self.assertTrue(result['truncated'])
        self.assertNotIn('synthetic-test-secret',result['output'])
        manifest=status['output_runs'][0]
        self.assertEqual(manifest['state'],'complete')
        self.assertEqual(result['output_manifest']['run_id'],manifest['run_id'])
        expected=('é🚀\n'*300000+'[REDACTED]\n').encode()
        digest=hashlib.sha256()
        offset=0
        while offset is not None:
            m,raw,part=core.output_page(a['id'],manifest['run_id'],offset,native=True)
            digest.update(raw)
            offset=part['next_offset']
        self.assertEqual(digest.hexdigest(),hashlib.sha256(expected).hexdigest())
        self.assertEqual(manifest['sha256'],digest.hexdigest())

    def test_sparse_running_job_commits_sanitized_prefix_before_completion(self):
        from concurrent.futures import ThreadPoolExecutor
        a=core.prepare_shell('node-a','echo fixture',timeout=15)
        core.ui_decide(a['id'],core.issue_card(a),'approve')
        program="import time; print('visible '*1000,flush=True);time.sleep(4)"
        with patch.object(core,'ssh_command',return_value=[sys.executable,'-c',program]),ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(core.worker_once)
            deadline=time.monotonic()+3
            while time.monotonic()<deadline:
                runs=core.output_runs(a['id'])
                if runs and runs[0]['available_bytes']>0: break
                time.sleep(.05)
            else: self.fail('No stored prefix before job completion')
            self.assertFalse(future.done())
            m,raw,part=core.output_page(a['id'],runs[0]['run_id'])
            self.assertEqual(m['state'],'running')
            self.assertTrue(raw.startswith(b'visible '))
            self.assertTrue(future.result(timeout=10))
        self.assertEqual(core.job_status(a['id'])['state'],'succeeded')

    def test_timeout_keeps_prefix_and_unknown_outcome(self):
        a=core.prepare_shell('node-a','echo fixture',timeout=1)
        core.ui_decide(a['id'],core.issue_card(a),'approve')
        program="import sys,time; print('visible',flush=True);time.sleep(5)"
        with patch.object(core,'ssh_command',return_value=[sys.executable,'-c',program]):
            self.assertTrue(core.worker_once())
        status=core.job_status(a['id'])
        self.assertEqual(status['state'],'failed_or_unknown')
        self.assertEqual(status['result']['exit_code'],124)
        m=status['output_runs'][0]
        self.assertEqual(m['state'],'interrupted')
        self.assertEqual(m['reason'],'ssh_timeout')
        _,raw,_=core.output_page(a['id'],m['run_id'])
        self.assertEqual(raw,b'visible\n')

    def test_storage_budget_does_not_change_command_exit(self):
        a=core.prepare_shell('node-a','echo fixture')
        core.ui_decide(a['id'],core.issue_card(a),'approve')
        with patch.dict(os.environ,{'HOMELAB_OUTPUT_MAX_BYTES':'65536'}),patch.object(core,'ssh_command',return_value=[sys.executable,'-c',"print('x'*200000)"]):
            self.assertTrue(core.worker_once())
        s=core.job_status(a['id'])
        self.assertEqual(s['state'],'succeeded')
        self.assertEqual(s['output_runs'][0]['state'],'partial')
        self.assertEqual(s['output_runs'][0]['reason'],'configured_storage_budget')
        self.assertTrue(s['result']['truncated'])

    def test_fixed_projection_larger_than_preview_and_fail_closed(self):
        program="for i in range(1200): print(f'{i:064x}')"
        with patch.object(core,'ssh_command',return_value=[sys.executable,'-c',program]):
            r=core.run('node-a',['docker','ps','-aq','--no-trunc'],projection=core.ProjectedLines(core.container_id,65))
            self.assertTrue(r['truncated'])
            self.assertTrue(r['projection_complete'])
            self.assertEqual(r['projection_records'],[f'{i:064x}' for i in range(1200)])
            with patch.dict(os.environ,{'HOMELAB_PROJECTION_MAX_BYTES':'1000'}):
                r=core.run('node-a',['docker','ps','-aq','--no-trunc'],projection=core.ProjectedLines(core.container_id,65))
                self.assertFalse(r['projection_complete']);self.assertEqual(r['projection_records'],[])
        with patch.object(core,'ssh_command',return_value=[sys.executable,'-c',"print('synthetic-test-secret')"]):
            r=core.run('node-a',['id'],projection=core.ProjectedLines(str,65))
            self.assertEqual(r['projection_records'],['[REDACTED]'])
        with patch.object(core,'ssh_command',return_value=[sys.executable,'-c',"print('x'*200)"]):
            r=core.run('node-a',['id'],projection=core.ProjectedLines(str,65))
            self.assertFalse(r['projection_complete']);self.assertEqual(r['projection_records'],[])

    def test_nonjob_diagnostic_keeps_old_contract(self):
        with patch.object(core,'ssh_command',return_value=[sys.executable,'-c',"print('ok')"]):
            r=core.run('node-a',['id'])
        self.assertEqual(r,{'exit_code':0,'output':'ok\n','truncated':False})
