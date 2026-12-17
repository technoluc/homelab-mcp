import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import core
import routine_test_ops as r


def rule():
    return dict(id='candidate',host='node-a',image_id='sha256:'+'a'*64,revision='b'*40,tree='c'*40,
                timeout=10,queue_seconds=60,memory_bytes=268435456,cpu_millis=500,pids_limit=64,tmpfs_bytes=67108864)


class RoutineImageLedgerTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core,'DATA',Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.enterContext(patch.dict(os.environ,{r.ENV:json.dumps([rule()])}))
        self.key=str(uuid.uuid4())

    def test_exact_policy_and_no_arbitrary_inputs(self):
        self.assertEqual(r.rules(core.HOSTS, ''),[])
        for change in (dict(image_id='latest'),dict(revision='main'),dict(host='qnap'),dict(command='id'),
                       dict(memory_bytes=True),dict(cpu_millis=0),dict(tmpfs_bytes=rule()['memory_bytes']+1)):
            with self.assertRaises(ValueError): r.rules(core.HOSTS,json.dumps([dict(rule(),**change)]))
        with self.assertRaises(ValueError): r.rules(core.HOSTS,json.dumps([rule(),rule()]))
        with self.assertRaises(ValueError): r.request('other',self.key)
        with self.assertRaises(ValueError): r.request('candidate','not-a-uuid')

    def test_existing_ledger_verified_once(self):
        job=r.request('candidate',self.key)
        self.assertEqual(job['id'],r.request('candidate',self.key)['id'])
        self.assertEqual(core.job_status(job['id'])['details']['authorization']['mode'],'owner_policy')
        body=r.scope('candidate',core.HOSTS)
        proof=dict(action_id=job['id'],image_id=body['image_id'],revision=body['revision'],tree=body['tree'],profile=r.PROFILE,
                   container_id='d'*64,configuration_checked=True,test_exit_code=0,removed=True,status='tests_passed')
        result=dict(exit_code=0,output='long test output\n'+r.PREFIX+json.dumps(proof),truncated=True)
        with patch.object(core,'run',return_value=result) as run:
            self.assertTrue(core.worker_once())
            self.assertFalse(core.worker_once())
            run.assert_called_once_with(body['host'],['python3','-c',r.PROGRAM,json.dumps(body),job['id']],elevate=True,timeout=130)
        self.assertEqual(core.job_status(job['id'])['result']['verification'],proof)
        self.assertEqual(core.job_status(job['id'])['state'],'succeeded')
        self.assertEqual(r.request('candidate',self.key)['state'],'succeeded')

    def test_revocation_and_scope_drift(self):
        job=r.request('candidate',self.key)
        with patch.dict(os.environ,{r.ENV:''}),patch.object(core,'run') as run:
            self.assertTrue(r.request('candidate',self.key)['existing'])
            self.assertTrue(core.worker_once());run.assert_not_called()
        self.assertEqual(core.job_status(job['id'])['result']['outcome'],'policy_not_confirmed_before_execution')
        job=r.request('candidate',str(uuid.uuid4()))
        with core.transaction() as db:
            db.execute('UPDATE actions SET container=? WHERE id=?',(json.dumps(dict(r.scope('candidate',core.HOSTS),timeout=11)),job['id']))
        with patch.object(core,'run') as run:
            self.assertTrue(core.worker_once());run.assert_not_called()

    def test_unconfirmed_proof_never_succeeds(self):
        job=r.request('candidate',self.key)
        with patch.object(core,'run',return_value={'exit_code':0,'output':'OK without proof'}):
            self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(job['id'])['state'],'failed_or_unknown')
        self.assertEqual(core.job_status(job['id'])['result']['outcome'],'isolated_image_test_unconfirmed')

    def test_shell_still_pending_and_test_exclusive(self):
        a=core.prepare_shell('node-a','echo test')
        self.assertEqual(core.status(a['id'])['state'],'pending')
        left=('node-a',r.ACTION,json.dumps(r.scope('candidate',core.HOSTS)))
        self.assertFalse(core.job_pair_compatible(left,left,frozenset()))
        self.assertFalse(core.job_pair_compatible(left,('other','shell','{}'),frozenset()))


# Execute the actual remote recipe as a local subprocess against an inert
# Docker CLI stand-in. No daemon, container, network or real host access.
FAKE = r'''import json,os,sys,time
from pathlib import Path
root=Path(os.environ['FIXTURE']);scenario=os.environ['SCENARIO'];s=json.loads(os.environ['SCOPE']);action='a'*32;cid='d'*64
name='homelab-routine-test-'+action;label='org.example.homelab.routine-test'
args=sys.argv[1:];assert args.pop(0)=='--host=unix:///var/run/docker.sock'
with (root/'calls').open('a') as f: f.write(json.dumps(args)+'\n')
state=root/'state'
if args[0]=='info':
    print(json.dumps(dict(OSType='linux',MemoryLimit=True,SwapLimit=scenario!='unsupported',CpuCfsQuota=True,PidsLimit=True)))
elif args[:2]==['image','inspect']:
    print(json.dumps([dict(Id=s['image_id'],Os='linux',Config=dict(Volumes={'/data':{}} if scenario=='volume' else None,Labels={'org.opencontainers.image.revision':s['revision'] if scenario!='revision' else 'wrong','org.example.homelab.source-tree':s['tree']}))]))
elif args[0]=='create':
    required=['--pull=never','--network=none','--ipc=private','--restart=no','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges=true','--user=10001:10001','--memory='+str(s['memory_bytes']),'--memory-swap='+str(s['memory_bytes']),'--cpus=0.500','--pids-limit=64','--no-healthcheck','--log-driver=none','--entrypoint=python']
    assert all(x in args for x in required)
    assert args[-5:]==[s['image_id'],'-m','unittest','runtime_web_review','-v']
    assert not any(x.startswith(('--mount','--volume','--privileged','--publish','--env-file')) for x in args)
    if scenario=='create_lost': sys.exit(1)
    state.write_text('created');print(cid)
elif args[:2]==['container','inspect']:
    assert args[-1]==cid
    status=state.read_text()
    h=dict(NetworkMode='host' if scenario=='bad_config' else 'none',Privileged=False,ReadonlyRootfs=True,CapDrop=['ALL'],SecurityOpt=['no-new-privileges=true'],IpcMode='private',RestartPolicy={'Name':'no'},AutoRemove=False,Memory=s['memory_bytes'],MemorySwap=s['memory_bytes'],NanoCpus=s['cpu_millis']*1000000,PidsLimit=s['pids_limit'],Tmpfs={'/tmp':'rw,noexec,nosuid,nodev,size='+str(s['tmpfs_bytes'])+',mode=1777'})
    cfg=dict(Labels={label:action if scenario!='wrong_identity' else 'other'},User='10001:10001',Entrypoint=['python'],Cmd=['-m','unittest','runtime_web_review','-v'],WorkingDir='/app',Healthcheck={'Test':['NONE']})
    print(json.dumps([dict(Id=cid,Image=s['image_id'],Name='/'+name,Config=cfg,HostConfig=h,State=dict(Status=status,Running=status=='running',ExitCode=1 if scenario=='fail' else 0,OOMKilled=False,Error=''))]))
elif args[:2]==['start','--attach']:
    assert args[-1]==cid
    if scenario=='timeout': state.write_text('running');time.sleep(4)
    state.write_text('exited');print('fixture test output');sys.exit(1 if scenario=='fail' else 0)
elif args[0]=='rm':
    assert args[-1]==cid
    assert ('--force' in args)==(scenario=='timeout')
    if scenario=='cleanup_lost': sys.exit(1)
    state.unlink();print(cid)
else: raise AssertionError(args)
'''


class RecipeTests(unittest.TestCase):
    def invoke(self,scenario):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);docker=root/'docker'
            docker.write_text('#!'+sys.executable+' -S\n'+FAKE);docker.chmod(0o700)
            scope=dict(rule(),profile=r.PROFILE,timeout=1 if scenario=='timeout' else 10)
            env=dict(os.environ,PATH=folder+':'+os.environ['PATH'],FIXTURE=folder,SCENARIO=scenario,SCOPE=json.dumps(scope))
            result=subprocess.run([sys.executable,'-S','-c',r.PROGRAM,json.dumps(scope),'a'*32],env=env,capture_output=True,text=True,timeout=20)
            self.assertTrue(result.stdout.splitlines()[-1].startswith(r.PREFIX),result.stderr)
            proof=json.loads(result.stdout.splitlines()[-1][len(r.PREFIX):])
            calls=[json.loads(line) for line in (root/'calls').read_text().splitlines()]
            return result.returncode,proof,calls

    def test_success_and_failure_cleanup(self):
        for scenario,code,status in (('pass',0,'tests_passed'),('fail',1,'tests_failed')):
            rc,p,calls=self.invoke(scenario)
            self.assertEqual((rc,p['status']), (code,status));self.assertTrue(p['configuration_checked']);self.assertTrue(p['removed'])
            self.assertEqual(calls[-1],['rm','d'*64])

    def test_refused_preflight_never_creates(self):
        for scenario in ('unsupported','volume','revision'):
            rc,p,calls=self.invoke(scenario)
            self.assertEqual(rc,125);self.assertEqual(p['status'],'preflight_refused')
            self.assertFalse(any(c[0] in ('create','start','rm') for c in calls))

    def test_identity_and_create_loss_never_remove_by_guess(self):
        for scenario in ('wrong_identity','create_lost'):
            rc,p,calls=self.invoke(scenario)
            self.assertEqual(rc,125);self.assertFalse(p['removed'])
            self.assertFalse(any(c[0] in ('start','rm') for c in calls))

    def test_mismatched_configuration_never_starts(self):
        rc,p,calls=self.invoke('bad_config')
        self.assertEqual(rc,125);self.assertFalse(p['configuration_checked']);self.assertTrue(p['removed'])
        self.assertFalse(any(c[0]=='start' for c in calls))

    def test_timeout_removes_only_exact_test_container(self):
        rc,p,calls=self.invoke('timeout')
        self.assertEqual((rc,p['status']), (125,'test_timeout'));self.assertTrue(p['removed'])
        self.assertEqual(calls[-1],['rm','--force','d'*64])

    def test_cleanup_loss_is_not_success(self):
        rc,p,calls=self.invoke('cleanup_lost')
        self.assertEqual((rc,p['status']), (125,'cleanup_unconfirmed'));self.assertFalse(p['removed'])
