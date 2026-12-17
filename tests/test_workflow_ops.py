import hashlib
import os
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import core
import workflow_ops as w


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        sudo_secrets = patch.dict(os.environ, {'SUDO_PASSWORD_NODE_A': 'test-secret', 'SUDO_PASSWORD_PAAS_1': 'test-secret'})
        sudo_secrets.start()
        self.addCleanup(sudo_secrets.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(patch.stopall)
        patch.object(core, "DATA", Path(self.tmp.name)).start()
        patch.dict(os.environ, {"OIDC_ISSUER":"https://issuer.invalid", "OIDC_OWNER_SUB":"test-owner"}).start()
        self.key = str(uuid.uuid4())
        self.steps = [{"key":"one","host":"qnap","operation":"ssh"},
                      {"key":"two","host":"node-a","operation":"sudo"}]
        self.task = w.open_task(self.key,"maintenance",self.steps)["workflow_id"]

    def prepare(self, script="id", task=None, key="one", host="qnap", elevate=False):
        return core.prepare_shell(host,script,elevate,120,task or self.task,key)

    def action_count(self):
        with core.transaction() as db:
            return db.execute("SELECT count(*) FROM actions").fetchone()[0]

    def test_open_recovery_scope(self):
        self.assertEqual(w.open_task(self.key,"maintenance",self.steps)["workflow_id"],self.task)
        self.assertEqual(w.list_tasks()["items"][0]["workflow_id"],self.task)
        with self.assertRaises(ValueError):
            w.open_task(self.key,"diagnostic",self.steps)
        with patch.dict(os.environ,{"OIDC_OWNER_SUB":"different"}):
            with self.assertRaises(ValueError):
                w.status(self.task)
            with self.assertRaises(ValueError):
                self.prepare()
            self.assertEqual(w.list_tasks()["items"],[])
        self.assertEqual(self.action_count(),0)

    def test_order_immutable_and_no_replay(self):
        with self.assertRaises(ValueError):
            self.prepare(key="two",host="node-a",elevate=True)
        action=self.prepare()
        self.assertEqual(core.status(action["id"])["state"],"pending")
        self.assertEqual(w.status(self.task)["state"],"awaiting_approval")
        with self.assertRaises(w.ExistingAction) as duplicate:
            self.prepare()
        self.assertEqual(duplicate.exception.action_id,action["id"])
        with self.assertRaises(ValueError):
            self.prepare("hostname")
        with self.assertRaises(ValueError):
            self.prepare(key="two",host="node-a",elevate=True)
        self.assertEqual(self.action_count(),1)
        core.decide(action["id"],False)
        self.assertEqual(w.status(self.task)["state"],"blocked")
        with self.assertRaises(w.ExistingAction) as duplicate:
            self.prepare()
        self.assertEqual(duplicate.exception.state,"rejected")
        with self.assertRaises(ValueError):
            self.prepare(key="two",host="node-a",elevate=True)
        self.assertEqual(self.action_count(),1)

    def test_renew_expired_exact_workflow_step_and_preserve_lineage(self):
        import time
        now=int(time.time())
        with patch('time.time',return_value=now-601):
            old=self.prepare(script='echo fixture')
            old['queue_review'],_=core.review_queue(old['id'])
        self.assertEqual(w.status(self.task)['steps'][0]['state'],'expired')
        with patch.dict(os.environ,{'OIDC_OWNER_SUB':'other'}):
            with self.assertRaises(ValueError): core.renew_shell(old['id'])
        new=core.renew_shell(old['id'])
        self.assertEqual(w.status(self.task)['steps'][0]['action_id'],new['id'])
        self.assertEqual(core.status(old['id'])['state'],'expired')
        with self.assertRaises(w.ExistingAction) as duplicate: self.prepare(script='echo fixture')
        self.assertEqual(duplicate.exception.action_id,new['id'])
        with self.assertRaises(ValueError): self.prepare(script='echo changed')
        self.assertEqual(self.action_count(),2)

    def test_renewal_does_not_resume_paused_workflow(self):
        import time
        now=int(time.time())
        with patch('time.time',return_value=now-601):
            old=self.prepare(script='echo fixture')
            old['queue_review'],_=core.review_queue(old['id'])
            w.control(self.task,'pause')
        with self.assertRaises(ValueError): core.renew_shell(old['id'])
        self.assertEqual(w.status(self.task)['steps'][0]['action_id'],old['id'])
        self.assertEqual(self.action_count(),1)

    def test_concurrent_duplicate(self):
        def call(_):
            try:
                return self.prepare()["id"]
            except w.ExistingAction as e:
                return e.action_id
        with ThreadPoolExecutor(max_workers=8) as pool:
            ids=list(pool.map(call,range(16)))
        self.assertEqual(len(set(ids)),1)
        self.assertEqual(self.action_count(),1)

    def test_rollback_binding_when_insert_fails(self):
        with core.transaction() as db:
            db.execute("CREATE TRIGGER fail_insert BEFORE INSERT ON actions BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(Exception):
            self.prepare()
        self.assertEqual(w.status(self.task)["steps"][0]["state"],"unprepared")
        self.assertEqual(self.action_count(),0)
        with core.transaction() as db:
            db.execute("DROP TRIGGER fail_insert")
        self.prepare()
        self.assertEqual(self.action_count(),1)

    def test_unknown_expired_and_missing_action_block(self):
        action=self.prepare()
        for state,expires in [("pending",0),("failed_or_unknown",9999999999)]:
            with core.transaction() as db:
                db.execute("UPDATE actions SET state=?,expires=? WHERE id=?",(state,expires,action["id"]))
            self.assertEqual(w.status(self.task)["state"],"blocked")
            with self.assertRaises(ValueError):
                self.prepare(key="two",host="node-a",elevate=True)
        with core.transaction() as db:
            db.execute("DELETE FROM actions WHERE id=?",(action["id"],))
        self.assertEqual(w.status(self.task)["steps"][0]["state"],"unknown")
        with self.assertRaises(w.ExistingAction):
            self.prepare()
        self.assertEqual(self.action_count(),0)

    def test_success_allows_only_next_step(self):
        action=self.prepare()
        # Fixture of stored terminal execution state, not a real approval.
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='succeeded' WHERE id=?",(action["id"],))
        self.assertEqual(w.status(self.task)["state"],"ready")
        next_action=self.prepare("id",key="two",host="node-a",elevate=True)
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='succeeded' WHERE id=?",(next_action["id"],))
        self.assertEqual(w.status(self.task)["state"],"complete")

    def test_validation_and_capacity(self):
        for steps in [[],self.steps*9,[{"key":"../bad","host":"qnap","operation":"ssh"}],
                      [{"key":"bad","host":"qnap","operation":"sudo"}],
                      [{"key":"bad","host":"unknown","operation":"ssh"}]]:
            with self.assertRaises(ValueError):
                w.open_task(str(uuid.uuid4()),"maintenance",steps)
        self.assertEqual(w.open_task(self.key,"maintenance",self.steps)["workflow_id"],self.task)
        self.assertEqual(self.action_count(),0)

    def test_large_workflow_pages_and_global_state(self):
        plan = [{"key":f"step-{i}","host":"qnap","operation":"ssh"} for i in range(120)]
        request = str(uuid.uuid4())
        first = w.open_task(request,"maintenance",plan)
        task = first["workflow_id"]
        self.assertEqual(first["step_count"],120)
        self.assertEqual(len(first["steps"]),16)
        self.assertEqual(first["first_unfinished_step"]["key"],"step-0")
        keys = []
        offset = 0
        while offset is not None:
            page = w.status(task,offset,17)
            keys.extend(step["key"] for step in page["steps"])
            offset = page["next_step_offset"]
        self.assertEqual(keys,[step["key"] for step in plan])
        self.assertEqual(w.open_task(request,"maintenance",plan)["workflow_id"],task)
        with self.assertRaises(ValueError):
            w.open_task(request,"maintenance",plan[:-1])
        with self.assertRaises(ValueError):
            self.prepare(task=task,key="step-119")
        self.assertEqual(self.action_count(),0)
        # Simulated terminal execution state on the first step, then a later
        # rejected step; no actual authority is exercised by this fixture.
        first_action = self.prepare(task=task,key="step-0")
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='succeeded' WHERE id=?",(first_action["id"],))
        self.assertEqual(w.status(task)["first_unfinished_step"]["key"],"step-1")
        with core.transaction() as db:
            db.execute("UPDATE workflow_steps_v1 SET fingerprint=?,action_id=? WHERE task_id=? AND step_key=?",
                       ("fixture-fp","missing-fixture-action",task,"step-119"))
        self.assertEqual(w.status(task)["state"],"blocked")
        self.assertFalse(w.status(task)["can_prepare"])
        self.assertEqual(w.status(task,120)["steps"],[])
        self.assertEqual(w.status(task,120)["state"],"blocked")
        for args in [(-1,16),(0,0),(0,51),(True,1)]:
            with self.assertRaises(ValueError):
                w.status(task,*args)
        with patch.dict(os.environ,{"OIDC_OWNER_SUB":"other-owner"}):
            with self.assertRaises(ValueError):
                w.status(task,100,16)

    def test_workflow_history_beyond_legacy_lifetime_cap(self):
        for _ in range(513):
            w.open_task(str(uuid.uuid4()),"maintenance",self.steps)
        self.assertEqual(w.open_task(self.key,"maintenance",self.steps)["workflow_id"],self.task)
        self.assertEqual(len(w.list_tasks(limit=50,offset=500)["items"]),14)
        self.assertIsNone(w.list_tasks(limit=50,offset=500)["next_offset"])
        self.assertEqual(w.list_tasks(offset=10001)["items"],[])
        self.assertEqual(self.action_count(),0)

    def test_exact_semantics_across_labels(self):
        steps=[{"key":k,"host":"qnap","operation":"ssh"} for k in ("one","two")]
        task=w.open_task(str(uuid.uuid4()),"maintenance",steps)["workflow_id"]
        action=self.prepare(task=task)
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='succeeded' WHERE id=?",(action["id"],))
        with self.assertRaises(w.ExistingAction) as e:
            self.prepare(task=task,key="two")
        self.assertEqual(e.exception.action_id,action["id"])
        self.assertEqual(self.action_count(),1)

    def test_pause_and_resume_survive_reopen(self):
        self.assertTrue(w.status(self.task)["can_prepare"])
        paused=w.control(self.task,"pause")
        self.assertEqual(paused["control"],"paused")
        self.assertFalse(paused["can_prepare"])
        self.assertEqual(w.open_task(self.key,"maintenance",self.steps)["control"],"paused")
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.action_count(),0)
        self.assertTrue(w.control(self.task,"resume")["can_prepare"])
        self.prepare()
        self.assertEqual(self.action_count(),1)

    def test_stop_is_permanent_but_does_not_revoke_existing_card(self):
        action=self.prepare()
        snapshot=core.status(action["id"])
        self.assertEqual(w.control(self.task,"stop")["control"],"stopped")
        self.assertEqual(w.control(self.task,"stop")["control"],"stopped")
        self.assertEqual(core.status(action["id"]),snapshot)
        self.assertEqual(core.pending_approval(action["id"])["id"],action["id"])
        with self.assertRaises(w.ExistingAction) as e:
            self.prepare()
        self.assertEqual(e.exception.action_id,action["id"])
        for op in ("resume","pause"):
            with self.assertRaises(ValueError):
                w.control(self.task,op)
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='succeeded' WHERE id=?",(action["id"],))
        with self.assertRaises(ValueError):
            self.prepare(key="two",host="node-a",elevate=True)
        self.assertEqual(self.action_count(),1)

    def test_blocked_resume_and_owner_scope(self):
        action=self.prepare()
        w.control(self.task,"pause")
        core.decide(action["id"],False)
        with self.assertRaises(ValueError):
            w.control(self.task,"resume")
        with patch.dict(os.environ,{"OIDC_OWNER_SUB":"other-owner"}):
            with self.assertRaises(ValueError):
                w.control(self.task,"stop")
        self.assertEqual(w.status(self.task)["control"],"paused")
        self.assertEqual(w.status(self.task)["state"],"blocked")

    def test_control_and_prepare_serialize(self):
        def prepare():
            try:
                return self.prepare()["id"]
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(prepare)
            second=pool.submit(w.control,self.task,"stop")
            action_id=first.result()
            self.assertEqual(second.result()["control"],"stopped")
        self.assertEqual(self.action_count(),int(action_id is not None))
        self.assertFalse(w.status(self.task)["can_prepare"])
        with self.assertRaises(ValueError):
            self.prepare(key="two",host="node-a",elevate=True)

    def observation_task(self):
        steps=[{"key":"check","host":"qnap","operation":"node:identity"},
               {"key":"shell","host":"qnap","operation":"ssh"}]
        return w.open_task(str(uuid.uuid4()),"diagnostic",steps)["workflow_id"]

    def test_observation_recovery_and_order(self):
        task=self.observation_task()
        with self.assertRaises(ValueError):
            self.prepare(task=task,key="shell")
        with patch.object(w.readonly_ops,"diagnostic",return_value={"exit_code":0,"collection_status":"ok","output":"private fixture"}) as run:
            first=w.collect(task,"check")
            second=w.collect(task,"check")
            run.assert_called_once_with("qnap","identity")
        self.assertFalse(first["reused"])
        self.assertTrue(second["reused"])
        self.assertEqual(first["observation"],second["observation"])
        self.assertNotIn("private fixture",str(w.status(task)))
        self.assertEqual(w.status(task)["state"],"ready")
        self.assertEqual(self.action_count(),0)
        self.prepare(task=task,key="shell")
        self.assertEqual(self.action_count(),1)

    def test_partial_observation_blocks_future_steps(self):
        task=self.observation_task()
        with patch.object(w.readonly_ops,"diagnostic",side_effect=RuntimeError("secret fixture")) as run:
            result=w.collect(task,"check")
            self.assertTrue(w.collect(task,"check")["reused"])
            run.assert_called_once()
        self.assertNotIn("secret fixture",str(result))
        self.assertEqual(w.status(task)["state"],"blocked")
        with self.assertRaises(ValueError):
            self.prepare(task=task,key="shell")

    def test_observation_crash_no_replay(self):
        task=self.observation_task()
        with core.transaction() as db:
            db.execute("INSERT INTO workflow_observations_v1 VALUES (?,?,?,'collecting',?,NULL,NULL)",
                       (task,"check","old-process",123))
        with patch.object(w.readonly_ops,"diagnostic") as run:
            result=w.collect(task,"check")
            run.assert_not_called()
        self.assertTrue(result["reused"])
        self.assertEqual(result["observation"]["state"],"unknown")
        self.assertEqual(w.status(task)["state"],"blocked")

    def test_observation_control_scope_and_duplicate(self):
        task=self.observation_task()
        w.control(task,"pause")
        with patch.object(w.readonly_ops,"diagnostic") as run:
            with self.assertRaises(ValueError):
                w.collect(task,"check")
            with patch.dict(os.environ,{"OIDC_OWNER_SUB":"other"}):
                with self.assertRaises(ValueError):
                    w.collect(task,"check")
            run.assert_not_called()
        w.control(task,"resume")
        import threading
        entered=threading.Event()
        release=threading.Event()
        def check(*args):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture timeout")
            return {"exit_code":0,"collection_status":"ok"}
        with patch.object(w.readonly_ops,"diagnostic",side_effect=check) as run:
            with ThreadPoolExecutor(max_workers=2) as pool:
                first=pool.submit(w.collect,task,"check")
                try:
                    self.assertTrue(entered.wait(5))
                    self.assertEqual(w.collect(task,"check")["observation"]["state"],"collecting")
                    w.control(task,"stop")
                finally:
                    release.set()
                self.assertEqual(first.result()["observation"]["state"],"ok")
            run.assert_called_once()
        self.assertEqual(w.status(task)["control"],"stopped")
        with self.assertRaises(ValueError):
            self.prepare(task=task,key="shell")

    def container_task(self):
        self.container="a"*64
        steps=[{"key":"restart","host":"node-a","operation":"container:restart","target":self.container},
               {"key":"after","host":"node-a","operation":"node:identity"}]
        return w.open_task(str(uuid.uuid4()),"maintenance",steps)["workflow_id"]

    def test_container_exact_target_duplicate_and_rejection(self):
        task=self.container_task()
        with patch.object(core,"run",return_value={"exit_code":0,"output":self.container}) as run:
            for host,target,op in [("node-a","b"*64,"restart"),
                                   ("node-c",self.container,"restart"),
                                   ("node-a",self.container,"stop")]:
                with self.assertRaises(ValueError):
                    core.prepare(host,target,op,task,"restart")
            run.assert_not_called()
            a=core.prepare("node-a",self.container,"restart",task,"restart")
            with self.assertRaises(w.ExistingAction) as duplicate:
                core.prepare("node-a",self.container,"restart",task,"restart")
            self.assertEqual(duplicate.exception.action_id,a["id"])
            run.assert_called_once_with("node-a",["docker","inspect","--format","{{.Id}}",self.container])
        self.assertEqual(self.action_count(),1)
        self.assertEqual(core.pending_approval(a["id"])["container"],self.container)
        self.assertEqual(w.status(task)["steps"][0]["target"],self.container)
        core.decide(a["id"],False)
        self.assertEqual(w.status(task)["state"],"blocked")
        with patch.object(w.readonly_ops,"diagnostic") as run:
            with self.assertRaises(ValueError):
                w.collect(task,"after")
            run.assert_not_called()

    def test_container_concurrent_and_failed_inspection(self):
        task=self.container_task()
        args=("node-a",self.container,"restart",task,"restart")
        with patch.object(core,"run",return_value={"exit_code":1,"output":""}):
            with self.assertRaises(ValueError):
                core.prepare(*args)
        self.assertEqual(self.action_count(),0)
        self.assertEqual(w.status(task)["state"],"ready")
        def attempt(_):
            try:
                return core.prepare(*args)["id"]
            except w.ExistingAction as e:
                return e.action_id
        with patch.object(core,"run",return_value={"exit_code":0,"output":self.container}):
            with ThreadPoolExecutor(max_workers=4) as pool:
                ids=list(pool.map(attempt,range(8)))
        self.assertEqual(len(set(ids)),1)
        self.assertEqual(self.action_count(),1)

    def test_container_pause_during_preflight(self):
        task=self.container_task()
        def inspect(*args):
            w.control(task,"stop")
            return {"exit_code":0,"output":self.container}
        with patch.object(core,"run",side_effect=inspect):
            with self.assertRaises(ValueError):
                core.prepare("node-a",self.container,"restart",task,"restart")
        self.assertEqual(self.action_count(),0)
        self.assertEqual(w.status(task)["control"],"stopped")

    def test_container_plan_validation(self):
        key=str(uuid.uuid4())
        step={"key":"c","host":"node-a","operation":"container:start","target":"a"*64}
        for invalid in [{**step,"target":"name"},{**step,"host":"qnap"},{k:v for k,v in step.items() if k!="target"},{**step,"operation":"ssh"}]:
            with self.assertRaises(ValueError):
                w.open_task(key,"maintenance",[invalid])
        w.open_task(key,"maintenance",[step])
        with self.assertRaises(ValueError):
            w.open_task(key,"maintenance",[{**step,"target":"b"*64}])


class ShellCommitmentTests(unittest.TestCase):
    setUp = WorkflowTests.setUp
    action_count = WorkflowTests.action_count
    def committed(self, script="id", timeout="120", elevated=False):
        step={"key":"exact","host":"node-a","operation":"sudo" if elevated else "ssh",
              "script_sha256":hashlib.sha256(script.encode("utf-8")).hexdigest(),"timeout":timeout}
        key=str(uuid.uuid4())
        return key,step,w.open_task(key,"diagnostic",[step])

    def test_commitment_before_first_card(self):
        key,step,task=self.committed(elevated=True)
        wid=task["workflow_id"]
        self.assertTrue(task["steps"][0]["parameters_committed"])
        self.assertEqual(task["steps"][0]["script_sha256"],step["script_sha256"])
        self.assertEqual(self.action_count(),0)
        for script,elevate,timeout in [("id\\n",True,120),("hostname",True,120),("id",False,120),("id",True,121)]:
            with self.assertRaises(ValueError):
                core.prepare_shell("node-a",script,elevate,timeout,wid,"exact")
        self.assertEqual(self.action_count(),0)
        action=core.prepare_shell("node-a","id",True,120,wid,"exact")
        self.assertEqual(core.status(action["id"])["state"],"pending")
        with self.assertRaises(w.ExistingAction) as dup:
            core.prepare_shell("node-a","id",True,120,wid,"exact")
        self.assertEqual(dup.exception.action_id,action["id"])
        core.decide(action["id"],False)
        self.assertEqual(w.status(wid)["state"],"blocked")
        self.assertEqual(self.action_count(),1)
        with self.assertRaises(ValueError):
            w.open_task(key,"diagnostic",[dict(step,timeout="121")])

    def test_commitment_validation_and_old_plan_compatibility(self):
        self.assertFalse(w.status(self.task)["steps"][0]["parameters_committed"])
        _,step,_=self.committed()
        for bad in [dict(step,timeout="0120"),dict(step,timeout="0"),dict(step,timeout=str(2**53)),dict(step,timeout=120),dict(step,script_sha256="A"*64),{k:v for k,v in step.items() if k!="timeout"},dict(step,operation="node:identity")]:
            with self.assertRaises(ValueError):
                w.open_task(str(uuid.uuid4()),"diagnostic",[bad])
        self.assertEqual(self.action_count(),0)

    def test_long_timeout_exact_commitment_and_existing_scope(self):
        with patch.dict(os.environ,{"HOMELAB_SHELL_MAX_TIMEOUT_SECONDS":"0"}):
            key,step,task=self.committed(timeout="86400")
            wid=task["workflow_id"]
            with self.assertRaises(ValueError):
                core.prepare_shell("node-a","id",False,86399,wid,"exact")
            action=core.prepare_shell("node-a","id",False,86400,wid,"exact")
        # Policy changes apply to new preparations, not already reviewed scope.
        with patch.dict(os.environ,{"HOMELAB_SHELL_MAX_TIMEOUT_SECONDS":"7200"}):
            self.assertEqual(w.open_task(key,"diagnostic",[step])["workflow_id"],wid)
            self.assertEqual(w.status(wid)["steps"][0]["timeout"],"86400")
            review=core.pending_approval(action["id"])
            self.assertEqual(review["timeout"],86400)
            core.ui_decide(action["id"],core.issue_card(review),'approve')
            with patch.object(core,'run',return_value={'exit_code':0,'output':'fixture'}) as run:
                self.assertTrue(core.worker_once())
                run.assert_called_once_with('node-a',['bash','-c','id'],elevate=False,timeout=86400)
            self.assertEqual(w.status(wid)["state"],"complete")
            with self.assertRaisesRegex(ValueError,'owner policy'):
                core.prepare_shell("node-a","id",False,7201)

    def test_commitment_concurrency(self):
        _,_,task=self.committed()
        wid=task["workflow_id"]
        def prepare(_):
            try:
                return core.prepare_shell("node-a","id",False,120,wid,"exact")["id"]
            except w.ExistingAction as e:
                return e.action_id
        with ThreadPoolExecutor(max_workers=4) as pool:
            ids=list(pool.map(prepare,range(8)))
        self.assertEqual(len(set(ids)),1)
        self.assertEqual(self.action_count(),1)
