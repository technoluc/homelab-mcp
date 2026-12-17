import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import core

class TransferLaneTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p=patch.object(core,"DATA",Path(tmp.name));p.start();self.addCleanup(p.stop)
        self.pairs=core.transfer_independent_pairs('[["transfer","other"]]',{"transfer","other"})

    def add(self,token,host,kind,state="queued"):
        with core.transaction() as db:
            db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",(token,host,"fixture",kind,int(time.time())+600,state,""))

    def test_policy_default_and_directed_scope(self):
        self.assertEqual(core.transfer_independent_pairs("",{"transfer","other"}),frozenset())
        for bad in ("{}",'[["transfer","transfer"]]','[["transfer","unknown"]]','[["transfer",1]]'):
            with self.assertRaises(ValueError):
                core.transfer_independent_pairs(bad,{"transfer","other"})
        self.assertTrue(core.transfer_compatible([("transfer","file_page")],"other","restart",self.pairs))
        for kind in ("shell","file_page","coolify_batch_update","proxmox_power","proxmox_vm_create","coolify_provision"):
            self.assertFalse(core.transfer_compatible([("transfer","file_page")],"other",kind,self.pairs))
        self.assertFalse(core.transfer_compatible([("other","file_page")],"transfer","restart",self.pairs))

    def test_default_and_global_conflicts_do_not_execute(self):
        self.add("active","transfer","file_page","executing")
        self.add("pending","other","shell")
        with patch.object(core,"execute_claimed",side_effect=AssertionError("must not execute")):
            self.assertFalse(core.worker_once())
            self.assertFalse(core.worker_once("default",self.pairs))
            self.assertFalse(core.worker_once("transfer",self.pairs))

    def test_other_host_worker_available_only_with_explicit_pair(self):
        self.add("first","transfer","file_page")
        self.add("second","other","restart")
        active=threading.Event()
        release=threading.Event()
        seen=[]
        def execute(token,row):
            seen.append(token)
            if token=="first":
                active.set()
                if not release.wait(5):
                    raise AssertionError("test release timeout")
            core.finish_job(token,"succeeded",{"exit_code":0})
        with patch.object(core,"execute_claimed",side_effect=execute):
            self.assertFalse(core.worker_once("default",self.pairs))
            t=threading.Thread(target=core.worker_once,args=("transfer",self.pairs))
            t.start()
            try:
                self.assertTrue(active.wait(3))
                self.assertFalse(core.worker_once("transfer",self.pairs))
                self.assertTrue(core.worker_once("default",self.pairs))
                self.assertEqual(core.status("second")["state"],"succeeded")
                self.assertEqual(core.status("first")["state"],"executing")
            finally:
                release.set();t.join(6)
            self.assertFalse(t.is_alive())
        self.assertEqual(seen,["first","second"])
        self.assertEqual(core.status("first")["state"],"succeeded")

    def test_read_only_export_overlap_needs_no_pairs(self):
        self.add("page","transfer","file_page")
        with core.transaction() as db:
            db.execute("UPDATE actions SET container=? WHERE id='page'",
                       (json.dumps({"mode":"download","paths":["~/a"],"minutes":10}),))
        self.add("export","other","file_download")
        active=threading.Event()
        release=threading.Event()
        seen=[]
        def execute(token,row):
            seen.append(token)
            if token=="page":
                active.set()
                if not release.wait(5):
                    raise AssertionError("test release timeout")
            core.finish_job(token,"succeeded",{"exit_code":0})
        with patch.object(core,"execute_claimed",side_effect=execute):
            self.assertFalse(core.worker_once())
            t=threading.Thread(target=core.worker_once,args=("transfer",))
            t.start()
            try:
                self.assertTrue(active.wait(3))
                self.assertTrue(core.worker_once())
                self.assertEqual(core.status("export")["state"],"succeeded")
                self.assertEqual(core.status("page")["state"],"executing")
            finally:
                release.set();t.join(6)
            self.assertFalse(t.is_alive())
        self.assertEqual(seen,["page","export"])
        self.assertEqual(core.status("page")["state"],"succeeded")

    def test_download_overlap_does_not_skip_conflicting_queue_head(self):
        self.add("page","transfer","file_page","executing")
        with core.transaction() as db:
            db.execute("UPDATE actions SET container=? WHERE id='page'",
                       (json.dumps({"mode":"download","paths":["~/a"],"minutes":10}),))
        self.add("shell","other","shell")
        self.add("export","other","file_download")
        with patch.object(core,"execute_claimed",side_effect=AssertionError("must not execute")):
            self.assertFalse(core.worker_once())
            self.assertFalse(core.worker_once("transfer"))

    def test_upload_and_malformed_page_cannot_overlap_direct_export(self):
        for config in ('bad json',json.dumps({"mode":"upload","name":"a","minutes":10})):
            self.assertFalse(core.transfer_compatible([("transfer","file_page",config)],"other","file_download",frozenset()))
        self.assertFalse(core.transfer_compatible([("transfer","file_page",'{"mode":"download","paths":[]}')],"other","file_download",frozenset()))

    def test_withdrawn_transfer_is_not_claimed_and_next_job_runs(self):
        import transfer_control
        token="a"*32
        self.add(token,"transfer","file_page")
        self.add("next","other","restart")
        _,nonce=transfer_control.offer(core.transaction,token)
        result=transfer_control.confirm(core.transaction,token,nonce)
        self.assertEqual(result["status"],"cancelled_before_execution")
        seen=[]
        def execute(action_id,row):
            seen.append(action_id)
            core.finish_job(action_id,"succeeded",{"exit_code":0})
        with patch.object(core,"execute_claimed",side_effect=execute):
            self.assertFalse(core.worker_once("transfer",self.pairs))
            self.assertTrue(core.worker_once("default",self.pairs))
            self.assertFalse(core.worker_once("default",self.pairs))
        self.assertEqual(seen,["next"])
        self.assertEqual(core.status(token)["state"],"rejected")
        self.assertEqual(core.status("next")["state"],"succeeded")

    def test_native_downloads_can_overlap_in_both_lanes(self):
        self.add("first","transfer","file_download")
        self.add("second","other","file_download")
        active=threading.Event()
        release=threading.Event()
        seen=[]
        def execute(token,row):
            seen.append(token)
            if token=="first":
                active.set()
                if not release.wait(5):
                    raise AssertionError("test release timeout")
            core.finish_job(token,"succeeded",{"exit_code":0})
        with patch.object(core,"execute_claimed",side_effect=execute):
            thread=threading.Thread(target=core.worker_once)
            thread.start()
            try:
                self.assertTrue(active.wait(3))
                self.assertTrue(core.worker_once("transfer"))
                self.assertEqual(core.status("first")["state"],"executing")
                self.assertEqual(core.status("second")["state"],"succeeded")
            finally:
                release.set();thread.join(6)
            self.assertFalse(thread.is_alive())
        self.assertEqual(seen,["first","second"])

    def test_lifecycle_overlap_requires_mutual_explicit_policy(self):
        a=("transfer","restart","fixture")
        b=("other","start","fixture")
        self.assertFalse(core.job_pair_compatible(a,b,frozenset()))
        self.assertFalse(core.job_pair_compatible(a,b,frozenset(),self.pairs))
        mutual=self.pairs|{("other","transfer")}
        self.assertTrue(core.job_pair_compatible(a,b,frozenset(),mutual))
        self.assertFalse(core.job_pair_compatible(a,a,frozenset(),mutual))
        self.assertFalse(core.job_pair_compatible(a,("other","shell","fixture"),self.pairs,mutual))

    def test_queue_bypasses_only_proven_independent_fixed_operation(self):
        self.add("active","transfer","restart","executing")
        self.add("blocked","transfer","stop")
        self.add("eligible","other","start")
        mutual=self.pairs|{("other","transfer")}
        seen=[]
        def execute(token,row):
            seen.append(token)
            core.finish_job(token,"succeeded",{"exit_code":0})
        with patch.object(core,"execute_claimed",side_effect=execute):
            self.assertFalse(core.worker_once("transfer"))
            self.assertTrue(core.worker_once("transfer",job_pairs=mutual))
            self.assertFalse(core.worker_once("transfer",job_pairs=mutual))
        self.assertEqual(seen,["eligible"])
        self.assertEqual(core.status("blocked")["state"],"queued")

    def test_parallel_limit_and_workflow_barrier(self):
        self.add("active","transfer","file_download","executing")
        self.add("other","other","file_download","queued")
        with core.transaction() as db:
            db.execute("CREATE TABLE workflow_steps_v1 (action_id TEXT,task_id TEXT)")
            db.executemany("INSERT INTO workflow_steps_v1 VALUES (?,?)",[("active","same"),("other","same")])
        with patch.object(core,"execute_claimed",side_effect=AssertionError("must not execute")):
            self.assertFalse(core.worker_once("transfer"))
        self.add("secondactive","other","file_download","executing")
        self.add("third","other","file_download")
        with patch.object(core,"execute_claimed",side_effect=AssertionError("must not execute")):
            self.assertFalse(core.worker_once("transfer"))


    def test_scheduler_snapshot_matches_real_worker_conflicts_and_expiry(self):
        self.add("active","transfer","file_download","executing")
        self.add("expired","other","file_download")
        self.add("blocked","other","file_download")
        self.add("ready","other","file_download")
        with core.transaction() as db:
            db.execute("UPDATE actions SET expires=1 WHERE id='expired'")
            db.execute("CREATE TABLE workflow_steps_v1 (action_id TEXT,task_id TEXT)")
            db.executemany("INSERT INTO workflow_steps_v1 VALUES (?,?)",[("active","same"),("blocked","same")])
        with patch.dict(core.os.environ,{"HOMELAB_JOB_WORKERS":"2","HOMELAB_TRANSFER_INDEPENDENT_PAIRS":"","HOMELAB_JOB_INDEPENDENT_PAIRS":""}):
            observation=core.job_status("blocked")["scheduler"]
            self.assertEqual((observation["reason"],observation["blocking_action_id"]),("active_conflict","active"))
            self.assertEqual((observation["active_count"],observation["queued_count"]), (1,2))
            self.assertEqual(core.job_status("ready")["scheduler"]["reason"],"ready_for_claim")
            self.assertEqual(core.job_status("expired")["scheduler"]["reason"],"queue_expired")
            self.assertEqual(core.status("expired")["state"],"queued")
            self.assertIsNone(core.scheduler_observation("ready","executing"))
            self.assertNotIn("fixture",str(observation))
            with patch.object(core,"execute_claimed",side_effect=lambda token,row: core.finish_job(token,"succeeded",{"exit_code":0})):
                self.assertTrue(core.worker_once("transfer"))
            self.assertEqual(core.status("ready")["state"],"succeeded")
            self.assertNotIn("scheduler",core.job_status("ready"))
            self.assertEqual(core.status("expired")["state"],"expired")
            self.assertEqual(core.status("blocked")["state"],"queued")

    def test_native_download_and_page_compatibility_is_symmetric(self):
        page=("transfer","file_page",json.dumps({"mode":"download","paths":["~/a"],"minutes":5}))
        export=("other","file_download","fixture")
        self.assertTrue(core.job_pair_compatible(page,export,frozenset()))
        self.assertTrue(core.job_pair_compatible(export,page,frozenset()))
        self.assertFalse(core.job_pair_compatible(page,page,frozenset()))
        self.assertFalse(core.job_pair_compatible(export,("other","shell","fixture"),frozenset()))


    def test_four_configured_lanes_run_independent_exports_without_replay(self):
        for i in range(5):
            self.add("export"+str(i),"transfer","file_download")
        entered=threading.Barrier(5)
        release=threading.Event()
        seen=[]
        def execute(token,row):
            seen.append(token)
            entered.wait(5)
            if not release.wait(5):
                raise AssertionError("test release timeout")
            core.finish_job(token,"succeeded",{"exit_code":0})
        with patch.object(core,"execute_claimed",side_effect=execute):
            # The first eligible action goes to the existing preferred lane.
            first=threading.Thread(target=core.worker_once,args=("default",frozenset(),frozenset(),4))
            first.start()
            for _ in range(100):
                if core.status("export0")["state"]=="executing": break
                time.sleep(.02)
            threads=[first]+[threading.Thread(target=core.worker_once,args=(lane,frozenset(),frozenset(),4)) for lane in ("transfer","job-3","job-4")]
            for thread in threads[1:]:thread.start()
            try:
                entered.wait(5)
                self.assertEqual(len(seen),4)
                self.assertEqual(len(set(seen)),4)
                self.assertEqual(core.status("export4")["state"],"queued")
            finally:
                release.set()
                for thread in threads:thread.join(6)
            self.assertTrue(all(not t.is_alive() for t in threads))
        self.assertTrue(all(core.status(token)["state"]=="succeeded" for token in seen))

    def test_inbox_all_history_beyond_legacy_limit_and_effective_expiry(self):
        for i in range(130):
            self.add("past"+str(i),"host","shell","succeeded")
        self.add("pending","host","shell","pending")
        self.add("queued","host","shell")
        self.add("expired","host","shell","pending")
        with core.transaction() as db:
            db.execute("UPDATE actions SET expires=1 WHERE id='expired'")
        self.assertEqual(core.job_inbox("all",125)["total"],133)
        self.assertEqual(len(core.job_inbox("history",125)["rows"]),6)
        self.assertEqual([r["id"] for r in core.job_inbox("pending")["rows"]],["pending"])
        self.assertEqual([r["id"] for r in core.job_inbox("active")["rows"]],["queued"])
        self.assertEqual(core.status("expired")["state"],"pending")
        self.assertEqual(core.job_inbox("history")["rows"][0]["state"],"expired")
        self.assertFalse(core.job_inbox("all",10001)["has_more"])

    def test_inbox_scheduler_counts_are_global_and_exclude_expired(self):
        self.add("active","host","shell","executing")
        self.add("queued","host","shell","queued")
        self.add("pending","host","shell","pending")
        self.add("expired","host","shell","queued")
        with core.transaction() as db:
            db.execute("UPDATE actions SET expires=1 WHERE id='expired'")
        with patch.object(core,"configured_worker_count",return_value=2):
            for selected in ("all","active","pending","history"):
                self.assertEqual(core.job_inbox(selected,125)["scheduler"],{
                    "coverage":"ledger_and_config_not_worker_liveness","worker_capacity":2,
                    "active_count":1,"queued_count":1,"pending_count":1})
        with patch.object(core,"configured_worker_count",side_effect=ValueError("invalid")):
            self.assertIsNone(core.job_inbox()["scheduler"]["worker_capacity"])

    def test_direct_operator_exclusive_against_all_worker_lanes(self):
        self.add("queued","transfer","file_download")
        with core.execution_gate(exclusive=True):
            with patch.object(core,"execute_claimed",side_effect=AssertionError("operator gate must block workers")):
                for lane in core.worker_lanes(4):
                    self.assertFalse(core.worker_once(lane,capacity=4))
        with core.execution_gate():
            with self.assertRaises(BlockingIOError):
                with core.execution_gate(exclusive=True):
                    self.fail("operator must not overlap a worker")
        self.assertEqual(core.status("queued")["state"],"queued")

    def test_three_same_host_native_uploads_run_concurrently(self):
        for i in range(3):
            token="upload"+str(i)
            self.add(token,"transfer","file_upload")
            with core.transaction() as db:
                db.execute("UPDATE actions SET container=? WHERE id=?",
                           (json.dumps({"name":token+".zip","size":1,"sha256":"a"*64}),token))
        entered=threading.Barrier(4,timeout=5)
        release=threading.Event()
        seen=[]
        def execute(token,row):
            seen.append(token)
            entered.wait()
            if not release.wait(5):
                raise AssertionError("test release timeout")
            core.finish_job(token,"succeeded",{"exit_code":0})
        with patch.object(core,"execute_claimed",side_effect=execute):
            first=threading.Thread(target=core.worker_once,args=("default",frozenset(),frozenset(),3))
            first.start()
            for _ in range(100):
                if core.status("upload0")["state"]=="executing": break
                time.sleep(.02)
            threads=[first]+[threading.Thread(target=core.worker_once,args=(lane,frozenset(),frozenset(),3)) for lane in ("transfer","job-3")]
            for t in threads[1:]: t.start()
            try:
                entered.wait()
                self.assertEqual(set(seen),{"upload0","upload1","upload2"})
            finally:
                release.set()
                for t in threads: t.join(6)
            self.assertTrue(all(not t.is_alive() for t in threads))
        self.assertTrue(all(core.status(token)["state"]=="succeeded" for token in seen))
