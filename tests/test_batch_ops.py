import copy
import tempfile
from pathlib import Path
import unittest
from dataclasses import FrozenInstanceError
from unittest.mock import patch

import batch_ops as b
import core
import coolify_ops as co
import cup_ops

HOST = "paas-2"
OTHER = "paas-1"
U = "stack0001"
V = "stack0002"
TAG = "example/app:latest"
DB = "example/db:latest"
D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64


def service(uuid, host=HOST):
    return {"uuid": uuid, "name": "Example", "server": host,
            "server_uuid": b.COOLIFY_SERVERS[host], "compose_hash": "a" * 64,
            "applications": ["app"], "databases": ["db"]}


def record(uuid, host=HOST):
    return {"service":service(uuid,host),"saved_images":{"app":TAG,"db":DB}}


def inventory(host,uuid):
    return [dict(c,project=uuid) for c in snapshot(host,uuid)]


def snapshot(host, uuid):
    return [{"name": f"/app-{uuid}", "id": "a" * 64, "image_id": D1,
             "tag": TAG, "state": "running", "health": "healthy"},
            {"name": f"/db-{uuid}", "id": "b" * 64, "image_id": D1,
             "tag": DB, "state": "running", "health": "none"}]


def scan():
    return {"refresh_confirmed": True, "last_updated": "2026-11-26T15:00:00Z",
            "monitored_images": [
                {"host": HOST, "image": TAG, "in_use": True, "status": "update_available"},
                {"host": HOST, "image": DB, "in_use": True, "status": "up_to_date"}],
            "updates": [{"host": HOST, "image": TAG, "in_use": True, "type": "digest",
                         "local_digests": [D1], "remote_digest": D2}]}


class BatchPlanTests(unittest.TestCase):
    def setUp(self):
        self.svc = self.enterContext(patch.object(co, "batch_service", side_effect=record))
        self.snap = self.enterContext(patch.object(co, "snapshot", side_effect=snapshot))
        self.inventory = self.enterContext(patch.object(b, "host_snapshot", side_effect=lambda host: inventory(host, U)))
        self.cup = self.enterContext(patch.object(cup_ops, "list_updates", side_effect=scan))
        self.start = self.enterContext(patch.object(co, "start"))
        self.tx = self.enterContext(patch.object(core, "transaction"))

    def tearDown(self):
        self.start.assert_not_called()
        self.tx.assert_not_called()

    def test_deduplicate_order_and_full_impact(self):
        self.inventory.side_effect=lambda host: inventory(host,U if host==HOST else V)
        self.svc.side_effect=lambda uuid: record(uuid,HOST if uuid==U else OTHER)
        s=scan()
        s["monitored_images"] += [dict(row,host=OTHER) for row in s["monitored_images"]]
        s["updates"] += [dict(row,host=OTHER) for row in s["updates"]]
        self.cup.side_effect=lambda: s
        p = b.collect_plan([(HOST, U), (OTHER, V), (HOST, U)])
        steps = p.read()["steps"]
        self.assertEqual([s["uuid"] for s in steps], [V,U])
        self.assertEqual(self.svc.call_count, 2)
        self.cup.assert_called_once_with()
        self.assertEqual(len(steps[0]["before"]), 2)
        self.assertEqual({x["image"] for x in steps[0]["cup"]}, {TAG, DB})
        self.assertIn("databases", p.read()["impact"])
        self.assertEqual(len(p.fingerprint), 64)
        steps[0]["uuid"] = "tampered"
        self.assertEqual(p.read()["steps"][0]["uuid"], V)
        with self.assertRaises(FrozenInstanceError):
            p.canonical = "{}"

    def test_invalid_selection_before_remote_calls(self):
        for targets in ([], [(HOST, "bad")], [("missing", U)], [(HOST, U), (OTHER, U)],
                        [(HOST, U)] * 33, [(HOST, f"stack00{i:02}") for i in range(9)],
                        [HOST], [(HOST, None)], [([], U)]):
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                b.collect_plan(targets)
        self.svc.assert_not_called()
        self.snap.assert_not_called()
        self.cup.assert_not_called()

    def test_saved_compose_mismatch_or_unknown_scope(self):
        for images in (None,{"app":TAG},{"app":TAG,"db":"example/db:older"},{"app":"${IMAGE}","db":DB}):
            self.svc.side_effect=lambda uuid: dict(record(uuid),saved_images=images)
            with self.assertRaises(ValueError):
                b.collect_plan([(HOST,U)])
        self.cup.assert_not_called()

    def test_wrong_project_label_blocked(self):
        self.inventory.side_effect=lambda host: inventory(host,V)
        with self.assertRaises(ValueError):
            b.collect_plan([(HOST,U)])

    def test_wrong_server_uuid_blocked(self):
        self.svc.side_effect = lambda uuid: record(uuid, OTHER)
        with self.assertRaises(ValueError):
            b.collect_plan([(HOST, U)])
        self.snap.assert_not_called()

    def test_incomplete_or_unhealthy_runtime_blocked(self):
        for change in ("missing", "stopped", "unhealthy", "orphan", "duplicate"):
            rows = snapshot(HOST, U)
            if change == "missing":
                rows.pop()
            elif change == "stopped":
                rows[0]["state"] = "exited"
            elif change == "unhealthy":
                rows[0]["health"] = "unhealthy"
            elif change == "orphan":
                rows[0]["name"] = "/unexpected"
            else:
                rows.append(copy.deepcopy(rows[0]))
            self.snap.side_effect = None
            self.snap.return_value = rows
            with self.subTest(change=change), self.assertRaises(ValueError):
                b.collect_plan([(HOST, U)])
        self.cup.assert_not_called()

    def test_unknown_duplicate_cross_host_and_version_blocked(self):
        for change in ("stale", "missing_timestamp", "cross_host", "duplicate", "error",
                       "version", "digest_missing", "local_missing", "no_update"):
            s = scan()
            if change == "stale":
                s["refresh_confirmed"] = False
            elif change == "missing_timestamp":
                del s["last_updated"]
            elif change == "cross_host":
                s["updates"][0]["host"] = OTHER
            elif change == "duplicate":
                s["monitored_images"].append(copy.deepcopy(s["monitored_images"][0]))
            elif change == "error":
                s["monitored_images"][1]["status"] = "error"
            elif change == "version":
                s["updates"][0]["type"] = "version"
            elif change == "digest_missing":
                del s["updates"][0]["remote_digest"]
            elif change == "local_missing":
                del s["updates"][0]["local_digests"]
            else:
                s["monitored_images"][0]["status"] = "up_to_date"
                s["updates"].clear()
            self.cup.side_effect = None
            self.cup.return_value = s
            with self.subTest(change=change), self.assertRaises(ValueError):
                b.collect_plan([(HOST, U)])

    def test_scan_failure_has_no_cached_fallback(self):
        self.cup.side_effect = RuntimeError("refresh failed")
        with self.assertRaises(RuntimeError):
            b.collect_plan([(HOST, U)])

    def test_revalidation_ignores_only_new_scan_timestamp(self):
        p = b.collect_plan([(HOST, U)])
        s = scan()
        s["last_updated"] = "2026-11-26T15:01:00Z"
        self.cup.side_effect = None
        self.cup.return_value = s
        current = b.revalidate_plan(p)
        self.assertNotEqual(current.fingerprint, p.fingerprint)
        self.assertEqual(current.read()["steps"], p.read()["steps"])

    def test_revalidation_blocks_changed_config_runtime_or_digest(self):
        p = b.collect_plan([(HOST, U)])
        self.svc.side_effect = lambda uuid: dict(record(uuid),service=dict(service(uuid),compose_hash="b"*64))
        with self.assertRaises(ValueError):
            b.revalidate_plan(p)
        self.svc.side_effect = record
        self.snap.side_effect = lambda host, uuid: [
            dict(c, id="c" * 64) if c["tag"] == TAG else c for c in snapshot(host, uuid)]
        with self.assertRaises(ValueError):
            b.revalidate_plan(p)
        self.snap.side_effect = snapshot
        s = scan()
        s["updates"][0]["remote_digest"] = "sha256:" + "3" * 64
        self.cup.side_effect = None
        self.cup.return_value = s
        with self.assertRaises(ValueError):
            b.revalidate_plan(p)


    def test_discovery_exact_identity_and_single_refresh(self):
        self.inventory.side_effect = lambda host: inventory(host, U if host==HOST else V)
        with patch.object(co, "list_batch_services", return_value=[record(U), record(V, OTHER)]):
            result = b.discover_candidates()
        self.assertEqual([(c["host"], c["uuid"]) for c in result["candidates"]], [(HOST, U)])
        self.assertEqual(result["excluded"][0]["uuid"], V)
        self.cup.assert_called_once_with()
        self.svc.assert_not_called()
        self.snap.assert_not_called()

    def test_large_discovery_has_no_fixed_inventory_or_plan_byte_cap(self):
        rows=[record(U)]+[dict(record(f"other{i:06}"),service=dict(service(f"other{i:06}"),server_uuid="unknown")) for i in range(1800)]
        with patch.object(co,"list_batch_services",return_value=rows), patch.dict("os.environ",{"HOMELAB_BATCH_DISCOVERY_MAX_BYTES":"0"}):
            result=b.discover_candidates()
        self.assertEqual(len(result["excluded"]),1800)
        self.assertEqual([c["uuid"] for c in result["candidates"]],[U])
        self.assertGreater(len(b._canonical(result).encode("ascii")),b.MAX_PLAN_BYTES)
        self.cup.assert_called_once_with()
        self.svc.assert_not_called()
        self.snap.assert_not_called()
        with patch.object(co,"list_batch_services",return_value=rows), patch.dict("os.environ",{"HOMELAB_BATCH_DISCOVERY_MAX_BYTES":"100"}):
            with self.assertRaisesRegex(ValueError,"configured response budget"):
                b.discover_candidates()

    def test_batch_inventory_uses_fixed_record_projection(self):
        with patch.object(co,"php_records",return_value=[record(V),record(U)]) as read:
            self.assertEqual(co.list_batch_services(),[record(U),record(V)])
        self.assertIn("lazyById(100)",read.call_args.args[0])
        self.assertEqual(read.call_args.args[1],"fn($s)=>mcp_batch_info($s)")
        self.assertEqual(read.call_args.kwargs["prefix"],co.BATCH_SERVICE_INFO)

    def test_discovery_rejects_duplicate_inventory(self):
        with patch.object(co, "list_batch_services", return_value=[record(U), record(U)]):
            with self.assertRaises(ValueError):
                b.discover_candidates()
        self.cup.assert_not_called()

    def test_shared_tag_outside_stack_blocks_even_stopped_or_alias(self):
        for tag in (TAG, "docker.io/" + TAG, "index.docker.io/" + TAG, DB):
            foreign = dict(inventory(HOST, V)[0], id="c"*64, tag=tag, state="exited")
            self.inventory.side_effect = lambda host: inventory(host,U)+[foreign]
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError,"shared"):
                b.collect_plan([(HOST,U)])
        self.cup.assert_not_called()

    def test_shared_scope_revalidated(self):
        plan=b.collect_plan([(HOST,U)])
        self.inventory.side_effect=lambda host: inventory(host,U)+[dict(inventory(host,V)[0],id="c"*64)]
        with self.assertRaisesRegex(ValueError,"shared"):
            b.revalidate_plan(plan)

    def test_host_inventory_malformed_missing_and_duplicate(self):
        for rows in ([], [inventory(HOST,U)[0]], inventory(HOST,U)*2, [{"id":None}]):
            self.inventory.side_effect=lambda host: rows
            with self.assertRaises(ValueError):
                b.collect_plan([(HOST,U)])

    def test_discovery_rejects_shared_tag_and_unknown_server(self):
        foreign=dict(inventory(HOST,V)[0],id="c"*64)
        self.inventory.side_effect=lambda host: inventory(host,U)+[foreign]
        with patch.object(co,"list_batch_services",return_value=[record(U),dict(record(V),service=dict(service(V),server_uuid="unknown"))]):
            result=b.discover_candidates()
        self.assertEqual(result["candidates"],[])
        self.assertEqual(len(result["excluded"]),2)

    def test_discovery_rejects_stale_scan(self):
        self.cup.side_effect = lambda: dict(scan(), refresh_confirmed=False)
        with patch.object(co, "list_batch_services", return_value=[record(U)]):
            with self.assertRaises(ValueError):
                b.discover_candidates()



def plan_fixture(targets=((OTHER,V),(HOST,U))):
    steps=[]
    for host,uuid in sorted(targets):
        steps.append({"adapter":"coolify_update","host":host,"uuid":uuid,
                      "service":service(uuid,host),"before":snapshot(host,uuid),
                      "cup":[{"image":TAG,"status":"update_available","type":"digest","remote_digest":D2,"local_digests":[D1]},
                             {"image":DB,"status":"up_to_date"}]})
    return b.BatchPlan(b._canonical({"schema":1,"cup_last_updated":"2026-11-26T15:00:00Z",
                                    "steps":steps,"impact":"Entire stacks, including databases."}))


def adapter_result(step, *, cup=True, changed=True, extra=False):
    after=[dict(c,id=("c" if c["tag"]==TAG else "d")*64,
                image_id=D2 if changed and c["tag"]==TAG else c["image_id"]) for c in step["before"]]
    if extra: after.append(dict(after[0],name="/unexpected",id="e"*64))
    return {"exit_code":0,"outcome":"verified_runtime","verification":{
        "after":after,"checks":[{"name":c["name"],"ok":True} for c in step["before"]],
        "cup":{"refresh_confirmed":True,"all_up_to_date":cup,"last_updated":"2026-11-26T15:01:00Z",
               "images":[{"image":tag,"status":"up_to_date" if cup else "update_available"} for tag in (TAG,DB)]}}}


class BatchExecutionTests(unittest.TestCase):
    def setUp(self):
        folder=self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(core,"DATA",Path(folder)))
        self.plan=plan_fixture()
        self.collect=self.enterContext(patch.object(b,"collect_plan",side_effect=lambda targets: plan_fixture(tuple(map(tuple,targets)))))
        self.revalidate=self.enterContext(patch.object(b,"revalidate_plan",return_value=self.plan))
        self.real_adapter=co.execute_update
        self.adapter=self.enterContext(patch.object(co,"execute_update",side_effect=self.execute_adapter))
        self.start=self.enterContext(patch.object(co,"start"))

    def execute_adapter(self,token,step,*,progress_callback,strict_cup,before_start):
        self.assertTrue(strict_cup)
        self.assertTrue(callable(before_start))
        self.assertEqual(core.job_status(token)["state"],"executing")
        progress_callback("deployment",{"activity_id":123},"mock logs")
        return adapter_result(step)

    def prepare(self):
        return b.prepare_batch([(HOST,U),(OTHER,V)])

    def approve(self,a):
        nonce=core.issue_card(a)
        self.assertEqual(core.ui_decide(a["id"],nonce,"approve",True)["state"],"queued")
        return nonce

    def test_no_mutation_before_human_and_immutable_reopen(self):
        a=self.prepare()
        token=a["id"]
        self.assertEqual(core.status(token)["state"],"pending")
        self.assertEqual(core.pending_approval(token)["script"],a["script"])
        self.assertEqual(core.job_status(token)["details"]["batch_fingerprint"],a["batch_fingerprint"])
        self.assertIn("databases",a["script"])
        self.assertFalse(core.worker_once())
        self.adapter.assert_not_called()
        self.start.assert_not_called()

    def test_replay_expiry_reject_isolation_and_rotation(self):
        a=self.prepare(); z=self.prepare()
        n=core.issue_card(a); nz=core.issue_card(z)
        with self.assertRaises(ValueError): core.ui_decide(z["id"],n,"approve")
        newer=core.issue_card(core.pending_approval(a["id"]))
        with self.assertRaises(ValueError): core.ui_decide(a["id"],n,"approve")
        self.assertEqual(core.ui_decide(a["id"],newer,"reject")["state"],"rejected")
        with self.assertRaises(ValueError): core.ui_decide(a["id"],newer,"approve")
        with core.transaction() as db:
            db.execute("UPDATE actions SET expires=0 WHERE id=?",(z["id"],))
        with self.assertRaises(ValueError): core.ui_decide(z["id"],nz,"approve")
        self.assertFalse(core.worker_once())
        self.adapter.assert_not_called()

    def test_payload_tampering_and_nonce_binding(self):
        a=self.prepare(); token=a["id"]; nonce=core.issue_card(a)
        changed=self.plan.read(); changed["impact"]="different"
        tampered=b.BatchPlan(b._canonical(changed))
        with core.transaction() as db:
            db.execute("UPDATE actions SET container=? WHERE id=?",(tampered.canonical,token))
        with self.assertRaises(ValueError): core.pending_approval(token)
        with self.assertRaises(ValueError): core.ui_decide(token,nonce,"approve")
        # Even an independently changed binding cannot reuse the old nonce.
        with core.transaction() as db:
            db.execute("UPDATE batch_bindings SET fingerprint=? WHERE id=?",(tampered.fingerprint,token))
        with self.assertRaises(ValueError): core.ui_decide(token,nonce,"approve")
        self.assertFalse(core.worker_once())
        self.adapter.assert_not_called()

    def test_sequential_success_and_report_reopen(self):
        a=self.prepare(); token=a["id"]; nonce=self.approve(a)
        self.assertTrue(core.worker_once())
        s=core.job_status(token)
        self.assertEqual(s["state"],"succeeded")
        self.assertEqual([x["state"] for x in s["details"]["batch"]],["completed","completed"])
        self.assertEqual([x.args[1]["uuid"] for x in self.adapter.call_args_list],[V,U])
        self.assertEqual(s["result"]["exit_code"],0)
        self.assertEqual(s["report"]["auto_report"],True)
        self.assertEqual(core.job_status(token),s)
        self.assertFalse(core.worker_once())
        with self.assertRaises(ValueError): core.ui_decide(token,nonce,"approve")
        self.assertEqual(self.adapter.call_count,2)
        self.start.assert_not_called()

    def test_cup_uncertain_stops_even_with_runtime_success(self):
        a=self.prepare(); self.approve(a)
        self.adapter.side_effect=lambda token,step,**kw: adapter_result(step,cup=False)
        self.assertTrue(core.worker_once())
        s=core.job_status(a["id"])
        self.assertEqual(s["state"],"failed_or_unknown")
        self.assertEqual([x["state"] for x in s["details"]["batch"]],["failed_or_unknown","not_executed"])
        self.adapter.assert_called_once()

    def test_partial_success_then_failure_is_durable(self):
        a=self.prepare(); self.approve(a)
        self.adapter.side_effect=lambda token,step,**kw: adapter_result(step,cup=step["uuid"]==V)
        self.assertTrue(core.worker_once())
        s=core.job_status(a["id"])
        self.assertEqual([x["state"] for x in s["result"]["batch"]],["completed","failed_or_unknown"])
        self.assertEqual(s["state"],"failed_or_unknown")
        self.assertFalse(core.worker_once())
        self.assertEqual(self.adapter.call_count,2)

    def test_stale_full_or_per_step_blocks_before_mutation(self):
        a=self.prepare(); self.approve(a); self.revalidate.side_effect=ValueError("stale")
        self.assertTrue(core.worker_once())
        self.adapter.assert_not_called()
        self.assertEqual([x["state"] for x in core.job_status(a["id"])["details"]["batch"]],["not_executed","not_executed"])
        self.revalidate.side_effect=None
        z=self.prepare(); self.approve(z)
        self.collect.side_effect=ValueError("stale per step")
        self.assertTrue(core.worker_once())
        self.adapter.assert_not_called()
        self.assertEqual([x["state"] for x in core.job_status(z["id"])["details"]["batch"]],["blocked","not_executed"])

    def test_recovery_never_reexecutes_running_batch(self):
        a=self.prepare(); self.approve(a); token=a["id"]
        records=b.initial_progress(self.plan); records[0]["state"]="running"
        with core.transaction() as db:
            db.execute("UPDATE actions SET state='executing' WHERE id=?",(token,))
        core.job_update(token,"batch_running",{"batch":records})
        core.recover_interrupted_jobs()
        s=core.job_status(token)
        self.assertEqual(s["state"],"failed_or_unknown")
        self.assertEqual([x["state"] for x in s["details"]["batch"]],["failed_or_unknown","not_executed"])
        self.assertFalse(core.worker_once()); self.adapter.assert_not_called()

    def test_worker_does_not_overlap_local_execution_lock(self):
        a=self.prepare(); self.approve(a)
        with core.execution_lock():
            self.assertFalse(core.worker_once())
            self.adapter.assert_not_called()
        self.assertTrue(core.worker_once())

    def test_verified_requires_actual_changed_image_and_no_extra_components(self):
        step=self.plan.read()["steps"][0]
        self.assertTrue(b._verified(step,adapter_result(step)))
        self.assertFalse(b._verified(step,adapter_result(step,changed=False)))
        self.assertFalse(b._verified(step,adapter_result(step,extra=True)))
        self.assertFalse(b._verified(step,adapter_result(step,cup=False)))

    def test_final_scope_guard_blocks_adapter_start(self):
        step=self.plan.read()["steps"][0]
        with patch.object(co,"execute_update",wraps=self.real_adapter), patch.object(co,"service",return_value=step["service"]), patch.object(co,"snapshot",return_value=step["before"]), patch.object(core,"job_update"):
            with self.assertRaises(ValueError):
                co.execute_update("test",{**step,"timeout":1200},before_start=lambda: (_ for _ in ()).throw(ValueError("scope changed")))
        self.start.assert_not_called()

    def test_strict_cup_disallows_duplicate_active_rows_and_stale_scan(self):
        data={"last_updated":"fresh","refresh_confirmed":True,"updates":[],
              "monitored_images":[{"host":HOST,"image":TAG,"in_use":True,"status":"up_to_date"}]}
        self.assertTrue(cup_ops.verify_images(data,HOST,[TAG],strict=True)["all_up_to_date"])
        data["monitored_images"]*=2
        self.assertFalse(cup_ops.verify_images(data,HOST,[TAG],strict=True)["all_up_to_date"])
        data["monitored_images"]=data["monitored_images"][:1]; data["refresh_confirmed"]=False
        self.assertFalse(cup_ops.verify_images(data,HOST,[TAG],strict=True)["all_up_to_date"])


if __name__ == "__main__":
    unittest.main()
