import unittest
from native_service_manager import read_batch_candidates, read_service_runtime, project_routes, read_service_endpoint, job_evidence, job_postflight, read_job_output


class ServiceManagerTests(unittest.TestCase):
    def discover(self):
        return {"cup_last_updated": "2026-12-14T10:00:00Z", "max_stacks": 8,
                "excluded": [{"host": None, "uuid": "excluded1", "reason": "Not eligible",
                              "raw": "private"}],
                "candidates": [{"host": "fixture", "uuid": "abc12345", "name": "App",
                                "images": [{"image": "example:latest", "status": "update_available",
                                            "type": "digest", "remote_digest": "sha256:" + "a"*64,
                                            "private": "omit"}],
                                "components": [{"name": "db", "state": "running", "env": "private"}],
                                "databases": ["db"], "raw": "private"}]}

    def test_existing_discovery_once_and_projected(self):
        calls = []
        def discover():
            calls.append(1)
            return self.discover()
        result = read_batch_candidates(discover)
        self.assertEqual(calls, [1])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["candidates"][0]["uuid"], "abc12345")
        self.assertEqual(result["candidates"][0]["databases"], ["db"])
        self.assertEqual(result["max_stacks"], 8)
        self.assertNotIn("private", str(result))

    def test_duplicate_and_failure_not_successful_empty_results(self):
        raw = self.discover()
        raw["candidates"] *= 2
        self.assertEqual(read_batch_candidates(lambda: raw)["status"], "unavailable")
        def broken():
            raise RuntimeError("private")
        result = read_batch_candidates(broken)
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("private", str(result))

    def test_empty_eligible_candidates_are_valid(self):
        raw = self.discover()
        raw["candidates"] = []
        self.assertEqual(read_batch_candidates(lambda: raw)["status"], "ok")

    def runtime(self, lookup, service, snapshot):
        return read_service_runtime(lookup, service, snapshot, {"fixture": "server1"},
                                    "node", "a"*64)

    def target(self, *args):
        return {"status": "ok", "id": "node", "kind": "compose", "host": "fixture",
                "uuid": "abc12345", "snapshot_stale": True}

    def test_live_placement_and_runtime_even_for_stale_inventory(self):
        def service(uuid):
            self.assertEqual(uuid, "abc12345")
            return {"uuid": uuid, "server_uuid": "server1", "raw": "private"}
        def snapshot(host, uuid):
            self.assertEqual((host, uuid), ("fixture", "abc12345"))
            return [{"id": "container1", "name": "app", "state": "running",
                     "health": "unhealthy", "tag": "app:latest", "image_id": "sha256:test",
                     "env": "private"}]
        result = self.runtime(self.target, service, snapshot)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["snapshot_stale"])
        self.assertEqual(result["rows"][0]["health"], "unhealthy")
        self.assertEqual(result["coverage"], "container_runtime_only")
        self.assertNotIn("private", str(result))

    def test_runtime_adds_cached_cup_evidence_per_container(self):
        service = lambda uuid: {"uuid": uuid, "server_uuid": "server1"}
        rows = [{"id": "c1", "name": "app", "state": "running", "health": "healthy", "tag": "app:latest", "image_id": "sha256:a"},
                {"id": "c2", "name": "db", "state": "running", "health": "healthy", "tag": "db:16", "image_id": "sha256:b"},
                {"id": "c3", "name": "side", "state": "running", "health": "healthy", "tag": "side:1", "image_id": "sha256:c"}]
        digest = "sha256:" + "f" * 64
        scan = {"last_updated": "2026-12-17T05:01:15Z", "scan_mode": "cached_read",
                "monitored_images": [{"image": "app:latest", "host": "fixture", "in_use": True, "status": "update_available"},
                                     {"image": "db:16", "host": "fixture", "in_use": True, "status": "up_to_date"},
                                     {"image": "side:1", "host": "elsewhere", "in_use": True, "status": "up_to_date"}],
                "updates": [{"image": "app:latest", "host": "fixture", "in_use": True, "type": "digest", "remote_digest": digest}]}
        result = read_service_runtime(self.target, service, lambda *a: rows, {"fixture": "server1"}, "node", "a"*64,
                                      cup_read=lambda: scan)
        self.assertEqual(result["cup"], {"status": "ok", "last_updated": "2026-12-17T05:01:15Z",
                                         "scan_mode": "cached_read", "mutation_authority": False})
        self.assertEqual(result["coverage"], "container_runtime_and_cached_cup")
        self.assertEqual([r["cup_status"] for r in result["rows"]], ["update_available", "up_to_date", "not_monitored"])
        self.assertEqual((result["rows"][0]["cup_update_type"], result["rows"][0]["cup_remote_digest"]), ("digest", digest))
        def broken():
            raise RuntimeError("private")
        result = read_service_runtime(self.target, service, lambda *a: rows, {"fixture": "server1"}, "node", "a"*64,
                                      cup_read=broken)
        self.assertEqual((result["status"], result["cup"]["status"]), ("ok", "unavailable"))
        self.assertNotIn("private", str(result))

    def test_changed_placement_never_reads_wrong_host(self):
        result = self.runtime(self.target, lambda uuid: {"uuid": uuid, "server_uuid": "other"},
                              lambda *a: self.fail())
        self.assertEqual(result["status"], "snapshot_changed")

    def test_changed_snapshot_never_reads_remote(self):
        result = self.runtime(lambda *a: {"status": "snapshot_changed"},
                              lambda *a: self.fail(), lambda *a: self.fail())
        self.assertEqual(result["status"], "snapshot_changed")


class ServiceRouteTests(unittest.TestCase):
    def lookup(self,*args):
        return {"status":"ok","id":"node","kind":"compose","host":"fixture","uuid":"abc12345","snapshot_stale":True}

    def config(self,host,uuid):
        self.assertEqual((host,uuid),("fixture","abc12345"))
        return {"service_uuid":uuid,"applications":{"app":{"uuid":"app12345","domains":["https://app.example.test:8080"],"raw":"secret"}},"env_hash":"secret"}

    def read(self,probe,domain="https://app.example.test:8080",component="app",lookup=None):
        return read_service_endpoint(lookup or self.lookup,self.config,probe,"node","a"*64,component,domain,"/health")

    def test_routes_project_only_canonical_fields(self):
        rows=project_routes(self.config("fixture","abc12345"))
        self.assertEqual(rows,[{"component":"app","application_uuid":"app12345","domains":["https://app.example.test:8080"]}])
        for bad in ["https://user:pass@app.example.test","https://app.example.test/a","https://app.example.test:0","http://app.example.test"]:
            raw=self.config("fixture","abc12345")
            raw["applications"]["app"]["domains"]=[bad]
            self.assertIsNone(project_routes(raw))

    def test_probe_uses_existing_guard_on_external_443_not_internal_port(self):
        def probe(*args):
            self.assertEqual(args,("fixture","app.example.test",443,"https","/health"))
            return {"host":"fixture","target":"app.example.test","status":"ok","health":"auth_required","http_status":401,"raw":"secret","tls_version":"TLSv1.3"}
        result=self.read(probe)
        self.assertEqual(result["status"],"ok")
        self.assertEqual(result["rows"][0]["http_status"],401)
        self.assertEqual(result["coverage"],"https_head_only")
        self.assertNotIn("secret",str(result))

    def test_unknown_route_component_or_snapshot_never_probed(self):
        never=lambda *a:self.fail("Unexpected probe")
        self.assertEqual(self.read(never,domain="https://other.example.test")["status"],"snapshot_changed")
        self.assertEqual(self.read(never,component="other")["status"],"snapshot_changed")
        self.assertEqual(self.read(never,lookup=lambda *a:{"status":"snapshot_changed"})["status"],"snapshot_changed")

    def test_existing_policy_refusal_and_wrong_identity(self):
        def refused(*a):
            raise ValueError("private policy")
        result=self.read(refused)
        self.assertEqual(result["reason"],"existing_probe_policy")
        self.assertNotIn("private policy",str(result))
        self.assertEqual(self.read(lambda *a:{"host":"other","target":"app.example.test","status":"ok"})["status"],"unavailable")


class JobEvidenceTests(unittest.TestCase):
    ID="x"*32
    def configure(self,action_id):
        return {"id":action_id,"host":"fixture","action":"coolify_provision","state":"succeeded","stage":"completed",
                "result":{"outcome":"configured_verified","exit_code":0,"verification":{"operation":"configure","service_uuid":"abc12345",
                          "target":{"host":"fixture"},"saved":{"env_hash":"secret"}}},"logs":"secret"}

    def test_exact_saved_config_can_request_original_apply_not_execute(self):
        r=job_evidence(self.configure,self.ID)
        self.assertTrue(r["can_request_configuration_apply"])
        self.assertEqual(r["targets"],[{"host":"fixture","service_uuid":"abc12345"}])
        self.assertNotIn("secret",str(r))
        self.assertEqual(r["coverage"],"stored_job_evidence_not_current_runtime")
        self.assertEqual(job_evidence(lambda i:{**self.configure(i),"id":"z"*32},self.ID)["status"],"unavailable")

    def test_current_runtime_exact_job_target_and_no_data_claim(self):
        current=[{"name":"app","id":"one","image_id":"image","state":"running","health":"none","env":"secret"}]
        calls=[]
        def update(i):
            calls.append(i)
            return {"id":i,"host":"fixture","action":"coolify_update","state":"succeeded",
                    "result":{"outcome":"verified_runtime","exit_code":0,"verification":{"target":"fixture","service_uuid":"abc12345","after":current}}}
        def service(uuid):return {"uuid":uuid,"server_uuid":"server"}
        def snapshot(host,uuid):
            self.assertEqual((host,uuid),("fixture","abc12345"))
            return current
        r=job_postflight(update,service,snapshot,{"fixture":"server"},self.ID,"fixture","abc12345")
        self.assertTrue(r["matches_recorded_runtime"])
        self.assertEqual(calls,[self.ID])
        self.assertIsNone(r["application_verified"])
        self.assertIsNone(r["data_verified"])
        self.assertNotIn("secret",str(r))
        self.assertEqual(job_postflight(update,lambda *a:self.fail(),snapshot,{"fixture":"server"},self.ID,"fixture","other123")["status"],"unavailable")
        self.assertEqual(job_postflight(update,lambda u:{"uuid":u,"server_uuid":"other"},lambda *a:self.fail(),{"fixture":"server"},self.ID,"fixture","abc12345")["status"],"placement_changed")

    def test_batch_and_transfer_evidence_remain_distinct(self):
        batch={"id":self.ID,"host":"fixture","action":"coolify_batch_update","state":"failed_or_unknown",
               "result":{"batch":[{"host":"fixture","uuid":"abc12345","state":"completed","runtime_verified":True,"cup_confirmed":True},
                                  {"host":"fixture","uuid":"def12345","state":"not_executed"}]}}
        r=job_evidence(lambda i:batch,self.ID)
        self.assertEqual(len(r["targets"]),2)
        self.assertEqual(r["rows"][2]["state"],"not_executed")
        self.assertFalse(r["can_request_configuration_apply"])
        transfer={"id":self.ID,"host":"fixture","action":"file_page","state":"succeeded",
                  "result":{"transfer_evidence":{"schema":1,"client_receipt":"unverified","served":[{"index":0,"bytes":3,"sha256":"a"*64}],"all_server_writes":True}}}
        r=job_evidence(lambda i:transfer,self.ID)
        self.assertEqual(r["rows"][1]["client_receipt"],"unverified")
        self.assertEqual(r["rows"][2]["bytes"],3)


class ExportEvidenceTests(unittest.TestCase):
    def test_existing_binary_export_only_when_unexpired_and_succeeded(self):
        from unittest.mock import patch
        action_id="x"*32
        job={"id":action_id,"host":"qnap","action":"file_download","state":"succeeded",
             "result":{"name":"report.csv","size":12,"sha256":"a"*64,"resource_expires":100}}
        with patch("native_service_manager.time.time",return_value=99):
            r=job_evidence(lambda i:job,action_id)
            self.assertTrue(r["can_request_download_result"])
            self.assertEqual(r["rows"][1]["client_receipt"],"unverified")
        with patch("native_service_manager.time.time",return_value=100):
            self.assertFalse(job_evidence(lambda i:job,action_id)["can_request_download_result"])
        self.assertFalse(job_evidence(lambda i:{**job,"state":"pending"},action_id)["can_request_download_result"])


class StoredOutputWidgetTests(unittest.TestCase):
    def test_exact_capture_pages_and_wrong_job(self):
        import tempfile
        import output_store
        from pathlib import Path
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d, patch.dict("os.environ",{"HOMELAB_OUTPUT_MIN_FREE_BYTES":"0"}):
            job="j"*32
            cap=output_store.Capture(Path(d),job,values=["secret-value"])
            cap.feed(("é"*20000+" secret-value\n").encode(),final=True)
            cap.finish()
            source=lambda j,r,o:output_store.page(Path(d),j,r,o)
            a=read_job_output(source,job,cap.id,0)
            self.assertEqual(a["status"],"ok")
            self.assertEqual(a["bytes"],16384)
            b=read_job_output(source,job,cap.id,a["next_offset"])
            c=read_job_output(source,job,cap.id,b["next_offset"])
            self.assertIsNone(c["next_offset"])
            self.assertNotIn("secret-value",a["text"]+b["text"]+c["text"])
            self.assertEqual(read_job_output(source,"x"*32,cap.id,0)["status"],"unavailable")
            self.assertEqual(read_job_output(source,job,cap.id,1)["status"],"unavailable")
            self.assertEqual(read_job_output(lambda j,r,o:source(j,r,o)[:2]+({"sha256":"bad"},),job,cap.id,0)["status"],"unavailable")
        with self.assertRaises(ValueError): read_job_output(lambda *a:self.fail(),job,cap.id,-1)
