import unittest
from native_specialists import read_specialist, read_host_health, read_service_detail, read_migration_evidence

class SpecialistTests(unittest.TestCase):
    def test_scoped_igir(self):
        def source(**kwargs):
            self.assertEqual(kwargs,{'directory':'reports','offset':0,'limit':25})
            return {'collection_status':'ok','has_more':False,'items':[{'kind':'file','path':'reports/test.json','secret':'omit'}]}
        r=read_specialist({'igir_reports':source},'igir_reports')
        self.assertEqual(r['rows'],[{'kind':'file','path':'reports/test.json'}])
    def test_partial_is_not_empty_success(self):
        r=read_specialist({'igir_reports':lambda **kw:{'collection_status':'partial'}},'igir_reports')
        self.assertEqual(r['status'],'unavailable')
    def test_unknown_does_not_invoke_source(self):
        with self.assertRaises(ValueError):read_specialist({'arbitrary':lambda **kw:self.fail()},'arbitrary')
    def test_jobs_project_without_logs(self):
        r=read_specialist({'jobs':lambda **kw:[{'id':'abc','state':'succeeded','logs':'secret'}]},'jobs')
        self.assertNotIn('logs',r['rows'][0])
    def test_error_is_not_exposed(self):
        def fail(**kw):raise RuntimeError('secret')
        r=read_specialist({'performance':fail},'performance')
        self.assertNotIn('secret',str(r))


class HostHealthTests(unittest.TestCase):
    def test_scoped_partial_metrics_no_raw_payload(self):
        def read(host):
            self.assertEqual(host,"fixture")
            return {"host":host,"collection_status":"partial","checks":{
                "cpu":{"status":"ok","usage_pct":12.5,"sample_seconds":0.25,"raw":"secret"},
                "memory":{"status":"unknown","used_pct":99},
                "disk":{"status":"ok","mounts":[{"target":"/","used_pct":35},{"target":"/secret","used_pct":95}]},
            }}
        r=read_host_health(read,{"fixture"},"fixture")
        self.assertEqual(r["status"],"partial")
        self.assertEqual(r["metrics"]["cpu_usage_pct"],12.5)
        self.assertIsNone(r["metrics"]["memory_used_pct"])
        self.assertEqual(r["metrics"]["high_usage_mount_count"],1)
        self.assertNotIn("secret",str(r))
    def test_unknown_host_never_calls_adapter(self):
        with self.assertRaises(ValueError):
            read_host_health(lambda host:self.fail(),{"fixture"},"unknown")
    def test_mismatch_and_error_fail_closed(self):
        self.assertEqual(read_host_health(lambda h:{"host":"other","collection_status":"ok"},{"fixture"},"fixture")["status"],"unavailable")
        def broken(host):raise RuntimeError("secret")
        self.assertNotIn("secret",str(read_host_health(broken,{"fixture"},"fixture")))


class ServiceDetailTests(unittest.TestCase):
    def lookup(self,node,snapshot):
        return {"status":"ok","id":node,"kind":"compose","host":"fixture","uuid":"abc12345"}
    def test_config_omits_values_hashes_and_routes(self):
        def config(host,uuid):
            self.assertEqual((host,uuid),("fixture","abc12345"))
            return {"service_uuid":uuid,"managed_native":True,"approved_env_matches":True,"approved_env_keys":["TZ"],"env_hash":"secret","raw":"secret","applications":{"secret":"secret"}}
        result=read_service_detail(self.lookup,None,config,"fixture-id","a"*64)
        self.assertEqual(result["status"],"ok")
        self.assertEqual(result["rows"][1],{"environment_key":"TZ"})
        self.assertNotIn("secret",str(result))
    def test_configuration_comparison_allowlist(self):
        from native_specialists import CONFIG_FIELDS,project_configuration_comparison
        c={"status":"match","baseline_action_id":"a"*32,"previous_action_id":None,"rollback_verified":False,"fields":dict.fromkeys(CONFIG_FIELDS,"match"),"raw":"private-fixture"}
        r=read_service_detail(self.lookup,None,lambda *a:{"service_uuid":"abc12345","approved_env_keys":[],"configuration_comparison":c},"fixture-id","a"*64)
        self.assertEqual(r["configuration_comparison"]["status"],"match")
        self.assertNotIn("private-fixture",str(r))
        self.assertEqual(project_configuration_comparison({**c,"rollback_verified":True})["status"],"unavailable")
        self.assertEqual(project_configuration_comparison({**c,"status":"changed"})["status"],"unavailable")
        self.assertEqual(project_configuration_comparison({**c,"previous_action_id":"a"*32})["status"],"unavailable")

    def test_stale_snapshot_blocks_any_live_detail(self):
        result=read_service_detail(lambda *a:{"status":"snapshot_stale"},lambda *a,**kw:self.fail(),lambda *a:self.fail(),"fixture-id","a"*64)
        self.assertEqual(result["status"],"snapshot_stale")
    def test_old_identity_allows_exact_live_read_with_warning(self):
        def lookup(node,snapshot):
            return {**self.lookup(node,snapshot),"snapshot_stale":True}
        def config(host,uuid):
            self.assertEqual((host,uuid),("fixture","abc12345"))
            return {"service_uuid":uuid,"approved_env_keys":[]}
        result=read_service_detail(lookup,None,config,"fixture-id","a"*64)
        self.assertEqual(result["status"],"ok")
        self.assertTrue(result["snapshot_stale"])

    def test_app_deployment_matches_exact_uuid(self):
        def lookup(node,snapshot):
            return {**self.lookup(node,snapshot),"kind":"git"}
        def deployments(uuid,**kw):
            self.assertEqual(kw,{"limit":5,"offset":0})
            return {"application_uuid":uuid,"offset":kw["offset"],"has_more":False,"items":[{"commit":"a"*40,"deployment_state":"succeeded","output":"secret"}]}
        result=read_service_detail(lookup,deployments,None,"fixture-id","a"*64)
        self.assertEqual(result["rows"][0]["deployment_state"],"succeeded")
        self.assertNotIn("secret",str(result))

    def test_deployment_page_exact_offset_and_live_coverage(self):
        def lookup(node,snapshot):
            return {**self.lookup(node,snapshot),"kind":"git"}
        calls=[]
        def deployments(uuid,**kw):
            calls.append((uuid,kw))
            return {"application_uuid":uuid,"offset":kw["offset"],"has_more":False,
                    "items":[{"deployment_uuid":"last-fixture","deployment_state":"failed","output":"private"}]}
        r=read_service_detail(lookup,deployments,None,"fixture-id","a"*64,10)
        self.assertEqual(calls,[("abc12345",{"limit":5,"offset":10})])
        self.assertEqual(r["deployment_offset"],10)
        self.assertEqual(r["coverage"],"live_deployment_page_not_immutable_history")
        self.assertNotIn("private",str(r))
        for raw in ({"application_uuid":"other","offset":10,"has_more":False,"items":[]},
                    {"application_uuid":"abc12345","offset":5,"has_more":False,"items":[]},
                    {"application_uuid":"abc12345","offset":10,"has_more":True,"items":[]}):
            self.assertEqual(read_service_detail(lookup,lambda *a,**kw:raw,None,"fixture-id","a"*64,10)["status"],"unavailable")
        self.assertEqual(read_service_detail(self.lookup,None,lambda *a:self.fail(),"fixture-id","a"*64,5)["status"],"unsupported")
        for offset in (-5,1,True,2**53):
            with self.assertRaises(ValueError):read_service_detail(lambda *a:self.fail(),None,None,"fixture-id","a"*64,offset)


class RomCapacityProjectionTests(unittest.TestCase):
    def test_fixed_source_only(self):
        def source():
            return {"collection_status":"ok","scope":"rom_share_filesystem",
                    "metrics":{"total_bytes":1024,"used_bytes":256,"available_bytes":512,"used_pct":34,"device":"secret"}}
        r=read_specialist({"igir_storage":source},"igir_storage")
        self.assertEqual(r["status"],"ok")
        self.assertEqual(r["rows"],[{"scope":"rom_share_filesystem","total_bytes":1024,"used_bytes":256,"available_bytes":512,"used_pct":34}])
        self.assertFalse(r["has_more"])
        self.assertNotIn("secret",str(r))
    def test_no_second_page_or_invalid_measurement(self):
        r=read_specialist({"igir_storage":lambda:self.fail()},"igir_storage",25)
        self.assertEqual(r["status"],"unavailable")
        for value in (True,-1,None,1025):
            r=read_specialist({"igir_storage":lambda:{"collection_status":"ok","scope":"rom_share_filesystem","metrics":{"total_bytes":1024,"used_bytes":value,"available_bytes":512,"used_pct":50}}},"igir_storage")
            self.assertEqual(r["status"],"unavailable")


class MigrationEvidenceTests(unittest.TestCase):
    SNAP="a"*64
    NODE="host:fixture"
    def page(self,rows,**kw):
        return {"node_id":self.NODE,"snapshot_id":self.SNAP,"stale":False,"collection_status":"partial",
                "offset":0,"total":len(rows),"has_more":False,"items":rows,**kw}
    def test_exact_snapshot_and_no_readiness_claims(self):
        def dependencies(node_id,**kw):
            self.assertEqual((node_id,kw),(self.NODE,{"direction":"depends_on","offset":0,"limit":25}))
            return self.page([{"from":self.NODE,"to":"storage:fixture","kind":"mount","confidence":"observed","source":"fixture"}],direction="depends_on")
        def impact(node_id,**kw):
            return self.page([{"id":"container:fixture","name":"fixture","evidence":[{"from":"container:fixture","to":self.NODE,"kind":"placement","confidence":"declared","secret":"omit"}]}])
        r=read_migration_evidence(dependencies,impact,self.NODE,self.SNAP)
        self.assertEqual(r["status"],"ok")
        self.assertEqual(r["dependency_count"],1)
        self.assertEqual(r["potential_impact_count"],1)
        self.assertEqual(r["collection_status"],"partial")
        self.assertIsNone(r["backup_verified"])
        self.assertIsNone(r["rollback_verified"])
        self.assertNotIn("secret",str(r))
    def test_independent_dependency_and_impact_pages(self):
        def dependencies(node_id,**kw):
            self.assertEqual(kw["offset"],25)
            return self.page([{"from":self.NODE,"to":"storage:last"}],direction="depends_on",offset=25,total=26)
        def impact(node_id,**kw):
            self.assertEqual(kw["offset"],0)
            rows=[{"id":str(n),"evidence":[{"from":str(n),"to":self.NODE}]} for n in range(25)]
            return self.page(rows,total=52,has_more=True)
        r=read_migration_evidence(dependencies,impact,self.NODE,self.SNAP,25,0)
        self.assertEqual(r["status"],"ok")
        self.assertEqual((r["dependency_offset"],r["impact_offset"]),(25,0))
        self.assertFalse(r["dependency_has_more"])
        self.assertTrue(r["impact_has_more"])
        self.assertEqual(len(r["rows"]),26)
        with self.assertRaises(ValueError):
            read_migration_evidence(lambda *a:self.fail(),impact,self.NODE,self.SNAP,1,0)

    def test_changed_or_stale_snapshot_stops_second_read(self):
        for changed in ({"snapshot_id":"b"*64},{"stale":True}):
            def dependencies(*args,**kw):
                return self.page([],direction="depends_on",**changed)
            r=read_migration_evidence(dependencies,lambda *a,**kw:self.fail(),self.NODE,self.SNAP)
            self.assertIn(r["status"],("snapshot_changed","snapshot_stale"))
    def test_disconnected_impact_path_is_not_evidence(self):
        r=read_migration_evidence(lambda *a,**kw:self.page([],direction="depends_on"),
            lambda *a,**kw:self.page([{"id":"wrong","evidence":[{"from":"other","to":self.NODE}]}]),self.NODE,self.SNAP)
        self.assertEqual(r["status"],"unavailable")


class PerformanceWindowTests(unittest.TestCase):
    def test_existing_window_metadata_covers_all_groups_not_current_page(self):
        groups=[{'layer':'tool','operation':'fixture','samples':1,'p50_ms':1,'p95_ms':2,'max_ms':3,'secret':'omit'} for _ in range(26)]
        raw={'collection_status':'ok','samples':26,'capacity':2048,'oldest_timestamp':100,'latest_timestamp':200,'dropped_this_process':0,'groups':groups,'secret':'omit'}
        def source(**kw):
            self.assertEqual(kw,{'limit':500})
            return raw
        first=read_specialist({'performance':source},'performance')
        last=read_specialist({'performance':source},'performance',25)
        self.assertEqual((len(first['rows']),len(last['rows'])),(25,1))
        self.assertEqual(first['sample_window'],last['sample_window'])
        self.assertEqual(first['sample_window'],{'samples':26,'capacity':2048,'oldest_timestamp':100,'latest_timestamp':200,'dropped_this_process':0})
        self.assertNotIn('secret',str(first))
        for change in ({'samples':25},{'oldest_timestamp':201},{'capacity':0},{'latest_timestamp':True}):
            r=read_specialist({'performance':lambda **kw:{**raw,**change}},'performance')
            self.assertIsNone(r['sample_window'])
            self.assertEqual(len(r['rows']),25)


    def test_outcome_projection_from_real_local_sample_store(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        import core
        import performance_ops as p
        with tempfile.TemporaryDirectory() as d, patch.object(core, "DATA", Path(d)), patch.object(p, "_dropped", 0):
            for i, outcome in enumerate(("returned", "timeout", "raised", "succeeded", "unknown"), 1):
                p.record("tool", "fixture", outcome, i / 1000)
            r=read_specialist({"performance":p.summary}, "performance")
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["rows"][0]["outcomes"], {"returned":1,"timeout":1,"raised":1,"succeeded":1,"unknown":1})
        self.assertEqual(r["sample_window"]["samples"], 5)
        self.assertEqual(r["rows"][0]["p95_ms"], 5)

    def test_invalid_outcomes_are_unknown_not_zero_or_success(self):
        from native_specialists import timing_outcomes
        row={"samples":3,"outcomes":{"returned":2,"timeout":1}}
        self.assertEqual(timing_outcomes(row),row["outcomes"])
        for invalid in (None, {}, {"returned":2}, {"returned":3,"private":0},
                        {"returned":True,"timeout":2}, {"returned":4,"timeout":-1}, {"returned":3.0}):
            self.assertIsNone(timing_outcomes({**row,"outcomes":invalid}))
        self.assertIsNone(timing_outcomes({**row,"samples":True}))
