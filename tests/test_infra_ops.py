import json
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import core
import infra_ops as i

H="paas-2"
O="paas-1"
L="node-a"
U="stack12345"

def obs(items=None,active=None,declared=None,addresses=None,status="ok",errors=None,routers=None):
    return {"docker":{"source":"docker.inspect","status":"ok","items":items or []},
            "mounts":{"source":"linux.mountinfo+fstab","status":status,"active":active or [],"declared":declared or [],
                      "hostname":None,"addresses":addresses or [],"errors":errors or []},
            "proxy":{"source":"traefik.projected_config","status":"ok","items":routers or []}}

def c(letter,name,project=None,component=None,swarm=None,mounts=None,image="example/app:latest",state="running"):
    return {"id":letter*64,"name":name,"image":image,"image_id":"sha256:"+"f"*64,"state":state,"health":None,
            "project":project,"component":component,"swarm_id":swarm,"swarm_name":"swarm-app" if swarm else None,
            "mount_count":len(mounts or []),"_mounts":mounts or []}

def service(host=O,uuid=U,kind="compose",name="Example"):
    return {"id":"coolify:"+kind+":"+uuid,"uuid":uuid,"host":host,"kind":kind,"name":name}

def scan(items=None,updates=None,status="ok"):
    from datetime import datetime,timezone
    return {"source":"cup.refresh","status":status,"items":items or [],"updates":updates or [],
            "last_updated":datetime.now(timezone.utc).isoformat(),"scan_mode":"fresh_scan","refresh_confirmed":True}

def snapshot(observations,services=None,apps=None,cup=None):
    return i.build_snapshot(observations,{"source":"coolify.services","status":"ok","items":services or []},
                            {"source":"coolify.applications","status":"ok","items":apps or []},cup or scan(),int(time.time()))

class InventoryTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        p=patch.object(core,"DATA",Path(t.name));p.start();self.addCleanup(p.stop)

    def store(self,s):
        with core.transaction() as db:
            i.table(db)
            db.execute("INSERT OR REPLACE INTO infra_snapshot VALUES (1,?)",(json.dumps(s),))

    def test_stored_inventory_page_beyond_old_offset_ceiling(self):
        s=snapshot({O:obs()})
        s["topology"]={"status":"ok","nodes":[{"id":str(n)} for n in range(10051)],"edges":[],"warnings":[]}
        self.store(s)
        r=i.page("topology_nodes",offset=10025,limit=25)
        self.assertEqual(r["total"],10051)
        self.assertEqual(r["items"][0]["id"],"10025")
        self.assertTrue(r["has_more"])
        with self.assertRaises(ValueError): i.page("topology_nodes",offset=2**53)

    def test_topology_overlay_optional_and_separate(self):
        s=snapshot({O:obs([c('a','app')])})
        self.store(s)
        self.assertEqual(i.page('topology_nodes')['collection_status'],'not_collected')
        s['topology']={'status':'not_configured','nodes':[],'edges':[],'warnings':[]}
        self.store(s)
        self.assertEqual(i.page('topology_nodes')['collection_status'],'not_configured')
        s['topology']={'status':'partial','nodes':[{'id':'pve:1:100','host':O},{'id':'pve:1:200','host':H}],
                       'edges':[{'from':'host:'+O,'to':'pve:1:100','host':O,'kind':'guest_identity_candidate'}],
                       'warnings':[]}
        self.store(s)
        self.assertEqual(i.page('topology_nodes',O)['total'],1)
        self.assertEqual(i.page('topology_edges',O)['total'],1)
        self.assertEqual(i.summary(s)['topology']['status'],'partial')
        self.assertNotIn('guest_identity_candidate',{e['kind'] for e in i.dependencies('host:'+O)['items']})
        self.assertEqual(i.page('topology_nodes',offset=1,limit=1)['total'],2)

    def test_widget_topology_views_use_stored_source_coverage(self):
        s=snapshot({O:obs()})
        s["topology"]={"status":"partial","proxmox_status":"ok","arcane_status":"not_configured",
                       "nodes":[{"id":"pve:1:100","kind":"pve_guest","name":"fixture"},
                                {"id":"arcane:1","kind":"arcane_agent","name":"fixture"}],
                       "edges":[],"warnings":[]}
        self.store(s)
        with patch.object(i,"collect",side_effect=AssertionError("must not refresh")):
            p=i.page("topology_proxmox")
            a=i.page("topology_arcane")
        self.assertEqual(p["collection_status"],"partial")
        self.assertEqual(p["total"],1)
        self.assertEqual(p["items"][0]["kind"],"pve_guest")
        self.assertEqual(a["collection_status"],"not_configured")
        self.assertEqual(a["items"][0]["kind"],"arcane_agent")
        self.assertEqual(p["snapshot_id"],a["snapshot_id"])

    def test_exact_project_and_host_never_image_or_name(self):
        s=snapshot({O:obs([c("a","app",U,"app"),c("b","Example"),c("c","swarm",U,"app","swarm-id")]),
                    H:obs([c("d","app",U,"app")])},[service()])
        by={x["container_id"][0]:x for x in s["containers"]}
        self.assertEqual(by["a"]["management"],"coolify_compose")
        self.assertEqual(by["b"]["management"],"standalone_observed")
        self.assertEqual(by["c"]["management"],"swarm_task")
        self.assertEqual(by["d"]["management"],"compose_unresolved")
        self.assertEqual(sum(e["kind"]=="compose_member" for e in s["edges"]),1)
        self.store(s)
        self.assertEqual(i.find_service("Example")["status"],"ambiguous")
        self.assertEqual(i.find_service("app",H)["status"],"exact_unique")
        self.assertEqual(i.find_service("Exam")["status"],"candidates")

    def test_server_uuid_not_display_name(self):
        with patch.object(i.coolify_ops,"list_services",return_value=[
            {"uuid":U,"name":"Example","server":"paas-2","server_uuid":i.COOLIFY_SERVERS[H],"status":"running:healthy"},
            {"uuid":"stack12346","name":"Unknown","server":O,"server_uuid":"not-pinned","status":"running"}]):
            s=i.control_inventory("compose")
        self.assertEqual(s["status"],"partial")
        self.assertEqual([x["host"] for x in s["items"]],[H,None])

    def test_control_inventory_over_old_service_and_application_cap(self):
        rows=[{"uuid":f"service-{n:04}","name":f"Example {n}","server":H,"server_uuid":i.COOLIFY_SERVERS[H],"status":"running"} for n in range(501)]
        with patch.object(i.coolify_ops,"list_services",return_value=rows),patch.object(i.coolify_deployments,"list_application_inventory",return_value=rows) as apps:
            self.assertEqual(len(i.control_inventory("compose")["items"]),501)
            self.assertEqual(len(i.control_inventory("git")["items"]),501)
            apps.assert_called_once_with()

    def test_host_local_compose_projects_without_management_authority(self):
        a=c("a","arcane-web","arcane","web")
        b=c("b","arcane-db","arcane","db",state="exited")
        d=c("d","arcane-web","arcane","web")
        e=c("e","incomplete","arcane")
        s=snapshot({O:obs([a,b,e]),H:obs([d])})
        projects={x["host"]:x for x in s["services"]}
        self.assertEqual(set(projects),{O,H})
        self.assertEqual(projects[O]["kind"],"compose_project")
        self.assertIsNone(projects[O]["uuid"])
        self.assertEqual(projects[O]["management"],"unresolved")
        self.assertEqual(projects[O]["runtime_observations"]["containers"],2)
        self.assertEqual(projects[O]["runtime_observations"]["running"],1)
        rows={x["container_id"][0]:x for x in s["containers"]}
        self.assertEqual(rows["a"]["service_id"],rows["b"]["service_id"])
        self.assertNotEqual(rows["a"]["service_id"],rows["d"]["service_id"])
        self.assertIsNone(rows["e"]["service_id"])
        self.assertEqual(rows["a"]["update_adapter_hint"],"unknown_or_unsupported")
        self.assertEqual(rows["a"]["management"],"compose_unresolved")
        self.store(s)
        self.assertEqual(i.find_service("arcane")["status"],"ambiguous")
        self.assertEqual(i.find_service("arcane",O)["status"],"exact_unique")
        self.assertEqual(i.page("services",O)["total"],1)
        self.assertEqual(i.dependencies(projects[O]["id"],"dependents")["total"],2)
        self.assertEqual(i.summary(s)["service_kind_counts"],{"compose_project":2})

    def test_local_compose_group_with_partial_control_plane(self):
        s=i.build_snapshot({O:obs([c("a","app","arcane","app")])},
                           {"source":"coolify.services","status":"unknown"},
                           {"source":"coolify.applications","status":"partial","items":[]},
                           scan(),int(time.time()))
        self.assertEqual(s["services"][0]["management"],"unresolved")
        self.assertEqual(s["containers"][0]["update_adapter_hint"],"unknown_or_unsupported")
        self.assertEqual(i.summary(s)["status"],"partial")

    def test_conflicting_control_plane_identity(self):
        s=snapshot({O:obs([c("a","app",U,"app")])},[service()], [service(kind="git")])
        self.assertEqual(s["containers"][0]["management"],"ambiguous")
        self.assertFalse(any(e["kind"]=="compose_member" for e in s["edges"]))

    def test_nfs_lexical_dependency_and_nested_mount_mask(self):
        s=snapshot({O:obs(addresses=["192.168.40.31"]),L:obs([
            c("a","media",mounts=[["/mnt/media/library","/library","bind"]]),
            c("b","other",mounts=[["/mnt/media2","/other","bind"]]),
            c("c","masked",mounts=[["/mnt/media/local/file","/local","bind"]])],
            active=[["/mnt/media","nfs4","192.168.40.31"],["/mnt/media/local","ext4",None]],
            declared=[["/mnt/media","nfs4","192.168.40.31"]])})
        self.assertEqual(s["mounts"][0]["mapped_host"],O)
        self.assertEqual(s["mounts"][0]["state"],"mounted")
        edges=[e for e in s["edges"] if e["kind"]=="mount_path_dependency"]
        self.assertEqual(len(edges),1)
        self.assertEqual(edges[0]["confidence"],"lexical_candidate")
        self.assertNotIn("/mnt/media/library",json.dumps(s))
        self.store(s)
        impact=i.impact("host:"+O)
        self.assertIn("container:"+L+":"+"a"*64,[r["id"] for r in impact["items"]])

    def test_nfs_unavailable_and_conflicting_sources_never_confirm(self):
        s=snapshot({O:obs(addresses=["192.168.40.31"]),L:obs(
            declared=[["/mnt/media","nfs4","192.168.40.31"]],status="partial",errors=["mountinfo_unavailable"])})
        self.assertEqual(s["mounts"][0]["state"],"unknown")
        s=snapshot({O:obs(addresses=["192.168.40.31"]),L:obs(
            active=[["/mnt/media","nfs4","192.168.40.32"]],declared=[["/mnt/media","nfs4","192.168.40.31"]])})
        self.assertIsNone(s["mounts"][0]["mapped_host"])

    def test_cup_exact_host_image_shared_and_failure(self):
        image="example/app:latest"
        row={"host":O,"image":image,"status":"update_available","in_use":True}
        s=snapshot({O:obs([c("a","one"),c("b","two")]),H:obs([c("c","three")])},
                   cup=scan([row],[dict(row,type="digest")]))
        self.assertEqual([x["cup"]["status"] for x in s["containers"]],["update_available","update_available","not_monitored"])
        self.assertEqual(s["containers"][0]["cup"]["shared_tag_count"],2)
        self.assertEqual(s["containers"][0]["cup"]["type"],"digest")
        s=snapshot({O:obs([c("a","one")])},cup=scan(status="unknown"))
        self.assertEqual(s["containers"][0]["cup"]["status"],"unknown")
        s=snapshot({O:obs([c("a","one")])},cup=scan([row,row]))
        self.assertEqual(s["containers"][0]["cup"]["status"],"ambiguous")

    def test_proxy_source_gap_categories_are_bounded_and_persisted(self):
        with patch.object(i.diagnostics_extended,"traefik_config",return_value={
                "status":"partial","routers":[],"docker_provider_read":True,
                "coolify_file_directory_read":False,"limited":True,
                "warnings":["coolify_dynamic_directory_unavailable","untrusted raw detail",{}]}):
            projected=i.proxy_inventory(O)
        self.assertEqual(projected["errors"],["coolify_dynamic_directory_unavailable","proxy_projection_limit"])
        self.assertTrue(projected["limited"])
        o=obs()
        o["proxy"]=projected
        s=snapshot({O:o})
        meta=s["sources"]["hosts"][O]["proxy"]
        self.assertEqual(meta["errors"],projected["errors"])
        self.assertTrue(meta["limited"])
        self.assertEqual(i.summary(s)["status"],"partial")
        self.assertNotIn("untrusted raw detail",json.dumps(s))

    def test_owner_roles_and_proxy_applicability(self):
        base={"status":"partial","routers":[],"docker_provider_read":True,
              "coolify_file_directory_read":False,"limited":False,
              "warnings":["coolify_dynamic_directory_missing"]}
        with patch.object(i.diagnostics_extended,"traefik_config",return_value=base):
            self.assertEqual(i.proxy_inventory(L)["status"],"ok")
            self.assertEqual(i.proxy_inventory(L)["coolify_file_status"],"not_applicable")
            self.assertEqual(i.proxy_inventory(O)["status"],"partial")
        with patch.object(i.diagnostics_extended,"traefik_config",return_value=dict(base,warnings=["coolify_dynamic_directory_unavailable"])):
            self.assertEqual(i.proxy_inventory(L)["status"],"partial")
        with patch.object(i.diagnostics_extended,"traefik_config",return_value=dict(base,limited=True)):
            self.assertEqual(i.proxy_inventory(L)["status"],"partial")
        with patch.object(i.diagnostics_extended,"traefik_config",return_value=dict(base,warnings=base["warnings"]+["unrecognized"])):
            self.assertEqual(i.proxy_inventory(L)["status"],"partial")
        with patch.object(i.diagnostics_extended,"traefik_config",return_value=dict(base,docker_provider_read=False)):
            self.assertEqual(i.proxy_inventory(L)["status"],"partial")
        s=snapshot({L:obs(declared=[["/data","nfs4","192.168.40.200"]])})
        self.assertEqual(s["hosts"][0]["role"],"arcane_docker_vm")
        self.assertEqual(s["nfs_sources"][0]["declared_device"],"Fixture NAS")
        self.assertEqual(s["nfs_sources"][0]["identity"],"source_reference_only")
        self.assertIsNone(s["nfs_sources"][0]["mapped_host"])

    def test_git_commit_tag_even_with_digest_is_candidate_not_proof(self):
        row=c("a","app",U,"app",image=U+"_app:"+"a"*40)
        o=obs([row]);o["images"]={"status":"ok","items":[{"image_id":row["image_id"],"repo_digest_count":1}]}
        s=snapshot({O:o},apps=[dict(service(kind="git"),build_pack="dockercompose")])
        self.assertEqual(s["containers"][0]["repo_digest_count"],1)
        self.assertEqual(s["containers"][0]["image_origin"],"possible_local_build")
        self.assertEqual(s["containers"][0]["build_evidence"],["exact_coolify_project_commit_tag"])
        row["image"]="other_app:"+"a"*40
        s=snapshot({O:o},apps=[dict(service(kind="git"),build_pack="dockercompose")])
        self.assertEqual(s["containers"][0]["image_origin"],"recorded_repo_digest")

    def test_overlay_requires_common_cluster_and_exact_scope(self):
        cluster="a"*25; nid="b"*25
        a=c("a","one"); b=c("b","two")
        for row in (a,b): row["_networks"]=[["shared",nid]]
        x=obs([a]); y=obs([b])
        for o in (x,y):
            o["networks"]={"status":"ok","items":[{"network_id":nid,"driver":"overlay","scope":"swarm"}]}
        with patch.object(i,"swarm_graph",return_value=([],{O:cluster,L:cluster},[])):
            s=snapshot({O:x,L:y})
        shared="overlay:"+cluster+":"+nid
        self.assertEqual(len(s["networks"]),3)
        self.assertEqual(sum(e["kind"]=="overlay_identity" for e in s["edges"]),2)
        self.store(s)
        self.assertEqual(i.page("networks",O)["total"],2)
        self.assertEqual(i.dependencies(shared,"dependents")["total"],2)
        for mapping in ({O:cluster,L:"c"*25},{O:cluster}):
            with patch.object(i,"swarm_graph",return_value=([],mapping,[])):
                self.assertEqual(len(snapshot({O:x,L:y})["networks"]),2)
        y["networks"]["items"][0]["scope"]="local"
        with patch.object(i,"swarm_graph",return_value=([],{O:cluster,L:cluster},[])):
            self.assertEqual(len(snapshot({O:x,L:y})["networks"]),2)

    def test_network_projection_rejects_partial_identity(self):
        row=c("a","app");row["_networks"]=[["net","a"*64]]
        with patch.object(i.diagnostics,"docker_read",return_value={"exit_code":0,"projection_complete":False,"elevated":False}):
            self.assertEqual(i.network_inventory(O,[row])["status"],"partial")

    def test_stale_network_id_does_not_poison_current_network_metadata(self):
        present="a"*64; absent="b"*64
        a=c("a","running");a["_networks"]=[["bridge",present]]
        b=c("b","stopped",state="exited");b["_networks"]=[["bridge",absent]]
        output=[{"network_id":present,"driver":"bridge","scope":"local"}]
        with patch.object(i.diagnostics,"docker_read",return_value={"exit_code":0,"projection_complete":True,"projection_records":output,"elevated":False}) as read:
            result=i.network_inventory(O,[a,b])
        self.assertEqual(result["status"],"ok")
        self.assertEqual(result["absent_ids"],[absent])
        self.assertEqual(result["items"],[{"network_id":present,"driver":"bridge","scope":"local"}])
        self.assertIn("--no-trunc",read.call_args.args[1])
        o=obs([a,b]);o["networks"]=result
        s=snapshot({O:o})
        by={n["network_id"]:n for n in s["networks"]}
        self.assertEqual(by[present]["identity_status"],"listed")
        self.assertEqual(by[absent]["identity_status"],"not_listed")
        self.assertEqual(sum(e["kind"]=="network_reference" for e in s["edges"]),1)
        self.assertEqual(sum(e["kind"]=="network_attachment" for e in s["edges"]),1)
        self.assertEqual(i.summary(s)["status"],"ok")
        b["state"]="running"
        self.assertEqual(i.summary(snapshot({O:o}))["status"],"partial")

    def test_empty_driver_on_unrelated_network_does_not_break_inventory(self):
        present="a"*64
        a=c("a","app");a["_networks"]=[["bridge",present]]
        output=[{"network_id":"v4ghb2xt1jh8gwstdof2f1afc","driver":"","scope":"swarm"},{"network_id":present,"driver":"bridge","scope":"local"}]
        with patch.object(i.diagnostics,"docker_read",return_value={"exit_code":0,"projection_complete":True,"projection_records":output,"elevated":False}):
            result=i.network_inventory(O,[a])
        self.assertEqual(result["status"],"ok")
        self.assertEqual(result["items"],[{"network_id":present,"driver":"bridge","scope":"local"}])

    def test_failed_network_list_never_claims_missing_ids(self):
        a=c("a","app");a["_networks"]=[["net","a"*64]]
        with patch.object(i.diagnostics,"docker_read",return_value={"exit_code":1,"output":"error","elevated":False}):
            result=i.network_inventory(O,[a])
        self.assertEqual(result["status"],"partial")
        self.assertEqual(result["absent_ids"],[])

    def test_router_is_declared_not_runtime(self):
        router={"name":"web","provider":"docker","domains":["web.example.invalid"],"container_id":"a"*64,"service":None}
        s=snapshot({O:obs([c("a","one")],routers=[router])})
        self.assertEqual(len(s["routers"]),1)
        edge=next(e for e in s["edges"] if e["kind"]=="docker_router_label_on")
        self.assertEqual(edge["confidence"],"declared")
        self.store(s)
        self.assertEqual(i.dependencies(s["routers"][0]["id"])["total"],2)

    def test_cache_missing_stale_partial_and_pagination(self):
        with self.assertRaises(ValueError):i.page()
        s=snapshot({O:obs([c("a","one"),c("b","two")])})
        s["started_at"]=int(time.time())-i.TTL-1
        s["sources"]["hosts"][O]["docker"]["status"]="partial"
        self.store(s)
        self.assertTrue(i.page()["stale"])
        self.assertEqual(i.page()["status"],"partial")
        page=i.page("containers",O,0,1)
        self.assertTrue(page["has_more"])
        self.assertEqual(page["collection_status"],"partial")
        self.assertEqual(i.find_service("missing")["status"],"not_found_in_snapshot")
        for kwargs in ({"limit":51},{"offset":-1},{"host":"unknown"},{"section":"secrets"}):
            with self.assertRaises(ValueError):i.page(**kwargs)

    def test_fixed_docker_projection_rejects_incomplete_results(self):
        with patch.object(i.diagnostics,"docker_projected",return_value={"status":"ok","items":["a"*64]}),patch.object(i.diagnostics,"docker_projected_rows",return_value={"status":"ok","items":[]}):
            with self.assertRaises(ValueError):i.docker_inventory(O)
        self.assertNotIn(".Config.Env",i.FORMAT)
        self.assertNotIn("{{json .Config.Labels}}",i.FORMAT)

    def test_inventory_over_old_container_limit(self):
        ids=[f"{n:064x}" for n in range(1100)]
        def inspect(host,args,fields):
            self.assertEqual(fields,i.FIELDS)
            batch=args[args.index("--")+1:]
            return {"status":"ok","items":[{"id":cid,"name":"/c"+cid[-5:],"image":"example:latest","image_id":"sha256:"+"a"*64,"state":"running","health":None,"project":None,"component":None,"swarm_id":None,"swarm_name":None,"networks":["networks"],"mounts":[]} for cid in batch]}
        with patch.object(i.diagnostics,"docker_projected",return_value={"status":"ok","items":ids}),patch.object(i.diagnostics,"docker_projected_rows",side_effect=inspect):
            self.assertEqual(len(i.docker_inventory(O)["items"]),1100)

    def test_source_failure_is_not_empty_success(self):
        def fail(): raise RuntimeError("secret error contents")
        s=i.source("test",fail)
        self.assertEqual(s["status"],"unknown")
        self.assertNotIn("secret error",json.dumps(s))

    def test_refresh_persists_detached_read_only_projection(self):
        s=snapshot({O:obs([c("a","one")])})
        with patch.object(i,"collect",return_value=s):
            result=i.refresh()
        self.assertEqual(result["counts"]["containers"],1)
        p=i.page("containers")["items"][0]
        p["name"]="tampered"
        self.assertEqual(i.page("containers")["items"][0]["name"],"one")
        with core.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM actions").fetchone()[0],0)

    def test_independent_refresh_uses_cached_cup_never_scan(self):
        from datetime import datetime,timezone
        stamp=datetime.now(timezone.utc).isoformat()
        data={"refresh_confirmed":False,"last_updated":stamp,"host_mapping_complete":True,
              "monitored_images":[],"updates":[]}
        with patch.object(i.core,"HOSTS",{O:"user@fixture"}),patch.object(i,"host_observations",return_value=obs([c("a","one")])),patch.object(i,"control_inventory",return_value={"status":"ok","items":[]}),patch.object(i,"nas_identity",return_value={"status":"ok","hostname":"nas","addresses":["192.168.40.200"],"macs":[],"export_count":3}),patch("topology_correlation.collect",return_value={"status":"not_configured"}),patch.object(i.cup_ops,"read_cached_updates",return_value=data) as cached,patch.object(i.cup_ops,"list_updates") as fresh:
            first=i.refresh(False)
            second=i.refresh(False)
            self.assertEqual(cached.call_count,2)
            fresh.assert_not_called()
            self.assertEqual(first["cup_freshness"]["last_updated"],stamp)
            self.assertEqual(second["cup_freshness"]["last_updated"],stamp)
            self.assertEqual(second["cup_freshness"]["scan_mode"],"cached_read")
            self.assertFalse(second["cup_freshness"]["refresh_confirmed"])
            self.assertEqual(second["infrastructure_status"],"ok")
            fresh.return_value={**data,"refresh_confirmed":True}
            self.assertEqual(i.refresh()["cup_freshness"]["scan_mode"],"fresh_scan")
            fresh.assert_called_once()
            cached.side_effect=RuntimeError("unavailable")
            missing=i.refresh(False)
            self.assertEqual(missing["infrastructure_status"],"ok")
            self.assertEqual(missing["status"],"partial")
            self.assertTrue(missing["cup_freshness"]["stale"])

    def test_stale_cup_never_current_health_or_eligibility(self):
        from datetime import datetime,timezone
        stamp=datetime.fromtimestamp(time.time()-i.CUP_TTL-10,timezone.utc).isoformat()
        data={"refresh_confirmed":False,"last_updated":stamp,"host_mapping_complete":True,
              "monitored_images":[{"host":O,"image":"example/app:latest","in_use":True,"status":"up_to_date"}],"updates":[]}
        with patch.object(i.cup_ops,"read_cached_updates",return_value=data):
            source=i.cup_inventory(False)
        self.assertEqual(source["status"],"unknown")
        s=snapshot({O:obs([c("a","one")])},cup=source)
        self.store(s)
        self.assertTrue(i.health()["cup_freshness"]["stale"])
        self.assertEqual(i.health()["container_cup_counts"],{"unknown":1})
        self.assertEqual(i.page("containers")["items"][0]["cup"]["status"],"unknown")
        self.assertEqual(i.summary(s)["infrastructure_status"],"ok")

    def test_independent_refresh_preserves_lock_and_previous_snapshot_on_failure(self):
        import fcntl
        old=snapshot({O:obs([c("a","old")])})
        self.store(old)
        with open(core.DATA/"infra-refresh.lock","a") as lock,patch.object(i,"collect") as collect:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            lock.write('{"started_at":123,"tool":"infra_refresh"}');lock.flush()
            busy=i.refresh(False)
            self.assertEqual((busy["status"],busy["running_since"],busy["running_tool"]),("busy",123,"infra_refresh"))
            self.assertIn("background_refresh",busy)
            collect.assert_not_called()
        replacement=snapshot({O:obs([c("b","replacement")])})
        with patch.object(i,"collect",return_value=replacement),patch.object(i,"MAX_BYTES",1):
            with self.assertRaisesRegex(ValueError,"storage limit"):
                i.refresh(False)
        self.assertEqual(i.load(),old)
        with patch.object(i,"collect",return_value=replacement),patch.object(core,"transaction",side_effect=OSError("storage unavailable")):
            with self.assertRaises(OSError):
                i.refresh(False)
        self.assertEqual(i.load(),old)

    def test_large_snapshot_storage_budget_and_explicit_partial_overlay(self):
        s=snapshot({O:obs()})
        s['topology']={'status':'ok','nodes':[{'id':str(n),'name':'x'*200} for n in range(10051)],'edges':[],'warnings':[]}
        self.assertGreater(len(json.dumps(s)),2_000_000)
        with patch.object(i,'collect',return_value=s),patch.dict('os.environ',{'HOMELAB_INFRA_SNAPSHOT_MAX_BYTES':'0'}):
            i.refresh(False)
        self.assertEqual(i.page('topology_nodes',offset=10025)['total'],10051)
        with patch.object(i,'collect',return_value=s),patch.dict('os.environ',{'HOMELAB_INFRA_SNAPSHOT_MAX_BYTES':'100000'}):
            i.refresh(False)
        self.assertEqual(i.load()['topology']['warnings'],[{'kind':'topology_storage_limit'}])
        previous=i.load()
        from types import SimpleNamespace
        with patch.object(i,'collect',return_value=s),patch.object(i.shutil,'disk_usage',return_value=SimpleNamespace(free=0)):
            with self.assertRaisesRegex(ValueError,'storage reserve'):
                i.refresh(False)
        self.assertEqual(i.load(),previous)

    def test_cup_expires_after_storage_without_changing_snapshot_id(self):
        from datetime import datetime,timezone
        row={"host":O,"image":"example/app:latest","in_use":True,"status":"up_to_date"}
        cup=scan([row])
        cup["last_updated"]=datetime.fromtimestamp(time.time()-i.CUP_TTL+10,timezone.utc).isoformat()
        s=snapshot({O:obs([c("a","one",U,"app")])},services=[service()],cup=cup)
        self.store(s)
        original=i.page("summary")
        self.assertFalse(original["cup_freshness"]["stale"])
        self.assertEqual(i.page("containers")["items"][0]["cup"]["status"],"up_to_date")
        later=time.time()+20
        with patch.object(i.time,"time",return_value=later):
            self.assertEqual(i.page("summary")["snapshot_id"],original["snapshot_id"])
            self.assertEqual(i.page("summary")["cup_freshness"]["status"],"unknown")
            self.assertEqual(i.page("containers")["items"][0]["cup"]["status"],"unknown")
            self.assertEqual(i.page("cup_rows")["items"][0]["observed_status"],"up_to_date")
            self.assertEqual(i.page("services")["items"][0]["runtime_observations"]["cup_image_host_counts"],{"unknown":1})
            self.assertEqual(i.health()["container_cup_counts"],{"unknown":1})
        self.assertEqual(i.load(),s)

    def test_service_component_same_identity_is_one_group(self):
        s=snapshot({O:obs([c("a","example-1",U,"Example")])},[service()])
        self.store(s)
        result=i.find_service("Example")
        self.assertEqual(result["status"],"exact_unique")
        self.assertEqual(result["group_count"],1)
        self.assertEqual(result["groups"][0]["id"],"coolify:compose:"+U)

    def test_local_build_evidence_not_registry_proof(self):
        row=c("a","app",U,"app")
        o=obs([row]);o["images"]={"source":"docker.image.inspect","status":"ok","items":[{"image_id":row["image_id"],"repo_digest_count":0}]}
        app=dict(service(kind="git"),build_pack="dockerfile")
        error={"host":O,"image":row["image"],"status":"error","in_use":True}
        s=snapshot({O:o},apps=[app],cup=scan([error]))
        self.assertEqual(s["containers"][0]["image_origin"],"possible_local_build")
        self.assertEqual(s["containers"][0]["cup"]["status"],"error")
        self.assertIn("not verified",s["containers"][0]["cup"]["interpretation"])
        o["images"]["items"][0]["repo_digest_count"]=1
        s=snapshot({O:o},apps=[app],cup=scan([error]))
        self.assertEqual(s["containers"][0]["image_origin"],"recorded_repo_digest")
        self.assertEqual(s["containers"][0]["cup"]["interpretation"],"scan_error; registry cause unknown")

    def test_network_identity_is_host_scoped_not_traffic(self):
        a=c("a","one");b=c("b","two");d=c("d","other")
        for row in (a,b,d):row["_networks"]=[["shared","a"*64]]
        s=snapshot({O:obs([a,b]),H:obs([d])})
        self.assertEqual(len(s["networks"]),2)
        edges=[e for e in s["edges"] if e["kind"]=="network_attachment"]
        self.assertEqual(len(edges),3)
        self.assertEqual(len({e["to"] for e in edges}),2)
        self.store(s)
        self.assertEqual(i.page("networks",O)["total"],1)
        self.assertEqual(i.dependencies("network:"+O+":"+"a"*64,"dependents")["total"],2)

    def test_normalized_cup_alias_is_not_exact_or_eligible(self):
        row={"host":O,"image":"docker.io/library/redis:latest","status":"update_available","in_use":True}
        s=snapshot({O:obs([c("a","one",image="redis"),c("b","two",image="redis:latest")])},cup=scan([row],[dict(row,type="digest")]))
        self.assertEqual(s["containers"][0]["cup"]["status"],"unknown")
        self.assertEqual(s["containers"][0]["cup"]["match"],"normalized_alias_candidate")
        self.assertEqual(s["containers"][0]["cup"]["shared_tag_count"],2)
        self.assertIsNone(s["containers"][0]["cup"]["type"])

    def test_exact_name_does_not_hide_related_instances(self):
        s=snapshot({O:obs(),H:obs()},[service(O,U,name="Ether"),service(H,"stack12346",name="Ether@Home")])
        self.store(s)
        result=i.find_service("Ether")
        self.assertEqual(result["status"],"exact_unique")
        self.assertEqual(result["items"][0]["host"],O)
        self.assertEqual(result["related_count"],1)
        self.assertEqual(result["related_candidates"][0]["host"],H)

    def test_related_matches_are_compact_and_bounded(self):
        rows=[service(O,U,name="Ether")]+[service(H,"stack%05d"%n,name="Ether-%02d"%n) for n in range(i.RELATED_PAGE+5)]
        self.store(snapshot({O:obs(),H:obs()},rows))
        result=i.find_service("Ether")
        self.assertEqual(result["related_count"],i.RELATED_PAGE+5)
        self.assertEqual(len(result["related_candidates"]),i.RELATED_PAGE)
        self.assertTrue(result["related_limited"])
        self.assertLessEqual(set(result["related_candidates"][0]),{"id","kind","host","name","service_id","state"})

    def test_misspelled_name_suggests_node_id_and_project_members_rank_first(self):
        items=[c("a","coolify",project="coolify"),c("b","coolify-redis",project="coolify"),c("d","coolify-proxy",project="coolify-proxy"),c("e","coolify-logrotate")]
        s=snapshot({O:obs(items),H:obs()})
        self.store(s)
        exact=[x for x in s["containers"] if x["name"]=="coolify"][0]["id"]
        miss=i.impact("coolfy")
        self.assertEqual(miss["did_you_mean"][0]["id"],exact)
        self.assertEqual(miss["did_you_mean"][0]["name"],"coolify")
        self.assertEqual(miss["did_you_mean"][0]["kind"],"container")
        result=i.find_service("coolify")
        self.assertEqual(result["related_candidates"][0]["name"],"coolify-redis")

    def test_stale_lookup_names_refresh_and_partial_matches_list_sources(self):
        s=snapshot({O:obs([c("a","coolify")]),H:obs()})
        host=sorted(s["sources"]["hosts"])[0]; kind=sorted(s["sources"]["hosts"][host])[0]
        s["sources"]["hosts"][host][kind]["status"]="partial"
        s["started_at"]-=10*i.TTL
        self.store(s)
        result=i.find_service("coolify")
        self.assertEqual(result["status"],"exact_unique")
        self.assertIn(host+"/"+kind,result["partial_sources"])
        self.assertIn("infra_refresh",result["refresh_hint"])

    def test_very_old_snapshot_starts_one_traceable_background_refresh(self):
        s=snapshot({O:obs(),H:obs()})
        self.store(s)
        reset=dict(thread=None,last=0.0,started_at=None,finished_at=None,outcome=None)
        i._auto.update(reset)
        self.addCleanup(i._auto.update,reset)
        with patch.object(i,"refresh",return_value={"status":"ok"}) as refresh:
            idle=i.auto_refresh_if_old()
            self.assertEqual((idle["state"],idle["reason"],idle["auto_refresh_after_s"]),("idle","snapshot_not_old",i.AUTO_REFRESH_AGE))
            refresh.assert_not_called()
            s["started_at"]-=i.AUTO_REFRESH_AGE+60
            self.store(s)
            started=i.auto_refresh_if_old()
            self.assertEqual(started["state"],"started")
            self.assertIsInstance(started["started_at"],int)
            self.assertEqual(started["snapshot_started_at"],s["started_at"])
            i._auto["thread"].join(5)
            refresh.assert_called_once_with(refresh_cup=False)
            again=i.auto_refresh_if_old()
            self.assertEqual((again["state"],again["outcome"]),("recently_attempted","ok"))
            refresh.assert_called_once()
            # Once a fresh snapshot is stored, the finished refresh is reported as completed.
            s["started_at"]=int(time.time())
            self.store(s)
            self.assertEqual(i.auto_refresh_if_old()["state"],"completed")

    def test_coolify_controller_manages_services_and_proxies(self):
        items=[c("a","coolify",project="coolify"),c("b","coolify-proxy",project="coolify-proxy")]
        s=snapshot({O:obs(items),H:obs([c("d","coolify-proxy",project="coolify-proxy")])},[service(H,U,name="App")])
        self.store(s)
        ctl=[x for x in s["containers"] if x["name"]=="coolify"][0]["id"]
        kinds={(e["from"].split(":")[0],e["kind"]) for e in s["edges"] if e["to"]==ctl}
        self.assertIn(("coolify","managed_by_coolify"),kinds)
        self.assertEqual(sum(e["kind"]=="proxy_managed_by_coolify" for e in s["edges"]),2)
        result=i.impact(ctl)
        self.assertGreaterEqual(result["total"],3)
        self.assertNotIn("evidence",result)

    def test_real_coolify_controller_in_project_source_is_detected(self):
        items=[c("a","coolify",project="source",image="ghcr.io/coollabsio/coolify:4.0.0"),c("b","coolify-proxy",project="coolify-proxy")]
        s=snapshot({O:obs(items),H:obs()},[service(H,U,name="App")])
        self.assertEqual(sum(e["kind"]=="managed_by_coolify" for e in s["edges"]),1)
        self.assertEqual(sum(e["kind"]=="proxy_managed_by_coolify" for e in s["edges"]),1)
        # A random container named coolify with another image is not a controller.
        other=snapshot({O:obs([c("a","coolify",project="x",image="example/app:1")])},[service(H,U,name="App")])
        self.assertFalse(any(e["kind"]=="managed_by_coolify" for e in other["edges"]))

    def test_find_service_also_matches_proxmox_and_arcane_topology(self):
        s=snapshot({O:obs(),H:obs()})
        s["topology"]={"status":"ok","nodes":[{"id":"pve-guest:1:120","kind":"pve_guest","name":"jellyfin","vmid":120,"guest_type":"lxc","state":"running"},
                                              {"id":"arcane:p:1","kind":"arcane_project_reference","name":"other","host":H}],"edges":[],"warnings":[]}
        self.store(s)
        result=i.find_service("jellyfin")
        self.assertEqual(result["status"],"not_found_in_snapshot")
        self.assertEqual(result["topology_matches"][0]["vmid"],120)
        self.assertEqual(result["topology_match_count"],1)

    def test_find_service_always_reports_topology_and_the_guest_running_the_container(self):
        s=snapshot({O:obs([c("a","jellyfin",project="media")]),H:obs()})
        cid=[x for x in s["containers"] if x["name"]=="jellyfin"][0]["id"]
        s["topology"]={"status":"ok","nodes":[{"id":"pve-guest:1:307","kind":"pve_guest","name":"lab-guest","vmid":307,"guest_type":"lxc","state":"running"},
                                              {"id":"arcane-project:a:p","kind":"arcane_project_reference","name":"media","host":O}],
                       "edges":[{"from":"host:"+O,"to":"pve-guest:1:307","kind":"guest_identity_candidate","confidence":"candidate","source":"x","host":O},
                                {"from":cid,"to":"arcane-project:a:p","kind":"project_label_reference","confidence":"corroborated_label","source":"x","host":O}],"warnings":[]}
        self.store(s)
        result=i.find_service("jellyfin")
        self.assertEqual((result["topology_matches"],result["topology_match_count"],result["topology_status"]),([],0,"ok"))
        ctx=result["topology_context"]
        self.assertEqual(len(ctx),1)
        self.assertEqual((ctx[0]["host"],ctx[0]["proxmox_guest"]["vmid"],ctx[0]["proxmox_guest"]["relation"]),(O,307,"guest_identity_candidate"))
        self.assertEqual([p["id"] for p in ctx[0]["arcane_projects"]],["arcane-project:a:p"])
        self.assertNotIn("topology_warnings",result)
        self.assertIn("processes outside Docker and systemd",result["not_searched"])
        self.assertNotIn("not_found_note",result)
        # Without an overlay the fields are still present and say why.
        s.pop("topology");self.store(s)
        bare=i.find_service("jellyfin")
        self.assertEqual((bare["topology_status"],bare["topology_context"]),("not_collected",[]))
        self.assertIn("infra_refresh",bare["topology_note"])

    def test_arcane_project_on_another_host_is_traced_and_warned(self):
        s=snapshot({O:obs(),H:obs([c("a","audiobookshelf",project="audiobookshelf")])})
        s["topology"]={"status":"ok","nodes":[{"id":"pve-guest:1:110","kind":"pve_guest","name":H,"vmid":110,"guest_type":"qemu","node":"hv-4"},
                                              {"id":"arcane-project:a:x","kind":"arcane_project_reference","name":"audiobookshelf","host":O}],"edges":[],"warnings":[]}
        self.store(s)
        result=i.find_service("audiobookshelf")
        by_host={r["host"]:r for r in result["topology_context"]}
        self.assertEqual(by_host[H]["proxmox_guest"]["relation"],"guest_name_match")
        s["topology"]["edges"].append({"from":"host:"+H,"to":"pve-guest:1:110","kind":"guest_identity_confirmed","confidence":"mac_match","source":"x","host":H})
        self.store(s)
        confirmed={r["host"]:r for r in i.find_service("audiobookshelf")["topology_context"]}[H]["proxmox_guest"]
        self.assertEqual((confirmed["relation"],confirmed["confidence"]),("guest_identity_confirmed","mac_match"))
        s["topology"]["edges"].pop();self.store(s)
        self.assertTrue(by_host[H]["runtime_match"])
        self.assertEqual((by_host[O]["runtime_match"],by_host[O]["proxmox_guest"],by_host[O]["arcane_projects"][0]["name"]),(False,None,"audiobookshelf"))
        warning=result["topology_warnings"][0]
        self.assertEqual((warning["kind"],warning["arcane_host"],warning["runtime_hosts"]),("arcane_runtime_host_mismatch",O,[H]))

    def test_snapshot_from_older_server_suggests_refresh(self):
        s=snapshot({O:obs(),H:obs()},[service(O,U,name="Ether")])
        self.assertEqual(s["graph_revision"],i.GRAPH_REVISION)
        self.store(s)
        self.assertNotIn("built_with_older_server",i.find_service("ether"))
        s.pop("graph_revision");self.store(s)
        for result in (i.find_service("ether"),i.impact("host:"+O)):
            self.assertTrue(result["built_with_older_server"])
            self.assertIn("older server",result["refresh_hint"])
        missing=i.find_service("nothing-like-this")
        self.assertIn("does not prove",missing["not_found_note"])

    def test_impact_follows_proxmox_placement_from_node_to_containers(self):
        s=snapshot({L:obs([c("a","audiobookshelf")]),O:obs()})
        guest="pve:1:qemu/307"
        s["topology"]={"status":"ok","nodes":[
            {"id":"pve-cluster:1","kind":"pve_cluster","name":"cluster"},
            {"id":"pve-node:1:hv-2","kind":"pve_node","name":"hv-2","cluster_slot":"1"},
            {"id":guest,"kind":"pve_guest","name":"node-a","host":L},
            {"id":"arcane-agent:x","kind":"arcane_agent","name":"lab","host":L}],
          "edges":[
            {"from":"pve-node:1:hv-2","to":"pve-cluster:1","kind":"cluster_membership","confidence":"api_reported","source":"pve"},
            {"from":guest,"to":"pve-node:1:hv-2","kind":"guest_placement","confidence":"api_reported","source":"pve"},
            {"from":"host:"+L,"to":guest,"kind":"guest_identity_confirmed","confidence":"mac_match","source":"mac","host":L},
            {"from":"container:"+L+":"+"a"*64,"to":"arcane-agent:x","kind":"arcane_container_observation","confidence":"exact_container_id","source":"arcane","host":L}],
          "warnings":[]}
        self.store(s)
        r=i.impact("hv-2")
        self.assertEqual(r["node_id"],"pve-node:1:hv-2")
        self.assertEqual(r["resolved_from_name"],"hv-2")
        ids=[x["id"] for x in r["items"]]
        self.assertEqual(ids[:2],[guest,"host:"+L])
        self.assertIn("container:"+L+":"+"a"*64,ids)
        deep=[x for x in r["items"] if x["id"]=="container:"+L+":"+"a"*64][0]
        self.assertEqual([e["kind"] for e in deep["evidence"]],["guest_placement","guest_identity_confirmed","runs_on"])
        self.assertEqual(r["topology_status"],"ok")
        self.assertEqual(r["topology_edges_used"],3)
        # Arcane management edges are not runtime dependencies.
        self.assertEqual(i.impact("arcane-agent:x")["status"],"unknown_node")
        self.assertIn("pve-node:1:hv-2",[x["id"] for x in i.impact("pve-cluster:1")["items"]])
        deps=i.dependencies("host:"+L,"depends_on")
        self.assertIn(guest,[e["to"] for e in deps["items"]])

    def test_impact_without_topology_reports_not_collected(self):
        s=snapshot({O:obs([c("a","one")])})
        self.store(s)
        r=i.impact("host:"+O)
        self.assertEqual(r["topology_status"],"not_collected")
        self.assertEqual(r["topology_edges_used"],0)

    def test_impact_counts_evidence_kinds_and_names_the_page_limit(self):
        items=[c("a","coolify",project="source",image="ghcr.io/coollabsio/coolify:4"),c("b","coolify-proxy",project="coolify-proxy"),
               c("e","coolify-proxy-error-pages",project="error-pages")]
        s=snapshot({O:obs(items),H:obs()},[service(H,U,name="App")])
        self.store(s)
        ctl=[x for x in s["containers"] if x["name"]=="coolify"][0]["id"]
        result=i.impact(ctl)
        counts=result["evidence_kind_counts"]
        self.assertEqual(counts["by_last_edge"].get("proxy_managed_by_coolify"),2)
        self.assertEqual(counts["by_last_edge"].get("managed_by_coolify"),1)
        self.assertEqual(counts["direct"]+counts["transitive"],result["total"])
        self.assertEqual(result["max_limit"],i.MAX_PAGE)
        with self.assertRaises(ValueError) as bad:
            i.impact(ctl,limit=500)
        self.assertIn(str(i.MAX_PAGE),str(bad.exception))

    def test_related_ranks_name_matches_before_label_only_matches(self):
        rows=[service(O,U,name="coolify")]+[service(H,"stack%05d"%n,name="app-%02d"%n) for n in range(3)]+[service(H,"stack09999",name="coolify-db")]
        s=snapshot({O:obs(),H:obs()},rows)
        for r in s["services"]:
            if r.get("name","").startswith("app-"): r["component"]="coolify-managed"
        self.store(s)
        result=i.find_service("coolify")
        self.assertEqual(result["related_candidates"][0]["name"],"coolify-db")

    def test_not_found_lists_partial_sources(self):
        s=snapshot({O:obs(),H:obs()},[service(O,U,name="Ether")])
        host=sorted(s["sources"]["hosts"])[0]; kind=sorted(s["sources"]["hosts"][host])[0]
        s["sources"]["hosts"][host][kind]["status"]="partial"
        self.store(s)
        result=i.find_service("jellyfin")
        self.assertEqual(result["status"],"not_found_in_snapshot")
        self.assertEqual(result["partial_sources"],[host+"/"+kind])
        self.assertEqual(i.dependencies("jellyfin")["partial_sources"],[host+"/"+kind])
        self.assertIn(host+"/"+kind,result["partial_reasons"])

    def test_unknown_node_suggests_close_ids_without_selecting(self):
        s=snapshot({O:obs(),H:obs()},[service(O,U,name="Ether")])
        self.store(s)
        known=s["services"][0]["id"]
        miss=i.dependencies(known[:-1]+"X")
        self.assertEqual(miss["status"],"unknown_node")
        self.assertIn(known,[x["id"] for x in miss["did_you_mean"]])
        self.assertTrue(i.impact("ethe")["did_you_mean"])
        # A unique exact name resolves to its id and says so.
        resolved=i.impact("ether")
        self.assertEqual((resolved["node_id"],resolved["resolved_from_name"]),(known,"ether"))
        self.assertEqual(i.dependencies("Ether")["node_id"],known)
        none=i.impact("zzzz-not-there-qqqq")
        self.assertEqual((none["status"],none["did_you_mean"]),("unknown_node",[]))
        self.assertEqual(resolved["evidence"],"none")

    def test_external_nfs_reference_connects_clients_without_managed_host_guess(self):
        media="node-d"
        s=snapshot({media:obs([c("a","media",mounts=[["/data/books","/books","bind"]])],declared=[["/data","nfs4","192.168.40.200"]]),
                    L:obs([c("b","lab",mounts=[["/data/test","/test","bind"]])],declared=[["/data","nfs4","192.168.40.200"]])})
        self.assertEqual(len(s["nfs_sources"]),1)
        src=s["nfs_sources"][0]
        self.assertIsNone(src["mapped_host"])
        self.assertEqual(src["identity"],"source_reference_only")
        self.assertEqual(set(src["client_hosts"]),{media,L})
        self.store(s)
        self.assertEqual(i.page("nfs_sources",L)["total"],1)
        hits=i.impact("nfs-source:192.168.40.200")["items"]
        self.assertEqual(sum(x["id"].startswith("container:") for x in hits),2)
        self.assertFalse(any(e["kind"]=="nfs_source_host_match" for e in s["edges"]))

    def test_qnap_identity_maps_nfs_source_and_impact_reaches_containers(self):
        media="node-d"
        observations={media:obs([c("a","media",mounts=[["/data/books","/books","bind"]])],declared=[["/data","nfs4","192.168.40.200"]])}
        nas={"status":"ok","hostname":"NAS1","addresses":["192.168.40.200"],"macs":["24:5e:be:00:00:01"],"export_count":4}
        s=i.build_snapshot(observations,{"status":"ok","items":[]},{"status":"ok","items":[]},scan(),int(time.time()),nas)
        q=[h for h in s["hosts"] if h["host"]=="qnap"][0]
        self.assertEqual((q["role"],q["docker_status"],q["export_count"]),("nas","not_applicable",4))
        self.assertEqual(s["nfs_sources"][0]["mapped_host"],"qnap")
        self.assertTrue(any(e["kind"]=="nfs_source_host_match" and e["to"]=="host:qnap" for e in s["edges"]))
        self.assertEqual(s["sources"]["hosts"]["qnap"]["identity"]["status"],"ok")
        self.store(s)
        hits=i.impact("host:qnap")["items"]
        self.assertIn("container:"+media+":"+"a"*64,[x["id"] for x in hits])
        self.assertEqual(i.page("hosts","qnap")["total"],1)

    def test_qnap_unreachable_keeps_configured_address_only(self):
        media="node-d"
        observations={media:obs(declared=[["/data","nfs4","192.168.40.200"]])}
        s=i.build_snapshot(observations,{"status":"ok","items":[]},{"status":"ok","items":[]},scan(),int(time.time()),{"status":"unknown","reason":"RuntimeError"})
        self.assertEqual(s["nfs_sources"][0]["mapped_host"],"qnap")  # configured NAS address
        self.assertEqual([h for h in s["hosts"] if h["host"]=="qnap"][0]["identity_status"],"unknown")

    def test_systemd_units_and_docker_daemon_edges(self):
        out=("docker.service loaded active running Docker Application Container Engine\n"
             "cron.service loaded failed failed Regular background program processing daemon\n"
             "ssh.service loaded inactive dead OpenBSD Secure Shell server\n"
             "bad unit name loaded active running x\n"
             "nfs-server.service not-found inactive dead nfs-server.service\n")
        with patch.object(i.core,"run",return_value={"exit_code":0,"output":out,"truncated":False}),patch.object(i.diagnostics,"status_of",return_value="ok"):
            inv=i.systemd_inventory(L)
        self.assertEqual([u["unit"] for u in inv["items"]],["docker.service","cron.service"])
        o=obs([c("a","app")]);o["systemd"]={"status":"ok",**inv}
        s=snapshot({L:o})
        self.assertEqual({u["id"] for u in s["units"]},{"unit:"+L+":docker.service","unit:"+L+":cron.service"})
        self.assertIn({"host":L,"kind":"systemd_unit_failed","id":"unit:"+L+":cron.service"},s["warnings"])
        self.assertTrue(any(e["kind"]=="docker_daemon" and e["to"]=="unit:"+L+":docker.service" for e in s["edges"]))
        self.assertNotIn("_docker_unit",json.dumps(s["sources"]))
        self.store(s)
        self.assertEqual(i.page("units",L)["total"],2)
        self.assertEqual(i.summary(s)["counts"]["units"],2)
        hits=i.impact("unit:"+L+":docker.service")["items"]
        self.assertEqual([x["id"] for x in hits],["container:"+L+":"+"a"*64])
        found=i.find_service("cron")
        self.assertEqual(found["status"],"exact_unique")
        self.assertEqual(found["items"][0]["kind"],"systemd_unit")

    def test_snapshot_without_units_still_pages(self):
        s=snapshot({O:obs()});s.pop("units")
        self.store(s)
        self.assertEqual(i.page("units")["total"],0)

    def test_swarm_exact_node_and_service_identity(self):
        cluster="a"*25; manager="b"*25; worker="c"*25; sid="d"*25
        node=lambda id,name:{"id":id,"name":name,"state":"Ready","availability":"Active","manager_status":None}
        item={"id":sid,"name":"media_plex","image":"plex:latest","mode":"replicated","replicas":"1/1"}
        m=obs();m["swarm"]={"status":"ok","state":"active","manager":True,"node_id":manager,"cluster_id":cluster,
                           "nodes":[node(manager,O),node(worker,L)],"items":[item]}
        w=obs([c("a","task",swarm=sid),c("b","unmatched",swarm="e"*25)])
        w["swarm"]={"status":"ok","state":"active","manager":False,"node_id":worker,"nodes":[],"items":[]}
        outsider=obs([c("c","same-label",swarm=sid)])
        outsider["swarm"]={"status":"ok","state":"active","manager":False,"node_id":"f"*25,"nodes":[],"items":[]}
        s=snapshot({O:m,L:w,H:outsider})
        service_id="swarm:"+cluster+":"+sid
        self.assertEqual(len(s["services"]),1)
        self.assertEqual(s["services"][0]["id"],service_id)
        rows={x["container_id"][0]:x for x in s["containers"]}
        self.assertEqual(rows["a"]["service_id"],service_id)
        self.assertIsNone(rows["b"]["service_id"])
        self.assertIsNone(rows["c"]["service_id"])
        self.store(s)
        self.assertEqual(i.page("services",L)["total"],1)
        self.assertEqual(i.page("services",H)["total"],0)
        self.assertEqual(i.find_service("media_plex",L)["status"],"exact_unique")
        self.assertEqual(i.dependencies(service_id,"dependents")["total"],1)

    def test_swarm_conflicting_managers_do_not_correlate(self):
        cluster="a"*25; node1="b"*25; node2="c"*25; sid="d"*25
        nodes=[{"id":node1},{"id":node2}]
        a=obs([c("a","one",swarm=sid)]);b=obs()
        a["swarm"]={"status":"ok","state":"active","manager":True,"cluster_id":cluster,"node_id":node1,"nodes":nodes,
                    "items":[{"id":sid,"name":"first"}]}
        b["swarm"]={"status":"ok","state":"active","manager":True,"cluster_id":cluster,"node_id":node2,"nodes":nodes,
                    "items":[{"id":sid,"name":"different"}]}
        s=snapshot({O:a,H:b})
        self.assertFalse(s["services"])
        self.assertIsNone(s["containers"][0]["service_id"])
        self.assertIn("swarm_manager_observations_conflict",[x["kind"] for x in s["warnings"]])

    def test_swarm_non_manager_does_not_query_control_plane(self):
        row={"state":"active","node_id":"b"*25,"manager":False,"cluster_id":None}
        with patch.object(i.diagnostics,"docker_read") as read,patch.object(i.diagnostics,"rows",return_value={"status":"ok","items":[row]}):
            self.assertEqual(i.swarm_inventory(L)["manager"],False)
            self.assertEqual(read.call_count,1)
            self.assertEqual(read.call_args.args[1][:2],["docker","info"])

    def test_component_dependency_rollup_and_snapshot_identifier(self):
        s=snapshot({O:obs([c("a","app",U,"app",mounts=[["/data/files","/files","bind"]])],
                      declared=[["/data","nfs4","192.168.40.200"]])},[service()])
        self.store(s)
        p=i.page()
        self.assertEqual(len(p["snapshot_id"]),64)
        impact=i.impact("nfs-source:192.168.40.200")
        self.assertEqual(impact["snapshot_id"],p["snapshot_id"])
        self.assertIn("coolify:compose:"+U,[x["id"] for x in impact["items"]])
        edges=i.page("edges",O)["items"]
        self.assertTrue(any(e["kind"]=="component_mount_path_dependency" and e["confidence"]=="lexical_candidate" for e in edges))
        s["completed_at"]+=1;self.store(s)
        self.assertNotEqual(i.page()["snapshot_id"],p["snapshot_id"])

    def test_swarm_local_display_marker_is_exact(self):
        node="b"*25;cluster="a"*25
        def results(marker):
            return [
                {"status":"ok","items":[{"state":"active","node_id":node,"manager":True,"cluster_id":cluster}]},
                {"status":"ok","items":[{"id":marker,"name":"manager","state":"Ready","availability":"Active","manager_status":"Leader"}]},
                {"status":"ok","items":[]}]
        with patch.object(i.diagnostics,"docker_read"),patch.object(i.diagnostics,"rows",side_effect=results(node+" *")):
            self.assertEqual(i.swarm_inventory(O)["nodes"][0]["id"],node)
        with patch.object(i.diagnostics,"docker_read"),patch.object(i.diagnostics,"rows",side_effect=results("c"*25+" *")):
            self.assertEqual(i.swarm_inventory(O)["status"],"partial")

    def test_swarm_service_prefix_resolves_only_exact_name_and_full_id(self):
        node="b"*25;cluster="a"*25;sid="d"*25
        def results(name,full):
            return [
                {"status":"ok","items":[{"state":"active","node_id":node,"manager":True,"cluster_id":cluster}]},
                {"status":"ok","items":[{"id":node,"name":"manager","state":"Ready","availability":"Active","manager_status":"Leader"}]},
                {"status":"ok","items":[{"id":sid[:12],"name":"app","mode":"replicated","replicas":"0/0","image":"redis:latest"}]},
                {"status":"ok","items":[{"id":full,"name":name}]}]
        with patch.object(i.diagnostics,"docker_read"),patch.object(i.diagnostics,"rows",side_effect=results("app",sid)):
            self.assertEqual(i.swarm_inventory(O)["items"][0]["id"],sid)
        for name,full in (("other",sid),("app","e"*25)):
            with patch.object(i.diagnostics,"docker_read"),patch.object(i.diagnostics,"rows",side_effect=results(name,full)):
                self.assertEqual(i.swarm_inventory(O)["status"],"partial")

    def test_proxy_inventory_more_than_sixty(self):
        rows=[{'name':f'router-{n}','provider':'docker','hosts':[f'host-{n}.example.invalid'],'container_id':'a'*64,'service':None} for n in range(70)]
        with patch.object(i.diagnostics_extended,'traefik_config',return_value={'status':'ok','routers':rows,'docker_provider_read':True,'coolify_file_directory_read':True,'limited':False,'projection_totals':{'routers':70,'services':66,'middlewares':64},'projection_returned':{'routers':70,'services':0,'middlewares':0}}) as collect:
            p=i.proxy_inventory(O)
        collect.assert_called_once_with(O,inventory_only=True)
        self.assertEqual(p['status'],'ok')
        self.assertEqual(len(p['items']),70)
        o=obs();o['proxy']=p
        s=snapshot({O:o})
        self.assertEqual(len(s['routers']),70)
        self.assertEqual(s['sources']['hosts'][O]['proxy']['projection_totals']['routers'],70)
