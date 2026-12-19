import unittest
from unittest.mock import patch
import topology_correlation as t

H="node-d"
CID="a"*64
AID="11111111-2222-3333-4444-555555555555"
PID="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
def snapshot():
    return {"hosts":[{"host":H,"docker_status":"ok"}],
            "containers":[{"host":H,"container_id":CID,"id":"container:"+H+":"+CID,"project":"demo"}]}
def pve():
    return {"status":"ok","clusters":[{"cluster_slot":"1","cluster":{"name":"cluster","quorate":True,"nodes":[{"name":"hv-2","online":True}]},
            "guests":[{"id":"pve:1:120","name":H,"vmid":120,"type":"qemu","state":"running","node":"hv-2","template":False,"host_candidate":H}]}]}
def arcane():
    return {"status":"ok","agents":[{"id":AID,"name":"media","hostname":H,"connected":True,"host_candidate":H,
            "host_identity":"hostname_match_candidate","projects":{"items":[{"id":PID,"name":"demo"}]},
            "containers":{"items":[{"id":CID,"compose_project":"demo","project_candidate":PID}]}}]}
class CorrelationTests(unittest.TestCase):
    def test_disabled(self):
        with patch.object(t.proxmox_ops,"collect",return_value={"status":"not_configured"}),patch.object(t.arcane_ops,"collect",return_value={"status":"not_configured"}):
            x=t.collect(snapshot())
        self.assertEqual(x["status"],"not_configured")
        self.assertEqual(x["edges"],[])
    def test_expired_observation_window(self):
        s=snapshot();s['started_at']=0
        with patch.object(t.proxmox_ops,'collect',return_value=pve()),patch.object(t.arcane_ops,'collect',return_value=arcane()):
            x=t.collect(s)
        self.assertEqual(x['edges'],[])
        self.assertEqual(x['warnings'][0]['kind'],'topology_observation_window_exceeded')

    def test_exact_and_candidate_distinct(self):
        x=t.build(snapshot(),pve(),arcane())
        self.assertEqual(x["status"],"ok")
        by_kind={e["kind"]:e for e in x["edges"]}
        self.assertEqual(by_kind["guest_placement"]["confidence"],"api_reported")
        self.assertEqual(by_kind["guest_identity_candidate"]["confidence"],"candidate")
        self.assertEqual(by_kind["agent_host_correlation"]["confidence"],"corroborated_container_id")
        self.assertEqual(by_kind["project_label_reference"]["confidence"],"corroborated_label")
    def test_guest_mac_on_host_interface_confirms_identity(self):
        s=snapshot();s["hosts"][0]["macs"]=["bc:24:11:00:00:01"]
        g=pve();g["clusters"][0]["guests"][0]["macs"]=["bc:24:11:00:00:01"]
        x=t.build(s,g,arcane())
        kinds={e["kind"]:e for e in x["edges"]}
        self.assertEqual(kinds["guest_identity_confirmed"]["confidence"],"mac_match")
        self.assertNotIn("guest_identity_candidate",kinds)
        # A known but different MAC keeps the candidate and warns.
        g["clusters"][0]["guests"][0]["macs"]=["bc:24:11:00:00:99"]
        y=t.build(s,g,arcane())
        self.assertIn("guest_identity_candidate",{e["kind"] for e in y["edges"]})
        self.assertIn("guest_identity_mac_mismatch",{w["kind"] for w in y["warnings"]})
    def test_cross_host_or_duplicate_no_host_link(self):
        s=snapshot();s["containers"].append({"host":"other","container_id":CID,"id":"container:other:"+CID})
        x=t.build(s,pve(),arcane())
        self.assertEqual(x["status"],"partial")
        self.assertNotIn("agent_host_correlation",{e["kind"] for e in x["edges"]})
        self.assertNotIn("arcane_container_observation",{e["kind"] for e in x["edges"]})
    def test_labels_not_enough(self):
        s=snapshot();s["containers"][0]["project"]="other"
        x=t.build(s,pve(),arcane())
        self.assertNotIn("project_label_reference",{e["kind"] for e in x["edges"]})
    def test_hostname_conflict(self):
        a=arcane();a["agents"][0]["host_identity"]="hostname_conflict"
        x=t.build(snapshot(),pve(),a)
        self.assertNotIn("agent_host_correlation",{e["kind"] for e in x["edges"]})
    def test_docker_source_failed(self):
        s=snapshot();s["hosts"][0]["docker_status"]="failed"
        x=t.build(s,pve(),arcane())
        self.assertNotIn("agent_host_correlation",{e["kind"] for e in x["edges"]})


class DiscoveryTests(unittest.TestCase):
    """A1: a guest the owner never configured is listed as discovered, without any access."""
    def guests(self):
        g=pve()
        g["clusters"][0]["guests"]+=[
            {"id":"pve:1:130","name":"new-vm","vmid":130,"type":"qemu","state":"running","node":"hv-2","template":False,"host_candidate":None},
            {"id":"pve:1:131","name":"onb-vm","vmid":131,"type":"qemu","state":"running","node":"hv-2","template":False,"host_candidate":None},
            {"id":"pve:1:900","name":"tpl","vmid":900,"type":"qemu","state":"stopped","node":"hv-2","template":True,"host_candidate":None}]
        return g

    def test_management_states_and_counts(self):
        x=t.build(snapshot(),self.guests(),arcane(),{("1",131):("onb","verified")})
        by={n["vmid"]:n for n in x["nodes"] if n["kind"]=="pve_guest"}
        self.assertEqual(by[120]["management"],"configured")
        self.assertEqual(by[130]["management"],"discovered")
        self.assertEqual((by[131]["management"],by[131]["onboarded_alias"],by[131]["onboarded_state"]),("onboarded","onb","verified"))
        self.assertEqual(by[900]["management"],"template")
        self.assertEqual({k:x["discovery"][k] for k in ("configured","onboarded","discovered","template")},
                         {"configured":1,"onboarded":1,"discovered":1,"template":1})

    def test_discovery_grants_no_edges(self):
        x=t.build(snapshot(),self.guests(),arcane())
        for e in x["edges"]:
            self.assertNotIn(e["to"],("pve:1:130",))
            if e["from"]=="pve:1:130": self.assertEqual(e["kind"],"guest_placement")

    def test_unreadable_registry_is_empty(self):
        with patch("onboarding.registered",side_effect=RuntimeError("db")):
            self.assertEqual(t.registry(),{})

    def test_collect_passes_registry(self):
        with patch.object(t.proxmox_ops,"collect",return_value=self.guests()),patch.object(t.arcane_ops,"collect",return_value=arcane()),\
             patch.object(t,"registry",return_value={("1",131):("onb","unverified")}):
            s=snapshot();s["started_at"]=int(__import__("time").time())
            x=t.collect(s)
        self.assertEqual(x["discovery"]["onboarded"],1)
        self.assertEqual(x["discovery"]["discovered"],1)
