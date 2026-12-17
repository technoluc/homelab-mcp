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
