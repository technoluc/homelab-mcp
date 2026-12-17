"""Provisioning discovery is read-only and fails closed on malformed inventory."""
import copy
import unittest
from unittest.mock import patch

import coolify_ops


SAMPLE = [{
    "projects": [{"uuid": "project123", "name": "Home", "environments": [
        {"uuid": "environment123", "name": "production", "secret": "not returned"}]}],
    "servers": [{"uuid": "server123", "name": "paas-2",
                 "can_host_resources": True, "ip": "not returned",
                 "destinations": [{"uuid": "destination123", "name": "coolify"}]}],
}]


class ProvisionTargetsTests(unittest.TestCase):
    def discover(self, data):
        with patch.object(coolify_ops, "php_json", return_value=data) as call:
            result = coolify_ops.list_provision_targets()
            call.assert_called_once_with(coolify_ops.PROVISION_TARGETS, timeout=60)
            return result

    def test_projected_and_grouped(self):
        result = self.discover(SAMPLE)
        group = result["groups"][0]
        self.assertEqual(group["projects"][0]["environments"][0],
                         {"uuid": "environment123", "name": "production"})
        self.assertNotIn("ip", group["servers"][0])
        self.assertFalse(result["runtime_verified"])
        self.assertTrue(group["servers"][0]["can_host_resources"])

    def test_empty(self):
        self.assertEqual(self.discover([])["groups"], [])

    def test_teams_not_merged(self):
        second = {"projects": [], "servers": [{"uuid": "server456", "name": "other",
                  "can_host_resources": False, "destinations": []}]}
        groups = self.discover(SAMPLE + [second])["groups"]
        self.assertEqual(len(groups), 2)
        self.assertFalse(groups[1]["servers"][0]["can_host_resources"])
        self.assertEqual(groups[1]["projects"], [])

    def test_bad_eligibility(self):
        data = copy.deepcopy(SAMPLE)
        data[0]["servers"][0]["can_host_resources"] = "true"
        with self.assertRaises(RuntimeError):
            self.discover(data)

    def test_duplicate_identity(self):
        with self.assertRaises(RuntimeError):
            self.discover(SAMPLE + SAMPLE)

    def test_invalid_uuid(self):
        data = copy.deepcopy(SAMPLE)
        data[0]["servers"][0]["uuid"] = "bad/path"
        with self.assertRaises(ValueError):
            self.discover(data)

    def test_too_many_destinations(self):
        data = copy.deepcopy(SAMPLE)
        data[0]["servers"][0]["destinations"] = [
            {"uuid": f"destination{i:03}", "name": str(i)} for i in range(26)]
        with self.assertRaises(RuntimeError):
            self.discover(data)

    def test_bad_names(self):
        data = copy.deepcopy(SAMPLE)
        data[0]["projects"][0]["name"] = "bad\nname"
        with self.assertRaises(RuntimeError):
            self.discover(data)

    def test_contract_mismatch(self):
        with self.assertRaises(RuntimeError):
            self.discover({"projects": []})


class ConfigurationComparisonTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        import core
        self.core=core
        self.folder=tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.enterContext(patch.object(core,"DATA",Path(self.folder.name)))
        self.host="node-c"
        self.target={"host":self.host,**{k:k+"-fixture" for k in ("project_uuid","environment_uuid","server_uuid","destination_uuid")}}
        self.routes={"app":{"uuid":"app12345","domains":[]}}
        self.saved={**self.target,"uuid":"service123","name":"Fixture","compose_hash":self.digest_text("fixture"),"generated_hash":"a"*64,"env_hash":"b"*64,"applications":["app"],"databases":[],"public_databases":False}
    @staticmethod
    def digest_text(text):
        import hashlib
        return hashlib.sha256(text.encode()).hexdigest()
    def digest(self,plan):
        import json
        return self.digest_text(json.dumps(plan,sort_keys=True,separators=(",",":"),ensure_ascii=False))
    def check(self,envelope):
        if set(envelope)!={"plan","fingerprint"} or self.digest(envelope["plan"])!=envelope["fingerprint"]:
            raise ValueError("bad plan")
        return envelope["plan"]
    def compare(self,current=None,routes=None):
        return coolify_ops.configuration_comparison(self.host,current or self.saved,self.routes if routes is None else routes,check_plan=self.check,placement_matches=lambda a,b:all(a[k]==b[k] for k in ("project_uuid","environment_uuid","server_uuid","destination_uuid")))
    def insert(self,aid,*,operation="create",saved=None,corrupt=False,state="succeeded"):
        import json
        saved=saved or self.saved
        plan={"operation":operation,"target":self.target,"compose":"fixture","env":{"KEY":"private-fixture"}}
        if operation=="configure":plan.update(before={"uuid":saved["uuid"]},component="app",routes=self.routes,new_domains=["https://example.invalid:8080"])
        envelope={"plan":plan,"fingerprint":self.digest(plan)}
        result={"exit_code":0,"outcome":{"create":"created_verified","configure":"configured_verified"}[operation],"verification":{"saved":saved,"operation":operation,"service_uuid":saved["uuid"],"fingerprint":envelope["fingerprint"],"target":self.target}}
        if corrupt:envelope["plan"]["compose"]="tampered"
        with self.core.transaction() as db:
            db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",(aid,self.host,json.dumps(envelope),"coolify_provision",0,state,json.dumps(result)))
    def test_comparison_history_and_exact_verified_drift(self):
        self.assertEqual(self.compare()["status"],"no_verified_history")
        self.insert("a"*32)
        self.insert("x"*32,saved={**self.saved,"uuid":"other-service"})
        self.insert("y"*32,state="failed")
        self.assertEqual(self.compare()["baseline_action_id"],"a"*32)
        self.assertEqual(self.compare({**self.saved,"generated_hash":"c"*64})["status"],"match")
        self.insert("b"*32,operation="configure")
        routes={"app":{"uuid":"app12345","domains":["https://example.invalid:8080"]}}
        r=self.compare(routes=routes)
        self.assertEqual((r["status"],r["baseline_action_id"],r["previous_action_id"]),("match","b"*32,"a"*32))
        r=self.compare({**self.saved,"env_hash":"c"*64},routes=self.routes)
        self.assertEqual(r["status"],"changed")
        self.assertEqual({k for k,v in r["fields"].items() if v=="changed"},{"environment_metadata","route_configuration"})
        self.assertFalse(r["rollback_verified"])
        self.assertNotIn("private-fixture",str(r))
        self.assertNotIn("c"*64,str(r))
    def test_tampered_latest_history_not_silently_skipped(self):
        self.insert("a"*32)
        self.insert("b"*32,corrupt=True)
        self.assertEqual(self.compare()["status"],"unavailable")
