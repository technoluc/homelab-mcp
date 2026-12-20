import json
import ssl
import unittest
from unittest.mock import MagicMock,patch
import arcane_ops as a

AID="11111111-2222-3333-4444-555555555555"
PID="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
CFG={"ARCANE_INVENTORY_ENABLED":"true","ARCANE_INVENTORY_ADDRESS":"100.80.0.32",
     "ARCANE_INVENTORY_TLS_NAME":"arcane.example.org","ARCANE_INVENTORY_API_KEY":"arc_"+"x"*32,
     "ARCANE_AGENT_NODE_D":AID}
SPEC={"info":{"version":"3.1.1"},"servers":[{"url":"https://evil.invalid/api"}],
      "paths":{p[4:]:{"get":{}} for p in a.PATHS}}
def page(rows):
    return {"success":True,"data":rows,"pagination":{"totalItems":len(rows),"hasNextPage":False}}

class ArcaneTests(unittest.TestCase):
    def test_disabled_no_network(self):
        with patch.dict(a.os.environ,{},clear=True),patch.object(a,"read") as read:
            self.assertEqual(a.collect()["status"],"not_configured")
        read.assert_not_called()

    def test_config_scope(self):
        with patch.dict(a.os.environ,CFG,clear=True):
            self.assertEqual(a.config()["mapping"],{AID:"node-d"})
        for key,value in [("ARCANE_INVENTORY_ADDRESS","127.0.0.1"),("ARCANE_INVENTORY_TLS_NAME","evil.example"),
                          ("ARCANE_AGENT_NODE_D","../secrets"),("ARCANE_INVENTORY_API_KEY","arc_x\r\nheader"),
                          ("ARCANE_AGENT_NODE_B",AID)]:
            with patch.dict(a.os.environ,{**CFG,key:value},clear=True):
                self.assertEqual(a.collect()["reason"],"invalid_admin_configuration")

    def test_exact_tailnet_tls_name_paired_with_media_ip(self):
        with patch.dict(a.os.environ,{**CFG,"ARCANE_INVENTORY_ADDRESS":"100.80.0.31","ARCANE_INVENTORY_TLS_NAME":"node-d.example.ts.net"},clear=True):
            self.assertEqual(a.config()["address"],"100.80.0.31")
        with patch.dict(a.os.environ,{**CFG,"ARCANE_INVENTORY_TLS_NAME":"node-d.example.ts.net"},clear=True):
            self.assertEqual(a.collect()["reason"],"invalid_admin_configuration")

    def test_spec_relative_paths_and_version(self):
        self.assertTrue(a.spec_valid(SPEC))
        for version in ("3.2.1","v3.2.1","3.2.2","3.3.0","4.0.0","10.0.0"):
            self.assertTrue(a.spec_valid({**SPEC,"info":{"version":version}}))
        for version in ("3.2.1-beta","3.2.1\n"):
            self.assertTrue(a.spec_valid({**SPEC,"info":{"version":version}}))
        for path in SPEC["paths"]:
            self.assertFalse(a.spec_valid({**SPEC,"info":{"version":"3.2.1"},"paths":{p:v for p,v in SPEC["paths"].items() if p!=path}}))
        self.assertFalse(a.spec_valid({**SPEC,"paths":{"/agents":{"post":{}}}}))

    def test_fixed_get_and_no_secret_before_tls(self):
        with patch.dict(a.os.environ,CFG,clear=True): c=a.config()
        conn=MagicMock();conn.getresponse.return_value.status=302
        with patch.object(a,"FixedTLSConnection",return_value=conn):
            self.assertEqual(a.read(c,"spec")["reason"],"redirect_refused")
        self.assertNotIn("X-Api-Key",conn.request.call_args.kwargs["headers"])
        conn.reset_mock()
        conn.connect.side_effect=ssl.SSLCertVerificationError("secret")
        with patch.object(a,"FixedTLSConnection",return_value=conn):
            self.assertEqual(a.read(c,"agents")["reason"],"tls_verification_failed")
        conn.request.assert_not_called()
        with self.assertRaises(ValueError): a.read(c,"projects","0")
        with self.assertRaises(ValueError): a.read(c,"secrets")

    def test_pinned_address(self):
        with patch.dict(a.os.environ,CFG,clear=True): c=a.config()
        ctx=MagicMock();raw=MagicMock()
        with patch.object(a.socket,"create_connection",return_value=raw) as connect:
            a.FixedTLSConnection(c,ctx).connect()
        connect.assert_called_once_with(("100.80.0.32",443),timeout=5)
        ctx.wrap_socket.assert_called_once_with(raw,server_hostname="arcane.example.org")

    def test_unknown_spec_prevents_key_requests(self):
        with patch.dict(a.os.environ,CFG,clear=True),patch.object(a,"read",return_value={"status":"ok","value":{"paths":{}}}) as read:
            result=a.collect()
        self.assertEqual(result["reason"],"unsupported_api_contract")
        self.assertEqual(read.call_count,1)

    def test_project_only_allowlisted_fields_and_scope(self):
        r=a.project("containers",page([{"id":"a"*64,"environmentId":AID,"names":["/demo"],
             "labels":{"com.docker.compose.project":"demo","secret":"never"},"command":"secret","state":"running"}]),AID)
        self.assertEqual(r["items"][0]["compose_project"],"demo")
        self.assertNotIn("secret",json.dumps(r))
        r=a.project("containers",page([{"id":"a"*64,"environmentId":"0"}]),AID)
        self.assertEqual(r["status"],"partial")
        self.assertEqual(r["items"],[])

    def test_pagination_and_duplicate(self):
        v=page([{"id":AID,"name":"media"}]);v["pagination"]["hasNextPage"]=True
        self.assertEqual(a.project("agents",v)["status"],"partial")
        self.assertEqual(a.project("agents",page([{"id":AID},{"id":AID}]))["reason"],"duplicate_identity")

    def test_collect_candidate_only(self):
        values={"spec":{**SPEC,"info":{"version":"3.2.1"}},"agents":page([{"id":AID,"name":"media","agentHost":{"hostname":"node-d"},"apiUrl":"secret"}]),
                "projects":{"success":True,"data":[{"id":PID,"name":"demo","envContent":"secret"}]},
                "containers":page([{"id":"a"*64,"names":["/demo"],"labels":{"com.docker.compose.project":"demo"},"state":"running"}])}
        with patch.dict(a.os.environ,CFG,clear=True),patch.object(a,"read",side_effect=lambda c,k,agent=None:{"status":"ok","value":values[k]}):
            result=a.collect()
        self.assertEqual(result["status"],"ok")
        self.assertEqual(result["version"],"3.2.1")
        row=result["agents"][0]
        self.assertEqual(row["host_identity"],"hostname_match_candidate")
        self.assertEqual(row["containers"]["items"][0]["project_candidate"],PID)
        self.assertNotIn("secret",json.dumps(result))

    def test_onboarded_agent_is_mapped_only_by_a_shared_container_id(self):
        # Host parity (review 2026-12-20): an onboarded Docker host gets its Arcane agent without configuration,
        # proven by a container ID both sides report; no shared ID, ambiguity or no Docker maps nothing.
        import core
        import onboarding
        other="99999999-2222-3333-4444-555555555555"
        agents=[{"id":AID,"name":"media","agentHost":{"hostname":"node-d"}},{"id":other,"name":"vm","agentHost":{"hostname":"guest-x"}}]
        theirs={AID:["a"*64],other:["b"*64,"c"*64]}
        def read(c,k,agent=None):
            if k=="spec": return {"status":"ok","value":SPEC}
            if k=="agents": return {"status":"ok","value":page(agents)}
            if k=="projects": return {"status":"ok","value":{"success":True,"data":[]}}
            if agent not in c["mapping"]: raise ValueError("unknown_configured_agent")
            return {"status":"ok","value":page([{"id":i,"names":["/x"],"labels":{},"state":"running"} for i in theirs[agent]])}
        regs=[{"alias":"fresh-vm","state":"verified"}]
        def run(host,argv,timeout=None):
            self.assertEqual(argv,["docker","ps","-aq","--no-trunc"])
            return {"exit_code":0,"output":host_ids+"\n"}
        common=(patch.dict(a.os.environ,CFG,clear=True),patch.object(a,"read",side_effect=read),
                patch.object(onboarding,"enabled",return_value=True),patch.object(onboarding,"registered",return_value=regs),
                patch.object(core,"onboarded_entry",return_value={"alias":"fresh-vm"}),
                patch.object(core,"docker_absent",return_value=False),patch.object(core,"run",side_effect=run))
        def collect():
            with common[0],common[1],common[2],common[3],common[4],common[5],common[6]:
                return {r["id"]:r for r in a.collect()["agents"]}
        host_ids="c"*64+"\n"+"d"*64
        rows=collect()
        self.assertEqual((rows[other]["host_candidate"],rows[other]["host_identity"]),("fresh-vm","container_id_match"))
        self.assertEqual(rows[AID]["host_identity"],"hostname_match_candidate")  # configured agent unchanged
        host_ids="d"*64  # nothing shared: no mapping
        self.assertEqual(collect()[other]["inventory_status"],"not_selected")
        host_ids="a"*64  # shares only with the configured agent's daemon: never re-bound
        self.assertEqual(collect()[other]["inventory_status"],"not_selected")

    def test_invalid_contract_is_sanitized_and_never_authenticates(self):
        for version,expected in [("3.2.2","3.2.2"),("secret-value",None),([],None)]:
            spec={**SPEC,"info":{"version":version},"paths":{}}
            with patch.dict(a.os.environ,CFG,clear=True),patch.object(a,"read",return_value={"status":"ok","value":spec}) as read:
                result=a.collect()
            self.assertEqual(result,{"status":"partial","reason":"unsupported_api_contract","observed_version":expected})
            self.assertEqual(read.call_count,1)

    def test_future_version_incompatible_response_is_not_success(self):
        spec={**SPEC,"info":{"version":"99.0.0"}}
        with patch.dict(a.os.environ,CFG,clear=True),patch.object(a,"read",side_effect=[{"status":"ok","value":spec},{"status":"ok","value":{"success":True,"data":{}}}]) as read:
            self.assertEqual(a.collect()["reason"],"invalid_envelope")
        self.assertEqual(read.call_count,2)
