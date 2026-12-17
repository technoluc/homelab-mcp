import json
import unittest
from unittest.mock import patch
import topology_ops as t

class TopologyDiscoveryTests(unittest.TestCase):
    def test_direct_mcp_probe_fixed_scope(self):
        from unittest.mock import MagicMock
        with patch.object(t.socket,'create_connection',return_value=MagicMock()) as connect:
            self.assertEqual(t.direct_tcp('192.168.40.14',8006)['status'],'ok')
            connect.assert_called_once_with(('192.168.40.14',8006),timeout=3)
            with self.assertRaises(ValueError): t.direct_tcp('169.254.169.254',80)

    def test_fixed_candidates_and_routes(self):
        with patch.object(t.diagnostics,"network_diagnose",return_value={
            "status":"ok","route":{"exit_code":0,"output":"192.168.40.14 dev tailscale0 table 52\nsecret"},
            "tcp_ms":88,"secret":"never return"}):
            result=t.route_probe("paas-1","192.168.40.14")
        self.assertEqual(result,{"status":"ok","route_interface":"tailscale0","tcp_ms":88})

    def test_virtualization_no_raw_error(self):
        with patch.object(t.core,"run",return_value={"exit_code":0,"output":"lxc\n"}):
            self.assertEqual(t.virtualization("node-a"),{"status":"ok","kind":"lxc"})
        with patch.object(t.core,"run",return_value={"exit_code":1,"output":"none"}):
            self.assertEqual(t.virtualization("paas-2")["kind"],"none")
        with patch.object(t.core,"run",return_value={"exit_code":0,"output":"unexpected secret"}):
            self.assertEqual(t.virtualization("paas-2"),{"status":"unknown","kind":None})

    def test_arcane_projection_never_returns_raw_spec(self):
        result={"status":"ok","version":"3.0.1","get_paths":["/api/agents"],"secret":"not retained"}
        with patch.object(t.core,"run",return_value={"exit_code":0,"output":json.dumps(result)}):
            value=t.arcane_spec()
        self.assertEqual(value["get_paths"],["/api/agents"])
        self.assertNotIn("secret",json.dumps(value))
        result["get_paths"]=["/api/secrets"]
        with patch.object(t.core,"run",return_value={"exit_code":0,"output":json.dumps(result)}):
            self.assertEqual(t.arcane_spec()["status"],"unknown")

    def test_actual_documentation_probe_projects_only_get_paths(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import MagicMock
        conn=MagicMock()
        response=conn.getresponse.return_value
        response.status=200
        response.read.return_value=json.dumps({
            "info":{"version":"3.1.0","description":"secret"},
            "servers":[{"url":"https://untrusted.example/api"}],
            "paths":{"/agents/{agentId}/projects":{"get":{}},
                     "/api/agents/{agentId}/containers":{"post":{}},
                     "/environments":{"get":{}},
                     "/api/secrets":{"get":{}}}}).encode()
        out=StringIO()
        with patch("http.client.HTTPConnection",return_value=conn) as http, redirect_stdout(out):
            exec(t.SPEC_PROBE,{})
        http.assert_called_once_with("127.0.0.1",3552,timeout=4)
        conn.request.assert_called_once_with("GET","/api/openapi.json",headers={"Accept":"application/json","Accept-Encoding":"identity"})
        value=json.loads(out.getvalue())
        self.assertEqual(value["status"],"ok")
        self.assertEqual(value["get_paths"],["/api/agents/{id}/projects","/api/environments"])
        self.assertNotIn("secret",out.getvalue())

    def test_actual_documentation_probe_refuses_redirect(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import MagicMock
        conn=MagicMock()
        conn.getresponse.return_value.status=302
        out=StringIO()
        with patch("http.client.HTTPConnection",return_value=conn), redirect_stdout(out):
            exec(t.SPEC_PROBE,{})
        self.assertEqual(json.loads(out.getvalue())["status"],"failed")
        conn.request.assert_called_once()
        conn.getresponse.return_value.read.assert_not_called()

    def test_arcane_spec_only_if_manager_running(self):
        with patch.object(t,"direct_tcp",return_value={"status":"ok"}), patch.object(t,"route_probe",return_value={"status":"ok"}), \
             patch.object(t,"virtualization",return_value={"status":"ok","kind":"kvm"}), \
             patch.object(t,"arcane_manager",return_value={"status":"unknown"}), \
             patch.object(t,"arcane_spec") as spec:
            result=t.discover()
        spec.assert_not_called()
        self.assertEqual(len(result["proxmox_nodes"]),5)
        self.assertEqual(len(result["guests"]),6)
        self.assertEqual(result["status"],"partial")
        self.assertTrue(all(x["identity_status"]=="historical_candidate" for x in result["proxmox_nodes"]))
        self.assertTrue(all(x["placement_status"]=="historical_candidate_only" for x in result["guests"]))
        lab=next(x for x in result["guests"] if x["host"]=="node-a")
        self.assertEqual(lab["type_consistency"],"conflicting")
        self.assertEqual(lab["historical_vmid"],307)
        self.assertEqual(result["arcane"]["authenticated_inventory"],"not_configured")

    def test_arcane_manager_exact_identity(self):
        c={"name":"/arcane","id":"a"*64,"image":"ghcr.io/getarcaneapp/manager:latest","running":True,"health":"healthy",
           "ports":{"3552/tcp":[{"HostIp":"0.0.0.0","HostPort":"3552"}]}}
        with patch.object(t.diagnostics,"docker_inspect",return_value={"status":"ok","container":c}):
            self.assertTrue(t.arcane_manager()["running"])
            self.assertTrue(t.arcane_manager()["loopback_port_observed"])
        c["image"]="unrelated/manager:latest"
        with patch.object(t.diagnostics,"docker_inspect",return_value={"status":"ok","container":c}):
            self.assertEqual(t.arcane_manager()["status"],"unknown")

    def test_spec_skipped_when_binding_unverified(self):
        with patch.object(t,"direct_tcp",return_value={"status":"ok"}), patch.object(t,"route_probe",return_value={"status":"ok"}), patch.object(t,"virtualization",return_value={"status":"ok","kind":"kvm"}), patch.object(t,"arcane_manager",return_value={"status":"ok","running":True,"loopback_port_observed":False}), patch.object(t,"arcane_spec") as spec:
            value=t.discover()
        spec.assert_not_called()
        self.assertEqual(value["arcane"]["api_documentation"]["status"],"unknown")
