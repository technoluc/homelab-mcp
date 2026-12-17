import json
import ssl
import unittest
from unittest.mock import MagicMock, patch
import proxmox_ops as p

CFG={"PVE_CLUSTER_1_TRANSPORT":"api","PVE_CLUSTER_1_ENABLED":"true","PVE_CLUSTER_1_NODE":"hv-4",
     "PVE_CLUSTER_1_EXPECTED_NAME":"test-cluster","PVE_CLUSTER_1_TLS_NAME":"hv-4.example.test",
     "PVE_CLUSTER_1_TOKEN_ID":"homelab@pve!inventory",
     "PVE_CLUSTER_1_TOKEN_SECRET":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
     "PVE_CLUSTER_1_CA_MODE":"cluster"}
ROWS=[{"type":"cluster","name":"test-cluster","quorate":1,"secret":"omit"},
      {"type":"node","name":"hv-4","online":1},
      {"type":"node","name":"hv-2","online":1}]
GUEST={"type":"qemu","vmid":118,"name":"node-c","node":"hv-2","status":"running",
       "description":"secret","template":0}

class ProxmoxTests(unittest.TestCase):
    def test_disabled_has_no_io(self):
        with patch.dict(p.os.environ,{},clear=True), patch.object(p,"get") as get:
            result=p.collect()
        get.assert_not_called()
        self.assertEqual(result["status"],"not_configured")

    def test_config_fixed_scope_and_dedicated_token(self):
        with patch.dict(p.os.environ,CFG,clear=True):
            self.assertEqual(p.config("1")["address"],"192.168.40.14")
            self.assertEqual(p.config("1")["ca_file"],"/run/secrets/pve-cluster-1-ca.pem")
        for key,value in [("NODE","hv-1"),("NODE","169.254.169.254"),("TLS_NAME","https://other"),
                          ("TOKEN_ID","root@pve!inventory"),("TOKEN_SECRET","bad\r\nheader"),("CA_MODE","insecure")]:
            with patch.dict(p.os.environ,{**CFG,"PVE_CLUSTER_1_"+key:value},clear=True):
                self.assertEqual(p.inventory_slot("1")["reason"],"invalid_admin_configuration")

    def test_get_fixed_path_verified_tls_and_no_redirect(self):
        with patch.dict(p.os.environ,CFG,clear=True):
            c=p.config("1")
        conn=MagicMock();resp=conn.getresponse.return_value
        resp.status=302
        ctx=ssl.create_default_context()
        with patch.object(p.ssl,"create_default_context",return_value=ctx) as factory, patch.object(p,"FixedTLSConnection",return_value=conn):
            result=p.get(c,p.PATHS[0])
        factory.assert_called_once_with(cafile="/run/secrets/pve-cluster-1-ca.pem")
        self.assertEqual(result["reason"],"redirect_refused")
        conn.connect.assert_called_once()
        conn.request.assert_called_once()
        self.assertEqual(conn.request.call_args.args,("GET",p.PATHS[0]))
        self.assertTrue(conn.request.call_args.kwargs["headers"]["Authorization"].startswith("PVEAPIToken="))
        resp.read.assert_not_called()
        self.assertNotIn(c["secret"],json.dumps(result))
        with self.assertRaises(ValueError): p.get(c,"/api2/json/nodes/hv-4/qemu/118/status/stop")

    def test_tls_failure_never_sends_credentials(self):
        with patch.dict(p.os.environ,CFG,clear=True):
            c=p.config("1")
        conn=MagicMock()
        conn.connect.side_effect=ssl.SSLCertVerificationError("sensitive exception")
        with patch.object(p.ssl,"create_default_context",return_value=ssl.create_default_context()), patch.object(p,"FixedTLSConnection",return_value=conn):
            result=p.get(c,p.PATHS[0])
        conn.request.assert_not_called()
        self.assertEqual(result,{"status":"failed","reason":"tls_verification_failed"})

    def test_pinned_ip_and_tls_name(self):
        with patch.dict(p.os.environ,CFG,clear=True):
            c=p.config("1")
        ctx=MagicMock();raw=MagicMock()
        with patch.object(p.socket,"create_connection",return_value=raw) as connect:
            conn=p.FixedTLSConnection(c,ctx)
            conn.connect()
        connect.assert_called_once_with(("192.168.40.14",8006),timeout=5)
        ctx.wrap_socket.assert_called_once_with(raw,server_hostname="hv-4.example.test")

    def test_identity_gate_no_guest_read_on_mismatch(self):
        with patch.dict(p.os.environ,CFG,clear=True), patch.object(p,"get",return_value={"status":"ok","rows":[{"type":"cluster","name":"other"}]}) as get:
            result=p.inventory_slot("1")
        get.assert_called_once()
        self.assertEqual(result["reason"],"cluster_identity_mismatch")

    def test_project_guest_migration_candidate_no_raw_data(self):
        with patch.dict(p.os.environ,CFG,clear=True), patch.object(p,"get",side_effect=[
            {"status":"ok","rows":ROWS},{"status":"ok","rows":[GUEST]}]):
            result=p.inventory_slot("1")
        self.assertEqual(result["status"],"ok")
        self.assertEqual(result["guests"][0]["node"],"hv-2")
        self.assertEqual(result["guests"][0]["host_candidate"],"node-c")
        self.assertEqual(result["guests"][0]["host_identity"],"historical_id_type_name_match_only")
        self.assertNotIn("secret",json.dumps(result))
        self.assertEqual(result["coverage"],"token_visible_only")

    def test_duplicate_ids_and_cross_cluster_do_not_join(self):
        cluster={"nodes":[{"name":"hv-2"}]}
        x=p.project_guests([GUEST,GUEST],"1",cluster)
        self.assertEqual(x["guests"],[])
        self.assertEqual(x["reason"],"duplicate_guest_identity")
        x=p.project_guests([GUEST],"2",cluster)
        self.assertIsNone(x["guests"][0]["host_candidate"])
        self.assertEqual(x["guests"][0]["id"],"pve:2:118")

    def test_partial_permission_does_not_claim_absence(self):
        with patch.dict(p.os.environ,CFG,clear=True), patch.object(p,"get",side_effect=[
            {"status":"ok","rows":ROWS},{"status":"failed","reason":"permission_denied","http_status":403}]):
            x=p.inventory_slot("1")
        self.assertEqual(x["status"],"failed")
        self.assertNotIn("guests",x)


class NodeIoTests(unittest.TestCase):
    def guests(self,read,write):
        return [{"type":"lxc","vmid":307,"name":"node-a","node":"hv-2","diskread":read,"diskwrite":write,"description":"secret"},
                {"type":"qemu","vmid":118,"name":"node-c","node":"hv-4","diskread":0,"diskwrite":0}]

    def test_node_io_reports_delay_and_busy_guest_on_that_node_only(self):
        requests={"/api2/json/nodes/hv-2/status":{"status":"ok","data":{"wait":0.32,"cpu":0.1,"loadavg":["4.10","3.2","x"],"secret":"omit"}},
                  "/api2/json/nodes/hv-2/rrddata?timeframe=hour&cf=AVERAGE":{"status":"ok","data":[{"iowait":0.2},{"iowait":0.4},{"iowait":None}]}}
        with patch.dict(p.os.environ,CFG,clear=True), patch.object(p,"NODE_IO_SAMPLE",0), \
             patch.object(p,"_request",side_effect=lambda c,m,path:requests[path]) as request, \
             patch.object(p,"get",side_effect=[{"status":"ok","rows":ROWS},{"status":"ok","rows":self.guests(0,0)},{"status":"ok","rows":self.guests(0,10**12)}]):
            result=p.node_io("1","hv-2")
        self.assertTrue(all(call.args[1]=="GET" for call in request.call_args_list))
        self.assertEqual((result["status"],result["now"]["io_delay_pct"],result["now"]["loadavg"]),("ok",32.0,[4.1,3.2,None]))
        self.assertEqual((result["last_hour"]["io_delay_avg_pct"],result["last_hour"]["io_delay_max_pct"]),(30.0,40.0))
        self.assertEqual([g["vmid"] for g in result["guests"]["top"]],[307])
        self.assertEqual(result["findings"],["high_io_delay","busy_guest"])
        self.assertNotIn("secret",json.dumps(result))
        self.assertFalse(result["mutation_authority"])

    def test_node_io_refuses_unknown_node_and_reports_missing_permission(self):
        with patch.dict(p.os.environ,CFG,clear=True), patch.object(p,"get",return_value={"status":"ok","rows":ROWS}), patch.object(p,"_request") as request:
            self.assertEqual(p.node_io("1","pve9")["status"],"unknown_node")
            request.assert_not_called()
        with self.assertRaises(ValueError):
            p.node_io("1","../etc")
        denied={"status":"failed","reason":"permission_denied","http_status":403}
        with patch.dict(p.os.environ,CFG,clear=True), patch.object(p,"NODE_IO_SAMPLE",0), patch.object(p,"_request",return_value=denied), \
             patch.object(p,"get",side_effect=[{"status":"ok","rows":ROWS},{"status":"ok","rows":self.guests(0,0)},{"status":"ok","rows":self.guests(0,0)}]):
            result=p.node_io("1","hv-2")
        self.assertEqual((result["status"],result["now"]["reason"]),("partial","permission_denied"))
        self.assertIn("Sys.Audit",result["permission_note"])
        self.assertEqual(result["findings"],[])

    def test_disabled_node_io_has_no_network(self):
        with patch.dict(p.os.environ,{},clear=True), patch.object(p,"_request") as request:
            self.assertEqual(p.node_io("1","hv-2")["status"],"not_configured")
            request.assert_not_called()


class GuestMacTests(unittest.TestCase):
    def test_guest_config_macs_only_for_managed_names(self):
        guests=[{"type":"lxc","vmid":307,"name":"node-a","node":"hv-2","template":False,"host_candidate":None},
                {"type":"qemu","vmid":200,"name":"other","node":"hv-2","template":False,"host_candidate":None}]
        config={"status":"ok","data":{"net0":"name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,ip=dhcp","hostname":"x","description":"BC:24:11:00:00:00"}}
        with patch.object(p,"_request",return_value=config) as request:
            p.add_guest_macs({},guests,{"node-a"})
        self.assertEqual(request.call_count,1)
        self.assertEqual(request.call_args.args[2],"/api2/json/nodes/hv-2/lxc/307/config")
        self.assertEqual(guests[0]["macs"],["bc:24:11:aa:bb:cc"])
        self.assertNotIn("macs",guests[1])


class SshTransportTests(unittest.TestCase):
    ENV={"PVE_CLUSTER_1_ENABLED":"true"}

    def test_fixed_paths_map_to_pvesh_and_others_are_refused(self):
        self.assertEqual(p.pvesh_args("GET","/api2/json/cluster/resources?type=vm"),
                         ["pvesh","get","/cluster/resources","--type","vm","--output-format","json"])
        self.assertEqual(p.pvesh_args("POST","/api2/json/nodes/hv-2/lxc/307/status/reboot"),
                         ["pvesh","create","/nodes/hv-2/lxc/307/status/reboot","--output-format","json"])
        self.assertEqual(p.pvesh_args("GET","/api2/json/nodes/hv-2/tasks/UPID%3Ahv-2%3A1%3A2%3A3%3Avzreboot%3A307%3Aroot%40pam%3A/status")[2],
                         "/nodes/hv-2/tasks/UPID:hv-2:1:2:3:vzreboot:307:root@pam:/status")
        for method,path in (("GET","/api2/json/access/users"),("POST","/api2/json/nodes/hv-2/lxc/307/config"),
                            ("POST","/api2/json/nodes/hv-2/lxc/307/status/destroy"),("GET","/api2/json/nodes/hv-2;rm/status")):
            with self.assertRaises(ValueError): p.pvesh_args(method,path)

    def test_default_config_is_root_ssh_and_falls_back_to_the_next_node(self):
        with patch.dict(p.os.environ,self.ENV,clear=True):
            c=p.config("1")
        self.assertEqual((c["transport"],c["node"],c["nodes"],c["token_id"]),("ssh","hv-2",["hv-2","hv-4"],"root@pam"))
        answers=[{"exit_code":255,"output":"Host key verification failed."},{"exit_code":0,"output":json.dumps(ROWS)}]
        with patch("core.run",side_effect=answers) as run:
            r=p._request(c,"GET","/api2/json/cluster/status")
        self.assertEqual((r["status"],r["via"]),("ok","hv-4"))
        self.assertEqual([call.args[0] for call in run.call_args_list],["hv-2","hv-4"])
        with patch("core.run",return_value={"exit_code":255,"output":"Permission denied (publickey)."}):
            r=p._request(c,"GET","/api2/json/cluster/status")
        self.assertEqual(r["reason"],"ssh_key_not_authorized")
        self.assertIn("authorized_keys",r["setup"])

    def test_inventory_over_ssh_without_any_token(self):
        rows=[{"type":"cluster","name":"test-cluster","quorate":1},{"type":"node","name":"hv-4","online":1},{"type":"node","name":"hv-2","online":1}]
        answers=[{"exit_code":0,"output":json.dumps(rows)},{"exit_code":0,"output":json.dumps([GUEST])}]
        with patch.dict(p.os.environ,self.ENV,clear=True), patch("core.run",side_effect=answers), patch.object(p,"read_secret") as secret:
            result=p.inventory_slot("1")
        secret.assert_not_called()
        self.assertEqual((result["status"],result["source"],result["cluster"]["name"]),("ok","root_ssh_pvesh","test-cluster"))
        self.assertEqual(result["guests"][0]["vmid"],118)


class NodeCpuSampleTests(unittest.TestCase):
    def test_cpu_and_io_wait_from_two_proc_stat_samples(self):
        out="cpu  100 0 100 700 100 0 0 0 0 0\ncpu  110 0 110 760 120 0 0 0 0 0\n"
        with patch("core.run",return_value={"exit_code":0,"output":out}):
            self.assertEqual(p.node_cpu_sample("hv-2"),{"cpu_pct":20.0,"io_delay_pct":20.0})
        with patch("core.run",return_value={"exit_code":255,"output":""}):
            self.assertIsNone(p.node_cpu_sample("hv-2"))
