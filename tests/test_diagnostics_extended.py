import json,unittest
from unittest.mock import patch
import diagnostics as d
import diagnostics_extended as e

class Extended(unittest.TestCase):
    def test_health_not_collection(self):
        for code,health in [(200,"healthy"),(401,"auth_required"),(403,"auth_required"),(302,"redirect"),(404,"inconclusive"),(405,"inconclusive"),(503,"unhealthy")]:
            with patch("diagnostics.probe",return_value={"status":"ok","http_status":code}):
                result=d.http_probe("paas-2","ether.example.org",443)
                self.assertEqual(result["collection_status"],"ok")
                self.assertEqual(result["health"],health)
        self.assertEqual(d.combined_health(["auth_required","unhealthy"]),"unhealthy")
    def test_scripts_compile(self):
        for script in (d.HEALTH,e.MOUNTS,e.TRAEFIK):
            compile(script,"remote","exec")
    @patch("diagnostics_extended.run")
    def test_mount_no_arbitrary_args(self,run):
        for name in ("--help.mount","a;id.mount","/etc/shadow.mount","foo.service"):
            with self.assertRaises(ValueError): e.mount_diagnose("paas-2",name)
        run.assert_not_called()
        run.return_value={"exit_code":0,"output":'{"status":"partial","health":"unhealthy","mounts":[]}'}
        r=e.mount_diagnose("node-d","data.mount")
        self.assertEqual(r["health"],"unhealthy")
        self.assertEqual(run.call_args.args[1],["python3","-I","-c",e.MOUNTS,json.dumps(["data.mount",d.policy()[0]])])
        self.assertFalse(run.call_args.kwargs["elevate"])
    @patch("diagnostics_extended.proxy_stream")
    def test_traefik_elevation_and_domain(self,remote):
        with self.assertRaises(ValueError): e.traefik_config("paas-2","https://example.com")
        remote.assert_not_called()
        remote.side_effect=[{"status":"failed","reason":"docker_socket_permission"},{"status":"partial","health":"unknown"}]
        r=e.traefik_config("node-c","ether.example.org")
        self.assertTrue(r["elevated"])
        self.assertEqual([c.kwargs["elevate"] for c in remote.call_args_list],[False,True])
    @patch("diagnostics.run")
    def test_system_numeric(self,run):
        checks={"memory":{"status":"ok","used_pct":50},"disk":{"status":"ok","mounts":[{"used_pct":95}]},"pressure":{"status":"ok","data":{"cpu":{"some":{"avg10":12.98}}}},"failed_units":{"status":"ok","count":1},"zombies":{"status":"ok","count":0}}
        run.return_value={"exit_code":0,"output":json.dumps(checks)}
        r=d.system_health("paas-1")
        self.assertEqual(r["collection_status"],"ok")
        self.assertEqual(r["health"],"degraded")
        self.assertEqual(set(r["findings"]),{"failed_systemd_units","high_disk_usage","cpu_pressure"})

    @patch("diagnostics.run")
    def test_system_full_io_and_memory_pressure(self,run):
        psi={"cpu":{"some":{"avg10":1.0}},"io":{"some":{"avg10":95.0},"full":{"avg10":89.5,"avg60":88.0}},"memory":{"some":{"avg10":0.5},"full":{"avg10":0.0,"avg60":0.0}}}
        checks={"memory":{"status":"ok","used_pct":40},"disk":{"status":"ok","mounts":[]},"pressure":{"status":"ok","data":psi},"failed_units":{"status":"ok","count":0},"zombies":{"status":"ok","count":0}}
        run.return_value={"exit_code":0,"output":json.dumps(checks)}
        r=d.system_health("node-a")
        self.assertEqual(r["findings"],["io_pressure"])
        self.assertEqual((r["checks"]["pressure"]["status"],r["checks"]["pressure"]["assessment"]),("ok","degraded"))
        self.assertEqual(r["checks"]["failed_units"]["assessment"],"ok")

    @patch("diagnostics.run")
    def test_io_pressure_without_busy_device_or_blocked_task_is_unexplained(self,run):
        checks={"cpu":{"status":"ok","usage_pct":10,"iowait_pct":2.0},"memory":{"status":"ok","used_pct":40},"disk":{"status":"ok","mounts":[]},
                "pressure":{"status":"ok","data":{"io":{"full":{"avg10":95.0,"avg60":94.0}}}},"failed_units":{"status":"ok","count":0,"units":[]},
                "zombies":{"status":"ok","count":0},"blocked":{"status":"ok","count":0,"nfs_or_rpc_waits":0},
                "disk_io":{"status":"ok","devices":[{"device":"sda","util_pct":2.0}]},
                "io_cgroups":{"status":"ok","top":[{"cgroup":"system.slice/docker-abc.scope","full_avg10":90.0,"full_avg60":88.0}]}}
        run.return_value={"exit_code":0,"output":json.dumps(checks)}
        r=d.system_health("node-a")
        self.assertEqual(r["findings"],["io_pressure","io_pressure_unexplained"])
        self.assertEqual(r["correlations"][0]["top_cgroups"][0]["cgroup"],"system.slice/docker-abc.scope")
        self.assertFalse(r["correlations"][0]["container_scope_limited"])

    @patch("diagnostics.guest_placement",return_value={"id":"pve-guest:1:307","vmid":307,"guest_type":"lxc","node":"hv-2"})
    @patch("diagnostics.run")
    def test_unexplained_io_in_lxc_points_to_the_proxmox_node(self,run,_guest):
        checks={"cpu":{"status":"ok","usage_pct":10,"iowait_pct":2.0},"memory":{"status":"ok","used_pct":40},"disk":{"status":"ok","mounts":[]},
                "pressure":{"status":"ok","data":{"io":{"full":{"avg10":95.0,"avg60":94.0}}}},"failed_units":{"status":"ok","count":0,"units":[]},
                "zombies":{"status":"ok","count":0},"blocked":{"status":"ok","count":0,"nfs_or_rpc_waits":0},
                "disk_io":{"status":"ok","devices":[]},
                "io_cgroups":{"status":"ok","top":[],"container":"lxc","container_scope_limited":True}}
        run.return_value={"exit_code":0,"output":json.dumps(checks)}
        corr=d.system_health("node-a")["correlations"][0]
        self.assertTrue(corr["container_scope_limited"])
        self.assertEqual(corr["proxmox_guest"]["node"],"hv-2")
        self.assertIn("hv-2",corr["suggestion"])

    @patch("diagnostics.run")
    def test_failed_mount_with_io_stall_is_correlated(self,run):
        psi={"io":{"full":{"avg10":95.2,"avg60":94.0}}}
        checks={"cpu":{"status":"ok","usage_pct":30,"iowait_pct":25.0},"memory":{"status":"ok","used_pct":40},"disk":{"status":"ok","mounts":[]},
                "pressure":{"status":"ok","data":psi},"failed_units":{"status":"ok","count":1,"units":["data.mount"]},"zombies":{"status":"ok","count":0},
                "blocked":{"status":"ok","count":0,"nfs_or_rpc_waits":0},"disk_io":{"status":"ok","devices":[{"device":"sda","util_pct":97.0}]}}
        run.return_value={"exit_code":0,"output":json.dumps(checks)}
        r=d.system_health("node-a")
        self.assertEqual(set(r["findings"]),{"failed_systemd_units","io_pressure","high_iowait","failed_mount_with_io_stall","device_saturated"})
        self.assertEqual((r["correlations"][0]["busy_devices"],r["correlations"][0]["evidence"]),(["sda"],"suspected"))
        self.assertEqual(r["checks"]["disk_io"]["assessment"],"degraded")
        self.assertEqual(r["checks"]["cpu"]["assessment"],"degraded")
        self.assertEqual(r["correlations"][0]["units"],["data.mount"])
        self.assertIn("mount_diagnose",r["correlations"][0]["suggestion"])
        self.assertEqual(r["health"],"degraded")

    @patch("diagnostics_extended.remote")
    def test_mount_failed_sudo_retry_explains_journal_access(self,remote):
        remote.side_effect=[{"status":"partial","health":"unhealthy","mounts":[{"journal_permission_denied":True}]},{"status":"failed"}]
        r=e.mount_diagnose("node-a","data.mount")
        self.assertTrue(r["sudo_retry_failed"])
        self.assertIn("systemd-journal",r["journal_note"])

    @patch("diagnostics_extended.remote")
    def test_mount_failed_while_nfs_answers_is_likely_transient(self,remote):
        remote.return_value={"status":"ok","health":"unhealthy","mounts":[{"unit":"data.mount","health":"unhealthy","journal_available":True,
                             "nfs":{"status":"ok","rpc":{"status":"ok","nfs_version":4}}}]}
        r=e.mount_diagnose("node-a","data.mount")
        m=r["mounts"][0]
        self.assertEqual(m["assessment"],"likely_transient_failure")
        self.assertIn("approve",m["next_step"])
        remote.assert_called_once()

    def test_mount_script_compiles_and_has_rpc_and_risk(self):
        compile(e.MOUNTS,"<mounts>","exec")
        self.assertIn('"rpcinfo","-T","tcp"',e.MOUNTS)
        self.assertIn("network_mount_without_nofail",e.MOUNTS)

    @patch("diagnostics_extended.remote")
    def test_mount_journal_permission_retry(self,remote):
        remote.side_effect=[{"status":"partial","health":"unhealthy","mounts":[{"journal_permission_denied":True}]},{"status":"ok","health":"unhealthy","mounts":[{"journal_available":True}]}]
        r=e.mount_diagnose("node-d","data.mount")
        self.assertTrue(r["elevated_retry"])
        self.assertEqual(r["status"],"ok")
        self.assertEqual([c.kwargs.get("elevate",False) for c in remote.call_args_list],[False,True])

    def test_traefik_projection_drops_sensitive_labels(self):
        import contextlib,io,sys
        from types import SimpleNamespace
        cid="a"*64
        labels={"traefik.http.routers.ether.rule":"Host(\x60ether.example.org\x60)",
                "traefik.http.routers.ether.middlewares":"login",
                "traefik.http.routers.ether.service":"ether",
                "traefik.http.services.ether.loadbalancer.server.port":"32400",
                "traefik.http.middlewares.login.basicauth.users":"user:SECRET_TEST_HASH",
                "traefik.http.middlewares.login.forwardauth.address":"https://user:SECRET_TEST_PASS@example.org",
                "other":"SECRET_TEST_OTHER"}
        buf=io.StringIO()
        with patch.object(sys,"argv",["remote",json.dumps("ether.example.org")]),patch("resource.setrlimit"),patch("subprocess.run",side_effect=[SimpleNamespace(returncode=0,stdout=cid,stderr=""),SimpleNamespace(returncode=0,stdout=json.dumps(labels),stderr="")]),patch("os.path.realpath",side_effect=lambda p:p),patch("os.listdir",side_effect=FileNotFoundError),contextlib.redirect_stdout(buf):
            exec(compile(e.TRAEFIK,"remote","exec"),{})
        raw=buf.getvalue()
        data=json.loads(raw)
        self.assertNotIn("SECRET_TEST",raw)
        self.assertEqual(data["routers"][0]["hosts"],["ether.example.org"])
        self.assertEqual(data["services"][0]["port"],32400)
        self.assertEqual(data["middlewares"][0]["types"],["basicauth","forwardauth"])
        self.assertEqual(data["status"],"partial")

    @patch("diagnostics_extended.remote")
    def test_missing_failed_mount_journal_retries_once(self,remote):
        remote.side_effect=[{"status":"partial","health":"unhealthy","mounts":[{"health":"unhealthy","journal_available":False}]},{"status":"partial","health":"unhealthy","mounts":[{"health":"unhealthy","journal_available":False}]}]
        r=e.mount_diagnose("node-a","data.mount")
        self.assertTrue(r["elevated_retry"])
        self.assertEqual(remote.call_count,2)
    def test_docker_memory_cap_after_cli(self):
        self.assertGreater(e.TRAEFIK.index("RLIMIT_AS"),e.TRAEFIK.index('["docker","container","inspect"'))

    def test_proxy_pages_large_and_consistent(self):
        import contextlib,io,sys
        from types import SimpleNamespace
        cid='a'*64
        labels={}
        for n in range(220):
            name=f'router-{n:03d}'
            labels[f'traefik.http.routers.{name}.rule']=f'Host(`{name}.example.invalid`)'
            labels[f'traefik.http.routers.{name}.service']=name
            labels[f'traefik.http.services.{name}.loadbalancer.server.port']='8080'
            labels[f'traefik.http.middlewares.{name}.basicauth.users']='SECRET_TEST_HASH'
        pages=[]
        def fetch(offset,inventory=False):
            buf=io.StringIO()
            arg={'domain':None,'inventory_only':inventory,'offset':offset}
            with patch.object(sys,'argv',['remote',json.dumps(arg)]),patch('resource.setrlimit'),patch('subprocess.run',side_effect=[SimpleNamespace(returncode=0,stdout=cid,stderr=''),SimpleNamespace(returncode=0,stdout=json.dumps(labels),stderr='')]),patch('os.path.realpath',side_effect=lambda p:p),patch('os.listdir',return_value=[]),contextlib.redirect_stdout(buf):
                exec(compile(e.TRAEFIK,'remote','exec'),{})
            raw=buf.getvalue()
            self.assertLessEqual(len(raw.encode()),48*1024)
            self.assertNotIn('SECRET_TEST',raw)
            page=json.loads(raw);pages.append(page)
            return page
        first=fetch(0)
        self.assertIsNotNone(first['projection_page']['next_offset'])
        result=e.assemble_proxy_pages(first,fetch)
        self.assertEqual(result['status'],'ok')
        self.assertTrue(result['projection_complete'])
        self.assertGreater(len(pages),1)
        self.assertEqual(result['projection_returned'],dict.fromkeys(e.PROJECTION_KEYS,220))
        self.assertEqual(len({r['name'] for r in result['routers']}),220)
        def drift(offset):
            p=fetch(offset);p['projection_page']['digest']='f'*64;return p
        result=e.assemble_proxy_pages(first,drift)
        self.assertEqual(result['status'],'partial')
        self.assertFalse(result['projection_complete'])
        self.assertIn('proxy_projection_incomplete',result['warnings'])
        result=e.assemble_proxy_pages(first,lambda offset:{'status':'unknown'})
        self.assertFalse(result['projection_complete'])
        result=e.assemble_proxy_pages(fetch(0,True),lambda offset:fetch(offset,True),True)
        self.assertTrue(result['projection_complete'])
        self.assertEqual(result['projection_totals'],dict.fromkeys(e.PROJECTION_KEYS,220))
        self.assertEqual(result['projection_returned'],{'routers':220,'services':0,'middlewares':0})

    def test_proxy_one_pass_large_inventory_and_digest(self):
        import contextlib,io,sys,tempfile
        from pathlib import Path
        from types import SimpleNamespace
        ids=[f'{i:064x}' for i in range(121)]
        hosts=[f'host-{i}.example.invalid' for i in range(27)]
        labels=[{'traefik.http.routers.r'+str(i)+'.rule':'Host('+','.join('`'+h+'`' for h in hosts)+')','traefik.http.middlewares.login.basicauth.users':'SECRET_TEST_HASH'} for i in range(len(ids))]
        results=[SimpleNamespace(returncode=0,stdout='\n'.join(ids),stderr='')]+[SimpleNamespace(returncode=0,stdout='\n'.join(json.dumps(x) for x in labels[i:i+20]),stderr='') for i in range(0,len(ids),20)]
        buf=io.StringIO()
        with patch.object(sys,'argv',['remote',json.dumps({'stream':True,'inventory_only':True})]),patch('resource.setrlimit'),patch('subprocess.run',side_effect=results) as run,patch('os.path.realpath',side_effect=lambda p:p),patch('os.listdir',return_value=[]),contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as done: exec(compile(e.TRAEFIK,'remote','exec'),{})
            self.assertEqual(done.exception.code,0)
        self.assertEqual(run.call_count,len(results))
        raw=buf.getvalue();self.assertNotIn('SECRET_TEST',raw);self.assertGreater(len(raw),65536)
        frames=[e.proxy_frame(line) for line in raw.splitlines()]
        self.assertEqual(e.assemble_proxy_records(frames,True)['projection_returned']['routers'],121)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'fixture.txt';path.write_text(raw)
            with patch('core.DATA',Path(d)/'data'),patch('core.ssh_command',return_value=[sys.executable,'-c','import sys;sys.stdout.buffer.write(open(sys.argv[1],"rb").read())',str(path)]) as ssh:
                result=e.traefik_config('node-c',inventory_only=True)
            self.assertEqual(ssh.call_count,1)
        self.assertTrue(result['projection_complete']);self.assertEqual(result['status'],'ok')
        self.assertEqual(result['routers'][0]['hosts'],hosts)
        self.assertEqual(result['projection_totals']['middlewares'],121)
        with self.assertRaises(ValueError):e.assemble_proxy_records(frames[:-1],True)
        frames[1][2]['name']='changed'
        with self.assertRaises(ValueError):e.assemble_proxy_records(frames,True)

    def test_proxy_reads_more_than_32_regular_files_and_backends(self):
        import contextlib,io,sys,tempfile,os
        from pathlib import Path
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);names=[]
            for i in range(40):
                name=f'file-{i}.json';names.append(name)
                data={'http':{'routers':{f'r{i}':{'rule':f'Host(`r{i}.example.invalid`)'}},'services':{f's{i}':{'loadBalancer':{'servers':[{'url':f'http://backend-{j}:8080'} for j in range(25)]}}}}}
                (root/name).write_text(json.dumps(data))
            native_open=os.open;buf=io.StringIO()
            with patch.object(sys,'argv',['remote',json.dumps({'stream':True})]),patch('resource.setrlimit'),patch('subprocess.run',return_value=SimpleNamespace(returncode=0,stdout='',stderr='')),patch('os.path.realpath',side_effect=lambda p:p),patch('os.listdir',return_value=names),patch('os.open',side_effect=lambda p,flags:native_open(root/Path(p).name,flags)),contextlib.redirect_stdout(buf):
                with self.assertRaises(SystemExit):exec(compile(e.TRAEFIK,'remote','exec'),{})
        result=e.assemble_proxy_records([e.proxy_frame(line) for line in buf.getvalue().splitlines()],False)
        self.assertEqual(result['status'],'ok')
        self.assertEqual(len(result['routers']),40)
        self.assertEqual(len(result['services']),40)
        self.assertTrue(all(len(s['backends'])==25 for s in result['services']))


class NodeIoStepTests(unittest.TestCase):
    def test_next_step_only_when_the_cluster_slot_is_configured(self):
        import proxmox_ops
        guest={"id":"pve:1:307","vmid":307,"node":"hv-2","identity":"confirmed"}
        with patch.object(proxmox_ops,"config",return_value=None):
            self.assertIsNone(d.node_io_step(guest))
        with patch.object(proxmox_ops,"config",return_value={"node":"hv-4"}):
            step=d.node_io_step(guest)
        self.assertEqual((step["tool"],step["arguments"]),("proxmox_node_io",{"cluster_slot":"1","node":"hv-2"}))
        self.assertIn("reconnect",step["tool_note"])
