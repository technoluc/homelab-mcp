import batch_ops
import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import core, coolify_ops as co

class V05Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        p=patch.object(core,'DATA',Path(t.name))
        p.start()
        self.addCleanup(p.stop)
    def sample(self):
        uuid='fuv25d6wvhc9xmsd7x7t452x'
        old={'name':'/ether-'+uuid,'id':'a'*64,'image_id':'sha256:old','tag':'ether:latest','state':'running','health':'healthy'}
        new=dict(old,id='b'*64,image_id='sha256:new')
        svc={'uuid':uuid,'name':'Ether','server':'home','server_uuid':batch_ops.COOLIFY_SERVERS['paas-2'],'compose_hash':'a'*64,'applications':['ether'],'databases':[]}
        return uuid,svc,old,new
    def test_prepare_only(self):
        u,s,o,n=self.sample()
        with patch.object(co,'service',return_value=s),patch.object(co,'snapshot',return_value=[o]),patch.object(co,'start') as start:
            a=co.prepare_update('paas-2',u)
            self.assertEqual(core.status(a['id'])['state'],'pending')
            self.assertEqual(core.risk_for(a),'disruptive / entire Coolify service stack')
            start.assert_not_called()
    def test_success_requires_activity_and_replacement(self):
        u,s,o,n=self.sample()
        p={'host':'paas-2','uuid':u,'service':s,'before':[o],'timeout':120}
        a=core.prepare_shell('paas-2','id')
        with patch.object(co,'service',return_value=s),patch.object(co,'snapshot',side_effect=[[o],[n]]),patch.object(co,'start',return_value={'activity_id':470}),patch.object(co,'activity',return_value={'status':'finished','exit_code':0,'logs':'Pulling images'}),patch.object(core,'run',return_value={'exit_code':0,'output':n['image_id']}):
            r=co.execute_update(a['id'],p)
        self.assertEqual(r['exit_code'],0)
        self.assertTrue(r['verification']['image_changed'])
        self.assertEqual(core.job_status(a['id'])['stage'],'verified')
    def test_failed_activity_not_success(self):
        u,s,o,n=self.sample()
        p={'host':'paas-2','uuid':u,'service':s,'before':[o],'timeout':120}
        a=core.prepare_shell('paas-2','id')
        with patch.object(co,'service',return_value=s),patch.object(co,'snapshot',return_value=[o]),patch.object(co,'start',return_value={'activity_id':470}),patch.object(co,'activity',return_value={'status':'error','exit_code':1,'logs':'failed'}):
            self.assertNotEqual(co.execute_update(a['id'],p)['exit_code'],0)
    def test_old_container_not_verified(self):
        u,s,o,n=self.sample()
        with patch.object(core,'run',return_value={'exit_code':0,'output':o['image_id']}):
            self.assertFalse(co.verify('paas-2',[o],[o])[0])
    def test_stale_approval_no_start(self):
        u,s,o,n=self.sample()
        p={'host':'paas-2','uuid':u,'service':s,'before':[o],'timeout':120}
        a=core.prepare_shell('paas-2','id')
        with patch.object(co,'service',return_value=s),patch.object(co,'snapshot',return_value=[n]),patch.object(co,'start') as start:
            self.assertNotEqual(co.execute_update(a['id'],p)['exit_code'],0)
            start.assert_not_called()
    def test_notification_once(self):
        a=core.prepare_shell('paas-2','id')
        self.assertFalse(core.claim_notification(a['id'])['claimed'])
        with core.transaction() as db: db.execute("UPDATE actions SET state='succeeded' WHERE id=?",(a['id'],))
        self.assertTrue(core.claim_notification(a['id'])['claimed'])
        self.assertFalse(core.claim_notification(a['id'])['claimed'])
    def test_progress_redaction(self):
        a=core.prepare_shell('paas-2','id')
        core.job_update(a['id'],'running',logs='password=abc123')
        self.assertNotIn('abc123',core.job_status(a['id'])['logs'])

    def test_structured_log_transport(self):
        import json, base64
        payload={'status':'finished','exit_code':0,'logs':'password=abc\nnext'}
        frame=base64.b64encode(('MCP_JSON:'+json.dumps(payload)+'\n').encode()).decode()
        with patch.object(core,'run',return_value={'exit_code':0,'output':'MCP_B64:'+frame+'\n'}):
            self.assertEqual(co.php_json('echo 1;'),payload)
    def test_unhealthy_or_wrong_image_not_verified(self):
        u,s,o,n=self.sample()
        with patch.object(core,'run',return_value={'exit_code':0,'output':n['image_id']}):
            self.assertFalse(co.verify('paas-2',[o],[dict(n,health='unhealthy')])[0])
        with patch.object(core,'run',return_value={'exit_code':0,'output':'sha256:other'}):
            self.assertFalse(co.verify('paas-2',[o],[n])[0])

    def test_large_control_projection_and_incomplete_digest(self):
        import hashlib,json,sys
        rows=[{"uuid":f"service-{i:04}","name":"fixture-"+str(i)+"-"+"x"*160,"server":"home","server_uuid":"serveruuid123","status":"running"} for i in range(500)]
        lines=[json.dumps(["row",i,row],separators=(",",":")) for i,row in enumerate(rows)]
        digest=hashlib.sha256("".join(line+"\n" for line in lines).encode()).hexdigest()
        encoded="".join(co.ROW_MARKER+line+"\n" for line in lines+[json.dumps(["end",len(lines),digest])])
        self.assertGreater(len(encoded),65536)
        fixture=core.DATA/"control.txt";fixture.write_text(encoded)
        with patch.object(core,"ssh_command",return_value=[sys.executable,"-c","import sys;sys.stdout.buffer.write(open(sys.argv[1],'rb').read())",str(fixture)]) as ssh:
            self.assertEqual(co.list_services(),sorted(rows,key=lambda row:(row["name"],row["uuid"])))
            self.assertEqual(ssh.call_count,1)
            self.assertIn("lazyById(100)",ssh.call_args.args[1][-1])
        frames=[co._row_frame(line) for line in encoded.splitlines()]
        with self.assertRaises(RuntimeError):co._assemble_rows(frames[:-1])
        with self.assertRaises(RuntimeError):co._assemble_rows(frames[:1]+frames[2:])
        frames[0]=co._row_frame(co.ROW_MARKER+lines[0].replace("fixture-","changed-"))
        with self.assertRaises(RuntimeError):co._assemble_rows(frames)

    def test_stack_projection_batches_exact_ids_and_rejects_missing(self):
        ids=[f"{i:064x}" for i in range(101)]
        def projected(host,args,**kwargs):
            self.assertIsInstance(kwargs["projection"],core.ProjectedLines)
            if args[1]=="ps":return {"exit_code":0,"projection_complete":True,"projection_records":ids,"truncated":True}
            batch=args[4:];self.assertLessEqual(len(batch),16)
            return {"exit_code":0,"projection_complete":True,"projection_records":[{"id":cid,"name":"/fixture-"+cid,"image_id":"sha256:"+"a"*64,"tag":"fixture:latest","state":"running","health":"none"} for cid in batch]}
        with patch.object(core,"run",side_effect=projected) as run:
            self.assertEqual(len(co.snapshot("node-c","stack12345")),101)
            self.assertEqual(run.call_count,8)
        with patch.object(core,"run",side_effect=[projected("fixture",["docker","ps"],projection=core.ProjectedLines(str,65)),{"exit_code":0,"projection_complete":True,"projection_records":[]}]):
            with self.assertRaises(RuntimeError):co.snapshot("node-c","stack12345")


class ServiceLookupTests(unittest.TestCase):
    def test_unknown_service_is_named_not_a_generic_coolify_failure(self):
        # 0.16.5 live acceptance: an unknown UUID surfaced as "Coolify command failed"; it is a normal lookup miss.
        with patch.object(co, 'php_json', return_value=None):
            with self.assertRaisesRegex(ValueError, 'Unknown Coolify service'):
                co.service('fuv25d6wvhc9xmsd7x7t452x')
