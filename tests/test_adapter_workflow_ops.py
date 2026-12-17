"""Adapter workflow binding tests. All remote I/O mocked; no production execution."""
import hashlib
import json
import batch_ops
import io
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch
from concurrent.futures import ThreadPoolExecutor

import core
import coolify_ops
import file_ops
import proxmox_power as power
import workflow_ops as w

HOST = "node-a"
UUID = "fixture-stack-123"
PATH = "/share/Library/incoming/fixture.bin"
DATA = b"\x00workflow fixture\xff"
SHA = hashlib.sha256(DATA).hexdigest()
PVE_TARGET = {"slot":"1","cluster":"fixture","endpoint":"hv-4","vmid":123,
              "node":"hv-2","type":"qemu","name":"fixture-vm","state":"running","digest":"a"*40}
ATTACHMENT = {"download_url":"https://files.example.invalid/fixture?sig=private-fixture",
              "file_id":"fixture-id","file_name":"fixture.bin"}


class AdapterWorkflowTests(unittest.TestCase):
    def setUp(self):
        sandbox = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(core,"DATA",Path(sandbox)))
        self.enterContext(patch.dict(os.environ,{"OIDC_ISSUER":"https://issuer.invalid","OIDC_OWNER_SUB":"fixture-owner"}))

    def task(self, host, operation, target, **fields):
        return w.open_task(str(uuid.uuid4()),"maintenance",
                           [{"key":"action","host":host,"operation":operation,"target":target,**fields}])["workflow_id"]

    def count(self):
        with core.transaction() as db:
            return db.execute("SELECT count(*) FROM actions").fetchone()[0]

    def test_coolify_scope_timeout_and_duplicate(self):
        task=self.task(HOST,"coolify:update",UUID)
        service={"name":"fixture","applications":["app"],"databases":[],"server_uuid":"fixture-server","compose_hash":"b"*64}
        before=[{"name":"/app-"+UUID,"state":"running"}]
        with patch.object(coolify_ops,"service",return_value=service) as lookup, \
             patch.object(coolify_ops,"snapshot",return_value=before) as snapshot:
            with self.assertRaises(ValueError):
                coolify_ops.prepare_update(HOST,"other-stack",1200,task,"action")
            lookup.assert_not_called()
            a=coolify_ops.prepare_update(HOST,UUID,1200,task,"action")
            with self.assertRaises(w.ExistingAction) as duplicate:
                coolify_ops.prepare_update(HOST,UUID,1200,task,"action")
            self.assertEqual(duplicate.exception.action_id,a["id"])
            with self.assertRaises(ValueError):
                coolify_ops.prepare_update(HOST,UUID,1500,task,"action")
            lookup.assert_called_once_with(UUID)
            snapshot.assert_called_once_with(HOST,UUID)
        self.assertEqual(core.pending_approval(a["id"])["service_uuid"],UUID)
        self.assertEqual(self.count(),1)
        core.decide(a["id"],False)
        self.assertEqual(w.status(task)["state"],"blocked")
        self.assertFalse(core.worker_once())

    def test_proxmox_slot_vmid_operation_and_original_review(self):
        task=self.task("proxmox:1","proxmox:reboot","123")
        with patch.object(power,"configs",return_value=({},{})) as configs, \
             patch.object(power,"observe",return_value=PVE_TARGET) as observe, \
             patch.object(power.pve,"_request") as request:
            for slot,vmid,op in [("2",123,"reboot"),("1",124,"reboot"),("1",123,"stop")]:
                with self.assertRaises(ValueError):
                    power.prepare(slot,vmid,op,task,"action")
            configs.assert_not_called()
            a=power.prepare("1",123,"reboot",task,"action")
            with self.assertRaises(w.ExistingAction) as duplicate:
                power.prepare("1",123,"reboot",task,"action")
            self.assertEqual(duplicate.exception.action_id,a["id"])
            observe.assert_called_once()
            self.assertEqual(core.pending_approval(a["id"])["script"],a["script"])
            self.assertFalse(core.worker_once())
            request.assert_not_called()
        self.assertEqual(self.count(),1)

    def test_download_exact_scope_concurrent_and_owner(self):
        task=self.task("qnap","file:download",PATH)
        with self.assertRaises(ValueError):
            file_ops.prepare_download("qnap",PATH+".other",task,"action")
        with patch.dict(os.environ,{"OIDC_OWNER_SUB":"other"}):
            with self.assertRaises(ValueError):
                file_ops.prepare_download("qnap",PATH,task,"action")
        def attempt(_):
            try:
                return file_ops.prepare_download("qnap",PATH,task,"action")["id"]
            except w.ExistingAction as e:
                return e.action_id
        with ThreadPoolExecutor(max_workers=4) as pool:
            ids=list(pool.map(attempt,range(8)))
        self.assertEqual(len(set(ids)),1)
        self.assertEqual(self.count(),1)
        self.assertIn(PATH,core.pending_approval(ids[0])["script"])
        with self.assertRaises(ValueError):
            file_ops.export_bytes(ids[0])
        core.decide(ids[0],False)
        self.assertEqual(w.status(task)["state"],"blocked")

    def connection(self, data):
        response=io.BytesIO(data)
        response.status=200
        response.getheader=lambda name: str(len(data)) if name=="Content-Length" else None
        conn=Mock()
        conn.getresponse.return_value=response
        return conn

    def test_upload_hash_scope_staging_and_duplicate(self):
        task=self.task("qnap","file:upload",PATH,sha256=SHA)
        conn=self.connection(DATA)
        with patch.dict(os.environ,{"FILE_INGRESS_HOSTS":"files.example.invalid"}), \
             patch("socket.getaddrinfo",return_value=[(None,None,None,None,("8.8.8.8",443))]), \
             patch.object(file_ops,"PinnedHTTPS",return_value=conn) as https:
            for path,sha in [(PATH+".other",SHA),(PATH,"f"*64)]:
                with self.assertRaises(ValueError):
                    file_ops.prepare_upload("qnap",ATTACHMENT,destination_path=path,workflow_id=task,step_key="action",expected_sha256=sha)
            https.assert_not_called()
            a=file_ops.prepare_upload("qnap",ATTACHMENT,destination_path=PATH,workflow_id=task,step_key="action",expected_sha256=SHA)
            with self.assertRaises(w.ExistingAction) as duplicate:
                file_ops.prepare_upload("qnap",ATTACHMENT,destination_path=PATH,workflow_id=task,step_key="action",expected_sha256=SHA)
            self.assertEqual(duplicate.exception.action_id,a["id"])
            https.assert_called_once()
        self.assertEqual((file_ops.staging()/a["id"]).read_bytes(),DATA)
        self.assertEqual(self.count(),1)
        self.assertIn(SHA,core.pending_approval(a["id"])["script"])
        step=w.status(task)["steps"][0]
        self.assertEqual(step["target"],PATH)
        self.assertEqual(step["sha256"],SHA)
        self.assertNotIn("sig=private-fixture",str(core.status(a["id"])))
        self.assertFalse(core.worker_once())

    def test_attached_shell_exact_bytes_and_single_fetch(self):
        data=("# café\r\n"+"# " + "x"*18000+"\r\nprintf 'fixture'\n").encode("utf-8")
        sha=hashlib.sha256(data).hexdigest()
        task=w.open_task(str(uuid.uuid4()),"maintenance",[{"key":"action","host":HOST,"operation":"ssh","script_sha256":sha,"timeout":"86400"}])["workflow_id"]
        conn=self.connection(data)
        with patch.dict(os.environ,{"FILE_INGRESS_HOSTS":"files.example.invalid"}), \
             patch("socket.getaddrinfo",return_value=[(None,None,None,None,("8.8.8.8",443))]), \
             patch.object(file_ops,"PinnedHTTPS",return_value=conn) as https, patch.object(core,"run") as run:
            for host,elevate,timeout,digest in [(HOST,True,86400,sha),(HOST,False,120,sha),(HOST,False,86400,"f"*64)]:
                with self.assertRaises(ValueError):
                    file_ops.prepare_shell_attachment(host,ATTACHMENT,elevate,timeout,task,"action",digest)
            https.assert_not_called()
            def attempt(_):
                try: return file_ops.prepare_shell_attachment(HOST,ATTACHMENT,False,86400,task,"action",sha)["id"]
                except w.ExistingAction as e: return e.action_id
            with ThreadPoolExecutor(max_workers=4) as pool: ids=list(pool.map(attempt,range(8)))
            self.assertEqual(len(set(ids)),1)
            https.assert_called_once()
            run.assert_not_called()
        a=core.pending_approval(ids[0])
        self.assertEqual(a["script"].encode("utf-8"),data)
        self.assertEqual(a["script_sha256"],sha)
        self.assertEqual(a["script_bytes"],len(data))
        self.assertEqual(a["timeout"],86400)
        self.assertNotIn("sig=private-fixture",str(core.status(a["id"])))
        self.assertFalse(any(len(p.name)==32 for p in file_ops.staging().iterdir()))
        self.assertFalse(core.worker_once())
        self.assertEqual(self.count(),1)

    def test_attached_shell_invalid_bytes_digest_and_qnap_guard(self):
        with patch.dict(os.environ,{"FILE_INGRESS_HOSTS":"files.example.invalid"}), \
             patch("socket.getaddrinfo",return_value=[(None,None,None,None,("8.8.8.8",443))]), \
             patch.object(file_ops,"PinnedHTTPS") as https:
            with self.assertRaises(ValueError):file_ops.prepare_shell_attachment("qnap",ATTACHMENT,True)
            https.assert_not_called()
            for data,sha in [(b"invalid\xff",None),(b"echo ok\x00",None),(b"echo ok","f"*64),(b"export PATH=/opt/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH\necho ok",None)]:
                https.return_value=self.connection(data)
                with self.assertRaises(ValueError):file_ops.prepare_shell_attachment("qnap",ATTACHMENT,expected_sha256=sha)
        self.assertEqual(self.count(),0)
        self.assertFalse(any(len(p.name)==32 for p in file_ops.staging().iterdir()))

    def test_attached_shell_workflow_requires_commitment_and_stop_race(self):
        data=b"echo fixture\n";sha=hashlib.sha256(data).hexdigest()
        bare=w.open_task(str(uuid.uuid4()),"maintenance",[{"key":"action","host":HOST,"operation":"ssh"}])["workflow_id"]
        task=w.open_task(str(uuid.uuid4()),"maintenance",[{"key":"action","host":HOST,"operation":"ssh","script_sha256":sha,"timeout":"120"}])["workflow_id"]
        conn=self.connection(data);response=conn.getresponse.return_value
        def stop():
            w.control(task,"stop")
            return response
        conn.getresponse.side_effect=stop
        with patch.dict(os.environ,{"FILE_INGRESS_HOSTS":"files.example.invalid"}), \
             patch("socket.getaddrinfo",return_value=[(None,None,None,None,("8.8.8.8",443))]), \
             patch.object(file_ops,"PinnedHTTPS",return_value=conn) as https:
            with self.assertRaises(ValueError):file_ops.prepare_shell_attachment(HOST,ATTACHMENT,False,120,bare,"action",sha)
            https.assert_not_called()
            with self.assertRaises(ValueError):file_ops.prepare_shell_attachment(HOST,ATTACHMENT,False,120,task,"action",sha)
        self.assertEqual(self.count(),0)
        self.assertEqual(w.status(task)["control"],"stopped")
        self.assertFalse(any(len(p.name)==32 for p in file_ops.staging().iterdir()))

    def test_upload_mismatched_hash_never_leaves_pending_action_or_staged_file(self):
        task=self.task("qnap","file:upload",PATH,sha256=SHA)
        with patch.dict(os.environ,{"FILE_INGRESS_HOSTS":"files.example.invalid"}), \
             patch("socket.getaddrinfo",return_value=[(None,None,None,None,("8.8.8.8",443))]), \
             patch.object(file_ops,"PinnedHTTPS",return_value=self.connection(b"changed")):
            with self.assertRaises(ValueError):
                file_ops.prepare_upload("qnap",ATTACHMENT,destination_path=PATH,workflow_id=task,step_key="action",expected_sha256=SHA)
        self.assertEqual(self.count(),0)
        self.assertEqual(w.status(task)["steps"][0]["state"],"unprepared")
        identity=hashlib.sha256(json.dumps([task,"action"],ensure_ascii=True).encode()).hexdigest()
        entries=sorted(file_ops.staging().iterdir())
        self.assertEqual([p.name for p in entries],[".ingress.lock",f".workflow-{identity}.lock"])
        self.assertTrue(all(p.is_file() and not p.is_symlink() and p.stat().st_size==0 for p in entries))

    def test_stop_during_upload_staging_rolls_back(self):
        task=self.task("qnap","file:upload",PATH,sha256=SHA)
        conn=self.connection(DATA)
        original=conn.getresponse.return_value
        def stop():
            w.control(task,"stop")
            return original
        conn.getresponse.side_effect=stop
        with patch.dict(os.environ,{"FILE_INGRESS_HOSTS":"files.example.invalid"}), \
             patch("socket.getaddrinfo",return_value=[(None,None,None,None,("8.8.8.8",443))]), \
             patch.object(file_ops,"PinnedHTTPS",return_value=conn):
            with self.assertRaises(ValueError):
                file_ops.prepare_upload("qnap",ATTACHMENT,destination_path=PATH,workflow_id=task,step_key="action",expected_sha256=SHA)
        self.assertEqual(self.count(),0)
        self.assertEqual(w.status(task)["control"],"stopped")
        identity=hashlib.sha256(json.dumps([task,"action"],ensure_ascii=True).encode()).hexdigest()
        entries=sorted(file_ops.staging().iterdir())
        self.assertEqual([p.name for p in entries],[".ingress.lock",f".workflow-{identity}.lock"])
        self.assertTrue(all(p.is_file() and not p.is_symlink() and p.stat().st_size==0 for p in entries))

    def test_invalid_target_and_partial_binding(self):
        for host,op,target,extra in [
            ("qnap","coolify:update",UUID,{}),("proxmox:3","proxmox:stop","123",{}),
            ("proxmox:1","proxmox:start","0123",{}),("qnap","file:download","../file.bin",{}),
            ("qnap","file:upload",PATH,{}),("qnap","file:upload",PATH,{"sha256":"wrong"})]:
            with self.assertRaises(ValueError):
                self.task(host,op,target,**extra)
        with self.assertRaises(ValueError):
            file_ops.prepare_download("qnap",PATH,workflow_id="only")
        self.assertEqual(self.count(),0)


    def test_batch_canonical_scope_duplicate_and_original_binding(self):
        targets=[["paas-1","stack0001"],["paas-2","stack0002"]]
        task=self.task("coolify:batch","coolify:batch",json.dumps(targets))
        plan=batch_ops.BatchPlan(batch_ops._canonical({"schema":1,"steps":[{"host":h,"uuid":u,"adapter":"coolify_update"} for h,u in batch_ops._selection(targets)]}))
        with patch.object(batch_ops,"collect_plan",return_value=plan) as collect, \
             patch.object(batch_ops,"review",side_effect=lambda token,p: {"id":token,"fingerprint":p.fingerprint}):
            with self.assertRaises(ValueError):
                batch_ops.prepare_batch(targets[:1],task,"action")
            collect.assert_not_called()
            a=batch_ops.prepare_batch(targets,task,"action")
            with self.assertRaises(w.ExistingAction) as duplicate:
                batch_ops.prepare_batch(targets[::-1]+targets[:1],task,"action")
            self.assertEqual(duplicate.exception.action_id,a["id"])
            collect.assert_called_once()
        with core.transaction() as db:
            self.assertEqual(batch_ops.bound_plan(db,a["id"],plan.canonical).fingerprint,plan.fingerprint)
        self.assertEqual(self.count(),1)
        self.assertFalse(core.worker_once())

    def test_batch_collected_scope_change_and_stop_race(self):
        targets=[["paas-1","stack0001"]]
        task=self.task("coolify:batch","coolify:batch",json.dumps(targets))
        wrong=batch_ops.BatchPlan(batch_ops._canonical({"steps":[{"host":"paas-1","uuid":"stack0002"}]}))
        with patch.object(batch_ops,"collect_plan",return_value=wrong):
            with self.assertRaises(ValueError):
                batch_ops.prepare_batch(targets,task,"action")
        self.assertEqual(self.count(),0)
        def collect(_):
            w.control(task,"stop")
            return batch_ops.BatchPlan(batch_ops._canonical({"steps":[{"host":"paas-1","uuid":"stack0001"}]}))
        with patch.object(batch_ops,"collect_plan",side_effect=collect):
            with self.assertRaises(ValueError):
                batch_ops.prepare_batch(targets,task,"action")
        self.assertEqual(self.count(),0)

    def test_transfer_page_final_scope_and_duplicate(self):
        config={"mode":"download","paths":["~/sample.bin","~/other.bin"],"minutes":12}
        step={"key":"action","host":HOST,"operation":"file:download-page","target":json.dumps(config)}
        with self.assertRaises(ValueError):
            w.open_task(str(uuid.uuid4()),"migration",[step,{"key":"after","host":HOST,"operation":"node:identity"}])
        with self.assertRaises(ValueError):
            self.task("qnap","file:download-page",json.dumps(config))
        task=self.task(HOST,"file:download-page",json.dumps(config))
        for other in [{**config,"minutes":13},{**config,"paths":config["paths"][::-1]}]:
            with self.assertRaises(ValueError):
                file_ops.prepare_page(HOST,other,task,"action")
        a=file_ops.prepare_page(HOST,config,task,"action")
        with self.assertRaises(w.ExistingAction) as duplicate:
            file_ops.prepare_page(HOST,config,task,"action")
        self.assertEqual(duplicate.exception.action_id,a["id"])
        self.assertEqual(core.pending_approval(a["id"])["script"],a["script"])
        self.assertIn("not proof of client delivery",w.status(task)["steps"][0]["note"])
        self.assertEqual(self.count(),1)
        self.assertFalse(core.worker_once())

    def test_upload_page_exact_name_and_duration(self):
        config={"mode":"upload","name":"fixture.bin","minutes":10}
        for invalid in [{**config,"name":"../fixture.bin"},{**config,"minutes":31},{**config,"extra":True}]:
            with self.assertRaises(ValueError):
                self.task(HOST,"file:upload-page",json.dumps(invalid))
        task=self.task(HOST,"file:upload-page",json.dumps(config))
        a=file_ops.prepare_page(HOST,config,task,"action")
        core.decide(a["id"],False)
        with self.assertRaises(w.ExistingAction) as duplicate:
            file_ops.prepare_page(HOST,config,task,"action")
        self.assertEqual(duplicate.exception.state,"rejected")
        self.assertEqual(w.status(task)["state"],"blocked")
