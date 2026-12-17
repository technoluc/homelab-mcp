import hashlib, json, os, subprocess, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
import core, file_ops

class FileTransferTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p=patch.object(core,'DATA',Path(self.tmp.name))
        p.start();self.addCleanup(p.stop)

    def test_filename_and_paths(self):
        self.assertEqual(file_ops.filename('SoulSilver (USA).nds'),'SoulSilver (USA).nds')
        for value in ('../x','/tmp/x','a/b','a\\b','bad\nname','.', '..'):
            with self.assertRaises(ValueError): file_ops.filename(value)
        for value in ('relative.txt','~/a/../secret','/tmp/','/tmp/a\n'):
            with self.assertRaises(ValueError): file_ops.remote_path(value)

    def test_ingress_fail_closed(self):
        with patch.dict(os.environ,{'FILE_INGRESS_HOSTS':'files.example.com'}):
            for url in ('http://files.example.com/a','https://files.example.com.evil.test/a','https://user@files.example.com/a','https://files.example.com:444/a'):
                with self.assertRaises(ValueError): file_ops.validated_url(url)
            with patch('socket.getaddrinfo',return_value=[(None,None,None,None,('127.0.0.1',443))]):
                with self.assertRaises(ValueError): file_ops.validated_url('https://files.example.com/a')
            with patch('socket.getaddrinfo',return_value=[(None,None,None,None,('8.8.8.8',443))]):
                u,ip=file_ops.validated_url('https://files.example.com/a?signature=secret')
                self.assertEqual(ip,'8.8.8.8')

    def test_azure_blob_opt_in_is_shared_and_scoped(self):
        first='oaisdmntprdenmarkeast.blob.core.windows.net'
        second='oaisdmntprotherregion.blob.core.windows.net'
        other='otheraccount.blob.core.windows.net'
        with patch.dict(os.environ,{'FILE_INGRESS_HOSTS':first}):
            self.assertTrue(file_ops.ingress_probe('https://'+first+'/a')['configured'])
            self.assertFalse(file_ops.ingress_probe('https://'+second+'/a')['configured'])
        with patch.dict(os.environ,{'FILE_INGRESS_HOSTS':first+', *.blob.core.windows.net'}):
            for hostname in (first,second,other):
                url='https://'+hostname+'/a?sig=private'
                self.assertEqual(file_ops.ingress_probe(url),{'hostname':hostname,'configured':True,'fetched':False})
                with patch('socket.getaddrinfo',return_value=[(None,None,None,None,('8.8.8.8',443))]):
                    self.assertEqual(file_ops.validated_url(url)[1],'8.8.8.8')
            for hostname in ('blob.core.windows.net','x.y.blob.core.windows.net',
                             'account.blob.core.windows.net.evil.test','account.blob.core.windows.net-example.test',
                             'account.dfs.core.windows.net','account.blob.core.usgovcloudapi.net','a.blob.core.windows.net'):
                url='https://'+hostname+'/a?sig=private'
                self.assertFalse(file_ops.ingress_probe(url)['configured'])
                with patch('socket.getaddrinfo') as dns:
                    with self.assertRaisesRegex(ValueError,'hostname not configured') as exc:
                        file_ops.validated_url(url)
                    self.assertNotIn('sig=private',str(exc.exception))
                    dns.assert_not_called()
            for addr in ('127.0.0.1','192.168.40.1','169.254.169.254','100.64.0.1','::1','fc00::1','224.0.0.1','ff02::1'):
                with patch('socket.getaddrinfo',return_value=[(None,None,None,None,('8.8.8.8',443)),(None,None,None,None,(addr,443))]):
                    with self.assertRaisesRegex(ValueError,'Non-public'):
                        file_ops.validated_url('https://'+first+'/a')
            for url in ('http://'+first+'/a','https://@'+first+'/a','https://'+first+':8443/a',
                        'https://'+first+'/a#frag','https://'+first+'/a\n','https://'+first+'./a'):
                with self.assertRaises(ValueError): file_ops.ingress_probe(url)
                with self.assertRaises(ValueError): file_ops.validated_url(url)
        for policy in ('','*','*.blob','*.core.windows.net','*.windows.net'):
            with patch.dict(os.environ,{'FILE_INGRESS_HOSTS':policy}):
                self.assertFalse(file_ops.ingress_probe('https://'+first+'/a')['configured'])

    def test_upload_approval_does_not_execute_until_worker(self):
        data=b'\x00\xffbinary'
        token='a'*32
        payload={'name':'test.bin','size':len(data),'sha256':hashlib.sha256(data).hexdigest()}
        (file_ops.staging()/token).write_bytes(data)
        with core.transaction() as db:
            db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,'node-a',json.dumps(payload),'file_upload',int(time.time())+600,'pending',''))
        card=core.pending_approval(token)
        self.assertIn(payload['sha256'],card['script'])
        nonce=core.issue_card(card)
        with patch.object(file_ops,'execute_upload',return_value={'exit_code':0,'output':'UPLOAD_OK'}) as upload:
            self.assertFalse(core.worker_once())
            core.ui_decide(token,nonce,'approve')
            upload.assert_not_called()
            self.assertTrue(core.worker_once())
            upload.assert_called_once()
        self.assertEqual(core.job_status(token)['state'],'succeeded')

    def test_binary_remote_receiver_create_only(self):
        home=Path(self.tmp.name)
        data=b'\x00\xffbinary'
        import sys
        args=[sys.executable,'-c',file_ops.REMOTE_RECEIVE,'test.bin',str(len(data)),hashlib.sha256(data).hexdigest()]
        env={**os.environ,'HOME':str(home)}
        r=subprocess.run(args,input=data,env=env,capture_output=True)
        self.assertEqual(r.returncode,0,r.stderr)
        dest=home/'homelab-transfers'/'test.bin'
        self.assertEqual(dest.read_bytes(),data)
        self.assertNotEqual(subprocess.run(args,input=b'other',env=env,capture_output=True).returncode,0)
        self.assertEqual(dest.read_bytes(),data)

    def test_export_only_after_approval_and_before_expiry(self):
        a=file_ops.prepare_download('node-a','~/test.bin')
        with self.assertRaises(ValueError): file_ops.export_bytes(a['id'])
        data=b'\x00\xff'
        def export(token,host,payload):
            (file_ops.staging()/token).write_bytes(data)
            return {'exit_code':0,'output':'DOWNLOAD_READY','name':'test.bin','size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'resource_expires':int(time.time())+900}
        core.ui_decide(a['id'],core.issue_card(a),'approve')
        with patch.object(file_ops,'execute_download',side_effect=export):
            self.assertTrue(core.worker_once())
        self.assertEqual(file_ops.export_bytes(a['id']),data)
        (file_ops.staging()/a['id']).write_bytes(b'XX')
        with self.assertRaises(ValueError): file_ops.export_bytes(a['id'])

    def test_page_approval_and_reject(self):
        a=file_ops.prepare_page('node-a',{'mode':'download','paths':['~/test.bin'],'minutes':10})
        self.assertIn('~/test.bin',core.pending_approval(a['id'])['script'])
        self.assertEqual(core.risk_for(a),'sensitive / temporary Tailscale transfer')
        core.ui_decide(a['id'],core.issue_card(a),'reject')
        with patch.object(file_ops,'execute_page') as page:
            self.assertFalse(core.worker_once())
            page.assert_not_called()


    def test_qnap_target_and_card(self):
        f={'file_name':'release.zip'}
        self.assertEqual(file_ops.upload_target('qnap',f,destination_path='/share/Library/_upgrade/release.zip'),('release.zip','/share/Library/_upgrade/release.zip'))
        self.assertEqual(file_ops.upload_target('node-a',f),('release.zip',None))
        for name,path in [(None,None),('x.zip','/tmp/x.zip'),(None,'/tmp/../x.zip'),(None,'/tmp/')]:
            with self.assertRaises(ValueError):
                file_ops.upload_target('qnap',f,name,path)
        a=file_ops.approval('example','qnap',{'name':'release.zip','path':'/share/Library/_upgrade/release.zip','size':12,'sha256':'a'*64})
        self.assertIn('/share/Library/_upgrade/release.zip',a['script'])
        self.assertNotIn('~/homelab-transfers',a['script'])
        with self.assertRaises(ValueError): file_ops.prepare_page('qnap',{'mode':'upload','name':'x','minutes':1})

    def test_qnap_shared_ssh_and_export(self):
        cmd=core.ssh_command('qnap',['python3','-c','print(1)'])
        self.assertIn('admin@192.168.40.200',cmd)
        self.assertIn('StrictHostKeyChecking=yes',cmd)
        self.assertIn('UserKnownHostsFile=/ssh/known_hosts',cmd)
        self.assertIn('/etc/profile',cmd[-1])
        self.assertNotIn('PATH=/opt/bin',cmd[-1])
        self.assertNotIn('PATH=/opt/bin',core.ssh_command('node-a',['hostname'])[-1])
        a=file_ops.prepare_download('qnap','/share/data/test.bin')
        self.assertEqual(core.status(a['id'])['state'],'pending')
        self.assertIn('/share/data/test.bin',a['script'])
        data=b'\x00\xffbinary'
        import sys
        import export_store
        source=Path(self.tmp.name)/'fixture.bin';source.write_bytes(data)
        real_ssh=core.ssh_command
        calls=[]
        def local_ssh(host,args):
            calls.append(real_ssh(host,args))
            return [sys.executable,'-c',args[2],str(source),args[-1]]
        with patch.object(core,'ssh_command',side_effect=local_ssh):
            core.ui_decide(a['id'],core.issue_card(a),'approve')
            self.assertTrue(core.worker_once())
            self.assertIn('qnap-profile python3 -c',calls[0][-1])
            self.assertEqual(file_ops.export_bytes(a['id']),data)
            self.assertEqual(core.job_status(a['id'])['result']['export_schema'],1)

    def test_explicit_receiver_binary_and_failure_cleanup(self):
        import sys
        root=Path(self.tmp.name)
        base=root/'volume';base.mkdir()
        alias=root/'share';alias.symlink_to(base,target_is_directory=True)
        data=b'\x00\xffbinary'
        def receive(path,content=data,digest=None):
            return subprocess.run([sys.executable,'-c',file_ops.REMOTE_RECEIVE,path.name,str(len(data)),digest or hashlib.sha256(data).hexdigest(),str(path)],input=content,capture_output=True)
        dest=alias/'test.zip'
        self.assertEqual(receive(dest).returncode,0)
        self.assertEqual((base/'test.zip').read_bytes(),data)
        self.assertNotEqual(receive(dest).returncode,0)
        (base/'link.zip').symlink_to(root/'absent')
        self.assertNotEqual(receive(alias/'link.zip').returncode,0)
        self.assertNotEqual(receive(alias/'bad.zip',digest='0'*64).returncode,0)
        self.assertFalse((base/'bad.zip').exists())
        self.assertNotEqual(receive(root/'missing'/'test.zip').returncode,0)
        self.assertFalse((root/'missing').exists())
        self.assertEqual(sorted(p.name for p in base.iterdir()),['link.zip','test.zip'])

    def test_qnap_upload_staged_approval_and_dispatch(self):
        data=b'\x00\xffbinary'; token='b'*32
        p={'name':'test.bin','path':'/share/other/test.bin','size':len(data),'sha256':hashlib.sha256(data).hexdigest()}
        (file_ops.staging()/token).write_bytes(data)
        with core.transaction() as db:
            db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,'qnap',json.dumps(p),'file_upload',int(time.time())+600,'pending',''))
        a=core.pending_approval(token)
        self.assertIn(p['path'],a['script'])
        with patch.object(file_ops.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'UPLOAD_OK',b'')) as run:
            self.assertFalse(core.worker_once())
            run.assert_not_called()
            core.ui_decide(token,core.issue_card(a),'approve')
            self.assertTrue(core.worker_once())
            cmd=run.call_args.args[0]
            self.assertIn('admin@192.168.40.200',cmd)
            self.assertIn('qnap-profile python3 -c',cmd[-1])
            self.assertIn(p['path'],cmd[-1])
        self.assertEqual(core.job_status(token)['state'],'succeeded')
        self.assertFalse((file_ops.staging()/token).exists())

    def test_native_export_observation_is_persisted_before_completion(self):
        import sys
        data=b'\x00\xffbinary'
        source=Path(self.tmp.name)/'fixture.bin';source.write_bytes(data)
        a=file_ops.prepare_download('node-a','/tmp/fixture.bin')
        token=a['id']
        core.ui_decide(token,core.issue_card(a),'approve')
        original=core.job_update
        seen=[]
        def observe(t,stage,details=None,logs=None):
            original(t,stage,details=details,logs=logs)
            p=(details or {}).get('native_export_progress')
            if p is not None:
                job=core.job_status(t)
                self.assertEqual(job['state'],'executing')
                self.assertIsNone(job['result'])
                self.assertEqual(job['details']['native_export_progress'],p)
                seen.append(p)
        with patch.object(core,'ssh_command',side_effect=lambda host,args:[sys.executable,'-c',args[2],str(source),args[-1]]), patch.object(core,'job_update',side_effect=observe):
            self.assertTrue(core.worker_once())
        self.assertEqual([p['phase'] for p in seen],['receiving','verifying'])
        self.assertEqual([p['received_bytes'] for p in seen],[0,len(data)])
        self.assertEqual(core.job_status(token)['state'],'succeeded')
        self.assertEqual(file_ops.export_bytes(token),data)

    def test_native_export_observation_failure_does_not_publish_false_failure(self):
        import sys,sqlite3
        data=b'abc';source=Path(self.tmp.name)/'fixture.bin';source.write_bytes(data)
        a=file_ops.prepare_download('node-a','/tmp/fixture.bin')
        token=a['id']
        core.ui_decide(token,core.issue_card(a),'approve')
        original=core.job_update
        seen=[]
        def unavailable(t,stage,details=None,logs=None):
            if (details or {}).get('native_export_progress') is not None:
                seen.append(t)
                raise sqlite3.OperationalError('synthetic observation failure')
            original(t,stage,details=details,logs=logs)
        with patch.object(core,'ssh_command',side_effect=lambda host,args:[sys.executable,'-c',args[2],str(source),args[-1]]), patch.object(core,'job_update',side_effect=unavailable):
            self.assertTrue(core.worker_once())
        self.assertEqual(seen,[token])
        self.assertEqual(core.job_status(token)['state'],'succeeded')
        self.assertEqual(file_ops.export_bytes(token),data)

    def test_interrupted_native_export_keeps_last_observation_and_is_never_served(self):
        import sys
        a=file_ops.prepare_download('node-a','/tmp/fixture.bin')
        token=a['id']
        core.ui_decide(token,core.issue_card(a),'approve')
        program=("import struct,sys,time;out=sys.stdout.buffer;"
                 "out.write(b'HMF1'+struct.pack('!Q',4194304));out.flush();"
                 "out.write(b'z'*1048576);out.flush();time.sleep(1.1);out.write(b'z'*1048576);out.flush()")
        with patch.object(core,'ssh_command',side_effect=lambda host,args:[sys.executable,'-c',program]):
            self.assertTrue(core.worker_once())
        job=core.job_status(token)
        self.assertEqual(job['state'],'failed_or_unknown')
        self.assertEqual(job['result']['outcome'],'export_incomplete')
        p=job['details']['native_export_progress']
        self.assertEqual((p['phase'],p['total_bytes']),('receiving',4194304))
        self.assertTrue(0<p['received_bytes']<4194304)
        self.assertNotIn('export_schema',job['result'])
        import export_store
        self.assertFalse(export_store.directory(core.DATA,token).exists())
        for offset in (0,p['received_bytes'],export_store.PART_BYTES):
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError,'not approved, not ready or expired'): file_ops.export_part(token,offset)
        with self.assertRaises(ValueError): file_ops.export_bytes(token)

    def test_native_export_parts_refused_after_retention_expiry(self):
        import sys
        source=Path(self.tmp.name)/'fixture.bin';source.write_bytes(b'abcdef')
        a=file_ops.prepare_download('node-a','/tmp/fixture.bin')
        token=a['id']
        core.ui_decide(token,core.issue_card(a),'approve')
        with patch.object(core,'ssh_command',side_effect=lambda host,args:[sys.executable,'-c',args[2],str(source),args[-1]]):
            self.assertTrue(core.worker_once())
        info,raw,part=file_ops.export_part(token,0)
        self.assertEqual((raw,part['next_offset']),(b'abcdef',None))
        with patch.object(file_ops.time,'time',return_value=info['resource_expires']):
            with self.assertRaisesRegex(ValueError,'expired'): file_ops.export_part(token,0)
            with self.assertRaisesRegex(ValueError,'expired'): file_ops.export_bytes(token)


if __name__=='__main__':unittest.main()
