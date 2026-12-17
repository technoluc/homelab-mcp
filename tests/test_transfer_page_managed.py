"""Real loopback HTTP using the exact combined standalone source; no Tailscale."""
import hashlib
import http.client
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit
from unittest.mock import patch
import transfer_session_remote as r


class ManagedPageTests(unittest.TestCase):
    def setUp(self):
        self.home=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env=dict(os.environ,HOME=str(self.home))
        self.enterContext(patch.object(r.Path,'home',return_value=self.home))
        self.id='a'*32;self.nonce='b'*43

    def launch(self,cfg):
        root=Path(__file__).resolve().parents[1]
        source=(root/'transfer_session_remote.py').read_text()+'\n'
        source+=("import subprocess,ipaddress\n"
                 "subprocess.check_output=lambda *a,**k:'127.0.0.1'\n"
                 "_original_network=ipaddress.ip_network\n"
                 "ipaddress.ip_network=lambda x:_original_network('127.0.0.0/8' if x=='100.64.0.0/10' else x)\n")
        source+=(root/'transfer_page.py').read_text()
        cfg=dict(cfg,_control={'id':self.id,'nonce':self.nonce})
        p=subprocess.Popen([sys.executable,'-u','-c',source,json.dumps(cfg)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=self.env)
        self.addCleanup(self.cleanup_process,p)
        self.assertTrue(select.select([p.stdout],[],[],4)[0])
        line=p.stdout.readline().decode()
        self.assertTrue(line.startswith('TRANSFER_URL: '),line)
        return p,urlsplit(line.split(' ',1)[1].strip())

    def cleanup_process(self,p):
        if p.poll() is None: p.kill()
        p.communicate(timeout=4)

    def test_interrupted_upload_does_not_publish(self):
        p,url=self.launch({'mode':'upload','minutes':5,'name':'file.bin'})
        sock=socket.create_connection((url.hostname,url.port),timeout=2);self.addCleanup(sock.close)
        sock.sendall(f'POST {url.path} HTTP/1.1\r\nHost: {url.netloc}\r\nContent-Length: 2000000\r\n\r\n'.encode()+b'x'*100000)
        inbox=self.home/'homelab-transfers'
        until=time.monotonic()+2
        while time.monotonic()<until and not list(inbox.iterdir()): time.sleep(.02)
        self.assertTrue(list(inbox.iterdir()))
        self.assertTrue(r.control_session(self.id,self.nonce,'stop')['stop_requested'])
        output,err=p.communicate(timeout=4)
        self.assertNotEqual(p.returncode,0)
        self.assertIn(('TRANSFER_CONTROL_CLOSED: '+self.id).encode(),output)
        self.assertEqual(list(inbox.iterdir()),[])
        self.assertEqual(r.control_session(self.id,self.nonce,'status')['phase'],'closed')
        with self.assertRaises(OSError): socket.create_connection((url.hostname,url.port),timeout=1)

    def test_download_auto_close_and_preserve_file(self):
        source=self.home/'source.txt';data=b'fixture-data'*10000;source.write_bytes(data)
        p,url=self.launch({'mode':'download','minutes':5,'paths':[str(source)],'close_after_downloads':True})
        conn=http.client.HTTPConnection(url.hostname,url.port,timeout=2);self.addCleanup(conn.close)
        conn.request('GET',url.path+'0');resp=conn.getresponse();self.assertEqual(resp.read(),data)
        output,err=p.communicate(timeout=4);self.assertEqual(p.returncode,0,err)
        self.assertIn(hashlib.sha256(data).hexdigest().encode(),output)
        self.assertIn(b'TRANSFER_CLOSE_REASON: transfer_complete',output)
        self.assertEqual(r.control_session(self.id,self.nonce,'status')['phase'],'closed')
        self.assertEqual(source.read_bytes(),data)

    def test_idle_stop_no_download_and_existing_file_untouched(self):
        source=self.home/'source.txt';source.write_bytes(b'keep')
        p,url=self.launch({'mode':'download','minutes':5,'paths':[str(source)]})
        self.assertTrue(r.control_session(self.id,self.nonce,'stop')['stop_requested'])
        output,err=p.communicate(timeout=4);self.assertNotEqual(p.returncode,0)
        self.assertIn(b'TRANSFER_CLOSE_REASON: owner_request',output)
        self.assertEqual(source.read_bytes(),b'keep')
        self.assertEqual(r.control_session(self.id,self.nonce,'status')['phase'],'closed')
