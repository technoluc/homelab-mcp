import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import export_store as e


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data=self.base/'gateway';self.source=self.base/'file.bin';self.token='a'*32
        self.scope=dict(schema=1,max_bytes=0,min_free_bytes=0,timeout=10,retention_seconds=3600)

    def capture(self,source=None,scope=None,program=None,on_progress=None):
        source=self.source if source is None else source
        return e.capture(self.data,self.token,lambda limit:[sys.executable,'-c',program or e.REMOTE_SEND,str(source),str(limit)],scope or self.scope,on_progress=on_progress)

    def test_large_export_exact_native_parts(self):
        raw=(bytes(range(256))*80000)+b'last';self.source.write_bytes(raw)
        info=self.capture();self.assertEqual(info['size'],len(raw));self.assertEqual(info['sha256'],hashlib.sha256(raw).hexdigest())
        self.assertGreater(info['size'],e.SINGLE_BYTES)
        result=bytearray();offset=0
        while offset is not None:
            part,proof=e.part(self.data,self.token,info,offset)
            self.assertEqual(hashlib.sha256(part).hexdigest(),proof['sha256']);result.extend(part);offset=proof['next_offset']
        self.assertEqual(result,raw)
        with self.assertRaises(ValueError): e.whole(self.data,self.token,info)

    def test_small_and_empty_single_resource(self):
        for raw in (b'abc',b''):
            self.source.write_bytes(raw);info=self.capture();self.assertEqual(e.whole(self.data,self.token,info),raw)
            e.clean_directory(e.directory(self.data,self.token))

    def test_owner_limit_and_disk_reserve_refuse_without_publication(self):
        self.source.write_bytes(b'12345')
        with self.assertRaises(ValueError): self.capture(scope=dict(self.scope,max_bytes=4))
        self.assertFalse(e.directory(self.data,self.token).exists())
        with patch.object(e,'free',return_value=0):
            with self.assertRaises(ValueError): self.capture(scope=dict(self.scope,min_free_bytes=1))
        self.assertFalse(e.directory(self.data,self.token).exists())

    def test_bad_frame_and_digest_never_publish(self):
        for program in ("import sys;sys.stdout.buffer.write(b'bad')", "import sys,struct;sys.stdout.buffer.write(b'HMF1'+struct.pack('!Q',1)+b'x'+b'0'*32)"):
            with self.assertRaises(ValueError): self.capture(program=program)
            self.assertFalse(e.directory(self.data,self.token).exists())

    def test_timeout_and_symlink(self):
        self.source.write_bytes(b'keep')
        link=self.base/'link';link.symlink_to(self.source)
        with self.assertRaises(ValueError): self.capture(source=link)
        with self.assertRaises(TimeoutError): self.capture(scope=dict(self.scope,timeout=1),program='import time;time.sleep(5)')
        self.assertEqual(self.source.read_bytes(),b'keep')
        self.assertFalse(e.directory(self.data,self.token).exists())

    def test_tamper_and_no_overwrite(self):
        self.source.write_bytes(b'abc');info=self.capture()
        p=e.directory(self.data,self.token)
        with self.assertRaises(FileExistsError): self.capture()
        self.assertEqual(e.whole(self.data,self.token,info),b'abc')
        (p/'data').write_bytes(b'xyz')
        with self.assertRaises(ValueError): e.whole(self.data,self.token,info)
        with self.assertRaises(ValueError): e.part(self.data,self.token,info,0)

    def test_cleanup_respects_active_and_exact_expiry(self):
        self.source.write_bytes(b'abc');info=self.capture();p=e.directory(self.data,self.token)
        e.cleanup(self.data,{self.token:('executing',info)},now=info['resource_expires']+1);self.assertTrue(p.exists())
        e.cleanup(self.data,{self.token:('succeeded',info)},now=info['resource_expires']-1);self.assertTrue(p.exists())
        e.cleanup(self.data,{self.token:('succeeded',info)},now=info['resource_expires']+1);self.assertFalse(p.exists())

    def test_progress_observed_during_slow_stream_before_verification(self):
        # Actual pipe, no network: force an intermediate progress observation
        # while the producer has not yet emitted the complete file or digest.
        raw=b'x'*(e.CHUNK*2)
        program=(
            "import hashlib,struct,sys,time;"
            "out=sys.stdout.buffer;raw=b'x'*2097152;"
            "out.write(b'HMF1'+struct.pack('!Q',len(raw)));out.flush();"
            "time.sleep(1.1);out.write(raw[:1048576]);out.flush();"
            "time.sleep(0.1);out.write(raw[1048576:]);"
            "out.write(hashlib.sha256(raw).digest());out.flush()")
        seen=[]
        info=self.capture(program=program,on_progress=lambda *p:seen.append(p))
        self.assertEqual(seen,[('receiving',0,len(raw)),('receiving',e.CHUNK,len(raw)),
                               ('verifying',len(raw),len(raw))])
        self.assertEqual(e.whole(self.data,self.token,info),raw)

    def test_progress_never_claims_completion_on_bad_digest(self):
        program="import sys,struct;sys.stdout.buffer.write(b'HMF1'+struct.pack('!Q',1)+b'x'+b'0'*32)"
        seen=[]
        with self.assertRaises(ValueError):
            self.capture(program=program,on_progress=lambda *p:seen.append(p))
        self.assertEqual(seen,[('receiving',0,1),('verifying',1,1)])
        self.assertFalse(e.directory(self.data,self.token).exists())

    def test_parts_are_refetchable_only_at_verified_boundaries(self):
        """A client interrupted mid-download can only re-request exact part boundaries;
        the server keeps no per-client offset and never claims receipt."""
        raw=os.urandom(e.PART_BYTES)+b'y'*(e.PART_BYTES+3);self.source.write_bytes(raw)
        info=self.capture();self.assertEqual(info['part_count'],3)
        first,proof=e.part(self.data,self.token,info,e.PART_BYTES)
        self.assertEqual(proof['next_offset'],2*e.PART_BYTES)
        # Same offset again after an interruption: identical bytes and proof, out of order allowed.
        self.assertEqual(e.part(self.data,self.token,info,e.PART_BYTES),(first,proof))
        last,end=e.part(self.data,self.token,info,2*e.PART_BYTES)
        self.assertEqual((len(last),end['next_offset'],end['index']),(3,None,2))
        self.assertNotIn('client_receipt',end)
        for offset in (-1,1,e.PART_BYTES-1,e.PART_BYTES+1,len(raw),3*e.PART_BYTES,True,False,None,'0',0.0,float(e.PART_BYTES),[0]):
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError,'offset'): e.part(self.data,self.token,info,offset)
        for bad in ({**info,'part_count':2},{**info,'size':len(raw)-1},{**info,'part_bytes':4096},{**info,'export_schema':None}):
            with self.subTest(info=bad):
                with self.assertRaises(ValueError): e.part(self.data,self.token,bad,0)
        p=e.directory(self.data,self.token)
        (p/'parts').unlink()
        with self.assertRaises(OSError): e.part(self.data,self.token,info,0)

    def test_interrupted_capture_keeps_no_partial_offset(self):
        program=(
            "import struct,sys,time;out=sys.stdout.buffer;"
            "out.write(b'HMF1'+struct.pack('!Q',4194304));out.flush();"
            "out.write(b'z'*1048576);out.flush();time.sleep(1.1);out.write(b'z'*1048576);out.flush()")
        seen=[]
        with self.assertRaisesRegex(ValueError,'Incomplete'):
            self.capture(program=program,on_progress=lambda *p:seen.append(p))
        self.assertEqual(seen[0],('receiving',0,4194304))
        self.assertTrue(all(phase=='receiving' and 0<=n<4194304 for phase,n,_ in seen))
        self.assertGreater(seen[-1][1],0)
        self.assertFalse(e.directory(self.data,self.token).exists())

    def test_zero_byte_export_still_requires_verification(self):
        self.source.write_bytes(b'')
        seen=[]
        info=self.capture(on_progress=lambda *p:seen.append(p))
        self.assertEqual(seen,[('receiving',0,0),('verifying',0,0)])
        self.assertEqual(e.whole(self.data,self.token,info),b'')
