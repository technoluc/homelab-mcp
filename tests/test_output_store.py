import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import output_store as o


class RedactorTests(unittest.TestCase):
    def clean(self,raw,step,values=()):
        r=o.Redactor(values)
        return b''.join(r.feed(raw[i:i+step]).encode() for i in range(0,len(raw),step))+r.feed(b'',final=True).encode()

    def test_exact_unicode_multiline_and_all_chunk_boundaries(self):
        secret='synthetic-🚀\nnext-line'
        raw=('prefix '+secret+' suffix\nAuthorization: Bearer synthetic-auth\n"password" : "synthetic-password"\nAPI_KEY =\n synthetic-value\n-----BEGIN PRIVATE KEY-----\nSYNTHETICKEY\n-----END PRIVATE KEY-----\nlast\n').encode()  # gitleaks:allow synthetic
        for step in (1,2,7,31,96,8192):
            clean=self.clean(raw,step,(secret,))
            for forbidden in ('synthetic','SYNTHETICKEY','next-line'):
                self.assertNotIn(forbidden.encode(),clean)
            self.assertIn(b'prefix [REDACTED] suffix',clean)
            self.assertTrue(clean.endswith(b'last\n'))

    def test_pem_inside_sensitive_assignment_and_incomplete_pem(self):
        raw=b'password=-----BEGIN RSA PRIVATE KEY-----\nsecret-material\n-----END RSA PRIVATE KEY-----\nOK\n-----BEGIN PRIVATE KEY-----\nnever leak\n'
        for step in (1,13,8192):
            clean=self.clean(raw,step)
            self.assertNotIn(b'secret-material',clean)
            self.assertNotIn(b'never leak',clean)
            self.assertIn(b'OK\n',clean)

    def test_long_lines_and_nonassignments_preserved(self):
        raw=('x'*2000000+'\npassword not assigned\nmytoken=ordinary\nUnicode café 🚀\n').encode()
        self.assertEqual(self.clean(raw,8192),raw)

    def test_known_secrets_overlap_and_decode_replacement(self):
        raw=b'prefix abcdef abc \xff end'
        for step in (1,3,8192):
            self.assertEqual(self.clean(raw,step,('abc','abcdef')),b'prefix [REDACTED] [REDACTED] \xef\xbf\xbd end')


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.data=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.job='j'*32
        self.enterContext(patch.dict(os.environ,{'HOMELAB_OUTPUT_MIN_FREE_BYTES':'0','HOMELAB_OUTPUT_MAX_BYTES':'0','HOMELAB_OUTPUT_RETENTION_SECONDS':'604800'}))

    def capture(self,raw,interrupted=None):
        c=o.Capture(self.data,self.job,('synthetic-secret',))
        for i in range(0,len(raw),8192): c.feed(raw[i:i+8192])
        c.feed(b'',final=True)
        return c.finish(interrupted)

    def read(self,run,native=False):
        result=bytearray();offset=0
        while offset is not None:
            m,raw,p=o.page(self.data,self.job,run,offset,native=native)
            self.assertEqual(hashlib.sha256(raw).hexdigest(),p['sha256'])
            raw.decode('utf-8');result.extend(raw)
            offset=p['next_offset']
        return bytes(result)

    def test_multimegabyte_text_and_native_reconstruction(self):
        raw=('café🚀 row 1234567890\n'*130000).encode()+b'synthetic-secret\n'
        proof=self.capture(raw)
        self.assertEqual(proof['state'],'complete')
        self.assertEqual(proof['observed_bytes'],len(raw))
        self.assertGreater(proof['stored_bytes'],2000000)
        expected=raw.replace(b'synthetic-secret',b'[REDACTED]')
        for native in (False,True): self.assertEqual(self.read(proof['run_id'],native),expected)
        self.assertEqual(hashlib.sha256(expected).hexdigest(),proof['sha256'])
        self.assertEqual(o.manifests(self.data,self.job)[0]['state'],'complete')
        self.assertEqual(o.directory(self.data).stat().st_mode&0o777,0o700)
        self.assertNotIn(b'synthetic-secret',(o.directory(self.data)/'output.db').read_bytes())

    def test_budget_partial_and_preview_not_lost(self):
        with patch.dict(os.environ,{'HOMELAB_OUTPUT_MAX_BYTES':str(o.CHUNK)}):
            c=o.Capture(self.data,self.job,())
            raw=b'x'*(o.CHUNK*3)
            clean=c.feed(raw)+c.feed(b'',final=True)
            proof=c.finish()
        self.assertEqual(clean,raw)
        self.assertEqual(proof['state'],'partial')
        self.assertEqual(proof['reason'],'configured_storage_budget')
        self.assertEqual(self.read(proof['run_id']),b'x'*o.CHUNK)
        self.assertEqual(proof['observed_bytes'],len(raw))

    def test_restart_and_running_native_guard(self):
        c=o.Capture(self.data,self.job,())
        c.feed(b'z'*(o.CHUNK*2))
        with self.assertRaises(ValueError): o.page(self.data,self.job,c.id,native=True)
        self.assertEqual(o.manifests(self.data,self.job)[0]['state'],'running')
        o.recover(self.data)
        m=o.manifests(self.data,self.job)[0]
        self.assertEqual(m['state'],'interrupted')
        self.assertEqual(m['reason'],'worker_restarted')
        self.assertEqual(self.read(c.id,True),b'z'*o.CHUNK)

    def test_retention_and_active_not_pruned(self):
        a=self.capture(b'old')
        active=o.Capture(self.data,self.job,())
        with o.connect(self.data) as db:
            db.execute('UPDATE runs SET finished=1 WHERE id=?',(a['run_id'],))
            o.prune(db,1,100)
        rows={m['run_id']:m for m in o.manifests(self.data,self.job)}
        self.assertEqual(rows[a['run_id']]['state'],'expired')
        self.assertEqual(rows[active.id]['state'],'running')
        with self.assertRaises(ValueError): o.page(self.data,self.job,a['run_id'])

    def test_idle_flush_preserves_redaction_and_cleanup_without_new_capture(self):
        c=o.Capture(self.data,self.job,('split-secret',))
        c.feed(b'x'*1000+b'split-')
        c.flush()
        m,raw,part=o.page(self.data,self.job,c.id)
        self.assertEqual(m['state'],'running')
        self.assertGreater(len(raw),0)
        self.assertNotIn(b'split-',raw)
        c.feed(b'secret\n',final=True)
        c.finish()
        self.assertEqual(self.read(c.id),b'x'*1000+b'[REDACTED]\n')
        active=o.Capture(self.data,self.job,())
        with o.connect(self.data) as db:
            db.execute('UPDATE runs SET finished=1 WHERE id=?',(c.id,))
        o.cleanup(self.data)
        self.assertEqual({m['run_id']:m['state'] for m in o.manifests(self.data,self.job)},
                         {c.id:'expired',active.id:'running'})
        with o.connect(self.data) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM chunks WHERE run_id=?',(c.id,)).fetchone()[0],0)

    def test_binding_offsets_and_integrity(self):
        a=self.capture('é🚀abc'.encode())
        for job,run,offset in (('k'*32,a['run_id'],0),(self.job,'../bad',0),(self.job,a['run_id'],1),(self.job,a['run_id'],100)):
            with self.assertRaises(ValueError): o.page(self.data,job,run,offset)
        with o.connect(self.data) as db: db.execute('UPDATE chunks SET data=? WHERE run_id=?',(b'x'*9,a['run_id']))
        with self.assertRaises(ValueError): o.page(self.data,self.job,a['run_id'])

    def test_interrupted_and_unavailable_store(self):
        a=self.capture(b'visible prefix','ssh_timeout')
        self.assertEqual(a['state'],'interrupted')
        self.assertEqual(self.read(a['run_id']),b'visible prefix')
        with patch.object(o,'free_bytes',return_value=0):
            b=self.capture(b'other')
        self.assertEqual(b['reason'],'free_space_reserve')
        self.assertEqual(b['stored_bytes'],0)

    def test_two_independent_captures(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            a,b=list(pool.map(self.capture,(b'a'*500000,b'b'*700000)))
        self.assertEqual(self.read(a['run_id']),b'a'*500000)
        self.assertEqual(self.read(b['run_id']),b'b'*700000)
