"""Synthetic filesystem tests only. No live transfer or network."""
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from experiments.resumable_transfer import Transfer
from export_store import PART_BYTES


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ResumeExperimentTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.raw = b'abcdefghijk'
        self.args = dict(size=len(self.raw), sha256=sha(self.raw), part_bytes=4, target='result.bin')

    def session(self, **kw):
        return Transfer(self.root, **{**self.args, **kw})

    def put(self, session, offset, raw=None):
        raw = self.raw[offset:offset+session.part_bytes] if raw is None else raw
        return session.put(offset, raw, sha(raw))

    def test_interruption_restart_out_of_order_and_duplicate(self):
        s = self.session()
        self.assertTrue(self.put(s, 8))
        self.assertTrue(self.put(s, 0))
        del s
        s = self.session()
        self.assertEqual(s.status(), {'received_bytes': 7, 'missing_offsets': [4], 'parts_complete': False})
        self.assertFalse(self.put(s, 0))
        self.assertTrue(self.put(s, 4))
        self.assertEqual(s.status(), {'received_bytes': 11, 'missing_offsets': [], 'parts_complete': True})
        self.assertEqual(s.publish(), {'size': 11, 'sha256': sha(self.raw)})
        self.assertEqual((self.root/'result.bin').read_bytes(), self.raw)
        with self.assertRaises(FileExistsError): s.publish()

    def test_abrupt_process_exit_rolls_back_uncommitted_part(self):
        s = self.session()
        self.put(s, 0)
        program = '''import os,sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute("INSERT INTO parts VALUES (?,?,?)",(4,sys.argv[2],b'efgh'))
    os._exit(17)
'''
        result = subprocess.run([sys.executable, '-c', program, str(s.db), sha(b'efgh')])
        self.assertEqual(result.returncode, 17)
        s = self.session()
        self.assertEqual(s.status()['missing_offsets'], [4, 8])
        self.put(s, 4); self.put(s, 8)
        self.assertEqual(s.publish()['sha256'], sha(self.raw))

    def test_conflict_bad_part_and_manifest(self):
        s = self.session(); self.put(s, 0)
        with self.assertRaises(ValueError): self.put(s, 0, b'xxxx')
        for offset, raw, digest in [(1,b'abcd',sha(b'abcd')), (4,b'e',sha(b'e')), (4,b'efgh','0'*64), (12,b'',sha(b''))]:
            with self.assertRaises(ValueError): s.put(offset, raw, digest)
        for change in ({'size':12}, {'sha256':'0'*64}, {'part_bytes':5}, {'target':'other.bin'}):
            with self.assertRaises(ValueError): self.session(**change)
        self.assertEqual(s.status()['received_bytes'], 4)

    def test_incomplete_and_wrong_final_hash_never_publish(self):
        s = self.session(); self.put(s, 0)
        with self.assertRaises(ValueError): s.publish()
        self.put(s, 4, b'xxxx'); self.put(s, 8)
        self.assertTrue(s.status()['parts_complete'])  # coverage, not final integrity
        with self.assertRaisesRegex(ValueError, 'Final size or SHA256'): s.publish()
        self.assertFalse((self.root/'result.bin').exists())
        self.assertEqual(list(self.root.glob('.assemble-*')), [])

    def test_existing_file_symlink_and_publish_failure(self):
        s = self.session()
        for offset in (0,4,8): self.put(s, offset)
        dest = self.root/'result.bin'; dest.write_bytes(b'old')
        with self.assertRaises(FileExistsError): s.publish()
        self.assertEqual(dest.read_bytes(), b'old')
        dest.unlink(); dest.symlink_to('absent')
        with self.assertRaises(FileExistsError): s.publish()
        self.assertTrue(dest.is_symlink()); self.assertFalse((self.root/'absent').exists())
        dest.unlink()
        with patch('experiments.resumable_transfer.os.link', side_effect=OSError('interrupted')):
            with self.assertRaises(OSError): s.publish()
        self.assertFalse(dest.exists()); self.assertTrue(s.status()['parts_complete'])
        self.assertEqual(s.publish()['sha256'], sha(self.raw))

    def test_concurrent_duplicate_and_publish(self):
        s = self.session()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.put(s, 0), range(12)))
        self.assertEqual(sum(results), 1)
        self.put(s, 4); self.put(s, 8)
        def finish(_):
            try: s.publish(); return True
            except FileExistsError: return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(finish, range(4))), 1)
        self.assertEqual((self.root/'result.bin').read_bytes(), self.raw)

    def test_tampered_persisted_part(self):
        s = self.session(); self.put(s, 0)
        with s.transaction() as db: db.execute('UPDATE parts SET data=? WHERE offset=0', (b'xxxx',))
        with self.assertRaises(ValueError): s.status()
        with self.assertRaises(ValueError): s.publish()
        self.assertFalse((self.root/'result.bin').exists())

    def test_existing_export_part_size_and_empty_file(self):
        self.raw = b'a' * PART_BYTES + b'b' * PART_BYTES + b'last'
        self.args.update(size=len(self.raw), sha256=sha(self.raw), part_bytes=PART_BYTES)
        s = self.session(); self.put(s, 0); self.put(s, PART_BYTES*2)
        s = self.session(); self.assertEqual(s.status()['missing_offsets'], [PART_BYTES])
        self.put(s, PART_BYTES); self.assertEqual(s.publish()['sha256'], sha(self.raw))
        with tempfile.TemporaryDirectory() as d:
            empty = Transfer(d,size=0,sha256=sha(b''),part_bytes=PART_BYTES,target='empty')
            self.assertTrue(empty.status()['parts_complete']); self.assertEqual(empty.publish()['size'],0)
            self.assertEqual((Path(d)/'empty').read_bytes(),b'')

    def test_lost_response_repeated_confirmation_never_republishes(self):
        s = self.session()
        for offset in (0,4,8): self.put(s, offset)
        # Simulate the caller losing the response after commit, not a network event.
        s.publish()
        s = self.session()
        dest = self.root/'result.bin'
        before = dest.stat()
        with patch.object(Transfer, 'publish', side_effect=AssertionError('no republish')), \
             patch('experiments.resumable_transfer.os.link', side_effect=AssertionError('no link')):
            result = s.confirm()
            self.assertEqual(result['status'], 'verified_local_publication')
            self.assertEqual(result['receipt']['size'], len(self.raw))
            self.assertEqual(result['receipt']['sha256'], sha(self.raw))
            with ThreadPoolExecutor(max_workers=4) as pool:
                self.assertEqual(list(pool.map(lambda _: self.session().confirm(), range(8))), [result]*8)
        self.assertEqual(dest.read_bytes(), self.raw)
        self.assertEqual((dest.stat().st_ino,dest.stat().st_mtime_ns), (before.st_ino,before.st_mtime_ns))

    def test_missing_receipt_never_adopts_identical_existing_target(self):
        s = self.session()
        for offset in (0,4,8): self.put(s, offset)
        unknown = {'status':'unknown','receipt':None}
        self.assertEqual(s.confirm(), unknown)
        dest = self.root/'result.bin'; dest.write_bytes(self.raw)
        self.assertEqual(s.confirm(), unknown)
        with self.assertRaises(FileExistsError): s.publish()
        self.assertEqual(s.confirm(), unknown)
        self.assertEqual(dest.read_bytes(), self.raw)

    def test_publication_without_durable_receipt_remains_unknown(self):
        s = self.session()
        for offset in (0,4,8): self.put(s, offset)
        real_fsync = os.fsync
        def fail_directory(fd):
            import stat
            if stat.S_ISDIR(os.fstat(fd).st_mode): raise OSError('fixture fsync uncertainty')
            return real_fsync(fd)
        with patch('experiments.resumable_transfer.os.fsync', side_effect=fail_directory):
            with self.assertRaises(OSError): s.publish()
        self.assertEqual((self.root/'result.bin').read_bytes(), self.raw)
        self.assertEqual(self.session().confirm(), {'status':'unknown','receipt':None})

    def test_receipt_requires_matching_current_file_and_persisted_evidence(self):
        s = self.session()
        for offset in (0,4,8): self.put(s, offset)
        s.publish(); original=s.confirm()
        dest=self.root/'result.bin'; unknown={'status':'unknown','receipt':None}
        self.assertEqual(original['status'],'verified_local_publication')
        dest.write_bytes(b'x'*len(self.raw)); self.assertEqual(s.confirm(),unknown)
        dest.write_bytes(self.raw); self.assertEqual(s.confirm(),original)
        with s.transaction() as db: db.execute("UPDATE receipt SET sha=?",('0'*64,))
        self.assertEqual(s.confirm(),unknown)
        with s.transaction() as db: db.execute('UPDATE receipt SET sha=?',(sha(self.raw),))
        dest.rename(self.root/'old.bin'); self.assertEqual(s.confirm(),unknown)
        dest.symlink_to('old.bin'); self.assertEqual(s.confirm(),unknown)
        dest.unlink(); dest.write_bytes(self.raw); self.assertEqual(s.confirm(),unknown)
        self.assertEqual(dest.read_bytes(),self.raw)

    def test_receipts_isolated_for_two_identical_manifests(self):
        s=self.session()
        with tempfile.TemporaryDirectory() as d:
            other=Transfer(d,**self.args)
            for offset in (0,4,8): self.put(s,offset); self.put(other,offset)
            s.publish(); first=s.confirm()
            self.assertEqual(other.confirm(),{'status':'unknown','receipt':None})
            other.publish(); second=other.confirm()
            self.assertNotEqual(first['receipt']['id'],second['receipt']['id'])
            with other.transaction() as db: db.execute('DELETE FROM receipt')
            self.assertEqual(other.confirm(),{'status':'unknown','receipt':None})
            self.assertEqual(s.confirm(),first)

    def test_recorded_publication_cannot_be_replayed_after_target_disappears(self):
        s = self.session()
        for offset in (0,4,8): self.put(s, offset)
        s.publish()
        dest = self.root/'result.bin'
        dest.rename(self.root/'retained.bin')
        self.assertEqual(s.confirm(), {'status':'unknown','receipt':None})
        with patch('experiments.resumable_transfer.os.link', side_effect=AssertionError('no replay')):
            with self.assertRaises(FileExistsError): s.publish()
        self.assertFalse(dest.exists())
        self.assertEqual((self.root/'retained.bin').read_bytes(), self.raw)
