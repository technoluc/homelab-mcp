import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import routine_archive_ops as a


class ArchiveRecipeTests(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.backup=root/'backup';self.backup.mkdir()
        self.scratch=root/'scratch';self.scratch.mkdir(mode=0o700)
        self.volume=root/'volume';self.volume.mkdir()
        (self.volume/'live').write_text('live untouched')
        self.source_id='a'*32
        self.archive=self.backup/('volume-'+self.source_id+'.tar.gz')
        self.bin=root/'bin';self.bin.mkdir()
        docker=self.bin/'docker'
        self.info=dict(Name='fixture',Driver='local',Options=None,Mountpoint=str(self.volume))
        docker.write_text('#!/bin/sh\ncat <<\'EOF\'\n'+json.dumps([self.info])+'\nEOF\n');docker.chmod(0o700)
        self.env=dict(os.environ,PATH=str(self.bin)+':'+os.environ['PATH'])
        self.make_archive()

    def make_archive(self,extra=None):
        with tarfile.open(self.archive,'w:gz') as tar:
            folder=tarfile.TarInfo('./folder');folder.type=tarfile.DIRTYPE;tar.addfile(folder)
            data=b'file fixture'*100000
            entry=tarfile.TarInfo('./folder/data');entry.size=len(data);tar.addfile(entry,io.BytesIO(data))
            if extra: tar.addfile(extra,io.BytesIO(b'evil') if extra.isreg() else None)
        self.original=self.archive.read_bytes()
        self.sha=hashlib.sha256(self.original).hexdigest()

    def invoke(self,mode='verify',scratch=None,digest=None,reserve=0):
        return subprocess.run([sys.executable,'-c',a.PROGRAM,mode,'fixture',str(self.backup),self.source_id,str(len(self.original)),digest or self.sha,str(self.scratch if scratch is None else scratch),str(reserve)],capture_output=True,env=self.env,timeout=10)

    def test_exact_archive_reverification_is_readonly(self):
        r=self.invoke();self.assertEqual(r.returncode,0,r.stderr)
        p=json.loads(r.stdout)
        self.assertTrue(p['archive_verified']);self.assertFalse(p['filesystem_smoke_test'])
        self.assertFalse(p['live_restore_performed'])
        self.assertEqual(self.archive.read_bytes(),self.original)
        self.assertEqual(list(self.scratch.iterdir()),[])

    def test_smoke_test_extracts_verifies_and_cleans(self):
        r=self.invoke('restore_test');self.assertEqual(r.returncode,0,r.stdout)
        p=json.loads(r.stdout)
        self.assertTrue(p['filesystem_smoke_test']);self.assertTrue(p['scratch_cleaned'])
        self.assertFalse(p['metadata_restored']);self.assertFalse(p['application_restore_tested'])
        self.assertEqual(p['files'],1);self.assertEqual(p['restored_bytes'],1200000)
        self.assertEqual(list(self.scratch.iterdir()),[])
        self.assertEqual((self.volume/'live').read_text(),'live untouched')
        self.assertEqual(self.archive.read_bytes(),self.original)

    def test_wrong_digest_and_changed_archive(self):
        self.assertNotEqual(self.invoke(digest='b'*64).returncode,0)
        self.archive.write_bytes(self.original+b'changed')
        self.assertNotEqual(self.invoke().returncode,0)

    def test_symlink_archive_never_followed(self):
        link=tarfile.TarInfo('bad');link.type=tarfile.SYMTYPE;link.linkname=str(self.volume)
        self.make_archive(link)
        self.assertNotEqual(self.invoke('restore_test').returncode,0)
        self.assertEqual((self.volume/'live').read_text(),'live untouched')
        self.assertEqual(list(self.scratch.iterdir()),[])

    def test_path_escape_no_write(self):
        entry=tarfile.TarInfo('../../outside');entry.size=4
        self.make_archive(entry)
        self.assertNotEqual(self.invoke('restore_test').returncode,0)
        self.assertFalse((self.scratch.parent/'outside').exists())
        self.assertEqual(list(self.scratch.iterdir()),[])

    def test_scratch_scope_and_reserve(self):
        for path in (self.volume,self.backup,self.scratch.parent):
            self.assertNotEqual(self.invoke('restore_test',scratch=path).returncode,0)
        self.assertNotEqual(self.invoke('restore_test',reserve=2**62).returncode,0)
        self.assertEqual(list(self.scratch.iterdir()),[])

    def test_symlink_archive_path_rejected(self):
        real=self.backup/'real.tar.gz';self.archive.rename(real);self.archive.symlink_to(real)
        self.assertNotEqual(self.invoke().returncode,0)
