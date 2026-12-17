import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import routine_ops as r


class RoutinePolicyTests(unittest.TestCase):
    def rule(self):
        return dict(id='project-backups',host='lab',volumes=['project_data','project_cache'],root='/backups/project',timeout=7200,queue_seconds=3600)

    def test_owner_policy_exact_and_default_closed(self):
        body=r.scope('lab','project_data',{'lab'},json.dumps([self.rule()]))
        self.assertEqual(body['policy_id'],'project-backups')
        self.assertEqual(body['timeout'],7200)
        for host,volume,raw in [('lab','project_data',''),('other','project_data',json.dumps([self.rule()])),('lab','project_data;id',json.dumps([self.rule()])),('lab','unknown',json.dumps([self.rule()]))]:
            with self.assertRaises(ValueError): r.scope(host,volume,{'lab'},raw)

    def test_invalid_or_ambiguous_policy(self):
        for change in (dict(root='/'),dict(root='/backups/../etc'),dict(root='/backups//project'),dict(timeout=True),dict(volumes=['*']),dict(queue_seconds=0)):
            with self.assertRaises(ValueError): r.rules({'lab'},json.dumps([dict(self.rule(),**change)]))
        with self.assertRaises(ValueError): r.rules({'lab'},json.dumps([self.rule(),dict(self.rule(),id='duplicate')]))

    def test_policy_change_changes_scope(self):
        a=r.scope('lab','project_data',{'lab'},json.dumps([self.rule()]))
        for change in (dict(root='/backups/other'),dict(timeout=7201),dict(volumes=['project_data'])):
            b=r.scope('lab','project_data',{'lab'},json.dumps([dict(self.rule(),**change)]))
            self.assertNotEqual(r.digest(a),r.digest(b))


class BackupRecipeTests(unittest.TestCase):
    def setUp(self):
        self.folder=self.enterContext(tempfile.TemporaryDirectory())
        root=Path(self.folder)
        self.source=root/'source';self.source.mkdir()
        self.backup=root/'backup';self.backup.mkdir()
        (self.source/'file.txt').write_text('fixture data')
        self.bin=root/'bin';self.bin.mkdir()
        self.env=dict(os.environ,PATH=str(self.bin)+':'+os.environ['PATH'])
        self.token='a'*32
        self.info=dict(Name='project_data',Driver='local',Options=None,Mountpoint=str(self.source))

    def invoke(self,program=None,**changes):
        info=json.dumps([dict(self.info,**changes)])
        docker=self.bin/'docker'
        docker.write_text('#!/bin/sh\ncat <<\'EOF\'\n'+info+'\nEOF\n')
        docker.chmod(0o700)
        return subprocess.run([sys.executable,'-c',program or r.BACKUP_PROGRAM,'project_data',str(self.backup),self.token],env=self.env,capture_output=True,timeout=10)

    def test_backup_verified_no_overwrite(self):
        result=self.invoke()
        self.assertEqual(result.returncode,0,result.stderr)
        proof=json.loads(result.stdout)
        archive=Path(proof['archive'])
        self.assertEqual(proof['source_consistency'],'live_not_quiesced')
        self.assertFalse(proof['restore_tested'])
        import hashlib
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),proof['sha256'])
        with tarfile.open(archive) as tar:
            self.assertEqual(tar.extractfile('./file.txt').read(),b'fixture data')
        original=archive.read_bytes()
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertEqual(archive.read_bytes(),original)
        self.assertEqual(list(self.backup.iterdir()),[archive])

    def test_wrong_volume_remote_driver_or_options_no_archive(self):
        for change in (dict(Name='another'),dict(Driver='nfs'),dict(Options={'device':'elsewhere'}),dict(Mountpoint=str(self.backup))):
            result=self.invoke(**change)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(list(self.backup.iterdir()),[])

    def test_existing_partial_is_never_deleted(self):
        other=self.backup/('.homelab-'+self.token+'-'+'f'*16+'.partial')
        other.write_text('other operation')
        program="import secrets\nsecrets.token_hex=lambda n:'f'*16\n"+r.BACKUP_PROGRAM
        self.assertNotEqual(self.invoke(program=program).returncode,0)
        self.assertEqual(other.read_text(),'other operation')
        self.assertEqual(list(self.backup.iterdir()),[other])
