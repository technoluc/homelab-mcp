import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import shell_transport as s


class StreamTests(unittest.TestCase):
    def run_script(self, interpreter, script, actual=None):
        return subprocess.run(s.stream_command(interpreter, script), input=(script if actual is None else actual).encode(), capture_output=True, timeout=10)

    def test_sizes_unicode_heredoc_and_stdin_eof(self):
        for interpreter in ('sh', 'bash'):
            for size in (20000, 200000, 2200000):
                script = '#'+('x'*size)+'\ncat <<\'EOF\'\nUnicode: café 🚀 $literal\nEOF\nif read -r line; then exit 92; fi\nprintf done\n'
                result = self.run_script(interpreter, script)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.decode(), 'Unicode: café 🚀 $literal\ndone')

    def test_partial_and_changed_bytes_never_execute(self):
        script = 'printf SHOULD_NOT_RUN\n#'+('x'*20000)+'\n'
        for actual in (script[:-1], script.replace('x', 'y', 1)):
            result = self.run_script('bash', script, actual)
            self.assertEqual(result.returncode, 125)
            self.assertNotIn(b'SHOULD_NOT_RUN', result.stdout)

    def test_script_exit_code_and_cleanup(self):
        result = self.run_script('bash', 'printf "%s\\n" "$0"\nexit 23\n')
        self.assertEqual(result.returncode, 23)
        self.assertFalse(Path(result.stdout.decode().strip()).exists())

    def test_password_separate_even_if_sudo_does_not_read_stdin(self):
        with tempfile.TemporaryDirectory() as d:
            sudo = Path(d)/'sudo'
            sudo.write_text('#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n')
            sudo.chmod(0o700)
            env = dict(os.environ, PATH=d+':'+os.environ['PATH'])
            script = '#'+('x'*200000)+'\nif read -r line; then exit 93; fi\nprintf verified\n'
            result = subprocess.run(s.stream_command('bash',script,password_sudo=True),input=('synthetic-password\n'+script).encode(),capture_output=True,env=env,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,b'verified')
            self.assertNotIn(b'synthetic-password',result.stderr)

    def test_timeout_policy_and_exact_integer_contract(self):
        from unittest.mock import patch
        with patch.dict(os.environ,{s.TIMEOUT_POLICY_ENV:'0'}):
            self.assertEqual(s.request_timeout(86400),86400)
            self.assertEqual(s.parse_timeout('86400'),86400)
            for bad in (False,0,-1,1.5,'1',2**53):
                with self.assertRaises(ValueError): s.request_timeout(bad)
            for bad in ('0','01','+1',' 1','١',str(2**53)):
                with self.assertRaises(ValueError): s.parse_timeout(bad)
        with patch.dict(os.environ,{s.TIMEOUT_POLICY_ENV:'7200'}):
            self.assertEqual(s.request_timeout(7200),7200)
            with self.assertRaisesRegex(ValueError,'owner policy'): s.request_timeout(7201)
            self.assertEqual(s.parse_timeout('86400'),86400)
        for bad in ('','-1','1.5','yes'):
            with patch.dict(os.environ,{s.TIMEOUT_POLICY_ENV:bad}):
                with self.assertRaises(ValueError): s.request_timeout(120)

    def test_validation_and_fingerprint(self):
        for bad in ('', ' \n', 'id\x00'):
            with self.assertRaises(ValueError):
                s.describe(bad)
        p = dict(script='id', elevate=False, timeout=120, script_transport=s.TRANSPORT)
        original = s.fingerprint('fixture','bash',p)
        for changed in (dict(p,script='id\n'),dict(p,elevate=True),dict(p,timeout=121)):
            self.assertNotEqual(original,s.fingerprint('fixture','bash',changed))
        self.assertNotEqual(original,s.fingerprint('other','bash',p))
        self.assertNotEqual(original,s.fingerprint('fixture','sh',p))

    def test_review_pages_exact_utf8_boundaries_and_commitment(self):
        import hashlib
        for script in ('x', 'x'*4096, 'x'*4095+'\r\n', 'x'*4095+'🚀',
                       ('é🚀\t\r\n'+'x'*4100)*30+'final  \n','🚀'*550000):
            raw,pages=s.review_pages(script)
            offset=0;parts=[]
            for start,end in pages:
                self.assertEqual(start,offset)
                self.assertLessEqual(end-start,s.REVIEW_PAGE_BYTES)
                self.assertGreater(end,start)
                chunk=raw[start:end]
                chunk.decode('utf-8')
                self.assertNotEqual(raw[end-1:end+1],b'\r\n')
                parts.append(chunk);offset=end
            self.assertEqual(offset,len(raw))
            self.assertEqual(b''.join(parts),script.encode())
            self.assertEqual(hashlib.sha256(b''.join(parts)).hexdigest(),s.describe(script)['script_sha256'])
