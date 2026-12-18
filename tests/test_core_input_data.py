"""Stdin-only data transport for fixed programs: no network, local child only."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core


class InputDataTransportTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core,'DATA',Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.enterContext(patch.dict(os.environ,{'SUDO_PASSWORD_NODE_A':'test-secret'}))
        self.seen=[]
        def local(host,args):
            self.seen.append((host,list(args)))
            # Echo stdin back so the test can see exactly what was delivered.
            return ['sh','-c','cat']
        self.enterContext(patch.object(core,'ssh_command',side_effect=local))

    def test_data_goes_to_stdin_only(self):
        value=b'synthetic-value-\x00\xff\n'
        r=core._run('node-b',['sh','-c','true','sh','name'],input_data=value)
        self.assertEqual(r['exit_code'],0)
        self.assertEqual(r['output'].encode('utf-8','replace'),value.decode('utf-8','replace').encode())
        host,argv=self.seen[0]
        self.assertNotIn('synthetic-value',' '.join(argv))

    def test_password_line_precedes_data(self):
        self.assertIn('node-a',core.PASSWORD_HOSTS)
        sink=Path(self.enterContext(tempfile.TemporaryDirectory()))/'stdin'
        core.ssh_command.side_effect=lambda host,args:(self.seen.append((host,list(args))),['sh','-c','cat > "$1"','sh',str(sink)])[1]
        with patch.object(core,'sudo_secret_ok',return_value=True):
            r=core._run('node-a',['sh','-c','true'],elevate=True,input_data=b'DATA')
        self.assertEqual(r['exit_code'],0)
        self.assertEqual(sink.read_bytes(),b'test-secret\nDATA')
        self.assertNotIn('test-secret',r['output'])
        self.assertEqual(self.seen[0][1][:5],['sudo','-k','-S','-p',''])

    def test_refusals(self):
        for kwargs in ({'input_data':'text'},{'input_data':b'x','stream_script':True}):
            with self.assertRaises(ValueError):
                core._run('node-b',['bash','-c','true'],**kwargs)
        if core.NAS_HOSTS:
            nas=sorted(core.NAS_HOSTS)[0]
            with self.assertRaises(ValueError):
                core._run(nas,['sh','-c','true'],input_data=b'x')
        self.assertEqual(self.seen,[])

    def test_audit_digest_covers_argv_only(self):
        argv=['sh','-c','true','sh','name']
        core.run('node-b',argv,input_data=b'first-secret')
        core.run('node-b',argv,input_data=b'second-secret')
        with core.transaction() as db:
            rows=[tuple(r) for r in db.execute('SELECT * FROM audit ORDER BY rowid DESC LIMIT 2')]
        text=repr(rows)
        self.assertNotIn('first-secret',text)
        self.assertNotIn('second-secret',text)
        digests={c for r in rows for c in r if isinstance(c,str) and len(c)==64}
        self.assertEqual(len(digests),1)


if __name__=='__main__':
    unittest.main()
