import os
import shlex
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import core
import nas_ops

class NasTests(unittest.TestCase):
    def test_separate_host(self):
        self.assertNotIn("qnap",core.HOSTS)
        self.assertEqual(core.NAS_HOSTS["qnap"],"admin@192.168.40.200")
        self.assertEqual(core.shell_for_host("qnap"),"sh")
        self.assertEqual(core.shell_for_host("paas-1"),"bash")
        with self.assertRaises(ValueError):
            core._run("qnap",["docker","ps"])
        with self.assertRaises(ValueError):
            core.prepare_shell("qnap","id",elevate=True)

    def test_native_profiles_preserve_binary_stream_and_arguments(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            system=root/'system-profile'
            system.write_text('test -z "${USER-}" || exit 90\n'
                              'test -z "${PS1-}" || exit 91\n'
                              'PATH=/usr/bin:/bin; export PATH\n'
                              'printf system-noise\n'
                              'read ignored || :\n')
            (root/'.profile').write_text('test -n "$USER" || exit 92\n'
                                         'PATH="$HOME/native/bin:$PATH"; export PATH\n'
                                         'printf user-noise\n'
                                         'read ignored || :\n')
            payload=b'\x00\xffbinary\n'
            program='import os,sys; assert sys.argv[1]=="a b; $HOME"; assert os.environ["PATH"].startswith(os.environ["HOME"]+"/native/bin:"); sys.stdout.buffer.write(sys.stdin.buffer.read())'
            cmd=core.ssh_command('qnap',[sys.executable,'-c',program,'a b; $HOME'])
            argv=shlex.split(cmd[-1])
            self.assertEqual(argv[:2],['/bin/sh','-c'])
            self.assertNotIn('PATH=/opt/bin',argv[2])
            argv[2]=argv[2].replace('/etc/profile',shlex.quote(str(system)))
            result=subprocess.run(argv,input=payload,capture_output=True,env={**os.environ,'HOME':d,'USER':'admin','PS1':'fake'},timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,payload)
            (root/'.profile').unlink()
            result=subprocess.run(argv,input=payload,capture_output=True,env={**os.environ,'HOME':d,'USER':'admin'},timeout=10)
            self.assertEqual(result.returncode,125)
            self.assertEqual(result.stdout,b'')
        self.assertEqual(core.ssh_command('node-a',['hostname'])[-1],'hostname')

    def test_original_approval_required_and_sh_dispatch(self):
        with tempfile.TemporaryDirectory() as d, patch.object(core,"DATA",Path(d)), patch.object(core,"run",return_value={"exit_code":0,"output":"ok"}) as run:
            a=core.prepare_shell("qnap","printf hello")
            self.assertEqual(core.status(a["id"])["state"],"pending")
            self.assertEqual(core.pending_approval(a["id"])["title"],a["title"])
            run.assert_not_called()
            self.assertEqual(core.decide(a["id"],True)["state"],"succeeded")
            run.assert_called_once_with("qnap",["sh","-c","printf hello"],elevate=False,timeout=120)
            with self.assertRaises(ValueError):
                core.decide(a["id"],True)

    def test_legacy_path_override_rejected_before_card(self):
        prefix = '/opt/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH'
        with tempfile.TemporaryDirectory() as d, patch.object(core, 'DATA', Path(d)), patch.object(core, 'run') as run:
            for script in ('PATH='+prefix, 'export PATH='+prefix, 'set -eu\nexport PATH="'+prefix+'"\nhostname'):
                with self.assertRaisesRegex(ValueError, 'legacy PATH override'):
                    core.prepare_shell('qnap', script)
            self.assertFalse((Path(d)/'actions.db').exists())
            run.assert_not_called()
            # Explicit owner approval-chain tests remain possible; not automatic execution.
            card = core.prepare_shell('qnap', 'hostname')
            self.assertEqual(core.status(card['id'])['state'], 'pending')
            run.assert_not_called()

    def test_path_and_limits(self):
        for path in ["/etc/passwd","reports/../secret.json","reports/x;id.log","runs/abc/console.log","reports/key.pem","reports/.hidden.json","reports/a.zip","reports/platforms/20261127T142703Z-5602/../../x.json"]:
            with self.assertRaises(ValueError):
                nas_ops.read_file(path)
        for directory in ["..","/share/Library","cache","reports/../runs","reports/a"]:
            with self.assertRaises(ValueError):
                nas_ops.list_files(directory)
        with self.assertRaises(ValueError):
            nas_ops.read_file("reports/a.csv",blocks=5)
        with self.assertRaises(ValueError):
            nas_ops.read_file("reports/a.csv",block=1,tail=True)

    def test_portable_scripts_against_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"reports").mkdir()
            (root/"runs"/"20261127T142703Z-5602").mkdir(parents=True)
            log=root/"runs"/"20261127T142703Z-5602"/"console.log"
            log.write_text("line\n"*5000)
            (root/"reports"/"a.csv").write_text("x,y\n"*6000)
            (root/"reports"/"secret.json").symlink_to("/etc/passwd")
            (root/"reports"/"bad.zip").write_bytes(b"zip")
            (root/"reports"/"aaa-unsupported-dir").mkdir()
            (root/"runs"/"20261127T142703Z-5602"/"batch-progress.txt").write_text("Batch: n64 | 42/100 bestanden\n")
            (root/"runs"/"99999999T999999Z-not-a-pid").mkdir()
            def local(host,args,timeout=30):
                self.assertEqual(host,"qnap")
                self.assertEqual(args[:2],["sh","-c"])
                script=args[2].replace("root=/share/Library/igir","root="+d)
                p=subprocess.run(["sh","-c",script,*args[3:]],capture_output=True,text=True,timeout=timeout)
                return {"exit_code":p.returncode,"output":p.stdout+p.stderr,"truncated":False}
            with patch.object(core,"run",side_effect=local):
                result=nas_ops.list_files("reports",limit=1)
                self.assertEqual(result["items"],[{"kind":"file","path":"reports/a.csv"}])
                self.assertFalse(result["has_more"])
                result=nas_ops.read_file("reports/a.csv")
                self.assertEqual(result["collection_status"],"ok")
                self.assertEqual(len(result["output"]),16384)
                self.assertEqual(result["next_block"],4)
                self.assertEqual(nas_ops.read_file("reports/a.csv",block=4)["next_block"],None)
                self.assertNotEqual(nas_ops.read_file("reports/secret.json")["exit_code"],0)
                self.assertEqual(len(nas_ops.read_file("runs/20261127T142703Z-5602/console.log",tail=True)["output"]),16384)
                observed=nas_ops.igir_status()["output"]
                self.assertIn("Latest directory candidate: runs/20261127T142703Z-5602",observed)
                self.assertIn("Batch: n64 | 42/100 bestanden",observed)
                self.assertNotIn("not-a-pid",observed)
                missing=nas_ops.list_files("reports/platforms")
                self.assertEqual(missing["collection_status"],"partial")
                self.assertIn("Igir directory not found",missing["error"])
                (root/"reports"/"b.JSON").write_text("{}")
                (root/"reports"/"platforms").mkdir()
                first=nas_ops.list_files("reports",limit=2)
                self.assertEqual([x["path"] for x in first["items"]],["reports/a.csv","reports/b.JSON"])
                self.assertTrue(first["has_more"])
                second=nas_ops.list_files("reports",offset=first["next_offset"],limit=2)
                self.assertEqual(second["items"],[{"kind":"directory","path":"reports/platforms"}])
                self.assertFalse(second["has_more"])


class RomCapacityTests(unittest.TestCase):
    HEADER="Filesystem 1024-blocks Used Available Capacity Mounted on\n"
    def test_exact_capacity_no_device_or_mount_disclosure(self):
        sample=self.HEADER+"/dev/fixture 1000 300 650 32% /secret-path\n"
        with patch.object(nas_ops,"_run",return_value={"collection_status":"ok","output":sample}) as run:
            r=nas_ops.rom_capacity()
        run.assert_called_once_with("LC_ALL=C; export LC_ALL; df -kP /share/Library",timeout=15)
        self.assertEqual(r,{"collection_status":"ok","scope":"rom_share_filesystem","metrics":{"total_bytes":1024000,"used_bytes":307200,"available_bytes":665600,"used_pct":32}})
    def test_unknown_formats_inconsistent_values_and_failure(self):
        for row in ("bad","/dev/fixture 1000 500 600 50% /share","/dev/fixture 0 0 0 0% /share","/dev/fixture 1000 100 900 101% /share","/dev/fixture 1000 100 900 10% /share\nextra"):
            with self.assertRaises(ValueError):
                nas_ops.parse_rom_capacity(self.HEADER+row)
        with patch.object(nas_ops,"_run",return_value={"collection_status":"partial","output":"secret"}):
            self.assertEqual(nas_ops.rom_capacity(),{"collection_status":"partial"})
