import unittest
from unittest.mock import patch
import core
class V03Tests(unittest.TestCase):
    def test_shell_queue_never_executes(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d, patch.object(core,'DATA',Path(d)), patch.object(core,'run') as run:
            a=core.prepare_shell('paas-2','id',True)
            run.assert_not_called()
            run.return_value={'exit_code':0,'output':'ok'}
            self.assertEqual(core.decide(a['id'],True)['state'],'succeeded')
            run.assert_called_once_with('paas-2',['bash','-c','id'],elevate=True,timeout=120)
            with self.assertRaises(ValueError): core.decide(a['id'],True)
    def test_missing_password_fails_closed(self):
        with patch.dict('os.environ',{'SUDO_PASSWORD_PAAS_1':''}):
            self.assertEqual(core._run('paas-1',['id'],elevate=True)['exit_code'],126)
