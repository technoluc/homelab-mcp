import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import core

class ApprovalTests(unittest.TestCase):
    def test_reject_and_no_replay(self):
        cid = 'a' * 64
        host = next(iter(core.HOSTS))
        with tempfile.TemporaryDirectory() as d, patch.object(core, 'DATA', Path(d)), patch.object(core, 'run', return_value={'exit_code': 0, 'output': cid}) as run:
            action = core.prepare(host, cid, 'restart')
            self.assertEqual(core.decide(action['id'], False)['state'], 'rejected')
            with self.assertRaises(ValueError):
                core.decide(action['id'], True)
            self.assertEqual(run.call_count, 1)

    def test_invalid_container(self):
        with self.assertRaises(ValueError):
            core.container_id('name; command')

    def test_approval_once(self):
        cid = 'b' * 64
        host = next(iter(core.HOSTS))
        with tempfile.TemporaryDirectory() as d, patch.object(core, 'DATA', Path(d)), patch.object(core, 'run', return_value={'exit_code': 0, 'output': cid}) as run:
            action = core.prepare(host, cid, 'start')
            self.assertEqual(core.decide(action['id'], True)['state'], 'succeeded')
            with self.assertRaises(ValueError):
                core.decide(action['id'], True)
            self.assertEqual(run.call_count, 2)
