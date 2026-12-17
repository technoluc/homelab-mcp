"""Audit text, filters and grouping of direct read-only events; disposable ledger, no SSH."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import performance_ops


class AuditFilterTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        p = patch.object(core, 'DATA', Path(t.name))
        p.start()
        self.addCleanup(p.stop)
        r = patch.object(core, '_run', return_value={'exit_code': 0, 'output': 'ok'})
        r.start()
        self.addCleanup(r.stop)

    def test_direct_reads_are_named_filtered_and_grouped(self):
        marker = performance_ops.CURRENT_TOOL.set('system_health')
        try:
            for host in ('node-c', 'node-a', 'node-a'):
                core.run(host, ['python3', '-I', '-c', 'print(1)'])
        finally:
            performance_ops.CURRENT_TOOL.reset(marker)
        core.run('node-a', ['bash', '-c', 'echo secret123'])
        core.JOB.live_id = 'A' * 32
        try:
            core.run('node-a', ['bash', '-c', 'echo secret456'])
        finally:
            core.JOB.live_id = None
        rows = core.audit_recent(10)
        self.assertEqual(rows[0]['command'], '[custom command omitted; see approved action record]')
        self.assertEqual(rows[0]['origin'], 'action')
        self.assertEqual(rows[1]['command'], '[fixed read-only diagnostic]')
        self.assertEqual(rows[2]['command'], '[fixed read-only diagnostic: system_health]')
        self.assertNotIn('secret', repr(rows))
        grouped = core.audit_recent(10, group_reads=True)
        self.assertEqual(len(grouped), 3)
        self.assertEqual((grouped[2]['count'], sorted(grouped[2]['hosts'])), (3, ['node-a', 'node-c']))
        self.assertIsNone(grouped[2]['host'])
        self.assertEqual(grouped[1]['host'], 'node-a')
        direct = core.audit_recent(10, origin='direct_read_only', host='node-c')
        self.assertEqual([r['host'] for r in direct], ['node-c'])
        self.assertEqual(core.audit_recent(10, origin='action')[0]['action_id'], 'A' * 32)
        # A legacy direct row with the old text no longer points to a missing action.
        with core.transaction() as db:
            db.execute("UPDATE audit_details SET command='[custom command omitted; see approved action record]' WHERE command='[fixed read-only diagnostic]'")
        legacy = core.audit_recent(10)[1]
        self.assertEqual((legacy['origin'], legacy['command']), ('legacy_unknown', '[command omitted; recorded before origin tracking]'))
        with self.assertRaises(ValueError):
            core.audit_recent(10, origin='everything')
        with self.assertRaises(ValueError):
            core.audit_recent(10, host='nope')


if __name__ == '__main__':
    unittest.main()
