import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import output_store as o


class CaptureLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict('os.environ', {
            'HOMELAB_OUTPUT_MIN_FREE_BYTES': '0',
            'HOMELAB_OUTPUT_MAX_BYTES': '0',
            'HOMELAB_OUTPUT_RETENTION_SECONDS': '604800',
        }))
        self.job = 'j' * 32

    def chunks(self, capture):
        with o.connect(self.data) as db:
            return [tuple(row) for row in db.execute(
                'SELECT offset,size,sha256,data FROM chunks WHERE run_id=? ORDER BY offset', (capture.id,))]

    def test_recovered_run_never_accepts_late_output_or_completion(self):
        capture = o.Capture(self.data, self.job, ())
        capture.feed(b'a' * o.CHUNK + b'\n' * o.LOOK)
        before = self.chunks(capture)
        self.assertTrue(before)
        o.recover(self.data)
        saved = o.manifests(self.data, self.job)[0]
        capture.feed(b'b' * o.CHUNK, final=True)
        capture.flush()
        proof = capture.finish()
        self.assertEqual(self.chunks(capture), before)
        self.assertEqual(o.manifests(self.data, self.job)[0], saved)
        for key in ('state', 'reason', 'stored_bytes', 'observed_bytes', 'parts', 'sha256'):
            self.assertEqual(proof[key], saved[key])
        self.assertEqual(proof['state'], 'interrupted')

    def test_duplicate_finish_and_late_feed_preserve_complete_manifest(self):
        capture = o.Capture(self.data, self.job, ())
        capture.feed(b'hello', final=True)
        first = capture.finish()
        self.assertEqual(first['state'], 'complete')
        before = self.chunks(capture)
        capture.feed(b'late output', final=True)
        capture.flush()
        self.assertEqual(capture.finish('late interruption'), first)
        self.assertEqual(self.chunks(capture), before)

    def test_expired_capture_never_repopulates_deleted_chunks(self):
        capture = o.Capture(self.data, self.job, ())
        capture.feed(b'hello', final=True)
        capture.finish()
        with o.connect(self.data) as db:
            db.execute('UPDATE runs SET finished=1 WHERE id=?', (capture.id,))
        o.cleanup(self.data)
        self.assertEqual(self.chunks(capture), [])
        capture.feed(b'late data', final=True)
        self.assertEqual(capture.finish()['state'], 'expired')
        self.assertEqual(self.chunks(capture), [])

    def test_independent_capture_remains_writable_after_other_finishes(self):
        first = o.Capture(self.data, self.job, ())
        other = o.Capture(self.data, 'k' * 32, ())
        first.feed(b'first', final=True)
        first.finish()
        first.feed(b'late', final=True)
        other.feed('café'.encode(), final=True)
        proof = other.finish()
        self.assertEqual(proof['state'], 'complete')
        self.assertEqual(proof['sha256'], hashlib.sha256('café'.encode()).hexdigest())
        self.assertEqual(o.page(self.data, other.job_id, other.id)[1], 'café'.encode())
        self.assertEqual(o.page(self.data, first.job_id, first.id)[1], b'first')

    def test_finish_without_final_feed_is_not_complete(self):
        capture = o.Capture(self.data, self.job, ())
        capture.feed(b'last bytes still in redactor')
        proof = capture.finish()
        self.assertEqual(proof['state'], 'partial')
        self.assertEqual(proof['reason'], 'capture_not_finalized')
        self.assertEqual(proof['stored_bytes'], 0)

    def test_legacy_extra_chunks_are_not_returned_as_verified_output(self):
        capture = o.Capture(self.data, self.job, ())
        capture.feed(b'hello', final=True)
        capture.finish()
        late = b'late'
        with o.connect(self.data) as db:
            db.execute('INSERT INTO chunks VALUES (?,?,?,?,?)', (
                capture.id, 5, len(late), hashlib.sha256(late).hexdigest(), late))
        for native in (False, True):
            with self.assertRaisesRegex(ValueError, 'Output integrity gap'):
                o.page(self.data, self.job, capture.id, native=native)

    def test_missing_manifest_is_not_reported_complete(self):
        capture = o.Capture(self.data, self.job, ())
        with o.connect(self.data) as db:
            db.execute('DELETE FROM runs WHERE id=?', (capture.id,))
        capture.feed(b'', final=True)
        proof = capture.finish()
        self.assertEqual(proof['state'], 'partial')
        self.assertEqual(proof['reason'], 'manifest_write_failed')


if __name__ == '__main__':
    unittest.main()
