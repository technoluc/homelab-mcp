import hashlib
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import upload_store as u


class Response:
    def __init__(self, chunks, length=None):
        self.chunks = iter(chunks)
        self.length = length

    def getheader(self, name):
        return self.length

    def read(self, size):
        return next(self.chunks, b'')


class NativeUploadStoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.scope = {**u.DEFAULTS, 'min_free_bytes': 0}

    def test_large_attachment_and_exact_hash(self):
        chunk = b'a' * u.CHUNK
        count = 257
        want = hashlib.sha256()
        for _ in range(count):
            want.update(chunk)
        with u.stage(self.root, 'a'*32, Response((chunk for _ in range(count)), str(count*u.CHUNK)), self.scope) as proof:
            self.assertEqual(proof, {'size': count*u.CHUNK, 'sha256': want.hexdigest()})
        with (self.root/('a'*32)).open('rb') as f:
            self.assertEqual(hashlib.file_digest(f, 'sha256').hexdigest(), want.hexdigest())

    def test_parallel_network_reads(self):
        gate = threading.Barrier(3, timeout=5)
        errors = []
        def upload(token):
            try:
                def chunks():
                    gate.wait()
                    yield b'abc'
                with u.stage(self.root, token, Response(chunks(), '3'), self.scope):
                    pass
            except Exception as exc:
                errors.append(exc)
        threads = [threading.Thread(target=upload, args=(c*32,)) for c in 'abc']
        for t in threads: t.start()
        for t in threads: t.join(8)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(errors, [])
        self.assertEqual([(self.root/(c*32)).read_bytes() for c in 'abc'], [b'abc']*3)

    def test_budget_and_disk_reserve(self):
        (self.root/('a'*32)).write_bytes(b'old')
        for scope in ({**self.scope, 'max_staged_bytes': 5}, {**self.scope, 'min_free_bytes': 10**30}):
            with self.assertRaises(ValueError):
                with u.stage(self.root, 'b'*32, Response([b'abc']), scope): pass
            self.assertFalse((self.root/('b'*32)).exists())
        self.assertEqual((self.root/('a'*32)).read_bytes(), b'old')

    def test_incomplete_and_configured_limit(self):
        for response, scope in [(Response([b'abc'], '4'), self.scope), (Response([b'abc'], '2'), self.scope),
                                (Response([b'abc']), {**self.scope, 'max_bytes': 2}), (Response([], '-1'), self.scope)]:
            with self.assertRaises(ValueError):
                with u.stage(self.root, 'a'*32, response, scope): pass
            self.assertFalse((self.root/('a'*32)).exists())

    def test_no_overwrite_and_ledger_failure(self):
        path = self.root/('a'*32)
        path.write_bytes(b'old')
        with self.assertRaises(FileExistsError):
            with u.stage(self.root, path.name, Response([b'new']), self.scope): pass
        self.assertEqual(path.read_bytes(), b'old')
        with self.assertRaises(RuntimeError):
            with u.stage(self.root, 'b'*32, Response([b'new']), self.scope):
                raise RuntimeError('ledger rejected')
        self.assertFalse((self.root/('b'*32)).exists())

    def test_cleanup_respects_active_and_pending(self):
        with u.stage(self.root, 'a'*32, Response([b'abc']), self.scope):
            u.prune(self.root, {}.get, time.time()+3600)
            self.assertTrue((self.root/('a'*32)).exists())
        u.prune(self.root, {'a'*32: 'pending'}.get, time.time()+3600)
        self.assertTrue((self.root/('a'*32)).exists())
        u.prune(self.root, {'a'*32: 'expired'}.get, time.time()+3600)
        self.assertFalse((self.root/('a'*32)).exists())

    def test_workflow_lock_serializes_only_same_step(self):
        first = threading.Event()
        released = threading.Event()
        same = threading.Event()
        other = threading.Event()
        def holder():
            with u.workflow_ingress(self.root, 'workflow', 'step'):
                first.set()
                released.wait(5)
        def waiter(step, signal):
            with u.workflow_ingress(self.root, 'workflow', step):
                signal.set()
        a = threading.Thread(target=holder)
        a.start()
        self.assertTrue(first.wait(2))
        b = threading.Thread(target=waiter, args=('step', same))
        c = threading.Thread(target=waiter, args=('other', other))
        b.start(); c.start()
        try:
            self.assertTrue(other.wait(2))
            self.assertFalse(same.is_set())
        finally:
            released.set()
            for t in (a, b, c): t.join(5)
        self.assertTrue(same.is_set())
        self.assertFalse(any(t.is_alive() for t in (a, b, c)))

    def test_concurrent_budget_no_overcommit(self):
        gate = threading.Barrier(2, timeout=5)
        scope = {**self.scope, 'max_staged_bytes': 3}
        accepted = []
        rejected = []
        def upload(token):
            try:
                def chunks():
                    gate.wait()
                    yield b'abc'
                with u.stage(self.root, token, Response(chunks(), '3'), scope): pass
                accepted.append(token)
            except ValueError:
                rejected.append(token)
        threads = [threading.Thread(target=upload, args=(c*32,)) for c in 'ab']
        for t in threads: t.start()
        for t in threads: t.join(8)
        self.assertEqual(len(accepted), 1)
        self.assertEqual(len(rejected), 1)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertTrue((self.root/accepted[0]).exists())
        self.assertFalse((self.root/rejected[0]).exists())

    def test_cleanup_ignores_nonregular_entries(self):
        (self.root/('a'*32)).mkdir()
        (self.root/('b'*32)).symlink_to(self.root/('a'*32))
        u.prune(self.root, {}.get, time.time()+3600)
        self.assertTrue((self.root/('a'*32)).is_dir())
        self.assertTrue((self.root/('b'*32)).is_symlink())

    def test_timeout_and_zero_length(self):
        with patch.object(u.time, 'monotonic', side_effect=[0, 0, 3601]):
            with self.assertRaises(TimeoutError):
                with u.stage(self.root, 'a'*32, Response([b'abc']), self.scope): pass
        self.assertFalse((self.root/('a'*32)).exists())
        with u.stage(self.root, 'a'*32, Response([], '0'), self.scope) as proof:
            self.assertEqual(proof['size'], 0)


if __name__ == '__main__': unittest.main()
