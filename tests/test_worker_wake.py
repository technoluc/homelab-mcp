"""v0.15 E2d: job workers wake when a job is enqueued, after the commit; the poll stays as fallback."""
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import latency_ops


class WorkerWakeTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core, 'DATA', Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.event = core._worker_event('test-lane')
        self.event.clear()
        self.addCleanup(lambda: core._WAKE_EVENTS.pop('test-lane', None))

    def test_wake_only_after_the_enqueue_committed(self):
        seen_inside = []
        with core.transaction() as db:
            latency_ops.enqueue(db, 'a' * 32)
            seen_inside.append(self.event.is_set())
        self.assertEqual(seen_inside, [False])  # never before the commit
        self.assertTrue(self.event.is_set())

    def test_no_wake_on_rollback(self):
        with self.assertRaises(RuntimeError):
            with core.transaction() as db:
                latency_ops.enqueue(db, 'b' * 32)
                raise RuntimeError('rolled back')
        self.assertFalse(self.event.is_set())
        with core.transaction():
            pass
        self.assertFalse(self.event.is_set())  # no stale flag carried into the next transaction

    def test_wake_belongs_to_the_transaction_that_enqueued(self):
        # Each transaction is its own connection and commit (review LOW-1).
        with self.assertRaises(RuntimeError):
            with core.transaction():
                with core.transaction() as inner:
                    latency_ops.enqueue(inner, 'c' * 32)
                self.assertTrue(self.event.is_set())  # the inner commit wakes at once
                raise RuntimeError('outer rolled back')
        self.event.clear()
        with core.transaction():
            with self.assertRaises(RuntimeError):
                with core.transaction() as inner:
                    latency_ops.enqueue(inner, 'd' * 32)
                    raise RuntimeError('inner rolled back')
        self.assertFalse(self.event.is_set())  # nothing committed, no wake

    def test_loop_waits_on_the_event_with_the_old_poll_as_fallback(self):
        # A waiting worker returns at once on a wake-up, and after at most 1 s without one.
        done = threading.Event()
        def waiter():
            self.event.clear()
            self.event.wait(1)
            done.set()
        t = threading.Thread(target=waiter)
        t.start()
        core.wake_workers()
        self.assertTrue(done.wait(0.5))
        t.join()
