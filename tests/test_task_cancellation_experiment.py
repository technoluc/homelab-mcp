"""Pure state fixtures; no subprocess, network or live cancellation."""
import itertools
import unittest
from experiments.task_cancellation import TaskKey, Task, Event, transition, apply


class CancellationModelTests(unittest.TestCase):
    def setUp(self):
        self.key = TaskKey('owner-fixture', 'task-fixture', 'attempt-one')
        self.task = Task(self.key)

    def step(self, task, kind, sha=None):
        return transition(task, Event(task.key, kind, sha))

    def test_unclaimed_cancel_and_late_claim(self):
        stopped = self.step(self.task, 'cancel')
        self.assertEqual(stopped.status, 'cancelled_before_start')
        self.assertIs(self.step(stopped, 'cancel'), stopped)
        self.assertIs(self.step(stopped, 'claim'), stopped)
        self.assertFalse(stopped.needs_reconciliation)

    def test_running_request_is_not_confirmed_stop(self):
        running = self.step(self.task, 'claim')
        with self.assertRaises(ValueError): self.step(running, 'stop_confirmed')
        requested = self.step(running, 'cancel')
        self.assertEqual(requested.status, 'cancel_requested')
        self.assertIs(self.step(requested, 'cancel'), requested)
        stopped = self.step(requested, 'stop_confirmed')
        self.assertEqual(stopped.status, 'stop_confirmed')
        self.assertIs(self.step(stopped, 'stop_confirmed'), stopped)
        self.assertIs(self.step(stopped, 'cancel'), stopped)

    def test_unknown_stays_unknown_until_evidence(self):
        for start in (self.task, self.step(self.task, 'claim')):
            unknown = self.step(start, 'unknown')
            requested = self.step(unknown, 'cancel')
            self.assertEqual(requested.status, 'unknown')
            self.assertTrue(requested.cancel_requested)
            self.assertTrue(requested.needs_reconciliation)
            self.assertIs(self.step(requested, 'claim'), requested)
            self.assertIs(self.step(requested, 'cancel'), requested)
            self.assertEqual(self.step(requested, 'stop_confirmed').status, 'stop_confirmed')

    def test_delivered_result_wins_over_cancel_order(self):
        running = self.step(self.task, 'claim')
        result = self.step(running, 'result_delivered', 'a'*64)
        self.assertIs(self.step(result, 'cancel'), result)
        requested = self.step(running, 'cancel')
        result = self.step(requested, 'result_delivered', 'a'*64)
        self.assertEqual(result.status, 'result_delivered')
        self.assertIs(self.step(result, 'cancel'), result)
        self.assertIs(self.step(result, 'result_delivered', 'a'*64), result)
        with self.assertRaises(ValueError): self.step(result, 'result_delivered', 'b'*64)

    def test_delivery_does_not_hide_unknown_execution(self):
        requested = self.step(self.step(self.task, 'claim'), 'cancel')
        first = self.step(self.step(requested, 'unknown'), 'result_delivered', 'a'*64)
        second = self.step(self.step(requested, 'result_delivered', 'a'*64), 'unknown')
        self.assertEqual(first, second)
        self.assertEqual(first.status, 'result_delivered')
        self.assertEqual(first.execution, 'unknown')
        self.assertTrue(first.needs_reconciliation)
        self.assertIs(self.step(first, 'cancel'), first)
        self.assertIs(self.step(first, 'unknown'), first)
        self.assertEqual(self.step(first, 'stop_confirmed').status, 'result_delivered')

    def test_late_result_and_stop_evidence_preserved_in_both_orders(self):
        requested = self.step(self.step(self.task, 'claim'), 'cancel')
        first = self.step(self.step(requested, 'stop_confirmed'), 'result_delivered', 'a'*64)
        second = self.step(self.step(requested, 'result_delivered', 'a'*64), 'stop_confirmed')
        self.assertEqual(first, second)
        self.assertEqual(first.status, 'result_delivered')
        self.assertTrue(first.needs_reconciliation)
        self.assertEqual(first.execution, 'stop_confirmed')
        late = self.step(self.step(self.task, 'cancel'), 'result_delivered', 'a'*64)
        self.assertEqual(late.status, 'result_delivered')
        self.assertTrue(late.needs_reconciliation)

    def test_task_owner_and_attempt_isolation(self):
        others = [TaskKey('other-owner', self.key.task, self.key.attempt),
                  TaskKey(self.key.owner, 'other-task', self.key.attempt),
                  TaskKey(self.key.owner, self.key.task, 'attempt-two')]
        book = {key: Task(key) for key in [self.key, *others]}
        event = Event(self.key, 'cancel')
        updated = apply(book, event)
        self.assertIs(apply(updated, event), updated)
        self.assertEqual(book[self.key].status, 'queued')
        for key in others:
            self.assertIs(updated[key], book[key])
            with self.assertRaises(ValueError): transition(book[key], event)
        with self.assertRaises(KeyError): apply(book, Event(TaskKey('x','y','z'), 'cancel'))

    def test_invalid_events(self):
        for kind, sha in [('kill', None), ('cancel', 'a'*64), ('result_delivered', None), ('result_delivered', 'x'*64)]:
            with self.assertRaises(ValueError): Event(self.key, kind, sha)
        with self.assertRaises(ValueError): TaskKey('', 'task', 'attempt')

    def test_exhaustive_short_interleavings_preserve_invariants(self):
        kinds = ('claim', 'cancel', 'unknown', 'stop_confirmed', 'result_delivered')
        for sequence in itertools.product(kinds, repeat=5):
            state = self.task
            for kind in sequence:
                try:
                    next_state = self.step(state, kind, 'a'*64 if kind == 'result_delivered' else None)
                except ValueError:
                    self.assertEqual(kind, 'stop_confirmed')
                    self.assertFalse(state.cancel_requested)
                    continue
                if state.result_sha256:
                    self.assertEqual(next_state.result_sha256, state.result_sha256)
                    self.assertEqual(next_state.status, 'result_delivered')
                if next_state.execution == 'stop_confirmed':
                    self.assertTrue(next_state.cancel_requested)
                if next_state.execution == 'unknown':
                    self.assertTrue(next_state.needs_reconciliation)
                self.assertEqual(next_state.key, self.key)
                cancelled = self.step(next_state, 'cancel')
                self.assertIs(self.step(cancelled, 'cancel'), cancelled)
                state = next_state
