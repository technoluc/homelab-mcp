"""v0.15 E2: independent read-only calls may run in parallel with identical results.

Order, values, error propagation and performance attribution (contextvars) must
match the sequential version.
"""
import contextvars
import threading
import time
import unittest

import diagnostics

TOOL = contextvars.ContextVar("tool", default=None)


class ParallelReadsTests(unittest.TestCase):
    def test_same_keys_order_and_values_as_sequential(self):
        calls = {"uptime": lambda: "u", "memory": lambda: "m", "disk": lambda: "d", "clock": lambda: {"utc": 1}}
        self.assertEqual(list(diagnostics.read_parallel(calls).items()), [(k, f()) for k, f in calls.items()])

    def test_runs_concurrently_and_bounded(self):
        active, peak, lock = [0], [0], threading.Lock()
        def slow():
            with lock:
                active[0] += 1; peak[0] = max(peak[0], active[0])
            time.sleep(0.05)
            with lock:
                active[0] -= 1
            return 1
        started = time.monotonic()
        diagnostics.read_parallel({str(i): slow for i in range(8)}, max_workers=4)
        self.assertLessEqual(peak[0], 4)
        self.assertGreater(peak[0], 1)
        self.assertLess(time.monotonic() - started, 8 * 0.05)

    def test_context_is_propagated_for_attribution(self):
        token = TOOL.set("server_status")
        try:
            self.assertEqual(diagnostics.read_parallel({"a": TOOL.get, "b": TOOL.get}), {"a": "server_status", "b": "server_status"})
        finally:
            TOOL.reset(token)

    def test_first_error_in_key_order_propagates(self):
        def boom(): raise ValueError("unknown host")
        with self.assertRaisesRegex(ValueError, "unknown host"):
            diagnostics.read_parallel({"a": lambda: 1, "b": boom})

    def test_key_order_wins_over_completion_order(self):
        done = []
        def slow_a():
            time.sleep(0.05); done.append("a"); raise ValueError("a")
        def fast_b():
            done.append("b"); raise RuntimeError("b")
        with self.assertRaisesRegex(ValueError, "^a$"):
            diagnostics.read_parallel({"a": slow_a, "b": fast_b, "c": lambda: done.append("c")})
        self.assertEqual(sorted(done), ["a", "b", "c"])

    def test_inside_an_approved_job_runs_sequentially_in_the_calling_thread(self):
        import core
        core.JOB.live_id = "job-synthetic"
        try:
            seen = diagnostics.read_parallel({"a": threading.get_ident, "b": threading.get_ident})
        finally:
            del core.JOB.live_id
        self.assertEqual(set(seen.values()), {threading.get_ident()})


if __name__ == "__main__":
    unittest.main()
