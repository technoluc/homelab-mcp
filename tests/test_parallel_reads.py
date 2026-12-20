"""v0.15 E2: independent read-only calls may run in parallel with identical results.

Order, values, error propagation and performance attribution (contextvars) must
match the sequential version.
"""
import contextvars
import threading
import time
import unittest
from unittest.mock import patch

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


class InfraHostObservationTests(unittest.TestCase):
    """v0.15 E2c: per-host infra reads; identical to the sequential form apart from timestamps."""

    def fakes(self, delay=0.0, docker_ok=True, fail=None):
        from unittest.mock import patch
        import infra_ops
        def mk(name, value):
            def fn(*_a):
                time.sleep(delay)
                if fail == name:
                    raise OSError("synthetic")
                return value
            return fn
        if docker_ok:
            docker = mk("docker", {"items": [{"id": "c" * 64}]})
        else:
            def docker(*_a):
                time.sleep(delay)
                raise RuntimeError("Docker inventory unavailable")
        return [patch.object(infra_ops, "docker_inventory", docker),
                patch.object(infra_ops, "image_inventory", mk("images", {"items": ["img"]})),
                patch.object(infra_ops, "network_inventory", mk("networks", {"items": ["net"]})),
                patch.object(infra_ops, "swarm_inventory", mk("swarm", {"state": "inactive"})),
                patch.object(infra_ops, "mount_inventory", mk("mounts", {"hostname": "h", "addresses": []})),
                patch.object(infra_ops, "proxy_inventory", mk("proxy", {"routers": []})),
                patch.object(infra_ops, "systemd_inventory", mk("systemd", {"items": []}))]

    @staticmethod
    def strip(obs):
        return {k: {kk: vv for kk, vv in v.items() if kk not in ("started_at", "observed_at")} for k, v in obs.items()}

    def run_both(self, **kw):
        import contextlib
        from unittest.mock import patch
        import infra_ops
        with contextlib.ExitStack() as stack:
            for p in self.fakes(**kw):
                stack.enter_context(p)
            parallel = infra_ops.host_observations("node-b")
            with patch.object(diagnostics, "read_parallel", lambda calls, max_workers=4: {k: f() for k, f in calls.items()}):
                sequential = infra_ops.host_observations("node-b")
        return parallel, sequential

    def test_identical_to_sequential_including_failures(self):
        for kw in ({}, {"docker_ok": False}, {"fail": "proxy"}, {"fail": "images"}):
            with self.subTest(**kw):
                parallel, sequential = self.run_both(**kw)
                self.assertEqual(list(parallel), list(sequential))
                self.assertEqual(self.strip(parallel), self.strip(sequential))

    def test_host_without_docker_is_not_applicable_not_degraded(self):
        # 0.16.2 live: an onboarded host without Docker made infra_refresh partial (docker unknown).
        import infra_ops
        import core
        def no_docker_read(*a, **k):
            raise AssertionError("no Docker read on a host without Docker")
        with patch.object(core, "docker_absent", return_value=True), \
                patch.object(infra_ops, "docker_inventory", no_docker_read), \
                patch.object(infra_ops, "swarm_inventory", no_docker_read), \
                patch.object(infra_ops, "proxy_inventory", no_docker_read), \
                patch.object(infra_ops, "mount_inventory", lambda h: {"status": "ok", "items": []}), \
                patch.object(infra_ops, "systemd_inventory", lambda h: {"status": "ok", "items": []}):
            obs = infra_ops.host_observations("node-b")
        for key in ("docker", "images", "networks", "swarm", "proxy"):
            self.assertEqual((obs[key]["status"], obs[key]["reason"]), ("not_applicable", "docker_not_installed"), key)
        self.assertEqual(obs["mounts"]["status"], "ok")

    def test_independent_reads_overlap_the_docker_chain(self):
        import contextlib
        import infra_ops
        with contextlib.ExitStack() as stack:
            for p in self.fakes(delay=0.05):
                stack.enter_context(p)
            started = time.monotonic()
            infra_ops.host_observations("node-b")
            elapsed = time.monotonic() - started
        # Sequential: 7 reads x 50 ms = 350 ms; parallel: the 3-read Docker chain, about 150 ms.
        self.assertLess(elapsed, 0.28)
