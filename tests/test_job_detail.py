"""v0.15 E3: detail='compact' on job_progress/job_wait drops only repeated or bookkeeping payload."""
import copy
import unittest

import core

FULL = {
    "id": "A" * 32, "host": "node-a", "action": "routine_volume_backup", "state": "succeeded", "stage": "succeeded",
    "details": {"authorization": {"basis": "routine"}}, "logs": "line 1\nline 2\n", "updated": 1, "expires": 2,
    "result": {"exit_code": 0, "output": "line 0\nline 1\nline 2\n"},
    "report": {"state": "not_requested"},
    "scheduler": {"state": "queued", "worker_capacity": 2, "observed_at": 3, "coverage": "ledger_and_config_not_worker_liveness"},
    "output_runs": [{"run_id": "r1", "state": "complete", "available_bytes": 10, "sanitized": True},
                    {"run_id": "r2", "state": "complete", "available_bytes": 20, "sanitized": True}],
}


class JobDetailTests(unittest.TestCase):
    def test_full_is_identity(self):
        before = copy.deepcopy(FULL)
        self.assertIs(core.project_job(FULL, "full"), FULL)
        self.assertEqual(FULL, before)

    def test_compact_keeps_evidence(self):
        c = core.project_job(copy.deepcopy(FULL), "compact")
        for key in ("id", "host", "action", "state", "stage", "details", "result", "report", "expires", "updated"):
            self.assertEqual(c[key], FULL[key], key)
        self.assertNotIn("output_runs", c)
        self.assertEqual(c["output_runs_count"], 2)
        self.assertEqual(c["last_output_run"], {"run_id": "r2", "state": "complete", "available_bytes": 20})
        self.assertNotIn("logs", c)
        self.assertNotIn("coverage", c["scheduler"])
        self.assertEqual(c["scheduler"]["worker_capacity"], 2)
        self.assertEqual(c["detail"]["level"], "compact")
        self.assertEqual(sorted(c["detail"]["omitted"]), ["logs_same_as_result_output", "output_runs", "scheduler.coverage"])
        self.assertLess(len(repr(c)), len(repr(FULL)))

    def test_logs_kept_when_not_repeated(self):
        f = copy.deepcopy(FULL); f["logs"] = "something else"
        self.assertEqual(core.project_job(f, "compact")["logs"], "something else")
        f = copy.deepcopy(FULL); f["result"] = None
        self.assertIn("logs", core.project_job(f, "compact"))
        f = copy.deepcopy(FULL); f["logs"] = "  \n"
        self.assertIn("logs", core.project_job(f, "compact"))

    def test_nothing_to_drop_still_marks_level(self):
        f = {"id": "x", "state": "pending", "stage": "pending", "details": {}, "logs": "", "result": None, "report": {}}
        c = core.project_job(f, "compact")
        self.assertEqual(c["detail"]["omitted"], [])
        self.assertEqual({k: v for k, v in c.items() if k != "detail"}, f)

    def test_unknown_level_refused(self):
        with self.assertRaises(ValueError):
            core.project_job(FULL, "raw")


if __name__ == "__main__":
    unittest.main()
