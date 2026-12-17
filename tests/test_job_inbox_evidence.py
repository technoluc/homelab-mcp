"""Synthetic SQLite checks: read-only queue-term and report evidence in the owner inbox."""
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import queue_policy

FIELDS = {"approved_at", "queue_expires", "queue_age_seconds", "start_in_seconds", "report_state"}


class InboxEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = patch.object(core, "DATA", Path(tmp.name)); p.start(); self.addCleanup(p.stop)
        self.now = int(time.time())

    def add(self, token, state="queued", kind="shell"):
        with core.transaction() as db:
            db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)", (token, "host", json.dumps({"script": "id"}), kind, self.now + 600, state, ""))

    def terms(self, token, approved, deadline):
        with core.transaction() as db:
            queue_policy.schema(db)
            db.execute("INSERT INTO approved_queue_v1 VALUES (?,?,?,?,?,?,?)", (token, "s" * 64, self.now + 600, 600, approved, deadline, "native"))

    def rows(self, selected="all"):
        page = core.job_inbox(selected)
        self.assertEqual(page["row_evidence"], "recorded_queue_terms_and_report_state_not_delivery")
        return {r["id"]: r for r in page["rows"]}

    def tables(self):
        with core.transaction() as db:
            return {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def test_recorded_queue_terms_give_age_and_start_window(self):
        self.add("q1")
        self.terms("q1", self.now - 120, self.now + 480)
        with patch.object(core.time, "time", return_value=self.now):
            r = self.rows()["q1"]
        self.assertEqual((r["approved_at"], r["queue_expires"]), (self.now - 120, self.now + 480))
        self.assertEqual((r["queue_age_seconds"], r["start_in_seconds"]), (120, 480))
        self.assertEqual(r["report_state"], "not_requested")

    def test_missing_terms_are_unknown_never_zero(self):
        self.add("plain")
        before = self.tables()
        r = self.rows()["plain"]
        self.assertTrue(FIELDS <= set(r))
        for key in ("approved_at", "queue_expires", "queue_age_seconds", "start_in_seconds"):
            self.assertIsNone(r[key], key)
        # Reading the inbox creates no evidence tables.
        self.assertEqual(self.tables(), before)

    def test_pending_terms_without_approval_and_elapsed_deadline(self):
        self.add("pend", "pending")
        self.terms("pend", None, None)
        self.add("late")
        self.terms("late", self.now - 900, self.now - 300)
        with patch.object(core.time, "time", return_value=self.now):
            rows = self.rows()
        self.assertIsNone(rows["pend"]["queue_age_seconds"]); self.assertIsNone(rows["pend"]["start_in_seconds"])
        self.assertEqual(rows["late"]["start_in_seconds"], -300)

    def test_inconsistent_recorded_times_are_dropped(self):
        for token, approved, deadline in (("future", self.now + 60, self.now + 600), ("before", self.now - 60, self.now - 120),
                                          ("text", "soon", "later"), ("zero", 0, 0)):
            self.add(token)
            with core.transaction() as db:
                queue_policy.schema(db)
                db.execute("INSERT INTO approved_queue_v1 VALUES (?,?,?,?,?,?,?)", (token, "s" * 64, self.now + 600, 600, approved, deadline, "native"))
        with patch.object(core.time, "time", return_value=self.now):
            rows = self.rows()
        self.assertIsNone(rows["future"]["approved_at"]); self.assertEqual(rows["future"]["queue_expires"], self.now + 600)
        self.assertEqual(rows["before"]["approved_at"], self.now - 60); self.assertIsNone(rows["before"]["queue_expires"])
        for token in ("text", "zero"):
            self.assertIsNone(rows[token]["approved_at"]); self.assertIsNone(rows[token]["queue_expires"])

    def test_report_state_matches_job_status_and_never_claims_delivery(self):
        cases = {"none": None, "req": "requested", "acc": "accepted_unconfirmed", "fail": "failed_or_unconfirmed",
                 "uns": "unsupported", "odd": "delivered"}
        for token, state in cases.items():
            self.add(token, "succeeded")
            if state:
                with core.transaction() as db:
                    core.report_table(db)
                    db.execute("INSERT INTO job_reports (id,attempt,state,updated) VALUES (?,?,?,?)", (token, 1, state, self.now))
        self.add("legacy", "succeeded")
        with core.transaction() as db:
            core.progress_table(db)
            db.execute("INSERT INTO job_progress (id,stage,details,logs,updated,notified) VALUES (?,?,?,?,?,1)", ("legacy", "completed", "{}", "", self.now))
        rows = self.rows("history")
        for token in ["none", "req", "acc", "fail", "uns", "legacy"]:
            self.assertEqual(rows[token]["report_state"], core.job_status(token)["report"]["state"], token)
        self.assertEqual(rows["legacy"]["report_state"], "legacy_unconfirmed")
        # An unknown stored value is not passed through as a claim.
        self.assertIsNone(rows["odd"]["report_state"])
        self.assertNotIn("delivered", json.dumps(core.job_inbox("history")))

    def test_real_queue_review_and_approval_record_wall_clock_terms(self):
        with patch.dict("os.environ", {"HOMELAB_APPROVED_QUEUE_SECONDS": "3600"}):
            action = core.prepare_shell("node-a", "id")
            action["queue_review"], _ = core.review_queue(action["id"])
            nonce = core.issue_card(action)
            core.ui_decide(action["id"], nonce, "approve")
        r = self.rows("active")[action["id"]]
        self.assertEqual(r["state"], "queued")
        self.assertIsInstance(r["approved_at"], int)
        self.assertLessEqual(0, r["queue_age_seconds"]); self.assertLess(r["queue_age_seconds"], 60)
        self.assertGreater(r["start_in_seconds"], 0)

    def test_no_scope_or_payload_leaks_into_rows(self):
        self.add("secret")
        self.terms("secret", self.now - 1, self.now + 10)
        page = json.dumps(core.job_inbox())
        self.assertNotIn("s" * 64, page)
        self.assertNotIn('"script"', page)


if __name__ == "__main__":
    unittest.main()
