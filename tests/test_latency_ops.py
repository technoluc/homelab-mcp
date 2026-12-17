import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import latency_ops as l


class TransitionTimingTests(unittest.TestCase):
    def setUp(self):
        folder=self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(core,"DATA",Path(folder)))
        self.enterContext(patch.object(l,"_dropped",0))

    def test_real_state_transitions_and_duplicate_callback(self):
        a=core.prepare_shell("node-a","id")
        token=a["id"]
        with patch.object(l.time,"monotonic_ns",side_effect=[1_000_000_000,1_250_000_000,2_000_000_000,3_000_000_000,3_500_000_000]):
            core.ui_decide(token,core.issue_card(a),"approve",True)
            with patch.object(core,"run",return_value={"exit_code":0,"output":"fixture"}):
                self.assertTrue(core.worker_once())
            claim=core.claim_notification(token)
            self.assertTrue(claim["claimed"])
            self.assertFalse(core.claim_notification(token)["claimed"])
            attempt=claim["report"]["attempt"]
            self.assertTrue(core.record_notification_result(token,attempt,"accepted_unconfirmed")["recorded"])
            self.assertFalse(core.record_notification_result(token,attempt,"accepted_unconfirmed")["recorded"])
        result=l.summary()
        groups={g["operation"]:g for g in result["groups"]}
        self.assertEqual(result["samples"],3)
        self.assertEqual(groups["enqueue_to_worker_claim"]["p50_ms"],250)
        self.assertEqual(groups["terminal_to_automatic_reservation"]["p50_ms"],1000)
        self.assertEqual(groups["reservation_to_recorded_callback"]["p50_ms"],500)
        self.assertNotIn(token,str(result))
        self.assertFalse(core.job_status(token)["report"]["delivery_confirmed"])

    def test_missing_and_restart_are_not_zero(self):
        with core.transaction() as db:
            db.execute("BEGIN IMMEDIATE")
            l.enqueue(db,"old")
            l.claim(db,"missing")
            with patch.object(l,"CLOCK","replacement"):
                l.claim(db,"old")
        group=l.summary()["groups"][0]
        self.assertEqual(group["outcomes"],{"missing_start":1,"clock_incomparable":1})
        self.assertIsNone(group["p50_ms"])

    def test_rollback_and_bounded_storage(self):
        with self.assertRaises(RuntimeError):
            with core.transaction() as db:
                db.execute("BEGIN IMMEDIATE")
                l.enqueue(db,"rolled-back")
                raise RuntimeError("rollback")
        self.assertEqual(l.summary()["samples"],0)
        with patch.object(l,"CAPACITY",3):
            with core.transaction() as db:
                db.execute("BEGIN IMMEDIATE")
                for i in range(6):
                    l.enqueue(db,str(i))
                    l.claim(db,str(i))
                for i in range(6):
                    l.terminal(db,str(i))
                self.assertEqual(db.execute("SELECT count(*) FROM latency_marks_v1").fetchone()[0],3)
            self.assertEqual(l.summary(3)["samples"],3)

    def test_observation_failure_preserves_authorized_transition(self):
        a=core.prepare_shell("node-a","id")
        with patch.object(l,"_mark",side_effect=RuntimeError("telemetry fixture")):
            self.assertEqual(core.ui_decide(a["id"],core.issue_card(a),"approve")["state"],"queued")
        self.assertEqual(core.status(a["id"])["state"],"queued")
        self.assertEqual(l.summary()["dropped_this_process"],1)
        with patch.object(core,"run",return_value={"exit_code":0,"output":"fixture"}):
            self.assertTrue(core.worker_once())
        self.assertEqual(l.summary()["groups"][0]["outcomes"],{"missing_start":1})

    def test_rejected_action_does_not_enter_queue(self):
        a=core.prepare_shell("node-a","id")
        core.ui_decide(a["id"],core.issue_card(a),"reject")
        self.assertFalse(core.worker_once())
        self.assertEqual(l.summary()["samples"],0)
