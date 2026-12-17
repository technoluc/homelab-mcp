"""Report persistence regressions using disposable SQLite only."""
import concurrent.futures
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
import core


class ReportingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        data = patch.object(core, "DATA", Path(directory.name))
        data.start()
        self.addCleanup(data.stop)

    def prepare(self):
        return core.prepare_shell("node-a", "id")

    def finished(self, preference=True, exit_code=0):
        action = self.prepare()
        token = action["id"]
        core.ui_decide(token, core.issue_card(action), "approve", preference)
        with patch.object(core, "run", return_value={"exit_code": exit_code, "output": "test"}):
            self.assertTrue(core.worker_once())
        return token

    def test_preference_atomic_with_valid_decision(self):
        a = self.prepare()
        b = self.prepare()
        nonce = core.issue_card(a)
        with self.assertRaises(ValueError):
            core.ui_decide(b["id"], nonce, "approve", True)
        self.assertIsNone(core.job_status(b["id"])["report"]["auto_report"])
        core.ui_decide(a["id"], nonce, "approve", False)
        with self.assertRaises(ValueError):
            core.ui_decide(a["id"], nonce, "approve", True)
        self.assertIs(core.job_status(a["id"])["report"]["auto_report"], False)

    def test_preference_false_allows_only_manual_report(self):
        token = self.finished(False)
        self.assertFalse(core.claim_notification(token)["claimed"])
        self.assertTrue(core.claim_notification(token, True)["claimed"])

    def test_reserve_and_record_preserve_result_and_execution_marker(self):
        token = self.finished()
        before = core.job_status(token)
        claim = core.claim_notification(token)
        self.assertTrue(claim["claimed"])
        self.assertEqual(claim["report"]["state"], "requested")
        self.assertFalse(core.claim_notification(token)["claimed"])
        self.assertFalse(core.claim_notification(token, True)["claimed"])
        result = core.record_notification_result(token, claim["report"]["attempt"], "accepted_unconfirmed")
        self.assertTrue(result["recorded"])
        after = core.job_status(token)
        self.assertEqual(after["report"]["state"], "accepted_unconfirmed")
        self.assertFalse(after["report"]["delivery_confirmed"])
        self.assertEqual({k:v for k,v in before.items() if k != "report"},
                         {k:v for k,v in after.items() if k != "report"})
        self.assertFalse(core.claim_notification(token)["claimed"])

    def test_interruption_never_auto_retries_and_stale_result_ignored(self):
        token = self.finished(exit_code=1)
        with patch.object(core.time, "time", return_value=1000):
            first = core.claim_notification(token)
        with patch.object(core.time, "time", return_value=1061):
            self.assertFalse(core.claim_notification(token)["claimed"])
            second = core.claim_notification(token, True)
            self.assertTrue(second["claimed"])
            self.assertFalse(core.record_notification_result(token, first["report"]["attempt"], "accepted_unconfirmed")["recorded"])
            self.assertTrue(core.record_notification_result(token, second["report"]["attempt"], "failed_or_unconfirmed")["recorded"])
            self.assertFalse(core.record_notification_result(token, second["report"]["attempt"], "accepted_unconfirmed")["recorded"])
        self.assertEqual(core.job_status(token)["report"]["state"], "failed_or_unconfirmed")

    def test_legacy_claim_is_not_reset(self):
        token = self.finished(None)
        with core.transaction() as db:
            db.execute("UPDATE job_progress SET notified=1 WHERE id=?", (token,))
        self.assertEqual(core.job_status(token)["report"]["state"], "legacy_unconfirmed")
        self.assertFalse(core.claim_notification(token)["claimed"])
        self.assertTrue(core.claim_notification(token, True)["claimed"])

    def test_pending_rejected_expired_and_unknown(self):
        a = self.prepare()
        token = a["id"]
        self.assertFalse(core.claim_notification(token, True)["claimed"])
        self.assertFalse(core.claim_notification("missing", True)["claimed"])
        core.ui_decide(token, core.issue_card(a), "reject", False)
        self.assertFalse(core.claim_notification(token)["claimed"])
        self.assertTrue(core.claim_notification(token, True)["claimed"])
        # 0.12.4 DEF-01: with the chat report ticked a reject is reported automatically once.
        b = self.prepare()
        core.ui_decide(b["id"], core.issue_card(b), "reject", True)
        self.assertEqual(core.job_status(b["id"])["report"]["automatic_report"], {"applies": True, "reason": "rejected_nothing_ran"})
        self.assertTrue(core.claim_notification(b["id"])["claimed"])
        self.assertFalse(core.claim_notification(b["id"])["claimed"])
        self.assertIsNone(core.job_status(b["id"])["result"])
        self.assertIsNone(core.job_status(token)["result"])
        self.assertIsNone(core.job_status(token)["updated"])
        expired = self.prepare()["id"]
        with core.transaction() as db:
            db.execute("UPDATE actions SET expires=0 WHERE id=?", (expired,))
        core.worker_once()
        self.assertFalse(core.claim_notification(expired)["claimed"])
        self.assertTrue(core.claim_notification(expired, True)["claimed"])
        self.assertEqual(core.job_status(expired)["state"], "expired")

    def test_concurrent_claims_only_one_wins(self):
        token = self.finished()
        start = threading.Barrier(2)
        def reserve(manual):
            start.wait(timeout=5)
            return core.claim_notification(token, manual)["claimed"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(reserve, [False, True])), [False, True])

    def test_no_delivery_claim_or_cross_action_mutation(self):
        first = self.finished()
        second = self.finished()
        claim = core.claim_notification(first)
        self.assertFalse(core.record_notification_result(second, claim["report"]["attempt"], "accepted_unconfirmed")["recorded"])
        with self.assertRaises(ValueError):
            core.record_notification_result(first, claim["report"]["attempt"], "delivered")
        self.assertEqual(core.job_status(first)["report"]["state"], "requested")
        self.assertEqual(core.job_status(second)["report"]["state"], "not_requested")

    def test_transport_evidence_is_durable_and_attempt_scoped(self):
        token = self.finished()
        before = core.job_status(token)
        claim = core.claim_notification(token)
        attempt = claim["report"]["attempt"]
        result = core.record_notification_result(
            token, attempt, "accepted_unconfirmed", "native_active", "host_response")
        self.assertTrue(result["recorded"])
        after = core.job_status(token)
        self.assertEqual(after["report"]["transport"], "native_active")
        self.assertEqual(after["report"]["reason"], "host_response")
        self.assertFalse(after["report"]["delivery_confirmed"])
        self.assertEqual({k:v for k,v in before.items() if k != "report"},
                         {k:v for k,v in after.items() if k != "report"})
        second = core.claim_notification(token, True)
        self.assertTrue(second["claimed"])
        self.assertIsNone(second["report"]["transport"])
        self.assertIsNone(second["report"]["reason"])
        self.assertFalse(core.record_notification_result(
            token, attempt, "failed_or_unconfirmed", "legacy", "bridge_timeout")["recorded"])
        self.assertTrue(core.record_notification_result(
            token, second["report"]["attempt"], "failed_or_unconfirmed", "legacy", "bridge_timeout")["recorded"])
        self.assertEqual(core.job_status(token)["report"]["reason"], "bridge_timeout")

    def test_invalid_or_inconsistent_evidence_is_rejected(self):
        token = self.finished()
        attempt = core.claim_notification(token)["report"]["attempt"]
        for outcome, transport, reason in [
            ("accepted_unconfirmed", "invented", "host_response"),
            ("accepted_unconfirmed", "legacy", "raw_error_with_secret"),
            ("accepted_unconfirmed", "legacy", None),
            ("accepted_unconfirmed", "legacy", "bridge_timeout"),
            ("unsupported", "none", "host_response"),
        ]:
            with self.subTest(outcome=outcome, transport=transport, reason=reason):
                with self.assertRaises(ValueError):
                    core.record_notification_result(token, attempt, outcome, transport, reason)
        self.assertEqual(core.job_status(token)["report"]["state"], "requested")

    def test_legacy_observation_and_migration_without_evidence(self):
        token = self.finished()
        attempt = core.claim_notification(token)["report"]["attempt"]
        core.record_notification_result(token, attempt, "accepted_unconfirmed")
        with core.transaction() as db:
            db.execute("DROP TABLE job_report_observations")
        report = core.job_status(token)["report"]
        self.assertEqual(report["state"], "accepted_unconfirmed")
        self.assertIsNone(report["transport"])
        self.assertIsNone(report["reason"])
        self.assertFalse(report["delivery_confirmed"])

    def test_route_reserved_before_send_and_fenced_by_attempt(self):
        token = self.finished()
        claim = core.claim_notification(token, transport="native_active")
        attempt = claim["report"]["attempt"]
        self.assertEqual(core.job_status(token)["report"]["selected_transport"], "native_active")
        self.assertIsNone(claim["report"]["transport"])
        self.assertFalse(claim["report"]["delivery_confirmed"])
        self.assertFalse(core.claim_notification(token, transport="legacy", attempt=attempt+1)["claimed"])
        fallback = core.claim_notification(token, transport="legacy", attempt=attempt)
        self.assertTrue(fallback["claimed"])
        self.assertEqual(fallback["report"]["attempt"], attempt)
        self.assertEqual(fallback["report"]["selected_transport"], "legacy")
        with self.assertRaises(ValueError):
            core.record_notification_result(token, attempt, "accepted_unconfirmed", "native_active", "host_response")
        observation = core.record_notification_result(token, attempt, "accepted_unconfirmed", "legacy", "host_response")
        self.assertTrue(observation["recorded"])
        again = core.record_notification_result(token, attempt, "accepted_unconfirmed", "legacy", "host_response")
        self.assertFalse(again["recorded"])
        self.assertEqual(again["report"], observation["report"])
        self.assertFalse(core.claim_notification(token, transport="legacy", attempt=attempt)["claimed"])
        retry = core.claim_notification(token, True, "native_standard")
        self.assertEqual(retry["report"]["attempt"], attempt+1)
        self.assertEqual(retry["report"]["selected_transport"], "native_standard")
        self.assertIsNone(retry["report"]["transport"])

    def test_route_migration_and_expired_fallback(self):
        token = self.finished()
        with patch.object(core.time, "time", return_value=1000):
            claim = core.claim_notification(token, transport="native_standard")
        with patch.object(core.time, "time", return_value=1061):
            self.assertFalse(core.claim_notification(token, transport="legacy", attempt=claim["report"]["attempt"])["claimed"])
        self.assertEqual(core.job_status(token)["report"]["selected_transport"], "native_standard")
        with core.transaction() as db:
            db.execute("DROP TABLE job_report_routes")
        report = core.job_status(token)["report"]
        self.assertEqual(report["state"], "requested")
        self.assertIsNone(report["selected_transport"])
        self.assertFalse(report["delivery_confirmed"])
