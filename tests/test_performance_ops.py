import asyncio
import inspect
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import performance_ops as p


class PerformanceTests(unittest.TestCase):
    def setUp(self):
        sandbox=self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(core,"DATA",Path(sandbox)))
        self.enterContext(patch.object(p,"_dropped",0))

    def test_bounded_persistent_percentiles_and_outcomes(self):
        with patch.object(p,"CAPACITY",4):
            for i,outcome in enumerate(("returned","returned","timeout","partial","raised"),1):
                p.record("tool","fixture",outcome,i/1000)
            view=p.summary(4)
            self.assertEqual(view["samples"],4)
            group=view["groups"][0]
            self.assertEqual(group["p50_ms"],3)
            self.assertEqual(group["p95_ms"],5)
            self.assertEqual(group["outcomes"],{"returned":1,"timeout":1,"partial":1,"raised":1})
            with sqlite3.connect(core.DATA/"performance.db") as db:
                self.assertEqual(db.execute("SELECT count(*) FROM samples_v1").fetchone()[0],4)
            self.assertEqual(p.summary(1)["samples"],1)

    def test_wrapper_preserves_signature_result_and_exception(self):
        @p.measured("tool")
        def fixture(secret:str, count:int=2)->dict:
            if count==0:
                raise RuntimeError(secret)
            return {"exit_code":124,"output":secret}
        self.assertEqual(str(inspect.signature(fixture)),"(secret: str, count: int = 2) -> dict")
        self.assertEqual(fixture("PRIVATE_PAYLOAD")["output"],"PRIVATE_PAYLOAD")
        with self.assertRaisesRegex(RuntimeError,"PRIVATE_PAYLOAD"):
            fixture("PRIVATE_PAYLOAD",0)
        view=p.summary()
        self.assertEqual(view["groups"][0]["outcomes"],{"timeout":1,"raised":1})
        self.assertNotIn("PRIVATE_PAYLOAD",str(view))
        self.assertNotIn(b"PRIVATE_PAYLOAD",(core.DATA/"performance.db").read_bytes())

    def test_storage_failure_never_changes_original_result(self):
        @p.measured("ssh","fixture")
        def fixture():
            return {"exit_code":0}
        with patch.object(p,"_db",side_effect=sqlite3.OperationalError("locked")):
            self.assertEqual(fixture(),{"exit_code":0})
            self.assertEqual(p.summary()["collection_status"],"partial")
        self.assertEqual(p.summary()["dropped_this_process"],1)

    def test_async_handler_and_api_classification(self):
        @p.measured("api","fixture")
        async def fixture():
            return {"status":"failed","reason":"connection_timeout"}
        self.assertTrue(inspect.iscoroutinefunction(fixture))
        self.assertEqual(asyncio.run(fixture())["reason"],"connection_timeout")
        self.assertEqual(p.summary()["groups"][0]["outcomes"],{"timeout":1})
        for invalid in (0,2049,True):
            with self.assertRaises(ValueError):
                p.summary(invalid)

    def test_tool_projection_partial_is_not_generic_return(self):
        @p.measured("tool")
        def infra_refresh_fixture():
            return {"status":"partial","counts":{"hosts":6}}
        self.assertEqual(infra_refresh_fixture()["status"],"partial")
        self.assertEqual(p.summary()["groups"][0]["outcomes"],{"partial":1})
        self.assertEqual(p.classify({"status":"ok","health":"unhealthy"},"tool"),"returned")
        self.assertEqual(p.classify({"status":"partial","exit_code":124},"tool"),"timeout")


    def test_auth_samples_are_bounded_separate_and_fixed_vocabulary(self):
        with patch.object(p,"AUTH_CAPACITY",3),patch.object(p,"_auth_dropped",0):
            p.record("tool","fixture","returned",.001)
            for outcome in ("validated","local_reference_rejected","family_unavailable","validated"):
                p.record_auth("access",outcome,.005)
            p.record_auth("access","PRIVATE_PAYLOAD",.01)
            p.record_auth("PRIVATE_OPERATION","validated",.01)
            view=p.auth_summary(3)
            self.assertEqual(view["samples"],3)
            self.assertEqual(view["groups"][0]["outcomes"],{"validated":1,"local_reference_rejected":1,"family_unavailable":1})
            self.assertEqual(view["dropped_this_process"],2)
            self.assertEqual(p.summary()["samples"],1)
            self.assertNotIn(b"PRIVATE",(core.DATA/"performance.db").read_bytes())
            with patch.object(p,"_db",side_effect=sqlite3.OperationalError("locked")):
                p.record_auth("access","validated",.001)
                self.assertEqual(p.auth_summary(3)["collection_status"],"partial")
            self.assertEqual(p.auth_summary(3)["dropped_this_process"],3)
