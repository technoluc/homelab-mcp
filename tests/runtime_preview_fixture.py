"""Exercise preview web/native races with the locked runtime dependencies."""
import unittest
import core
import preview_fixture as fixture
from test_preview_fixture import PreviewFixtureTests


class PreviewWebFixtureTests(unittest.TestCase):
    setUp = PreviewFixtureTests.setUp

    def test_web_and_native_share_one_fixture_ledger(self):
        import time
        import mobile_review
        token=fixture.prepare(core,'success')
        nonce=core.issue_card(core.pending_approval(token))
        sid,_=mobile_review.create_session(int(time.time())+120,token)
        session=mobile_review.session(sid,token)
        csrf=mobile_review.csrf_for(session[0],token)
        mobile_review.web_decide(sid,token,csrf,'approve')
        with self.assertRaises(ValueError):
            core.ui_decide(token,nonce,'approve')
        with self.assertRaises(ValueError):
            mobile_review.web_decide(sid,token,csrf,'approve')
        self.assertTrue(core.worker_once())
        self.assertEqual(core.job_status(token)['state'],'succeeded')
        self.assertFalse(core.worker_once())

    def test_native_first_invalidates_web_decision(self):
        import time
        import mobile_review
        token=fixture.prepare(core,'success')
        sid,_=mobile_review.create_session(int(time.time())+120,token)
        csrf=mobile_review.csrf_for(mobile_review.session(sid,token)[0],token)
        core.ui_decide(token,core.issue_card(core.pending_approval(token)),'reject')
        with self.assertRaises(ValueError):
            mobile_review.web_decide(sid,token,csrf,'approve')
        self.assertFalse(core.worker_once())
        self.assertEqual(core.job_status(token)['state'],'rejected')

    def test_web_queue_timing_matches_native_without_action_identity(self):
        import time
        import latency_ops
        import mobile_review
        token=fixture.prepare(core,'success')
        sid,_=mobile_review.create_session(int(time.time())+120,token)
        csrf=mobile_review.csrf_for(mobile_review.session(sid,token)[0],token)
        mobile_review.web_decide(sid,token,csrf,'approve')
        self.assertTrue(core.worker_once())
        groups={g['operation']:g for g in latency_ops.summary()['groups']}
        self.assertEqual(groups['enqueue_to_worker_claim']['outcomes'],{'observed':1})
        self.assertEqual(groups['enqueue_to_worker_claim']['observed_count'],1)
        self.assertNotIn(token,str(groups))

    def test_simultaneous_native_and_web_only_one_decision_and_execution(self):
        import time
        import threading
        from concurrent.futures import ThreadPoolExecutor
        import mobile_review
        token=fixture.prepare_container(core,'restart')
        nonce=core.issue_card(core.pending_approval(token))
        sid,_=mobile_review.create_session(int(time.time())+120,token)
        csrf=mobile_review.csrf_for(mobile_review.session(sid,token)[0],token)
        barrier=threading.Barrier(2,timeout=5)
        def attempt(fn):
            barrier.wait()
            try:
                return fn()['state']
            except ValueError:
                return 'refused'
        with ThreadPoolExecutor(max_workers=2) as pool:
            native=pool.submit(attempt,lambda:core.ui_decide(token,nonce,'approve'))
            web=pool.submit(attempt,lambda:mobile_review.web_decide(sid,token,csrf,'approve'))
            self.assertCountEqual([native.result(timeout=10),web.result(timeout=10)],['queued','refused'])
        self.assertTrue(core.worker_once())
        self.assertFalse(core.worker_once())
        self.assertEqual(core.job_status(token)['state'],'succeeded')

    def test_preview_http_route_refuses_wrong_origin_session_scope_and_csrf(self):
        import asyncio
        import os
        import time
        from unittest.mock import patch
        import httpx
        import mobile_review
        from starlette.applications import Starlette
        from starlette.routing import Route
        origin='https://mcp-staging.example.org'
        routes=[]
        class Registrar:
            def custom_route(self,path,methods):
                def register(fn):
                    routes.append(Route(path,fn,methods=methods))
                    return fn
                return register
        mobile_review.register(Registrar(),scope_guard=lambda token:fixture.action(core,token),title_prefix='PREVIEW — ')
        token=fixture.prepare(core,'success')
        outside=core.prepare_shell(fixture.HOST,'id')['id']
        sid,_=mobile_review.create_session(int(time.time())+120,token)
        foreign,_=mobile_review.create_session(int(time.time())+120,outside)
        csrf=mobile_review.csrf_for(mobile_review.session(sid,token)[0],token)
        foreign_csrf=mobile_review.csrf_for(mobile_review.session(foreign,outside)[0],outside)
        async def exercise():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=Starlette(routes=routes)),base_url=origin,follow_redirects=False) as client:
                url='/approvals/'+token+'/decision'
                data={'csrf':csrf,'decision':'approve'}
                cookie=lambda s: {mobile_review.COOKIE:s}
                for target,headers,cookies,form in (
                    (url,{'origin':'https://other.invalid'},cookie(sid),data),
                    (url,{'origin':origin},{},data),
                    (url,{'origin':origin},cookie(sid),dict(data,csrf='wrong')),
                    ('/approvals/'+outside+'/decision',{'origin':origin},cookie(sid),data),
                    ('/approvals/'+outside+'/decision',{'origin':origin},cookie(foreign),{'csrf':foreign_csrf,'decision':'approve'}),
                ):
                    r=await client.post(target,headers=headers,cookies=cookies,data=form)
                    self.assertEqual(r.status_code,403)
                self.assertEqual(core.job_status(token)['state'],'pending')
                self.assertEqual(core.job_status(outside)['state'],'pending')
                r=await client.post(url,headers={'origin':origin},cookies=cookie(sid),data=data)
                self.assertEqual(r.status_code,303)
                self.assertEqual(core.job_status(token)['state'],'queued')
                r=await client.post(url,headers={'origin':origin},cookies=cookie(sid),data=data)
                self.assertEqual(r.status_code,403)
        with patch.dict(os.environ,{'WEB_APPROVALS_ENABLED':'true'}),patch.object(mobile_review,'origin',return_value=origin):
            asyncio.run(exercise())
        self.assertTrue(core.worker_once())
        self.assertFalse(core.worker_once())
        self.assertEqual(core.job_status(outside)['state'],'pending')
