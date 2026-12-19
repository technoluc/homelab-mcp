import tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
import core, mobile_review as m, batch_ops as b
from runtime_coolify_provision import ApprovalTests as ProvisionApprovalTests, ValidationTests as ProvisionValidationTests

class WebReviewTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        p=patch.object(core,'DATA',Path(t.name))
        p.start();self.addCleanup(p.stop)
        e=patch.dict('os.environ',{'PUBLIC_URL':'https://mcp.example.invalid','OIDC_AUTH_URL':'https://auth.example.invalid/authorize','OIDC_CLIENT_ID':'client'})
        e.start();self.addCleanup(e.stop)
    def test_link_not_capability(self):
        a=core.prepare_shell('node-a','id')
        self.assertEqual(m.review_url(a['id']),'https://mcp.example.invalid/approvals/'+a['id'])
        with self.assertRaises(ValueError): m.web_decide(None,a['id'],'x','approve')
        self.assertEqual(core.status(a['id'])['state'],'pending')
    def test_csrf_and_single_use(self):
        a=core.prepare_shell('node-a','id')
        old=core.issue_card(a)
        sid,ttl=m.create_session(time.time()+120,a['id'])
        csrf=m.csrf_for(m.session(sid,a['id'])[0],a['id'])
        with self.assertRaises(ValueError): m.web_decide(sid,a['id'],'wrong','approve')
        self.assertEqual(m.web_decide(sid,a['id'],csrf,'approve')['state'],'queued')
        with self.assertRaises(ValueError): m.web_decide(sid,a['id'],csrf,'approve')
        with self.assertRaises(ValueError): core.ui_decide(a['id'],old,'approve')
        self.assertEqual(core.status(a['id'])['state'],'queued')
    def test_login_state_one_use_and_cookie_binding(self):
        a=core.prepare_shell('node-a','id')
        state,url=m.begin_login(a['id'])
        self.assertIn('code_challenge_method=S256',url)
        with self.assertRaises(ValueError): m.consume_login(state,'wrong')
        self.assertEqual(m.consume_login(state,state)[1],a['id'])
        with self.assertRaises(ValueError): m.consume_login(state,state)
    def test_expired_action(self):
        a=core.prepare_shell('node-a','id')
        sid,_=m.create_session(time.time()+120,a['id'])
        csrf=m.csrf_for(m.session(sid,a['id'])[0],a['id'])
        with core.transaction() as db: db.execute('UPDATE actions SET expires=0 WHERE id=?',(a['id'],))
        with self.assertRaises(ValueError): m.web_decide(sid,a['id'],csrf,'approve')
    def test_other_action_csrf_not_valid(self):
        a=core.prepare_shell('node-a','id')
        b=core.prepare_shell('node-a','hostname')
        sid,_=m.create_session(time.time()+120,a['id'])
        csrf=m.csrf_for(m.session(sid,a['id'])[0],a['id'])
        with self.assertRaises(ValueError): m.web_decide(sid,b['id'],csrf,'reject')
    def test_expired_session(self):
        a=core.prepare_shell('node-a','id')
        sid,_=m.create_session(time.time()+120,a['id'])
        csrf=m.csrf_for(m.session(sid,a['id'])[0],a['id'])
        with core.transaction() as db: db.execute('UPDATE web_review_sessions SET expires=0')
        with self.assertRaises(ValueError): m.web_decide(sid,a['id'],csrf,'approve')

    def test_read_only_session_after_decision(self):
        a=core.prepare_shell('node-a','id')
        sid,_=m.create_session(time.time()+120,a['id'])
        csrf=m.csrf_for(m.session(sid,a['id'])[0],a['id'])
        m.web_decide(sid,a['id'],csrf,'reject')
        self.assertEqual(m.session(sid,a['id'])[2],1)
        with self.assertRaises(ValueError): m.web_decide(sid,a['id'],csrf,'approve')

    def test_batch_web_csrf_is_bound_to_plan_fingerprint(self):
        host="paas-1"; uuid="stack0001"
        payload={"schema":1,"cup_last_updated":"fresh","impact":"Whole stack including databases",
                 "steps":[{"adapter":"coolify_update","host":host,"uuid":uuid,"service":{"name":"Example"},
                           "before":[],"cup":[]}]}
        plan=b.BatchPlan(b._canonical(payload))
        with patch.object(b,"collect_plan",return_value=plan):
            a=b.prepare_batch([(host,uuid)])
        token=a["id"]; nonce=core.issue_card(a)
        sid,_=m.create_session(time.time()+120,token)
        secret=m.session(sid,token)[0]
        old=m.csrf_for(secret,token)
        csrf=m.csrf_for(secret,token,plan.fingerprint)
        with self.assertRaises(ValueError): m.web_decide(sid,token,old,"approve")
        changed=b.BatchPlan(b._canonical(dict(payload,impact="Changed")))
        with core.transaction() as db:
            db.execute("UPDATE actions SET container=? WHERE id=?",(changed.canonical,token))
            db.execute("UPDATE batch_bindings SET fingerprint=? WHERE id=?",(changed.fingerprint,token))
        with self.assertRaises(ValueError): m.web_decide(sid,token,csrf,"approve")
        with self.assertRaises(ValueError): core.ui_decide(token,nonce,"approve")
        with core.transaction() as db:
            db.execute("UPDATE actions SET container=? WHERE id=?",(plan.canonical,token))
            db.execute("UPDATE batch_bindings SET fingerprint=? WHERE id=?",(plan.fingerprint,token))
        self.assertEqual(m.web_decide(sid,token,csrf,"reject")["state"],"rejected")
        with self.assertRaises(ValueError): m.web_decide(sid,token,csrf,"approve")
        self.assertFalse(core.worker_once())

    def test_compact_batch_scope_escapes_untrusted_strings_and_retains_evidence(self):
        payload={"schema":1,"impact":"Whole stack including databases","steps":[{"host":"paas-1","uuid":"stack0001","service":{"name":"<script>","databases":["redis"]},"before":[{"name":"/app","tag":"app:latest","health":"healthy"}],"cup":[{"image":"app:latest","status":"update_available"}]}]}
        plan=b.BatchPlan(b._canonical(payload))
        review=b.review("example",plan)
        result=m.batch_scope_html(review)
        self.assertIn("Volledig batchplan",result)
        self.assertIn(plan.fingerprint,result)
        self.assertIn("redis",result)
        self.assertIn("update beschikbaar",result)
        self.assertNotIn("<script>",result)
        self.assertIn("&lt;script&gt;",result)
        self.assertIn("Volledig batchplan",m.batch_scope_html(review))
        self.assertNotIn("<details>",m.batch_scope_html(dict(review,batch_fingerprint="wrong")))

    def test_qnap_identity_label(self):
        self.assertEqual(m.review_identity_label({'host':'qnap','action':'shell','elevated':False}),'QNAP admin/root (UID 0)')
        self.assertEqual(m.review_identity_label({'host':'node-a','action':'shell','elevated':False}),'normale gebruiker')
        self.assertEqual(m.review_identity_label({'host':'paas-2','action':'restart'}),'sudo/root')

    def test_long_shell_timeout_is_visible_and_not_remote_stop_claim(self):
        with patch.dict('os.environ',{'HOMELAB_SHELL_MAX_TIMEOUT_SECONDS':'0'}):
            a=core.prepare_shell('node-a','id',False,86400)
        p=core.pending_approval(a['id'])
        text=m.shell_timing_html(p)
        self.assertIn('86400 seconden',text)
        self.assertIn('remote processtop niet bevestigd',text)
        self.assertEqual(m.shell_timing_html({'action':'file_upload','timeout':7200}),'')

    def routes(self):
        routes={}
        class Collector:
            def custom_route(self,path,methods):
                def register(fn):
                    routes[(path,tuple(methods))]=fn
                    return fn
                return register
        m.register(Collector())
        self.enterContext(patch.dict('os.environ',{'WEB_APPROVALS_ENABLED':'true'}))
        return routes

    def post_decision(self,routes,token,sid,csrf,decision='approve'):
        import asyncio
        from types import SimpleNamespace
        from urllib.parse import urlencode
        body=urlencode({'csrf':csrf,'decision':decision}).encode()
        async def read(): return body
        request=SimpleNamespace(path_params={'action_id':token},cookies={m.COOKIE:sid} if sid else {},
                                headers={'origin':m.origin(),'content-type':'application/x-www-form-urlencoded','content-length':str(len(body))},
                                body=read)
        return asyncio.run(routes[('/approvals/{action_id}/decision',('POST',))](request))

    def test_expired_session_says_nothing_was_decided(self):
        # Owner clicked after the 5-minute review session ended: clear page, card untouched.
        routes=self.routes()
        a=core.prepare_shell('node-a','id')
        sid,_=m.create_session(time.time()+120,a['id'])
        q,fp=core.review_queue(a['id'])
        csrf=m.csrf_for(m.session(sid,a['id'])[0],a['id'],fp)
        with core.transaction() as db: db.execute('UPDATE web_review_sessions SET expires=0')
        r=self.post_decision(routes,a['id'],sid,csrf)
        body=r.body.decode()
        self.assertEqual(r.status_code,403)
        self.assertIn('Reviewsessie verlopen · niets beslist',body)
        self.assertIn('href="/approvals/'+a['id']+'"',body)
        self.assertNotIn('pending',body)  # nothing about the action to a requester without a session
        self.assertEqual(core.status(a['id'])['state'],'pending')
        # No session cookie at all: same page, still nothing decided.
        r=self.post_decision(routes,a['id'],None,csrf)
        self.assertEqual(r.status_code,403)
        self.assertEqual(core.status(a['id'])['state'],'pending')

    def test_valid_session_but_expired_card_shows_the_real_state(self):
        routes=self.routes()
        a=core.prepare_shell('node-a','id')
        sid,_=m.create_session(time.time()+120,a['id'])
        q,fp=core.review_queue(a['id'])
        csrf=m.csrf_for(m.session(sid,a['id'])[0],a['id'],fp)
        with core.transaction() as db: db.execute('UPDATE actions SET expires=1 WHERE id=?',(a['id'],))
        r=self.post_decision(routes,a['id'],sid,csrf)
        self.assertEqual(r.status_code,403)  # same refusal as before, clearer text
        self.assertIn('Keuze niet verwerkt · niets beslist',r.body.decode())
        self.assertIn('href="/approvals/'+a['id']+'"',r.body.decode())
        self.assertNotEqual(core.status(a['id'])['state'],'queued')
        # A stale or wrong form never decides either.
        b=core.prepare_shell('node-a','hostname')
        sid2,_=m.create_session(time.time()+120,b['id'])
        r=self.post_decision(routes,b['id'],sid2,'wrong')
        self.assertEqual(r.status_code,403)
        self.assertEqual(core.status(b['id'])['state'],'pending')
        # The normal path is unchanged: one decision, then the status page.
        q,fp=core.review_queue(b['id'])
        r=self.post_decision(routes,b['id'],sid2,m.csrf_for(m.session(sid2,b['id'])[0],b['id'],fp),'reject')
        self.assertEqual(r.status_code,303)
        self.assertEqual(core.status(b['id'])['state'],'rejected')
        r=self.post_decision(routes,b['id'],sid2,'x','approve')
        self.assertEqual(r.status_code,403)
        self.assertEqual(core.status(b['id'])['state'],'rejected')

    def test_review_page_shows_session_and_card_deadlines_and_login_failure_is_explained(self):
        import asyncio
        from types import SimpleNamespace
        routes=self.routes()
        a=core.prepare_shell('node-a','id')
        sid,_=m.create_session(time.time()+120,a['id'])
        request=SimpleNamespace(path_params={'action_id':a['id']},cookies={m.COOKIE:sid},query_params={})
        body=asyncio.run(routes[('/approvals/{action_id}',('GET',))](request)).body.decode()
        self.assertIn('Deze reviewsessie loopt tot ',body)
        self.assertIn('de kaart zelf tot ',body)
        callback=routes[('/approvals/callback',('GET',))]
        bad=SimpleNamespace(query_params={'state':'x','code':'y'},cookies={})
        r=asyncio.run(callback(bad))
        self.assertEqual(r.status_code,403)
        self.assertIn('Inloggen niet voltooid · niets beslist',r.body.decode())

    def test_status_page_route_presents_scheduler_and_keeps_raw_details(self):
        import asyncio
        from types import SimpleNamespace
        routes={}
        class Collector:
            def custom_route(self,path,methods):
                def register(fn):
                    routes[(path,tuple(methods))]=fn
                    return fn
                return register
        m.register(Collector())
        review=routes[('/approvals/{action_id}',('GET',))]
        self.enterContext(patch.dict('os.environ',{'WEB_APPROVALS_ENABLED':'true'}))
        a=core.prepare_shell('node-a','id')
        token=a['id']
        sid,_=m.create_session(time.time()+120,token)
        a['queue_review'],fp=core.review_queue(token)
        m.web_decide(sid,token,m.csrf_for(m.session(sid,token)[0],token,fp),'approve')
        request=SimpleNamespace(path_params={'action_id':token},cookies={m.COOKIE:sid},query_params={})
        status=core.job_status(token)
        self.assertEqual(status['state'],'queued')
        response=asyncio.run(review(request))
        body=response.body.decode()
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.headers['cache-control'],'no-store')
        # A queued job shows the owner's withdraw form; no auto-refresh may interrupt it.
        self.assertNotIn('http-equiv="refresh"',body)
        self.assertIn('/withdraw"',body)
        self.assertIn('Uitvoeringsstatus',body)
        self.assertIn('Goedgekeurd · wacht op uitvoering',body)
        self.assertIn('Technische status: queued · queued',body)
        self.assertNotIn('<p>queued · queued</p>',body)
        approved=status['details']['queue_review']['approved_at']
        self.assertIsInstance(approved,int)
        self.assertIn('goedgekeurd om '+time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(approved)),body)
        self.assertNotIn('Chatmelding',body)
        expected=m.scheduler_message_nl(status)
        if 'scheduler' in status:
            self.assertTrue(expected)
            self.assertIn(m.esc(expected),body)
        self.assertIn('Status vernieuwen',body)
        self.assertEqual(core.job_status(token)['state'],'queued')
        hostile=dict(status,state='executing',stage='running',scheduler=None,logs='<script>x</script>',result={'output':'<b>raw</b>'})
        with patch.object(core,'job_status',return_value=hostile):
            body=asyncio.run(review(request)).body.decode()
        self.assertIn('Bezig met uitvoeren · Opdracht uitvoeren',body)
        self.assertIn('&lt;script&gt;x&lt;/script&gt;',body)
        self.assertIn('&lt;b&gt;raw&lt;/b&gt;',body)
        self.assertNotIn('<script>',body)
        self.assertEqual(status['report']['state'],'not_requested')
        done=dict(status,state='succeeded',stage='completed',scheduler=None)
        with patch.object(core,'job_status',return_value=done):
            body=asyncio.run(review(request)).body.decode()
        self.assertIn('Uitvoering geslaagd · goedgekeurd om ',body)
        self.assertIn(' · Geen chatmelding aangevraagd</p>',body)
        self.assertNotIn('start vóór',body)

    def test_web_terms_csrf_and_no_nonce_replay(self):
        self.enterContext(patch.dict('os.environ',{'HOMELAB_APPROVED_QUEUE_SECONDS':'3600'}))
        a=core.prepare_shell('node-a','id')
        sid,_=m.create_session(time.time()+120,a['id'])
        secret=m.session(sid,a['id'])[0]
        a['queue_review'],fp=core.review_queue(a['id'])
        nonce=core.issue_card(a)
        with self.assertRaises(ValueError): m.web_decide(sid,a['id'],m.csrf_for(secret,a['id']),'approve')
        m.web_decide(sid,a['id'],m.csrf_for(secret,a['id'],fp),'approve')
        with self.assertRaises(ValueError): core.ui_decide(a['id'],nonce,'approve')

