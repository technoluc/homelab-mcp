"""Pure presentation fixture for the mobile web fallback status summary.

Extracts the exact presenter from mobile_review.py without importing the web
runtime, so it runs without FastMCP/Starlette. Synthetic status data only.
"""
import ast
import html
import re
import time
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
FUNCTIONS={'esc','safe_text','_count','scheduler_message_nl','_nl_int','native_export_message_nl',
           'approved_message_nl','report_message_nl','job_status_summary_html'}
CONSTANTS={'STATUS_LABELS_NL','STAGE_LABELS_NL','SCHEDULER_REASONS_NL','REPORT_LABELS_NL','APPROVED_STATES','TERMINAL_REPORT_STATES'}


def presenter():
    tree=ast.parse((ROOT/'mobile_review.py').read_text())
    body=[node for node in tree.body if
          (isinstance(node,ast.FunctionDef) and node.name in FUNCTIONS) or
          (isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id in CONSTANTS for t in node.targets))]
    scope={'html':html,'re':re,'time':time}
    exec(compile(ast.Module(body=body,type_ignores=[]),'mobile_review.py:status-presentation','exec'),scope)
    missing=(FUNCTIONS|CONSTANTS)-set(scope)
    if missing: raise AssertionError(missing)
    return scope


def js_object(name):
    """Read a flat string-to-string JS object literal from approval.html."""
    source=(ROOT/'approval.html').read_text()
    literal=re.search(r'\b'+name+r"=\{([^{}]*)\}",source)[1]
    return dict(re.findall(r"(\w+):'([^']*)'",literal))


def center_report_labels():
    """REPORT_LABELS from the native Control Center task-row model."""
    source=(ROOT/'frontend/sdk-probe/native-center/model.mjs').read_text()
    literal=re.search(r"\bREPORT_LABELS=Object\.freeze\(\{([^{}]*)\}\)",source)[1]
    return dict(re.findall(r"(\w+):'([^']*)'",literal))


APPROVED=1765796400   # 2025-12-15 11:00 UTC
DEADLINE=1765800000   # 2025-12-15 12:00 UTC


def queue_review(approved=APPROVED,deadline=DEADLINE,mode='human_queue'):
    return {'review_expires':APPROVED+60,'queue_seconds':3600,'approved_at':approved,'queue_expires':deadline,'mode':mode}


def report(state='not_requested',**extra):
    r={'auto_report':None,'attempt':0,'state':state,'updated':None,'mode':None,'retry_after_seconds':0,
       'selected_transport':None,'transport':None,'reason':None,'delivery_confirmed':False}
    r.update(extra)
    return r


def scheduler(state='queued',reason='worker_capacity',**extra):
    q={'state':state,'reason':reason,'worker_capacity':2,'active_count':2,'queued_count':3,
       'observed_at':1,'coverage':'ledger_and_config_not_worker_liveness'}
    q.update(extra)
    return q


class WebStatusPresentationTests(unittest.TestCase):
    def setUp(self):
        self.p=presenter()
        self.view=self.p['job_status_summary_html']

    def test_dutch_labels_match_approval_widget(self):
        self.assertEqual(self.p['STATUS_LABELS_NL'],js_object('labels'))
        self.assertEqual(self.p['SCHEDULER_REASONS_NL'],js_object('reasons'))
        phases=js_object('phases')
        self.assertEqual({k:v for k,v in self.p['STAGE_LABELS_NL'].items() if k in phases},phases)

    def test_queued_shows_scheduler_reason_counts_and_raw_status(self):
        s={'state':'queued','stage':'queued','scheduler':scheduler(),'expires':1765800000}
        body=self.view(s)
        self.assertIn('Goedgekeurd · wacht op uitvoering · Alle uitvoeringsplaatsen bezet · 2/2 actief · 3 in wachtrij',body)
        self.assertIn('start vóór 2025-12-15 12:00 UTC',body)
        self.assertIn('Technische status: queued · queued',body)

    def test_every_known_reason_is_rendered(self):
        for reason,text in self.p['SCHEDULER_REASONS_NL'].items():
            state='executing' if reason=='executing' else 'queued'
            with self.subTest(reason=reason):
                self.assertIn(text,self.view({'state':state,'stage':'running','scheduler':scheduler(state,reason)}))

    def test_queue_expired_hides_deadline(self):
        body=self.view({'state':'queued','stage':'queued','scheduler':scheduler(reason='queue_expired'),'expires':1765800000})
        self.assertIn('Starttermijn verstreken',body)
        self.assertNotIn('start vóór',body)

    def test_invalid_or_mismatched_scheduler_evidence_is_ignored(self):
        bad=[None,'x',[],scheduler(state='executing'),scheduler(coverage='worker_liveness'),
             scheduler(reason='unknown'),scheduler(reason='executing'),scheduler(worker_capacity=0),
             scheduler(active_count=-1),scheduler(queued_count=True),scheduler(active_count=1.5),
             scheduler(worker_capacity='2'),scheduler(reason=['worker_capacity'])]
        for q in bad:
            with self.subTest(q=q):
                self.assertEqual(self.p['scheduler_message_nl']({'state':'queued','scheduler':q}),'')
        self.assertEqual(self.p['scheduler_message_nl']({'state':'executing','scheduler':scheduler('executing','worker_capacity')}),'')
        self.assertEqual(self.p['scheduler_message_nl']({'state':'succeeded','scheduler':scheduler('succeeded','executing')}),'')

    def test_executing_stage_and_native_export_progress(self):
        s={'state':'executing','stage':'running','action':'file_download',
           'details':{'native_export_progress':{'phase':'receiving','received_bytes':1048576,'total_bytes':4194304}},
           'scheduler':scheduler('executing','executing',active_count=1,queued_count=0)}
        body=self.view(s)
        self.assertIn('Bezig met uitvoeren · Opdracht uitvoeren · Uitvoering geregistreerd · 1/2 actief · 0 in wachtrij · Ontvangen 1.048.576 / 4.194.304 bytes · nog niet geverifieerd',body)
        s['details']['native_export_progress']={'phase':'verifying','received_bytes':4194304,'total_bytes':4194304}
        self.assertIn('bron en integriteit controleren',self.view(s))
        for p in ({'phase':'verifying','received_bytes':1,'total_bytes':2},{'phase':'done','received_bytes':1,'total_bytes':1},
                  {'phase':'receiving','received_bytes':3,'total_bytes':2},{'phase':'receiving','received_bytes':-1,'total_bytes':2},
                  {'phase':'receiving','received_bytes':True,'total_bytes':2},'x'):
            with self.subTest(p=p):
                self.assertEqual(self.p['native_export_message_nl'](dict(s,details={'native_export_progress':p})),'')
        self.assertEqual(self.p['native_export_message_nl'](dict(s,action='shell')),'')
        self.assertEqual(self.p['native_export_message_nl'](dict(s,details='broken')),'')

    def test_terminal_states_use_label_and_failed_stage(self):
        self.assertIn('Uitvoering geslaagd</p>',self.view({'state':'succeeded','stage':'completed'}))
        failed=self.view({'state':'failed_or_unknown','stage':'deployment'})
        self.assertIn('Mislukt of resultaat onzeker · Coolify-deployment volgen',failed)
        self.assertIn('Afgewezen · niet uitgevoerd',self.view({'state':'rejected','stage':'rejected'}))
        self.assertIn('Verlopen · niet uitgevoerd',self.view({'state':'expired','stage':'expired'}))

    def test_old_empty_or_unknown_status_falls_back_safely(self):
        for s in ({},None,'x',{'state':None},{'state':'legacy_state'},{'state':'queued'},{'state':'executing','stage':None},
                  {'state':'queued','stage':'queued','expires':'soon'},{'state':'queued','expires':float('nan')},{'state':'queued','expires':10**20}):
            with self.subTest(s=s):
                body=self.view(s)
                self.assertTrue(body.startswith('<p>'))
                self.assertIn('Technische status:',body)
                self.assertNotIn('start vóór',body)
        self.assertIn('Status onbekend',self.view({'state':'legacy_state','stage':'x'}))
        self.assertIn('Technische status: legacy_state · x',self.view({'state':'legacy_state','stage':'x'}))

    def test_report_labels_match_center_task_rows(self):
        self.assertEqual(self.p['REPORT_LABELS_NL'],center_report_labels())
        for text in self.p['REPORT_LABELS_NL'].values():
            with self.subTest(text=text):
                self.assertNotRegex(text.lower(),r'afgeleverd|bezorgd|ontvangen|verzonden')
                self.assertNotIn('bevestigd',text.replace('niet bevestigd','').replace('onbevestigd',''))
                if 'ontvangst' in text: self.assertIn('ontvangst niet bevestigd',text)

    def test_queued_shows_recorded_approval_moment_before_deadline(self):
        s={'state':'queued','stage':'queued','expires':DEADLINE,'details':{'queue_review':queue_review()},'report':report()}
        self.assertEqual(self.view(s),'<p>Goedgekeurd · wacht op uitvoering · goedgekeurd om 2025-12-15 11:00 UTC · start vóór 2025-12-15 12:00 UTC</p>'
                         '<p><small>Technische status: queued · queued</small></p>')
        local=dict(s,details={'queue_review':queue_review(mode='local',deadline=None)})
        self.assertIn('goedgekeurd om 2025-12-15 11:00 UTC',self.view(local))

    def test_approval_moment_kept_after_start_and_completion(self):
        for state,stage in (('executing','running'),('succeeded','completed'),('failed_or_unknown','running'),('expired','expired')):
            with self.subTest(state=state):
                self.assertIn('goedgekeurd om 2025-12-15 11:00 UTC',
                              self.view({'state':state,'stage':stage,'details':{'queue_review':queue_review()}}))

    def test_missing_or_inconsistent_approval_evidence_shows_nothing(self):
        future=int(time.time())+3600
        bad=[None,'x',[],{},queue_review(approved=None,deadline=None),queue_review(approved=True),
             queue_review(approved=float(APPROVED)),queue_review(approved=str(APPROVED)),queue_review(approved=0),
             queue_review(approved=-1),queue_review(approved=future,deadline=future+60),queue_review(deadline=APPROVED-1),
             queue_review(deadline='soon'),queue_review(deadline=float(DEADLINE))]
        for q in bad:
            with self.subTest(q=q):
                body=self.view({'state':'queued','stage':'queued','details':{'queue_review':q}})
                self.assertNotIn('goedgekeurd om',body)
        for details in (None,'broken',[],{}):
            with self.subTest(details=details):
                self.assertNotIn('goedgekeurd om',self.view({'state':'queued','details':details}))
        for state in ('pending','rejected','legacy_state',None):
            with self.subTest(state=state):
                self.assertNotIn('goedgekeurd om',self.view({'state':state,'details':{'queue_review':queue_review()}}))

    def test_terminal_status_shows_honest_report_state(self):
        for state in ('succeeded','failed_or_unknown','rejected','expired'):
            for rs,text in self.p['REPORT_LABELS_NL'].items():
                with self.subTest(state=state,report=rs):
                    body=self.view({'state':state,'stage':state,'report':report(rs)})
                    self.assertIn(' · '+text+'</p>',body)
        claimed=self.view({'state':'succeeded','stage':'completed','report':report('accepted_unconfirmed',delivery_confirmed=True,transport='native_active')})
        self.assertIn('Chatmelding door client aangenomen, ontvangst niet bevestigd',claimed)
        self.assertNotIn('native',claimed)
        for rs in (None,'delivered','',['requested'],{'x':1},'<b>x</b>'):
            with self.subTest(rs=rs):
                body=self.view({'state':'succeeded','stage':'completed','report':{'state':rs}})
                self.assertIn('Uitvoering geslaagd · Meldstatus onbekend</p>',body)
                self.assertNotIn('<b>',body)
        self.assertIn('Meldstatus onbekend',self.view({'state':'succeeded','report':{}}))

    def test_report_state_hidden_for_active_or_unknown_status(self):
        for state in ('pending','queued','executing','legacy_state',None):
            with self.subTest(state=state):
                body=self.view({'state':state,'stage':'queued','report':report('requested')})
                self.assertNotIn('Chatmelding',body)
                self.assertNotIn('Meldstatus',body)

    def test_old_status_without_new_evidence_is_unchanged(self):
        """Exact output for status records from before queue terms or report state existed."""
        cases={
            '<p>Goedgekeurd · wacht op uitvoering · start vóór 2025-12-15 12:00 UTC</p><p><small>Technische status: queued · queued</small></p>':
                {'state':'queued','stage':'queued','expires':DEADLINE},
            '<p>Uitvoering geslaagd</p><p><small>Technische status: succeeded · completed</small></p>':
                {'state':'succeeded','stage':'completed','details':{}},
            '<p>Mislukt of resultaat onzeker · Coolify-deployment volgen</p><p><small>Technische status: failed_or_unknown · deployment</small></p>':
                {'state':'failed_or_unknown','stage':'deployment','report':None},
            '<p>Verlopen · niet uitgevoerd</p><p><small>Technische status: expired · expired</small></p>':
                {'state':'expired','stage':'expired','report':'not_requested','details':{'queue_review':None}},
        }
        for expected,s in cases.items():
            with self.subTest(s=s):
                self.assertEqual(self.view(s),expected)

    def test_untrusted_values_are_escaped(self):
        body=self.view({'state':'<script>alert(1)</script>','stage':'"><img src=x onerror=1>‮'})
        self.assertNotIn('<script>',body)
        self.assertNotIn('<img',body)
        self.assertIn('&lt;script&gt;',body)
        self.assertIn('\\u202e',body)
        self.assertEqual(re.findall(r'</?(\w+)',body),['p','p','p','small','small','p'])


if __name__=='__main__':
    unittest.main()
