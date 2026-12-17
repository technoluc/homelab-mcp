"""Compact web fallback review: essentials and decision first, details folded.

Extracts the presentation helpers from mobile_review.py without the web
runtime (no FastMCP/Starlette). Synthetic actions only.
"""
import ast
import html
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
FUNCTIONS={'esc','safe_text','risk_label','risk_tone','shell_review_notes','review_html','review_identity_label'}


def presenter(intent=None,same=()):
    tree=ast.parse((ROOT/'mobile_review.py').read_text())
    body=[n for n in tree.body if (isinstance(n,ast.FunctionDef) and n.name in FUNCTIONS) or
          (isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='RISK_LABELS_NL' for t in n.targets))]
    import action_intent
    stub_intent=SimpleNamespace(shell_basis=action_intent.shell_basis,load=lambda token:intent)
    core=SimpleNamespace(NAS_HOSTS={'qnap'},ACTIONS={'start','stop','restart'},identical_pending_shell=lambda *a:same)
    scope={'html':html,'re':re,'action_intent':stub_intent,'core':core}
    exec(compile(ast.Module(body=body,type_ignores=[]),'mobile_review.py:review','exec'),scope)
    return scope


def js_risk_labels():
    source=(ROOT/'approval.html').read_text()
    return dict(re.findall(r"'([^']*)':'([^']*)'",re.search(r"const riskLabels=\{(.*?)\};",source,re.S)[1]))


class CompactWebReview(unittest.TestCase):
    def test_risk_labels_match_widget(self):
        m=presenter()
        self.assertEqual(m['RISK_LABELS_NL'],js_risk_labels())
        self.assertEqual(m['risk_label']('high / arbitrary shell'),'Hoog – vrije shellopdracht')
        self.assertEqual(m['risk_label']('nonsense'),'Onbekend – controle vereist')
        self.assertEqual(m['risk_tone']('nonsense'),'high')
        self.assertEqual(m['risk_tone']('disruptive / multiple entire Coolify stacks'),'mid')

    def test_order_decision_before_folded_details(self):
        m=presenter()
        p={'host':'node-a','action':'shell','script':'touch /tmp/x','elevated':False}
        out=m['review_html']('Shell-opdracht',p,'high / arbitrary shell','Controleer.', '','<pre>touch /tmp/x</pre>','<form class="decide">F</form>','<p>SHA-256 '+'a'*64+'</p>')
        self.assertLess(out.index('touch /tmp/x'),out.index('<form'))
        self.assertLess(out.index('<form'),out.index('<details>'))
        self.assertGreater(out.index('a'*64),out.index('<details>'))
        self.assertIn('data-tone="high">Hoog – vrije shellopdracht</span>',out)
        self.assertIn('node-a · normale gebruiker',out)

    def test_shell_warnings_and_unverified_ai_goal_visible(self):
        intent={'purpose':'Alleen kijken <b>','expected_impact':'read_only'}
        m=presenter(intent)
        notes=m['shell_review_notes']({'host':'h','action':'shell','script':'rm -rf /srv/x'},'t'*32)
        self.assertIn('AI · niet geverifieerd',notes)
        self.assertIn('Alleen kijken &lt;b&gt;',notes)
        self.assertIn('Tegenstrijdig: AI verwacht alleen-lezen',notes)
        self.assertIn('Bevat mogelijk: verwijderen',notes)
        self.assertNotIn('<details',notes)

    def test_identical_open_card_is_a_visible_warning(self):
        m=presenter(same=['ABCDEFGHijklmnop0123456789abcdef'])
        notes=m['shell_review_notes']({'host':'h','action':'shell','script':'touch /tmp/x'},'t'*32)
        self.assertIn('Er staat al een identieke openstaande actie klaar (ABCDEFGH…)',notes)
        self.assertIn('Bevat mogelijk: schrijven',notes)

    def test_notes_only_for_shell_and_never_fatal(self):
        m=presenter()
        self.assertEqual(m['shell_review_notes']({'host':'h','action':'restart','container':'c'},'t'),'')
        self.assertEqual(m['shell_review_notes']({'host':'h','action':'shell','script':'id'},'t'),'')
        broken=presenter()
        broken['action_intent'].shell_basis=lambda *a:1/0
        self.assertEqual(broken['shell_review_notes']({'host':'h','action':'shell','script':'id'},'t'),'')


if __name__=='__main__':
    unittest.main()
