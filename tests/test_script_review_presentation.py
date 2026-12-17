"""Pure presentation fixture for exact mobile fallback functions, no web/runtime import."""
import ast
import html
import re
import unittest
from pathlib import Path
import shell_transport


def web_view():
    tree=ast.parse((Path(__file__).resolve().parents[1]/'mobile_review.py').read_text())
    names={'esc','safe_text','shell_scope_html'}
    module=ast.Module(body=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names],type_ignores=[])
    scope={'html':html,'re':re,'shell_transport':shell_transport}
    exec(compile(module,'mobile_review.py:presentation-only','exec'),scope)
    return scope['shell_scope_html'],scope['safe_text']


class ReviewPresentationTests(unittest.TestCase):
    def test_web_pages_keep_exact_content_and_explicit_labels(self):
        view,safe=web_view()
        script='\n'+'a'*4094+'\r\n'+('é🚀\t<script>&\u202e\n'+'z'*4100)*9+'final  \n'
        raw,pages=shell_transport.review_pages(script)
        p={'script':script,**shell_transport.describe(script)}
        chunks=[]
        for i,(start,end) in enumerate(pages):
            body=view(p,None if i==0 else str(i+1))
            self.assertIn(f'Scriptdeel {i+1} / {len(pages)}',body)
            self.assertIn(f'bytes {start+1}–{end} van {len(raw)}',body)
            self.assertIn('Dit is niet het volledige script',body)
            self.assertNotIn('<script>',body)
            text=re.search(r'<pre><code>(.*?)</code></pre>',body,re.S)[1]
            self.assertEqual(text,safe(raw[start:end].decode()))
            chunks.append(text)
            self.assertEqual('›' in body,i+1<len(pages))
            self.assertEqual('‹' in body,i>0)
        self.assertEqual(''.join(chunks),safe(script))
        full=view(p,'all')
        self.assertIn('Volledig ontvangen script',full)
        self.assertIn('<pre><code>'+safe(script)+'</code></pre>',full)
        self.assertIn('?script_page=1',full)
        self.assertEqual(p['script'],script)
        for invalid in ('0','-1','01','9999999999999999999999',str(len(pages)+1),'all&token=fixture'):
            with self.assertRaises(ValueError):view(p,invalid)
        with self.assertRaises(ValueError):view({**p,'script_bytes':1})

    def test_single_page_is_complete_and_preserves_leading_newline(self):
        view,_=web_view()
        body=view({'script':'\n id\n'})
        self.assertIn('Volledig ontvangen script · 5 bytes',body)
        self.assertIn('<pre><code>\n id\n</code></pre>',body)
        self.assertNotIn('script_page',body)
