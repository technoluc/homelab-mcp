"""Synthetic regression for the two existing read-only Igir list entry points."""
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
from native_center import register
from native_igir import browse


class FakeMCP:
    def __init__(self):
        self.tools = {}
    def resource(self, *args, **kw):
        return lambda fn: fn
    def tool(self, **kw):
        def add(fn):
            assert kw['annotations']['readOnlyHint'] is True
            self.tools[fn.__name__] = fn
            return fn
        return add


class IgirEntryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        data = b'fixture __HOMELAB_WIDGET_BUILD__'
        (self.root/'native_center.html').write_bytes(data)
        (self.root/'native_center.sha256').write_text(sha256(data).hexdigest())
        self.calls = []
        self.rows = [{'kind':'file','path':'reports/fixture.json'}]
        self.change = {}

    def source(self, **kw):
        self.calls.append(kw)
        return {'host':'qnap','directory':kw['directory'],'collection_status':'ok',
                'items':self.rows,'has_more':False,'next_offset':None,**self.change}

    def directory(self, path):
        if path not in ('reports','reports/platforms'):
            raise ValueError('Not a synthetic directory')
        return path

    def file(self, path):
        if not path.startswith('reports/') or not path.endswith('.json'):
            raise ValueError('Not a synthetic file')
        return path

    def registry(self, with_browse=True):
        mcp = FakeMCP()
        def old(**kw):
            if with_browse:
                self.fail('Duplicate unvalidated adapter must not be used')
            return {'collection_status':'ok','has_more':False,'items':self.rows}
        adapter = (lambda directory, offset: browse(self.source,self.directory,self.file,directory,offset)) if with_browse else None
        register(mcp,lambda **kw:self.fail('Unexpected snapshot read'),root=self.root,
                 specialists={'igir_reports':old},igir_browse=adapter)
        return mcp.tools

    def test_initial_and_browse_page_use_same_adapter(self):
        tools = self.registry()
        with patch('native_igir.time.time',return_value=123):
            first = tools['homelab_specialist_page']('igir_reports',25)
            direct = tools['homelab_igir_browse']('reports',25)
        self.assertEqual(first,direct)
        self.assertEqual(first['status'],'ok')
        self.assertEqual(first['directory'],'reports')
        self.assertEqual(first['rows'],self.rows)
        self.assertEqual(self.calls,[{'directory':'reports','offset':25,'limit':25}]*2)
        with self.assertRaises(ValueError):
            tools['homelab_specialist_page']('igir_reports',0,'pending')
        self.assertEqual(len(self.calls),2)

    def test_unconfirmed_or_duplicate_listing_is_never_success(self):
        tools = self.registry()
        for change in ({'host':'other'},{'directory':'runs'},{'has_more':True,'next_offset':25},
                       {'next_offset':25},{'items':self.rows*2},
                       {'items':[{'kind':'file','path':'other/fixture.json'}]}):
            self.change = change
            first = tools['homelab_specialist_page']('igir_reports')
            direct = tools['homelab_igir_browse']('reports')
            self.assertEqual(first,direct)
            self.assertEqual(first['status'],'unavailable')
            self.assertEqual(first['rows'],[])
        self.assertEqual(len(self.calls),12)

    def test_preview_fixture_fallback_without_browse_still_works(self):
        tools = self.registry(with_browse=False)
        self.assertNotIn('homelab_igir_browse',tools)
        self.assertEqual(tools['homelab_specialist_page']('igir_reports')['rows'],self.rows)
        self.assertEqual(self.calls,[])
