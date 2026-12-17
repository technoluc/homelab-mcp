import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from hashlib import sha256
from native_widget_views import project, read_page, refresh_page
from native_center import load_artifact, register
from widget_resources import native_widget_enabled

ID = "a"*64
BASE = {"snapshot_id": ID, "age_seconds": 10, "stale": False, "status": "partial",
        "cup_freshness": {"stale": True, "age_seconds": 999, "status": "ok"}}


class NativeWidgetViewsTests(unittest.TestCase):
    def test_summary_does_not_expose_raw_sources(self):
        r = project("summary", 0, {**BASE, "counts": {"hosts": 4}, "sources": {"secret": "value"}})
        self.assertEqual(r["counts"]["hosts"], 4)
        self.assertIsNone(r["counts"]["containers"])
        self.assertNotIn("sources", r)
        self.assertTrue(r["cup"]["stale"])
        self.assertEqual(r["cup"]["status"], "unknown")

    def test_rows_are_allowlisted_and_stale_cup_is_historical(self):
        r = project("cup_updates", 0, {**BASE, "section": "cup_updates", "offset": 0, "total": 1,
                    "has_more": False, "items": [{"host": "lab", "image": "example:1", "status": "update", "secret": "no"}]})
        self.assertEqual(r["rows"][0]["status"], "unknown")
        self.assertTrue(r["rows"][0]["historical_only"])
        self.assertNotIn("secret", r["rows"][0])

    def test_page_change_and_malformed_data(self):
        self.assertEqual(project("summary", 0, BASE, "b"*64)["status"], "snapshot_changed")
        self.assertEqual(project("hosts", 0, BASE)["status"], "unavailable")
        with self.assertRaises(ValueError):
            read_page(lambda **kw: self.fail("read must not run"), "hosts", 1)

    def test_search_before_pagination_and_no_hidden_fields(self):
        rows = [{"id":str(i),"name":f"service-{i:02}","secret":"hidden"} for i in range(60)]
        def page(section,offset,limit,_transform=None):
            selected = _transform(rows) if _transform else rows
            return {**BASE,"section":section,"offset":offset,"total":len(selected),
                    "has_more":offset+limit<len(selected),"items":selected[offset:offset+limit]}
        found = read_page(page,"services",query="SERVICE-55")
        self.assertEqual(found["total"],1)
        self.assertEqual(found["rows"][0]["id"],"55")
        self.assertEqual(found["query"],"SERVICE-55")
        self.assertEqual(read_page(page,"services",query="hidden")["total"],0)
        self.assertEqual(read_page(page,"services",25,sort="name")["rows"][0]["name"],"service-25")
        self.assertEqual(read_page(page,"services",query="55",expected_snapshot="b"*64)["status"],"snapshot_changed")

    def test_background_refresh_status_reaches_the_widget(self):
        state={"state":"idle","reason":"snapshot_not_old","started_at":None,"snapshot_age_s":12,"extra":{"nested":"dropped"}}
        def page(section,offset,limit,_transform=None):
            return {**BASE,"section":section,"offset":offset,"total":0,"has_more":False,"items":[],"background_refresh":state}
        shown = read_page(page,"hosts")["background_refresh"]
        self.assertEqual(shown,{"state":"idle","reason":"snapshot_not_old","started_at":None,"snapshot_age_s":12})

    def test_service_cup_counts_are_observed_and_staleness_is_explicit(self):
        row={"id":"a","runtime_observations":{"coverage":"observed_members_only","containers":4,"running":3,
              "cup_image_host_counts":{"update_available":1,"up_to_date":1,"not_monitored":1}}}
        raw={**BASE,"section":"services","offset":0,"total":1,"has_more":False,"items":[row]}
        historical=project("services",0,raw)["rows"][0]
        self.assertTrue(historical["cup_historical"])
        self.assertEqual(historical["cup_updates_observed"],1)
        self.assertEqual(historical["cup_unknown_observed"],1)
        raw["cup_freshness"]={"stale":False,"age_seconds":1,"status":"partial"}
        current=project("services",0,raw)["rows"][0]
        self.assertFalse(current["cup_historical"])
        self.assertEqual(current["runtime_running"],3)
        row["runtime_observations"]["cup_image_host_counts"]={}
        self.assertIsNone(project("services",0,raw)["rows"][0]["cup_updates_observed"])

    def test_large_snapshot_page_and_exact_integer_count(self):
        def page(**kw):
            self.assertEqual(kw["offset"],10025)
            return {**BASE,"section":"services","offset":10025,"total":1000001,
                    "has_more":True,"items":[{"id":str(i)} for i in range(25)]}
        r=read_page(page,"services",10025)
        self.assertEqual(r["status"],"ok")
        self.assertEqual(r["total"],1000001)
        with self.assertRaises(ValueError):
            read_page(page,"services",2**53)

    def test_refresh_reuses_existing_observer_without_cup(self):
        def refresh(**kwargs):
            self.assertEqual(kwargs,{"refresh_cup":False})
            return BASE
        self.assertEqual(refresh_page(refresh,lambda **kw:{**BASE,"counts":{}},"summary")["page"]["status"],"ok")
        self.assertEqual(refresh_page(lambda **kw:{"status":"busy"},lambda **kw:self.fail(),"summary"),{"status":"busy"})
        self.assertEqual(refresh_page(refresh,lambda **kw:{**BASE,"snapshot_id":"b"*64},"summary")["page"]["status"],"snapshot_changed")
        with self.assertRaises(ValueError):
            refresh_page(lambda **kw:self.fail(),lambda **kw:self.fail(),"invalid")

    def test_explicit_missing_inventory(self):
        def absent(**kw):
            raise ValueError("No inventory snapshot; run infra_refresh first")
        self.assertEqual(read_page(absent, "summary")["status"], "unavailable")

    def test_packaged_artifacts_enable_without_environment_settings(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = "HOMELAB_NATIVE_APPROVALS_ENABLED"
            kinds = ("approval", "dashboard")
            self.assertFalse(native_widget_enabled(kinds, env, root, {}))
            self.assertTrue(native_widget_enabled(kinds, env, root, {env: "true"}))
            (root/"native_approval.sha256").write_text("a"*64)
            # Even a partial package selects the SDK loader, which rejects
            # missing/invalid files instead of silently using the old widget.
            self.assertTrue(native_widget_enabled(kinds, env, root, {}))
            self.assertFalse(native_widget_enabled(kinds, env, root, {env: "false"}))
            self.assertFalse(native_widget_enabled(("center",), env, root, {}))

    def test_artifact_requires_exact_packaged_digest(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"Widgetbuild: __HOMELAB_WIDGET_BUILD__"
            (root/"native_center.html").write_bytes(data)
            with self.assertRaises(FileNotFoundError):
                load_artifact(root)
            digest = sha256(data).hexdigest()
            (root/"native_center.sha256").write_text(digest)
            uri, html = load_artifact(root)
            self.assertIn(digest, uri)
            self.assertEqual(html, "Widgetbuild: "+digest[:16])
            (root/"native_center.html").write_bytes(data+b"changed")
            with self.assertRaises(RuntimeError):
                load_artifact(root)


    def test_notices_are_a_separate_content_addressed_resource(self):
        class FakeMCP:
            def __init__(self):
                self.resources = {}
            def resource(self, uri, **kwargs):
                def add(fn):
                    self.resources[uri] = (fn, kwargs)
                    return fn
                return add
            def tool(self, **kwargs):
                return lambda fn: fn
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"Widgetbuild: __HOMELAB_WIDGET_BUILD__"
            (root/"native_center.html").write_bytes(data)
            (root/"native_center.sha256").write_text(sha256(data).hexdigest())
            notices = b"Fixture copyright and permission notice\n"
            digest = sha256(notices).hexdigest()
            (root/"THIRD_PARTY_NOTICES.txt").write_bytes(notices)
            (root/"THIRD_PARTY_NOTICES.sha256").write_text(digest)
            mcp = FakeMCP()
            uri = register(mcp, lambda **kw: {}, root=root)
            notice_uri = "homelab://third-party-notices/" + digest
            self.assertEqual(mcp.resources[notice_uri][0](), notices.decode())
            self.assertEqual(mcp.resources[notice_uri][1]["mime_type"], "text/plain")
            self.assertNotIn(notices.decode(), mcp.resources[uri][0]())
            (root/"THIRD_PARTY_NOTICES.txt").write_bytes(notices+b"changed")
            with self.assertRaises(RuntimeError):
                register(FakeMCP(), lambda **kw: {}, root=root)
            (root/"THIRD_PARTY_NOTICES.txt").unlink()
            with self.assertRaises(FileNotFoundError):
                register(FakeMCP(), lambda **kw: {}, root=root)


if __name__ == "__main__":
    unittest.main()
