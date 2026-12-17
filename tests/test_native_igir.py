import json
import unittest
from unittest.mock import patch
from native_igir import browse, read_report, inspect_summary, COUNTS, GROUPS, dedupe_summary, DEDUPE_COUNTS, DEDUPE_FLAGS, DEDUPE_GROUPS, latest_run


class IgirWidgetTests(unittest.TestCase):
    def directory(self,path):
        if path not in ("reports","runs","runs/20261127T090430Z-20858","reports/platforms"):
            raise ValueError("outside scope")
        return path

    def file(self,path):
        if path not in ("reports/a-inspect-summary.json","runs/20261127T090430Z-20858/console.log"):
            raise ValueError("outside scope")
        return path

    def listing(self,**kw):
        self.assertEqual(kw,{"directory":"reports","offset":0,"limit":25})
        return {"host":"qnap","directory":"reports","collection_status":"ok","has_more":False,"next_offset":None,
                "items":[{"kind":"directory","path":"reports/platforms"},
                         {"kind":"file","path":"reports/a-inspect-summary.json","secret":"omit"}]}

    def summary(self):
        return {**dict.fromkeys(COUNTS,12),"unique_games":None,"unique_content":None,
                **{k:{"ROM":5} for k in GROUPS},"unrelated":"omit"}

    def report(self,**kw):
        content=json.dumps(self.summary())
        return {"host":"qnap","collection_status":"ok","truncated":False,"size_bytes_observed":len(content.encode()),
                "next_block":None,"output":content,**kw}

    def test_scoped_navigation_and_no_unrelated_fields(self):
        r=browse(self.listing,self.directory,self.file)
        self.assertEqual(r["status"],"ok")
        self.assertEqual(len(r["rows"]),2)
        self.assertNotIn("omit",str(r))
        with self.assertRaises(ValueError):
            browse(lambda **kw:self.fail(),self.directory,self.file,"../secret")
        with self.assertRaises(ValueError):
            browse(lambda **kw:self.fail(),self.directory,self.file,offset=1)

    def test_bad_parent_or_partial_listing_not_empty_success(self):
        for changed in ({"collection_status":"partial"},{"directory":"runs"},{"has_more":True},
                        {"items":[{"kind":"file","path":"runs/20261127T090430Z-20858/console.log"}]},
                        {"items":[{"kind":"file","path":"reports/../secret"}]},
                        {"items":[{"kind":"file","path":"reports/a-inspect-summary.json"}]*2}):
            r=browse(lambda **kw:{**self.listing(**kw),**changed},self.directory,self.file)
            self.assertEqual(r["status"],"unavailable")

    def test_exact_complete_summary_and_export(self):
        path="reports/a-inspect-summary.json"
        def source(**kw):
            self.assertEqual(kw,{"path":path,"block":0,"blocks":4,"tail":False})
            return self.report(**kw)
        r=read_report(source,self.file,"/share/Library/igir",path)
        self.assertEqual(r["status"],"ok")
        self.assertEqual(r["summary"]["counts"]["candidate_game_packages"],12)
        self.assertIsNone(r["summary"]["counts"]["unique_games"])
        self.assertIsNone(r["summary"]["counts"]["unique_content"])
        self.assertNotIn("unrelated",r["summary"])
        self.assertEqual(r["export_path"],"/share/Library/igir/"+path)
        self.assertTrue(r["export_within_limit"])

    def test_summary_never_inferred_from_partial_tail_or_malformed_report(self):
        path="reports/a-inspect-summary.json"
        text=json.dumps(self.summary())
        for size,block,tail,next_block in ((len(text)+1,0,False,None),(len(text),1,False,None),
                                          (len(text),0,True,None),(len(text),0,False,4)):
            self.assertIsNone(inspect_summary(path,text,size,block,tail,next_block))
        bad={**self.summary(),"unique_content":True}
        output=json.dumps(bad)
        self.assertIsNone(inspect_summary(path,output,len(output),0,False,None))
        self.assertIsNone(inspect_summary(path,"{",1,0,False,None))

    def test_text_page_preserved_not_html_execution_and_oversize_export(self):
        path="runs/20261127T090430Z-20858/console.log"
        def source(**kw):
            return {**self.report(**kw),"output":"<script>untrusted</script>","size_bytes_observed":20*1024*1024,"next_block":4}
        r=read_report(source,self.file,"/share/Library/igir",path)
        self.assertEqual(r["text"],"<script>untrusted</script>")
        self.assertEqual(r["next_block"],4)
        self.assertTrue(r["export_within_limit"])
        with patch.dict("os.environ",{"HOMELAB_NATIVE_EXPORT_MAX_BYTES":"16777216"}):
            self.assertFalse(read_report(source,self.file,"/share/Library/igir",path)["export_within_limit"])
        self.assertIsNone(r["summary"])

    def test_mismatch_unavailable_no_raw_error(self):
        path="reports/a-inspect-summary.json"
        for changed in ({"path":"other"},{"block":4},{"truncated":True},{"next_block":9},
                        {"collection_status":"partial","output":"secret"}):
            r=read_report(lambda **kw:{**self.report(**kw),**changed},self.file,"/share/Library/igir",path)
            self.assertEqual(r["status"],"unavailable")
            self.assertNotIn("text",r)
            self.assertNotIn("export_path",r)
        with self.assertRaises(ValueError):
            read_report(lambda **kw:self.fail(),self.file,"/share/Library/igir","../secret")


class CentralIndexTests(unittest.TestCase):
    RUN="20261206T213136Z-23973"
    PATH="reports/"+RUN+"-staging-refresh-dedupe-summary.json"

    def report(self):
        return {"run":self.RUN,"external_run":self.RUN,"policy":"staging-refresh-dedupe-v1",
                "state":"COMPLETE_WITH_REVIEW",**dict.fromkeys(DEDUPE_COUNTS,3),
                **dict.fromkeys(DEDUPE_FLAGS,False),"hashes_reused":True,
                "physical_hash_verification_required":True,
                **{k:{"EXACT_RAW_ROM_CANDIDATE":2} for k in DEDUPE_GROUPS},
                "source_digest":"private","plan_sha256":"private"}

    def project(self,raw,**kw):
        output=json.dumps(raw)
        args={"path":self.PATH,"output":output,"size":len(output.encode()),"block":0,"tail":False,"next_block":None}
        return dedupe_summary(**{**args,**kw})

    def test_candidate_metadata_and_no_deletion_proof(self):
        r=self.project(self.report())
        self.assertEqual(r["groups"]["counts"]["EXACT_RAW_ROM_CANDIDATE"],2)
        self.assertTrue(r["metadata"]["physical_hash_verification_required"])
        self.assertTrue(r["metadata"]["hashes_reused"])
        self.assertFalse(r["metadata"]["apply_allowed"])
        self.assertNotIn("private",str(r))
        self.assertEqual(r["coverage"],"historical_central_index_review_not_physical_verification")

    def test_invalid_identity_flags_or_partial_rejected(self):
        for changed in ({"run":"other"},{"policy":"other"},{"apply_allowed":1},{"counts":{"bad":-1}}):
            self.assertIsNone(self.project({**self.report(),**changed}))
        self.assertIsNone(self.project(self.report(),tail=True))
        self.assertIsNone(self.project(self.report(),next_block=4))

    def test_latest_directory_not_process_identity(self):
        path="runs/"+self.RUN
        output="=== Igir storage (KiB) ===\nFilesystem ...\nLatest directory candidate: "+path+"\nCandidate PID exists (identity not verified)\n=== Latest console tail (8192 bytes) ===\nLatest directory candidate: runs/99999999T999999Z-1\n"
        def source():
            return {"host":"qnap","collection_status":"ok","truncated":False,"output":output}
        def validate(p):
            self.assertEqual(p,path)
            return p
        r=latest_run(source,validate)
        self.assertEqual(r["run"],path)
        self.assertEqual(r["pid_observation"],"exists_identity_unverified")
        self.assertNotIn("99999999",str(r))
        self.assertEqual(latest_run(lambda:{**source(),"truncated":True},validate)["status"],"unavailable")
        none=latest_run(lambda:{**source(),"output":"=== Igir storage (KiB) ===\nNo run directory observed\n"},lambda p:self.fail())
        self.assertEqual(none["status"],"ok")
        self.assertIsNone(none["run"])
