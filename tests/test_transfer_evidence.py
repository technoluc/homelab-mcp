import json
import unittest
from file_ops import transfer_evidence


class TransferResultTests(unittest.TestCase):
    config={"mode":"download","paths":["~/a","~/b"]}

    def result(self, reason="owner_request", rows=None, exit_code=0):
        evidence={"schema":1,"reason":reason,"requested":2,
                  "served":rows if rows is not None else [{"index":0,"bytes":4,"sha256":"a"*64}],
                  "client_receipt":"unverified"}
        return {"exit_code":exit_code,"truncated":False,"output":"TRANSFER_CLOSED\nTRANSFER_CLOSE_REASON: "+reason+"\nTRANSFER_EVIDENCE: "+json.dumps(evidence)+"\n"}

    def test_partial_closed_report_remains_partial(self):
        result=transfer_evidence(self.result(exit_code=1),self.config)
        self.assertEqual(result["reason"],"owner_request")
        self.assertFalse(result["all_server_writes"])
        self.assertEqual(result["client_receipt"],"unverified")

    def test_complete_even_with_empty_file(self):
        rows=[{"index":0,"bytes":4,"sha256":"a"*64},{"index":1,"bytes":0,"sha256":"b"*64}]
        result=transfer_evidence(self.result("transfer_complete",rows),self.config)
        self.assertTrue(result["all_server_writes"])

    def test_unconfirmed_or_ambiguous_frames(self):
        for result in ({"exit_code":124,"truncated":False,"output":self.result()["output"]},
                       {**self.result(),"truncated":True},
                       {**self.result(),"output":self.result()["output"]*2},
                       {**self.result(),"output":self.result()["output"].replace("TRANSFER_CLOSED\n","")},
                       self.result("transfer_complete"),
                       self.result(rows=[{"index":2,"bytes":4,"sha256":"a"*64}]),
                       self.result(rows=[{"index":0,"bytes":-1,"sha256":"a"*64}]),
                       self.result(rows=[{"index":0,"bytes":4,"sha256":"bad"}]),
                       self.result(rows=[{"index":0,"bytes":4,"sha256":"a"*64}]*2)):
            with self.subTest(result=result):
                self.assertIsNone(transfer_evidence(result,self.config))
        self.assertIsNone(transfer_evidence(self.result(),{"mode":"upload","name":"a"}))
