import unittest
from transfer_page import DownloadCompletion, valid_close_request, attachment_disposition

class DownloadCompletionTests(unittest.TestCase):
    def test_only_all_distinct_completed_entries_close(self):
        c=DownloadCompletion(['0','1'],True)
        c.mark_served('0');c.mark_served('0')
        self.assertFalse(c.should_close)
        c.mark_served('1')
        self.assertTrue(c.should_close)
    def test_unknown_entry_refused(self):
        c=DownloadCompletion(['0'],True)
        with self.assertRaises(ValueError):c.mark_served('1')
        self.assertFalse(c.complete)
    def test_legacy_repeats_until_ttl(self):
        c=DownloadCompletion(['0'],False)
        c.mark_served('0')
        self.assertTrue(c.complete)
        self.assertFalse(c.should_close)
    def test_empty_never_complete(self):
        self.assertFalse(DownloadCompletion([],True).should_close)


class SessionCloseTests(unittest.TestCase):
    def test_exact_origin_type_and_token(self):
        token='a'*32
        origin='http://100.64.0.1:1234'
        self.assertTrue(valid_close_request(origin,origin,'text/plain',token.encode(),token))
        for bad in (None,'null','http://example.invalid',origin+'/'):
            self.assertFalse(valid_close_request(bad,origin,'text/plain',token.encode(),token))
        for body in (b'',b'b'*32,b'a'*33,'a'*32):
            self.assertFalse(valid_close_request(origin,origin,'text/plain',body,token))
        self.assertFalse(valid_close_request(origin,origin,'application/x-www-form-urlencoded',token.encode(),token))

class TransferEvidenceTests(unittest.TestCase):
    def test_repeat_writes_record_latest_complete_evidence(self):
        c=DownloadCompletion(["0","1"],False)
        c.mark_served("0",3,"a"*64)
        c.mark_served("0",5,"b"*64)
        self.assertFalse(c.complete)
        self.assertEqual(c.evidence,{"0":{"index":0,"bytes":5,"sha256":"b"*64}})
        c.mark_served("1",0,"c"*64)
        self.assertTrue(c.complete)
        self.assertFalse(c.should_close)
        self.assertEqual(c.evidence["1"]["bytes"],0)

    def test_content_disposition_escapes_control_characters_and_unicode(self):
        header=attachment_disposition('rom"\r\né.zip')
        self.assertNotIn('\r',header)
        self.assertNotIn('\n',header)
        self.assertIn('filename="rom____.zip"',header)
        self.assertIn("filename*=UTF-8''rom%22%0D%0A%C3%A9.zip",header)
