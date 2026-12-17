import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
import queue_policy as q


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.path=Path(self.enterContext(tempfile.TemporaryDirectory()))/'actions.db'
        self.enterContext(patch.dict(os.environ,{q.ENV:'3600'}))
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE actions (id TEXT PRIMARY KEY,host TEXT,container TEXT,action TEXT,expires INTEGER,state TEXT,result TEXT)')
            db.execute("INSERT INTO actions VALUES ('a','host','script','shell',600,'pending','')")

    def db(self): return sqlite3.connect(self.path,timeout=5)

    def test_explicit_queue_deadline_from_decision(self):
        with self.db() as db:
            review=q.review(db,'a',now=100)
            self.assertEqual(review['review_expires'],600)
            self.assertEqual(review['queue_seconds'],3600)
            self.assertEqual(q.transition(db,'a','approve',now=599),4199)
            self.assertEqual(q.action(db,'a')[3:],(4199,'queued'))
            self.assertEqual(q.details(db,'a')['approved_at'],599)

    def test_legacy_and_local_no_extension(self):
        with self.db() as db:
            self.assertIsNone(q.fingerprint(db,'a',None))
            self.assertEqual(q.transition(db,'a','approve',now=599),600)
            db.execute("UPDATE actions SET state='pending' WHERE id='a'")
            q.review(db,'a',now=200)
            self.assertEqual(q.transition(db,'a','local',now=599),600)
            q.verify_execution(db,'a','host','shell','script')
            self.assertEqual(q.details(db,'a')['mode'],'local')

    def test_reopen_does_not_change_review_or_duration(self):
        with self.db() as db:
            first=q.review(db,'a',now=100)
            fp=q.fingerprint(db,'a','old')
            with patch.dict(os.environ,{q.ENV:'86400'}):
                self.assertEqual(q.review(db,'a',now=500),first)
            self.assertEqual(fp,q.fingerprint(db,'a','old'))
            with self.assertRaises(ValueError): q.review(db,'a',now=600)
            with self.assertRaises(ValueError): q.transition(db,'a','approve',now=601)

    def test_nonce_binding_and_tamper(self):
        with self.db() as db:
            self.assertEqual(q.fingerprint(db,'a','old'),'old')
            q.review(db,'a',now=100)
            self.assertNotEqual(q.fingerprint(db,'a','old'),'old')
            for field,value in [('container','other'),('host','other'),('action','stop'),('expires',700)]:
                db.execute('SAVEPOINT test')
                db.execute(f'UPDATE actions SET {field}=? WHERE id=?',(value,'a'))
                with self.assertRaises(ValueError): q.fingerprint(db,'a','old')
                with self.assertRaises(ValueError): q.transition(db,'a','approve',now=200)
                db.execute('ROLLBACK TO test');db.execute('RELEASE test')
            q.transition(db,'a','approve',now=200)
            db.execute("UPDATE actions SET state='executing' WHERE id='a'")
            q.verify_execution(db,'a','host','shell','script')
            db.execute("UPDATE actions SET container='other' WHERE id='a'")
            with self.assertRaises(ValueError): q.verify_execution(db,'a','host','shell','other')

    def test_reject_and_double_decision(self):
        with self.db() as db:
            q.review(db,'a',now=100)
            q.transition(db,'a','reject',now=200)
            self.assertEqual(q.action(db,'a')[4],'rejected')
            with self.assertRaises(ValueError): q.transition(db,'a','approve',now=201)

    def test_concurrent_human_decisions_only_one_wins(self):
        with self.db() as db: q.review(db,'a',now=100)
        barrier=threading.Barrier(2)
        def decide(decision):
            barrier.wait()
            try:
                with self.db() as db:
                    db.execute('BEGIN IMMEDIATE')
                    q.transition(db,'a',decision,now=200)
                return decision
            except ValueError: return 'denied'
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(decide,('approve','reject')))
        self.assertEqual(result.count('denied'),1)

    def test_invalid_configuration(self):
        for value in ('0','-1','1.5','garbage',str(2**53)):
            with patch.dict(os.environ,{q.ENV:value}):
                with self.assertRaises(ValueError): q.duration()
