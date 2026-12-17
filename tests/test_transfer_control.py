from contextlib import contextmanager, closing
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import transfer_control as tc


class TransferCancellationTests(unittest.TestCase):
    ID="a"*32
    OTHER="b"*32

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"actions.db"
        with self.transaction() as db:
            db.execute("CREATE TABLE actions (id TEXT PRIMARY KEY, host TEXT, container TEXT, action TEXT, expires INTEGER, state TEXT, result TEXT)")

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path,timeout=10)) as db,db:
            yield db

    def add(self,id=ID,action="file_page",state="queued",expires=None):
        with self.transaction() as db:
            db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                       (id,"host",'{"mode":"download","paths":["~/a"]}',action,
                        expires if expires is not None else int(time.time())+600,state,""))

    def get(self,id=ID):
        with self.transaction() as db:
            return db.execute("SELECT state,result FROM actions WHERE id=?",(id,)).fetchone()

    def test_exact_scope_private_nonce_and_one_use(self):
        self.add()
        review,nonce=tc.offer(self.transaction,self.ID)
        self.assertEqual(review["status"],"ready")
        self.assertNotIn(nonce,str(review))
        self.assertEqual(self.get(),("queued",""))
        with self.transaction() as db:
            self.assertNotIn(nonce,str(db.execute("SELECT * FROM transfer_cancel_tokens").fetchall()))
        with self.assertRaises(ValueError):
            tc.confirm(self.transaction,self.ID,"x"*43)
        self.assertEqual(self.get()[0],"queued")
        result=tc.confirm(self.transaction,self.ID,nonce)
        self.assertEqual(result["status"],"cancelled_before_execution")
        self.assertEqual(self.get()[0],"rejected")
        self.assertEqual(json.loads(self.get()[1])["outcome"],"cancelled_before_execution")
        with self.assertRaises(ValueError):
            tc.confirm(self.transaction,self.ID,nonce)

    def test_no_offer_for_unapproved_active_expired_or_nontransfer(self):
        for state,action,expires in (("pending","file_page",None),("executing","file_page",None),
                                     ("queued","shell",None),("queued","file_download",1)):
            with self.transaction() as db:
                db.execute("DELETE FROM actions")
            self.add(state=state,action=action,expires=expires)
            self.assertEqual(tc.offer(self.transaction,self.ID),({"id":self.ID,"status":"not_queued"},None))

    def test_rotation_and_scope_drift(self):
        self.add()
        self.add(self.OTHER)
        _,old=tc.offer(self.transaction,self.ID)
        _,new=tc.offer(self.transaction,self.ID)
        _,other=tc.offer(self.transaction,self.OTHER)
        for token in (old,other):
            with self.assertRaises(ValueError):
                tc.confirm(self.transaction,self.ID,token)
        with self.transaction() as db:
            db.execute("UPDATE actions SET container='different' WHERE id=?",(self.ID,))
        with self.assertRaises(ValueError):
            tc.confirm(self.transaction,self.ID,new)
        self.assertEqual(self.get()[0],"queued")
        self.assertEqual(self.get(self.OTHER)[0],"queued")

    def test_worker_claim_wins_no_active_cancellation(self):
        self.add()
        _,nonce=tc.offer(self.transaction,self.ID)
        with self.transaction() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE actions SET state='executing' WHERE id=?",(self.ID,))
        r=tc.confirm(self.transaction,self.ID,nonce)
        self.assertEqual(r,{"id":self.ID,"status":"not_queued","state":"executing"})
        self.assertEqual(self.get(),("executing",""))
        with self.assertRaises(ValueError):
            tc.confirm(self.transaction,self.ID,nonce)

    def test_expiry_after_offer_does_not_change_action(self):
        self.add()
        _,nonce=tc.offer(self.transaction,self.ID)
        with patch("transfer_control.time.time",return_value=time.time()+1000):
            self.assertEqual(tc.confirm(self.transaction,self.ID,nonce)["status"],"not_queued")
        self.assertEqual(self.get(),("queued",""))

    def test_real_sqlite_race_claim_or_cancel_never_both(self):
        self.add()
        _,nonce=tc.offer(self.transaction,self.ID)
        barrier=threading.Barrier(2)
        observed=[]
        def claim():
            barrier.wait(timeout=3)
            with self.transaction() as db:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute("SELECT id FROM actions WHERE state='queued' ORDER BY rowid LIMIT 1").fetchone()
                if row:
                    db.execute("UPDATE actions SET state='executing' WHERE id=?",(row[0],))
                observed.append(bool(row))
        thread=threading.Thread(target=claim)
        thread.start()
        barrier.wait(timeout=3)
        r=tc.confirm(self.transaction,self.ID,nonce)
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(observed),1)
        if observed[0]:
            self.assertEqual(r["status"],"not_queued")
            self.assertEqual(self.get()[0],"executing")
        else:
            self.assertEqual(r["status"],"cancelled_before_execution")
            self.assertEqual(self.get()[0],"rejected")


    def test_generic_pending_and_queued_withdrawal(self):
        for state,action,outcome in (("pending","shell","rejected_before_approval"),("queued","restart","cancelled_before_execution"),("queued","coolify_update","cancelled_before_execution")):
            with self.transaction() as db:
                db.execute("DELETE FROM actions")
            self.add(action=action,state=state)
            review,nonce=tc.offer_action(self.transaction,self.ID)
            self.assertEqual(review["expected_state"],state)
            self.assertNotIn(nonce,str(review))
            self.assertEqual(tc.confirm_action(self.transaction,self.ID,nonce)["status"],outcome)
            self.assertEqual(json.loads(self.get()[1])["outcome"],outcome)
            with self.assertRaises(ValueError):
                tc.confirm_action(self.transaction,self.ID,nonce)

    def test_generic_pending_approval_race_does_not_withdraw_queued(self):
        self.add(action="shell",state="pending")
        _,nonce=tc.offer_action(self.transaction,self.ID)
        with self.transaction() as db:
            db.execute("UPDATE actions SET state='queued' WHERE id=?",(self.ID,))
        self.assertEqual(tc.confirm_action(self.transaction,self.ID,nonce)["status"],"not_withdrawable")
        self.assertEqual(self.get()[0],"queued")

    def test_generic_worker_claim_and_scope_drift(self):
        self.add(action="shell")
        _,nonce=tc.offer_action(self.transaction,self.ID)
        with self.transaction() as db:
            db.execute("UPDATE actions SET state='executing' WHERE id=?",(self.ID,))
        self.assertEqual(tc.confirm_action(self.transaction,self.ID,nonce)["status"],"not_withdrawable")
        self.assertEqual(tc.offer_action(self.transaction,self.ID)[0]["status"],"not_withdrawable")
        with self.transaction() as db:
            db.execute("UPDATE actions SET state='queued' WHERE id=?",(self.ID,))
        _,nonce=tc.offer_action(self.transaction,self.ID)
        with self.transaction() as db:
            db.execute("UPDATE actions SET container='other' WHERE id=?",(self.ID,))
        with self.assertRaises(ValueError):
            tc.confirm_action(self.transaction,self.ID,nonce)
        self.assertEqual(self.get()[0],"queued")
