from contextlib import contextmanager, closing
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
import transfer_session as t


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.path=Path(self.enterContext(tempfile.TemporaryDirectory()))/'db'
        self.token='a'*32;self.config={'mode':'download','minutes':5,'paths':['/fixture']}
        with self.transaction() as db:
            db.execute('CREATE TABLE actions (id TEXT PRIMARY KEY,host TEXT,container TEXT,action TEXT,state TEXT)')
            db.execute('INSERT INTO actions VALUES (?,?,?,?,?)',(self.token,'fixture',json.dumps(self.config),'file_page','executing'))
        self.private=t.register(self.transaction,self.token,'fixture',self.config)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db,db: yield db

    def test_exact_stop_and_no_replay(self):
        offer,nonce=t.offer(self.transaction,self.token)
        self.assertEqual(offer['expected_state'],'executing')
        self.assertNotIn(self.private['nonce'],json.dumps(offer))
        remote=Mock(return_value={'id':self.token,'phase':'ready','stop_requested':True})
        with self.assertRaises(ValueError): t.confirm(self.transaction,self.token,'x'*43,remote)
        remote.assert_not_called()
        result=t.confirm(self.transaction,self.token,nonce,remote)
        self.assertEqual(result['status'],'stop_requested')
        self.assertNotIn(self.private['nonce'],json.dumps(result))
        remote.assert_called_once_with('fixture',self.token,self.private['nonce'],'stop')
        with self.assertRaises(ValueError): t.confirm(self.transaction,self.token,nonce,remote)

    def test_lost_response_and_orphan_reconciliation(self):
        _,nonce=t.offer(self.transaction,self.token)
        remote=Mock(side_effect=TimeoutError())
        result=t.confirm(self.transaction,self.token,nonce,remote)
        self.assertEqual(result['status'],'stop_unconfirmed')
        self.assertIsNotNone(result['session']['requested_at'])
        with self.transaction() as db: db.execute("UPDATE actions SET state='failed_or_unknown'")
        self.assertTrue(t.offer(self.transaction,self.token)[0]['status']=='ready')
        value=t.query(self.transaction,self.token,Mock(return_value={'id':self.token,'phase':'closed','stop_requested':True}))
        self.assertEqual(value['phase'],'closed');self.assertFalse(value['can_stop'])
        self.assertIsNone(t.offer(self.transaction,self.token)[1])

    def test_scope_and_state_race(self):
        _,nonce=t.offer(self.transaction,self.token);remote=Mock()
        with self.transaction() as db: db.execute("UPDATE actions SET state='succeeded'")
        self.assertEqual(t.confirm(self.transaction,self.token,nonce,remote)['status'],'not_stoppable')
        remote.assert_not_called()
        with self.transaction() as db: db.execute("UPDATE actions SET state='executing'")
        _,nonce=t.offer(self.transaction,self.token)
        with self.transaction() as db: db.execute("UPDATE actions SET container='{}'")
        with self.assertRaises(ValueError): t.confirm(self.transaction,self.token,nonce,remote)
        remote.assert_not_called()

    def test_wrong_remote_result_and_missing_are_not_closed(self):
        _,nonce=t.offer(self.transaction,self.token)
        bad=Mock(return_value={'id':'z'*32,'phase':'closed','stop_requested':True})
        self.assertEqual(t.confirm(self.transaction,self.token,nonce,bad)['status'],'stop_unconfirmed')
        value=t.query(self.transaction,self.token,Mock(return_value={'id':self.token,'phase':'missing','stop_requested':False}))
        self.assertEqual(value['phase'],'missing');self.assertTrue(value['can_stop'])

    def test_finish_marker_and_timeout(self):
        marker='TRANSFER_CONTROL_CLOSED: '+self.token
        self.assertIsNone(t.finish(self.transaction,self.token,{'exit_code':124,'output':marker}))
        self.assertIsNone(t.finish(self.transaction,self.token,{'exit_code':0,'output':'not a marker '+marker}))
        value=t.finish(self.transaction,self.token,{'exit_code':1,'output':marker+'\n'})
        self.assertEqual(value['phase'],'closed');self.assertFalse(value['can_stop'])
        remote=Mock();t.query(self.transaction,self.token,remote);remote.assert_not_called()
