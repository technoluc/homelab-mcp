import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import transfer_session_remote as r


class RemoteSessionTests(unittest.TestCase):
    def setUp(self):
        self.home=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(r.Path,'home',return_value=self.home))
        self.id='a'*32;self.nonce='b'*43

    def start(self,identity=None,nonce=None):
        session=r.RemoteSession(identity or self.id,nonce or self.nonce)
        self.addCleanup(session.close)
        return session

    def test_idle_request_and_exact_identity(self):
        a=self.start();other=self.start('c'*32,'d'*43)
        a.phase('ready');other.phase('ready')
        with self.assertRaises(ValueError): r.control_session(self.id,'z'*43,'stop')
        self.assertEqual(r.control_session('e'*32,self.nonce,'stop')['phase'],'missing')
        self.assertFalse(a.stop.is_set())
        response=r.control_session(self.id,self.nonce,'stop')
        self.assertEqual(response,{'id':self.id,'phase':'ready','stop_requested':True})
        self.assertTrue(a.stop.wait(2));self.assertFalse(other.stop.is_set())
        self.assertTrue(r.control_session(self.id,self.nonce,'stop')['stop_requested'])

    def test_interrupts_blocked_socket_without_touching_other(self):
        a=self.start();a.phase('ready')
        local,peer=socket.socketpair();other1,other2=socket.socketpair()
        for s in (local,peer,other1,other2): self.addCleanup(s.close);s.settimeout(3)
        a.attach(local);result=[]
        thread=threading.Thread(target=lambda:result.append(local.recv(1)));thread.start()
        r.control_session(self.id,self.nonce,'stop')
        thread.join(2)
        self.assertEqual(result,[b'']);self.assertFalse(thread.is_alive())
        other1.sendall(b'x');self.assertEqual(other2.recv(1),b'x')
        a.detach(local)

    def test_closed_tombstone_and_no_replay(self):
        a=r.RemoteSession(self.id,self.nonce);a.phase('ready');a.close()
        result=r.control_session(self.id,self.nonce,'stop')
        self.assertEqual(result,{'id':self.id,'phase':'closed','stop_requested':False})
        with self.assertRaises(FileExistsError): r.RemoteSession(self.id,self.nonce)

    def test_stop_before_socket_attached(self):
        a=self.start()
        r.control_session(self.id,self.nonce,'stop')
        self.assertTrue(a.stop.wait(2))
        local,peer=socket.socketpair()
        self.addCleanup(local.close);self.addCleanup(peer.close);local.settimeout(1)
        a.attach(local);self.assertEqual(local.recv(1),b'');a.detach(local)

    def test_symlink_and_insecure_control_root_refused(self):
        root=self.home/r.SESSION_ROOT
        outside=self.home/'outside';outside.mkdir()
        root.symlink_to(outside,target_is_directory=True)
        with self.assertRaises(OSError): r.RemoteSession(self.id,self.nonce)
        self.assertEqual(list(outside.iterdir()),[])
        root.unlink();root.mkdir(mode=0o755)
        with self.assertRaises(ValueError): r.RemoteSession(self.id,self.nonce)

    def test_invalid_operation_and_path(self):
        with self.assertRaises(ValueError): r.control_session('../escape',self.nonce,'stop')
        with self.assertRaises(ValueError): r.control_session(self.id,self.nonce,'delete')
