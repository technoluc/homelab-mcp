"""Standalone per-session cooperative stop channel, concatenated with transfer_page."""
import hmac
import json
import os
import re
import secrets
import socket
import stat
import threading
from pathlib import Path

SESSION_ID = re.compile(r'[A-Za-z0-9_-]{32}\Z')
SESSION_SECRET = re.compile(r'[A-Za-z0-9_-]{43}\Z')
SESSION_ROOT = '.homelab-mcp-transfer-control'


def valid_session(action_id, nonce):
    if not isinstance(action_id,str) or not SESSION_ID.fullmatch(action_id) or not isinstance(nonce,str) or not SESSION_SECRET.fullmatch(nonce):
        raise ValueError('Invalid transfer session identity')


def private_directory(fd):
    s=os.fstat(fd)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:
        raise ValueError('Transfer control directory is not private')


def session_directory(action_id, create=False):
    if not isinstance(action_id,str) or not SESSION_ID.fullmatch(action_id): raise ValueError('Invalid action identity')
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    home=os.open(str(Path.home().resolve()),flags)
    try:
        if create:
            try: os.mkdir(SESSION_ROOT,0o700,dir_fd=home)
            except FileExistsError: pass
        base=os.open(SESSION_ROOT,flags,dir_fd=home)
        try:
            private_directory(base)
            if create: os.mkdir(action_id,0o700,dir_fd=base)
            fd=os.open(action_id,flags,dir_fd=base)
            try: private_directory(fd)
            except Exception:
                os.close(fd);raise
            return fd
        finally: os.close(base)
    finally: os.close(home)


def read_record(fd,name):
    try: child=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    except FileNotFoundError: return None
    with os.fdopen(child,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_size>4096:
            raise ValueError('Invalid transfer control record')
        raw=f.read(4097)
        if len(raw)>4096: raise ValueError('Invalid transfer control record')
    value=json.loads(raw)
    if not isinstance(value,dict): raise ValueError('Invalid transfer control record')
    return value


def write_record(fd,name,value):
    raw=json.dumps(value,separators=(',',':')).encode()
    tmp='record-'+secrets.token_hex(16)
    child=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        with os.fdopen(child,'wb') as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,name,src_dir_fd=fd,dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        try: os.unlink(tmp,dir_fd=fd)
        except FileNotFoundError: pass


def matching_record(value,action_id,nonce):
    return (isinstance(value,dict) and value.get('id')==action_id and isinstance(value.get('nonce'),str)
            and hmac.compare_digest(value['nonce'],nonce))


def control_session(action_id,nonce,operation):
    valid_session(action_id,nonce)
    if operation not in ('status','stop'): raise ValueError('Invalid transfer control operation')
    try: fd=session_directory(action_id)
    except FileNotFoundError: return {'id':action_id,'phase':'missing','stop_requested':False}
    try:
        state=read_record(fd,'session.json')
        if not matching_record(state,action_id,nonce) or state.get('phase') not in ('starting','ready','closed'):
            raise ValueError('Transfer session identity not confirmed')
        phase=state['phase']
        requested=matching_record(read_record(fd,'stop.json'),action_id,nonce)
        if operation=='stop' and phase!='closed' and not requested:
            write_record(fd,'stop.json',{'id':action_id,'nonce':nonce})
            requested=True
        return {'id':action_id,'phase':phase,'stop_requested':requested}
    finally: os.close(fd)


class RemoteSession:
    def __init__(self,action_id,nonce):
        valid_session(action_id,nonce)
        self.id,self.nonce=action_id,nonce
        self.fd=session_directory(action_id,create=True)
        self.stop=threading.Event()
        self.finished=threading.Event()
        self.lock=threading.Lock()
        self.connection=None
        try:
            self.phase('starting')
            self.thread=threading.Thread(target=self.watch,daemon=True)
            self.thread.start()
        except Exception:
            os.close(self.fd);raise

    def phase(self,value):
        write_record(self.fd,'session.json',{'id':self.id,'nonce':self.nonce,'phase':value})

    def interrupt(self):
        self.stop.set()
        with self.lock:
            if self.connection is not None:
                try: self.connection.shutdown(socket.SHUT_RDWR)
                except OSError: pass

    def watch(self):
        while not self.finished.wait(0.2):
            try: requested=matching_record(read_record(self.fd,'stop.json'),self.id,self.nonce)
            except (OSError,ValueError,TypeError): requested=False
            if requested:
                self.interrupt()
                return

    def attach(self,connection):
        with self.lock:
            self.connection=connection
            if self.stop.is_set():
                try: connection.shutdown(socket.SHUT_RDWR)
                except OSError: pass

    def detach(self,connection):
        with self.lock:
            if self.connection is connection: self.connection=None

    def close(self):
        # Called only after the actual HTTP server and opened files close.
        self.finished.set();self.thread.join()
        try: self.phase('closed')
        finally: os.close(self.fd)
