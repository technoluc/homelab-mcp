"""Stream an exact approved binary export into private gateway storage."""
import fcntl
import hashlib
import os
import re
import select
import stat
import struct
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

ID = re.compile(r'[A-Za-z0-9_-]{32}\Z')
MAGIC = b'HMF1'
CHUNK = 1024 * 1024
PART_BYTES = 8 * 1024 * 1024
SINGLE_BYTES = 16 * 1024 * 1024
REMOTE_SEND = r'''import hashlib,os,stat,struct,sys
path=os.path.expanduser(sys.argv[1])
limit=int(sys.argv[2])
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as f:
    before=os.fstat(f.fileno())
    if not stat.S_ISREG(before.st_mode) or before.st_size>limit: raise SystemExit('Export refused by storage budget or source type')
    out=sys.stdout.buffer
    out.write(b'HMF1'+struct.pack('!Q',before.st_size))
    digest=hashlib.sha256();remaining=before.st_size
    while remaining:
        chunk=f.read(min(1024*1024,remaining))
        if not chunk: raise SystemExit('Source shortened')
        out.write(chunk);digest.update(chunk);remaining-=len(chunk)
    after=os.fstat(f.fileno());current=os.stat(path,follow_symlinks=False)
    def identity(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if f.read(1) or identity(before)!=identity(after) or identity(before)!=identity(current): raise SystemExit('Source changed')
    out.write(digest.digest());out.flush()
'''


def number(name,default,minimum=0):
    raw=os.getenv(name,str(default))
    if not raw.isascii() or not raw.isdecimal(): raise ValueError('Invalid native export policy')
    n=int(raw)
    if not minimum<=n<=2**53-1: raise ValueError('Invalid native export policy')
    return n


def policy():
    return {'schema':1,'max_bytes':number('HOMELAB_NATIVE_EXPORT_MAX_BYTES',0),
            'min_free_bytes':number('HOMELAB_NATIVE_EXPORT_MIN_FREE_BYTES',64*1024*1024),
            'timeout':number('HOMELAB_NATIVE_EXPORT_TIMEOUT_SECONDS',3600,1),
            'retention_seconds':number('HOMELAB_NATIVE_EXPORT_RETENTION_SECONDS',3600,1)}


def validate_policy(p):
    if not isinstance(p,dict) or set(p)!={'schema','max_bytes','min_free_bytes','timeout','retention_seconds'} or p['schema']!=1:
        raise ValueError('Invalid native export scope')
    for key in ('max_bytes','min_free_bytes','timeout','retention_seconds'):
        if type(p[key]) is not int or not (1 if key in ('timeout','retention_seconds') else 0)<=p[key]<=2**53-1:
            raise ValueError('Invalid native export scope')
    return p


def root(data):
    p=Path(data)/'native-export-v1'
    p.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_mode&0o077 or s.st_uid!=os.geteuid(): raise ValueError('Native export store must be private')
    return p


def directory(data,token):
    if not isinstance(token,str) or not ID.fullmatch(token): raise ValueError('Invalid export identity')
    return root(data)/token


def free(path):
    s=os.statvfs(path)
    return s.f_bavail*s.f_frsize


@contextmanager
def budget(path):
    fd=os.open(path/'budget.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally: os.close(fd)


def clean_directory(p):
    # Only remove files created by this exact export protocol, never recurse.
    if not p.is_dir() or p.is_symlink(): return
    for name in ('data','parts'):
        (p/name).unlink(missing_ok=True)
    try: p.rmdir()
    except OSError: pass


def read_some(fd,n,deadline):
    left=deadline-time.monotonic()
    if left<=0 or not select.select([fd],[],[],left)[0]: raise TimeoutError('Native export deadline reached')
    return os.read(fd,n)


def read_exact(fd,n,deadline):
    data=bytearray()
    while len(data)<n:
        chunk=read_some(fd,n-len(data),deadline)
        if not chunk: raise ValueError('Incomplete native export frame')
        data.extend(chunk)
    return bytes(data)


def capture(data,token,command_for_limit,scope,*,on_progress=None):
    """Report observed received bytes, never export completion or client receipt."""
    validate_policy(scope)
    p=directory(data,token);base=p.parent
    available=max(0,free(base)-scope['min_free_bytes'])
    limit=min(available,scope['max_bytes']) if scope['max_bytes'] else available
    p.mkdir(mode=0o700)  # Existing action ID is never overwritten or removed.
    try:
        deadline=time.monotonic()+scope['timeout']
        with subprocess.Popen(command_for_limit(limit),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0) as proc:
            try:
                fd=proc.stdout.fileno();header=read_exact(fd,12,deadline)
                if header[:4]!=MAGIC: raise ValueError('Invalid native export frame')
                size=struct.unpack('!Q',header[4:])[0]
                if size>limit: raise ValueError('Native export exceeds available approved budget')
                last_progress=time.monotonic()
                if on_progress is not None: on_progress('receiving',0,size)
                full=hashlib.sha256();part=hashlib.sha256();remaining=size;part_remaining=PART_BYTES;count=0
                with os.fdopen(os.open(p/'data',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb',buffering=0) as out, os.fdopen(os.open(p/'parts',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb',buffering=0) as hashes:
                    while remaining:
                        chunk=read_exact(fd,min(CHUNK,remaining,part_remaining),deadline)
                        # Short per-chunk lock; other readers/transfers can proceed.
                        with budget(base):
                            if free(base)<scope['min_free_bytes']+len(chunk)+32: raise OSError('Native export free-space reserve reached')
                            if out.write(chunk)!=len(chunk): raise OSError('Short native export write')
                        full.update(chunk);part.update(chunk);remaining-=len(chunk);part_remaining-=len(chunk)
                        if not part_remaining or not remaining:
                            if hashes.write(part.digest())!=32: raise OSError('Short export manifest write')
                            count+=1;part=hashlib.sha256();part_remaining=PART_BYTES
                        if on_progress is not None and remaining and time.monotonic()-last_progress>=1:
                            on_progress('receiving',size-remaining,size)
                            last_progress=time.monotonic()
                    # Even all bytes received is not yet a verified export.
                    if on_progress is not None: on_progress('verifying',size,size)
                    if read_exact(fd,32,deadline)!=full.digest() or read_some(fd,1,deadline): raise ValueError('Native export integrity mismatch')
                    if proc.wait(timeout=max(0,deadline-time.monotonic())): raise ValueError('Remote source verification failed')
                    os.fsync(out.fileno());os.fsync(hashes.fileno())
                return {'export_schema':1,'size':size,'sha256':full.hexdigest(),'part_bytes':PART_BYTES,'part_count':count,
                        'resource_expires':int(time.time())+scope['retention_seconds']}
            finally:
                if proc.poll() is None: proc.kill();proc.wait()
    except BaseException:
        clean_directory(p)
        raise


def open_regular(path,expected):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    f=os.fdopen(fd,'rb')
    s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_size!=expected:
        f.close();raise ValueError('Native export storage identity mismatch')
    return f


def check_info(info):
    size=info.get('size');count=info.get('part_count');sha=info.get('sha256')
    if info.get('export_schema')!=1 or type(size) is not int or size<0 or type(count) is not int or count!=(size+PART_BYTES-1)//PART_BYTES or info.get('part_bytes')!=PART_BYTES or not isinstance(sha,str) or not re.fullmatch(r'[a-f0-9]{64}',sha):
        raise ValueError('Invalid native export manifest')
    return size,count


def whole(data,token,info):
    size,_=check_info(info)
    if size>SINGLE_BYTES: raise ValueError('Use native export parts for this file')
    with open_regular(directory(data,token)/'data',size) as f: raw=f.read(SINGLE_BYTES+1)
    if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=info['sha256']: raise ValueError('Native export integrity check failed')
    return raw


def part(data,token,info,offset):
    size,count=check_info(info)
    if type(offset) is not int or offset<0 or offset>=size or offset%PART_BYTES: raise ValueError('Invalid native export part offset')
    index=offset//PART_BYTES;p=directory(data,token);length=min(PART_BYTES,size-offset)
    with open_regular(p/'parts',count*32) as f: f.seek(index*32);expected=f.read(32)
    with open_regular(p/'data',size) as f: f.seek(offset);raw=f.read(length)
    if len(raw)!=length or hashlib.sha256(raw).digest()!=expected: raise ValueError('Native export part integrity check failed')
    end=offset+length
    return raw,{'offset':offset,'size':length,'sha256':expected.hex(),'index':index,'count':count,'next_offset':end if end<size else None}


def cleanup(data,rows,now=None):
    path=Path(data)/'native-export-v1'
    if not path.is_dir() or path.is_symlink(): return
    now=time.time() if now is None else now
    for p in root(data).iterdir():
        if not ID.fullmatch(p.name) or p.name not in rows or not p.is_dir() or p.is_symlink(): continue
        state,info=rows[p.name]
        if state in ('pending','queued','executing'): continue
        if (state=='succeeded' and info.get('export_schema')==1 and info.get('resource_expires',0)<=now) or (state in ('failed_or_unknown','rejected','expired') and p.stat().st_mtime<now-1200):
            clean_directory(p)
