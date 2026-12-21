"""Durable, owner-readable sanitized SSH job output; no raw output on disk."""
import codecs
import hashlib
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager, closing
from pathlib import Path

SECRET_ENV = ('SUDO_PASSWORD_PAAS_1','SUDO_PASSWORD_NODE_A','OIDC_CLIENT_SECRET','MCP_JWT_SIGNING_KEY','COOLIFY_API_TOKEN',
              'ARCANE_INVENTORY_API_KEY','CLOUDFLARE_API_TOKEN')
ID = re.compile(r'[A-Za-z0-9_-]{32}\Z')
CHUNK = 65536
TEXT_PAGE = 16384
RESOURCE_PAGE = 262144
DEFAULT_RESERVE = 64 * 1024 * 1024
DEFAULT_RETENTION = 7 * 86400
MARK = re.compile(r'(?i)-----BEGIN |(?<!\w)(?:password|passwd|token|secret|api[_-]?key|authorization)(?!\w)')
BEGIN = re.compile(r'(?i)-----BEGIN ')
END = re.compile(r'(?i)-----END [A-Z0-9 ]{1,80}-----')
LOOK = 96


def known_secrets():
    import core
    return tuple(filter(None,(os.getenv(name) for name in dict.fromkeys(SECRET_ENV+core.secret_env_names()))))


class Redactor:
    """Incremental UTF-8 normalization, exact secrets, assignment lines and PEM.

    Holds only bounded lookahead (plus the longest configured exact secret).
    Redacts all PEM blocks conservatively. Not a classifier for unknown secrets.
    """
    def __init__(self, values=()):
        values=sorted(set(filter(None,values)),key=lambda x:(-len(x),x))
        self.exact=re.compile('|'.join(map(re.escape,values))) if values else None
        self.keep=max(map(len,values),default=1)-1
        self.raw=''
        self.buf=''
        self.prev='\n'
        self.state='normal'
        self.decoder=codecs.getincrementaldecoder('utf-8')('replace')

    def _exact(self,text,final):
        self.raw+=text
        limit=len(self.raw) if final else max(0,len(self.raw)-self.keep)
        pos=0
        parts=[]
        if self.exact:
            for m in self.exact.finditer(self.raw):
                if m.start()>=limit: break
                parts.extend((self.raw[pos:m.start()],'[REDACTED]'))
                pos=m.end()
        end=max(pos,limit)
        parts.append(self.raw[pos:end])
        self.raw=self.raw[end:]
        return ''.join(parts)

    def feed(self,data,final=False):
        self.buf+=self._exact(self.decoder.decode(data,final=final),final)
        parts=[]
        def take(n,emit=True):
            if n:
                value=self.buf[:n]
                self.prev=value[-1]
                if emit: parts.append(value)
                self.buf=self.buf[n:]
        while self.buf:
            if self.state=='normal':
                limit=len(self.buf) if final else max(0,len(self.buf)-LOOK)
                if not limit: break
                m=MARK.search(self.prev+self.buf,1)
                if not m or m.start()-1>=limit:
                    take(limit)
                    continue
                take(m.start()-1)
                n=len(m.group())
                if m.group().lower().startswith('-----begin '):
                    take(n,False)
                    parts.append('[REDACTED PEM BLOCK]')
                    self.state='pem'
                else:
                    take(n)
                    self.state='maybe'
            elif self.state=='maybe':
                # A JSON key's closing quote and whitespace may cross chunks.
                m=re.match(r'''[\s"']+''',self.buf)
                if m: take(len(m.group()))
                if not self.buf: break
                if self.buf[0] in ':=':
                    take(1)
                    parts.append('[REDACTED]')
                    self.state='value_start'
                else:
                    self.state='normal'
            elif self.state=='value_start':
                m=re.match(r'\s+',self.buf)
                if m: take(len(m.group()),False)
                if not self.buf: break
                self.state='value'
            elif self.state in ('value','pem_end'):
                m=re.search(r'[\r\n]',self.buf)
                begin=BEGIN.search(self.buf)
                if begin and (not m or begin.start()<m.start()):
                    take(begin.end(),False)
                    self.state='pem'
                elif m:
                    take(m.start(),False)
                    take(1)
                    self.state='normal'
                else:
                    take(len(self.buf) if final else max(0,len(self.buf)-LOOK),False)
                    break
            elif self.state=='pem':
                m=END.search(self.buf)
                if m:
                    take(m.end(),False)
                    self.state='pem_end'
                else:
                    take(len(self.buf) if final else max(0,len(self.buf)-LOOK),False)
                    break
        return ''.join(parts)


def number_env(name,default):
    raw=os.getenv(name,str(default))
    if not raw.isascii() or not raw.isdecimal(): raise ValueError('Invalid output storage configuration')
    n=int(raw)
    if n>2**63-1: raise ValueError('Invalid output storage configuration')
    return n


def settings():
    return (number_env('HOMELAB_OUTPUT_MIN_FREE_BYTES',DEFAULT_RESERVE),
            number_env('HOMELAB_OUTPUT_MAX_BYTES',0),
            number_env('HOMELAB_OUTPUT_RETENTION_SECONDS',DEFAULT_RETENTION))


def valid_id(value):
    if not isinstance(value,str) or not ID.fullmatch(value): raise ValueError('Invalid output identity')
    return value


def directory(data):
    p=Path(data)/'job-output-v1'
    p.mkdir(mode=0o700,parents=True,exist_ok=True)
    if p.is_symlink() or not p.is_dir() or p.stat().st_mode & 0o077:
        raise ValueError('Output store must be private')
    return p


@contextmanager
def connect(data):
    path=directory(data)/'output.db'
    if path.is_symlink(): raise ValueError('Invalid output database')
    with closing(sqlite3.connect(path,timeout=10)) as db,db:
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('''CREATE TABLE IF NOT EXISTS runs (
            id TEXT PRIMARY KEY, job_id TEXT NOT NULL, started INTEGER NOT NULL,
            finished INTEGER, state TEXT NOT NULL, reason TEXT,
            observed_bytes INTEGER NOT NULL, stored_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL, parts INTEGER NOT NULL)''')
        db.execute('CREATE INDEX IF NOT EXISTS output_job ON runs(job_id,started,id)')
        db.execute('''CREATE TABLE IF NOT EXISTS chunks (
            run_id TEXT NOT NULL REFERENCES runs(id), offset INTEGER NOT NULL,
            size INTEGER NOT NULL, sha256 TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY(run_id,offset))''')
        yield db


def prune(db,retention,now):
    # Delete only finalized expired output, retaining a manifest/tombstone.
    # SQLite reuses freed pages; physical file shrink is an operator task.
    db.execute("DELETE FROM chunks WHERE run_id IN (SELECT id FROM runs WHERE finished IS NOT NULL AND state!='expired' AND finished<=?)",(now-retention,))
    db.execute("UPDATE runs SET state='expired',reason='retention_elapsed' WHERE finished IS NOT NULL AND state!='expired' AND finished<=?",(now-retention,))


def cleanup(data):
    """Apply retention even when no new capture starts; preserve active runs."""
    if not (Path(data)/'job-output-v1'/'output.db').is_file(): return
    with connect(data) as db:
        db.execute('BEGIN IMMEDIATE')
        prune(db,settings()[2],int(time.time()))


def free_bytes(path):
    s=os.statvfs(path)
    return s.f_bavail*s.f_frsize


def boundary(raw,end):
    # All stored chunks are UTF-8; do not split a character at a page edge.
    while 0<end<len(raw) and raw[end]&0xc0==0x80: end-=1
    return end


class Capture:
    def __init__(self,data,job_id,values=None):
        self.data=Path(data)
        self.job_id=valid_id(job_id)
        self.id=secrets.token_urlsafe(24)
        self.redactor=Redactor(known_secrets() if values is None else values)
        self.digest=hashlib.sha256()
        self.observed=0
        self.stored=0
        self.parts=0
        self.pending=bytearray()
        self.reason=None
        self.created=False
        self.finalized=False
        try:
            self.reserve,self.maximum,self.retention=settings()
            with connect(self.data) as db:
                db.execute('BEGIN IMMEDIATE')
                prune(db,self.retention,int(time.time()))
                db.execute('INSERT INTO runs VALUES (?,?,?,NULL,\'running\',NULL,0,0,?,0)',(self.id,self.job_id,int(time.time()),self.digest.hexdigest()))
            self.created=True
        except (OSError,sqlite3.Error,ValueError): self.reason='storage_unavailable'

    def _write(self,raw):
        if self.reason or not raw: return
        try:
            with connect(self.data) as db:
                db.execute('BEGIN IMMEDIATE')
                row=db.execute('SELECT state,stored_bytes,sha256,parts FROM runs WHERE id=? AND job_id=?',(self.id,self.job_id)).fetchone()
                if not row or tuple(row)!=('running',self.stored,self.digest.hexdigest(),self.parts):
                    self.reason='capture_no_longer_current'
                    return
                # Admission is atomic across capture writers. Reserve headroom
                # for SQLite journal/page overhead and the action database.
                if free_bytes(directory(self.data))<self.reserve+2*len(raw):
                    self.reason='free_space_reserve'
                    return
                if self.maximum and db.execute("SELECT COALESCE(SUM(stored_bytes),0) FROM runs WHERE state!='expired'").fetchone()[0]+len(raw)>self.maximum:
                    self.reason='configured_storage_budget'
                    return
                next_hash=self.digest.copy();next_hash.update(raw)
                db.execute('INSERT INTO chunks VALUES (?,?,?,?,?)',(self.id,self.stored,len(raw),hashlib.sha256(raw).hexdigest(),raw))
                db.execute('UPDATE runs SET observed_bytes=?,stored_bytes=?,sha256=?,parts=? WHERE id=? AND state=\'running\'',(self.observed,self.stored+len(raw),next_hash.hexdigest(),self.parts+1,self.id))
            self.digest=next_hash
            self.stored+=len(raw)
            self.parts+=1
        except (OSError,sqlite3.Error,ValueError): self.reason='storage_write_failed'

    def feed(self,raw,final=False):
        self.observed+=len(raw)
        clean=self.redactor.feed(raw,final=final).encode('utf-8')
        if not self.reason:
            self.pending.extend(clean)
            while len(self.pending)>=CHUNK or (final and self.pending):
                end=boundary(self.pending,min(CHUNK,len(self.pending)))
                self._write(bytes(self.pending[:end]))
                del self.pending[:end]
                if self.reason:
                    self.pending.clear()
                    break
        self.finalized=final
        return clean

    def flush(self):
        """Persist only already-sanitized complete UTF-8 bytes, not redactor lookahead."""
        if self.pending and not self.reason:
            self._write(bytes(self.pending))
            self.pending.clear()

    def finish(self,interrupted=None):
        reason=self.reason or interrupted or (None if self.finalized and not self.pending else 'capture_not_finalized')
        state='partial' if self.reason or reason=='capture_not_finalized' else 'interrupted' if interrupted else 'complete'
        observed,stored,sha,parts=self.observed,self.stored,self.digest.hexdigest(),self.parts
        if self.created:
            try:
                with connect(self.data) as db:
                    db.execute('BEGIN IMMEDIATE')
                    row=db.execute('SELECT * FROM runs WHERE id=? AND job_id=?',(self.id,self.job_id)).fetchone()
                    if not row:
                        raise ValueError('Missing capture manifest')
                    if row['state']=='running':
                        if (row['stored_bytes'],row['sha256'],row['parts'])!=(stored,sha,parts):
                            raise ValueError('Capture manifest changed')
                        db.execute('UPDATE runs SET finished=?,state=?,reason=?,observed_bytes=? WHERE id=? AND state=\'running\'',(int(time.time()),state,reason,observed,self.id))
                    else:
                        # Recovery, retention or an earlier finish won the transaction.
                        # Report the durable evidence, not this stale writer's counters.
                        state,reason,observed,stored,sha,parts=(row[k] for k in ('state','reason','observed_bytes','stored_bytes','sha256','parts'))
                self.reason=self.reason or 'capture_closed'
                self.pending.clear()
            except (OSError,sqlite3.Error,ValueError):
                state,reason='partial','manifest_write_failed'
        return {'run_id':self.id if self.created else None,'state':state,'reason':reason,'observed_bytes':observed,
                'stored_bytes':stored,'sha256':sha,'parts':parts,'sanitized':True,
                'format':'utf8_text','streams':'stdout_stderr_merged'}


def recover(data):
    if not (Path(data)/'job-output-v1'/'output.db').is_file(): return
    with connect(data) as db:
        db.execute("UPDATE runs SET state='interrupted',reason='worker_restarted',finished=? WHERE state='running'",(int(time.time()),))


def public(row,terminal=False):
    p=dict(row)
    p['run_id']=p.pop('id')
    p['sanitized']=True
    p['format']='utf8_text'
    p['streams']='stdout_stderr_merged'
    if p['state']=='running' and terminal:
        p.update(state='interrupted',reason='terminal_job_without_final_manifest')
    if p['finished'] is not None and p['finished']<=int(time.time())-settings()[2]:
        p.update(state='expired',reason='retention_elapsed')
    p['available_bytes']=0 if p['state']=='expired' else p['stored_bytes']
    return p


def manifests(data,job_id,terminal=False):
    valid_id(job_id)
    if not (Path(data)/'job-output-v1'/'output.db').is_file(): return []
    with connect(data) as db:
        return [public(r,terminal) for r in db.execute('SELECT * FROM runs WHERE job_id=? ORDER BY started,id',(job_id,))]


def page(data,job_id,run_id,offset=0,*,native=False,terminal=False):
    valid_id(job_id);valid_id(run_id)
    if type(offset) is not int or offset<0 or offset>2**63-1: raise ValueError('Invalid output offset')
    limit=RESOURCE_PAGE if native else TEXT_PAGE
    with connect(data) as db:
        db.execute('BEGIN')
        row=db.execute('SELECT * FROM runs WHERE id=? AND job_id=?',(run_id,job_id)).fetchone()
        if not row: raise ValueError('Unknown output run for job')
        m=public(row,terminal)
        if m['state']=='expired': raise ValueError('Output retention elapsed')
        if native and m['state']=='running': raise ValueError('Native parts require finalized output')
        total=m['available_bytes']
        if offset>total: raise ValueError('Output offset beyond committed bytes')
        raw=bytearray()
        # Indexed predecessor plus consecutive chunks; never scan all history.
        first=db.execute('SELECT MAX(offset) FROM chunks WHERE run_id=? AND offset<=?',(run_id,offset)).fetchone()[0]
        expected=offset
        if offset<total:
            if first is None: raise ValueError('Output integrity gap')
            for r in db.execute('SELECT offset,size,sha256,data FROM chunks WHERE run_id=? AND offset>=? AND offset<? ORDER BY offset',(run_id,first,offset+limit)):
                start,size,sha,chunk=r
                if size!=len(chunk) or start+size>total or hashlib.sha256(chunk).hexdigest()!=sha or not start<=expected<start+size or (start!=first and start!=expected):
                    raise ValueError('Output integrity gap')
                raw.extend(chunk[expected-start:]);expected=start+size
            if expected<min(total,offset+limit): raise ValueError('Output integrity gap')
        if raw and raw[0]&0xc0==0x80: raise ValueError('Offset must be a UTF-8 boundary')
        raw=bytes(raw[:boundary(raw,min(limit,len(raw)))])
        raw.decode('utf-8')
        end=offset+len(raw)
        return m,raw,{'offset':offset,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
                      'next_offset':end if end<total or m['state']=='running' else None,'available_bytes':total}
