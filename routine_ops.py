"""Owner-configured delegation for typed maintenance; never self-approve a shell."""
import hashlib
import json
import os
import re
import secrets
import time
import uuid
from pathlib import PurePosixPath

ACTION = 'routine_volume_backup'
ENV = 'HOMELAB_ROUTINE_BACKUP_POLICY'
PAIR_ENV = 'HOMELAB_ROUTINE_INDEPENDENT_PAIRS'
KINDS = (ACTION,'routine_backup_verify','routine_restore_test')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*\Z')
TOKEN = re.compile(r'[A-Za-z0-9_-]{32}\Z')
SHA = re.compile(r'[a-f0-9]{64}\Z')
# Fixed recipe. No caller-supplied program, source path or destination filename.
# Only an ordinary local Docker volume is eligible. A live archive is not an
# application-consistent database backup or proof of a successful restore.
BACKUP_PROGRAM = r'''import hashlib, json, os, re, secrets, stat, subprocess, sys
volume, root, action_id = sys.argv[1:]
phase = 'preflight'
rootfd = sourcefd = None
partial = None
owned = None
try:
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', volume) or not re.fullmatch(r'[A-Za-z0-9_-]{32}', action_id):
        raise ValueError('scope')
    info = json.loads(subprocess.check_output(['docker','volume','inspect','--',volume], stderr=subprocess.DEVNULL))
    if len(info) != 1 or info[0]['Name'] != volume or info[0]['Driver'] != 'local' or info[0].get('Options') not in (None, {}):
        raise ValueError('unsupported volume')
    source = info[0]['Mountpoint']
    if not os.path.isabs(source) or not os.path.isabs(root) or os.path.realpath(source) != source or os.path.realpath(root) != root:
        raise ValueError('canonical paths required')
    if os.path.commonpath([source,root]) in (source,root):
        raise ValueError('overlapping paths')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    sourcefd = os.open(source,flags)
    rootfd = os.open(root,flags)
    if os.path.samefile('/proc/self/fd/'+str(sourcefd),'/proc/self/fd/'+str(rootfd)):
        raise ValueError('same directory')
    final = 'volume-'+action_id+'.tar.gz'
    try:
        os.stat(final,dir_fd=rootfd,follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError('archive exists')
    phase = 'archive'
    candidate = '.homelab-'+action_id+'-'+secrets.token_hex(8)+'.partial'
    fd = os.open(candidate,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=rootfd)
    partial = candidate
    with os.fdopen(fd,'w+b') as out:
        created=os.fstat(out.fileno())
        owned=(created.st_dev,created.st_ino)
        subprocess.run(['tar','--numeric-owner','--acls','--xattrs','-czf','-','-C','/proc/self/fd/'+str(sourcefd),'.'], stdout=out, stderr=subprocess.DEVNULL, pass_fds=(sourcefd,), check=True)
        out.flush()
        os.fsync(out.fileno())
        phase = 'verify'
        for cmd in (['gzip','-t'],['tar','-tzf','-']):
            out.seek(0)
            subprocess.run(cmd,stdin=out,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        out.seek(0)
        digest=hashlib.sha256()
        while chunk:=out.read(1024*1024): digest.update(chunk)
        size=out.tell()
        phase = 'publish'
        os.link(partial,final,src_dir_fd=rootfd,dst_dir_fd=rootfd,follow_symlinks=False)
        actual=os.stat(final,dir_fd=rootfd,follow_symlinks=False)
        original=os.fstat(out.fileno())
        if (actual.st_dev,actual.st_ino,actual.st_size)!=(original.st_dev,original.st_ino,size):
            raise ValueError('publication mismatch')
        os.fsync(rootfd)
    print(json.dumps({'archive':os.path.join(root,final),'bytes':size,'sha256':digest.hexdigest(),'verification':'archive_readable_and_hashed','source_consistency':'live_not_quiesced','restore_tested':False}))
except Exception as exc:
    print(json.dumps({'phase':phase,'error':type(exc).__name__,'outcome':'backup_not_confirmed; inspect before retrying'}))
    sys.exit(1)
finally:
    if partial is not None and rootfd is not None:
        try:
            current=os.stat(partial,dir_fd=rootfd,follow_symlinks=False)
            if (current.st_dev,current.st_ino)==owned: os.unlink(partial,dir_fd=rootfd)
        except FileNotFoundError: pass
    for fd in (sourcefd,rootfd):
        if fd is not None: os.close(fd)
'''


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()


def recipe_digest():
    return hashlib.sha256(BACKUP_PROGRAM.encode()).hexdigest()


def rules(hosts, raw=None):
    raw=os.getenv(ENV,'') if raw is None else raw
    parsed=json.loads(raw) if raw else []
    if not isinstance(parsed,list): raise ValueError('Expected owner backup policy list')
    result=[]
    ids=set()
    scopes=set()
    for r in parsed:
        required={'id','host','volumes','root','timeout','queue_seconds'}
        optional={'restore_test_root','restore_min_free_bytes'}
        if not isinstance(r,dict) or set(r) not in (required,required|optional):
            raise ValueError('Invalid owner backup policy fields')
        identifier,host,volumes,root,timeout,queue=(r[k] for k in ('id','host','volumes','root','timeout','queue_seconds'))
        if not isinstance(identifier,str) or not NAME.fullmatch(identifier) or identifier in ids or not isinstance(host,str) or host not in hosts:
            raise ValueError('Invalid policy identity or host')
        if not isinstance(volumes,list) or not volumes or any(not isinstance(v,str) or not NAME.fullmatch(v) for v in volumes) or len(set(volumes))!=len(volumes):
            raise ValueError('Expected exact volume names')
        if not isinstance(root,str) or not root.startswith('/') or root=='/' or str(PurePosixPath(root))!=root or '..' in PurePosixPath(root).parts or any(ord(c)<32 for c in root):
            raise ValueError('Expected existing canonical backup directory')
        if any(type(n) is not int or n<1 for n in (timeout,queue)) or queue+int(time.time())>2**53-1:
            raise ValueError('Invalid owner-configured lifetime')
        if 'restore_test_root' in r:
            scratch=r['restore_test_root'];reserve=r['restore_min_free_bytes']
            if (not isinstance(scratch,str) or not scratch.startswith('/') or scratch=='/' or
                    str(PurePosixPath(scratch))!=scratch or '..' in PurePosixPath(scratch).parts or
                    any(ord(c)<32 for c in scratch) or type(reserve) is not int or not 0<=reserve<=2**63-1):
                raise ValueError('Invalid isolated restore root or owner disk reserve')
            a,b=PurePosixPath(root),PurePosixPath(scratch)
            if a==b or a in b.parents or b in a.parents:
                raise ValueError('Restore root overlaps backup root')
        for v in volumes:
            if (host,v) in scopes: raise ValueError('Ambiguous owner policy')
            scopes.add((host,v))
        ids.add(identifier)
        result.append(dict(r,volumes=sorted(volumes)))
    return result


def scope(host,volume,hosts,raw=None):
    if not isinstance(volume,str) or not NAME.fullmatch(volume): raise ValueError('Invalid volume name')
    for rule in rules(hosts,raw):
        if rule['host']==host and volume in rule['volumes']:
            return {'schema':1,'kind':ACTION,'host':host,'volume':volume,'root':rule['root'],'timeout':rule['timeout'],
                    'queue_seconds':rule['queue_seconds'],'policy_id':rule['id'],'policy_sha256':digest(rule),'recipe_sha256':recipe_digest(),
                    **({k:rule[k] for k in ('restore_test_root','restore_min_free_bytes')} if 'restore_test_root' in rule else {})}
    raise ValueError('No matching owner policy; use the existing human-reviewed route')


def independent_pairs(hosts,raw=None,policy_raw=None):
    """Explicit unordered pairs of independently verified host/volume scopes."""
    raw=os.getenv(PAIR_ENV,'') if raw is None else raw
    parsed=json.loads(raw) if raw else []
    if not isinstance(parsed,list): raise ValueError('Invalid routine independence policy')
    if not parsed: return frozenset()
    allowed={(r['host'],v) for r in rules(hosts,policy_raw) for v in r['volumes']}
    result=set()
    for pair in parsed:
        if not isinstance(pair,list) or len(pair)!=2 or any(
                not isinstance(p,list) or len(p)!=2 or any(not isinstance(x,str) for x in p) or tuple(p) not in allowed for p in pair):
            raise ValueError('Expected two exact owner-authorized volume scopes')
        a,b=map(tuple,pair)
        if a==b: raise ValueError('Same volume scope is not independent')
        result.add(tuple(sorted((a,b))))
    return frozenset(result)


def pair_compatible(left,right,hosts):
    # No overlap for arbitrary shell, global API or other adapters. Explicit
    # pair policy is in addition to the worker's immutable scope revalidation.
    try:
        scopes=[]
        for host,kind,raw in (left,right):
            if kind not in KINDS: return False
            body=json.loads(raw)
            current=scope(host,body['volume'],hosts)
            if body.get('kind')!=kind or body.get('host')!=host or any(body.get(k)!=current[k] for k in ('root','policy_id','policy_sha256','timeout','queue_seconds')):
                return False
            if kind==ACTION and body!=current: return False
            if kind=='routine_restore_test' and (not current.get('restore_test_root') or body.get('restore_test_root')!=current['restore_test_root'] or body.get('restore_min_free_bytes')!=current['restore_min_free_bytes']):
                return False
            scopes.append((host,body['volume']))
        return tuple(sorted(scopes)) in independent_pairs(hosts)
    except (ValueError,TypeError,KeyError,AttributeError):
        return False


def evidence(body):
    return {'mode':'owner_policy','policy_id':body['policy_id'],'policy_sha256':body['policy_sha256'],
            'recipe_sha256':body['recipe_sha256'],'volume':body['volume'],'backup_root':body['root']}


def schema(db):
    db.execute('CREATE TABLE IF NOT EXISTS routine_requests_v1 (request_key TEXT PRIMARY KEY, action_id TEXT UNIQUE NOT NULL, scope_digest TEXT NOT NULL, evidence TEXT NOT NULL)')


def request_backup(host,volume,request_key):
    import core
    import latency_ops
    key=uuid.UUID(request_key)
    if key.version!=4 or str(key)!=request_key: raise ValueError('Expected canonical UUIDv4 request key')
    with core.transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        schema(db)
        old=db.execute('SELECT r.action_id,r.scope_digest,a.host,a.container,a.state,a.action FROM routine_requests_v1 r JOIN actions a ON a.id=r.action_id WHERE r.request_key=?',(request_key,)).fetchone()
        if old:
            token,fp,oldhost,raw,state,kind=old
            body=json.loads(raw)
            if kind!=ACTION or oldhost!=host or body.get('volume')!=volume or digest(body)!=fp:
                raise ValueError('Request key already bound to another immutable scope')
            return {'id':token,'state':state,'authorization':evidence(body),'existing':True}
        body=scope(host,volume,core.managed_hosts())
        token=secrets.token_urlsafe(24)
        expires=int(time.time())+body['queue_seconds']
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,host,json.dumps(body),ACTION,expires,'queued',''))
        db.execute('INSERT INTO routine_requests_v1 VALUES (?,?,?,?)',(request_key,token,digest(body),json.dumps(evidence(body))))
        latency_ops.enqueue(db,token)
    return {'id':token,'state':'queued','authorization':evidence(body),'existing':False,'note':'Authorized by configured owner policy; not yet executed.'}


def authorization(db,token):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='routine_requests_v1'").fetchone(): return None
    row=db.execute('SELECT evidence FROM routine_requests_v1 WHERE action_id=?',(token,)).fetchone()
    return json.loads(row[0]) if row else None


def execute_backup(token,host,raw):
    import core
    try:
        body=json.loads(raw)
        with core.transaction() as db:
            row=db.execute('SELECT scope_digest FROM routine_requests_v1 WHERE action_id=?',(token,)).fetchone()
        if not row or row[0]!=digest(body) or scope(host,body["volume"],core.managed_hosts())!=body:
            raise ValueError('scope changed')
    except (ValueError,TypeError,KeyError):
        return {'exit_code':125,'output':'Owner policy unavailable or changed; no remote command started.','outcome':'policy_not_confirmed_before_execution'}
    result=core.run(host,['python3','-c',BACKUP_PROGRAM,body['volume'],body['root'],token],elevate=True,timeout=body['timeout'])
    if result.get('exit_code')!=0: return result
    try:
        proof=json.loads(result['output'])
        expected=body['root']+'/volume-'+token+'.tar.gz'
        if (result.get('truncated') or proof.get('archive')!=expected or type(proof.get('bytes')) is not int or proof['bytes']<1 or
                not isinstance(proof.get('sha256'),str) or not SHA.fullmatch(proof['sha256']) or proof.get('verification')!='archive_readable_and_hashed' or
                proof.get('source_consistency')!='live_not_quiesced' or proof.get('restore_tested') is not False):
            raise ValueError('invalid proof')
    except (ValueError,TypeError,KeyError,AttributeError):
        return dict(result,exit_code=125,outcome='backup_evidence_unconfirmed')
    return dict(result,verification=proof,outcome='archive_verified_live_not_quiesced')
