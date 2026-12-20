"""Re-verify an exact prior routine backup and optionally test an isolated extraction."""
import hashlib
import json
import re
import secrets
import time
import uuid

import routine_ops as backup

VERIFY = 'routine_backup_verify'
RESTORE = 'routine_restore_test'
KINDS = (VERIFY, RESTORE)
# No model-provided commands, paths or filenames. Extraction supports only
# regular files/directories and no live service or ownership/metadata restore.
PROGRAM = r'''import hashlib, json, os, re, shutil, stat, subprocess, sys, tarfile, tempfile
from pathlib import PurePosixPath
mode, volume, root, source_id, expected_bytes, expected_sha, scratch, min_free = sys.argv[1:]
phase='preflight'
rootfd=scratchfd=None
try:
    if mode not in ('verify','restore_test') or not re.fullmatch(r'[A-Za-z0-9_-]{32}',source_id) or not re.fullmatch(r'[a-f0-9]{64}',expected_sha):
        raise ValueError('scope')
    if not os.path.isabs(root) or os.path.realpath(root)!=root:
        raise ValueError('backup root not canonical')
    rootfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    filename='volume-'+source_id+'.tar.gz'
    fd=os.open(filename,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=rootfd)
    with os.fdopen(fd,'rb') as archive:
        before=os.fstat(archive.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size!=int(expected_bytes):
            raise ValueError('archive identity')
        def hash_file(f):
            f.seek(0)
            digest=hashlib.sha256()
            while chunk:=f.read(1024*1024): digest.update(chunk)
            return digest.hexdigest()
        if hash_file(archive)!=expected_sha:
            raise ValueError('archive digest')
        phase='archive_verify'
        for command in (['gzip','-t'],['tar','-tzf','-']):
            archive.seek(0)
            subprocess.run(command,stdin=archive,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        proof={'source_backup_id':source_id,'archive':os.path.join(root,filename),'bytes':before.st_size,'sha256':expected_sha,
               'archive_verified':True,'filesystem_smoke_test':False,'application_restore_tested':False,'live_restore_performed':False}
        if mode=='restore_test':
            phase='scratch_preflight'
            if not os.path.isabs(scratch) or scratch=='/' or os.path.realpath(scratch)!=scratch or os.path.commonpath([root,scratch]) in (root,scratch):
                raise ValueError('scratch path overlap')
            scratchfd=os.open(scratch,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            meta=os.fstat(scratchfd)
            if not stat.S_ISDIR(meta.st_mode) or meta.st_uid!=os.geteuid() or meta.st_mode&0o022:
                raise ValueError('scratch must be owned and not group/world writable')
            info=json.loads(subprocess.check_output(['docker','volume','inspect','--',volume],stderr=subprocess.DEVNULL))
            if len(info)!=1 or info[0]['Name']!=volume or info[0]['Driver']!='local' or info[0].get('Options') not in (None,{}):
                raise ValueError('volume scope not confirmed')
            source=info[0]['Mountpoint']
            if not os.path.isabs(source) or os.path.realpath(source)!=source or os.path.commonpath([source,scratch]) in (source,scratch):
                raise ValueError('scratch overlaps live volume')
            phase='isolated_extraction'
            files=directories=restored_bytes=0
            # All paths are under a newly created mode-0700 directory. We do
            # not create symlinks, hardlinks, devices, FIFOs or restore modes.
            reserve=int(min_free)
            if reserve<0: raise ValueError('invalid scratch reserve')
            with tempfile.TemporaryDirectory(prefix='homelab-restore-'+source_id+'-',dir='/proc/self/fd/'+str(scratchfd)) as work:
                archive.seek(0)
                with tarfile.open(fileobj=archive,mode='r|gz') as tar:
                    for entry in tar:
                        path=PurePosixPath(entry.name)
                        if path.is_absolute() or '..' in path.parts or '\x00' in entry.name:
                            raise ValueError('archive path outside scratch')
                        target=os.path.join(work,*path.parts)
                        if entry.isdir():
                            os.makedirs(target,mode=0o700,exist_ok=True)
                            directories+=1
                            tar.members.clear()
                            continue
                        if not path.parts or entry.type not in (tarfile.REGTYPE,tarfile.AREGTYPE) or entry.size<0:
                            raise ValueError('unsupported member type for isolated smoke test')
                        os.makedirs(os.path.dirname(target),mode=0o700,exist_ok=True)
                        if shutil.disk_usage(work).free<entry.size+reserve:
                            raise OSError('insufficient scratch space')
                        member=tar.extractfile(entry)
                        if member is None: raise ValueError('missing archive member')
                        digest=hashlib.sha256()
                        count=0
                        with member,os.fdopen(os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as out:
                            while chunk:=member.read(1024*1024):
                                if shutil.disk_usage(work).free<len(chunk)+reserve:
                                    raise OSError('scratch reserve reached')
                                count+=len(chunk);digest.update(chunk);out.write(chunk)
                        with open(target,'rb') as restored:
                            if count!=entry.size or hash_file(restored)!=digest.hexdigest():
                                raise ValueError('extracted member verification failed')
                        files+=1;restored_bytes+=count
                        # Stream metadata as well as payload; links are not extracted.
                        tar.members.clear()
            proof.update(files=files,directories=directories,restored_bytes=restored_bytes,filesystem_smoke_test=True,
                         metadata_restored=False,scratch_cleaned=True)
        phase='final_archive_identity'
        after=os.fstat(archive.fileno())
        current=os.stat(filename,dir_fd=rootfd,follow_symlinks=False)
        def identity(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if identity(before)!=identity(after) or identity(before)!=identity(current) or hash_file(archive)!=expected_sha:
            raise ValueError('archive changed during verification')
    print(json.dumps(proof))
except Exception as exc:
    print(json.dumps({'phase':phase,'error':type(exc).__name__,'outcome':'archive_or_smoke_test_not_confirmed; inspect before retrying'}))
    sys.exit(1)
finally:
    for fd in (rootfd,scratchfd):
        if fd is not None: os.close(fd)
'''


def recipe_digest():
    return hashlib.sha256(PROGRAM.encode()).hexdigest()


def prior(db,source_id):
    if not isinstance(source_id,str) or not backup.TOKEN.fullmatch(source_id): raise ValueError('Invalid source backup ID')
    backup.schema(db)
    row=db.execute('''SELECT a.host,a.container,a.action,a.state,a.result,r.scope_digest
        FROM actions a JOIN routine_requests_v1 r ON a.id=r.action_id WHERE a.id=?''',(source_id,)).fetchone()
    if not row or row[2]!=backup.ACTION or row[3]!='succeeded': raise ValueError('Source is not a successful routine backup')
    body=json.loads(row[1]); result=json.loads(row[4]); proof=result.get('verification') or {}
    if (backup.digest(body)!=row[5] or body.get('host')!=row[0] or body.get('kind')!=backup.ACTION or
            result.get('outcome')!='archive_verified_live_not_quiesced' or proof.get('archive')!=body['root']+'/volume-'+source_id+'.tar.gz' or
            type(proof.get('bytes')) is not int or proof['bytes']<1 or not isinstance(proof.get('sha256'),str) or not backup.SHA.fullmatch(proof['sha256']) or
            proof.get('verification')!='archive_readable_and_hashed'):
        raise ValueError('Source backup evidence not confirmed')
    return body,proof


def scope(db,source_id,kind,hosts):
    if kind not in KINDS: raise ValueError('Invalid archive operation')
    old,proof=prior(db,source_id)
    current=backup.scope(old['host'],old['volume'],hosts)
    if old['root']!=current['root']: raise ValueError('Source backup is outside current policy root')
    scratch=current.get('restore_test_root')
    if kind==RESTORE and not scratch: raise ValueError('No owner-approved isolated restore root')
    return dict(schema=1,kind=kind,host=old['host'],volume=old['volume'],root=old['root'],source_backup_id=source_id,
                expected_bytes=proof['bytes'],expected_sha256=proof['sha256'],restore_test_root=scratch if kind==RESTORE else '',
                restore_min_free_bytes=current['restore_min_free_bytes'] if kind==RESTORE else 0,
                timeout=current['timeout'],queue_seconds=current['queue_seconds'],policy_id=current['policy_id'],
                policy_sha256=current['policy_sha256'],recipe_sha256=recipe_digest())


def evidence(body):
    return {**backup.evidence(body),'source_backup_id':body['source_backup_id'],'operation':body['kind'],
            'restore_test_root':body['restore_test_root'] or None}


def request(source_id,kind,request_key):
    import core
    import latency_ops
    key=uuid.UUID(request_key)
    if key.version!=4 or str(key)!=request_key or kind not in KINDS: raise ValueError('Invalid request identity')
    with core.transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        backup.schema(db)
        old=db.execute('SELECT r.action_id,r.scope_digest,a.container,a.state,a.action FROM routine_requests_v1 r JOIN actions a ON a.id=r.action_id WHERE r.request_key=?',(request_key,)).fetchone()
        if old:
            token,fp,raw,state,stored_kind=old;body=json.loads(raw)
            if stored_kind!=kind or body.get('source_backup_id')!=source_id or backup.digest(body)!=fp:
                raise ValueError('Request key already bound to another immutable scope')
            return {'id':token,'state':state,'authorization':evidence(body),'existing':True}
        body=scope(db,source_id,kind,core.managed_hosts())
        token=secrets.token_urlsafe(24)
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,body['host'],json.dumps(body),kind,int(time.time())+body['queue_seconds'],'queued',''))
        db.execute('INSERT INTO routine_requests_v1 VALUES (?,?,?,?)',(request_key,token,backup.digest(body),json.dumps(evidence(body))))
        latency_ops.enqueue(db,token)
    return {'id':token,'state':'queued','authorization':evidence(body),'existing':False,'note':'Authorized by configured owner policy; not yet executed.'}


def execute(token,host,raw,kind):
    import core
    try:
        body=json.loads(raw)
        with core.transaction() as db:
            row=db.execute('SELECT scope_digest FROM routine_requests_v1 WHERE action_id=?',(token,)).fetchone()
            current=scope(db,body['source_backup_id'],kind,core.managed_hosts())
        if not row or row[0]!=backup.digest(body) or body!=current or host!=body['host']:
            raise ValueError('scope changed')
    except (ValueError,TypeError,KeyError):
        return {'exit_code':125,'output':'Owner policy or source backup evidence unavailable or changed; no remote command started.','outcome':'policy_not_confirmed_before_execution'}
    mode='restore_test' if kind==RESTORE else 'verify'
    result=core.run(host,['python3','-c',PROGRAM,mode,body['volume'],body['root'],body['source_backup_id'],str(body['expected_bytes']),body['expected_sha256'],body['restore_test_root'],str(body['restore_min_free_bytes'])],elevate=True,timeout=body['timeout'])
    if result.get('exit_code')!=0: return result
    try:
        proof=json.loads(result['output'])
        expected=body['root']+'/volume-'+body['source_backup_id']+'.tar.gz'
        if (result.get('truncated') or proof.get('archive')!=expected or proof.get('source_backup_id')!=body['source_backup_id'] or
                proof.get('bytes')!=body['expected_bytes'] or proof.get('sha256')!=body['expected_sha256'] or
                proof.get('archive_verified') is not True or proof.get('filesystem_smoke_test') is not (kind==RESTORE) or
                proof.get('live_restore_performed') is not False or proof.get('application_restore_tested') is not False):
            raise ValueError('invalid proof')
        if kind==RESTORE and (proof.get('metadata_restored') is not False or proof.get('scratch_cleaned') is not True or
                any(type(proof.get(k)) is not int or proof[k]<0 for k in ('files','directories','restored_bytes'))):
            raise ValueError('invalid smoke proof')
    except (ValueError,TypeError,KeyError,AttributeError):
        return dict(result,exit_code=125,outcome='archive_evidence_unconfirmed')
    return dict(result,verification=proof,outcome='isolated_filesystem_smoke_verified' if kind==RESTORE else 'archive_reverified')
