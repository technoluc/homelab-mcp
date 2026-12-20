"""Approved binary transfers. No file bytes or signed upstream URLs in action records."""
import hashlib, http.client, ipaddress, json, os, re, secrets, shlex, socket, ssl, sqlite3, subprocess, time
from pathlib import Path
from urllib.parse import urlsplit
from typing import TypedDict, NotRequired
import core
import export_store
import upload_store
class ChatFile(TypedDict):
    download_url: str
    file_id: str
    file_name: NotRequired[str]
    mime_type: NotRequired[str]

def filename(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._()-]{0,179}',value) or value in ('.','..'):
        raise ValueError('Use a simple filename without directory components')
    return value

# Opt-in administrator rule for public Azure Blob endpoints. Match exactly one
# storage-account label, not arbitrary suffixes, subdomains or other Azure services.
AZURE_BLOB_RULE = '*.blob.core.windows.net'
AZURE_BLOB_HOST = re.compile(r'[a-z0-9]{3,24}\.blob\.core\.windows\.net\Z')
DNS_HOST = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z')

def attachment_url(url):
    # Reject ambiguous URLs before parsing; never expose a signed URL in errors.
    if not isinstance(url,str) or any(ord(c)<=32 or ord(c)==127 for c in url):
        raise ValueError('Invalid attachment URL')
    try:
        u=urlsplit(url)
        if (u.scheme!='https' or u.username is not None or u.password is not None
            or u.fragment or u.port not in (None,443) or not u.hostname
            or len(u.hostname)>253 or not DNS_HOST.fullmatch(u.hostname)):
            raise ValueError()
    except ValueError:
        raise ValueError('Invalid attachment URL; HTTPS DNS hostname required') from None
    return u

def ingress_host_allowed(host):
    allowed={s.strip().lower() for s in os.getenv('FILE_INGRESS_HOSTS','').split(',') if s.strip()}
    return host in allowed or (AZURE_BLOB_RULE in allowed and AZURE_BLOB_HOST.fullmatch(host) is not None)

def ingress_probe(url):
    u=attachment_url(url)
    return {'hostname':u.hostname,'configured':ingress_host_allowed(u.hostname),'fetched':False}

def validated_url(url):
    u=attachment_url(url)
    if not ingress_host_allowed(u.hostname):
        raise ValueError('File ingress hostname not configured: '+u.hostname+'; use an approved attachment host')
    try:
        addresses={a[4][0] for a in socket.getaddrinfo(u.hostname,443,type=socket.SOCK_STREAM)}
        parsed=[ipaddress.ip_address(a) for a in addresses]
    except (OSError,ValueError):
        raise ValueError('File ingress DNS resolution failed') from None
    if not parsed or any(not a.is_global or a.is_multicast or a.is_reserved for a in parsed):
        raise ValueError('Non-public file ingress address')
    return u, sorted(addresses)[0]

class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip):
        super().__init__(host,timeout=20,context=ssl.create_default_context())
        self.ip=ip
    def connect(self):
        raw=socket.create_connection((self.ip,443),self.timeout)
        try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except Exception:
            raw.close()
            raise

def staging():
    p=core.DATA/'file-staging'
    p.mkdir(mode=0o700,parents=True,exist_ok=True)
    return p

def cleanup():
    now=time.time()
    with core.transaction() as db:
        exports={}
        for token,state,raw in db.execute("SELECT id,state,result FROM actions WHERE action='file_download'"):
            try: value=json.loads(raw) if raw else {}
            except ValueError: value={}
            exports[token]=(state,value if isinstance(value,dict) else {})
    export_store.cleanup(core.DATA,exports,now)
    def state_for(token):
        with core.transaction() as db:
            row=db.execute("SELECT state FROM actions WHERE id=?",(token,)).fetchone()
        return row[0] if row else None
    upload_store.prune(staging(),state_for,now)

def prepare_upload(host,file,destination_name=None,destination_path=None,workflow_id=None,step_key=None,expected_sha256=None):
    import workflow_ops
    bound=workflow_ops.binding_pair(workflow_id,step_key)
    if not bound and expected_sha256 is not None:
        raise ValueError('Expected SHA256 is reserved for workflow uploads')
    if bound and destination_path is None:
        raise ValueError('Workflow upload requires explicit destination_path')
    if bound:
        _,path=upload_target(host,file,destination_name,destination_path)
        scope=workflow_ops.upload_scope(path,expected_sha256)
        with upload_store.workflow_ingress(staging(),workflow_id,step_key):
            workflow_ops.adapter_preflight(workflow_id,step_key,host,'file:upload',scope,{})
            return _prepare_upload(host,file,destination_name,destination_path,workflow_id,step_key,expected_sha256)
    return _prepare_upload(host,file,destination_name,destination_path)

def upload_target(host,file,destination_name=None,destination_path=None):
    core.ssh_target(host)
    if destination_path is not None:
        if destination_name is not None:
            raise ValueError('Specify destination_path or destination_name, not both')
        path=remote_path(destination_path)
        return filename(path.rsplit('/',1)[-1]),path
    if host in core.NAS_HOSTS:
        raise ValueError('QNAP upload requires an explicit destination_path including filename')
    return filename(destination_name or file.get('file_name') or 'upload.bin'),None

def _prepare_upload(host,file,destination_name=None,destination_path=None,workflow_id=None,step_key=None,expected_sha256=None):
    import workflow_ops
    name,path=upload_target(host,file,destination_name,destination_path)
    if workflow_ops.binding_pair(workflow_id,step_key):
        if path is None:
            raise ValueError('Workflow upload requires explicit destination_path')
        scope=workflow_ops.upload_scope(path,expected_sha256)
        workflow_ops.adapter_preflight(workflow_id,step_key,host,'file:upload',scope,{})
    elif expected_sha256 is not None:
        raise ValueError('Expected SHA256 is reserved for workflow uploads')
    u,ip=validated_url(file['download_url'])
    cleanup()
    token=secrets.token_urlsafe(24)
    upload_policy=upload_store.policy()
    conn=PinnedHTTPS(u.hostname,ip)
    try:
        # No redirects, proxies or signed URLs in logs/errors.
        conn.request('GET',(u.path or '/')+('?' + u.query if u.query else ''),headers={'Accept-Encoding':'identity'})
        response=conn.getresponse()
        if response.status!=200: raise ValueError('File download failed; request a fresh attachment')
        with upload_store.stage(staging(),token,response,upload_policy) as proof:
            payload={'name':name,**proof,'upload_policy':upload_policy}
            if path is not None: payload['path']=path
            if workflow_id is not None and payload['sha256']!=expected_sha256:
                raise ValueError('Attachment SHA256 differs from immutable workflow scope')
            with core.transaction() as db:
                if workflow_id is not None:
                    db.execute('BEGIN IMMEDIATE')
                    workflow_ops.bind_adapter(db,workflow_id,step_key,host,'file:upload',scope,{},token)
                db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,host,json.dumps(payload),'file_upload',int(time.time())+600,'pending',''))
    except workflow_ops.ExistingAction:
        raise
    except Exception:
        if workflow_id is not None:
            raise ValueError('Workflow attachment not staged or scope changed; inspect existing workflow before retry') from None
        raise ValueError('Could not stage attachment; check available storage, configured upload policy and attachment validity') from None
    finally: conn.close()
    return approval(token,host,payload)

def prepare_staged_upload(host,name,path,source):
    """Stage bytes from an owner-authenticated web upload slot; same action as a native upload."""
    core.ssh_target(host)
    filename(name)
    if path is not None and remote_path(path)!=path:
        raise ValueError('Invalid destination path')
    cleanup()
    token=secrets.token_urlsafe(24)
    upload_policy=upload_store.policy()
    try:
        with upload_store.stage(staging(),token,source,upload_policy) as proof:
            payload={'name':name,**proof,'upload_policy':upload_policy,'source':'owner_web_upload'}
            if path is not None: payload['path']=path
            with core.transaction() as db:
                db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,host,json.dumps(payload),'file_upload',int(time.time())+600,'pending',''))
    except Exception:
        raise ValueError('Could not stage upload; check available storage, configured upload policy and file size') from None
    return approval(token,host,payload)

def prepare_shell_attachment(host,file,elevate=False,timeout=120,workflow_id=None,step_key=None,expected_sha256=None):
    """Use native attachment ingress for exact UTF-8 bytes; no remote file or execution."""
    from contextlib import nullcontext
    import shell_transport
    import workflow_ops
    core.ssh_target(host)
    if type(elevate) is not bool or host in core.NAS_HOSTS and elevate:
        raise ValueError("Invalid shell execution identity")
    timeout=shell_transport.request_timeout(timeout)
    bound=workflow_ops.binding_pair(workflow_id,step_key)
    if bound or expected_sha256 is not None:
        workflow_ops.shell_scope(expected_sha256,str(timeout))
    root=staging()
    lock=upload_store.workflow_ingress(root,workflow_id,step_key) if bound else nullcontext()
    with lock:
        if bound: workflow_ops.shell_attachment_preflight(workflow_id,step_key,host,elevate,expected_sha256,timeout)
        u,ip=validated_url(file['download_url'])
        cleanup()
        token=secrets.token_urlsafe(24)
        conn=PinnedHTTPS(u.hostname,ip)
        try:
            conn.request('GET',(u.path or '/')+('?' + u.query if u.query else ''),headers={'Accept-Encoding':'identity'})
            response=conn.getresponse()
            if response.status!=200: raise ValueError('Attachment download failed')
            with upload_store.stage(root,token,response,upload_store.policy()) as proof:
                if expected_sha256 is not None and proof['sha256']!=expected_sha256:
                    raise ValueError('Attachment SHA256 mismatch')
                # Preserve exact UTF-8 bytes (including newlines), not a text-mode read.
                path=root/token
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(fd,'rb') as f: raw=f.read()
                if len(raw)!=proof['size'] or hashlib.sha256(raw).hexdigest()!=proof['sha256']:
                    raise ValueError('Attachment staging identity changed')
                script=raw.decode('utf-8')
                shell_transport.describe(script)
                path.unlink()
                return core.prepare_shell(host,script,elevate,timeout,workflow_id,step_key)
        except workflow_ops.ExistingAction:
            raise
        except Exception:
            raise ValueError('Could not prepare exact UTF-8 script attachment; check digest, script, owner policy and workflow status') from None
        finally: conn.close()


def approval(token,host,p):
    path=p.get('path') or ('~/homelab-transfers/'+p['name'])
    timeout=upload_store.validate_policy(p['upload_policy'])['execution_timeout'] if 'upload_policy' in p else 300
    return {'id':token,'host':host,'action':'file_upload','timeout':timeout,'elevated':False,
            'script':f"Upload binary file to {path} (create only)\nBytes: {p['size']}\nSHA256: {p['sha256']}",
            'impact':'Creates exactly one file at the approved path; explicit parent must already exist. Existing files are never overwritten.'}

REMOTE_RECEIVE = r"""
import hashlib, os, pathlib, secrets, sys
name,size,want=sys.argv[1],int(sys.argv[2]),sys.argv[3]
if len(sys.argv)>4:
    dest=pathlib.Path(sys.argv[4]).expanduser()
    if dest.name!=name: raise SystemExit('Destination name mismatch')
    base=dest.parent
else:
    base=pathlib.Path.home()/'homelab-transfers'
    base.mkdir(mode=0o700,exist_ok=True)
    if base.is_symlink(): raise SystemExit('Unsafe inbox')
    dest=base/name
# QNAP share aliases may be symlinks; resolve the existing parent
# and pin the directory FD for create, publish and cleanup.
base=base.resolve(strict=True)
dirfd=os.open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
tmp=None
try:
    try: os.stat(name,dir_fd=dirfd,follow_symlinks=False)
    except FileNotFoundError: pass
    else: raise SystemExit('Destination already exists')
    candidate='.homelab-transfer-'+secrets.token_hex(16)
    fd=os.open(candidate,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=dirfd)
    tmp=candidate
    h=hashlib.sha256();count=0
    with os.fdopen(fd,'wb') as f:
        while chunk:=sys.stdin.buffer.read(1024*1024):
            count+=len(chunk)
            if count>size: raise SystemExit('Size mismatch')
            h.update(chunk);f.write(chunk)
        f.flush();os.fsync(f.fileno())
    if count!=size or h.hexdigest()!=want: raise SystemExit('Integrity mismatch')
    os.link(tmp,name,src_dir_fd=dirfd,dst_dir_fd=dirfd,follow_symlinks=False)
    print('UPLOAD_OK:',dest,'bytes=',count,'sha256=',want)
finally:
    try:
        if tmp is not None: os.unlink(tmp,dir_fd=dirfd)
    finally: os.close(dirfd)
"""

def execute_upload(token,host,payload):
    p=staging()/token
    name=filename(payload['name'])
    timeout=upload_store.validate_policy(payload['upload_policy'])['execution_timeout'] if 'upload_policy' in payload else 300
    path=payload.get('path')
    if path is not None:
        path=remote_path(path)
        if path.rsplit('/',1)[-1]!=name: raise ValueError('Destination name mismatch')
    elif host in core.NAS_HOSTS: raise ValueError('QNAP requires approved destination path')
    try:
        with p.open('rb') as f:
            if os.fstat(f.fileno()).st_size!=payload['size'] or hashlib.file_digest(f,'sha256').hexdigest()!=payload['sha256']:
                raise ValueError('Staged file changed')
            f.seek(0)
            remote=['python3','-c',REMOTE_RECEIVE,name,str(payload['size']),payload['sha256']]
            if path is not None: remote.append(path)
            args=core.ssh_command(host,remote)
            core.job_update(token,'running',details={'bytes':payload['size'],'filename':name})
            r=subprocess.run(args,stdin=f,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
        return {'exit_code':r.returncode,'output':core.redact(r.stdout[:8192].decode('utf-8','replace')),'truncated':len(r.stdout)>8192}
    finally: p.unlink(missing_ok=True)

MAX_EXPORT = 16 * 1024 * 1024
def remote_path(value):
    if not isinstance(value,str) or len(value)>1024 or not value.startswith(('/','~/')) or any(ord(c)<32 for c in value) or '..' in value.split('/'):
        raise ValueError('Use an explicit absolute or ~/ file path, without traversal')
    filename(value.rsplit('/',1)[-1])
    return value

def prepare_download(host,path,workflow_id=None,step_key=None):
    core.ssh_target(host)
    path=remote_path(path)
    import workflow_ops
    workflow_ops.adapter_preflight(workflow_id,step_key,host,'file:download',path,{})
    cleanup()
    token=secrets.token_urlsafe(24)
    p={'path':path,'name':path.rsplit('/',1)[-1],'export_policy':export_store.policy()}
    with core.transaction() as db:
        if workflow_id is not None:
            db.execute('BEGIN IMMEDIATE')
            workflow_ops.bind_adapter(db,workflow_id,step_key,host,'file:download',path,{},token)
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,host,json.dumps(p),'file_download',int(time.time())+600,'pending',''))
    return download_approval(token,host,p)

def download_approval(token,host,p):
    if 'export_policy' in p:
        scope=export_store.validate_policy(p['export_policy'])
        size_limit=str(scope['max_bytes'])+' bytes' if scope['max_bytes'] else 'available gateway storage (no fixed per-file cap)'
        return {'id':token,'host':host,'action':'file_download','timeout':scope['timeout'],'elevated':False,
                'export_policy':scope,
                'script':f"Export one binary file: {p['path']}\nMaximum: {size_limit}; preserve {scope['min_free_bytes']} bytes free. Native resource retention: {scope['retention_seconds']} seconds after completion. Larger files use verified native parts.",
                'impact':'Copies the exact approved file to temporary private gateway storage. No remote file changes.'}
    return {'id':token,'host':host,'action':'file_download','timeout':120,'elevated':False,
            'script':f"Export one binary file: {p['path']}\nMaximum 16 MiB; resource expires after 15 minutes.",
            'impact':'Copies the exact approved file to temporary private gateway storage. No remote file changes.'}

REMOTE_SEND = r"""
import os,stat,sys
path=os.path.expanduser(sys.argv[1])
limit=int(sys.argv[2])
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as f:
    s=os.fstat(f.fileno())
    if not stat.S_ISREG(s.st_mode) or s.st_size>limit: raise SystemExit('Not a regular file or exceeds limit')
    data=f.read(limit+1)
    if len(data)!=s.st_size or len(data)>limit: raise SystemExit('File changed')
    sys.stdout.buffer.write(data)
"""

def execute_download(token,host,payload):
    path=remote_path(payload['path'])
    if 'export_policy' in payload:
        scope=export_store.validate_policy(payload['export_policy'])
        progress_available=True
        def progress(phase,received,total):
            nonlocal progress_available
            if not progress_available: return
            try:
                core.job_update(token,'running',details={'native_export_progress':{
                    'phase':phase,'received_bytes':received,'total_bytes':total}})
            except (OSError,sqlite3.Error):
                # Optional observation failure is not a transfer failure. Stop
                # reporting rather than repeatedly contending for the ledger.
                progress_available=False
        try:
            proof=export_store.capture(core.DATA,token,lambda limit:core.ssh_command(host,['python3','-c',export_store.REMOTE_SEND,path,str(limit)]),scope,on_progress=progress)
        except (TimeoutError,subprocess.TimeoutExpired):
            return {'exit_code':124,'output':'Native export timed out; no resource published.','outcome':'export_incomplete'}
        except (ValueError,OSError) as exc:
            detail=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
            return {'exit_code':1,'output':'Native export incomplete; no resource published. '+detail,'outcome':'export_incomplete'}
        return {'exit_code':0,'output':'DOWNLOAD_READY: '+payload['name'],'name':payload['name'],**proof}
    # Legacy pending approvals retain their originally reviewed 16 MiB scope.
    p=staging()/token
    args=core.ssh_command(host,['python3','-c',REMOTE_SEND,path,str(MAX_EXPORT)])
    try:
        # Fixed remote reader refuses oversized/nonregular files before output.
        r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
        if r.returncode or len(r.stdout)>MAX_EXPORT:
            return {'exit_code':1,'output':'Export refused or exceeds 16 MiB; use Tailscale download page'}
        with p.open('xb') as f:
            os.chmod(p,0o600);f.write(r.stdout)
        return {'exit_code':0,'output':'DOWNLOAD_READY: '+payload['name'],'name':payload['name'],'size':len(r.stdout),'sha256':hashlib.sha256(r.stdout).hexdigest(),'resource_expires':int(time.time())+900}
    except Exception:
        p.unlink(missing_ok=True)
        raise

def export_info(token):
    if not re.fullmatch(r'[A-Za-z0-9_-]{32}',token): raise ValueError('Invalid export ID')
    a=core.job_status(token)
    if a['action']!='file_download' or a['state']!='succeeded' or not a['result'] or a['result'].get('resource_expires',0)<=time.time():
        raise ValueError('Export not approved, not ready or expired')
    return a['result']

def export_bytes(token):
    info=export_info(token)
    if info.get('export_schema')==1: return export_store.whole(core.DATA,token,info)
    p=staging()/token
    with p.open('rb') as f: data=f.read(MAX_EXPORT+1)
    if len(data)!=info['size'] or hashlib.sha256(data).hexdigest()!=info['sha256']:
        raise ValueError('Export integrity check failed')
    return data

def export_part(token,offset):
    info=export_info(token)
    raw,part=export_store.part(core.DATA,token,info,offset)
    return info,raw,part

def prepare_page(host,config,workflow_id=None,step_key=None):
    if host in core.NAS_HOSTS: raise ValueError('QNAP has no configured Tailscale page endpoint; use direct file_upload or file_download')
    if not core.managed_host(host): raise ValueError('Unknown host')
    import workflow_ops
    operation='file:'+config['mode']+'-page'
    # Validate exact scope even without an optional workflow binding.
    workflow_ops.page_scope(host,config,operation)
    bound=workflow_ops.binding_pair(workflow_id,step_key)
    if bound:
        scope=workflow_ops.page_scope(host,config,operation)
        workflow_ops.adapter_preflight(workflow_id,step_key,host,operation,scope,{})
    token=secrets.token_urlsafe(24)
    with core.transaction() as db:
        if bound:
            db.execute('BEGIN IMMEDIATE')
            workflow_ops.bind_adapter(db,workflow_id,step_key,host,operation,scope,{},token)
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,host,json.dumps(config),'file_page',int(time.time())+600,'pending',''))
    return page_approval(token,host,config)

def page_approval(token,host,config):
    target='~/homelab-transfers/'+config['name'] if config['mode']=='upload' else '\n'.join(config['paths'])
    completion=(' · closes after all entries server-served; client receipt unverified' if config.get('close_after_downloads') is True else ' · repeat downloads until TTL') if config['mode']=='download' else ''
    return {'id':token,'host':host,'action':'file_page','title':'Bestanden '+('uploaden' if config['mode']=='upload' else 'downloaden'),
            'script':target+'\nTailscale only · '+str(config['minutes'])+' minutes · '+('create only, no overwrite' if config['mode']=='upload' else 'read-only explicit files')+completion,
            'timeout':config['minutes']*60+60,'elevated':False,
            'impact':'Private temporary HTTP server on the target Tailscale IPv4 address; conflicting jobs wait until closed. Approved direct read-only exports can overlap a download session.'}

def transfer_evidence(result, config):
    """Extract completed server-write evidence, not proof of client receipt."""
    if config.get("mode") != "download" or result.get("truncated") is not False:
        return None
    if type(result.get("exit_code")) is not int or result["exit_code"] not in (0,1):
        return None
    output = result.get("output")
    if not isinstance(output,str):
        return None
    lines = output.splitlines()
    frames = [i for i,line in enumerate(lines) if line.startswith("TRANSFER_EVIDENCE: ")]
    closed = [i for i,line in enumerate(lines) if line == "TRANSFER_CLOSED"]
    if len(frames)!=1 or len(closed)!=1 or frames[0]<=closed[0]:
        return None
    try:
        evidence=json.loads(lines[frames[0]].split(" ",1)[1])
        expected=len(config["paths"])
        if (not isinstance(evidence,dict) or evidence.get("schema")!=1
                or type(evidence.get("requested")) is not int or evidence["requested"]!=expected
                or evidence.get("client_receipt")!="unverified"
                or evidence.get("reason") not in ("owner_request","transfer_complete","expired")):
            return None
        if lines[closed[0]+1] != "TRANSFER_CLOSE_REASON: "+evidence["reason"]:
            return None
        rows=evidence["served"]
        if not isinstance(rows,list) or len(rows)>expected:
            return None
        seen=set()
        clean=[]
        for row in rows:
            i,n,digest=row["index"],row["bytes"],row["sha256"]
            if (type(i) is not int or not 0<=i<expected or i in seen
                    or type(n) is not int or n<0 or not isinstance(digest,str)
                    or not re.fullmatch(r"[a-f0-9]{64}",digest)):
                return None
            seen.add(i)
            clean.append({"index":i,"bytes":n,"sha256":digest})
        if evidence["reason"]=="transfer_complete" and len(seen)!=expected:
            return None
        return {"schema":1,"reason":evidence["reason"],"requested":expected,
                "served":clean,"all_server_writes":len(seen)==expected,
                "client_receipt":"unverified"}
    except (ValueError,TypeError,KeyError,IndexError):
        return None


def execute_page(token,host,config):
    if not core.managed_host(host): raise ValueError('Tailscale page host not supported')
    import transfer_session
    private=transfer_session.register(core.transaction,token,host,config)
    source=transfer_session.remote_source()+'\n'+Path(__file__).with_name('transfer_page.py').read_text()
    core.JOB.live_id=token
    result=core.run(host,['python3','-u','-c',source,json.dumps({**config,'_control':private})],timeout=config['minutes']*60+60)
    closure=transfer_session.finish(core.transaction,token,result)
    if closure is not None:
        result['transfer_session']=closure
        if result.get('exit_code')!=0 and closure.get('requested_at') is not None:
            result.setdefault('outcome','transfer_session_closed_before_completion')
    evidence=transfer_evidence(result,config)
    if evidence is not None:
        result['transfer_evidence']=evidence
    return result
