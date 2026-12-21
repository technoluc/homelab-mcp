import performance_ops
import latency_ops
import shell_transport
import output_store
import queue_policy
import os, json, re, sqlite3, secrets, time, subprocess, shlex, threading, selectors
JOB = threading.local()
from pathlib import Path
from contextlib import closing, contextmanager, nullcontext, ExitStack

_TX = threading.local()
_WAKE_LOCK = threading.Lock()
_WAKE_EVENTS = {}


def request_worker_wake():
    """Called when a job was enqueued: wake the workers when this transaction commits."""
    stack = getattr(_TX, 'stack', None)
    if stack:
        stack[-1] = True
    else:
        wake_workers()  # outside a transaction: nothing left to commit


def wake_workers():
    with _WAKE_LOCK:
        events = list(_WAKE_EVENTS.values())
    for event in events:
        event.set()


def _worker_event(lane):
    with _WAKE_LOCK:
        return _WAKE_EVENTS.setdefault(lane, threading.Event())


@contextmanager
def transaction():
    # Each transaction has its own connection and commits on its own: a wake-up belongs to
    # the transaction in which the job was enqueued and fires only after that commit.
    stack = _TX.__dict__.setdefault('stack', [])
    stack.append(False)
    committed = False
    try:
        with closing(connect()) as db, db:
            yield db
        committed = True
    finally:
        wake = stack.pop()
    if committed and wake:
        wake_workers()

DATA = Path(os.getenv('DATA_DIR','/data'))
# Owner-declared installation (homelab_config.py, schema v1). Tool arguments can
# only select among these entries. Proxmox nodes are reached as the configured
# SSH user (root by default) with strict known_hosts and the same
# approval rules as every other host.
import homelab_config
CONFIG = homelab_config.CONFIG
HOSTS = {name: spec['ssh'] for name, spec in CONFIG['hosts'].items()}
NAS_HOSTS = {name: spec['ssh'] for name, spec in CONFIG['nas'].items()}
PVE_NODES = tuple((n['name'], n['address'], n['cluster']) for n in CONFIG['proxmox']['nodes'])
PVE_HOSTS = {name: CONFIG['proxmox']['ssh_user']+'@'+address for name,address,_ in PVE_NODES}
PASSWORD_HOSTS = {name for name, spec in CONFIG['hosts'].items() if spec['sudo']=='password'}
# Hosts whose Docker daemon is only reachable through sudo (not the SSH user's group).
DOCKER_SUDO_HOSTS = {name for name, spec in CONFIG['hosts'].items() if spec['docker_requires_sudo']}

# v0.16 Option S1 (owner decision 2026-12-19): one central sudo password, entered once through the owner
# secret page into the app environment. A per-host SUDO_PASSWORD_<ALIAS> still wins. v0.16 host parity: a
# verified onboarded host is a password-sudo host like any configured one (HOMELAB_ONBOARDED_SUDO=off opts
# out); approval follows risk unchanged.
SUDO_DEFAULT_ENV='HOMELAB_SUDO_PASSWORD_DEFAULT'
ONBOARDED_SUDO_ENV='HOMELAB_ONBOARDED_SUDO'

def onboarded_sudo_enabled():
    value=os.getenv(ONBOARDED_SUDO_ENV,'').strip().lower()
    if value in ('','on','password'): return True
    if value in ('off','none'): return False
    raise ValueError('Invalid '+ONBOARDED_SUDO_ENV+' (leave empty, or off to opt out)')

def password_sudo_host(host):
    """Hosts whose sudo needs the stored password: configured password-sudo hosts and verified onboarded
    hosts (unless the owner opted out)."""
    if host in PASSWORD_HOSTS: return True
    try:
        return onboarded_entry(host) is not None and onboarded_sudo_enabled()
    except ValueError:
        return False

_DOCKER_ACCESS={}  # onboarded alias -> (expires, docker through sudo, docker not installed)
_DOCKER_PROBE_LOCKS={}
DOCKER_ACCESS_TTL=300
# Through sh, never as argv 'docker': _run routes argv 'docker' back through docker_needs_sudo (0.16.2 recursion).
DOCKER_PROBE=['sh','-c','command -v docker >/dev/null 2>&1 || exit 127; docker version --format "{{.Server.Version}}"']

def docker_needs_sudo(host):
    """Configured hosts: owner configuration. Verified onboarded hosts: the account's real access, proven by
    asking the daemon itself as the account (one SSH call per host per TTL, cached), not by group membership.
    Daemon reached -> plain docker; Docker not installed or the probe could not run -> plain docker (the call
    reports that itself, never a sudo attempt); installed but not reachable as the account -> sudo."""
    if host in DOCKER_SUDO_HOSTS: return True
    if host in HOSTS or onboarded_entry(host) is None: return False
    lock=_DOCKER_PROBE_LOCKS.setdefault(host,threading.Lock())
    with lock:
        now=time.time()
        cached=_DOCKER_ACCESS.get(host)
        if cached is not None and cached[0]>=now:
            return cached[1]
        try:
            r=_run(host,DOCKER_PROBE,timeout=15)
        except Exception:
            return False  # not cached: no SSH result, so no claim about access
        code=r.get('exit_code')
        needs=not (code==127 or (code==0 and bool(str(r.get('output','')).strip())))
        _DOCKER_ACCESS[host]=(now+DOCKER_ACCESS_TTL,needs,code==127)
        return needs

def docker_absent(host):
    """True only when the access probe proved that a verified onboarded host has no Docker CLI."""
    docker_needs_sudo(host)
    cached=_DOCKER_ACCESS.get(host)
    return bool(cached and cached[2])

def managed_host(host):
    """v0.16 host parity: a configured managed host or a verified onboarded host. Every tool that works on
    a managed host uses this one rule; how a host was added never limits what it can do."""
    return host in HOSTS or onboarded_entry(host) is not None

class ManagedHostSet:
    """Live membership view for callers that take a host collection (widgets): configured or verified onboarded."""
    def __contains__(self,host): return managed_host(host)
    def __iter__(self): return iter(managed_hosts())

MAX_MANAGED_HOSTS=32

def managed_hosts():
    """Alias -> SSH target for configured managed hosts plus verified onboarded hosts (configured wins)."""
    out=dict(HOSTS)
    try:
        import onboarding
        for r in onboarding.registered():
            if r['alias'] not in out and onboarded_entry(r['alias']) is not None:
                out[r['alias']]=r['user']+'@'+r['address']
    except Exception:
        pass
    return out

def onboarded_entry(host):
    """A verified host from the onboarding registry (owner-approved card: guest, address, user and
    pinned host key). Configured names always win; None when onboarding is off."""
    if not isinstance(host,str) or host in HOSTS or host in NAS_HOSTS or host in PVE_HOSTS:
        return None
    try:
        import onboarding
        return onboarding.usable(host)
    except (ImportError, ValueError, sqlite3.Error, OSError):
        return None

def registration_identity(host):
    """Digest of a verified onboarded host's approved identity (guest, user, pinned host key); None otherwise.
    Binds a shell review to exactly that registration, so a renewal never reaches a re-onboarded alias."""
    if onboarded_entry(host) is None:
        return None
    try:
        import onboarding
        r=onboarding.registered(host)
    except (ImportError, ValueError, sqlite3.Error, OSError):
        return None
    if r.get('state')!='verified':
        return None
    import hashlib
    material=[r['alias'],r['user'],r['slot'],r['vmid'],r['node'],r['host_key'],r['created']]
    return hashlib.sha256(json.dumps(material,separators=(',',':'),default=str).encode()).hexdigest()

def ssh_target(host):
    if host in NAS_HOSTS:
        return NAS_HOSTS[host]
    if host in HOSTS:
        return HOSTS[host]
    if host in PVE_HOSTS:
        return PVE_HOSTS[host]
    entry=onboarded_entry(host)
    if entry is not None:
        # Validation and display only: ssh_command connects with the registration's pinned host key.
        return entry['user']+'@'+entry['address']
    raise ValueError('Unknown host')

def known_host(host):
    """Any SSH target this server may address (managed hosts, QNAP, Proxmox nodes, verified onboarded hosts)."""
    return host in HOSTS or host in NAS_HOSTS or host in PVE_HOSTS or onboarded_entry(host) is not None

# Source NAS-owned profiles, not a gateway-maintained PATH. QTS 5.2 starts
# the interactive console menu in /etc/profile when USER=admin; suppress
# only that condition while sourcing, then restore the real account.
# Profile output must not contaminate binary stdout or consume binary stdin.
QNAP_PROFILE = r'''qnap_user=$(id -un) || exit 125
unset USER PS1
. /etc/profile </dev/null >/dev/null || exit 125
USER=$qnap_user; export USER
[ -r "$HOME/.profile" ] || exit 125
. "$HOME/.profile" </dev/null >/dev/null || exit 125
export PATH
exec "$@"'''

def ssh_command(host,args):
    if host in NAS_HOSTS:
        args=['/bin/sh','-c',QNAP_PROFILE,'qnap-profile',*args]
    command=shlex.join(args)
    if host not in HOSTS and host not in NAS_HOSTS and host not in PVE_HOSTS:
        entry=onboarded_entry(host)
        if entry is None:
            raise ValueError('Unknown host')
        import onboarding
        return onboarding.ssh_argv(entry,command)
    return ['ssh','-F','/dev/null','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile=/ssh/known_hosts','-o','IdentitiesOnly=yes','-o','ConnectTimeout=8','-i','/ssh/id_ed25519',ssh_target(host),command]

def shell_for_host(host):
    return 'sh' if host in NAS_HOSTS else 'bash'
ACTIONS = {'start','stop','restart'}
ID = re.compile(r'[a-f0-9]{64}\Z')

def connect():
    DATA.mkdir(parents=True, exist_ok=True)
    db=sqlite3.connect(DATA/'actions.db', timeout=10)
    db.execute('CREATE TABLE IF NOT EXISTS actions (id TEXT PRIMARY KEY, host TEXT, container TEXT, action TEXT, expires INTEGER, state TEXT, result TEXT)')
    return db

class ProjectedLines:
    """Internal fixed-adapter record sink. Never a caller-supplied SSH command.

    Keep parsed records, not the raw stream. The ordinary preview remains
    bounded; a complete projection has its own independent completion proof.
    """
    def __init__(self,decode,max_record_bytes):
        if type(max_record_bytes) is not int or max_record_bytes<1:
            raise ValueError('Invalid projection record bound')
        self.decode=decode
        self.max_record=max_record_bytes
        self.max_bytes=output_store.number_env('HOMELAB_PROJECTION_MAX_BYTES',0)
        self.pending=bytearray()
        self.records=[]
        self.bytes=0
        self.reason=None

    def fail(self,reason):
        if not self.reason: self.reason=reason
        self.records.clear()
        self.pending.clear()

    def feed(self,chunk,final=False):
        if self.reason: return
        self.bytes+=len(chunk)
        if self.max_bytes and self.bytes>self.max_bytes:
            self.fail('configured_projection_budget');return
        try:
            parts=chunk.split(b'\n')
            for i,part in enumerate(parts):
                if len(self.pending)+len(part)>self.max_record:
                    self.fail('projection_record_too_large');return
                self.pending.extend(part)
                if i<len(parts)-1 or final:
                    line=self.pending.decode('utf-8').rstrip('\r')
                    self.pending.clear()
                    if line.strip(): self.records.append(self.decode(line))
        except Exception:
            self.fail('invalid_projected_record')

    def result(self,complete):
        if not complete: self.fail('projection_transport_incomplete')
        return {'projection_complete':self.reason is None,'projection_records':self.records,
                'projection_bytes':self.bytes,'projection_reason':self.reason}


def _run(host, args, *, elevate=False, timeout=30, stream_script=False, projection=None, input_data=None):
    args=list(args)
    if host in NAS_HOSTS:
        if elevate or (args[:2]!=['sh','-c'] and args not in (['hostname'],['id'],['whoami'],['uname','-a'],['uptime'])):
            raise ValueError('QNAP: use NAS diagnostics or approved POSIX sh; no sudo or Docker commands')
        target=NAS_HOSTS[host]
    elif host in HOSTS:
        target=HOSTS[host]
    elif host in PVE_HOSTS:
        if elevate: raise ValueError('Proxmox node: the SSH account is already root; do not request sudo')
        target=PVE_HOSTS[host]
    elif (onboarded:=onboarded_entry(host)) is not None:
        if elevate and not password_sudo_host(host): raise ValueError('Onboarded host: sudo switched off by the owner ('+ONBOARDED_SUDO_ENV+'=off)')
        target=onboarded['user']+'@'+onboarded['address']
    else:
        raise ValueError('Unknown host')
    script_input=None
    if stream_script:
        if len(args)!=3 or args[:2]!=[shell_for_host(host),'-c']:
            raise ValueError('Invalid streamed shell invocation')
        script_input=args[2].encode('utf-8')
        args=shell_transport.stream_command(args[0],args[2],password_sudo=elevate and password_sudo_host(host))
    if input_data is not None:
        # Data for a fixed program on stdin only (never argv, never audited). Not for scripts or the NAS.
        if stream_script or host in NAS_HOSTS or not isinstance(input_data,(bytes,bytearray)):
            raise ValueError('Invalid input data transport')
        if password_sudo_host(host) and (elevate or (args and args[0]=='docker' and docker_needs_sudo(host))):
            # A wrong sudo password would make sudo read the data as further password attempts.
            raise ValueError('Input data needs passwordless sudo on this host')
        script_input=bytes(input_data)
    password=None
    if elevate or (args and args[0]=='docker' and docker_needs_sudo(host)):
        if password_sudo_host(host):
            password=sudo_password(host)
            if not sudo_secret_ok(host):
                return {'exit_code':126,'output':'Valid sudo secret not configured'}
            if not stream_script:
                args=['sudo','-k','-S','-p','','--']+args
        else:
            args=['sudo','-n','--']+args
    cmd=ssh_command(host,args)
    # Keep the compatibility preview; job text also has a durable sanitized stream.
    import threading
    head=bytearray()
    tail=bytearray()
    total=0
    live_id=getattr(JOB,'live_id',None)
    capture=output_store.Capture(DATA,live_id) if live_id else None
    projection_redactor=output_store.Redactor(output_store.known_secrets()) if projection is not None and not capture else None
    read_errors=[]
    redaction_failed=False
    # The provisioning token belongs only to the API adapter, not SSH children.
    child_env = dict(os.environ)
    child_env.pop('COOLIFY_API_TOKEN', None)
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=child_env) as p:
        def drain():
            nonlocal total,redaction_failed
            last=last_logged=0
            def retain(chunk):
                nonlocal total
                total+=len(chunk)
                if projection is not None: projection.feed(chunk)
                remaining=max(0,32768-len(head))
                head.extend(chunk[:remaining])
                tail.extend(chunk[remaining:])
                if len(tail)>32768: del tail[:-32768]
            def sanitize(chunk,final=False):
                nonlocal redaction_failed
                if not capture and projection_redactor is None: return chunk
                if redaction_failed:
                    if capture: capture.observed+=len(chunk)
                    return b''
                try:
                    return capture.feed(chunk,final=final) if capture else projection_redactor.feed(chunk,final=final).encode('utf-8')
                except Exception:
                    # Fail closed: never retain or publish a raw fallback.
                    redaction_failed=True
                    if capture:
                        capture.reason='redaction_failed'
                        capture.pending.clear()
                    if projection is not None: projection.fail('projection_redaction_failed')
                    return b''
            selector=None
            try:
                if capture:
                    selector=selectors.DefaultSelector()
                    selector.register(p.stdout,selectors.EVENT_READ)
                next_flush=time.monotonic()+1
                while True:
                    if selector is None:
                        chunk=p.stdout.read1(8192)
                    elif selector.select(max(0,next_flush-time.monotonic())):
                        chunk=os.read(p.stdout.fileno(),8192)
                    else:
                        chunk=None
                    if chunk==b'': break
                    if chunk is not None: retain(sanitize(chunk))
                    if capture and time.monotonic()>=next_flush:
                        capture.flush()
                        next_flush=time.monotonic()+1
                    if live_id and total!=last_logged and time.monotonic()-last>=2:
                        last=time.monotonic()
                        last_logged=total
                        # A persisted stream has already been sanitized across
                        # boundaries, including long lines and multiline PEM.
                        data=bytes(head)+bytes(tail) if total<=65536 else bytes(tail)
                        if total>65536: data=data.partition(b'\n')[2]
                        complete=data.rpartition(b'\n')[0]
                        try: job_update(live_id,'running',logs=redact(complete.decode('utf-8','replace'))[-16000:])
                        except Exception: pass
            except OSError:
                read_errors.append(True)
            finally:
                if selector is not None: selector.close()
                if capture or projection_redactor is not None: retain(sanitize(b'',final=True))
                if projection is not None: projection.feed(b'',final=True)
        reader=threading.Thread(target=drain,daemon=True)
        reader.start()
        write_failed=[]
        def send_input():
            try:
                if password: p.stdin.write((password+'\n').encode())
                if script_input is not None:
                    view=memoryview(script_input)
                    for start in range(0,len(view),65536):
                        p.stdin.write(view[start:start+65536])
                p.stdin.close()
            except (OSError,ValueError):
                write_failed.append(True)
                try: p.stdin.close()
                except (OSError,ValueError): pass
        writer=None
        if stream_script or input_data is not None:
            # Include blocked transfer time in the execution timeout.
            writer=threading.Thread(target=send_input,daemon=True)
            writer.start()
        else:
            send_input()
        timed_out=False
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out=True
            p.kill()
            p.wait()
        if writer is not None: writer.join()
        reader.join()
        truncated=total>65536
        data=bytes(head)+(b'\n[... output truncated ...]\n' if truncated else b'')+bytes(tail)
        result=data.decode('utf-8','replace')
        result=redact_output(result)
        if timed_out: result+='\nSSH timeout; remote outcome may be unknown'
        delivery_failed=(stream_script or input_data is not None) and write_failed and not timed_out and p.returncode==0
        if delivery_failed: result+='\nScript input delivery unconfirmed; inspect target before retrying'
        if read_errors: result+='\nSSH output read interrupted; stored evidence may be incomplete'
        response={'exit_code':124 if timed_out else 125 if delivery_failed else p.returncode,'output':result,'truncated':truncated}
        if projection is not None:
            response.update(projection.result(response['exit_code']==0 and not read_errors and not redaction_failed))
        if capture:
            reason=('ssh_timeout' if timed_out else 'ssh_disconnect_or_exit_255' if p.returncode==255 else
                    'ssh_output_read_error' if read_errors else 'input_delivery_unconfirmed' if write_failed else None)
            response['output_manifest']=capture.finish(reason)
        return response

def container_id(value):
    if not ID.fullmatch(value): raise ValueError('Use the full 64-character container ID')
    return value

def prepare(host, container, action, workflow_id=None, step_key=None):
    container_id(container)
    if not managed_host(host) or action not in ACTIONS: raise ValueError('Invalid target/action')
    if (workflow_id is None) != (step_key is None):
        raise ValueError('Provide both workflow_id and step_key, or neither')
    if workflow_id is not None:
        import workflow_ops
        with transaction() as db:
            db.execute('BEGIN IMMEDIATE')
            workflow_ops.bind_container(db,workflow_id,step_key,host,container,action,None)
    r=run(host,['docker','inspect','--format','{{.Id}}',container])
    if r['exit_code'] or r['output'].strip()!=container: raise ValueError('Container not verified')
    token=secrets.token_urlsafe(24)
    with transaction() as db:
        if workflow_id is not None:
            db.execute('BEGIN IMMEDIATE')
            workflow_ops.bind_container(db,workflow_id,step_key,host,container,action,token)
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,host,container,action,int(time.time())+600,'pending',''))
    return {'id':token,'host':host,'container':container,'action':action,'expires_in_seconds':600,'approval':'Local operator must approve using approve.py; never ask the model to execute approval.'}

def status(token):
    with transaction() as db: row=db.execute('SELECT host,container,action,expires,state,result FROM actions WHERE id=?',(token,)).fetchone()
    if not row: raise ValueError('Unknown action')
    return dict(zip(('host','container','action','expires','state','result'),row))

def action_view(token):
    """Public action status: the stored row plus the human decision. A shell
    action keeps its reviewed body under 'shell' instead of 'container'."""
    item=status(token)
    with transaction() as db:
        decision=queue_policy.decision_for(db,token)
        progress_table(db); report_table(db)
        item['report']=_report_state(db,token)
    if decision: item['decision']=decision
    if item['action']=='shell':
        raw=item.pop('container')
        try:
            body=json.loads(raw)
            import hashlib
            script=body.get('script','')
            item['shell']={'script':script,'script_sha256':hashlib.sha256(script.encode()).hexdigest(),
                           'elevate':bool(body.get('elevate')),'timeout':body.get('timeout')}
        except (ValueError,TypeError,AttributeError):
            item['shell']={'status':'unreadable'}
        item['container']=None
    return item

def worker_lanes(capacity):
    if type(capacity) is not int or capacity<1:
        raise ValueError("Invalid worker capacity")
    return ("default",)+(("transfer",) if capacity>=2 else ())+tuple("job-"+str(i) for i in range(3,capacity+1))


def configured_worker_count():
    # Keep the existing default for deployments that have not measured capacity.
    # An owner-configured worker count is a real admission budget, not a
    # restriction on the number of pending approvals or queued jobs.
    raw=os.getenv("HOMELAB_JOB_WORKERS","2")
    if not raw.isascii() or not raw.isdecimal():
        raise ValueError("Invalid HOMELAB_JOB_WORKERS")
    count=int(raw)
    if count<1:
        raise ValueError("Invalid HOMELAB_JOB_WORKERS")
    return count


@contextmanager
def execution_lock(lane="default"):
    # Keep legacy lock names for local fallback and rolling-back versions.
    if lane not in ("default","transfer") and not re.fullmatch(r"job-[1-9][0-9]*",lane):
        raise ValueError("Invalid execution lane")
    import fcntl
    DATA.mkdir(parents=True,exist_ok=True)
    name="execution.lock" if lane=="default" else lane+"-execution.lock"
    with open(DATA/name,'a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield

@contextmanager
def execution_gate(exclusive=False):
    """Workers share admission; the legacy direct operator path is exclusive."""
    import fcntl
    DATA.mkdir(parents=True,exist_ok=True)
    with open(DATA/'operator-execution.lock','a') as lock:
        fcntl.flock(lock,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        yield


def _batch_binding(db,token):
    row=db.execute('SELECT action,container FROM actions WHERE id=?',(token,)).fetchone()
    if row and row[0]=='coolify_batch_update':
        from batch_ops import bound_plan
        return bound_plan(db,token,row[1])
    return None

def checked_stream_binding(db,token,host,raw):
    payload=json.loads(raw)
    present=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='shell_stream_bindings_v1'").fetchone()
    saved=db.execute("SELECT fingerprint FROM shell_stream_bindings_v1 WHERE id=?",(token,)).fetchone() if present else None
    if saved is None and 'script_transport' not in payload:
        return None
    fingerprint=shell_transport.fingerprint(host,shell_for_host(host),payload)
    if saved is None or saved[0]!=fingerprint:
        raise ValueError('Streamed shell scope mismatch')
    return fingerprint


def stream_review(host,payload,fingerprint):
    return {**shell_transport.describe(payload['script']),"script_transport":shell_transport.TRANSPORT,
            "shell_fingerprint":fingerprint,"script_interpreter":shell_for_host(host)}


def _approval_fingerprint(db,token):
    plan=_batch_binding(db,token)
    if plan:
        return 'batch_fingerprint',plan.fingerprint
    row=db.execute('SELECT action,container,host FROM actions WHERE id=?',(token,)).fetchone()
    if row and row[0]=='shell':
        fp=checked_stream_binding(db,token,row[2],row[1])
        if fp: return 'shell_fingerprint',fp
    if row and row[0]=='coolify_provision':
        from coolify_provision import checked
        envelope=json.loads(row[1])
        checked(envelope)
        return 'provision_fingerprint',envelope['fingerprint']
    if row and row[0]=='coolify_app_config':
        from coolify_app_config import checked
        envelope=json.loads(row[1])
        checked(envelope)
        return 'config_fingerprint',envelope['fingerprint']
    if row and row[0]=='coolify_app_lifecycle':
        from coolify_app_lifecycle import checked
        envelope=json.loads(row[1])
        checked(envelope)
        return 'config_fingerprint',envelope['fingerprint']
    return None,None

def decide(token, approve):
    if not approve:
        return _local_decide(token,False)
    with execution_gate(exclusive=True), execution_lock():
        return _local_decide(token,True)

def _local_decide(token, approve):
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT host,container,action,expires,state FROM actions WHERE id=?',(token,)).fetchone()
        if not row or row[4]!='pending' or row[3]<time.time(): raise ValueError('Not pending or expired')
        if approve:
            _approval_fingerprint(db,token)
            if db.execute("SELECT 1 FROM actions WHERE state='executing' LIMIT 1").fetchone():
                raise ValueError('Another action is executing')
        queue_policy.transition(db,token,'local' if approve else 'reject',channel='server_cli')
    if not approve: return status(token)
    return execute_claimed(token,row)

@performance_ops.measured('job','execute_claimed')
def execute_claimed(token,row):
    try:
        with transaction() as db:
            queue_policy.verify_execution(db,token,row[0],row[2],row[1])
        job_update(token,'running')
        if row[2] in ('file_upload','file_download','file_page'):
            import file_ops
            operation={'file_upload':file_ops.execute_upload,'file_download':file_ops.execute_download,'file_page':file_ops.execute_page}[row[2]]
            result=operation(token,row[0],json.loads(row[1]))
        elif row[2]=='coolify_batch_update':
            from batch_ops import execute_batch
            result=execute_batch(token,row[1])
        elif row[2]=='coolify_update':
            from coolify_ops import execute_update
            result=execute_update(token,json.loads(row[1]))
        elif row[2]=='coolify_provision':
            from coolify_provision import execute
            result=execute(token,json.loads(row[1]))
        elif row[2]=='coolify_app_config':
            from coolify_app_config import execute
            result=execute(token,json.loads(row[1]))
        elif row[2]=='coolify_app_lifecycle':
            from coolify_app_lifecycle import execute
            result=execute(token,json.loads(row[1]))
        elif row[2]=='test_container':
            from container_tests import execute
            JOB.live_id=token
            result=execute(token,row[0],row[1])
        elif row[2]=='app_routine':
            from app_routines import execute
            JOB.live_id=token
            result=execute(token,row[0],row[1])
        elif row[2]=='container_remove':
            from container_cleanup import execute
            JOB.live_id=token
            result=execute(token,json.loads(row[1]))
        elif row[2]=='proxmox_power':
            from proxmox_power import execute
            result=execute(token,json.loads(row[1]))
        elif row[2]=='provider_secret_delivery':
            from provider_delivery import execute
            result=execute(token,json.loads(row[1]))
        elif row[2]=='qga_service_action':
            from proxmox_guest_action import execute
            result=execute(token,json.loads(row[1]))
        elif row[2] in ('host_onboarding','host_offboarding'):
            from onboarding import execute
            result=execute(token,json.loads(row[1]))
        elif row[2]=='proxmox_vm_create':
            from proxmox_provision import execute
            result=execute(token,json.loads(row[1]))
        elif row[2]=='routine_image_test':
            from routine_test_ops import execute
            JOB.live_id=token
            result=execute(token,row[0],row[1])
        elif row[2]=='routine_volume_backup':
            from routine_ops import execute_backup
            JOB.live_id=token
            result=execute_backup(token,row[0],row[1])
        elif row[2] in ('routine_backup_verify','routine_restore_test'):
            from routine_archive_ops import execute
            JOB.live_id=token
            result=execute(token,row[0],row[1],row[2])
        else:
            JOB.live_id=token
            if row[2]=='shell':
                payload=json.loads(row[1])
                with transaction() as db:
                    fp=checked_stream_binding(db,token,row[0],row[1])
                kwargs={'stream_script':True} if fp else {}
                result=run(row[0],[shell_for_host(row[0]),'-c',payload['script']],elevate=payload['elevate'],timeout=payload['timeout'],**kwargs)
            else:
                result=run(row[0],['docker',row[2],container_id(row[1])])
        state='succeeded' if result['exit_code']==0 else 'failed_or_unknown'
    except Exception as exc:
        result={'exit_code':1,'output':'Execution or verification error: '+type(exc).__name__,'outcome':'unknown; check target before retrying'}
        state='failed_or_unknown'
    finally:
        JOB.live_id=None
    finish_job(token,state,result)
    return status(token)

@performance_ops.measured('ssh','run')
def run(host, args, *, elevate=False, timeout=30, stream_script=False, projection=None, input_data=None, audit_label=None):
    # Record a start before execution; an interrupted operation remains visible.
    event=secrets.token_urlsafe(18)
    actual_elevation=elevate or (args and args[0]=='docker' and docker_needs_sudo(host))
    # Store command digest instead of potentially secret-bearing arguments.
    import hashlib
    digest=hashlib.sha256(json.dumps(args).encode()).hexdigest()
    with transaction() as db:
        db.execute('CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, elevated INTEGER, command_hash TEXT, state TEXT, exit_code INTEGER)')
        db.execute('CREATE TABLE IF NOT EXISTS audit_details (id TEXT PRIMARY KEY, command TEXT NOT NULL)')
        db.execute('INSERT INTO audit VALUES (?,?,?,?,?,?,?)',(event,int(time.time()),host,int(bool(actual_elevation)),digest,'running',None))
        live=getattr(JOB,'live_id',None)
        if audit_label is not None and not (isinstance(audit_label,str) and re.fullmatch(r'[a-z_]{1,32}',audit_label)):
            raise ValueError('Invalid audit label')
        if live:
            preview=command_preview(args,linked=True)
        elif audit_label is not None or input_data is not None:
            # A write outside an approved job (owner secret entry) is never recorded as a read.
            preview=OWNER_ENTRY_PREVIEW+(': '+audit_label if audit_label else '')+']'
        else:
            preview=command_preview(args,linked=False)
        db.execute('INSERT INTO audit_details VALUES (?,?)',(event,preview))
        if live:
            # Link SSH events of an approved job to its action; others are direct fixed reads.
            db.execute('CREATE TABLE IF NOT EXISTS audit_links (id TEXT PRIMARY KEY, action_id TEXT NOT NULL)')
            db.execute('INSERT INTO audit_links VALUES (?,?)',(event,live))
    try:
        kwargs={'stream_script':True} if stream_script else {}
        if projection is not None: kwargs['projection']=projection
        if input_data is not None: kwargs['input_data']=input_data  # audit keeps only the argv digest
        result=_run(host,args,elevate=elevate,timeout=timeout,**kwargs)
    except Exception:
        with transaction() as db: db.execute("UPDATE audit SET state='unknown' WHERE id=?",(event,))
        raise
    with transaction() as db:
        db.execute('UPDATE audit SET state=?,exit_code=? WHERE id=?',('finished' if result['exit_code']!=124 else 'unknown',result['exit_code'],event))
    return result

AUDIT_ORIGINS=('approved_action','action','direct_read_only','legacy_unknown')
OWNER_ENTRY_PREVIEW='[owner-authorised write outside a card'

def audit_recent(limit=30, origin=None, host=None, group_reads=False):
    """Recent SSH events, newest first. group_reads merges consecutive direct
    read-only events with the same command text (e.g. one infra_refresh) into
    one row with count, hosts and time span."""
    if origin is not None and origin not in AUDIT_ORIGINS: raise ValueError('Unknown audit origin')
    if host is not None and not known_host(host): raise ValueError('Unknown host')
    limit=max(1,min(100,limit))
    rows=_audit_rows(2000 if (origin or host or group_reads) else limit)
    if host is not None: rows=[r for r in rows if r['host']==host]
    if origin is not None: rows=[r for r in rows if r['origin']==origin]
    if group_reads:
        grouped=[]
        for r in rows:
            last=grouped[-1] if grouped else None
            if last and r['origin']=='direct_read_only' and last['origin']=='direct_read_only' and last['command']==r['command']:
                last['count']=last.get('count',1)+1
                last['first_timestamp']=r['timestamp']
                if r['host'] not in last['hosts']: last['hosts'].append(r['host'])
                if r['state']!='finished' or r['exit_code'] not in (0,None): last['not_ok']=last.get('not_ok',0)+1
                continue
            if r['origin']=='direct_read_only':
                r={**r,'hosts':[r['host']]}
                if r['state']!='finished' or r['exit_code'] not in (0,None): r['not_ok']=1
            grouped.append(r)
        rows=grouped
        for r in rows:
            # A merged row spans several hosts; a single host field would mislead.
            if len(r.get('hosts',()))>1: r['host']=None
    return rows[:limit]

def _audit_rows(limit):
    with transaction() as db:
        db.execute('CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, elevated INTEGER, command_hash TEXT, state TEXT, exit_code INTEGER)')
        db.execute('CREATE TABLE IF NOT EXISTS audit_details (id TEXT PRIMARY KEY, command TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS audit_links (id TEXT PRIMARY KEY, action_id TEXT NOT NULL)')
        queue_policy.decision_table(db)
        rows=db.execute('SELECT a.*,d.command,l.action_id,x.action,g.decision,g.channel,g.decided_at FROM audit a LEFT JOIN audit_details d ON a.id=d.id '
                        'LEFT JOIN audit_links l ON a.id=l.id LEFT JOIN actions x ON x.id=l.action_id LEFT JOIN decision_log g ON g.id=l.action_id AND g.decision=\'approve\' '
                        'ORDER BY ts DESC,a.rowid DESC LIMIT ?',(max(1,min(2000,limit)),)).fetchall()
    out=[]
    for row in rows:
        item=dict(zip(('id','timestamp','host','elevated','command_sha256','state','exit_code','command'),row[:8]))
        action_id,kind,decision,channel,decided_at=row[8:]
        if action_id:
            item['origin']='approved_action' if decision=='approve' else 'action'
            item['action_id']=action_id;item['action']=kind
            if decision: item['decision']={'decision':decision,'channel':channel,'decided_at':decided_at}
        elif isinstance(item['command'],str) and item['command'].startswith(OWNER_ENTRY_PREVIEW):
            item['origin']='owner_entry'
        else:
            item['origin']='direct_read_only'
            if item['command']=='[custom command omitted; see approved action record]':
                # Recorded before audit origin tracking: no link either way.
                item['origin']='legacy_unknown'
                item['command']='[command omitted; recorded before origin tracking]'
        out.append(item)
    return out

def sudo_secret_name(host):
    return 'SUDO_PASSWORD_'+host.upper().replace('-','_')

def sudo_password(host):
    """The per-host secret, else the central default (S1). Never returned to a tool."""
    return os.getenv(sudo_secret_name(host)) or os.getenv(SUDO_DEFAULT_ENV) or None

def sudo_secret_source(host):
    if not password_sudo_host(host): return 'not_needed'
    if os.getenv(sudo_secret_name(host)): return 'host'
    return 'default' if os.getenv(SUDO_DEFAULT_ENV) else 'missing'

def sudo_secret_ok(host):
    """Password-sudo hosts need their runtime secret; never returns the value."""
    if not password_sudo_host(host): return True
    password=sudo_password(host)
    return bool(password) and len(password.encode())<=4096 and '\n' not in password and '\r' not in password

def prepare_shell(host, script, elevate=False, timeout=120, workflow_id=None, step_key=None, intent=None):
    if not known_host(host): raise ValueError('Unknown host')
    import action_intent
    intent=action_intent.validate(intent)
    if host in PVE_HOSTS and elevate: raise ValueError('Proxmox node: the SSH account is already root; prepare with elevate=false (ssh_exec)')
    if elevate and onboarded_entry(host) is not None and not password_sudo_host(host):
        raise ValueError('Onboarded host: sudo switched off by the owner ('+ONBOARDED_SUDO_ENV+'=off); use ssh_exec')
    if elevate and not sudo_secret_ok(host):
        # Fail before a card exists: an approval would only end in exit 126.
        raise ValueError('sudo on '+host+' needs a password, but neither '+sudo_secret_name(host)+' nor '+SUDO_DEFAULT_ENV+' is configured in this deployment. '
                         'The owner can set it as a secret environment variable of this app, or use a non-sudo approach. Nothing was prepared.')
    if host in NAS_HOSTS and elevate: raise ValueError('QNAP admin: sudo is not supported; use approved POSIX sh')
    evidence=shell_transport.describe(script)
    # Reject the observed legacy prefix before generating a card. This is a
    # narrow configuration guard, not a shell parser or approval bypass.
    if host in NAS_HOSTS and re.search(r'''(?m)^[ \t]*(?:export[ \t]+)?PATH[ \t]*=[ \t]*["']?/opt/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:\$PATH''', script):
        raise ValueError('QNAP: legacy PATH override is unnecessary; inherit native profiles and resolve binaries with binary_info or command -v')
    timeout=shell_transport.request_timeout(timeout)
    if (workflow_id is None) != (step_key is None):
        raise ValueError('Provide both workflow_id and step_key, or neither')
    token=secrets.token_urlsafe(24)
    body={'script':script,'elevate':bool(elevate),'timeout':timeout}
    streamed=evidence['script_bytes']>shell_transport.INLINE_BYTES
    fp=None
    if streamed:
        body['script_transport']=shell_transport.TRANSPORT
        fp=shell_transport.fingerprint(host,shell_for_host(host),body)
    payload=json.dumps(body)
    with transaction() as db:
        if workflow_id is not None:
            import workflow_ops
            db.execute('BEGIN IMMEDIATE')
            workflow_ops.bind_shell(db,workflow_id,step_key,host,json.loads(payload),token)
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,host,payload,'shell',int(time.time())+600,'pending',''))
        action_intent.store(db,token,intent)
        if fp:
            db.execute("CREATE TABLE IF NOT EXISTS shell_stream_bindings_v1 (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL)")
            db.execute("INSERT INTO shell_stream_bindings_v1 VALUES (?,?)",(token,fp))
        identity=registration_identity(host)
        if identity:
            db.execute(SHELL_IDENTITY_TABLE)
            db.execute("INSERT INTO shell_host_identity_v1 VALUES (?,?)",(token,identity))
    review={'id':token,'host':host,'script':script,'elevated':bool(elevate),'timeout':timeout,'approval':'Local operator must review and approve using approve.py. Do not include secrets in scripts.'}
    if fp: review.update(stream_review(host,body,fp))
    if host in NAS_HOSTS: review['title']='QNAP · POSIX sh (admin)'
    return review

# Exact argv match only. Never classify a Bash string as safe by keywords.
SAFE = {
    'id': ['id'], 'whoami': ['whoami'], 'hostname': ['hostname'],
    'uptime': ['uptime'], 'free -h': ['free','-h'], 'df -h': ['df','-h'],
    'uname -a': ['uname','-a'], 'nproc': ['nproc'],
    'lsblk': ['lsblk'], 'ip -brief address': ['ip','-brief','address'],
    'systemctl --failed': ['systemctl','--failed','--no-pager'], 'docker version': ['docker','version'],
    'docker system df': ['docker','system','df'],
    'docker ps': ['docker','ps'], 'docker ps -a': ['docker','ps','-a'],
}
def command_preview(args, linked=True):
    if list(args) in list(SAFE.values()) or list(args) in (['sudo','-n','true'],['df','-h','-x','tmpfs','-x','devtmpfs'],['date','+%s %z %Z']):
        return shlex.join(args)
    # Fixed Docker tool arguments are generated by the server. Do not record
    # arbitrary shell text, which can contain tokens, URLs or passwords.
    if args and args[0]=='docker' and len(args)>1 and args[1] in ('ps','stats','logs','inspect','version','start','stop','restart'):
        return 'docker '+args[1]+' [arguments omitted]'
    if linked:
        return '[custom command omitted; see approved action record]'
    # Not part of an approved job: a fixed server-generated read-only check.
    tool=performance_ops.CURRENT_TOOL.get()
    return '[fixed read-only diagnostic'+(': '+tool if isinstance(tool,str) and re.fullmatch(r'[a-z0-9_]{1,64}',tool) else '')+']'

def safe_diagnostic(host, command, elevate=False):
    if command not in SAFE: raise ValueError('Unsupported diagnostic; use ssh_exec for review')
    return run(host,SAFE[command],elevate=elevate)

def risk_for(action):
    if action.get('action')=='test_container': return 'routine / isolated temporary test container (no card)'
    if action.get('action')=='app_routine': return 'routine / additive backup or read-only check (no card)'
    if action.get('action')=='file_upload': return 'change / binary upload to approved inbox'
    if action.get('action')=='file_download': return 'sensitive / export approved file'
    if action.get('action')=='file_page': return 'sensitive / temporary Tailscale transfer'
    if action.get('action')=='coolify_provision':
        if action.get('operation')=='configure': return 'change / Coolify configuration and possible public exposure'
        if action.get('operation')=='apply_config': return 'disruptive / apply saved Coolify configuration and possible public exposure'
        return 'change / private Coolify service provisioning'
    if action.get('action')=='coolify_app_config':
        if action.get('operation')=='configure_redeploy': return 'disruptive / Coolify environment change and application redeploy'
        return 'change / Coolify application environment'
    if action.get('action')=='coolify_app_lifecycle':
        from coolify_app_lifecycle import risk
        return risk(action.get('operation')) or 'high / unknown lifecycle operation'
    if action.get('action')=='coolify_update': return 'disruptive / entire Coolify service stack'
    if action.get('action')=='coolify_batch_update': return 'disruptive / multiple entire Coolify stacks'
    if action.get('action')=='proxmox_power':
        return {'start': 'wijziging / Proxmox-gast starten',
                'shutdown': 'onderbreking / Proxmox-gast',
                'reboot': 'onderbreking / Proxmox-gast',
                'stop': 'hoog / Proxmox-gast hard stoppen'}.get(action.get('operation'), 'high / arbitrary shell')
    if action.get('action')=='proxmox_vm_create': return 'wijziging / nieuwe Proxmox-VM aanmaken'
    if action.get('action')=='provider_secret_delivery':
        from provider_delivery import risk
        return risk(action)
    if action.get('action')=='qga_service_action':
        from proxmox_guest_action import risk
        return risk(action)
    if action.get('action') in ('host_onboarding','host_offboarding'):
        from onboarding import risk
        return risk(action)
    if action.get('action')=='container_remove': return 'change / remove one stopped container (irreversible)'
    if action.get('action') in ('start','stop','restart'):
        return 'change' if action['action']=='start' else 'disruptive'
    # Arbitrary scripts are always high risk; no regex-based bypass.
    return 'high / arbitrary shell'

def review_queue(token):
    """Freeze and return the new review's exact queue terms and CSRF binding."""
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        evidence=queue_policy.review(db,token)
        _,original=_approval_fingerprint(db,token)
        return evidence,queue_policy.fingerprint(db,token,original)


def issue_card(action):
    import hashlib
    nonce=secrets.token_urlsafe(32)
    token=action['id']
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT state,expires FROM actions WHERE id=?',(token,)).fetchone()
        if not row or row[0]!='pending' or row[1]<=time.time(): raise ValueError('Not pending or expired')
        db.execute('CREATE TABLE IF NOT EXISTS approval_tokens (id TEXT PRIMARY KEY, digest TEXT NOT NULL)')
        key,fingerprint=_approval_fingerprint(db,token)
        if key and action.get(key)!=fingerprint: raise ValueError('Approval scope mismatch')
        if key=='shell_fingerprint':
            body={'script':action.get('script'),'elevate':action.get('elevated'),'timeout':action.get('timeout'),
                  'script_transport':action.get('script_transport')}
            host=action.get('host')
            if shell_transport.fingerprint(host,shell_for_host(host),body)!=fingerprint:
                raise ValueError('Approval scope mismatch')
            expected=stream_review(host,body,fingerprint)
            if any(action.get(k)!=v for k,v in expected.items()):
                raise ValueError('Approval evidence mismatch')
        if action.get('queue_review')!=queue_policy.details(db,token):
            raise ValueError('Approval queue terms mismatch; reopen the original review')
        fingerprint=queue_policy.fingerprint(db,token,fingerprint)
        material=nonce+(':'+fingerprint if fingerprint else '')
        db.execute('INSERT OR REPLACE INTO approval_tokens VALUES (?,?)',(token,hashlib.sha256(material.encode()).hexdigest()))
    # The nonce is ONLY for ToolResult.meta. Never put it in structuredContent,
    # audit, logs, URLs, status or an error response.
    return nonce

def ui_decide(token, nonce, decision, auto_report=None):
    import hashlib, hmac
    if auto_report is not None and type(auto_report) is not bool:
        raise ValueError('Invalid report preference')
    if decision not in ('approve','reject') or not isinstance(nonce,str) or len(nonce)!=43:
        raise ValueError('Invalid approval')
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS approval_tokens (id TEXT PRIMARY KEY, digest TEXT NOT NULL)')
        row=db.execute('SELECT state,expires FROM actions WHERE id=?',(token,)).fetchone()
        saved=db.execute('SELECT digest FROM approval_tokens WHERE id=?',(token,)).fetchone()
        _,fingerprint=_approval_fingerprint(db,token)
        fingerprint=queue_policy.fingerprint(db,token,fingerprint)
        material=nonce+(':'+fingerprint if fingerprint else '')
        if not row or row[0]!='pending' or row[1]<=time.time() or not saved or not hmac.compare_digest(saved[0],hashlib.sha256(material.encode()).hexdigest()):
            raise ValueError('Invalid, expired or already used approval')
        # Record the reporting preference in the same transaction, only after
        # the existing approval capability has been validated. No separate decision.
        # 0.12.4: also on reject, so a client whose turn ended still gets a report.
        if auto_report is not None:
            report_table(db)
            db.execute('INSERT INTO job_reports (id,auto_report) VALUES (?,?)',(token,int(auto_report)))
        db.execute('DELETE FROM approval_tokens WHERE id=?',(token,))
        queue_policy.transition(db,token,decision,channel='widget')
        if decision=='approve':
            latency_ops.enqueue(db,token)
    return {'id':token,'state':'queued' if decision=='approve' else 'rejected'}

def transfer_independent_pairs(raw, hosts):
    """Administrator-verified *directed* (transfer host, other host) pairs.
    No assumption of independence from distinct names or topology labels.
    Empty policy permits only the built-in read-only transfer overlap.
    """
    if not raw:
        return frozenset()
    try:
        pairs=json.loads(raw)
    except (ValueError,TypeError):
        raise ValueError("Invalid transfer lane policy") from None
    if not isinstance(pairs,list) or len(pairs)>64:
        raise ValueError("Invalid transfer lane policy")
    result=set()
    for pair in pairs:
        if (not isinstance(pair,list) or len(pair)!=2 or
            any(type(h) is not str or h not in hosts for h in pair) or pair[0]==pair[1]):
            raise ValueError("Invalid independent transfer host pair")
        result.add(tuple(pair))
    return frozenset(result)


def read_only_transfer_page(payload):
    """Classify only the exact persisted, approved download-page contract."""
    try:
        config=json.loads(payload)
    except (ValueError,TypeError):
        return False
    return (isinstance(config,dict) and config.get("mode")=="download"
            and isinstance(config.get("paths"),list) and bool(config["paths"])
            and all(isinstance(path,str) for path in config["paths"]))


def separate_transfer(row,pairs):
    return row[3]=="file_page" and (bool(pairs) or read_only_transfer_page(row[2]))


def job_pair_compatible(left, right, transfer_pairs, job_pairs=frozenset()):
    """Symmetric conflict test for two persisted, already approved operations.

    Rows are (host, action, payload). Only fixed, known operations may overlap.
    Arbitrary shells and global APIs remain exclusive. Host names alone do
    not establish independence. Fixed create-only file operations can use
    disjoint resource claims; other writes require explicit policy.
    """
    lh, la = left[:2]
    rh, ra = right[:2]
    lp = left[2] if len(left)>2 else None
    rp = right[2] if len(right)>2 else None
    from job_resources import compatible as file_resources_compatible
    file_pair = file_resources_compatible(left,right)
    if file_pair is not None:
        return file_pair
    if la == ra == "file_download":
        return True
    if la == "file_page" and ra == "file_download":
        return read_only_transfer_page(lp)
    if ra == "file_page" and la == "file_download":
        return read_only_transfer_page(rp)
    if la in ("file_page","file_download") and ra in ACTIONS:
        return (lh,rh) in transfer_pairs
    if ra in ("file_page","file_download") and la in ACTIONS:
        return (rh,lh) in transfer_pairs
    if la in ACTIONS and ra in ACTIONS:
        return lh != rh and (lh,rh) in job_pairs and (rh,lh) in job_pairs
    routines=('routine_volume_backup','routine_backup_verify','routine_restore_test')
    if la in routines and ra in routines:
        from routine_ops import pair_compatible
        return pair_compatible(left,right,HOSTS)
    return False


def transfer_compatible(active, host, action, pairs):
    # Compatibility wrapper for existing callers/tests.
    return len(active)==1 and job_pair_compatible(active[0],(host,action),pairs)


def _job_scope(row):
    return row[1],row[3],row[2]


def _bound_workflows(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='workflow_steps_v1'").fetchone():
        return {}
    return dict(db.execute("""SELECT s.action_id,s.task_id FROM workflow_steps_v1 s
        JOIN actions a ON a.id=s.action_id WHERE a.state IN ('queued','executing')"""))


def _independent_rows(left,right,transfer_pairs,job_pairs,bound):
    # Never reorder or overlap two steps of the same immutable workflow.
    if left[0] in bound and bound[left[0]] == bound.get(right[0]):
        return False
    return job_pair_compatible(_job_scope(left),_job_scope(right),transfer_pairs,job_pairs)


def scheduler_observation(token, expected_state):
    """One read snapshot; admission explanation is not a worker health check."""
    from job_resources import admission_observation
    try:
        capacity=configured_worker_count()
        pairs=transfer_independent_pairs(os.getenv('HOMELAB_TRANSFER_INDEPENDENT_PAIRS',''),HOSTS)
        job_pairs=transfer_independent_pairs(os.getenv('HOMELAB_JOB_INDEPENDENT_PAIRS',''),HOSTS)
        with transaction() as db:
            db.execute('BEGIN')
            now=int(time.time())
            target=db.execute('SELECT state,expires FROM actions WHERE id=?',(token,)).fetchone()
            if not target or target[0]!=expected_state:
                return None  # Status changed while reading; do not attach mixed evidence.
            active=db.execute("SELECT id,host,container,action,expires,state FROM actions WHERE state='executing'").fetchall()
            queued=db.execute("SELECT id,host,container,action,expires,state FROM actions WHERE state='queued' AND expires>? ORDER BY rowid",(now,)).fetchall()
            bound=_bound_workflows(db)
        if expected_state=='queued' and target[1]<=now:
            seen={'state':'queued','reason':'queue_expired','worker_capacity':capacity,
                  'active_count':len(active),'queued_count':len(queued)}
        else:
            seen=admission_observation(token,active,queued,capacity,
                lambda left,right: _independent_rows(left,right,pairs,job_pairs,bound))
        if seen is not None:
            seen.update(observed_at=now,coverage='ledger_and_config_not_worker_liveness')
        return seen
    except (ValueError,sqlite3.Error,OSError):
        # Optional observation must not break established job status/reporting.
        return None


def worker_once(lane="default", independent_pairs=frozenset(), job_pairs=frozenset(), capacity=2):
    if lane not in worker_lanes(capacity):
        raise ValueError("Invalid execution lane")
    try:
        with execution_gate(), execution_lock(lane):
            return _worker_once(lane,independent_pairs,job_pairs,capacity)
    except BlockingIOError:
        return False


def _worker_once(lane="default", independent_pairs=frozenset(), job_pairs=frozenset(), capacity=2):
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute("UPDATE actions SET state='expired' WHERE state IN ('pending','queued') AND expires<=?",(int(time.time()),))
        active=db.execute("SELECT id,host,container,action,expires,state FROM actions WHERE state='executing'").fetchall()
        # Admission is atomic across all configured lanes and local fallback.
        # Pairwise independence and workflow/fairness barriers remain below.
        if len(active)>=capacity:
            return False
        queued=db.execute("SELECT id,host,container,action,expires,state FROM actions WHERE state='queued' ORDER BY rowid").fetchall()
        if not queued:
            return False
        row=None
        if not active:
            candidate=queued[0]
            transfer=separate_transfer(candidate,independent_pairs)
            preferred="transfer" if transfer and capacity>=2 else "default"
            if lane!=preferred:
                return False
            row=candidate
        else:
            bound=_bound_workflows(db)
            from job_resources import next_eligible
            row=next_eligible(active,queued,capacity,
                lambda left,right: _independent_rows(left,right,independent_pairs,job_pairs,bound))
            # A conflict with any earlier queued job is a barrier. Bypassing a
            # blocked job is allowed only if both are known independent.
        if row is None:
            return False
        db.execute("UPDATE actions SET state='executing' WHERE id=?",(row[0],))
        latency_ops.claim(db,row[0])
    execute_claimed(row[0],row[1:])
    return True


def start_worker():
    import fcntl, threading, logging
    pairs=transfer_independent_pairs(os.getenv("HOMELAB_TRANSFER_INDEPENDENT_PAIRS",""),HOSTS)
    job_pairs=transfer_independent_pairs(os.getenv("HOMELAB_JOB_INDEPENDENT_PAIRS",""),HOSTS)
    capacity=configured_worker_count()
    lanes=worker_lanes(capacity)
    DATA.mkdir(parents=True,exist_ok=True)
    lock=open(DATA/'worker.lock','a')
    # Single replica; all lane threads retain the same lease.
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    # The process lease excludes workers from previous capacity settings.
    # Also retain the old local fallback and transfer lock during recovery.
    with ExitStack() as locks:
        locks.enter_context(execution_gate(exclusive=True))
        for lane in dict.fromkeys(("default","transfer")+lanes):
            locks.enter_context(execution_lock(lane))
        recover_interrupted_jobs()
    def maintenance(lease=lock):
        # Independent of occupied execution lanes; failures in housekeeping
        # must not block job dispatch or the other cleanup adapter.
        import file_ops
        while True:
            for cleanup in (file_ops.cleanup,lambda:output_store.cleanup(DATA)):
                try: cleanup()
                except Exception:
                    logging.getLogger(__name__).error('Job storage cleanup failed; inspect storage status')
            time.sleep(60)
    threading.Thread(target=maintenance,name='homelab-storage-maintenance',daemon=True).start()
    def loop(lane, lease=lock):
        event=_worker_event(lane)
        while True:
            try:
                # Clear before looking for work, so a wake-up during worker_once is never lost;
                # the one-second poll stays as the fallback (same as before).
                event.clear()
                if not worker_once(lane,pairs,job_pairs,capacity): event.wait(1)
            except Exception:
                logging.getLogger(__name__).error('Job worker error; inspect action status')
                time.sleep(2)
    for lane in lanes:
        threading.Thread(target=loop,args=(lane,),name='homelab-worker-'+lane,daemon=True).start()


def recent_jobs(limit=20):
    with transaction() as db:
        rows=db.execute('SELECT id,host,action,expires,state FROM actions ORDER BY rowid DESC LIMIT ?',(max(1,min(100,limit)),)).fetchall()
    return [dict(zip(('id','host','action','expires','state'),r)) for r in rows]

JOB_FILTERS={
    "all":None,
    "pending":("pending",),
    "active":("queued","executing"),
    "history":("succeeded","failed_or_unknown","rejected","expired"),
}

def job_inbox(job_filter="all",offset=0):
    """Live owner ledger, no raw scopes, credentials, logs or 100-row history cap."""
    if job_filter not in JOB_FILTERS or type(offset) is not int or not 0<=offset<=2**53-1:
        raise ValueError("Invalid inbox page")
    now=int(time.time())
    source="""SELECT rowid AS ordinal,id,host,action,expires,
        CASE WHEN state IN ('pending','queued') AND expires<=?
        THEN 'expired' ELSE state END AS state FROM actions"""
    selected=JOB_FILTERS[job_filter]
    where="" if selected is None else " WHERE state IN ("+",".join("?" for _ in selected)+")"
    params=(now,)+tuple(selected or ())
    with transaction() as db:
        db.execute("BEGIN")
        total=db.execute("SELECT COUNT(*) FROM ("+source+")"+where,params).fetchone()[0]
        rows=db.execute("SELECT id,host,action,expires,state FROM ("+source+")"+where+
                        " ORDER BY ordinal DESC LIMIT 25 OFFSET ?",params+(offset,)).fetchall()
        counts=dict(db.execute("SELECT state,COUNT(*) FROM ("+source+") WHERE state IN ('executing','queued','pending') GROUP BY state",(now,)).fetchall())
        evidence={row[0]:_inbox_row_evidence(db,row[0],now) for row in rows}
    try:
        capacity=configured_worker_count()
    except ValueError:
        capacity=None
    return {"schema":1,"section":"jobs","filter":job_filter,"offset":offset,
            "scheduler":{"coverage":"ledger_and_config_not_worker_liveness","worker_capacity":capacity,
                         "active_count":counts.get("executing",0),"queued_count":counts.get("queued",0),"pending_count":counts.get("pending",0)},
            "observed_at":now,"status":"ok","coverage":"live_ledger_not_immutable_snapshot",
            "row_evidence":"recorded_queue_terms_and_report_state_not_delivery",
            "total":total,"has_more":offset+len(rows)<total,
            "rows":[{**dict(zip(("id","host","action","expires","state"),row)),**evidence[row[0]]} for row in rows]}

INBOX_REPORT_STATES=frozenset(('not_requested','requested','accepted_unconfirmed','failed_or_unconfirmed','unsupported','legacy_unconfirmed'))
def _inbox_row_evidence(db,token,now):
    """Read-only per-row evidence for one inbox page; never creates tables.

    Queue times exist only where approved queue terms were recorded (wall
    clock). Report state mirrors _report_state; it never claims delivery."""
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('approved_queue_v1','job_reports','job_progress')")}
    approved=deadline=None
    if 'approved_queue_v1' in tables:
        q=db.execute('SELECT approved_at,queue_expires FROM approved_queue_v1 WHERE id=?',(token,)).fetchone()
        if q:
            approved=q[0] if type(q[0]) is int and 0<q[0]<=now else None
            deadline=q[1] if type(q[1]) is int and q[1]>0 and (approved is None or q[1]>=approved) else None
    report='not_requested'
    row=db.execute('SELECT state FROM job_reports WHERE id=?',(token,)).fetchone() if 'job_reports' in tables else None
    if row:
        report=row[0] if row[0] in INBOX_REPORT_STATES else None
    elif 'job_progress' in tables:
        legacy=db.execute('SELECT notified FROM job_progress WHERE id=?',(token,)).fetchone()
        if legacy and legacy[0]: report='legacy_unconfirmed'
    return {"approved_at":approved,"queue_expires":deadline,
            "queue_age_seconds":now-approved if approved is not None else None,
            "start_in_seconds":deadline-now if deadline is not None else None,
            "report_state":report}


def secret_env_names():
    """Every environment variable holding a server secret: the fixed names, every SUDO_PASSWORD_* (one per
    configured password-sudo host, whatever its alias) and the central default."""
    fixed=('OIDC_CLIENT_SECRET','MCP_JWT_SIGNING_KEY','COOLIFY_API_TOKEN',SUDO_DEFAULT_ENV)
    return fixed+tuple(sorted(n for n in os.environ if n.startswith('SUDO_PASSWORD_')))

SECRET_KEY_NAME=re.compile(r'(?i)^(?:.*[_-])?(?:password|passwd|token|secret|api[_-]?key|authorization)$')

def redact(value):
    for name in secret_env_names():
        secret=os.getenv(name)
        if secret: value=value.replace(secret,'[REDACTED]')
    value=re.sub(r'(?i)((?<![A-Za-z0-9])(?:password|passwd|token|secret|api[_-]?key|authorization)\s*[:=]\s*)[^\r\n]+',r'\1[REDACTED]',value)
    # Separate-value flags (--password x) and URL userinfo (scheme://user:pass@host).
    value=re.sub(r'(?i)((?:^|\s)--?(?:password|passwd|token|secret|api[_-]?key)[ \t]+)(?!-)\S+',r'\1[REDACTED]',value)
    value=re.sub(r'(?i)\b([a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,128}:)[^@\s/]{1,256}@',r'\1[REDACTED]@',value)
    value=re.sub(r'(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)','[REDACTED PRIVATE KEY]',value)
    return value

def _redact_tree(value):
    if isinstance(value,str): return redact(value)
    if isinstance(value,list): return [_redact_tree(x) for x in value]
    if isinstance(value,dict):
        return {k:('[REDACTED]' if isinstance(v,str) and isinstance(k,str) and SECRET_KEY_NAME.match(k) else _redact_tree(v)) for k,v in value.items()}
    return value

def redact_output(text):
    """Redact command output without breaking JSON: a JSON document (or JSON lines) is redacted per string
    value, so a secret inside one field (a guest log line in pvesh exec-status, an env entry in docker
    inspect) cannot swallow the rest of the document. Everything else is redacted as text."""
    stripped=text.strip()
    if stripped[:1] in ('{','['):
        try:
            data=json.loads(stripped)
            clean=_redact_tree(data)
            # Unchanged documents keep their exact bytes (and formatting).
            return text if clean==data else json.dumps(clean,ensure_ascii=False,indent=2 if '\n' in stripped else None)
        except ValueError:
            pass
        # JSON lines: only when every non-empty line is JSON; mixed text keeps whole-text redaction
        # (a private-key block can span lines).
        try:
            def one(line):
                if not line.strip(): return line
                data=json.loads(line); clean=_redact_tree(data)
                return line if clean==data else json.dumps(clean,ensure_ascii=False)
            return '\n'.join(one(line) for line in text.split('\n'))
        except ValueError:
            pass
    return redact(text)

def progress_table(db):
    db.execute('CREATE TABLE IF NOT EXISTS job_progress (id TEXT PRIMARY KEY, stage TEXT NOT NULL, details TEXT NOT NULL, logs TEXT NOT NULL, updated INTEGER NOT NULL, notified INTEGER NOT NULL DEFAULT 0)')

def job_update(token,stage,details=None,logs=None):
    with transaction() as db:
        progress_table(db)
        db.execute('BEGIN IMMEDIATE')
        db.execute('INSERT OR IGNORE INTO job_progress VALUES (?,?,?,?,?,0)',(token,stage,'{}','',int(time.time())))
        db.execute('UPDATE job_progress SET stage=?,details=COALESCE(?,details),logs=COALESCE(?,logs),updated=? WHERE id=?',(stage,json.dumps(details) if details is not None else None,redact(logs)[-16000:] if logs is not None else None,int(time.time()),token))

TERMINAL_STAGES={'succeeded':'completed','failed_or_unknown':'failed_or_unknown','rejected':'rejected','expired':'expired'}

def _finish_job(db,token,state,result):
    if state not in ('succeeded','failed_or_unknown'):
        raise ValueError('Invalid terminal execution state')
    row=db.execute('SELECT state FROM actions WHERE id=?',(token,)).fetchone()
    if not row or row[0]!='executing':
        raise ValueError('Job is not executing')
    p=db.execute('SELECT stage,details,logs FROM job_progress WHERE id=?',(token,)).fetchone()
    details=json.loads(p[1]) if p else {}
    details['last_stage']=p[0] if p else 'executing'
    logs=p[2] if p else ''
    # Keep Coolify activity logs intact. For ordinary commands the final
    # result contains the complete bounded output, including trailing lines.
    kind=db.execute('SELECT action FROM actions WHERE id=?',(token,)).fetchone()[0]
    if kind=='coolify_batch_update' and state=='failed_or_unknown':
        for step in details.get('batch',[]):
            if step['state']=='running': step['state']='failed_or_unknown'
            elif step['state']=='preflight': step['state']='blocked'
        if 'batch' in details: result.setdefault('batch',details['batch'])
        result.setdefault('exit_code',1)
    if kind not in ('coolify_update','coolify_batch_update') and isinstance(result.get('output'),str):
        logs=redact(result['output'])[-16000:]
    stage=TERMINAL_STAGES[state]
    now=int(time.time())
    db.execute('INSERT INTO job_progress (id,stage,details,logs,updated) VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET stage=excluded.stage,details=excluded.details,logs=excluded.logs,updated=excluded.updated',(token,stage,json.dumps(details),logs,now))
    db.execute('UPDATE actions SET state=?,result=? WHERE id=?',(state,json.dumps(result),token))
    latency_ops.terminal(db,token)

def finish_job(token,state,result):
    with transaction() as db:
        progress_table(db)
        db.execute('BEGIN IMMEDIATE')
        _finish_job(db,token,state,result)

def recover_interrupted_jobs():
    with transaction() as db:
        progress_table(db)
        db.execute('BEGIN IMMEDIATE')
        rows=db.execute("SELECT id FROM actions WHERE state='executing'").fetchall()
        for (token,) in rows:
            _finish_job(db,token,'failed_or_unknown',{'output':'Worker restarted; remote outcome unknown. Inspect before retrying.','outcome':'unknown'})
    try: output_store.recover(DATA)
    except (OSError,sqlite3.Error,ValueError):
        # Recovery of the action ledger remains authoritative. Reads derive
        # interrupted capture state for a terminal job without a manifest.
        pass


def output_job_terminal(token):
    output_store.valid_id(token)
    with transaction() as db:
        row=db.execute('SELECT state FROM actions WHERE id=?',(token,)).fetchone()
    if not row: raise ValueError('Unknown action')
    return row[0] in TERMINAL_STAGES


def output_runs(token):
    return output_store.manifests(DATA,token,output_job_terminal(token))


def output_page(token,run_id,offset=0,*,native=False):
    return output_store.page(DATA,token,run_id,offset,native=native,terminal=output_job_terminal(token))


def job_status(token):
    with transaction() as db:
        progress_table(db)
        report_table(db)
        row=db.execute('SELECT a.host,a.action,a.state,a.result,a.expires,p.stage,p.details,p.logs,p.updated FROM actions a LEFT JOIN job_progress p ON a.id=p.id WHERE a.id=?',(token,)).fetchone()
        report=_report_state(db,token)
        plan=_batch_binding(db,token) if row else None
        shell_fp=None
        routine_authorization=None
        queue_review=queue_policy.details(db,token) if row else None
        decision=queue_policy.decision_for(db,token) if row else None
        renewal=renewal_record(db,token) if row else {}
        transfer_session_summary=None
        if row and row[1]=='file_page' and output_store.ID.fullmatch(token):
            import transfer_session
            transfer_session_summary=transfer_session.summary(db,token)
        if row and row[1] in ('routine_volume_backup','routine_backup_verify','routine_restore_test','routine_image_test'):
            from routine_ops import authorization
            routine_authorization=authorization(db,token)
        if row and row[1]=='shell' and row[2]=='pending':
            _,shell_fp=_approval_fingerprint(db,token)
    if not row: raise ValueError('Unknown action')
    host,action,state,raw,expires,stage,details,logs,updated=row
    details=json.loads(details) if details else {}
    details.update(renewal)
    if queue_review is not None: details['queue_review']=queue_review
    if transfer_session_summary is not None: details['transfer_session']=transfer_session_summary
    if decision is not None: details['decision']=decision
    if shell_fp: details['shell_fingerprint']=shell_fp
    if routine_authorization is not None: details['authorization']=routine_authorization
    if plan:
        from batch_ops import initial_progress
        details.setdefault('batch',initial_progress(plan))
        details['batch_fingerprint']=plan.fingerprint
    # Existing v0.5/v0.5.1 records may still contain a running stage.
    # Normalize on read without changing historical data or replaying jobs.
    if state in TERMINAL_STAGES:
        target=TERMINAL_STAGES[state]
        if stage and stage!=target: details.setdefault('last_stage',stage)
        stage=target
    response={'id':token,'host':host,'action':action,'state':state,'stage':stage or state,'details':details,'logs':logs or '', 'updated':updated,'result':json.loads(raw) if raw else None,'expires':expires,'report':report}
    if state in ('queued','executing'):
        scheduler=scheduler_observation(token,state)
        if scheduler is not None: response['scheduler']=scheduler
    if output_store.ID.fullmatch(token):
        try:
            runs=output_store.manifests(DATA,token,state in TERMINAL_STAGES)
            if runs: response['output_runs']=runs
        except (OSError,sqlite3.Error,ValueError):
            response['output_store_error']='stored_output_unavailable'
    return response

JOB_DETAIL=('full','compact')

def compact_job(response):
    """v0.15 E3: same evidence without repeated or bookkeeping payload. Never drops state, stage,
    result, report, expiry or details. Omissions are named so a client can ask for detail='full'."""
    out=dict(response);omitted=[]
    runs=out.pop('output_runs',None)
    if runs:
        out['output_runs_count']=len(runs)
        out['last_output_run']={k:runs[-1].get(k) for k in ('run_id','state','available_bytes')}
        omitted.append('output_runs')
    result=out.get('result')
    logs=out.get('logs')
    if logs and isinstance(result,dict) and isinstance(result.get('output'),str) and logs.strip() and logs.strip() in result['output']:
        out.pop('logs');omitted.append('logs_same_as_result_output')
    sched=out.get('scheduler')
    if isinstance(sched,dict) and 'coverage' in sched:
        out['scheduler']={k:v for k,v in sched.items() if k!='coverage'};omitted.append('scheduler.coverage')
    out['detail']={'level':'compact','omitted':omitted,'full':"call again with detail='full'"}
    return out

def project_job(response,detail='full'):
    if detail not in JOB_DETAIL: raise ValueError("detail must be 'full' or 'compact'")
    return response if detail=='full' else compact_job(response)

# Report bookkeeping is separate from the immutable action and execution result.
# A reserved request is NOT evidence that a message was actually sent/delivered.
REPORT_RETRY_SECONDS=60
REPORT_OUTCOMES={'accepted_unconfirmed','failed_or_unconfirmed','unsupported'}
REPORT_TRANSPORTS={'native_active','native_standard','legacy','none'}
REPORT_REASONS={'host_response','host_rejected','bridge_timeout','bridge_error','method_unavailable','unknown'}

def report_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS job_reports (
        id TEXT PRIMARY KEY, auto_report INTEGER, attempt INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT 'not_requested', updated INTEGER,
        mode TEXT)""")
    # Separate optional evidence table: old databases and older callback clients
    # remain readable without altering existing action or job_reports rows.
    db.execute("""CREATE TABLE IF NOT EXISTS job_report_observations (
        id TEXT PRIMARY KEY, attempt INTEGER NOT NULL, transport TEXT NOT NULL,
        reason TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS job_report_routes (
        id TEXT PRIMARY KEY, attempt INTEGER NOT NULL, transport TEXT NOT NULL)""")

def _report_state(db,token):
    row=db.execute('SELECT auto_report,attempt,state,updated,mode FROM job_reports WHERE id=?',(token,)).fetchone()
    if row:
        auto,attempt,state,updated,mode=row
        preference=None if auto is None else bool(auto)
    else:
        legacy=db.execute('SELECT notified FROM job_progress WHERE id=?',(token,)).fetchone()
        preference=None
        attempt=0
        state='legacy_unconfirmed' if legacy and legacy[0] else 'not_requested'
        updated=None
        mode=None
    # No automatic reclaim after timeout. An explicit human retry is allowed
    # only after the reservation window, since a suspended client may have sent.
    retry_after=max(0,REPORT_RETRY_SECONDS-(int(time.time())-updated)) if state=='requested' and updated is not None else 0
    observed=db.execute('SELECT transport,reason FROM job_report_observations WHERE id=? AND attempt=?',(token,attempt)).fetchone()
    route=db.execute('SELECT transport FROM job_report_routes WHERE id=? AND attempt=?',(token,attempt)).fetchone()
    # auto_report is the owner's preference (None: no choice made); say plainly
    # whether an automatic report applies to this action at all.
    action_state=db.execute('SELECT state FROM actions WHERE id=?',(token,)).fetchone()
    action_state=action_state[0] if action_state else None
    if action_state=='rejected' and preference is True:
        # Owner asked for a chat report when deciding; nothing ran, the report says so.
        automatic={'applies':True,'reason':'rejected_nothing_ran'}
    elif action_state in ('rejected','expired'):
        automatic={'applies':False,'reason':'nothing_ran_'+action_state}
    elif preference is False:
        automatic={'applies':False,'reason':'owner_disabled'}
    elif action_state in ('succeeded','failed_or_unknown'):
        automatic={'applies':True,'reason':'terminal_execution'}
    else:
        automatic={'applies':None,'reason':'not_finished'}
    return {'auto_report':preference,'automatic_report':automatic,'attempt':attempt,'state':state,
            'updated':updated,'mode':mode,'retry_after_seconds':retry_after,
            'selected_transport':route[0] if route else None,
            'transport':observed[0] if observed else None,'reason':observed[1] if observed else None,
            'delivery_confirmed':False}

def claim_notification(token,manual=False,transport=None,attempt=None):
    if type(manual) is not bool: raise ValueError('Invalid report request')
    if transport is not None and transport not in REPORT_TRANSPORTS: raise ValueError('Invalid report transport')
    if attempt is not None and (type(attempt) is not int or attempt<1 or transport!='legacy'):
        raise ValueError('Invalid fallback route')
    with transaction() as db:
        progress_table(db)
        report_table(db)
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT state FROM actions WHERE id=?',(token,)).fetchone()
        if not row or row[0] not in ('succeeded','failed_or_unknown','rejected','expired'):
            return {'claimed':False,'reason':'not_terminal'}
        report=_report_state(db,token)
        if attempt is not None:
            # Only the same reserved attempt may switch from an explicitly unavailable
            # native method to legacy. No new reservation or execution is possible.
            if report['attempt']!=attempt or report['state']!='requested' or not report['retry_after_seconds'] or report['selected_transport'] not in ('native_active','native_standard'):
                return {'claimed':False,'reason':'fallback_not_available','report':report}
            db.execute('UPDATE job_report_routes SET transport=? WHERE id=? AND attempt=?',('legacy',token,attempt))
            return {'claimed':True,'report':_report_state(db,token)}
        rejected_report=row[0]=='rejected' and report['auto_report'] is True
        if not manual and ((row[0] not in ('succeeded','failed_or_unknown') and not rejected_report) or
                           report['auto_report'] is False or report['state']!='not_requested'):
            return {'claimed':False,'reason':'automatic_not_available','report':report}
        if report['retry_after_seconds']:
            return {'claimed':False,'reason':'request_in_progress','report':report}
        attempt=report['attempt']+1
        db.execute("""INSERT INTO job_reports (id,attempt,state,updated,mode) VALUES (?,?,'requested',?,?)
            ON CONFLICT(id) DO UPDATE SET attempt=excluded.attempt,state=excluded.state,
            updated=excluded.updated,mode=excluded.mode""",
            (token,attempt,int(time.time()),'manual' if manual else 'automatic'))
        if transport is not None:
            db.execute("""INSERT INTO job_report_routes VALUES (?,?,?) ON CONFLICT(id)
                DO UPDATE SET attempt=excluded.attempt,transport=excluded.transport""",(token,attempt,transport))
        # Keep the older notification bit set for compatibility with existing
        # records and rollback; never reset an old claim to "not requested".
        # Only touch the compatibility bit, not the execution timestamps/logs.
        db.execute('UPDATE job_progress SET notified=1 WHERE id=?',(token,))
        latency_ops.reserve(db,token,attempt,manual)
        return {'claimed':True,'report':_report_state(db,token)}

def record_notification_result(token,attempt,outcome,transport=None,reason=None):
    if type(attempt) is not int or attempt<1 or outcome not in REPORT_OUTCOMES:
        raise ValueError('Invalid report observation')
    if transport is not None and transport not in REPORT_TRANSPORTS: raise ValueError('Invalid report transport')
    if reason is not None and reason not in REPORT_REASONS: raise ValueError('Invalid report reason')
    if (transport is None)!=(reason is None): raise ValueError('Incomplete report observation')
    if reason is not None and ((outcome=='accepted_unconfirmed')!=(reason=='host_response') or (outcome=='unsupported')!=(reason=='method_unavailable')):
        raise ValueError('Inconsistent report observation')
    with transaction() as db:
        progress_table(db)
        report_table(db)
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT state FROM actions WHERE id=?',(token,)).fetchone()
        if not row or row[0] not in ('succeeded','failed_or_unknown','rejected','expired'):
            raise ValueError('No terminal action')
        report=_report_state(db,token)
        if report['attempt']==attempt and report['selected_transport'] is not None and transport!=report['selected_transport']:
            raise ValueError('Observation transport differs from reserved route')
        # A late callback cannot overwrite a newer manual attempt. Repeating
        # the same callback cannot change the first recorded observation.
        n=db.execute("UPDATE job_reports SET state=?,updated=? WHERE id=? AND attempt=? AND state='requested'",
                     (outcome,int(time.time()),token,attempt)).rowcount
        if n and transport is not None:
            db.execute("""INSERT INTO job_report_observations VALUES (?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET attempt=excluded.attempt,transport=excluded.transport,reason=excluded.reason""",
                (token,attempt,transport,reason))
        if n:
            latency_ops.callback(db,token,attempt)
        return {'recorded':bool(n),'report':_report_state(db,token)}

def renewal_record(db,token):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='shell_renewals_v1'").fetchone():
        return {}
    prior=db.execute('SELECT original_id FROM shell_renewals_v1 WHERE successor_id=?',(token,)).fetchone()
    successor=db.execute('SELECT successor_id FROM shell_renewals_v1 WHERE original_id=?',(token,)).fetchone()
    return {**({'renewed_from':prior[0]} if prior else {}),**({'renewed_to':successor[0]} if successor else {})}


SHELL_IDENTITY_TABLE="CREATE TABLE IF NOT EXISTS shell_host_identity_v1 (id TEXT PRIMARY KEY, identity TEXT NOT NULL)"

def renew_shell(token):
    """Prepare one new exact human review, never approve or re-execute.

    An already-expired legacy row without review provenance is ambiguous: it
    may have been queued. Never infer that it was unapproved. The original
    remains terminal, and repeat calls recover only the same successor.
    """
    output_store.valid_id(token)
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT host,action,container,expires,state,result FROM actions WHERE id=?',(token,)).fetchone()
        if not row or row[1]!='shell': raise ValueError('Original shell review not available')
        host,kind,raw,expires,state,result=row
        identity=None
        if host not in HOSTS and host not in NAS_HOSTS and host not in PVE_HOSTS:
            # An onboarding alias may meanwhile name another registration: renew only for the exact registration
            # the original review was prepared for (v0.16 §5f host parity).
            identity=registration_identity(host)
            db.execute(SHELL_IDENTITY_TABLE)
            bound=db.execute('SELECT identity FROM shell_host_identity_v1 WHERE id=?',(token,)).fetchone()
            if identity is None or not bound or bound[0]!=identity:
                raise ValueError('The onboarded host changed or is no longer verified since this review; prepare a new shell card')
        now=int(time.time())
        db.execute('''CREATE TABLE IF NOT EXISTS shell_renewals_v1 (
            original_id TEXT PRIMARY KEY, successor_id TEXT NOT NULL UNIQUE,
            scope_sha256 TEXT NOT NULL, created INTEGER NOT NULL)''')
        scope=queue_policy.digest([host,kind,raw])
        previous=db.execute('SELECT successor_id,scope_sha256 FROM shell_renewals_v1 WHERE original_id=?',(token,)).fetchone()
        if previous:
            new_id=previous[0]
            new_row=queue_policy.action(db,new_id)
            if (previous[1]!=scope or not new_row or tuple(new_row[:3])!=(host,kind,raw)
                    or new_row[4]!='pending' or new_row[3]<=now):
                raise ValueError('Existing renewal '+new_id+'; inspect its original status, do not replay')
        else:
            saved=queue_policy.record(db,token)
            if expires>now or state not in ('pending','expired') or result:
                raise ValueError('Only expired, never-approved shell reviews may be renewed')
            if saved:
                queue_policy.check(row[:5],saved)
                if saved[3] is not None or saved[1]!=expires:
                    raise ValueError('Original review may have been approved; do not renew')
            elif state!='pending':
                raise ValueError('Legacy expiry cannot establish whether the original was approved')
            payload=json.loads(raw)
            if (not isinstance(payload,dict) or set(payload)-{'script','elevate','timeout','script_transport'}
                    or type(payload.get('elevate')) is not bool or not known_host(host)
                    or (host in NAS_HOSTS or host in PVE_HOSTS) and payload['elevate']):
                raise ValueError('Invalid original shell scope')
            shell_transport.describe(payload['script'])
            shell_transport.request_timeout(payload['timeout'])
            fp=checked_stream_binding(db,token,host,raw)
            new_id=secrets.token_urlsafe(24)
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='workflow_steps_v1'").fetchone():
                import workflow_ops
                workflow_ops.renew_shell_binding(db,token,new_id,host,payload)
            db.execute("UPDATE actions SET state='expired' WHERE id=?",(token,))
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='approval_tokens'").fetchone():
                db.execute('DELETE FROM approval_tokens WHERE id=?',(token,))
            db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(new_id,host,raw,kind,now+600,'pending',''))
            if fp: db.execute('INSERT INTO shell_stream_bindings_v1 VALUES (?,?)',(new_id,fp))
            if identity: db.execute('INSERT INTO shell_host_identity_v1 VALUES (?,?)',(new_id,identity))
            import action_intent
            action_intent.copy(db,token,new_id)
            db.execute('INSERT INTO shell_renewals_v1 VALUES (?,?,?,?)',(token,new_id,scope,now))
    return pending_approval(new_id)


def identical_pending_shell(token, host, script, elevate, limit=5):
    """Other still-open shell actions with the same host, privileges and exact script.

    Presentation only (DEF-03, 0.12.4): identical cards from another client or
    chat are shown, never merged, blocked or approved. Each card still needs
    its own human decision.
    """
    if not isinstance(script, str):
        return []
    import hashlib
    want=hashlib.sha256(script.encode('utf-8')).hexdigest()
    found=[]
    with transaction() as db:
        rows=db.execute("SELECT id,container FROM actions WHERE action='shell' AND state='pending' AND host=? AND id<>? AND expires>? ORDER BY expires",
                        (host,token,int(time.time()))).fetchall()
    for other,payload in rows:
        try:
            p=json.loads(payload)
        except (TypeError,ValueError):
            continue
        if isinstance(p.get('script'),str) and bool(p.get('elevate'))==bool(elevate) and hashlib.sha256(p['script'].encode('utf-8')).hexdigest()==want:
            found.append(other)
            if len(found)>=limit: break
    return found

def pending_approval(token):
    """Reconstruct the exact stored action; never extend expiry or execute."""
    a=status(token)
    if a['state']!='pending' or a['expires']<=time.time():
        raise ValueError('Action is not pending or has expired; prepare a new request')
    result={'id':token,'host':a['host'],'action':a['action'],'expires':a['expires']}
    if a['action']=='shell':
        p=json.loads(a['container'])
        result.update(script=p['script'],elevated=p['elevate'],timeout=p['timeout'])
        with transaction() as db:
            fp=checked_stream_binding(db,token,a['host'],a['container'])
        if fp: result.update(stream_review(a['host'],p,fp))
        if a['host'] in NAS_HOSTS: result['title']='QNAP · POSIX sh (admin)'
    elif a['action'] in ('file_upload','file_download','file_page'):
        import file_ops
        p=json.loads(a['container'])
        reconstruct={'file_upload':file_ops.approval,'file_download':file_ops.download_approval,'file_page':file_ops.page_approval}[a['action']]
        result.update(reconstruct(token,a['host'],p))
    elif a['action']=='coolify_batch_update':
        from batch_ops import bound_plan, review
        with transaction() as db:
            result.update(review(token,bound_plan(db,token,a['container'])))
    elif a['action']=='coolify_update':
        p=json.loads(a['container'])
        result.update(title='Update '+p['service']['name'],service_uuid=p['uuid'],service=p['service'],before=p['before'],timeout=p['timeout'],
                      script='Coolify: Pull Latest Images & Restart (entire saved Compose stack). Follow exact Activity ID; verify containers, health and local image IDs.',
                      impact='Entire stack may restart, including databases. Coolify applies the saved configuration and may remove orphans; no rollback is automatic.')
    elif a['action']=='coolify_provision':
        from coolify_provision import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action']=='coolify_app_config':
        from coolify_app_config import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action']=='coolify_app_lifecycle':
        from coolify_app_lifecycle import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action']=='container_remove':
        from container_cleanup import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action']=='proxmox_power':
        from proxmox_power import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action']=='provider_secret_delivery':
        from provider_delivery import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action']=='qga_service_action':
        from proxmox_guest_action import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action'] in ('host_onboarding','host_offboarding'):
        from onboarding import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action']=='proxmox_vm_create':
        from proxmox_provision import review
        result.update(review(token,json.loads(a['container'])))
    elif a['action'] in ACTIONS:
        result['container']=container_id(a['container'])
    else:
        raise ValueError('Unsupported action')
    with transaction() as db:
        terms=queue_policy.details(db,token)
        result.update(renewal_record(db,token))
    if terms is not None: result['queue_review']=terms
    return result
