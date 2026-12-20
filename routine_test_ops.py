"""Owner-scoped tests of exact, already-built Homelab candidate images.

No caller command, source checkout, build, pull, bind mount or deployment.
The configured image must be trusted, secret-free, and on an owner-approved
isolated builder. Docker isolation is not a general hostile-code sandbox.
"""
import hashlib
import json
import os
import re
import secrets
import time
import uuid

import core
import routine_ops as ledger

ACTION = 'routine_image_test'
ENV = 'HOMELAB_ROUTINE_TEST_POLICY'
PROFILE = 'homelab_packaged_web_review'
PREFIX = 'HOMELAB_TEST_RESULT '
IMAGE = re.compile(r'sha256:[a-f0-9]{64}\Z')
GIT = re.compile(r'[a-f0-9]{40}\Z')
# Use the local daemon, never a remote Docker context. Control calls have
# their own short timeout; the owner specifies the actual test wait/resources.
PROGRAM = r'''import json,re,subprocess,sys
s=json.loads(sys.argv[1]); action=sys.argv[2]
proof={'action_id':action,'image_id':s['image_id'],'revision':s['revision'],'tree':s['tree'],
       'profile':s['profile'],'container_id':None,'configuration_checked':False,
       'test_exit_code':None,'removed':False,'status':'preflight_refused'}
name='homelab-routine-test-'+action
label='__LABEL_PREFIX__.routine-test'
docker=['docker','--host=unix:///var/run/docker.sock']
command=['-m','unittest','runtime_web_review','-v']
owned=False; force=False

def call(*args):
    return subprocess.check_output(docker+list(args),stderr=subprocess.DEVNULL,timeout=15,text=True).strip()
def inspect(kind,ident):
    rows=json.loads(call(kind,'inspect',ident))
    if len(rows)!=1: raise ValueError('inspect identity')
    return rows[0]
def identity(c):
    return (c.get('Id')==proof['container_id'] and c.get('Image')==s['image_id'] and
            c.get('Name')=='/'+name and (c.get('Config',{}).get('Labels') or {}).get(label)==action)
try:
    if not re.fullmatch(r'[A-Za-z0-9_-]{32}',action) or not re.fullmatch(r'sha256:[a-f0-9]{64}',s['image_id']) or s['profile']!='homelab_packaged_web_review':
        raise ValueError('scope')
    info=json.loads(call('info','--format','{{json .}}'))
    if info.get('OSType')!='linux' or not all(info.get(k) is True for k in ('MemoryLimit','SwapLimit','CpuCfsQuota','PidsLimit')):
        raise ValueError('resource enforcement unavailable')
    image=inspect('image',s['image_id']);config=image['Config'];labels=config.get('Labels') or {}
    if (image.get('Id')!=s['image_id'] or image.get('Os')!='linux' or config.get('Volumes') or
            labels.get('org.opencontainers.image.revision')!=s['revision'] or
            labels.get('__LABEL_PREFIX__.source-tree')!=s['tree']):
        raise ValueError('image identity, provenance or volumes')
    mem=str(s['memory_bytes']);cpu=s['cpu_millis'];cpus=f'{cpu//1000}.{cpu%1000:03d}'
    tmp='rw,noexec,nosuid,nodev,size='+str(s['tmpfs_bytes'])+',mode=1777'
    proof['status']='creation_unconfirmed'
    cid=call('create','--pull=never','--name',name,'--label',label+'='+action,
             '--network=none','--ipc=private','--restart=no','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges=true',
             '--user=10001:10001','--memory='+mem,'--memory-swap='+mem,'--cpus='+cpus,
             '--pids-limit='+str(s['pids_limit']),'--tmpfs','/tmp:'+tmp,'--no-healthcheck',
             '--log-driver=none','--workdir=/app','--env=HOME=/tmp','--env=DATA_DIR=/tmp/homelab-data',
             '--env=XDG_DATA_HOME=/tmp/homelab-oauth','--env=PYTHONDONTWRITEBYTECODE=1',
             '--env=PYTHONUNBUFFERED=1','--entrypoint=python',s['image_id'],*command)
    if not re.fullmatch(r'[a-f0-9]{64}',cid): raise ValueError('container identity')
    proof['container_id']=cid
    c=inspect('container',cid)
    if not identity(c): raise ValueError('container identity')
    owned=True;proof['status']='configuration_refused'
    h=c['HostConfig'];cfg=c['Config']
    opts={v.replace(':','=',1) for v in h.get('SecurityOpt') or []}
    mounts=c.get('Mounts') or []
    if (h.get('NetworkMode')!='none' or h.get('Privileged') is not False or h.get('ReadonlyRootfs') is not True or
        set(h.get('CapDrop') or [])!={'ALL'} or h.get('CapAdd') or opts!={'no-new-privileges=true'} or
        h.get('Binds') or h.get('Mounts') or h.get('Devices') or h.get('DeviceRequests') or h.get('VolumesFrom') or
        h.get('PortBindings') or h.get('PublishAllPorts') or h.get('PidMode') not in ('',None,'private') or h.get('IpcMode')!='private' or
        (h.get('RestartPolicy') or {}).get('Name')!='no' or h.get('AutoRemove') is not False or
        (cfg.get('Healthcheck') or {}).get('Test') not in (None,['NONE']) or
        any(m.get('Type')!='tmpfs' or m.get('Destination')!='/tmp' for m in mounts) or
        h.get('Memory')!=s['memory_bytes'] or h.get('MemorySwap')!=s['memory_bytes'] or h.get('NanoCpus')!=cpu*1000000 or
        h.get('PidsLimit')!=s['pids_limit'] or set((h.get('Tmpfs') or {}).keys())!={'/tmp'} or
        set(h['Tmpfs']['/tmp'].split(','))!=set(tmp.split(',')) or cfg.get('User')!='10001:10001' or
        cfg.get('Entrypoint')!=['python'] or cfg.get('Cmd')!=command or cfg.get('WorkingDir')!='/app' or
        c['State'].get('Status')!='created'):
        raise ValueError('unexpected container configuration')
    proof['configuration_checked']=True;proof['status']='execution_unconfirmed';force=True
    try:
        result=subprocess.run(docker+['start','--attach',cid],stdin=subprocess.DEVNULL,timeout=s['timeout'])
    except subprocess.TimeoutExpired:
        proof['status']='test_timeout'
    else:
        c=inspect('container',cid)
        state=c['State']
        if identity(c) and state.get('Status')=='exited' and state.get('Running') is False and type(state.get('ExitCode')) is int:
            force=False;proof['test_exit_code']=state['ExitCode']
            if result.returncode==state['ExitCode'] and state.get('OOMKilled') is False and not state.get('Error'):
                proof['status']='tests_passed' if state['ExitCode']==0 else 'tests_failed'
except Exception:
    pass
finally:
    if owned:
        try:
            # Never remove by name, search, or prune. Recheck exact identity.
            if identity(inspect('container',proof['container_id'])):
                args=['rm']+(['--force'] if force else [])+[proof['container_id']]
                proof['removed']=call(*args)==proof['container_id']
        except Exception:
            pass
        if not proof['removed']: proof['status']='cleanup_unconfirmed'
    print('\nHOMELAB_TEST_RESULT '+json.dumps(proof),flush=True)
    sys.exit(0 if proof['status']=='tests_passed' and proof['removed'] else 1 if proof['status']=='tests_failed' and proof['removed'] else 125)
'''

# Container labels use the owner's prefix (instance.label_prefix); the recipe
# digest therefore depends on it, deterministically.
PROGRAM = PROGRAM.replace('__LABEL_PREFIX__', core.CONFIG['instance']['label_prefix'])


def recipe_digest():
    return hashlib.sha256(PROGRAM.encode()).hexdigest()


def rules(hosts, raw=None):
    raw=os.getenv(ENV,'') if raw is None else raw
    parsed=json.loads(raw) if raw else []
    fields={'id','host','image_id','revision','tree','timeout','queue_seconds','memory_bytes','cpu_millis','pids_limit','tmpfs_bytes'}
    if not isinstance(parsed,list): raise ValueError('Expected owner image-test policy list')
    result=[]; ids=set()
    for r in parsed:
        if not isinstance(r,dict) or set(r)!=fields: raise ValueError('Invalid image-test policy fields')
        if (not isinstance(r['id'],str) or not ledger.NAME.fullmatch(r['id']) or r['id'] in ids or
                not isinstance(r['host'],str) or r['host'] not in hosts or not isinstance(r['image_id'],str) or not IMAGE.fullmatch(r['image_id']) or
                any(not isinstance(r[k],str) or not GIT.fullmatch(r[k]) for k in ('revision','tree'))):
            raise ValueError('Invalid exact image-test scope')
        if (any(type(r[k]) is not int or not 1<=r[k]<=2**53-1 for k in fields-{'id','host','image_id','revision','tree'}) or
                r['queue_seconds']+int(time.time())>2**53-1 or r['timeout']+120>2**53-1 or r['cpu_millis']>(2**63-1)//1000000 or r['tmpfs_bytes']>r['memory_bytes']):
            raise ValueError('Invalid owner image-test resource or lifetime policy')
        ids.add(r['id']);result.append(r)
    return result


def scope(policy_id,hosts):
    for rule in rules(hosts):
        if rule['id']==policy_id:
            return {**rule,'schema':1,'kind':ACTION,'profile':PROFILE,'policy_id':policy_id,
                    'policy_sha256':ledger.digest(rule),'recipe_sha256':recipe_digest()}
    raise ValueError('No matching owner image-test policy; use human-reviewed route')


def evidence(body):
    return {k:body[k] for k in ('policy_id','policy_sha256','recipe_sha256','host','image_id','revision','tree','profile',
                               'memory_bytes','cpu_millis','pids_limit','tmpfs_bytes','timeout')} | {'mode':'owner_policy'}


def request(policy_id,request_key):
    import core
    import latency_ops
    key=uuid.UUID(request_key)
    if key.version!=4 or str(key)!=request_key: raise ValueError('Expected canonical UUIDv4 request key')
    with core.transaction() as db:
        db.execute('BEGIN IMMEDIATE');ledger.schema(db)
        old=db.execute('SELECT r.action_id,r.scope_digest,a.host,a.container,a.state,a.action FROM routine_requests_v1 r JOIN actions a ON a.id=r.action_id WHERE r.request_key=?',(request_key,)).fetchone()
        if old:
            token,fp,host,raw,state,kind=old;body=json.loads(raw)
            if kind!=ACTION or body.get('policy_id')!=policy_id or body.get('host')!=host or ledger.digest(body)!=fp:
                raise ValueError('Request key already bound to another immutable scope')
            return {'id':token,'state':state,'authorization':evidence(body),'existing':True}
        body=scope(policy_id,core.managed_hosts());token=secrets.token_urlsafe(24)
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)',(token,body['host'],json.dumps(body),ACTION,int(time.time())+body['queue_seconds'],'queued',''))
        db.execute('INSERT INTO routine_requests_v1 VALUES (?,?,?,?)',(request_key,token,ledger.digest(body),json.dumps(evidence(body))))
        latency_ops.enqueue(db,token)
    return {'id':token,'state':'queued','authorization':evidence(body),'existing':False,'note':'Authorized by configured owner policy; not yet executed.'}


def execute(token,host,raw):
    import core
    try:
        body=json.loads(raw)
        with core.transaction() as db:
            row=db.execute('SELECT scope_digest FROM routine_requests_v1 WHERE action_id=?',(token,)).fetchone()
        if not row or row[0]!=ledger.digest(body) or scope(body["policy_id"],core.managed_hosts())!=body or body['host']!=host:
            raise ValueError('scope changed')
    except (ValueError,TypeError,KeyError,AttributeError):
        return {'exit_code':125,'output':'Owner policy unavailable or changed; no remote command started.','outcome':'policy_not_confirmed_before_execution'}
    result=core.run(host,['python3','-c',PROGRAM,json.dumps(body),token],elevate=True,timeout=body['timeout']+120)
    try:
        line=result['output'].splitlines()[-1]
        if not line.startswith(PREFIX): raise ValueError('No terminal proof')
        proof=json.loads(line[len(PREFIX):])
        if (proof.get('action_id')!=token or any(proof.get(k)!=body[k] for k in ('image_id','revision','tree','profile')) or
                proof.get('configuration_checked') is not True or proof.get('removed') is not True or
                not isinstance(proof.get('container_id'),str) or not ledger.SHA.fullmatch(proof['container_id']) or
                type(proof.get('test_exit_code')) is not int): raise ValueError('Unconfirmed execution or cleanup')
        passed=proof['test_exit_code']==0 and proof.get('status')=='tests_passed' and result['exit_code']==0
        failed=proof['test_exit_code']!=0 and proof.get('status')=='tests_failed' and result['exit_code']==1
        if not (passed or failed): raise ValueError('Conflicting execution proof')
    except (ValueError,TypeError,KeyError,IndexError,AttributeError):
        return dict(result,exit_code=result.get('exit_code') or 125,outcome='isolated_image_test_unconfirmed')
    return dict(result,verification=proof,outcome='isolated_image_tests_passed' if passed else 'isolated_image_tests_failed')
