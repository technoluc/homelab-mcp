"""Owner-confirmed exact transfer-session control outside execution worker lanes."""
import hashlib
import hmac
import json
import re
import secrets
import time
from pathlib import Path

ID = re.compile(r'[A-Za-z0-9_-]{32}\Z')
NONCE = re.compile(r'[A-Za-z0-9_-]{43}\Z')
STOP_STATES = ('executing','failed_or_unknown')


def digest(value):
    return hashlib.sha256(json.dumps(value,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()


def schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS transfer_sessions_v1 (
        id TEXT PRIMARY KEY, host TEXT NOT NULL, scope_sha256 TEXT NOT NULL, secret TEXT NOT NULL,
        created INTEGER NOT NULL, requested_at INTEGER, observed_phase TEXT, observed_at INTEGER,
        remote_requested INTEGER)''')
    db.execute('''CREATE TABLE IF NOT EXISTS transfer_stop_tokens_v1 (
        id TEXT PRIMARY KEY, digest TEXT NOT NULL, state TEXT NOT NULL, expires INTEGER NOT NULL)''')


def record(db,token):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='transfer_sessions_v1'").fetchone(): return None
    return db.execute('SELECT host,scope_sha256,secret,created,requested_at,observed_phase,observed_at,remote_requested FROM transfer_sessions_v1 WHERE id=?',(token,)).fetchone()


def action(db,token):
    return db.execute('SELECT host,action,container,state FROM actions WHERE id=?',(token,)).fetchone()


def checked(db,token):
    if not isinstance(token,str) or not ID.fullmatch(token): raise ValueError('Invalid transfer identity')
    a=action(db,token);r=record(db,token)
    if not a or a[1]!='file_page' or not r or r[0]!=a[0] or r[1]!=digest(list(a[:3])):
        return None,None
    return a,r


def register(transaction,token,host,config):
    if not isinstance(token,str) or not ID.fullmatch(token): raise ValueError('Invalid transfer identity')
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE');schema(db)
        a=action(db,token)
        if not a or a[0]!=host or a[1]!='file_page' or a[3]!='executing' or json.loads(a[2])!=config or '_control' in config:
            raise ValueError('Transfer scope not confirmed')
        nonce=secrets.token_urlsafe(32)
        db.execute('INSERT INTO transfer_sessions_v1 VALUES (?,?,?,?,?,NULL,NULL,NULL,NULL)',(token,host,digest(list(a[:3])),nonce,int(time.time())))
    return {'id':token,'nonce':nonce}


def summary(db,token):
    a,r=checked(db,token)
    if not r: return None
    return {'id':token,'phase':r[5] or 'unconfirmed','observed_at':r[6],
            'requested_at':r[4],'remote_stop_requested':bool(r[7]) if r[7] is not None else None,
            'can_stop':a[3] in STOP_STATES and r[5]!='closed'}


def remote_source():
    return Path(__file__).with_name('transfer_session_remote.py').read_text()


def remote_request(host,token,secret,operation):
    import core
    code=remote_source()+"\nimport sys\nprint(json.dumps(control_session(*sys.argv[1:])))\n"
    result=core.run(host,['python3','-c',code,token,secret,operation],timeout=12)
    if result.get('exit_code')!=0 or result.get('truncated'): raise ValueError('Remote session control not confirmed')
    return json.loads(result['output'])


def observe(transaction,token,value):
    if (not isinstance(value,dict) or value.get('id')!=token or value.get('phase') not in ('missing','starting','ready','closed')
            or type(value.get('stop_requested')) is not bool):
        raise ValueError('Invalid remote session evidence')
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        a,r=checked(db,token)
        if not r: raise ValueError('Transfer scope changed')
        if r[5]!='closed':
            db.execute('UPDATE transfer_sessions_v1 SET observed_phase=?,observed_at=?,remote_requested=? WHERE id=?',
                       (value['phase'],int(time.time()),int(value['stop_requested']),token))
        return summary(db,token)


def query(transaction,token,remote=remote_request):
    with transaction() as db:
        a,r=checked(db,token)
        if not r: return {'id':token,'phase':'unavailable','can_stop':False}
        if r[5]=='closed': return summary(db,token)
    try: return observe(transaction,token,remote(r[0],token,r[2],'status'))
    except Exception:
        with transaction() as db: value=summary(db,token)
        return {**(value or {'id':token,'can_stop':False}),'query_status':'unconfirmed'}


def capability(token,a,r,state,expires,nonce):
    return digest([token,a[0],a[1],r[1],r[2],state,expires,nonce])


def offer(transaction,token):
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        a,r=checked(db,token)
        if not r or a[3] not in STOP_STATES or r[5]=='closed': return {'id':token,'status':'not_stoppable'},None
        schema(db)
        nonce=secrets.token_urlsafe(32);expires=int(time.time())+120
        db.execute('DELETE FROM transfer_stop_tokens_v1 WHERE expires<=?',(int(time.time()),))
        db.execute('INSERT OR REPLACE INTO transfer_stop_tokens_v1 VALUES (?,?,?,?)',(token,capability(token,a,r,a[3],expires,nonce),a[3],expires))
        return {'id':token,'status':'ready','host':a[0],'action':'file_page','expected_state':a[3],'expires':expires},nonce


def confirm(transaction,token,nonce,remote=remote_request):
    if not isinstance(nonce,str) or not NONCE.fullmatch(nonce): raise ValueError('Invalid stop capability')
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        a,r=checked(db,token)
        if not r: raise ValueError('Transfer scope not confirmed')
        saved=db.execute('SELECT digest,state,expires FROM transfer_stop_tokens_v1 WHERE id=?',(token,)).fetchone()
        if not saved or saved[2]<=time.time() or not hmac.compare_digest(saved[0],capability(token,a,r,saved[1],saved[2],nonce)):
            raise ValueError('Invalid or already used stop capability')
        db.execute('DELETE FROM transfer_stop_tokens_v1 WHERE id=?',(token,))
        if r[5]=='closed': return {'id':token,'status':'session_closed','session':summary(db,token)}
        if a[3]!=saved[1] or a[3] not in STOP_STATES: return {'id':token,'status':'not_stoppable'}
        db.execute('UPDATE transfer_sessions_v1 SET requested_at=? WHERE id=?',(int(time.time()),token))
    # Separate SSH control path; never enqueue behind the session being stopped.
    try:
        value=observe(transaction,token,remote(r[0],token,r[2],'stop'))
        state='session_closed' if value['phase']=='closed' else 'stop_requested' if value['phase'] in ('starting','ready') and value['remote_stop_requested'] else 'stop_unconfirmed'
        return {'id':token,'status':state,'session':value}
    except Exception:
        with transaction() as db: value=summary(db,token)
        return {'id':token,'status':'stop_unconfirmed','session':value}


def finish(transaction,token,result):
    # Only the standalone remote wrapper emits this exact marker after it
    # closed the HTTP listener, source descriptors and session watcher.
    if result.get('exit_code') in (124,255) or not isinstance(result.get('output'),str): return None
    if ('TRANSFER_CONTROL_CLOSED: '+token) not in result['output'].splitlines(): return None
    with transaction() as db:
        db.execute('BEGIN IMMEDIATE')
        a,r=checked(db,token)
        if not r: return None
        db.execute("UPDATE transfer_sessions_v1 SET observed_phase='closed',observed_at=? WHERE id=?",(int(time.time()),token))
        return summary(db,token)
