"""Separate human review expiration from explicitly reviewed queue lifetime."""
import hashlib
import json
import os
import time

ENV = 'HOMELAB_APPROVED_QUEUE_SECONDS'
DEFAULT_SECONDS = 3600


def duration():
    value = os.getenv(ENV, str(DEFAULT_SECONDS))
    if not value.isascii() or not value.isdecimal():
        raise ValueError('Invalid approved queue lifetime')
    seconds = int(value)
    if not 1 <= seconds <= 2**53-1-int(time.time()):
        raise ValueError('Invalid approved queue lifetime')
    return seconds


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()


def exists(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='approved_queue_v1'").fetchone() is not None


def schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS approved_queue_v1 (
        id TEXT PRIMARY KEY, scope_sha256 TEXT NOT NULL, review_expires INTEGER NOT NULL,
        queue_seconds INTEGER NOT NULL, approved_at INTEGER, queue_expires INTEGER, mode TEXT)''')


def action(db, token):
    return db.execute('SELECT host,action,container,expires,state FROM actions WHERE id=?',(token,)).fetchone()


def record(db, token):
    if not exists(db): return None
    return db.execute('SELECT scope_sha256,review_expires,queue_seconds,approved_at,queue_expires,mode FROM approved_queue_v1 WHERE id=?',(token,)).fetchone()


def check(row, saved):
    if not row or digest(list(row[:3])) != saved[0]:
        raise ValueError('Reviewed action scope changed')
    if row[4]=='pending' and (row[3]!=saved[1] or saved[3] is not None):
        raise ValueError('Reviewed action lifetime changed')
    if row[4] in ('queued','executing') and (saved[3] is None or row[3]!=saved[4]):
        raise ValueError('Approved queue lifetime changed')


def review(db, token, *, now=None):
    """Called in the same writer transaction as the authenticated review.

    Freeze duration on first presentation, never extend the original deadline.
    Existing legacy approval capability becomes invalid once a new review is shown.
    """
    now = time.time() if now is None else now
    row=action(db,token)
    if not row or row[4]!='pending' or row[3]<=now:
        raise ValueError('Action is not pending or has expired')
    schema(db)
    saved=record(db,token)
    if saved is None:
        saved=(digest(list(row[:3])),row[3],duration(),None,None,None)
        db.execute('INSERT INTO approved_queue_v1 VALUES (?,?,?,?,?,?,?)',(token,*saved))
    check(row,saved)
    return evidence(saved)


def evidence(saved):
    return {'review_expires':saved[1],'queue_seconds':saved[2],
            'approved_at':saved[3],'queue_expires':saved[4],'mode':saved[5]}


def details(db,token):
    saved=record(db,token)
    return evidence(saved) if saved else None


def fingerprint(db,token,original):
    """For both private widget capability and web CSRF, keep legacy if no new review."""
    saved=record(db,token)
    if not saved: return original
    check(action(db,token),saved)
    return digest([original,*saved[:3]])


CHANNELS=('widget','web_review','server_cli','unknown')


def decision_table(db):
    db.execute('CREATE TABLE IF NOT EXISTS decision_log (id TEXT NOT NULL, decision TEXT NOT NULL, channel TEXT NOT NULL, decided_at INTEGER NOT NULL, PRIMARY KEY (id, decision))')


def record_decision(db,token,decision,channel):
    """Evidence only: which already-validated human channel decided, and when."""
    decision_table(db)
    db.execute('INSERT OR REPLACE INTO decision_log VALUES (?,?,?,?)',
               (token,decision,channel if channel in CHANNELS else 'unknown',int(time.time())))


def decision_for(db,token):
    decision_table(db)
    rows=db.execute('SELECT decision,channel,decided_at FROM decision_log WHERE id=? ORDER BY decided_at,rowid',(token,)).fetchall()
    if not rows: return None
    history=[dict(zip(('decision','channel','decided_at'),r)) for r in rows]
    return {**history[-1],'history':history} if len(history)>1 else history[0]


def transition(db,token,decision,*,now=None,channel='unknown'):
    """Only called after the original human authorization has been validated."""
    now=time.time() if now is None else now
    row=action(db,token)
    if not row or row[4]!='pending' or row[3]<=now or decision not in ('approve','reject','local'):
        raise ValueError('Action is not pending or has expired')
    record_decision(db,token,'reject' if decision=='reject' else 'approve',channel)
    saved=record(db,token)
    if saved: check(row,saved)
    if decision=='reject':
        db.execute("UPDATE actions SET state='rejected' WHERE id=?",(token,))
        return row[3]
    if not saved:
        # Legacy review/CLI unchanged, no inferred additional authority.
        db.execute('UPDATE actions SET state=? WHERE id=?',('executing' if decision=='local' else 'queued',token))
        return row[3]
    approved=int(now)
    deadline=row[3] if decision=='local' else approved+saved[2]
    mode='local' if decision=='local' else 'human_queue'
    db.execute('UPDATE approved_queue_v1 SET approved_at=?,queue_expires=?,mode=? WHERE id=?',(approved,deadline,mode,token))
    db.execute('UPDATE actions SET state=?,expires=? WHERE id=?',('executing' if decision=='local' else 'queued',deadline,token))
    return deadline


def verify_execution(db,token,host,kind,raw):
    saved=record(db,token)
    if saved:
        row=action(db,token)
        check(row,saved)
        if row[4]!='executing' or tuple(row[:3])!=(host,kind,raw):
            raise ValueError('Approved execution scope changed')
