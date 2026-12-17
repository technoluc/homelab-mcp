"""Human-only withdrawal of an exact queued transfer, before worker claim.

Use the same SQLite transaction as the original worker. No remote process
control, no new job, no replay, and no new configuration.
"""
import hashlib
import hmac
import json
import re
import secrets
import time

ID = re.compile(r"[A-Za-z0-9_-]{32}")
NONCE = re.compile(r"[A-Za-z0-9_-]{43}")
KINDS = {"file_page", "file_download", "file_upload"}


def _row(db, action_id):
    return db.execute("SELECT host,action,container,expires,state FROM actions WHERE id=?",
                      (action_id,)).fetchone()


def _table(db):
    db.execute("CREATE TABLE IF NOT EXISTS transfer_cancel_tokens (id TEXT PRIMARY KEY, digest TEXT NOT NULL)")


def _digest(action_id, row, nonce):
    # Bind the original exact persisted scope including expiry; no plaintext
    # nonce or raw scope is copied into the cancellation table.
    material=json.dumps([action_id,*row[:4],nonce],ensure_ascii=True,separators=(",",":"))
    return hashlib.sha256(material.encode()).hexdigest()


def offer(transaction, action_id):
    """Issue a one-use widget-only capability for an unclaimed transfer."""
    if not isinstance(action_id,str) or not ID.fullmatch(action_id):
        raise ValueError("Invalid action identity")
    with transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        row=_row(db,action_id)
        if not row or row[1] not in KINDS or row[4]!="queued" or row[3]<=time.time():
            return {"id":action_id,"status":"not_queued"},None
        _table(db)
        db.execute("""DELETE FROM transfer_cancel_tokens WHERE id NOT IN
                      (SELECT id FROM actions WHERE state='queued' AND expires>?)""",(int(time.time()),))
        nonce=secrets.token_urlsafe(32)
        db.execute("INSERT OR REPLACE INTO transfer_cancel_tokens VALUES (?,?)",
                   (action_id,_digest(action_id,row,nonce)))
        return {"id":action_id,"status":"ready","host":row[0],"action":row[1],"expires":row[3]},nonce


def confirm(transaction, action_id, nonce):
    """Atomically withdraw the original queued approval; never kill active work."""
    if not isinstance(action_id,str) or not ID.fullmatch(action_id) or not isinstance(nonce,str) or not NONCE.fullmatch(nonce):
        raise ValueError("Invalid cancellation capability")
    with transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        _table(db)
        row=_row(db,action_id)
        saved=db.execute("SELECT digest FROM transfer_cancel_tokens WHERE id=?",(action_id,)).fetchone()
        if (not row or row[1] not in KINDS or not saved
                or not hmac.compare_digest(saved[0],_digest(action_id,row,nonce))):
            raise ValueError("Invalid or already used cancellation capability")
        db.execute("DELETE FROM transfer_cancel_tokens WHERE id=?",(action_id,))
        if row[4]!="queued" or row[3]<=time.time():
            return {"id":action_id,"status":"not_queued","state":row[4]}
        # Preserve the existing terminal vocabulary for legacy consumers and
        # rollback. The result explicitly distinguishes withdrawal from an
        # initial rejection and from failed or remotely interrupted execution.
        result={"outcome":"cancelled_before_execution",
                "output":"Owner withdrew the queued transfer before execution. No remote command was sent."}
        changed=db.execute("UPDATE actions SET state='rejected',result=? WHERE id=? AND state='queued'",
                           (json.dumps(result),action_id)).rowcount
        if changed!=1:
            raise RuntimeError("Cancellation claim not confirmed")
        return {"id":action_id,"status":"cancelled_before_execution","state":"rejected"}


# Generic withdrawal is separate from the legacy transfer callback contract.
# It never signals a process and never creates, renews or approves an action.
def _action_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS action_cancel_tokens (
        id TEXT PRIMARY KEY, digest TEXT NOT NULL, expected_state TEXT NOT NULL)""")


def _action_digest(action_id, row, state, nonce):
    material=json.dumps([action_id,*row[:4],state,nonce],ensure_ascii=True,separators=(",",":"))
    return hashlib.sha256(material.encode()).hexdigest()


def offer_action(transaction, action_id):
    """Bind the exact original scope AND pending/queued state for human review."""
    if not isinstance(action_id,str) or not ID.fullmatch(action_id):
        raise ValueError("Invalid action identity")
    with transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        row=_row(db,action_id)
        if not row or row[4] not in ("pending","queued") or row[3]<=time.time():
            return {"id":action_id,"status":"not_withdrawable"},None
        _action_table(db)
        db.execute("""DELETE FROM action_cancel_tokens WHERE id NOT IN
                      (SELECT id FROM actions WHERE state IN ('pending','queued') AND expires>?)""",(int(time.time()),))
        nonce=secrets.token_urlsafe(32)
        db.execute("INSERT OR REPLACE INTO action_cancel_tokens VALUES (?,?,?)",
                   (action_id,_action_digest(action_id,row,row[4],nonce),row[4]))
        return {"id":action_id,"status":"ready","host":row[0],"action":row[1],
                "expires":row[3],"expected_state":row[4]},nonce


def confirm_action(transaction, action_id, nonce, channel='widget'):
    if not isinstance(action_id,str) or not ID.fullmatch(action_id) or not isinstance(nonce,str) or not NONCE.fullmatch(nonce):
        raise ValueError("Invalid cancellation capability")
    with transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        _action_table(db)
        row=_row(db,action_id)
        saved=db.execute("SELECT digest,expected_state FROM action_cancel_tokens WHERE id=?",(action_id,)).fetchone()
        if (not row or not saved or saved[1] not in ("pending","queued")
                or not hmac.compare_digest(saved[0],_action_digest(action_id,row,saved[1],nonce))):
            raise ValueError("Invalid or already used cancellation capability")
        db.execute("DELETE FROM action_cancel_tokens WHERE id=?",(action_id,))
        if row[4]!=saved[1] or row[3]<=time.time():
            return {"id":action_id,"status":"not_withdrawable","state":row[4]}
        outcome="rejected_before_approval" if row[4]=="pending" else "cancelled_before_execution"
        result={"outcome":outcome,"output":"Owner rejected the pending action." if row[4]=="pending"
                else "Owner withdrew the queued action before execution. No remote command was sent."}
        changed=db.execute("UPDATE actions SET state='rejected',result=? WHERE id=? AND state=?",
                           (json.dumps(result),action_id,saved[1])).rowcount
        if changed==1:
            import queue_policy
            queue_policy.record_decision(db,action_id,'withdraw' if saved[1]=='queued' else 'reject',channel)
        if changed!=1:
            raise RuntimeError("Cancellation claim not confirmed")
        # Old native approval/transfer capabilities cannot be reused.
        for table in ("approval_tokens","transfer_cancel_tokens"):
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
                db.execute("DELETE FROM "+table+" WHERE id=?",(action_id,))
        return {"id":action_id,"status":outcome,"state":"rejected"}
