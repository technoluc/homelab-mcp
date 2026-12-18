"""Best-effort, bounded transition timings; no execution or report authority."""
import functools
import math
import secrets
import sqlite3
import threading
import time
from contextlib import closing

CAPACITY = 2048
# Conservative scope: monotonic differences are valid only in the same process.
# Across restart, persist the old marker but classify it as incomparable.
CLOCK = secrets.token_hex(16)
_lock = threading.Lock()
_dropped = 0


def _schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS latency_marks_v1 (
        kind TEXT NOT NULL, action_id TEXT NOT NULL, attempt INTEGER NOT NULL,
        clock TEXT NOT NULL, ns INTEGER NOT NULL,
        PRIMARY KEY(kind,action_id,attempt))""")
    db.execute("""CREATE TABLE IF NOT EXISTS latency_samples_v1 (
        id INTEGER PRIMARY KEY, operation TEXT NOT NULL, outcome TEXT NOT NULL,
        duration_ms INTEGER)""")


def _prune(db,table,key):
    # Internal literals only.
    db.execute(f"DELETE FROM {table} WHERE {key} <= COALESCE("
               f"(SELECT {key} FROM {table} ORDER BY {key} DESC LIMIT 1 OFFSET ?),0)",(CAPACITY,))


def _guard(fn):
    @functools.wraps(fn)
    def wrapped(db,*args):
        global _dropped
        # All hooks run inside the already-authorized state transition.
        # A normal instrumentation failure rolls back only its own savepoint.
        started=False
        try:
            db.execute("SAVEPOINT latency_observation")
            started=True
            _schema(db)
            fn(db,*args)
            db.execute("RELEASE latency_observation")
        except Exception:
            if started:
                try:
                    db.execute("ROLLBACK TO latency_observation")
                    db.execute("RELEASE latency_observation")
                except sqlite3.Error:
                    # Fatal database errors remain subject to the original
                    # outer transaction's failure semantics.
                    if not db.in_transaction:
                        raise
            with _lock:
                _dropped += 1
    return wrapped


def _mark(db,kind,token,attempt,now):
    db.execute("INSERT OR IGNORE INTO latency_marks_v1 VALUES (?,?,?,?,?)",
               (kind,token,attempt,CLOCK,now))
    _prune(db,"latency_marks_v1","rowid")


def _observe(db,kind,token,attempt,operation,now,consume=True):
    row=db.execute("SELECT clock,ns FROM latency_marks_v1 WHERE kind=? AND action_id=? AND attempt=?",
                   (kind,token,attempt)).fetchone()
    outcome="missing_start"
    duration=None
    if row:
        if row[0]!=CLOCK or now<row[1]:
            outcome="clock_incomparable"
        else:
            outcome="observed"
            duration=(now-row[1])//1_000_000
        if consume:
            db.execute("DELETE FROM latency_marks_v1 WHERE kind=? AND action_id=? AND attempt=?",
                       (kind,token,attempt))
    db.execute("INSERT INTO latency_samples_v1(operation,outcome,duration_ms) VALUES (?,?,?)",
               (operation,outcome,duration))
    _prune(db,"latency_samples_v1","id")


def enqueue(db,token):
    _enqueue_mark(db,token)
    # Wake the job workers after the enqueue commits (no more waiting for the next one-second poll).
    # Never let this optimisation affect the approval itself: the poll remains the fallback.
    try:
        import core
        core.request_worker_wake()
    except Exception:
        pass


@_guard
def _enqueue_mark(db,token):
    _mark(db,"enqueue",token,0,time.monotonic_ns())


@_guard
def claim(db,token):
    _observe(db,"enqueue",token,0,"enqueue_to_worker_claim",time.monotonic_ns())


@_guard
def terminal(db,token):
    _mark(db,"terminal",token,0,time.monotonic_ns())


@_guard
def reserve(db,token,attempt,manual):
    now=time.monotonic_ns()
    _observe(db,"terminal",token,0,
             "terminal_to_manual_reservation" if manual else "terminal_to_automatic_reservation",
             now,consume=False)
    # Prior attempt is superseded, never matched with a new callback.
    db.execute("DELETE FROM latency_marks_v1 WHERE kind='reservation' AND action_id=?",(token,))
    _mark(db,"reservation",token,attempt,now)


@_guard
def callback(db,token,attempt):
    _observe(db,"reservation",token,attempt,"reservation_to_recorded_callback",time.monotonic_ns())


def summary(limit=500):
    if type(limit) is not int or not 1<=limit<=CAPACITY:
        raise ValueError("Metric sample limit must be 1-2048")
    with _lock:
        dropped=_dropped
    import core
    try:
        with closing(core.connect()) as db:
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='latency_samples_v1'").fetchone()
            rows=db.execute("SELECT operation,outcome,duration_ms FROM latency_samples_v1 ORDER BY id DESC LIMIT ?",
                            (limit,)).fetchall() if exists else []
    except (sqlite3.Error,OSError):
        return {"collection_status":"partial","reason":"transition_metrics_unavailable","groups":[]}
    groups={}
    for operation,outcome,ms in rows:
        g=groups.setdefault(operation,{"values":[],"outcomes":{}})
        g["outcomes"][outcome]=g["outcomes"].get(outcome,0)+1
        if ms is not None:
            g["values"].append(ms)
    result=[]
    for operation,g in sorted(groups.items()):
        v=sorted(g["values"])
        n=len(v)
        result.append({"operation":operation,"samples":sum(g["outcomes"].values()),
                       "observed_count":n,"outcomes":g["outcomes"],
                       "p50_ms":v[math.ceil(n*.5)-1] if n else None,
                       "p95_ms":v[math.ceil(n*.95)-1] if n else None,
                       "max_ms":v[-1] if n else None})
    return {"collection_status":"ok","samples":len(rows),"capacity":CAPACITY,
            "dropped_this_process":dropped,"groups":result,
            "note":"Observed state-transition intervals only, not actual delivery. Missing or cross-process starts are excluded from percentiles. Queue claims only; expired unclaimed actions are not measured. Manual reservations include human delay. No IDs or payloads in aggregates."}
