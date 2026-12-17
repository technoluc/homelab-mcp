"""Bounded, redacted server-side timing samples; never execution authority."""
import contextvars
import functools
import inspect
import math
import re
import sqlite3
import threading
import time
from contextlib import closing

CAPACITY=2048
LAYERS={"tool","ssh","job","api"}
OUTCOMES={"returned","raised","partial","timeout","failed","busy","succeeded","unknown"}
_LABEL=re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_dropped=0
_lock=threading.Lock()


def _db():
    import core
    core.DATA.mkdir(parents=True,exist_ok=True)
    return sqlite3.connect(core.DATA/"performance.db",timeout=.1)


def _schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS samples_v1 (
        id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, layer TEXT NOT NULL,
        operation TEXT NOT NULL, outcome TEXT NOT NULL, duration_ms INTEGER NOT NULL)""")


def record(layer,operation,outcome,elapsed):
    # Labels come from fixed code, not invocation arguments, URLs, hosts or logs.
    global _dropped
    try:
        if layer not in LAYERS or not _LABEL.fullmatch(operation) or outcome not in OUTCOMES:
            raise ValueError("Invalid metric label")
        milliseconds=max(0,round(elapsed*1000))
        with closing(_db()) as db, db:
            _schema(db)
            db.execute("INSERT INTO samples_v1(ts,layer,operation,outcome,duration_ms) VALUES (?,?,?,?,?)",
                       (int(time.time()),layer,operation,outcome,milliseconds))
            db.execute("DELETE FROM samples_v1 WHERE id <= COALESCE((SELECT id FROM samples_v1 ORDER BY id DESC LIMIT 1 OFFSET ?),0)",(CAPACITY,))
    except Exception:
        # A metrics failure must not change an action result or trigger replay.
        with _lock:
            _dropped+=1


def classify(result,layer=None):
    if not isinstance(result,dict):
        return "returned"
    if layer=="api":
        if result.get("reason")=="connection_timeout":
            return "timeout"
        if result.get("status") in ("failed","partial","unknown"):
            return result["status"]
    if result.get("exit_code")==124:
        return "timeout"
    if result.get("state")=="failed_or_unknown":
        return "unknown"
    if result.get("collection_status") in ("partial","not_started"):
        return "partial"
    # Some tool projections (e.g. infra_refresh) expose coverage as status.
    # Do not infer success from status=ok or from a generic returned result.
    if layer=="tool" and result.get("status")=="partial":
        return "partial"
    if result.get("collection_status")=="busy":
        return "busy"
    if type(result.get("exit_code")) is int and result["exit_code"]!=0:
        return "failed"
    if result.get("state")=="succeeded":
        return "succeeded"
    return "returned"


# Outermost public tool of the current call; lets the audit name fixed diagnostics.
CURRENT_TOOL=contextvars.ContextVar("homelab_current_tool",default=None)


def measured(layer,operation=None):
    def decorate(fn):
        label=operation or fn.__name__
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def wrapped_async(*args,**kwargs):
                started=time.monotonic()
                outcome="raised"
                marker=CURRENT_TOOL.set(label) if layer=="tool" and CURRENT_TOOL.get() is None else None
                try:
                    result=await fn(*args,**kwargs)
                    outcome=classify(result,layer)
                    return result
                finally:
                    if marker is not None: CURRENT_TOOL.reset(marker)
                    record(layer,label,outcome,time.monotonic()-started)
            return wrapped_async
        @functools.wraps(fn)
        def wrapped(*args,**kwargs):
            started=time.monotonic()
            outcome="raised"
            marker=CURRENT_TOOL.set(label) if layer=="tool" and CURRENT_TOOL.get() is None else None
            try:
                result=fn(*args,**kwargs)
                outcome=classify(result,layer)
                return result
            finally:
                if marker is not None: CURRENT_TOOL.reset(marker)
                record(layer,label,outcome,time.monotonic()-started)
        return wrapped
    return decorate


def summary(limit=500):
    if type(limit) is not int or not 1<=limit<=CAPACITY:
        raise ValueError("Metric sample limit must be 1-2048")
    try:
        with closing(_db()) as db:
            _schema(db)
            rows=db.execute("SELECT ts,layer,operation,outcome,duration_ms FROM samples_v1 ORDER BY id DESC LIMIT ?",(limit,)).fetchall()
    except (sqlite3.Error,OSError):
        return {"collection_status":"partial","reason":"metrics_unavailable","groups":[]}
    groups={}
    for ts,layer,op,outcome,ms in rows:
        g=groups.setdefault((layer,op),{"durations":[],"outcomes":{}})
        g["durations"].append(ms)
        g["outcomes"][outcome]=g["outcomes"].get(outcome,0)+1
    result=[]
    for (layer,op),g in sorted(groups.items()):
        values=sorted(g["durations"])
        n=len(values)
        result.append({"layer":layer,"operation":op,"samples":n,"p50_ms":values[math.ceil(n*.5)-1],
                       "p95_ms":values[math.ceil(n*.95)-1],"max_ms":values[-1],"outcomes":g["outcomes"]})
    with _lock:
        dropped=_dropped
    return {"collection_status":"ok","samples":len(rows),"capacity":CAPACITY,
            "oldest_timestamp":rows[-1][0] if rows else None,"latest_timestamp":rows[0][0] if rows else None,
            "dropped_this_process":dropped,"groups":result,
            "note":"Completed server-side function samples, including validation errors and nested layers. Returned is not verified success. No payloads or identifiers. Not client/transport/queue latency; layers overlap, do not add. Missing or interrupted samples are not evidence of success. Timing excludes metric write overhead."}


# Separate bounded auth samples: hostile traffic must not evict ordinary tool timings.
# Fixed code-owned labels only; never persist caller identity, tokens, exception text,
# paths, headers, OAuth parameters, URLs or trace identifiers.
AUTH_CAPACITY=2048
AUTH_OUTCOMES={
    "access":frozenset(("local_reference_rejected","family_unavailable","upstream_not_validated","validated","validation_error","interrupted")),
    "owner_verifier":frozenset(("jwt_not_validated","owner_rejected","time_claim_rejected","validated","verification_error","interrupted")),
    "refresh_lookup":frozenset(("reference_unavailable","available","lookup_error","interrupted")),
    "explicit_refresh":frozenset(("local_grant_rejected","scope_rejected","exchanged","upstream_grant_rejected","upstream_transport_error","exchange_error","interrupted")),
    "transparent_refresh":frozenset(("refreshed","upstream_grant_rejected","upstream_transport_error","refresh_error","interrupted")),
}
_auth_dropped=0


def record_auth(operation,outcome,elapsed):
    global _auth_dropped
    try:
        if operation not in AUTH_OUTCOMES or outcome not in AUTH_OUTCOMES[operation]:
            raise ValueError("Invalid auth metric label")
        with closing(_db()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS auth_samples_v1 (
                id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, operation TEXT NOT NULL,
                outcome TEXT NOT NULL, duration_ms INTEGER NOT NULL)""")
            db.execute("INSERT INTO auth_samples_v1(ts,operation,outcome,duration_ms) VALUES (?,?,?,?)",
                       (int(time.time()),operation,outcome,max(0,round(elapsed*1000))))
            db.execute("DELETE FROM auth_samples_v1 WHERE id <= COALESCE((SELECT id FROM auth_samples_v1 ORDER BY id DESC LIMIT 1 OFFSET ?),0)",(AUTH_CAPACITY,))
    except Exception:
        with _lock:
            _auth_dropped+=1


def auth_summary(limit=500):
    if type(limit) is not int or not 1<=limit<=AUTH_CAPACITY:
        raise ValueError("Auth metric sample limit must be 1-2048")
    note=("Server-observed auth stages only; stages overlap, counts are not unique requests. "
          "Missing evidence is not success or a provider outage. Local reference rejection does not distinguish expiration from invalid signature; "
          "family unavailable does not distinguish revocation from missing/expired storage. "
          "Transport errors are observed only when propagated by upstream. No inference about requests that never reached this server. "
          "Timing excludes metric writes; no credentials, payloads or identifiers.")
    with _lock:
        dropped=_auth_dropped
    try:
        with closing(_db()) as db:
            # No schema initialization on read: absent table means no samples recorded.
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='auth_samples_v1'").fetchone()
            rows=db.execute("SELECT ts,operation,outcome,duration_ms FROM auth_samples_v1 ORDER BY id DESC LIMIT ?",(limit,)).fetchall() if exists else []
    except (sqlite3.Error,OSError):
        return {"collection_status":"partial","reason":"auth_metrics_unavailable","groups":[],"dropped_this_process":dropped,"note":note}
    groups={}
    for ts,operation,outcome,ms in rows:
        # Keep the projection closed over the fixed vocabulary even on old/corrupt data.
        if operation not in AUTH_OUTCOMES or outcome not in AUTH_OUTCOMES[operation]:
            continue
        group=groups.setdefault(operation,{"durations":[],"outcomes":{}})
        group["durations"].append(ms)
        group["outcomes"][outcome]=group["outcomes"].get(outcome,0)+1
    result=[]
    for operation,group in sorted(groups.items()):
        durations=sorted(group["durations"])
        count=len(durations)
        result.append({"operation":operation,"samples":count,"outcomes":group["outcomes"],
                       "p50_ms":durations[math.ceil(count*.5)-1],"p95_ms":durations[math.ceil(count*.95)-1],"max_ms":durations[-1]})
    accepted=sum(group["samples"] for group in result)
    return {"collection_status":"ok" if accepted==len(rows) else "partial","samples":accepted,"capacity":AUTH_CAPACITY,
            "oldest_timestamp":rows[-1][0] if rows else None,"latest_timestamp":rows[0][0] if rows else None,
            "dropped_this_process":dropped,"groups":result,"note":note}
