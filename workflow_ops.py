"""Bounded owner-scoped workflow ledger, never an execution authority.

The actions table remains the source of execution truth. Bind a shell step and
insert its pending action in the same SQLite transaction. No callbacks, secrets,
free-text logs, approval capabilities, or executable plans live in this ledger.
"""
import hashlib
import json
import os
import re
import secrets
import time
import uuid

import core
import readonly_ops
import shell_transport

STEP_PAGE_SIZE = 16
KINDS = frozenset(("maintenance", "diagnostic", "migration", "deployment", "other"))
KEY = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
NODE_OPERATIONS = {"node:"+check:check for check in readonly_ops.CHECKS}
CONTAINER_OPERATIONS = {"container:"+action:action for action in ("start","stop","restart")}
PROXMOX_OPERATIONS = {"proxmox:"+op:op for op in ("start","shutdown","reboot","stop")}
PAGE_OPERATIONS = {"file:upload-page","file:download-page"}
BATCH_HOST = "coolify:batch"
ADAPTER_OPERATIONS = {"coolify:update","coolify:batch","file:upload","file:download",*PAGE_OPERATIONS,*PROXMOX_OPERATIONS}
TARGET_OPERATIONS = {*CONTAINER_OPERATIONS,*ADAPTER_OPERATIONS}
OPERATIONS = {"ssh", "sudo", *NODE_OPERATIONS, *TARGET_OPERATIONS}
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
# Runtime is single process. A claim from a previous process is uncertain,
# never silently reclaimed. No execution authority is attached to this marker.
_RUNTIME = secrets.token_urlsafe(24)


def owner():
    # Existing MCP owner verifier is the authorization boundary. Derive the
    # namespace from operator configuration, never from tool-supplied identity.
    issuer = os.environ.get("OIDC_ISSUER")
    subject = os.environ.get("OIDC_OWNER_SUB")
    if not issuer or not subject:
        raise ValueError("Workflow owner identity is not configured")
    return digest([issuer, subject])


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False, allow_nan=False).encode()).hexdigest()


def uuid_key(value):
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("Expected canonical UUID request key")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise ValueError("Expected canonical UUID request key") from None
    if str(parsed) != value or parsed.version != 4:
        raise ValueError("Expected canonical UUIDv4 request key")
    return value


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS workflow_tasks_v1 (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, request_key TEXT NOT NULL,
        kind TEXT NOT NULL, plan_digest TEXT NOT NULL, created INTEGER NOT NULL,
        UNIQUE(owner, request_key))""")
    db.execute("""CREATE TABLE IF NOT EXISTS workflow_steps_v1 (
        task_id TEXT NOT NULL, ordinal INTEGER NOT NULL, step_key TEXT NOT NULL,
        host TEXT NOT NULL, operation TEXT NOT NULL,
        fingerprint TEXT, action_id TEXT UNIQUE,
        PRIMARY KEY(task_id, step_key), UNIQUE(task_id, ordinal),
        UNIQUE(task_id, fingerprint))""")
    db.execute("""CREATE TABLE IF NOT EXISTS workflow_controls_v1 (
        task_id TEXT PRIMARY KEY, mode TEXT NOT NULL CHECK(mode IN ('paused','stopped')),
        updated INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS workflow_observations_v1 (
        task_id TEXT NOT NULL, step_key TEXT NOT NULL, runtime TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('collecting','ok','partial')),
        started INTEGER NOT NULL, finished INTEGER, summary TEXT,
        PRIMARY KEY(task_id, step_key))""")
    db.execute("""CREATE TABLE IF NOT EXISTS workflow_targets_v1 (
        task_id TEXT NOT NULL, step_key TEXT NOT NULL, target TEXT NOT NULL,
        PRIMARY KEY(task_id, step_key))""")


def validate_plan(kind, steps):
    if kind not in KINDS or not isinstance(steps, list) or not steps:
        raise ValueError("Invalid workflow kind or step count")
    keys = set()
    clean = []
    for step in steps:
        if not isinstance(step, dict) or not {"key", "host", "operation"} <= set(step):
            raise ValueError("Each step requires key, host and operation")
        key, host, operation = step["key"], step["host"], step["operation"]
        if not isinstance(key, str) or not KEY.fullmatch(key) or key in keys:
            raise ValueError("Invalid or repeated step key")
        if not isinstance(host, str) or not isinstance(operation, str) or operation not in OPERATIONS:
            raise ValueError("Invalid step scope")
        if operation in PROXMOX_OPERATIONS:
            if host not in ("proxmox:1","proxmox:2"):
                raise ValueError("Proxmox workflow host must be proxmox:1 or proxmox:2")
        elif operation == "coolify:batch":
            if host != BATCH_HOST:
                raise ValueError("Batch workflow host must be coolify:batch")
        else:
            core.ssh_target(host)
        if operation == "sudo" and host in core.NAS_HOSTS:
            raise ValueError("QNAP sudo is not supported")
        normalized = {"key": key, "host": host, "operation": operation}
        if operation in CONTAINER_OPERATIONS:
            if set(step) != {"key","host","operation","target"} or not core.managed_host(host):
                raise ValueError("Container step requires a Docker host and full container ID")
            if not isinstance(step["target"], str):
                raise ValueError("Invalid container target")
            normalized["target"] = core.container_id(step["target"])
        elif operation in ADAPTER_OPERATIONS:
            fields = {"key","host","operation","target"}
            if operation == "file:upload":
                fields.add("sha256")
            if set(step) != fields or not isinstance(step.get("target"),str):
                raise ValueError("Adapter step requires exact target and upload SHA256 where applicable")
            target = step["target"]
            if operation == "coolify:update":
                from coolify_ops import valid_uuid
                if not core.managed_host(host):
                    raise ValueError("Coolify step requires a configured Docker host")
                normalized["target"] = valid_uuid(target)
            elif operation == "coolify:batch":
                normalized["target"] = batch_scope(parse_target(target,4096))
            elif operation in PAGE_OPERATIONS:
                if len(clean) != len(steps)-1:
                    raise ValueError("Transfer page must be the final workflow step; closing is not delivery proof")
                config = parse_target(target,24000)
                normalized["target"] = page_scope(host,config,operation)
            elif operation in PROXMOX_OPERATIONS:
                if not re.fullmatch(r"[1-9][0-9]{2,8}",target):
                    raise ValueError("Expected canonical Proxmox VMID string")
                normalized["target"] = target
            else:
                from file_ops import remote_path
                path = remote_path(target)
                if operation == "file:upload":
                    normalized["target"] = upload_scope(path,step["sha256"])
                else:
                    normalized["target"] = path
        elif operation in ("ssh","sudo") and set(step) == {"key","host","operation","script_sha256","timeout"}:
            normalized["target"] = shell_scope(step["script_sha256"], step["timeout"])
        elif set(step) != {"key","host","operation"}:
            raise ValueError("Unexpected step fields")
        keys.add(key)
        clean.append(normalized)
    return clean


def parse_target(raw, limit):
    if not isinstance(raw,str) or len(raw.encode()) > limit:
        raise ValueError("Invalid structured workflow target")
    try:
        return json.loads(raw)
    except (ValueError,RecursionError):
        raise ValueError("Invalid structured workflow target") from None


def batch_scope(targets):
    from batch_ops import _selection
    # Existing batch adapter sorts distinct stacks; canonicalize exactly the
    # same scope rather than promising a different execution order.
    return json.dumps(_selection(targets),separators=(",",":"))


def page_scope(host, config, operation):
    from file_ops import filename, remote_path
    if not core.managed_host(host) or operation not in PAGE_OPERATIONS or not isinstance(config,dict):
        raise ValueError("Invalid transfer page scope")
    mode = "upload" if operation == "file:upload-page" else "download"
    fields = {"mode","minutes","name" if mode == "upload" else "paths"}
    if mode == "download" and "close_after_downloads" in config:
        fields.add("close_after_downloads")
        if type(config["close_after_downloads"]) is not bool:
            raise ValueError("Invalid transfer completion policy")
    if set(config) != fields or config["mode"] != mode:
        raise ValueError("Invalid transfer page configuration")
    minutes = config["minutes"]
    if type(minutes) is not int or not 1 <= minutes <= 30:
        raise ValueError("Invalid transfer page duration")
    if mode == "upload":
        normalized = {"mode":mode,"minutes":minutes,"name":filename(config["name"])}
    else:
        paths = config["paths"]
        if not isinstance(paths,list) or not 1 <= len(paths) <= 20:
            raise ValueError("Specify 1-20 exact file paths")
        normalized = {"mode":mode,"minutes":minutes,"paths":[remote_path(p) for p in paths]}
        if "close_after_downloads" in config:
            normalized["close_after_downloads"]=config["close_after_downloads"]
            if config["close_after_downloads"] and len(set(normalized["paths"])) != len(paths):
                raise ValueError("Auto-close requires distinct paths")
    return json.dumps(normalized,sort_keys=True,separators=(",",":"))


def shell_scope(sha256, timeout):
    """Optional exact shell commitment; a digest is not an approval."""
    if not isinstance(sha256,str) or not SHA256.fullmatch(sha256):
        raise ValueError("Expected lowercase script SHA256")
    shell_transport.parse_timeout(timeout)
    return json.dumps([sha256,timeout],separators=(",",":"))


def upload_scope(path, sha256):
    if not isinstance(sha256,str) or not SHA256.fullmatch(sha256):
        raise ValueError("Workflow upload requires a lowercase expected SHA256")
    return json.dumps([path,sha256],separators=(",",":"))


def open_task(request_key, kind, steps):
    request_key = uuid_key(request_key)
    steps = validate_plan(kind, steps)
    scope = owner()
    fingerprint = digest([kind, steps])
    with core.transaction() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT id,plan_digest FROM workflow_tasks_v1 WHERE owner=? AND request_key=?",
                         (scope, request_key)).fetchone()
        if row:
            if row[1] != fingerprint:
                raise ValueError("Existing request key has different immutable scope")
            return _view(db, scope, row[0])
        task = secrets.token_urlsafe(24)
        db.execute("INSERT INTO workflow_tasks_v1 VALUES (?,?,?,?,?,?)",
                   (task, scope, request_key, kind, fingerprint, int(time.time())))
        db.executemany("""INSERT INTO workflow_steps_v1(task_id,ordinal,step_key,host,operation)
                       VALUES (?,?,?,?,?)""",
                       [(task, n, s["key"], s["host"], s["operation"]) for n, s in enumerate(steps)])
        db.executemany("INSERT INTO workflow_targets_v1 VALUES (?,?,?)",
                       [(task, s["key"], s["target"]) for s in steps if "target" in s])
        return _view(db, scope, task)


def _effective(action_id, state, expires):
    if action_id is None:
        return "unprepared"
    if state is None:
        return "unknown"
    if state == "pending" and (expires is None or expires <= time.time()):
        return "expired"
    return state if state in {"pending", "queued", "executing", "succeeded", "rejected",
                              "expired", "failed_or_unknown"} else "unknown"


def _rows(db, scope, task):
    meta = db.execute("SELECT kind,created FROM workflow_tasks_v1 WHERE id=? AND owner=?",
                      (task, scope)).fetchone()
    if not meta:
        raise ValueError("Unknown workflow")
    rows = db.execute("""SELECT s.step_key,s.host,s.operation,s.fingerprint,s.action_id,a.state,a.expires
                       FROM workflow_steps_v1 s LEFT JOIN actions a ON a.id=s.action_id
                       WHERE s.task_id=? ORDER BY s.ordinal""", (task,)).fetchall()
    if not rows:
        raise ValueError("Incomplete workflow ledger")
    return meta, rows


def _control(db, task):
    row = db.execute('SELECT mode FROM workflow_controls_v1 WHERE task_id=?',(task,)).fetchone()
    return row[0] if row else 'active'


def _observations(db, task):
    return {key: {"state": state if state != "collecting" or runtime == _RUNTIME else "unknown",
                  "started": started, "finished": finished,
                  "summary": json.loads(summary) if summary else None}
            for key,runtime,state,started,finished,summary in db.execute(
                "SELECT step_key,runtime,state,started,finished,summary FROM workflow_observations_v1 WHERE task_id=?",
                (task,))}


def _step_state(row, observations, targets):
    key,host,op,fp,aid,state,expires = row
    obs = observations.get(key)
    target = targets.get(key)
    if op in TARGET_OPERATIONS and not target:
        return "unknown"
    if op not in TARGET_OPERATIONS and target is not None:
        if op not in ("ssh","sudo"):
            return "unknown"
        try:
            sha,timeout = json.loads(target)
            if shell_scope(sha,timeout) != target:
                return "unknown"
        except (TypeError,ValueError):
            return "unknown"
    if op in NODE_OPERATIONS:
        if aid is not None or fp is not None:
            return "unknown"
        if obs is None:
            return "unprepared"
        return {"ok":"succeeded","partial":"failed_or_unknown","collecting":"executing",
                "unknown":"unknown"}.get(obs["state"],"unknown")
    if obs is not None:
        return "unknown"
    return _effective(aid,state,expires)


def _view(db, scope, task, step_offset=0, step_limit=STEP_PAGE_SIZE):
    if (type(step_offset) is not int or type(step_limit) is not int
            or not 0 <= step_offset <= 2**53-1 or not 1 <= step_limit <= 50):
        raise ValueError("Invalid workflow step pagination")
    meta, rows = _rows(db, scope, task)
    observations = _observations(db, task)
    targets = dict(db.execute("SELECT step_key,target FROM workflow_targets_v1 WHERE task_id=?", (task,)))
    steps = []
    states = set()
    first_unfinished = None
    for ordinal,row in enumerate(rows):
        k,h,op,fp,aid,state,expires = row
        effective = _step_state(row, observations, targets)
        states.add(effective)
        if first_unfinished is None and effective != "succeeded":
            first_unfinished = {"key": k, "offset": ordinal, "state": effective, "action_id": aid}
        if not step_offset <= ordinal < step_offset+step_limit:
            continue
        step = {"key": k, "host": h, "operation": op, "action_id": aid,
                "state": effective}
        if op in NODE_OPERATIONS:
            step["observation"] = observations.get(k)
        if op in ("ssh","sudo"):
            step["parameters_committed"] = False
            if targets.get(k) is not None:
                try:
                    sha,timeout = json.loads(targets[k])
                    if shell_scope(sha,timeout) == targets[k]:
                        step.update(parameters_committed=True,script_sha256=sha,timeout=timeout)
                except (TypeError,ValueError):
                    pass
        if op in TARGET_OPERATIONS:
            step["target"] = targets.get(k)
            if op == "file:upload" and step["target"]:
                step["target"],step["sha256"] = json.loads(step["target"])
            if op in PAGE_OPERATIONS:
                step["note"] = "Session outcome only; not proof of client delivery. Final step only."
        steps.append(step)
    if states & {"unknown", "failed_or_unknown", "rejected", "expired"}:
        state = "blocked"
    elif states & {"queued", "executing"}:
        state = "executing"
    elif "pending" in states:
        state = "awaiting_approval"
    elif states == {"succeeded"}:
        state = "complete"
    else:
        state = "ready"
    mode = _control(db, task)
    return {"workflow_id": task, "kind": meta[0], "created": meta[1],
            "state": state, "control": mode, "can_prepare": mode == "active" and state == "ready", "steps": steps,
            "step_count": len(rows), "step_offset": step_offset,
            "next_step_offset": step_offset+step_limit if step_offset+step_limit < len(rows) else None,
            "first_unfinished_step": first_unfinished,
            "authority": "Tracking only; every action requires its original approval."}


def status(task, step_offset=0, step_limit=STEP_PAGE_SIZE):
    with core.transaction() as db:
        schema(db)
        db.execute("BEGIN")
        return _view(db, owner(), task, step_offset, step_limit)


def list_tasks(limit=20, offset=0):
    if type(limit) is not int or type(offset) is not int or not 1 <= limit <= 50 or not 0 <= offset <= 2**53-1:
        raise ValueError("Invalid workflow pagination")
    scope = owner()
    with core.transaction() as db:
        schema(db)
        db.execute("BEGIN")
        rows = db.execute("""SELECT id FROM workflow_tasks_v1 WHERE owner=?
                            ORDER BY created DESC,id DESC LIMIT ? OFFSET ?""",
                          (scope, limit+1, offset)).fetchall()
        return {"items": [_view(db, scope, row[0]) for row in rows[:limit]],
                "next_offset": offset+limit if len(rows)>limit else None}


def control(task, operation):
    """Change only future preparation eligibility; never touch action records."""
    if operation not in ("pause", "resume", "stop"):
        raise ValueError("Invalid workflow control")
    scope = owner()
    with core.transaction() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        current = _view(db, scope, task)
        mode = current["control"]
        if operation == "stop":
            target = "stopped"
        elif mode == "stopped":
            raise ValueError("Stopped workflow is immutable; no restart or replay")
        elif operation == "pause":
            target = "paused"
        else:
            if current["state"] == "blocked":
                raise ValueError("Blocked action requires investigation, not resume")
            target = "active"
        if target != mode:
            if target == "active":
                db.execute("DELETE FROM workflow_controls_v1 WHERE task_id=?",(task,))
            else:
                db.execute("""INSERT INTO workflow_controls_v1 VALUES (?,?,?)
                              ON CONFLICT(task_id) DO UPDATE SET mode=excluded.mode,updated=excluded.updated""",
                           (task,target,int(time.time())))
        result = _view(db, scope, task)
        result["control_note"] = "Only future preparation is controlled. Existing pending approvals and running actions are not cancelled or revoked."
        return result


class ExistingAction(ValueError):
    """No new approval capability or action was created."""
    def __init__(self, action_id, state):
        self.action_id = action_id
        self.state = state
        super().__init__(f"Existing workflow action {action_id} ({state}); use job_progress. "
                         "For a still-pending missing card only, use approval_card for that ID. "
                         "Never replay or create a new workflow to bypass a rejection.")


def bind_shell(db, task, key, host, payload, action_id):
    op = "sudo" if payload["elevate"] else "ssh"
    commitment = shell_scope(hashlib.sha256(payload["script"].encode("utf-8")).hexdigest(),str(payload["timeout"]))
    return _bind_action(db, task, key, host, op, digest(["shell", host, payload]), action_id, shell_commitment=commitment)


def shell_attachment_preflight(task, key, host, elevate, expected_sha256, timeout):
    """Check a committed script before fetching a provider attachment."""
    commitment=shell_scope(expected_sha256,str(timeout))
    op="sudo" if elevate else "ssh"
    with core.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        schema(db)
        _,rows=_rows(db,owner(),task)
        target=db.execute("SELECT target FROM workflow_targets_v1 WHERE task_id=? AND step_key=?",(task,key)).fetchone()
        if not target or target[0]!=commitment:
            raise ValueError("Attachment requires an exact committed script SHA256 and timeout")
        fingerprint=digest(["shell_attachment_preflight",host,op,commitment])
        for k,h,o,fp,aid,state,expires in rows:
            if k!=key: continue
            if (h,o)!=(host,op): raise ValueError("Workflow step target or operation mismatch")
            if aid is not None:
                saved=db.execute("SELECT host,action,container FROM actions WHERE id=?",(aid,)).fetchone()
                if not saved or saved[:2]!=(host,"shell"):
                    raise ValueError("Existing shell action scope not confirmed")
                payload=json.loads(saved[2])
                if (payload.get("elevate") is not elevate or payload.get("timeout")!=timeout
                        or shell_transport.describe(payload["script"])["script_sha256"]!=expected_sha256
                        or fp!=digest(["shell",host,payload])):
                    raise ValueError("Existing shell action scope not confirmed")
                core.checked_stream_binding(db,aid,host,saved[2])
                fingerprint=fp
            break
        _bind_action(db,task,key,host,op,fingerprint,None,shell_commitment=commitment)


def bind_container(db, task, key, host, container, action, action_id):
    return _bind_action(db, task, key, host, "container:"+action,
                        digest(["container",host,container,action]), action_id, target=container)


def binding_pair(workflow_id, step_key):
    if (workflow_id is None) != (step_key is None):
        raise ValueError("Provide both workflow_id and step_key, or neither")
    return workflow_id is not None


def bind_adapter(db, task, key, host, op, target, parameters, action_id):
    if op not in ADAPTER_OPERATIONS:
        raise ValueError("Unsupported workflow adapter")
    return _bind_action(db, task, key, host, op,
                        digest(["adapter",host,op,target,parameters]), action_id,target)


def adapter_preflight(task, key, host, op, target, parameters):
    if binding_pair(task,key):
        with core.transaction() as db:
            db.execute("BEGIN IMMEDIATE")
            bind_adapter(db,task,key,host,op,target,parameters,None)


def _bind_action(db, task, key, host, op, fingerprint, action_id, target=None, shell_commitment=None):
    """Caller holds BEGIN IMMEDIATE; action_id=None performs preflight only."""
    scope = owner()
    schema(db)
    _, rows = _rows(db, scope, task)
    targets = dict(db.execute("SELECT step_key,target FROM workflow_targets_v1 WHERE task_id=?", (task,)))
    for k,h,o,fp,aid,state,expires in rows:
        if k == key:
            if (h,o) != (host,op):
                raise ValueError("Workflow step target or operation mismatch")
            expected = targets.get(k)
            if op in ("ssh","sudo"):
                if expected is not None and expected != shell_commitment:
                    raise ValueError("Workflow shell commitment mismatch")
            elif expected != target:
                raise ValueError("Workflow step target or operation mismatch")
            if aid is not None:
                if fp != fingerprint:
                    raise ValueError("Existing workflow step has different immutable parameters")
                raise ExistingAction(aid, _effective(aid,state,expires))
            if fp is not None:
                raise ValueError("Incomplete workflow binding")
            break
    else:
        raise ValueError("Unknown workflow step")
    for k,h,o,fp,aid,state,expires in rows:
        if fp == fingerprint:
            raise ExistingAction(aid, _effective(aid,state,expires))
    if _control(db, task) != "active":
        raise ValueError("Workflow preparation is paused or stopped")
    observations = _observations(db, task)
    for row in rows:
        k = row[0]
        effective = _step_state(row, observations, targets)
        if effective == "unprepared":
            if k != key:
                raise ValueError("Prepare the first unfinished workflow step only")
            break
        if effective != "succeeded":
            raise ValueError("Workflow paused by unfinished or uncertain action; inspect existing job")
    else:
        raise ValueError("Workflow already complete")
    if action_id is not None:
        changed = db.execute("""UPDATE workflow_steps_v1 SET fingerprint=?, action_id=?
                      WHERE task_id=? AND step_key=? AND action_id IS NULL""",
                   (fingerprint, action_id, task, key)).rowcount
        if changed != 1:
            raise ValueError("Workflow binding could not be recorded")


def renew_shell_binding(db, original, successor, host, payload):
    """Atomically replace only the first expired exact shell step; retain lineage in core."""
    binding=db.execute('SELECT task_id,step_key FROM workflow_steps_v1 WHERE action_id=?',(original,)).fetchone()
    if binding is None: return
    task,key=binding
    _,rows=_rows(db,owner(),task)
    if _control(db,task)!='active': raise ValueError('Workflow preparation is paused or stopped')
    observations=_observations(db,task)
    targets=dict(db.execute('SELECT step_key,target FROM workflow_targets_v1 WHERE task_id=?',(task,)))
    for row in rows:
        state=_step_state(row,observations,targets)
        if state=='succeeded': continue
        k,h,op,fp,aid,_,_=row
        expected=shell_scope(hashlib.sha256(payload['script'].encode('utf-8')).hexdigest(),str(payload['timeout']))
        if (k!=key or aid!=original or state!='expired' or h!=host
                or op!=('sudo' if payload['elevate'] else 'ssh') or fp!=digest(['shell',host,payload])
                or targets.get(k) not in (None,expected)):
            raise ValueError('Workflow is not awaiting renewal of this exact expired shell step')
        changed=db.execute('UPDATE workflow_steps_v1 SET action_id=? WHERE task_id=? AND step_key=? AND action_id=?',
                           (successor,task,key,original)).rowcount
        if changed!=1: raise ValueError('Workflow binding changed')
        return
    raise ValueError('Workflow already complete')


def collect(task, key):
    """Claim one exact fixed observation, persist only bounded collection evidence.

    Duplicate calls return stored evidence or in-progress/unknown status without
    repeating collection. A crash leaves an uncertain claim, not a retry lease.
    """
    scope = owner()
    with core.transaction() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        _, rows = _rows(db, scope, task)
        row = next((r for r in rows if r[0] == key), None)
        if not row or row[2] not in NODE_OPERATIONS:
            raise ValueError("Expected a fixed node diagnostic workflow step")
        observations = _observations(db, task)
        if key in observations:
            return {"workflow": _view(db, scope, task), "reused": True,
                    "observation": observations[key]}
        if _control(db, task) != "active":
            raise ValueError("Workflow preparation is paused or stopped")
        targets = dict(db.execute("SELECT step_key,target FROM workflow_targets_v1 WHERE task_id=?",(task,)))
        for candidate in rows:
            effective = _step_state(candidate, observations, targets)
            if effective == "unprepared":
                if candidate[0] != key:
                    raise ValueError("Collect the first unfinished workflow step only")
                break
            if effective != "succeeded":
                raise ValueError("Workflow blocked by unfinished or uncertain step")
        else:
            raise ValueError("Workflow already complete")
        host, check = row[1], NODE_OPERATIONS[row[2]]
        core.ssh_target(host)
        db.execute("INSERT INTO workflow_observations_v1 VALUES (?,?,?,'collecting',?,NULL,NULL)",
                   (task,key,_RUNTIME,int(time.time())))
    start = time.monotonic()
    try:
        result = readonly_ops.diagnostic(host,check)
        exit_code = result.get("exit_code")
        truncated = bool(result.get("truncated"))
        collection = "ok" if exit_code == 0 and not truncated and result.get("collection_status") == "ok" else "partial"
        summary = {"host":host,"check":check,"collection_status":collection,
                   "exit_code":exit_code if type(exit_code) is int else None,
                   "truncated":truncated,
                   "duration_ms":round((time.monotonic()-start)*1000)}
    except Exception:
        collection = "partial"
        summary = {"host":host,"check":check,"collection_status":"partial",
                   "reason":"collection_error","duration_ms":round((time.monotonic()-start)*1000)}
    # No command output, exception text, raw logs, credentials or user-provided
    # evidence is persisted. Collection success is not a health judgement.
    with core.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        changed = db.execute("""UPDATE workflow_observations_v1
                    SET state=?,finished=?,summary=?
                    WHERE task_id=? AND step_key=? AND runtime=? AND state='collecting'""",
                    (collection,int(time.time()),json.dumps(summary),task,key,_RUNTIME)).rowcount
        if changed != 1:
            raise ValueError("Observation outcome could not be recorded; inspect workflow")
        return {"workflow":_view(db,scope,task),"reused":False,
                "observation":_observations(db,task)[key],
                "note":"Only collection metadata persisted; use direct read-only diagnostics for actual current output. Collection success is not health or mutation authority."}
