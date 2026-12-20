"""Verified Coolify batch planning and sequential execution.
The caller cannot supply a scan, snapshot, adapter, shell command or digest.
Only the existing Coolify Compose update adapter is considered.
"""
import hashlib
import json
import re
import secrets
import time
import hmac
from dataclasses import dataclass

import core
import coolify_ops
import cup_ops

class _CoolifyServers(dict):
    """Stable Coolify server UUIDs per SSH alias: owner configuration coolify.servers, plus verified onboarded
    hosts proven to be the machine Coolify manages: the registration address is exactly one Coolify server's IP
    and that server presents the registration's pinned host key to the Coolify host. Cached 300 s and dropped at
    once when a registration is revoked, re-onboarded or moves; mutations call confirm() for a fresh proof.
    Configured entries win. Unknown/recreated servers require review, never an image/name-based guess."""
    TTL = 300

    def __init__(self, configured):
        super().__init__(configured)
        self._configured = dict(configured)
        self._expires = 0.0
        self._state = None
        import threading
        self._lock = threading.Lock()

    def _registrations(self):
        """alias -> (address, host_key, identity) of verified registrations; one registry read, none while onboarding is off."""
        import onboarding
        if not onboarding.enabled():
            return {}
        return {r["alias"]: (r["address"], r["host_key"], (r["user"], r["slot"], r["vmid"], r["node"], r["created"]))
                for r in onboarding.registered()
                if r["state"] == "verified" and r["alias"] not in self._configured
                and r["alias"] not in core.HOSTS and r["alias"] not in core.NAS_HOSTS and r["alias"] not in core.PVE_HOSTS}

    def _prove(self, regs):
        """alias -> server UUID for registrations whose address and pinned host key both match one Coolify server."""
        taken = set(self._configured.values())
        counts = {}
        for a, _, _ in regs.values():
            counts[a] = counts.get(a, 0) + 1
        by_address = coolify_ops.onboarded_servers(a for a, _, _ in regs.values())
        proven = {}
        for alias, (address, host_key, _) in regs.items():
            hit = by_address.get(address)
            if not hit or counts[address] != 1 or hit[0] in taken:
                continue
            want = " ".join(host_key.split()[:2])
            if want in coolify_ops.server_host_keys(address, hit[1]):
                proven[alias] = hit[0]
        return proven

    def _refresh(self, force=False):
        with self._lock:
            try:
                regs = self._registrations()
            except Exception:
                regs = {}
            state = sorted((k, v[0], v[2]) for k, v in regs.items())
            if not force and state == self._state and time.time() < self._expires:
                return
            try:
                derived = self._prove(regs) if regs else {}
            except Exception:
                derived = {}  # no evidence, no mapping; configured entries are unaffected
            dict.clear(self)
            dict.update(self, {**derived, **self._configured})
            self._state = state
            self._expires = time.time() + self.TTL

    def confirm(self, host):
        """Server UUID for host, freshly proven for an onboarded host (call before any Coolify mutation)."""
        if host in self._configured:
            return self._configured[host]
        before = dict.get(self, host)
        self._refresh(force=True)
        now = dict.get(self, host)
        if now is None or (before is not None and before != now):
            raise ValueError("Coolify server mapping for this onboarded host is not confirmed now (address, host key or registration changed)")
        return now

    def __getitem__(self, key):
        self._refresh(); return dict.__getitem__(self, key)

    def __contains__(self, key):
        self._refresh(); return dict.__contains__(self, key)

    def get(self, key, default=None):
        self._refresh(); return dict.get(self, key, default)

    def items(self):
        self._refresh(); return dict.items(self)

    def keys(self):
        self._refresh(); return dict.keys(self)

    def values(self):
        self._refresh(); return dict.values(self)

    def __iter__(self):
        self._refresh(); return dict.__iter__(self)

    def __len__(self):
        self._refresh(); return dict.__len__(self)


COOLIFY_SERVERS = _CoolifyServers(core.CONFIG["coolify"]["servers"])
MAX_STACKS = 8
MAX_SELECTION = 32
MAX_PLAN_BYTES = 128_000
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


@dataclass(frozen=True)
class BatchPlan:
    """Canonical serialized evidence; decoding returns a detached copy."""
    canonical: str

    @property
    def fingerprint(self):
        return hashlib.sha256(self.canonical.encode("ascii")).hexdigest()

    def read(self):
        return json.loads(self.canonical)


def _selection(targets):
    # Bound input before making any remote calls. Stack UUID is globally unique
    # in Coolify; a conflicting host is never silently deduplicated.
    if not isinstance(targets, (list, tuple)) or not 1 <= len(targets) <= MAX_SELECTION:
        raise ValueError("Select between 1 and 32 host/stack pairs")
    by_uuid = {}
    for pair in targets:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError("Each selection must be an exact host/stack UUID pair")
        host, uuid = pair
        if not isinstance(host, str) or not core.managed_host(host) or host not in COOLIFY_SERVERS:
            raise ValueError("Unknown target host")
        coolify_ops.valid_uuid(uuid)
        if uuid in by_uuid and by_uuid[uuid] != host:
            raise ValueError("Conflicting hosts for the same Coolify stack")
        by_uuid[uuid] = host
    if len(by_uuid) > MAX_STACKS:
        raise ValueError("Batch exceeds eight distinct stacks")
    return sorted((host, uuid) for uuid, host in by_uuid.items())


def _snapshot(host, uuid, record=None, before=None):
    record = coolify_ops.batch_service(uuid) if record is None else record
    service = record['service']
    saved = record['saved_images']
    if service.get("uuid") != uuid:
        raise ValueError("Coolify service identity mismatch")
    if service.get("server_uuid") != COOLIFY_SERVERS.confirm(host):
        raise ValueError("Coolify server UUID does not match selected host")
    if not re.fullmatch(r"[a-f0-9]{64}", service.get("compose_hash", "")):
        raise ValueError("Missing saved Compose fingerprint")
    before = coolify_ops.snapshot(host, uuid) if before is None else before
    # Initial adapter scope is deliberately strict: every observed component
    # must be running and named by the verified Coolify service. Stopped,
    # orphaned, unhealthy or unrecognized components need separate review.
    parts = service["applications"] + service["databases"]
    if (not isinstance(saved,dict) or set(saved)!=set(parts) or len(set(parts))!=len(parts)
            or any(not isinstance(p,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",p) for p in parts)):
        raise ValueError("Saved Compose image scope not verified")
    expected = {f"/{part}-{uuid}" for part in parts}
    references = {f"/{part}-{uuid}":saved[part] for part in parts}
    names = {c["name"] for c in before}
    if not before or len(names) != len(before) or names != expected:
        raise ValueError("Incomplete or unexpected Coolify stack components")
    for c in before:
        core.container_id(c["id"])
        if not DIGEST.fullmatch(c["image_id"]):
            raise ValueError("Missing runtime image identity")
        if c["state"] != "running" or c["health"] not in ("healthy", "none"):
            raise ValueError("Stack has a non-running or unhealthy component")
        _tag_key(c["tag"])
        if c["tag"] != references[c["name"]]:
            raise ValueError("Saved Compose image differs from runtime image")
    return {"adapter": "coolify_update", "host": host, "uuid": uuid,
            "service": service, "saved_images": saved, "before": sorted(before, key=lambda c: c["name"])}


def _bind_cup(step, scan):
    host = step["host"]
    # Same tag on a different host is not evidence. All impacted running
    # image references must have exactly one active and conclusive CUP row.
    evidence = []
    for tag in sorted({c["tag"] for c in step["before"]}):
        monitored = [r for r in scan["monitored_images"]
                     if r["host"] == host and r["image"] == tag and r["in_use"] is True]
        updates = [r for r in scan["updates"]
                   if r["host"] == host and r["image"] == tag and r["in_use"] is True]
        if len(monitored) != 1:
            raise ValueError("Missing or ambiguous active CUP image")
        status = monitored[0]["status"]
        if status == "up_to_date" and not updates:
            evidence.append({"image": tag, "status": status})
            continue
        if status != "update_available" or len(updates) != 1:
            raise ValueError("Uncertain CUP image status")
        update = updates[0]
        # Pull Latest Images cannot change the saved Compose tag. A version
        # upgrade is not a digest refresh and is not batchable here.
        if update.get("type") != "digest":
            raise ValueError("Version/tag change requires a different adapter")
        remote = update.get("remote_digest")
        local = update.get("local_digests")
        if (not isinstance(remote, str) or not DIGEST.fullmatch(remote) or
                not isinstance(local, list) or not local or
                any(not isinstance(d, str) or not DIGEST.fullmatch(d) for d in local)):
            raise ValueError("CUP digest evidence incomplete")
        evidence.append({"image": tag, "status": status, "type": "digest",
                         "remote_digest": remote, "local_digests": sorted(set(local))})
    if not any(e["status"] == "update_available" for e in evidence):
        raise ValueError("No active digest update for selected stack")
    return {**step, "cup": evidence}


def _tag_key(tag):
    """Normalize common Docker Hub aliases and implicit latest; fail on unknown syntax."""
    if not isinstance(tag,str) or not 0<len(tag)<=512 or tag.startswith("-"):
        raise ValueError("Invalid image reference")
    if DIGEST.fullmatch(tag):
        return tag
    if "@" in tag:
        name,digest=tag.rsplit("@",1)
        if not DIGEST.fullmatch(digest):
            raise ValueError("Invalid image digest reference")
        return _tag_key(name)+"@"+digest
    name,sep,version=tag.rpartition(":")
    if not sep or "/" in version:
        name,version=tag,"latest"
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}",version):
        raise ValueError("Invalid image tag")
    parts=name.split("/")
    first=parts[0]
    registry=parts.pop(0) if len(parts)>1 and ("." in first or ":" in first or first=="localhost") else "docker.io"
    if registry in ("index.docker.io","registry-1.docker.io"):
        registry="docker.io"
    if not re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?",registry):
        raise ValueError("Invalid registry")
    if registry=="docker.io" and len(parts)==1:
        parts.insert(0,"library")
    if not parts or any(not re.fullmatch(r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*",part) for part in parts):
        raise ValueError("Invalid repository")
    return registry+"/"+"/".join(parts)+":"+version


def host_snapshot(host):
    """Fixed read-only inventory of all containers, including stopped/unmanaged."""
    r=core.run(host,["docker","ps","-aq","--no-trunc"],projection=core.ProjectedLines(core.container_id,65))
    if r["exit_code"] or r.get("projection_complete") is not True:
        raise RuntimeError("Host inventory unavailable")
    ids=r["projection_records"]
    if len(set(ids))!=len(ids):
        raise ValueError("Duplicate host inventory")
    ids=[core.container_id(i) for i in ids]
    rows=[]
    for offset in range(0,len(ids),32):
        chunk=ids[offset:offset+32]
        fmt=coolify_ops.INSPECT[:-1]+',"project":{{json (index .Config.Labels "com.docker.compose.project")}}}'
        r=core.run(host,["docker","inspect","--format",fmt]+chunk,projection=core.ProjectedLines(json.loads,2*1024*1024))
        if r["exit_code"] or r.get("projection_complete") is not True:
            raise RuntimeError("Host inspect unavailable")
        batch=r["projection_records"]
        if len(batch)!=len(chunk) or any(not isinstance(c,dict) for c in batch) or {c.get("id") for c in batch}!=set(chunk):
            raise ValueError("Incomplete host inventory")
        rows.extend(batch)
    return rows


def _host_index(host):
    rows=host_snapshot(host)
    if not isinstance(rows,list):
        raise ValueError("Invalid host inventory")
    indexed={}
    for row in rows:
        if not isinstance(row,dict) or not isinstance(row.get("id"),str):
            raise ValueError("Malformed host container")
        cid=core.container_id(row["id"])
        if cid in indexed:
            raise ValueError("Duplicate host container ID")
        _tag_key(row.get("tag"))
        if "project" not in row or (row["project"] is not None and (not isinstance(row["project"],str) or len(row["project"])>255)):
            raise ValueError("Invalid Compose project label")
        indexed[cid]=row
    return indexed


def _exclusive(step,inventory):
    # The adapter pulls the entire stack, including up-to-date images.
    before=step["before"]
    ids={c["id"] for c in before}
    project_rows={cid:{k:v for k,v in c.items() if k!="project"} for cid,c in inventory.items() if c["project"]==step["uuid"]}
    if len(ids)!=len(before) or set(project_rows)!=ids or any(project_rows[c["id"]]!=c for c in before):
        raise ValueError("Stack changed or incomplete host inventory")
    tags={_tag_key(c["tag"]) for c in before}
    if any(_tag_key(c["tag"]) in tags for cid,c in inventory.items() if cid not in ids):
        raise ValueError("Image tag shared outside selected stack")


def collect_plan(targets):
    """Collect exact explicit selections, then refresh CUP once, fail closed.

    No action, job, approval capability, deployment or persisted plan is
    created here. The separate approval implementation binds this immutable
    evidence server-side and revalidates before any mutation.
    """
    selected = _selection(targets)
    steps = [_snapshot(host, uuid) for host, uuid in selected]
    inventories = {host: _host_index(host) for host in sorted({s["host"] for s in steps})}
    for step in steps:
        _exclusive(step, inventories[step["host"]])
    scan = cup_ops.list_updates()  # fixed adapter: refresh, timestamp check, no cache
    if scan.get("refresh_confirmed") is not True or not scan.get("last_updated"):
        raise ValueError("Fresh CUP scan not confirmed")
    steps = [_bind_cup(step, scan) for step in steps]
    payload = {"schema": 1, "cup_last_updated": scan["last_updated"], "steps": steps,
               "impact": "Entire saved Compose stacks may restart, including databases; "
                         "orphans may be removed. No automatic rollback. "
                         "Observed remote digests are not pinned or independently verified."}
    canonical = _canonical(payload)
    if len(canonical.encode("ascii")) > MAX_PLAN_BYTES:
        raise ValueError("Batch evidence exceeds safe size")
    return BatchPlan(canonical)


def revalidate_plan(plan):
    """Read-only comparison with newly collected evidence; no retries or mutation.

    A different scan timestamp is expected. All step evidence, including
    service identity, configuration, full runtime and CUP digests, must match.
    This is not an atomic registry pin or a substitute for execution-time checks.
    """
    original = plan.read()
    current = collect_plan([(s["host"], s["uuid"]) for s in original["steps"]])
    if _canonical(original["steps"]) != _canonical(current.read()["steps"]):
        raise ValueError("Batch target or update evidence changed; prepare a new plan")
    return current


def discover_candidates():
    """Read-only discovery; never infer stack identity from a CUP image name.

    Enumerate verified Coolify services, inspect exact project membership,
    then bind a single fresh CUP scan. Candidates are not approvals.
    """
    services = coolify_ops.list_batch_services()
    if not isinstance(services, list):
        raise ValueError("Unexpected Coolify inventory")
    hosts = {uuid: host for host, uuid in COOLIFY_SERVERS.items()}
    snapshots, excluded = [], []
    seen = set()
    inventories = {}
    unavailable = set()
    for record in services:
        if not isinstance(record,dict) or not isinstance(record.get("service"),dict):
            raise ValueError("Malformed Coolify inventory")
        service=record["service"]
        uuid = coolify_ops.valid_uuid(service.get("uuid"))
        if uuid in seen:
            raise ValueError("Duplicate Coolify service identity")
        seen.add(uuid)
        host = hosts.get(service.get("server_uuid"))
        if host is None:
            excluded.append({"host": None, "uuid": uuid, "reason": "Unsupported Coolify server"})
            continue
        if host not in inventories and host not in unavailable:
            try:
                inventories[host] = _host_index(host)
            except (ValueError, RuntimeError):
                unavailable.add(host)
        if host in unavailable:
            excluded.append({"host": host, "uuid": uuid, "reason": "Host inventory not verified"})
            continue
        try:
            rows=[{k:v for k,v in c.items() if k!="project"} for c in inventories[host].values() if c["project"]==uuid]
            step = _snapshot(host, uuid, record, rows)
        except (ValueError, RuntimeError):
            excluded.append({"host": host, "uuid": uuid, "reason": "Saved Compose or stack snapshot not verified"})
            continue
        try:
            _exclusive(step, inventories[host])
        except ValueError:
            excluded.append({"host": host, "uuid": uuid, "reason": "Shared tag or inconsistent host inventory"})
            continue
        snapshots.append(step)
    scan = cup_ops.list_updates()
    if scan.get("refresh_confirmed") is not True or not scan.get("last_updated"):
        raise ValueError("Fresh CUP scan not confirmed")
    candidates = []
    for step in snapshots:
        try:
            bound = _bind_cup(step, scan)
        except ValueError:
            excluded.append({"host": step["host"], "uuid": step["uuid"],
                             "reason": "No eligible verified digest update"})
            continue
        candidates.append({"host": bound["host"], "uuid": bound["uuid"],
                           "name": bound["service"]["name"],
                           "images": bound["cup"],
                           "components": bound["before"],
                           "databases": bound["service"]["databases"]})
    result = {"cup_last_updated": scan["last_updated"],
            "candidates": sorted(candidates, key=lambda c: (c["host"], c["uuid"])),
            "excluded": excluded, "max_stacks": MAX_STACKS,
            "note": "Discovery only; shared tags excluded. Whole stacks may restart, including databases. Revalidate before approval and execution."}
    budget=core.output_store.number_env("HOMELAB_BATCH_DISCOVERY_MAX_BYTES",0)
    if budget and len(_canonical(result).encode("ascii"))>budget:
        raise ValueError("Discovery evidence exceeds configured response budget")
    return result


BATCH_ACTION = "coolify_batch_update"


def bound_plan(db, token, raw):
    """Validate server-generated canonical evidence against independent action binding."""
    if not isinstance(raw,str) or len(raw)>MAX_PLAN_BYTES or not raw.isascii():
        raise ValueError("Invalid stored batch plan")
    db.execute("CREATE TABLE IF NOT EXISTS batch_bindings (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL)")
    row=db.execute("SELECT fingerprint FROM batch_bindings WHERE id=?",(token,)).fetchone()
    plan=BatchPlan(raw)
    if not row or not hmac.compare_digest(row[0],plan.fingerprint):
        raise ValueError("Batch plan binding mismatch")
    payload=plan.read()
    if not isinstance(payload,dict) or payload.get("schema")!=1 or _canonical(payload)!=raw:
        raise ValueError("Invalid canonical batch plan")
    steps=payload["steps"]
    if [(s["host"],s["uuid"]) for s in steps]!=_selection([(s["host"],s["uuid"]) for s in steps]):
        raise ValueError("Invalid stored batch targets")
    if any(s.get("adapter")!="coolify_update" for s in steps):
        raise ValueError("Unsupported batch adapter")
    return plan


def review(token,plan):
    payload=plan.read()
    return {"id":token,"host":"multiple Coolify hosts","action":BATCH_ACTION,
            "title":f"Batch update: {len(payload['steps'])} stacks",
            "batch_fingerprint":plan.fingerprint,
            "script":"SHA-256: "+plan.fingerprint+"\n"+json.dumps(payload,ensure_ascii=True,indent=2),
            "impact":payload["impact"]+" Stop at first failed or uncertain step."}


def prepare_batch(targets,workflow_id=None,step_key=None):
    import workflow_ops
    bound=workflow_ops.binding_pair(workflow_id,step_key)
    if bound:
        scope=workflow_ops.batch_scope(targets)
        workflow_ops.adapter_preflight(workflow_id,step_key,workflow_ops.BATCH_HOST,'coolify:batch',scope,{})
    plan=collect_plan(targets)
    token=secrets.token_urlsafe(24)
    with core.transaction() as db:
        if bound:
            db.execute('BEGIN IMMEDIATE')
            actual=[(s['host'],s['uuid']) for s in plan.read()['steps']]
            if actual!=_selection(targets) or workflow_ops.batch_scope(actual)!=scope:
                raise ValueError('Collected batch scope differs from workflow')
            workflow_ops.bind_adapter(db,workflow_id,step_key,workflow_ops.BATCH_HOST,'coolify:batch',scope,{},token)
        db.execute("CREATE TABLE IF NOT EXISTS batch_bindings (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL)")
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                   (token,"multiple Coolify hosts",plan.canonical,BATCH_ACTION,int(time.time())+600,"pending",""))
        db.execute("INSERT INTO batch_bindings VALUES (?,?)",(token,plan.fingerprint))
    return review(token,plan)


def initial_progress(plan):
    return [{"host":s["host"],"uuid":s["uuid"],"name":s["service"]["name"],
             "state":"not_executed"} for s in plan.read()["steps"]]


def _verified(step,result):
    """Require both strict fresh CUP confirmation and complete runtime evidence."""
    if result.get("exit_code")!=0 or result.get("outcome")!="verified_runtime":
        return False
    d=result.get("verification",{})
    cup=d.get("cup",{})
    if cup.get("refresh_confirmed") is not True or cup.get("all_up_to_date") is not True or not cup.get("last_updated"):
        return False
    old={c["name"]:c for c in step["before"]}
    rows=d.get("after",[])
    checks=d.get("checks",[])
    if len(rows)!=len(old) or len(checks)!=len(old):
        return False
    after={c["name"]:c for c in rows}
    by_name={c["name"]:c for c in checks}
    if set(after)!=set(old) or set(by_name)!=set(old):
        return False
    tags={c["tag"] for c in old.values()}
    cup_rows=cup.get("images",[])
    if len(cup_rows)!=len(tags) or {c["image"] for c in cup_rows}!=tags or any(c["status"]!="up_to_date" for c in cup_rows):
        return False
    changed={e["image"] for e in step["cup"] if e["status"]=="update_available"}
    return all(by_name[name].get("ok") is True and after[name]["tag"]==c["tag"]
               and (c["tag"] not in changed or after[name]["image_id"]!=c["image_id"])
               for name,c in old.items())


def execute_batch(token,raw):
    # This entry point is called only by the existing human-approved job dispatcher.
    with core.transaction() as db:
        plan=bound_plan(db,token,raw)
    steps=plan.read()["steps"]
    records=initial_progress(plan)
    details={"title":f"Batch update: {len(steps)} stacks","batch":records,
             "batch_fingerprint":plan.fingerprint}
    def persist(stage,logs=None):
        core.job_update(token,stage,details,logs)
    def result(message,ok=False):
        return {"exit_code":0 if ok else 1,"output":message,"outcome":"verified_runtime_and_cup" if ok else "stopped; inspect before preparing a new batch",
                "batch":records,"batch_fingerprint":plan.fingerprint}
    persist("batch_preflight")
    try:
        revalidate_plan(plan)
    except Exception as exc:
        persist("batch_blocked")
        return result("Full batch revalidation failed; no stack executed ("+type(exc).__name__+")")
    for index,step in enumerate(steps):
        record=records[index]
        record["state"]="preflight"
        persist("batch_preflight")
        try:
            current=collect_plan([(step["host"],step["uuid"])])
            if _canonical(current.read()["steps"][0])!=_canonical(step):
                raise ValueError("Step evidence changed")
        except Exception as exc:
            record.update(state="blocked",reason=type(exc).__name__)
            persist("batch_blocked")
            return result("Step revalidation failed; batch stopped before this update.")
        # Persist before invoking the fixed mutation adapter; a process crash
        # will never requeue the action and this step remains uncertain.
        record["state"]="running"
        persist("batch_running")
        def progress(stage,verification,logs=None):
            record["stage"]=stage
            if type(verification.get("activity_id")) is int:
                record["activity_id"]=verification["activity_id"]
            persist("batch_running",logs)
        try:
            out=coolify_ops.execute_update(token,{**step,"timeout":1200},progress_callback=progress,strict_cup=True,
                                           before_start=lambda: _exclusive(step,_host_index(step['host'])))
            verified=_verified(step,out)
            record["runtime_verified"]=out.get("exit_code")==0 and out.get("outcome")=="verified_runtime"
            cup=out.get("verification",{}).get("cup",{})
            record["cup_confirmed"]=cup.get("refresh_confirmed") is True and cup.get("all_up_to_date") is True
            record["exit_code"]=out.get("exit_code")
        except Exception as exc:
            verified=False
            record["reason"]=type(exc).__name__
        record["state"]="completed" if verified else "failed_or_unknown"
        persist("batch_running" if verified else "batch_stopped")
        if not verified:
            return result("Batch stopped at first failed or uncertain stack; remaining stacks were not executed.")
    persist("batch_verified")
    return result("All selected stacks completed sequentially; runtime and fresh CUP verification passed.",True)
