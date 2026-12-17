"""Native Service Manager reads the existing Coolify/CUP adapters.

The candidate selection is advisory. Only the original batch preparation
adapter may prepare an immutable plan; only the original approval may run it.
"""
import re
import time
from urllib.parse import urlsplit

from native_widget_views import scalar

UUID = re.compile(r"[A-Za-z0-9-]{8,64}")
SNAPSHOT = re.compile(r"[a-f0-9]{64}")


def read_batch_candidates(discover):
    base = {"schema": 1, "status": "unavailable", "candidates": [], "excluded": []}
    try:
        # This is the very same fresh CUP discovery as the public
        # coolify_batch_discover tool, not a second registry or cached scan.
        raw = discover()
        if not isinstance(raw, dict):
            return base
        candidates, excluded = raw.get("candidates"), raw.get("excluded")
        limit, stamp = raw.get("max_stacks"), scalar(raw.get("cup_last_updated"))
        if (not isinstance(candidates, list) or not isinstance(excluded, list)
                or type(limit) is not int or limit < 1 or not stamp):
            return base
        seen = set()
        rows = []
        for candidate in candidates:
            host, uuid = candidate["host"], candidate["uuid"]
            if (not isinstance(host, str) or not host or not isinstance(uuid, str)
                    or not UUID.fullmatch(uuid) or uuid in seen):
                return base
            seen.add(uuid)
            rows.append({
                "host": host, "uuid": uuid, "name": scalar(candidate.get("name")),
                "images": [{k: scalar(image.get(k)) for k in
                            ("image", "status", "type", "remote_digest")}
                           for image in candidate["images"]],
                "components": [{k: scalar(component.get(k)) for k in
                                ("name", "state", "health", "tag", "image_id")}
                               for component in candidate["components"]],
                "databases": [scalar(name) for name in candidate["databases"]],
            })
        return {**base, "status": "ok", "max_stacks": limit,
                "cup_last_updated": stamp, "candidates": rows,
                "excluded": [{k: scalar(row.get(k)) for k in ("host", "uuid", "reason")}
                             for row in excluded]}
    except Exception:
        # Adapter exceptions may contain remote or private data.
        return base


def runtime_cup(scan, host, rows):
    """Per-container CUP evidence from one existing CUP scan (no new scan).
    Matches the exact image reference of each running container on its host."""
    by_image = {}
    for image in scan.get("monitored_images") or []:
        if isinstance(image, dict) and image.get("host") == host and image.get("in_use") is True:
            by_image.setdefault(image.get("image"), []).append(image.get("status"))
    updates = {}
    for update in scan.get("updates") or []:
        if isinstance(update, dict) and update.get("host") == host and update.get("in_use") is True:
            updates.setdefault(update.get("image"), update)
    out = []
    for row in rows:
        tag = row.get("tag")
        states = by_image.get(tag)
        status = ("not_monitored" if not states else "update_available" if "update_available" in states
                  else "up_to_date" if all(x == "up_to_date" for x in states) else "unknown")
        item = {"cup_status": status}
        update = updates.get(tag) if status == "update_available" else None
        if isinstance(update, dict):
            item["cup_update_type"] = scalar(update.get("type"))
            for key in ("current_version", "new_version", "new_tag", "remote_digest"):
                if update.get(key) is not None:
                    item["cup_" + key] = scalar(update.get(key))
        out.append(item)
    return out


def read_service_runtime(lookup, service, snapshot, servers, node_id, snapshot_id, cup_read=None):
    """Observe the current exact Compose stack, independently of deployment status."""
    if (type(node_id) is not str or not 1 <= len(node_id) <= 800
            or type(snapshot_id) is not str or not SNAPSHOT.fullmatch(snapshot_id)):
        raise ValueError("Invalid service identity")
    base = {"schema": 1, "id": node_id, "snapshot_id": snapshot_id,
            "kind": "runtime", "status": "unavailable", "rows": []}
    try:
        target = lookup(node_id, snapshot_id)
        if target.get("status") in ("snapshot_changed", "snapshot_stale", "unsupported"):
            return {**base, "status": target["status"]}
        if target.get("status") != "ok" or target.get("id") != node_id:
            return base
        if target.get("kind") != "compose":
            return {**base, "status": "unsupported"}
        host, uuid = target["host"], target["uuid"]
        if host not in servers or not isinstance(uuid, str) or not UUID.fullmatch(uuid):
            return {**base, "status": "unsupported"}
        # Reconfirm live placement before reading the exact Docker project.
        info = service(uuid)
        if info.get("uuid") != uuid or info.get("server_uuid") != servers[host]:
            return {**base, "status": "snapshot_changed"}
        rows = snapshot(host, uuid)
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            return base
        projected = [{k: scalar(row.get(k)) for k in
                      ("id", "name", "tag", "image_id", "state", "health")}
                     for row in rows]
        cup = {"status": "not_read"}
        if cup_read is not None:
            try:
                scan = cup_read()
                for row, item in zip(projected, runtime_cup(scan, host, rows)):
                    row.update(item)
                cup = {"status": "ok", "last_updated": scalar(scan.get("last_updated")),
                       "scan_mode": scalar(scan.get("scan_mode")), "mutation_authority": False}
            except Exception:
                # CUP is supplementary; runtime evidence stays valid without it.
                cup = {"status": "unavailable"}
        return {**base, "status": "ok", "host": host, "service_uuid": uuid,
                "snapshot_stale": target.get("snapshot_stale") is not False,
                "observed_at": int(time.time()),
                "rows": projected, "cup": cup,
                "coverage": "container_runtime_and_cached_cup" if cup["status"] == "ok" else "container_runtime_only"}
    except Exception:
        return base


def project_routes(raw):
    """Project validated HTTPS routes only; never raw configuration or env values."""
    routes = raw.get("applications")
    if not isinstance(routes, dict) or len(routes)>32:
        return None
    result=[]
    for component,row in routes.items():
        if (not isinstance(component,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}",component)
                or not isinstance(row,dict) or not isinstance(row.get("uuid"),str)
                or not UUID.fullmatch(row["uuid"]) or not isinstance(row.get("domains"),list)
                or len(row["domains"])>8):
            return None
        domains=[]
        for domain in row["domains"]:
            if (not isinstance(domain,str) or len(domain)>256 or not re.fullmatch(
                    r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?::[0-9]{1,5})?",domain)):
                return None
            try:
                port=urlsplit(domain).port
            except ValueError:
                return None
            if port is not None and not 1<=port<=65535:
                return None
            domains.append(domain)
        if len(set(domains))!=len(domains) or len({urlsplit(d).hostname for d in domains})!=len(domains):
            return None
        result.append({"component":component,"application_uuid":row["uuid"],"domains":domains})
    if len({r["application_uuid"] for r in result})!=len(result):
        return None
    return result


def read_service_endpoint(lookup, configuration, probe, node_id, snapshot_id, component, domain, path="/"):
    """Read an exact currently configured route through the original guarded probe."""
    if (type(node_id) is not str or not 1<=len(node_id)<=800
            or type(snapshot_id) is not str or not SNAPSHOT.fullmatch(snapshot_id)):
        raise ValueError("Invalid service identity")
    base={"schema":1,"id":node_id,"snapshot_id":snapshot_id,"kind":"endpoint",
          "status":"unavailable","rows":[]}
    try:
        target=lookup(node_id,snapshot_id)
        if target.get("status") in ("snapshot_changed","snapshot_stale","unsupported"):
            return {**base,"status":target["status"]}
        if target.get("status")!="ok" or target.get("id")!=node_id or target.get("kind")!="compose":
            return base
        host,uuid=target["host"],target["uuid"]
        if not isinstance(uuid,str) or not UUID.fullmatch(uuid):
            return base
        # configuration_status verifies live service placement and canonical
        # routes; never probe a hostname supplied only by the widget.
        raw=configuration(host,uuid)
        if raw.get("service_uuid")!=uuid:
            return base
        routes=project_routes(raw)
        if routes is None or not any(r["component"]==component and domain in r["domains"] for r in routes):
            return {**base,"status":"snapshot_changed"}
        hostname=urlsplit(domain).hostname
        # Coolify's optional :port denotes the INTERNAL service port.
        # Probe the configured public HTTPS hostname on 443, not that port.
        try:
            result=probe(host,hostname,443,"https",path)
        except ValueError:
            return {**base,"status":"unsupported","reason":"existing_probe_policy"}
        if (not isinstance(result,dict) or result.get("host")!=host or result.get("target")!=hostname
                or result.get("status") not in ("ok","partial","failed","unknown")):
            return base
        fields=("status","health","http_status","tls_version","elapsed_ms","redirect_present")
        return {**base,"status":"ok","host":host,"service_uuid":uuid,"component":component,
                "domain":domain,"path":path,"observed_at":int(time.time()),
                "snapshot_stale":target.get("snapshot_stale") is not False,
                "coverage":"https_head_only","rows":[{k:scalar(result.get(k)) for k in fields}]}
    except Exception:
        return base


JOB_ID=re.compile(r"[A-Za-z0-9_-]{32}")
JOB_STATES={"pending","queued","executing","succeeded","failed_or_unknown","rejected","expired"}


def job_evidence(source, action_id):
    """Project the original durable job, not its raw logs or action payload."""
    if not isinstance(action_id,str) or not JOB_ID.fullmatch(action_id):
        raise ValueError("Invalid job identity")
    base={"schema":1,"id":action_id,"kind":"job","status":"unavailable","rows":[],"targets":[]}
    try:
        job=source(action_id)
        if job.get("id")!=action_id or job.get("state") not in JOB_STATES:
            return base
        host,action,state=job["host"],job["action"],job["state"]
        result=job.get("result") or {}
        detail=job.get("details") or {}
        if not isinstance(result,dict) or not isinstance(detail,dict):
            return base
        verification=result.get("verification",detail)
        if not isinstance(verification,dict):
            return base
        outcome=result.get("outcome")
        rows=[{"state":state,"stage":scalar(job.get("stage")),"outcome":scalar(outcome),
               "exit_code":scalar(result.get("exit_code")),"updated":scalar(job.get("updated"))}]
        targets=[]
        terms=detail.get("queue_review")
        if isinstance(terms,dict):
            rows.append({k:scalar(terms.get(k)) for k in ("review_expires","queue_seconds","approved_at","queue_expires","mode")})
        if action=="coolify_batch_update":
            batch=result.get("batch",detail.get("batch",[]))
            if not isinstance(batch,list) or len(batch)>8:
                return base
            for row in batch:
                if not isinstance(row,dict) or not isinstance(row.get("host"),str) or not isinstance(row.get("uuid"),str) or not UUID.fullmatch(row["uuid"]):
                    return base
                targets.append({"host":row["host"],"service_uuid":row["uuid"]})
                rows.append({k:scalar(row.get(k)) for k in ("host","uuid","name","state","stage","activity_id","runtime_verified","cup_confirmed","exit_code")})
        elif action in ("coolify_update","coolify_provision"):
            uuid=verification.get("service_uuid")
            target=verification.get("target")
            target_host=target.get("host") if isinstance(target,dict) else target
            if isinstance(uuid,str) and UUID.fullmatch(uuid) and target_host==host:
                targets.append({"host":host,"service_uuid":uuid})
                cup=verification.get("cup")
                rows.append({"service_uuid":uuid,"host":host,"operation":scalar(verification.get("operation")),
                    "activity_id":scalar(verification.get("activity_id")),
                    "coolify_status":scalar(verification.get("coolify_status")),
                    "runtime_verified":state=="succeeded" and outcome=="verified_runtime",
                    "registry_digest_verified":scalar(verification.get("registry_digest_verified")),
                    "cup_confirmed":cup.get("refresh_confirmed") is True and cup.get("all_up_to_date") is True if isinstance(cup,dict) else None})
        runs=job.get("output_runs") or []
        if isinstance(runs,list):
            for capture in runs:
                if isinstance(capture,dict):
                    rows.append({"output_run":scalar(capture.get("run_id")),"output_state":scalar(capture.get("state")),
                                 "output_bytes":scalar(capture.get("available_bytes")),"output_sha256":scalar(capture.get("sha256")),
                                 "output_reason":scalar(capture.get("reason"))})
        can_apply=(action=="coolify_provision" and len(targets)==1 and verification.get("operation")=="configure"
                   and ((state=="succeeded" and outcome=="configured_verified") or
                        (state=="failed_or_unknown" and outcome=="configured_partial")))
        can_download=False
        if action=="file_download" and state=="succeeded":
            name,size,digest,expires=(result.get(k) for k in ("name","size","sha256","resource_expires"))
            native_parts=(result.get('export_schema')==1 and result.get('part_bytes')==8*1024*1024 and type(size) is int and size>=0
                          and type(result.get('part_count')) is int and result['part_count']==(size+8*1024*1024-1)//(8*1024*1024))
            if (isinstance(name,str) and scalar(name) is not None and type(size) is int and size>=0 and (size<=16*1024*1024 or native_parts)
                    and isinstance(digest,str) and SNAPSHOT.fullmatch(digest) and type(expires) is int):
                can_download=expires>time.time()
                rows.append({"name":scalar(name),"bytes":size,"sha256":digest,"resource_expires":expires,
                             "client_receipt":"unverified",**({"multipart":size>16*1024*1024,"part_count":result['part_count']} if native_parts else {})})
        if action in ("routine_volume_backup","routine_backup_verify","routine_restore_test"):
            auth=detail.get("authorization")
            if isinstance(auth,dict) and auth.get("mode")=="owner_policy":
                rows.append({k:scalar(auth.get(k)) for k in ("mode","policy_id","volume","backup_root","source_backup_id","restore_test_root") if k in auth})
            if isinstance(verification,dict) and verification.get("verification")=="archive_readable_and_hashed":
                rows.append({k:scalar(verification.get(k)) for k in ("archive","bytes","sha256","source_consistency","restore_tested")})
            elif isinstance(verification,dict) and verification.get("archive_verified") is True:
                rows.append({k:scalar(verification.get(k)) for k in ("archive","bytes","sha256","archive_verified","filesystem_smoke_test","files","restored_bytes","metadata_restored","scratch_cleaned","application_restore_tested","live_restore_performed") if k in verification})
        session=detail.get("transfer_session")
        can_stop_transfer=action=="file_page" and state in ("executing","failed_or_unknown") and isinstance(session,dict) and session.get("can_stop") is True
        if action=="file_page":
            if isinstance(session,dict):
                rows.append({k:scalar(session.get(k)) for k in ("phase","observed_at","requested_at","remote_stop_requested")})
            evidence=result.get("transfer_evidence")
            if isinstance(evidence,dict) and evidence.get("schema")==1 and evidence.get("client_receipt")=="unverified":
                served=evidence.get("served")
                if isinstance(served,list) and len(served)<=20:
                    rows.append({"reason":scalar(evidence.get("reason")),"requested":scalar(evidence.get("requested")),
                                 "all_server_writes":scalar(evidence.get("all_server_writes")),"client_receipt":"unverified"})
                    rows.extend({k:scalar(r.get(k)) for k in ("index","bytes","sha256")} for r in served if isinstance(r,dict))
        return {**base,"status":"ok","host":scalar(host),"action":scalar(action),"job_state":state,"expires":scalar(job.get("expires")),
                "rows":rows,"targets":targets,"can_request_configuration_apply":can_apply,
                "can_request_download_result":can_download,
                "can_stop_transfer":can_stop_transfer,"transfer_session_phase":scalar(session.get("phase")) if isinstance(session,dict) else None,
                "coverage":"stored_job_evidence_not_current_runtime"}
    except Exception:
        return base


def read_job_output(source, action_id, run_id, offset=0):
    """One exact stored sanitized page. No remote call, replay or raw log fallback."""
    if (not isinstance(action_id,str) or not JOB_ID.fullmatch(action_id)
            or not isinstance(run_id,str) or not JOB_ID.fullmatch(run_id)
            or type(offset) is not int or not 0<=offset<=2**53-1):
        raise ValueError("Invalid output identity or offset")
    base={"schema":1,"kind":"job_output","id":action_id,"run_id":run_id,
          "offset":offset,"status":"unavailable"}
    try:
        import hashlib
        manifest,raw,part=source(action_id,run_id,offset)
        state=manifest.get("state")
        total=manifest.get("available_bytes")
        next_offset=part.get("next_offset")
        end=offset+len(raw)
        if (manifest.get("job_id")!=action_id or manifest.get("run_id")!=run_id
                or manifest.get("sanitized") is not True or manifest.get("format")!="utf8_text"
                or state not in ("running","complete","partial","interrupted")
                or type(total) is not int or not end<=total<=2**53-1
                or not isinstance(raw,bytes) or len(raw)>16384
                or part.get("offset")!=offset or part.get("bytes")!=len(raw)
                or part.get("available_bytes")!=total
                or part.get("sha256")!=hashlib.sha256(raw).hexdigest()
                or next_offset!=(end if end<total or state=="running" else None)):
            return base
        return {**base,"status":"ok","state":state,"reason":scalar(manifest.get("reason")),
                "available_bytes":total,"bytes":len(raw),"sha256":part["sha256"],
                "next_offset":next_offset,"text":raw.decode("utf-8"),"sanitized":True}
    except Exception:
        return base


def job_postflight(source, service, snapshot, servers, action_id, host, service_uuid):
    """Re-observe only a target recorded in the existing job; no mutation or CUP refresh."""
    base={"schema":1,"id":action_id,"kind":"job_postflight","status":"unavailable","rows":[]}
    try:
        # Use one immutable observation of the original job for both target
        # selection and historical identity comparison; do not race a later
        # terminal write against an earlier live snapshot.
        job=source(action_id) if isinstance(action_id,str) and JOB_ID.fullmatch(action_id) else {}
        evidence=job_evidence(lambda _:job,action_id)
        if evidence["status"]!="ok" or {"host":host,"service_uuid":service_uuid} not in evidence["targets"] or host not in servers:
            return base
        info=service(service_uuid)
        if info.get("uuid")!=service_uuid or info.get("server_uuid")!=servers[host]:
            return {**base,"status":"placement_changed"}
        current=snapshot(host,service_uuid)
        if not isinstance(current,list) or any(not isinstance(r,dict) for r in current):
            return base
        # The previous job's result is historical. Compare exact identities
        # only when that original adapter actually stored a full container list.
        result=job.get("result") or {}
        verification=result.get("verification") or {}
        old=verification.get("after",verification.get("containers")) if evidence["action"]!="coolify_batch_update" else None
        def identities(rows):
            if not isinstance(rows,list) or not rows:
                return None
            values=[(r["name"],r["id"],r["image_id"]) for r in rows]
            if any(not all(isinstance(v,str) and v for v in x) for x in values) or len({x[0] for x in values})!=len(values):
                return None
            return sorted(values)
        previous=identities(old)
        actual=identities(current)
        return {**base,"status":"ok","host":host,"service_uuid":service_uuid,"observed_at":int(time.time()),
                "matches_recorded_runtime":actual==previous if previous is not None else None,
                "rows":[{k:scalar(r.get(k)) for k in ("id","name","tag","image_id","state","health")} for r in current],
                "coverage":"container_runtime_only","application_verified":None,"data_verified":None}
    except Exception:
        return base
