"""Independent bounded, read-only specialist observations. No action dispatch."""
import time
from native_widget_views import scalar, PAGE_SIZE
from native_service_manager import project_routes

SPECS = {
    "jobs": ("id", "host", "action", "state", "expires"),
    "performance": ("layer", "operation", "samples", "p50_ms", "p95_ms", "max_ms"),
    "igir_reports": ("kind", "path"),
    "igir_storage": ("scope", "total_bytes", "used_bytes", "available_bytes", "used_pct"),
}


def performance_window(raw, groups):
    """Existing bounded sample metadata, not client timings or success counts."""
    def integer(value):
        return type(value) is int and 0 <= value <= 2**53-1
    samples, capacity = raw.get("samples"), raw.get("capacity")
    oldest, latest = raw.get("oldest_timestamp"), raw.get("latest_timestamp")
    if (not integer(samples) or not integer(capacity) or not 0 <= samples <= capacity
            or any(not isinstance(row, dict) or not integer(row.get("samples")) for row in groups)
            or sum(row["samples"] for row in groups) != samples
            or (samples == 0 and (oldest is not None or latest is not None))
            or (samples > 0 and (not integer(oldest) or not integer(latest) or oldest > latest))):
        return None
    dropped = raw.get("dropped_this_process")
    return {"samples": samples, "capacity": capacity, "oldest_timestamp": oldest,
            "latest_timestamp": latest, "dropped_this_process": dropped if integer(dropped) else None}


# Fixed server timing labels; no error strings, payloads or caller metadata.
TIMING_OUTCOMES = ("returned", "succeeded", "raised", "partial", "timeout", "failed", "busy", "unknown")


def timing_outcomes(row):
    outcomes, samples = row.get("outcomes"), row.get("samples")
    if (type(samples) is not int or not 1 <= samples <= 2**53-1
            or not isinstance(outcomes, dict) or not outcomes
            or not set(outcomes) <= set(TIMING_OUTCOMES)
            or any(type(n) is not int or not 0 <= n <= samples for n in outcomes.values())
            or sum(outcomes.values()) != samples):
        return None
    return {key: outcomes[key] for key in TIMING_OUTCOMES if key in outcomes}


def read_specialist(sources, section, offset=0):
    if section not in SPECS or type(offset) is not int or not 0 <= offset <= 10000 or offset % PAGE_SIZE:
        raise ValueError("Invalid specialist page")
    base = {"schema": 1, "section": section, "offset": offset, "observed_at": int(time.time())}
    def unavailable():
        return {**base, "status": "unavailable", "rows": [], "has_more": False}
    if section not in sources:
        return unavailable()
    try:
        extra = {}
        # Fixed adapter per section. No target, path or URL comes from the widget.
        if section == "igir_storage":
            if offset:
                return unavailable()
            raw=sources[section]()
            if not isinstance(raw,dict) or raw.get("collection_status")!="ok" or raw.get("scope")!="rom_share_filesystem":
                return unavailable()
            metrics=raw.get("metrics")
            if not isinstance(metrics,dict):
                return unavailable()
            values={k:metrics.get(k) for k in ("total_bytes","used_bytes","available_bytes","used_pct")}
            if any(type(v) is not int or not 0<=v<=2**53-1 for v in values.values()):
                return unavailable()
            if values["total_bytes"]==0 or values["used_bytes"]+values["available_bytes"]>values["total_bytes"] or values["used_pct"]>100:
                return unavailable()
            rows=[{"scope":"rom_share_filesystem",**values}]
            more=False
            coverage="filesystem_capacity_only_not_rom_inventory"
        elif section == "igir_reports":
            raw = sources[section](directory="reports", offset=offset, limit=PAGE_SIZE)
            rows = raw.get("items") if isinstance(raw, dict) else None
            if (not isinstance(rows, list) or len(rows) > PAGE_SIZE or
                    raw.get("collection_status") != "ok" or type(raw.get("has_more")) is not bool):
                return unavailable()
            more = raw["has_more"]
            coverage = "scoped_live_listing_not_immutable"
        else:
            raw = sources[section](limit=100 if section == "jobs" else 500)
            rows = raw if section == "jobs" else raw.get("groups") if isinstance(raw, dict) else None
            if not isinstance(rows, list) or len(rows) > 500:
                return unavailable()
            if section == "performance" and raw.get("collection_status") != "ok":
                return unavailable()
            if section == "performance":
                extra["sample_window"] = performance_window(raw, rows)
            more = offset+PAGE_SIZE < len(rows)
            rows = rows[offset:offset+PAGE_SIZE]
            coverage = "bounded_recent_observations_not_complete_history"
        if any(not isinstance(row, dict) for row in rows):
            return unavailable()
        projected = [{key: scalar(row.get(key)) for key in SPECS[section]} for row in rows]
        if section == "performance":
            for row, original in zip(projected, rows):
                row["outcomes"] = timing_outcomes(original)
        return {**base, "observed_at": int(time.time()), "status": "ok",
                "coverage": coverage, "rows": projected,
                "has_more": more, **extra}
    except Exception:
        # Never pass exception messages, remote logs or config to the widget.
        return unavailable()


def read_host_health(source, hosts, host):
    """Explicit observation of one managed host (configured or verified onboarded); no CUP or inventory refresh."""
    import math
    if type(host) is not str or host not in hosts:
        raise ValueError("Unknown managed host")
    base = {"schema": 1, "host": host, "status": "unavailable", "observed_at": int(time.time())}
    def number(value, upper=2**53-1):
        return value if type(value) in (int,float) and math.isfinite(value) and 0 <= value <= upper else None
    def count(value):
        return value if type(value) is int and 0 <= value <= 2**53-1 else None
    def observed(checks, name):
        part = checks.get(name)
        return part if isinstance(part, dict) and part.get("status") == "ok" else {}
    try:
        if source is None:
            return base
        raw = source(host)
        if not isinstance(raw, dict) or raw.get("host") != host or raw.get("collection_status") not in ("ok","partial"):
            return base
        checks = raw.get("checks")
        if not isinstance(checks, dict):
            return base
        cpu, mem, disk, uptime = (observed(checks,k) for k in ("cpu","memory","disk","uptime"))
        units, zombies = (observed(checks,k) for k in ("failed_units","zombies"))
        mounts = disk.get("mounts")
        root = {}
        disk_count = high_count = None
        if isinstance(mounts,list) and len(mounts)<=100 and all(isinstance(m,dict) for m in mounts):
            roots = [m for m in mounts if m.get("target")=="/"]
            root = roots[0] if len(roots)==1 else {}
            disk_count = len(mounts)
            usages = [number(m.get("used_pct"),10000) for m in mounts]
            if all(v is not None for v in usages):
                high_count = sum(v>=90 for v in usages)
        metrics = {
            "cpu_usage_pct": number(cpu.get("usage_pct"),100),
            "cpu_iowait_pct": number(cpu.get("iowait_pct"),100),
            "cpu_sample_seconds": number(cpu.get("sample_seconds"),60),
            "logical_cpus": count(uptime.get("logical_cpus")),
            "load_1": number(uptime.get("load_1")),
            "memory_used_pct": number(mem.get("used_pct"),100),
            "memory_total_bytes": count(mem.get("total_bytes")),
            "memory_available_bytes": count(mem.get("available_bytes")),
            "root_used_pct": number(root.get("used_pct"),10000),
            "root_total_bytes": count(root.get("total_bytes")),
            "root_available_bytes": count(root.get("available_bytes")),
            "disk_mount_count": disk_count,
            "high_usage_mount_count": high_count,
            "failed_units": count(units.get("count")),
            "zombie_count": count(zombies.get("count")),
        }
        if all(v is None for v in metrics.values()):
            return base
        return {**base, "status":"ok" if raw["collection_status"]=="ok" and all(v is not None for v in metrics.values()) else "partial",
                "observed_at":int(time.time()),"metrics":metrics,"coverage":"single_host_fixed_diagnostic"}
    except Exception:
        return base


CONFIG_FIELDS=("raw_compose","generated_compose","environment_metadata","placement",
               "component_inventory","route_configuration","database_exposure","service_name")


def project_configuration_comparison(raw):
    import re
    base={"status":"unavailable","baseline_action_id":None,"previous_action_id":None,"fields":{},"rollback_verified":False}
    if not isinstance(raw,dict) or raw.get("rollback_verified") is not False:
        return base
    status=raw.get("status");fields=raw.get("fields");baseline=raw.get("baseline_action_id");previous=raw.get("previous_action_id")
    if status=="no_verified_history" and fields=={} and baseline is None and previous is None:
        return {**base,"status":status}
    valid=lambda v:isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_-]{32}",v) is not None
    if (status not in ("match","changed") or not valid(baseline) or previous is not None and (not valid(previous) or previous==baseline)
            or not isinstance(fields,dict) or set(fields)!=set(CONFIG_FIELDS)
            or any(v not in ("match","changed") for v in fields.values())
            or (status=="changed")!=any(v=="changed" for k,v in fields.items() if k!="generated_compose")):
        return base
    return {**base,"status":status,"baseline_action_id":baseline,"previous_action_id":previous,"fields":{k:fields[k] for k in CONFIG_FIELDS}}


DEPLOYMENT_PAGE_SIZE = 5


def read_service_detail(lookup, deployments, configuration, node_id, snapshot_id, deployment_offset=0):
    """Bounded, exact service/app detail. No release, apply, probe or secret values."""
    import re
    if type(node_id) is not str or not 1<=len(node_id)<=800 or type(snapshot_id) is not str or not re.fullmatch(r"[a-f0-9]{64}",snapshot_id):
        raise ValueError("Invalid service identity")
    if type(deployment_offset) is not int or not 0<=deployment_offset<=2**53-1 or deployment_offset%DEPLOYMENT_PAGE_SIZE:
        raise ValueError("Invalid deployment page offset")
    base={"schema":1,"id":node_id,"snapshot_id":snapshot_id,"status":"unavailable","observed_at":int(time.time()),"rows":[]}
    try:
        if lookup is None:
            return base
        target=lookup(node_id,snapshot_id)
        if not isinstance(target,dict):
            return base
        if target.get("status") in ("snapshot_changed","snapshot_stale","unsupported"):
            return {**base,"status":target["status"]}
        if target.get("status")!="ok" or target.get("id")!=node_id:
            return base
        base["snapshot_stale"]=target.get("snapshot_stale") is not False
        kind,uuid=target.get("kind"),target.get("uuid")
        if type(uuid) is not str or not re.fullmatch(r"[A-Za-z0-9-]{8,64}",uuid):
            return base
        if kind=="git" and deployments is not None:
            result=deployments(uuid,limit=DEPLOYMENT_PAGE_SIZE,offset=deployment_offset)
            rows=result.get("items") if isinstance(result,dict) and result.get("application_uuid")==uuid else None
            if (not isinstance(rows,list) or len(rows)>DEPLOYMENT_PAGE_SIZE or any(not isinstance(r,dict) for r in rows)
                    or type(result.get("offset")) is not int or result["offset"]!=deployment_offset
                    or type(result.get("has_more")) is not bool
                    or result["has_more"] and len(rows)!=DEPLOYMENT_PAGE_SIZE):
                return base
            keys=("deployment_uuid","commit","deployment_state","created_at","updated_at","finished_at")
            return {**base,"status":"ok","kind":"deployments","observed_at":int(time.time()),
                    "deployment_offset":deployment_offset,"has_more":result["has_more"],
                    "coverage":"live_deployment_page_not_immutable_history",
                    "rows":[{k:scalar(r.get(k)) for k in keys} for r in rows]}
        if deployment_offset:
            return {**base,"status":"unsupported"}
        if kind=="compose" and configuration is not None:
            r=configuration(target["host"],uuid)
            if not isinstance(r,dict) or r.get("service_uuid")!=uuid:
                return base
            keys=r.get("approved_env_keys")
            if not isinstance(keys,list) or len(keys)>100 or any(type(k) is not str or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}",k) for k in keys):
                return base
            summary={"managed_native":scalar(r.get("managed_native")),"approved_env_matches":scalar(r.get("approved_env_matches")),"approved_env_key_count":len(keys),"public_databases":scalar(r.get("public_databases"))}
            routes=project_routes(r)
            return {**base,"status":"ok","kind":"configuration","observed_at":int(time.time()),
                    "host":target["host"],"service_uuid":uuid,
                    "applications":routes,"configuration_comparison":project_configuration_comparison(r.get("configuration_comparison")),
                    "rows":[summary]+[{"environment_key":k} for k in keys]}
        return {**base,"status":"unsupported"}
    except Exception:
        return base


def read_migration_evidence(dependencies, impact, node_id, snapshot_id, dependency_offset=0, impact_offset=0):
    """Stored dependency/impact evidence for planning, not a backup or mutation plan."""
    import re
    if type(node_id) is not str or not 1<=len(node_id)<=800 or type(snapshot_id) is not str or not re.fullmatch(r"[a-f0-9]{64}",snapshot_id):
        raise ValueError("Invalid migration evidence identity")
    base={"schema":1,"id":node_id,"snapshot_id":snapshot_id,"kind":"migration_evidence",
          "status":"unavailable","rows":[]}
    for offset in (dependency_offset, impact_offset):
        if type(offset) is not int or not 0<=offset<=2**53-1 or offset%PAGE_SIZE:
            raise ValueError("Invalid migration evidence offset")
    def page(raw, offset, direction=None):
        if not isinstance(raw,dict) or raw.get("node_id")!=node_id:
            return "unavailable"
        if raw.get("snapshot_id")!=snapshot_id:
            return "snapshot_changed"
        if raw.get("stale") is not False:
            return "snapshot_stale"
        rows=raw.get("items")
        total=raw.get("total")
        if (raw.get("offset")!=offset or type(total) is not int or not 0<=total<=2**53-1 or
                not isinstance(rows,list) or len(rows)!=min(max(0,total-offset),PAGE_SIZE) or
                type(raw.get("has_more")) is not bool or raw["has_more"]!=(offset+len(rows)<total) or
                any(not isinstance(r,dict) for r in rows) or
                raw.get("collection_status") not in ("ok","partial") or
                (direction is not None and raw.get("direction")!=direction)):
            return "unavailable"
        return "ok"
    try:
        if dependencies is None or impact is None:
            return base
        direct=dependencies(node_id,direction="depends_on",offset=dependency_offset,limit=PAGE_SIZE)
        status=page(direct,dependency_offset,"depends_on")
        if status!="ok":
            return {**base,"status":status}
        downstream=impact(node_id,offset=impact_offset,limit=PAGE_SIZE)
        status=page(downstream,impact_offset)
        if status!="ok":
            return {**base,"status":status}
        rows=[]
        for edge in direct["items"]:
            if edge.get("from")!=node_id or type(edge.get("to")) is not str:
                return base
            rows.append({"relationship":"direct_dependency","id":scalar(edge["to"]),
                         "kind":scalar(edge.get("kind")),"confidence":scalar(edge.get("confidence")),
                         "source":scalar(edge.get("source")),"hops":1})
        for row in downstream["items"]:
            evidence=row.get("evidence")
            if (not isinstance(evidence,list) or not 1<=len(evidence)<=2048 or
                    any(not isinstance(e,dict) for e in evidence) or
                    evidence[0].get("to")!=node_id or evidence[-1].get("from")!=row.get("id") or
                    any(evidence[i].get("to")!=evidence[i-1].get("from") for i in range(1,len(evidence)))):
                return base
            rows.append({"relationship":"potential_downstream_impact","id":scalar(row.get("id")),
                         "name":scalar(row.get("name")),"host":scalar(row.get("host")),
                         "first_link_kind":scalar(evidence[0].get("kind")),
                         "first_link_confidence":scalar(evidence[0].get("confidence")),
                         "hops":len(evidence)})
        return {**base,"status":"ok","rows":rows,"dependency_count":direct["total"],
                "potential_impact_count":downstream["total"],"has_more":direct["has_more"] or downstream["has_more"],
                "dependency_offset":dependency_offset,"impact_offset":impact_offset,
                "dependency_has_more":direct["has_more"],"impact_has_more":downstream["has_more"],
                "collection_status":"ok" if direct["collection_status"]==downstream["collection_status"]=="ok" else "partial",
                "backup_verified":None,"restore_verified":None,"capacity_verified":None,
                "downtime_verified":None,"rollback_verified":None}
    except Exception:
        return base
