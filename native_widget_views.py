"""Read-only, bounded presentation of existing infrastructure snapshots.

No refresh, mutation, command execution or authorization is implemented here.
Only projected scalar fields cross the widget boundary.
"""
import re

SECTIONS = ("summary", "hosts", "containers", "services", "cup_updates", "warnings", "topology_nodes", "topology_edges", "topology_proxmox", "topology_arcane")
PAGE_SIZE = 25
COUNTS = ("hosts", "containers", "services", "warnings", "cup_rows")
FIELDS = {
    "hosts": ("id", "host", "role", "hostname", "docker_status", "mount_status", "swarm_state"),
    "containers": ("id", "host", "name", "state", "health", "image", "image_id", "management", "restart_count"),
    "services": ("id", "name", "host", "kind", "state", "build_pack", "management", "update_adapter_hint"),
    "cup_updates": ("host", "image", "type", "status", "in_use", "current_version", "new_version", "new_tag", "version_update_type", "remote_digest"),
    "warnings": ("host", "kind", "id"),
    "topology_nodes": ("id", "host", "name", "kind", "state", "vmid", "guest_type", "template", "cluster_slot", "online", "connected", "quorate", "coverage"),
    "topology_edges": ("from", "to", "kind", "confidence", "source"),
    "topology_proxmox": ("id", "name", "kind", "host", "state", "vmid", "guest_type", "template", "cluster_slot", "node", "online", "quorate", "coverage"),
    "topology_arcane": ("id", "name", "kind", "host", "hostname", "connected"),
}
CONTROLS = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
MAX_LOCAL_DIGESTS = 8


def scalar(value):
    if type(value) is str and 0 < len(value) <= 800:
        return CONTROLS.sub(lambda m: "\\u%04x" % ord(m.group()), value)
    if type(value) is bool:
        return value
    if type(value) is int and -(2**53-1) <= value <= 2**53-1:
        return value
    return None


def mapping(value):
    return value if isinstance(value, dict) else {}


def cup_digests(original):
    """Existing CUP digest evidence only; malformed or oversized lists are unknown, never partial."""
    remote = original.get("remote_digest")
    local = original.get("local_digests")
    remote = remote if type(remote) is str and DIGEST.fullmatch(remote) else None
    if (not isinstance(local, list) or not 0 < len(local) <= MAX_LOCAL_DIGESTS
            or any(type(d) is not str or not DIGEST.fullmatch(d) for d in local)):
        local = None
    else:
        local = sorted(set(local))
    return {"remote_digest": remote, "local_digests": local}


def service_observation(row, historical):
    runtime = mapping(row.get("runtime_observations"))
    result = {"runtime_containers": None, "runtime_running": None,
              "cup_updates_observed": None, "cup_pairs_observed": None,
              "cup_unknown_observed": None, "cup_historical": historical}
    if runtime.get("coverage") != "observed_members_only":
        return result
    containers, running = runtime.get("containers"), runtime.get("running")
    if type(containers) is int and type(running) is int and 0 <= running <= containers <= 2**53-1:
        result.update(runtime_containers=containers, runtime_running=running)
    counts = mapping(runtime.get("observed_cup_image_host_counts", runtime.get("cup_image_host_counts")))
    if (counts and all(type(n) is int and n >= 0 for n in counts.values())
            and 0 < sum(counts.values()) <= 2**53-1):
        total = sum(counts.values())
        updates = counts.get("update_available", 0)
        result.update(cup_pairs_observed=total, cup_updates_observed=updates,
                      cup_unknown_observed=total-updates-counts.get("up_to_date", 0))
    return result


def row_fields(section, row):
    fields = FIELDS[section]
    # The generic topology view uses the same identity fields as the
    # corresponding specialist, without exposing them for unrelated kinds.
    if section == "topology_nodes":
        if row.get("kind") == "pve_guest":
            return fields + ("node",)
        if row.get("kind") == "arcane_agent":
            return fields + ("hostname",)
    return fields


def project(section, offset, raw, expected_snapshot=None):
    if section not in SECTIONS or type(offset) is not int or not 0 <= offset <= 2**53-1 or offset % PAGE_SIZE:
        raise ValueError("Invalid widget page")
    if section == "summary" and offset:
        raise ValueError("Summary has no pages")
    if expected_snapshot is not None and (type(expected_snapshot) is not str or not re.fullmatch(r"[a-f0-9]{64}", expected_snapshot)):
        raise ValueError("Invalid snapshot ID")
    raw = mapping(raw)
    snapshot = raw.get("snapshot_id")
    if not isinstance(snapshot, str) or not re.fullmatch(r"[a-f0-9]{64}", snapshot):
        return {"schema": 1, "section": section, "offset": offset, "status": "unavailable"}
    if expected_snapshot is not None and snapshot != expected_snapshot:
        return {"schema": 1, "section": section, "offset": offset, "status": "snapshot_changed"}
    age = scalar(raw.get("age_seconds"))
    stale = raw.get("stale") is not False or type(age) is not int or age < 0
    cup = mapping(raw.get("cup_freshness"))
    cup_age = scalar(cup.get("age_seconds"))
    cup_stale = cup.get("stale") is not False or type(cup_age) is not int or cup_age < 0
    collection = raw.get("collection_status", raw.get("infrastructure_status", raw.get("status")))
    if collection not in ("ok", "partial", "unknown", "not_collected", "not_configured", "failed"):
        collection = "unknown"
    result = {
        "schema": 1, "section": section, "offset": offset, "status": "ok",
        "snapshot_id": snapshot, "completed_at": scalar(raw.get("completed_at")), "preview": raw.get("preview") is True,
        "age_seconds": age, "stale": stale, "collection_status": collection,
        "cup": {"stale": cup_stale, "age_seconds": cup_age,
                "scan_mode": scalar(cup.get("scan_mode")),
                "last_updated": scalar(cup.get("last_updated")),
                "status": "unknown" if cup_stale else scalar(cup.get("status"))},
    }
    if section == "summary":
        counts = mapping(raw.get("counts"))
        result["counts"] = {key: counts[key] if type(counts.get(key)) is int and 0 <= counts[key] <= 2**53-1 else None for key in COUNTS}
        return result
    rows = raw.get("items")
    total = raw.get("total")
    if (raw.get("section") != section or raw.get("offset") != offset or
        not isinstance(rows, list) or len(rows) > PAGE_SIZE or
        type(total) is not int or not 0 <= total <= 2**53-1 or
        type(raw.get("has_more")) is not bool or
        raw["has_more"] != (offset + len(rows) < total) or
        len(rows) != min(PAGE_SIZE, max(0, total-offset)) or
        any(not isinstance(row, dict) for row in rows)):
        return {"schema": 1, "section": section, "offset": offset, "status": "unavailable"}
    result["total"] = total
    result["has_more"] = raw["has_more"]
    result["rows"] = [{key: scalar(row.get(key)) for key in row_fields(section, row)} for row in rows]
    if section == "services":
        for projected, original in zip(result["rows"], rows):
            projected.update(service_observation(original, stale or cup_stale or cup.get("status") not in ("ok", "partial")))
    if section == "cup_updates":
        for row, original in zip(result["rows"], rows):
            historical = (cup_stale or cup.get("status") not in ("ok", "partial")
                          or original.get("historical_only", False) is not False)
            row["historical_only"] = historical
            row["status"] = "unknown" if historical else "update_available" if row["type"] in ("digest", "version") else "unknown"
            row.update(cup_digests(original))
    return result


def filter_rows(section, rows, query="", sort="source"):
    """Match only values already exposed by the widget, before pagination."""
    fields = FIELDS[section]
    # CUP status is time-dependent and normalized by project(); do not search
    # raw status values that the widget intentionally does not display.
    if section == "cup_updates":
        fields = tuple(key for key in fields if key != "status")
    def values(row):
        visible = row_fields(section, row) if section == "topology_nodes" else fields
        return [v for k in visible if (v := scalar(row.get(k))) is not None]
    needle = query.casefold()
    matched = [row for row in rows if not needle or any(needle in str(v).casefold() for v in values(row))]
    if sort == "name":
        def key(row):
            return str(next((v for k in ("name", "image", "id", "host", "from")
                             if k in fields and (v := scalar(row.get(k))) is not None), "")).casefold()
        matched.sort(key=key)
    return matched


def read_page(page, section, offset=0, expected_snapshot=None, query="", sort="source"):
    if type(query) is not str or len(query) > 200 or sort not in ("source", "name"):
        raise ValueError("Invalid widget search")
    if section == "summary" and (query or sort != "source"):
        raise ValueError("Summary has no search")
    # Validate before reading even the existing ledger.
    if section not in SECTIONS or type(offset) is not int or not 0 <= offset <= 2**53-1 or offset % PAGE_SIZE or (section == "summary" and offset):
        raise ValueError("Invalid widget page")
    if expected_snapshot is not None and (type(expected_snapshot) is not str or not re.fullmatch(r"[a-f0-9]{64}", expected_snapshot)):
        raise ValueError("Invalid snapshot ID")
    try:
        kwargs = {"section":section, "offset":offset, "limit":PAGE_SIZE}
        if query or sort != "source":
            kwargs["_transform"] = lambda rows: filter_rows(section, rows, query, sort)
        raw = page(**kwargs)
    except ValueError as exc:
        if str(exc) != "No inventory snapshot; run infra_refresh first":
            raise
        raw = {}
    result = project(section, offset, raw, expected_snapshot)
    background = raw.get("background_refresh") if isinstance(raw, dict) else None
    if isinstance(background, dict):
        # Same status object as the text tools; strings and integers only.
        result["background_refresh"] = {k: v for k, v in background.items() if isinstance(v, (str, int)) or v is None}
    if query or sort != "source":
        result.update(query=query, sort=sort)
    return result


def refresh_page(refresh, page, section):
    """Explicit infrastructure refresh via the existing lock, never CUP."""
    if section not in SECTIONS:
        raise ValueError("Invalid widget section")
    if refresh is None:
        return {"status":"unavailable"}
    result = refresh(refresh_cup=False)
    if result.get("status") == "busy":
        return {"status":"busy"}
    snapshot = result.get("snapshot_id")
    if not isinstance(snapshot, str) or not re.fullmatch(r"[a-f0-9]{64}", snapshot):
        return {"status":"unavailable"}
    return {"status":"refreshed", "page":read_page(page, section, expected_snapshot=snapshot)}
