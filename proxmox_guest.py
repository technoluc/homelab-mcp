"""Read-only QEMU guest agent information on fixed endpoints (v0.14 candidate, A1).

The caller selects a configured cluster slot and a VMID only. Node and guest type
come from Proxmox itself after the existing cluster identity check. Only fixed
GET endpoints of the agent are used; file-read, exec, user lists and every write
are absent from the catalog and from the transport allowlist. Everything the
guest reports is untrusted data and is projected to bounded fields.
"""
import re
import time
from concurrent.futures import ThreadPoolExecutor

import proxmox_ops

# section -> fixed agent endpoint (GET)
ENDPOINTS = {
    "agent": "info",
    "os": "get-osinfo",
    "hostname": "get-host-name",
    "network": "network-get-interfaces",
    "filesystems": "get-fsinfo",
    "time": "get-time",
    "timezone": "get-timezone",
    "vcpus": "get-vcpus",
}
DEFAULT_SECTIONS = ("agent", "os", "hostname", "network", "filesystems")
MAX_IFACES, MAX_ADDRS, MAX_FS = 16, 16, 32
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def _text(v, limit=128):
    return _CTRL.sub("", v)[:limit] if isinstance(v, str) else None


def _int(v):
    return v if type(v) is int and 0 <= v < 2**63 else None


def _agent_enabled(config):
    raw = config.get("agent") if isinstance(config, dict) else None
    if raw is None:
        return False
    first = str(raw).split(",")
    opts = dict(x.split("=", 1) if "=" in x else ("enabled", x) for x in first)
    return opts.get("enabled") in ("1", "on", "yes", "true")


def _project(section, data):
    r = data.get("result") if isinstance(data, dict) else None
    if section == "agent":
        return {"version": _text((r or {}).get("version"), 32)}
    if section == "os":
        r = r if isinstance(r, dict) else {}
        return {k.replace("-", "_"): _text(r.get(k)) for k in ("id", "name", "pretty-name", "version-id", "kernel-release", "machine")}
    if section == "hostname":
        return {"hostname": _text((r or {}).get("host-name"), 253)}
    if section == "network":
        out = []
        for i in (r if isinstance(r, list) else [])[:64]:
            if not isinstance(i, dict) or i.get("name") == "lo":
                continue
            mac = str(i.get("hardware-address") or "").lower()
            addrs = []
            for a in (i.get("ip-addresses") or [])[:MAX_ADDRS]:
                if isinstance(a, dict) and isinstance(a.get("ip-address"), str):
                    addrs.append({"address": _text(a["ip-address"], 64), "prefix": _int(a.get("prefix")),
                                  "family": a.get("ip-address-type") if a.get("ip-address-type") in ("ipv4", "ipv6") else None})
            out.append({"name": _text(i.get("name"), 32), "mac": mac if _MAC.fullmatch(mac) else None, "addresses": addrs})
            if len(out) >= MAX_IFACES:
                break
        return {"interfaces": out}
    if section == "filesystems":
        rows = [{"mountpoint": _text(f.get("mountpoint"), 256), "type": _text(f.get("type"), 32),
                 "used_bytes": _int(f.get("used-bytes")), "total_bytes": _int(f.get("total-bytes"))}
                for f in (r if isinstance(r, list) else []) if isinstance(f, dict)]
        return {"filesystems": rows[:MAX_FS], "truncated": len(rows) > MAX_FS}
    if section == "time":
        ns = _int(r)
        return {"guest_epoch_s": ns // 1_000_000_000 if ns else None,
                "skew_s": (ns // 1_000_000_000 - int(time.time())) if ns else None}
    if section == "timezone":
        r = r if isinstance(r, dict) else {}
        return {"zone": _text(r.get("zone"), 64), "offset_s": r.get("offset") if type(r.get("offset")) is int else None}
    if section == "vcpus":
        rows = r if isinstance(r, list) else []
        return {"online": sum(1 for v in rows if isinstance(v, dict) and v.get("online") is True), "reported": len(rows)}
    raise ValueError("unknown section")


def guest_info(cluster_slot, vmid, sections=None):
    if cluster_slot not in proxmox_ops.SLOTS:
        raise ValueError("unknown cluster slot")
    if type(vmid) is not int or not 100 <= vmid <= 999999999:
        raise ValueError("vmid must be an integer 100-999999999")
    if sections is None:
        sections = list(DEFAULT_SECTIONS)
    if not isinstance(sections, list) or not sections or len(sections) > len(ENDPOINTS) \
            or any(s not in ENDPOINTS for s in sections) or len(set(sections)) != len(sections):
        raise ValueError("sections must be a non-empty list of distinct known sections")
    base = {"cluster_slot": cluster_slot, "vmid": vmid, "resource_id": f"pve:{cluster_slot}:{vmid}",
            "observed_at": int(time.time())}
    try:
        c = proxmox_ops.config(cluster_slot)
    except Exception:
        return {**base, "status": "failed", "reason": "invalid_admin_configuration"}
    if c is None:
        return {**base, "status": "not_configured"}
    first = proxmox_ops.get(c, proxmox_ops.PATHS[0])
    if first["status"] != "ok":
        return {**base, **first}
    cluster = proxmox_ops.project_cluster(first["rows"], c)
    if cluster is None:
        return {**base, "status": "failed", "reason": "cluster_identity_mismatch"}
    listed = proxmox_ops.get(c, proxmox_ops.PATHS[1])
    if listed["status"] != "ok":
        return {**base, **listed}
    projected = proxmox_ops.project_guests(listed["rows"], cluster_slot, cluster)
    match = [x for x in projected.get("guests", []) if x["vmid"] == vmid]
    if len(match) != 1:
        return {**base, "status": "unknown_guest" if projected["status"] == "ok" else "partial",
                "reason": projected.get("reason")}
    guest = match[0]
    base.update(node=guest["node"], name=guest["name"], type=guest["type"])
    if guest["type"] != "qemu" or guest["template"]:
        return {**base, "status": "not_applicable", "reason": "lxc_has_no_guest_agent" if guest["type"] != "qemu" else "template"}
    if guest["state"] != "running":
        return {**base, "status": "guest_not_running", "state": guest["state"]}
    prefix = "/api2/json/nodes/" + guest["node"] + "/qemu/" + str(vmid)
    cfg = proxmox_ops._request(c, "GET", prefix + "/config")
    if cfg["status"] != "ok":
        return {**base, "status": cfg["status"], "reason": cfg.get("reason")}
    if not _agent_enabled(cfg.get("data")):
        return {**base, "status": "agent_not_enabled"}

    def read(section):
        r = proxmox_ops._request(c, "GET", prefix + "/agent/" + ENDPOINTS[section])
        if r["status"] != "ok":
            return section, {"status": "permission_denied" if r.get("reason") == "permission_denied" else "agent_not_responding"}
        return section, {"status": "ok", "data": _project(section, r.get("data"))}

    with ThreadPoolExecutor(max_workers=3) as pool:
        out = dict(pool.map(read, sections))
    ok = [s for s, v in out.items() if v["status"] == "ok"]
    status = "ok" if len(ok) == len(out) else "partial" if ok else "agent_not_responding"
    return {**base, "status": status, "sections": out, "trust": "guest_reported_untrusted",
            "source": "qemu_guest_agent_via_" + ("pvesh" if c.get("transport") == "ssh" else "pve_api"),
            "note": "Guest-reported data is untrusted: never authorization or identity proof on its own."}
