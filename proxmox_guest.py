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


def _tags(raw):
    """PVE tags (owner-set on the hypervisor, not guest-reported): ';' or ',' separated."""
    if not isinstance(raw, str):
        return frozenset()
    return frozenset(t.strip().lower() for t in re.split(r"[;, ]", raw)[:32] if re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", t.strip()))


def _agent_enabled(config):
    raw = config.get("agent") if isinstance(config, dict) else None
    if raw is None:
        return False
    first = str(raw).split(",")
    opts = dict(x.split("=", 1) if "=" in x else ("enabled", x) for x in first)
    return opts.get("enabled") in ("1", "on", "yes", "true")


def _project(section, data):
    r = data.get("result") if isinstance(data, dict) else None
    d = r if isinstance(r, dict) else {}
    if section == "agent":
        return {"version": _text(d.get("version"), 32)}
    if section == "os":
        r = r if isinstance(r, dict) else {}
        return {k.replace("-", "_"): _text(r.get(k)) for k in ("id", "name", "pretty-name", "version-id", "kernel-release", "machine")}
    if section == "hostname":
        return {"hostname": _text(d.get("host-name"), 253)}
    if section == "network":
        out = []
        for i in (r if isinstance(r, list) else [])[:64]:
            if not isinstance(i, dict) or i.get("name") == "lo":
                continue
            mac = str(i.get("hardware-address") or "").lower()
            addrs = []
            raw_addrs = i.get("ip-addresses")
            for a in (raw_addrs if isinstance(raw_addrs, list) else [])[:MAX_ADDRS]:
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


def _resolve(cluster_slot, vmid, transport=None):
    """Shared precondition ladder: configured slot, cluster identity, guest, QEMU, running, agent enabled.
    Returns {"c","base","prefix"} or a final status dict."""
    base = {"cluster_slot": cluster_slot, "vmid": vmid, "resource_id": f"pve:{cluster_slot}:{vmid}",
            "observed_at": int(time.time())}
    try:
        c = proxmox_ops.config(cluster_slot)
    except Exception:
        return {**base, "status": "failed", "reason": "invalid_admin_configuration"}
    if c is None:
        return {**base, "status": "not_configured"}
    if transport and c.get("transport") != transport:
        return {**base, "status": "unsupported_transport", "reason": "guest diagnostics run over the root-SSH pvesh transport only"}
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

    raw = next((r for r in listed["rows"] if isinstance(r, dict) and r.get("vmid") == vmid), {})
    return {"c": c, "base": base, "prefix": prefix, "guest": guest, "tags": _tags(raw.get("tags")),
            "instance": instance_of(cfg.get("data")),
            # Only a complete listing may show that a guest is gone; a partial one drops no binding.
            "vmids": frozenset(x["vmid"] for x in projected.get("guests", [])) if projected["status"] == "ok" else None}


_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def instance_of(config):
    """Instance identity from the hypervisor configuration (control plane, not guest data):
    the SMBIOS UUID (new on clone) and the VM generation ID (new on clone, restore and snapshot
    rollback). Placement (node) is not identity. None when the SMBIOS UUID is absent."""
    if not isinstance(config, dict):
        return None
    uuid = None
    for part in str(config.get("smbios1") or "").split(","):
        k, _, v = part.partition("=")
        if k == "uuid" and _UUID.fullmatch(v):
            uuid = v.lower()
    gen = config.get("vmgenid")
    gen = gen.lower() if isinstance(gen, str) and _UUID.fullmatch(gen) else None
    return {"uuid": uuid, "vmgenid": gen} if uuid else None


INFO_ENV = "HOMELAB_QGA_INFO"


def info_enabled():
    """One central owner switch for the fixed guest-agent information reads: 'on' enables them for
    every running QEMU guest except those tagged mcp-qga-deny; unset, empty or anything else: off."""
    import os
    return os.getenv(INFO_ENV, "").strip().lower() == "on"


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
    if not info_enabled():
        return {"cluster_slot": cluster_slot, "vmid": vmid, "status": "policy_disabled",
                "note": "Guest-agent information reads are off until the owner enables them centrally ("
                        + INFO_ENV + "=on); nothing was sent to Proxmox or the guest."}
    resolved = _resolve(cluster_slot, vmid)
    if "status" in resolved:
        return resolved
    c, base, prefix = resolved["c"], resolved["base"], resolved["prefix"]
    if DENY_TAG in resolved.get("tags", frozenset()):
        return {**base, "status": "target_not_authorized",
                "note": "The Proxmox tag " + DENY_TAG + " excludes this guest; nothing was read from its agent."}

    def read(section):
        r = proxmox_ops._request(c, "GET", prefix + "/agent/" + ENDPOINTS[section])
        if r["status"] != "ok":
            return section, {"status": "permission_denied" if r.get("reason") == "permission_denied" else "agent_not_responding"}
        return section, {"status": "ok", "data": _project(section, r.get("data"))}

    with ThreadPoolExecutor(max_workers=3) as pool:
        out = dict(pool.map(read, sections))
    ok = [s for s, v in out.items() if v["status"] == "ok"]
    status = "ok" if len(ok) == len(out) else "partial" if ok else "agent_not_responding"
    return {**base, "status": status, "sections": out, "trust": "guest_reported_untrusted", "identity": binding_state(resolved),
            "source": "qemu_guest_agent_via_" + ("pvesh" if c.get("transport") == "ssh" else "pve_api"),
            "note": "Guest-reported data is untrusted: never authorization or identity proof on its own."}


# ---- A2: fixed diagnostic profiles (v0.14 candidate) --------------------------------
# One central owner policy: HOMELAB_QGA_PROFILES (unset = off; 'default' = the five read-only profiles).
# The guest agent runs commands as root inside the guest, so enabling it is an owner
# trust decision; root SSH to the hypervisor does not imply it. No per-guest config.
import os

import core

POLICY_ENV = "HOMELAB_QGA_PROFILES"
PROFILES = ("failed_units", "service_status", "listening_ports", "resources", "readiness", "journal_tail")
UNIT = re.compile(r"[A-Za-z0-9@_][A-Za-z0-9@._-]{0,127}\.(?:service|socket|timer)\Z")
POLL_SECONDS = 0.5
POLL_TIMEOUT = 10
DEADLINE_SECONDS = 20
TOTAL_SECONDS = 45  # whole call: preconditions, start and polling
MAX_OUTPUT = 64 * 1024
MAX_JOURNAL_BYTES = 16 * 1024
_TOKENISH = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
                       r"|\b[A-Fa-f0-9]{24,}\b|\b[A-Za-z0-9+/_-]{32,}={0,2}")
# key=value / "key":"value" / header forms, including prefixed names (DB_PASSWORD, PGPASSWORD, X-Api-Key, Cookie).
_KEYED = re.compile(r"""(?i)(["']?[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth(?:orization)?|cookie|session)[A-Za-z0-9_.-]*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}]+)""")
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@")
# v0.16 (journal_tail card-free): command-line flags with a separate value (--password x, -p x is too
# ambiguous and left alone), well-known provider key shapes, and private-key material on its own lines.
_FLAG = re.compile(r"(?i)(--?[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|credential)[A-Za-z0-9_.-]*\s+)(\S+)")
_PROVIDER = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:gh[pousr]|github_pat|glpat|xox[abprs])[-_][A-Za-z0-9_-]{10,}|\bsk-[A-Za-z0-9_-]{16,}")
_KEY_BLOCK = re.compile(r"(?i)-----(?:BEGIN|END) [A-Z0-9 ]*PRIVATE KEY")
_SECRET_ENV_NAME = re.compile(r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY|CREDENTIALS?)(?:_|$)")


TARGETS_ENV = "HOMELAB_QGA_TARGETS"
DENY_TAG = "mcp-qga-deny"
LINGER_SECONDS = 300
# Durable per-guest claims (B5): one guest-agent command per guest, kept in the server
# database so a restart never forgets a command that may still run in the guest.
# BOOT tells a claim of this process from one left by a process that stopped mid-command.
BOOT = __import__("secrets").token_hex(8)
CLAIM_STATES = ("running", "timeout", "start_uncertain", "interrupted")


def target_policy():
    """Which guests the enabled profiles may reach. One central value, no per-guest list:
    configured (default)  guests that are configured managed hosts (existing authorisation)
    tag:<name>            guests carrying that Proxmox tag (set by the owner on the hypervisor)
    all                   every running QEMU guest with an enabled agent in the configured clusters
    none                  nothing
    Anything else disables every target. The Proxmox tag mcp-qga-deny always excludes a guest."""
    raw = os.getenv(TARGETS_ENV, "configured").strip().lower()
    if raw in ("configured", "all", "none"):
        return raw
    m = re.fullmatch(r"tag:([a-z0-9_.+-]{1,64})", raw)
    return ("tag", m.group(1)) if m and m.group(1) != DENY_TAG else "none"


def target_allowed(resolved):
    return authorize(resolved)["allowed"]


def authorize(resolved):
    """Central target decision. 'configured' needs a verified instance identity (B3): a historical
    VMID/type/name match only nominates a guest, it never authorises it on its own."""
    policy = target_policy()
    tags = resolved.get("tags", frozenset())
    if DENY_TAG in tags or policy == "none":
        return {"allowed": False, "identity": {"state": "not_evaluated"}}
    if policy == "all":
        return {"allowed": True, "identity": binding_state(resolved)}
    if policy == "configured":
        identity = verify_identity(resolved)
        return {"allowed": identity["state"] == "identity_verified", "identity": identity}
    return {"allowed": policy[1] in tags, "identity": binding_state(resolved)}


# ---- B3: instance identity bindings ----------------------------------------------------
KNOWN_HOSTS = "/ssh/known_hosts"
# Identity proof, in two fixed guest-agent reads under one claim:
# 1. the public host key (a hint only: root in the guest can copy it) and the kernel's boot_id;
# 2. the guest's established TCP connections, read while the server holds an SSH session open to the
#    trusted host (strict host keys). That host reports the session's endpoints ($SSH_CONNECTION) only
#    after the guest's answer is in. The client port is fresh for every check and known only to the
#    machine that holds the private key, so a guest can only show that connection if it is that machine.
#    A differing boot_id refutes; a connection that is not seen decides nothing (verification_pending).
HOST_KEY_ARGV = ["cat", "/etc/ssh/ssh_host_ed25519_key.pub", "/proc/sys/kernel/random/boot_id"]
CONN_ARGV = ["ss", "-Htn", "state", "established"]
SESSION_HOLD = 8        # seconds the trusted-host session stays open
SESSION_SETTLE = 1.0    # seconds before the first guest read, so the session can be established
PROOF_POLL = 0.5        # seconds between process reads while the session has not shown up yet
MAX_PROOF_READS = 12    # process reads per proof at most
# The session also carries a fresh server nonce as $0 and reports its own PID. Hosts whose SSH server
# keeps no kernel socket for the session (Tailscale SSH serves it from tailscaled) are proven by the
# guest listing exactly that process: PROC_ARGV, read while the session is open, must show one process
# whose arguments end in this nonce with the PID the trusted host reported afterwards. Only the machine
# that runs the session has that process; a nested container's PID differs in its parent's namespace.
SESSION_SCRIPT = 'printf "%s\\n" "$SSH_CONNECTION"; cat /proc/sys/kernel/random/boot_id; echo "pid $$"; sleep ' + str(SESSION_HOLD)
PROOF_TAG = "mcp-proof-"
PROC_ARGV = ["pgrep", "-af", PROOF_TAG]
MAX_PROC_LINES = 64
MAX_PROOF_HITS = 4      # the session itself plus launchers that carry the whole command (tailscaled be-child)


def session_argv(nonce):
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("invalid session nonce")
    return ["sh", "-c", SESSION_SCRIPT, PROOF_TAG + nonce]
_ADDR = re.compile(r"[0-9A-Fa-f:.]{2,45}")

def _bindings_table(db):
    db.execute("CREATE TABLE IF NOT EXISTS guest_bindings (slot TEXT NOT NULL, vmid INTEGER NOT NULL, basis TEXT NOT NULL, "
               "uuid TEXT NOT NULL, vmgenid TEXT, key_fp TEXT NOT NULL, verified_at INTEGER NOT NULL, PRIMARY KEY (slot, vmid))")


def _fp(blob):
    import base64
    import hashlib
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


def _ed25519_blobs(text):
    out = []
    for line in str(text).splitlines():
        f = line.split()
        if len(f) >= 3 and not line.startswith("#") and f[1] == "ssh-ed25519" and re.fullmatch(r"[A-Za-z0-9+/]{68}", f[2]):
            out.append(f[2])
        elif len(f) >= 2 and f[0] == "ssh-ed25519" and re.fullmatch(r"[A-Za-z0-9+/]{68}", f[1]):
            out.append(f[1])
    return out


def configured_host_keys(host):
    """Ed25519 keys the server already trusts for a configured host (strict known_hosts). Local, read-only."""
    target = core.HOSTS.get(host)
    if not isinstance(target, str):
        return []
    address = target.rsplit("@", 1)[-1]
    import subprocess
    try:
        r = subprocess.run(["ssh-keygen", "-F", address, "-f", KNOWN_HOSTS], capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return _ed25519_blobs(r.stdout.decode("utf-8", "replace")) if r.returncode == 0 else []


def basis_session(basis, nonce):
    """Hold one SSH session open on the authorising host itself (strict known_hosts for a configured host,
    the pinned registry key for an onboarded one) and return what that host saw: {"conn": (client address,
    client port, server address, server port) or None when the SSH server reports none, "boot": boot_id,
    "pid": the session's PID}, or None. Blocks for SESSION_HOLD seconds."""
    import sqlite3
    kind, _, name = basis.partition(":")
    argv = session_argv(nonce)
    try:
        if kind == "configured":
            r = core.run(name, argv, timeout=SESSION_HOLD + 20)
            code, out = r.get("exit_code"), r.get("output", "")
        elif kind == "onboarded":
            import onboarding
            import shlex
            entry = onboarding.registered(name)
            if entry["state"] != "verified":
                return None
            code, out = onboarding._ssh(entry, shlex.join(argv), timeout=SESSION_HOLD + 20)
        else:
            return None
    except (ValueError, OSError, sqlite3.Error):
        return None
    lines = [l.strip() for l in str(out).splitlines()]
    if code != 0 or len(lines) != 3 or not _UUID.fullmatch(lines[1]) or not re.fullmatch(r"pid [1-9][0-9]{0,9}", lines[2]):
        return None
    conn = None
    if lines[0]:
        f = lines[0].split()
        if len(f) != 4 or not (_ADDR.fullmatch(f[0]) and _ADDR.fullmatch(f[2]) and f[1].isdigit() and f[3].isdigit()):
            return None
        conn = (_norm(f[0]), int(f[1]), _norm(f[2]), int(f[3]))
    return {"conn": conn, "boot": lines[1].lower(), "pid": int(lines[2][4:])}


def _norm(address):
    a = address.strip("[]").split("%", 1)[0].lower()
    return a[7:] if a.startswith("::ffff:") and "." in a else a


def _endpoint(text):
    host, _, port = text.rpartition(":")
    return (_norm(host), int(port)) if host and port.isdigit() else None


MAX_SS_LINES = 512
MAX_SESSIONS_FROM_SERVER = 4


def connection_seen(ss_out, conn):
    """True when the guest's `ss -Htn state established` lists exactly the trusted host's session
    (local = server end, peer = client end). Refuses output that could only match by chance: more
    than MAX_SS_LINES lines, or more than MAX_SESSIONS_FROM_SERVER sessions from the server's address
    to that SSH endpoint (a guest cannot list a block of guessed client ports)."""
    client, cport, server, sport = conn
    lines = str(ss_out).splitlines()
    if len(lines) > MAX_SS_LINES:
        return False
    candidates, exact = 0, 0
    for line in lines:
        f = line.split()
        if len(f) < 4 or _endpoint(f[2]) != (server, sport):
            continue
        peer = _endpoint(f[3])
        if peer is None or peer[0] != client:
            continue
        candidates += 1
        exact += peer[1] == cport
    return exact == 1 and candidates <= MAX_SESSIONS_FROM_SERVER


def process_seen(pgrep_out, nonce, pid):
    """True when the guest's `pgrep -af mcp-proof-` lists exactly one process with the PID the trusted host
    reported whose arguments end in this session's nonce. Tailscale SSH also lists its launcher
    (`tailscaled be-child ssh ... --cmd=<whole command>`) with another PID, so a few hits are normal;
    floods (more than MAX_PROC_LINES lines or MAX_PROOF_HITS hits) prove nothing."""
    lines = str(pgrep_out).splitlines()
    if len(lines) > MAX_PROC_LINES:
        return False
    hits = [l.split(None, 1)[0] for l in lines if l.rstrip().endswith(" " + PROOF_TAG + nonce)]
    return len(hits) <= MAX_PROOF_HITS and hits.count(str(pid)) == 1


def _session_listed(pgrep_out, nonce):
    """Whether a listing shows this nonce on something other than Tailscale's launcher (which can appear
    before the session's own process). Only decides when to stop reading; proof is process_seen."""
    return any(l.rstrip().endswith(" " + PROOF_TAG + nonce) and " be-child " not in l
               for l in str(pgrep_out).splitlines()[:MAX_PROC_LINES + 1])


def prove_same_machine(basis, guest_read, guest_boot, diag=None):
    """'proven', 'refuted' (another machine) or None (no decision). guest_read(argv) runs one fixed
    guest-agent read and returns its output or None; the reads run while the trusted-host session is open
    and before the server learns that session's endpoints and PID. The SSH handshake to the trusted host
    can take longer than SESSION_SETTLE, so the process listing is read again (every PROOF_POLL seconds)
    until it shows this nonce or the session has ended. diag, when given, receives booleans and counts
    that explain an undecided result (never the nonce, addresses or process lines)."""
    import secrets
    import threading
    nonce = secrets.token_hex(16)
    seen = {}
    t = threading.Thread(target=lambda: seen.update(host=basis_session(basis, nonce)), daemon=True)
    t.start()
    time.sleep(SESSION_SETTLE)
    listings = []
    while len(listings) < MAX_PROOF_READS:
        out = guest_read(PROC_ARGV)
        if out is None:
            break
        listings.append(out)
        if _session_listed(out, nonce) or not t.is_alive():
            break
        time.sleep(PROOF_POLL)
    sockets = guest_read(CONN_ARGV)
    t.join(SESSION_HOLD + 30)
    host = None if t.is_alive() else seen.get("host")
    d = {"host_session": host is not None, "process_reads": len(listings), "socket_listing": sockets is not None}
    if diag is not None:
        diag.update(d)
    if host is None:
        return None
    d["boot_match"] = host["boot"] == guest_boot
    d["process_hits"] = max([sum(1 for l in str(o).splitlines()[:MAX_PROC_LINES + 1] if l.rstrip().endswith(" " + PROOF_TAG + nonce))
                             for o in listings] or [0])
    d["pid_match"] = any(process_seen(o, nonce, host["pid"]) for o in listings)
    d["socket_match"] = bool(host["conn"] is not None and sockets is not None and connection_seen(sockets, host["conn"]))
    if diag is not None:
        diag.update(d)
    if not d["boot_match"]:
        return "refuted"
    return "proven" if d["socket_match"] or d["pid_match"] else None


def basis_of(resolved):
    """Which existing authorisation nominates this guest: (basis, trusted key blobs) or (None, [])."""
    guest, base = resolved.get("guest") or {}, resolved.get("base") or {}
    host = guest.get("host_candidate")
    if host:
        return "configured:" + host, configured_host_keys(host)
    import onboarding
    for r in onboarding.registered():
        if r["state"] == "verified" and (r["slot"], r["vmid"]) == (base.get("cluster_slot"), base.get("vmid")):
            return "onboarded:" + r["alias"], [r["host_key"].split()[1]]
    return None, []


def _binding(key):
    with core.transaction() as db:
        _bindings_table(db)
        return db.execute("SELECT basis, uuid, vmgenid, key_fp, verified_at FROM guest_bindings WHERE slot=? AND vmid=?", key).fetchone()


def bind(key, basis, instance, key_fp):
    with core.transaction() as db:
        _bindings_table(db)
        db.execute("INSERT OR REPLACE INTO guest_bindings VALUES (?,?,?,?,?,?,?)",
                   (*key, basis, instance["uuid"], instance.get("vmgenid"), key_fp, int(time.time())))


def unbind(key):
    with core.transaction() as db:
        _bindings_table(db)
        db.execute("DELETE FROM guest_bindings WHERE slot=? AND vmid=?", key)


def _clear_bindings():
    with core.transaction() as db:
        _bindings_table(db)
        db.execute("DELETE FROM guest_bindings")


def binding_state(resolved):
    """Current identity state from the stored binding only; never contacts the guest."""
    base, inst = resolved["base"], resolved.get("instance")
    row = _binding((base["cluster_slot"], base["vmid"]))
    if inst is None:
        return {"state": "identity_unavailable", "reason": "no SMBIOS UUID in the hypervisor configuration"}
    if row is None:
        return {"state": "unbound"}
    if (row[1], row[2]) != (inst["uuid"], inst.get("vmgenid")):
        return {"state": "reverify_needed", "basis": row[0], "reason": "instance identity changed (clone, restore, rollback or reuse)"}
    return {"state": "identity_verified", "basis": row[0], "key_fingerprint": row[3], "verified_at": row[4]}


def verify_identity(resolved):
    """identity_verified only when the guest's host key, read with one fixed guest-agent read, equals a key
    the server already trusts for the nominating authorisation, and no other guest is bound to that key.
    The binding is stored and checked again whenever the SMBIOS UUID or VM generation ID changes."""
    base, inst = resolved["base"], resolved.get("instance")
    key = (base["cluster_slot"], base["vmid"])
    basis, trusted = basis_of(resolved)
    if basis is None:
        return {"state": "unbound", "reason": "no configured host or verified onboarding nominates this guest"}
    if inst is None:
        return {"state": "identity_unavailable", "basis": basis, "reason": "no SMBIOS UUID in the hypervisor configuration"}
    current = binding_state(resolved)
    if current["state"] == "identity_verified" and current["basis"] == basis \
            and current["key_fingerprint"] in {_fp(b) for b in trusted}:
        return current
    if not trusted:
        return {"state": "identity_unavailable", "basis": basis, "reason": "no trusted ed25519 host key for this authorisation"}
    prior = acquire(resolved, key, owner="identity")
    if prior:
        return {"state": "verification_pending", "basis": basis, "reason": REASONS.get(prior.get("state"), "command_in_progress")}
    keep = [None]

    def read(argv):
        """One fixed guest-agent read under the claim: (output or None, reason)."""
        try:
            started = proxmox_ops.qga_exec(resolved["c"], base["node"], base["vmid"], argv)
        except ValueError:
            return None, "unsupported_target"
        if started["status"] == "unknown":
            keep[0] = {"state": "start_uncertain", "pid": None}
            return None, "start_outcome_unknown"
        pid = (started.get("data") or {}).get("pid") if started["status"] == "ok" and isinstance(started.get("data"), dict) else None
        if type(pid) is not int or pid < 0:
            return None, "agent_not_responding"
        deadline = time.monotonic() + DEADLINE_SECONDS
        while True:
            r = proxmox_ops._pvesh(resolved["c"], _status_args(resolved, pid), timeout=POLL_TIMEOUT)
            data = r.get("data") if r["status"] == "ok" and isinstance(r.get("data"), dict) else None
            if data is not None and data.get("exited") in (1, True):
                break
            if time.monotonic() >= deadline:
                keep[0] = {"state": "timeout", "pid": pid}
                return None, "timeout"
            time.sleep(POLL_SECONDS)
        return (data.get("out-data") if isinstance(data.get("out-data"), str) and data.get("exitcode") == 0 else ""), None

    try:
        out, why = read(HOST_KEY_ARGV)
        if out is None:
            return {"state": "verification_pending", "basis": basis, "reason": why}
        seen = _ed25519_blobs(out)
        guest_boot = [l.strip().lower() for l in out.splitlines() if _UUID.fullmatch(l.strip())]
        if len(seen) != 1 or len(guest_boot) != 1:
            return {"state": "verification_pending", "basis": basis, "reason": "no readable host key or boot id"}
        fp = _fp(seen[0])
        if fp not in {_fp(b) for b in trusted}:
            unbind(key)
            return {"state": "identity_mismatch", "basis": basis, "key_fingerprint": fp,
                    "reason": "the guest's host key differs from the trusted key (another machine, reused VMID or re-installed guest)"}
        # The public key alone proves nothing (root in the guest can copy it): the guest must show the
        # trusted host's live SSH session, see prove_same_machine.
        diag = {}
        proof = prove_same_machine(basis, lambda argv: read(argv)[0] if keep[0] is None else None, guest_boot[0], diag)
    finally:
        _release(key, keep[0])
    if proof == "refuted":
        unbind(key)
        return {"state": "identity_mismatch", "basis": basis, "key_fingerprint": fp,
                "reason": "the guest is not the machine that holds the trusted key (boot id differs)"}
    if proof != "proven":
        return {"state": "verification_pending", "basis": basis,
                "reason": "trusted host's live session not confirmed in the guest (unreachable or not the same machine); retry",
                "proof": diag}
    with core.transaction() as db:
        _bindings_table(db)
        db.execute("BEGIN IMMEDIATE")
        other = db.execute("SELECT slot, vmid FROM guest_bindings WHERE key_fp=? AND NOT (slot=? AND vmid=?)", (fp, *key)).fetchall()
        # A binding whose guest no longer exists in this cluster is stale (deleted, or restored elsewhere).
        listed = resolved.get("vmids")
        stale = [o for o in other if listed is not None and o[0] == key[0] and o[1] not in listed]
        for o in stale:
            db.execute("DELETE FROM guest_bindings WHERE slot=? AND vmid=?", o)
        other = [o for o in other if o not in stale]
        if not other:
            db.execute("INSERT OR REPLACE INTO guest_bindings VALUES (?,?,?,?,?,?,?)",
                       (*key, basis, inst["uuid"], inst.get("vmgenid"), fp, int(time.time())))
    if other:
        return {"state": "identity_conflict", "basis": basis, "key_fingerprint": fp,
                "reason": "another guest is bound to the same host key (clone); resolve on the hypervisor",
                "conflicts_with": ["pve:" + o[0] + ":" + str(o[1]) for o in other]}
    return {"state": "identity_verified", "basis": basis, "key_fingerprint": fp, "verified_at": int(time.time()),
            "reverified": current["state"] == "reverify_needed"}


def _claims_table(db):
    db.execute("CREATE TABLE IF NOT EXISTS guest_claims (slot TEXT NOT NULL, vmid INTEGER NOT NULL, state TEXT NOT NULL, "
               "pid INTEGER, owner TEXT NOT NULL, boot TEXT NOT NULL, until REAL NOT NULL, PRIMARY KEY (slot, vmid))")


def _row(r):
    state = r[0]
    if state == "running" and r[3] != BOOT:
        state = "interrupted"  # its process stopped mid-command: outcome unknown, still blocking
    return {"state": state, "pid": r[1], "owner": r[2], "until": r[4]}


def _claim(key, owner="read"):
    """One guest-agent command per guest at a time, also after an unresolved timeout or a restart.
    Returns None when claimed, else the blocking claim."""
    with core.transaction() as db:
        _claims_table(db)
        db.execute("BEGIN IMMEDIATE")
        r = db.execute("SELECT state, pid, owner, boot, until FROM guest_claims WHERE slot=? AND vmid=?", key).fetchone()
        now = time.time()
        if r and r[4] < now:
            db.execute("DELETE FROM guest_claims WHERE slot=? AND vmid=?", key)
            r = None
        if r:
            return _row(r)
        db.execute("INSERT INTO guest_claims VALUES (?,?,?,?,?,?,?)", (*key, "running", None, owner, BOOT, now + LINGER_SECONDS))
        return None


def _release(key, keep=None):
    with core.transaction() as db:
        _claims_table(db)
        db.execute("BEGIN IMMEDIATE")
        if keep:
            state = keep.get("state")
            if state not in CLAIM_STATES:
                state = "start_uncertain"
            db.execute("UPDATE guest_claims SET state=?, pid=?, until=? WHERE slot=? AND vmid=? AND boot=?",
                       (state, keep.get("pid"), time.time() + LINGER_SECONDS, *key, BOOT))
        else:
            db.execute("DELETE FROM guest_claims WHERE slot=? AND vmid=? AND boot=?", (*key, BOOT))


def acquire(resolved, key, owner="read"):
    """Claim the guest; a timed-out command that has since exited (checked once, read-only) frees it.
    Returns None when claimed, else the blocking claim."""
    prior = _claim(key, owner)
    if prior and prior.get("state") == "timeout" and prior.get("pid") is not None and _exited(resolved["c"], resolved, prior["pid"]):
        with core.transaction() as db:
            db.execute("DELETE FROM guest_claims WHERE slot=? AND vmid=? AND state='timeout' AND pid=?", (*key, prior["pid"]))
        prior = _claim(key, owner)
    return prior


def claims():
    """Open claims, for status views; no command or guest data."""
    with core.transaction() as db:
        _claims_table(db)
        rows = db.execute("SELECT slot, vmid, state, pid, owner, boot, until FROM guest_claims WHERE until>=? ORDER BY slot, vmid",
                          (time.time(),)).fetchall()
    return [{"cluster_slot": r[0], "vmid": r[1], **{k: v for k, v in _row(r[2:]).items() if k != "pid"},
             "until": int(r[6])} for r in rows]


def _put_claim(key, state, pid=None, owner="read", until=None, boot=None):
    """Test and recovery helper: record a claim exactly."""
    with core.transaction() as db:
        _claims_table(db)
        db.execute("INSERT OR REPLACE INTO guest_claims VALUES (?,?,?,?,?,?,?)",
                   (*key, state, pid, owner, boot or BOOT, until if until is not None else time.time() + LINGER_SECONDS))


def _get_claim(key):
    with core.transaction() as db:
        _claims_table(db)
        r = db.execute("SELECT state, pid, owner, boot, until FROM guest_claims WHERE slot=? AND vmid=?", key).fetchone()
    return _row(r) if r else None


def _clear_claims():
    with core.transaction() as db:
        _claims_table(db)
        db.execute("DELETE FROM guest_claims")


REASONS = {"timeout": "previous_command_may_still_run", "start_uncertain": "previous_start_outcome_unknown",
           "interrupted": "previous_command_interrupted_by_restart"}


DEFAULT_PROFILES = frozenset(PROFILES) - {"journal_tail"}


def enabled_profiles():
    """Off unless the owner enables it centrally (the guest agent runs commands as root in the guest).
    Unset, empty or 'none': off. 'default': the five fixed read-only profiles. A list: exactly those,
    where 'default' may stand for the five; journal_tail only when listed explicitly. Any unknown entry
    disables everything: a typo must never widen or silently shrink scope. Targets still need a
    verified instance identity (B3)."""
    value = os.getenv(POLICY_ENV, "").strip().lower()
    if not value or value == "none":
        return frozenset()
    raw = [x.strip() for x in value.split(",") if x.strip()]
    if not raw or not all(x in PROFILES or x == "default" for x in raw):
        return frozenset()
    return frozenset(x for x in raw if x != "default") | (DEFAULT_PROFILES if "default" in raw else frozenset())


def _unit(unit):
    if not isinstance(unit, str) or not UNIT.match(unit):
        raise ValueError("unit must be a systemd unit name ending in .service, .socket or .timer")
    return unit


def profile_argv(profile, unit=None, lines=None):
    """Exact argv for one profile; callers only provide validated scalars."""
    if profile == "failed_units": return ["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"]
    if profile == "service_status":
        return ["systemctl", "show", _unit(unit), "-p", "ActiveState,SubState,Result,ExecMainStatus,NRestarts", "--no-pager"]
    if profile == "readiness": return ["systemctl", "is-active", _unit(unit)]
    if profile == "listening_ports": return ["ss", "-Hltnu"]
    if profile == "resources": return ["cat", "/proc/loadavg", "/proc/meminfo"]
    if profile == "journal_tail":
        lines = 100 if lines is None else lines
        if type(lines) is not int or not 1 <= lines <= 200:
            raise ValueError("lines must be an integer 1-200")
        return ["journalctl", "-u", _unit(unit), "-n", str(lines), "-o", "short-iso", "--no-pager"]
    raise ValueError("unknown profile")


def _server_secrets():
    """Values of this server's own secret-looking environment variables (never returned, only matched)."""
    return sorted({v for k, v in os.environ.items() if _SECRET_ENV_NAME.search(k.upper()) and len(v) >= 8}, key=len, reverse=True)


def _redact(text):
    text = core.redact(text)
    for secret in _server_secrets():
        text = text.replace(secret, "[REDACTED]")
    text = _URL_USERINFO.sub(r"\1[REDACTED]@", text)
    text = _KEYED.sub(r"\1[REDACTED]", text)
    text = _FLAG.sub(r"\1[REDACTED]", text)
    text = _PROVIDER.sub("[REDACTED]", text)
    return _TOKENISH.sub("[REDACTED]", text)


def _redact_lines(lines):
    """Redact journal lines; inside a private-key block every line is dropped (fail closed)."""
    out, in_key = [], False
    for line in lines:
        if _KEY_BLOCK.search(line):
            in_key = "BEGIN" in line.upper()
            out.append("[REDACTED PRIVATE KEY]")
            continue
        out.append("[REDACTED PRIVATE KEY]" if in_key else _redact(line))
    return out


def _parse(profile, code, out):
    lines = [_CTRL.sub("", l) for l in out.splitlines()]
    if profile == "readiness":
        state = lines[0].strip()[:32] if lines else None
        return {"unit_active": code == 0 and state == "active", "state": state or None}
    if code != 0:
        return None
    if profile == "failed_units":
        rows = []
        for l in lines[:200]:
            f = l.split()
            if len(f) >= 4 and UNIT.match(f[0].lstrip("●* ")):
                rows.append({"unit": f[0].lstrip("●* "), "load": f[1][:16], "active": f[2][:16], "sub": f[3][:16]})
        return {"failed_units": rows}
    if profile == "service_status":
        keep = ("ActiveState", "SubState", "Result", "ExecMainStatus", "NRestarts")
        kv = dict(l.split("=", 1) for l in lines if "=" in l)
        return {k: kv[k][:64] for k in keep if k in kv}
    if profile == "listening_ports":
        socks = []
        for l in lines[:256]:
            f = l.split()
            if len(f) >= 5 and f[0] in ("tcp", "udp"):
                socks.append({"proto": f[0], "local": f[4][:64]})
        return {"sockets": socks}
    if profile == "resources":
        load = [float(x) for x in (lines[0].split()[:3] if lines else []) if re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,4})?", x)]
        mem = {}
        for l in lines[1:]:
            k, _, v = l.partition(":")
            if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
                n = v.strip().split()[0] if v.strip() else ""
                mem[k] = int(n) if n.isdigit() else None
        return {"loadavg": load, "meminfo_kib": mem}
    if profile == "journal_tail":
        kept, size = [], 0
        for l in (x[:512] for x in _redact_lines(lines[-200:])):
            size += len(l.encode()) + 1
            if size > MAX_JOURNAL_BYTES:
                break
            kept.append(l)
        return {"lines": kept, "content_kind": "untrusted_log_data", "redacted": True}
    raise ValueError(profile)


def _status_args(resolved, pid):
    return proxmox_ops.pvesh_args("GET", resolved["prefix"] + "/agent/exec-status?pid=" + str(pid))


def _exited(c, resolved, pid):
    r = proxmox_ops._pvesh(c, _status_args(resolved, pid), timeout=POLL_TIMEOUT)
    data = r.get("data") if r["status"] == "ok" and isinstance(r.get("data"), dict) else None
    return r["status"] == "partial" or (data is not None and data.get("exited") in (1, True))


def guest_check(cluster_slot, vmid, profile, unit=None, lines=None):
    if profile not in PROFILES:
        raise ValueError("unknown profile")
    if cluster_slot not in proxmox_ops.SLOTS or type(vmid) is not int or not 100 <= vmid <= 999999999:
        raise ValueError("invalid target")
    argv = profile_argv(profile, unit, lines)  # validates scalars before anything else
    if profile not in enabled_profiles():
        return {"cluster_slot": cluster_slot, "vmid": vmid, "profile": profile, "status": "policy_disabled",
                "note": "Guest-agent diagnostics run as root inside the guest. The owner enables profiles centrally ("
                        + POLICY_ENV + "); nothing was sent to the guest."}
    started_at = time.monotonic()
    resolved = _resolve(cluster_slot, vmid, transport="ssh")
    if "status" in resolved:
        return {**resolved, "profile": profile}
    c, base = resolved["c"], {**resolved["base"], "profile": profile}
    decision = authorize(resolved)
    base["identity"] = decision["identity"]
    if not decision["allowed"]:
        return {**base, "status": "target_not_authorized",
                "note": "This guest is outside the central target policy (" + TARGETS_ENV + "; Proxmox tag "
                        + DENY_TAG + " always excludes). Nothing was sent to the guest."}
    key = (cluster_slot, vmid)
    prior = acquire(resolved, key)
    if prior:
        return {**base, "status": "busy", "reason": REASONS.get(prior.get("state"), "command_in_progress"),
                "note": "One guest-agent command per guest at a time; nothing new was started. Try again later; never repeat automatically."}
    keep = None
    try:
        try:
            started = proxmox_ops.qga_exec(c, base["node"], vmid, argv)
        except ValueError:
            return {**base, "status": "unsupported_target", "reason": "node or command outside the fixed shapes"}
        if started["status"] == "unknown" and started.get("reason") == "start_outcome_unknown":
            keep = {"state": "start_uncertain", "pid": None}
            return {**base, "status": "start_uncertain", "trust": "guest_reported_untrusted",
                    "note": "The connection ended while starting; the read-only command may or may not run. Not retried; this guest is blocked for new commands for a few minutes."}
        pid = (started.get("data") or {}).get("pid") if started["status"] == "ok" and isinstance(started.get("data"), dict) else None
        if type(pid) is not int or pid < 0:
            return {**base, "status": "agent_not_responding" if started["status"] != "ok" else "unknown", "reason": started.get("reason")}
        deadline = min(time.monotonic() + DEADLINE_SECONDS, started_at + TOTAL_SECONDS)
        delay = POLL_SECONDS
        while True:
            r = proxmox_ops._pvesh(c, _status_args(resolved, pid), timeout=max(1, min(POLL_TIMEOUT, int(deadline - time.monotonic()) + 1)))
            if r["status"] == "partial":
                # The agent drops a finished exec status once read: report, never re-poll or re-run.
                return {**base, "status": "partial", "reason": "response_size_limit", "trust": "guest_reported_untrusted",
                        "note": "The command finished but its output exceeded the transport limit; use fewer lines."}
            data = r.get("data") if r["status"] == "ok" and isinstance(r.get("data"), dict) else None
            if data is not None and data.get("exited") in (1, True):
                break
            if time.monotonic() >= deadline:
                keep = {"state": "timeout", "pid": pid}
                return {**base, "status": "timeout", "trust": "guest_reported_untrusted",
                        "note": "No result within the deadline; the read-only command may still be running in the guest. Not retried; the next request for this guest first checks whether it ended."}
            time.sleep(delay)
            delay = min(delay * 2, 2) if delay else 0
    finally:
        _release(key, keep)
    out = data.get("out-data") if isinstance(data.get("out-data"), str) else ""
    code = data.get("exitcode") if type(data.get("exitcode")) is int else -1
    parsed = _parse(profile, code, out[:MAX_OUTPUT])
    if parsed is None:
        return {**base, "status": "command_failed", "exit_code": code, "trust": "guest_reported_untrusted"}
    return {**base, "status": "ok", "exit_code": code, "data": parsed, "trust": "guest_reported_untrusted",
            "output_truncated": bool(data.get("out-truncated")) or len(out) > MAX_OUTPUT,
            "source": "qemu_guest_agent_exec_via_pvesh"}
