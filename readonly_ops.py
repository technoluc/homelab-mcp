"""Fixed read-only diagnostics; no caller-supplied shell source."""
import json
import os
import time
import math
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import core

BINARIES = frozenset(("sh","bash","python3","rsync","screen","stat","sha256sum","sqlite3","docker","find","df","ps","ip","journalctl"))
CHECKS = {
    "identity": "hostname && id && uname -a",
    "storage": "df -k",
    "memory": "cat /proc/meminfo",
    "load": "cat /proc/loadavg && uptime",
    "mounts": """awk '{for(i=7;i<=NF;i++) if($i=="-"){print $5, $(i+1); break}}' /proc/self/mountinfo""",
}
def _run(host, script, *args, timeout=20):
    core.ssh_target(host)
    start = time.monotonic()
    result = core.run(host, ["sh", "-c", script, "readonly", *args], timeout=timeout)
    return {**result, "host":host, "duration_ms":round((time.monotonic()-start)*1000),
            "collection_status":"ok" if result["exit_code"] == 0 and not result.get("truncated") else "partial"}

def diagnostic(host, check):
    if check not in CHECKS:
        raise ValueError("Unsupported diagnostic")
    return _run(host, CHECKS[check])

# One batch at a time per runtime process. Existing standalone diagnostics
# remain independent; this is not a global scheduler for every public tool.
_BATCH_GATE = threading.BoundedSemaphore(1)
_BATCH_WORKERS = 3
_BATCH_HOSTS = 7
_BATCH_OUTPUT = 8192


def diagnostic_batch(hosts, check, budget_seconds=30, *, on_progress=None):
    if check not in CHECKS or type(budget_seconds) is not int or not 5 <= budget_seconds <= 60:
        raise ValueError("Unsupported diagnostic or budget")
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= _BATCH_HOSTS:
        raise ValueError("Expected one to seven configured hosts")
    if any(not isinstance(h, str) for h in hosts) or len(set(hosts)) != len(hosts):
        raise ValueError("Hosts must be unique configured aliases")
    for host in hosts:
        core.ssh_target(host)
    if not _BATCH_GATE.acquire(blocking=False):
        return {"collection_status":"busy", "check":check, "requested":len(hosts),
                "items":[], "note":"Another diagnostic batch is running; no checks launched."}
    start = time.monotonic()
    deadline = start + budget_seconds
    def collect(host):
        queued = time.monotonic() - start
        remaining = math.floor(deadline-time.monotonic())
        if remaining < 1:
            return {"host":host,"collection_status":"not_started","reason":"budget",
                    "queue_ms":round(queued*1000)}
        try:
            result = _run(host,CHECKS[check],timeout=min(20,remaining))
        except Exception:
            # Error text may contain connection details. Preserve attribution,
            # but do not return an exception string or retry automatically.
            return {"host":host,"collection_status":"partial","reason":"collection_error",
                    "queue_ms":round(queued*1000)}
        output = result.get("output","").encode("utf-8")
        if len(output) > _BATCH_OUTPUT:
            result["output"] = output[:_BATCH_OUTPUT].decode("utf-8","ignore")
            result["truncated"] = True
            result["collection_status"] = "partial"
        return {**result,"queue_ms":round(queued*1000)}
    try:
        with ThreadPoolExecutor(max_workers=_BATCH_WORKERS) as pool:
            if on_progress is None:
                items=list(pool.map(collect, hosts))
            else:
                # The admission gate, deadline and executor bound are unchanged.
                # Preserve input order while reporting completed outcomes (not health).
                pending={pool.submit(collect,host):i for i,host in enumerate(hosts)}
                items=[None]*len(hosts)
                notify=on_progress
                for done,future in enumerate(as_completed(pending),1):
                    items[pending[future]]=future.result()
                    if notify is not None:
                        try:
                            notify(done,len(hosts))
                        except Exception:
                            # Optional reporting never changes diagnostic results.
                            notify=None
        good=sorted(x["duration_ms"] for x in items if x["collection_status"]=="ok")
        metrics={"success_count":len(good),
                 "partial_count":sum(x["collection_status"]=="partial" for x in items),
                 "not_started_count":sum(x["collection_status"]=="not_started" for x in items),
                 "timeout_count":sum(x.get("exit_code")==124 for x in items),
                 "p50_ms":good[math.ceil(len(good)*.50)-1] if good else None,
                 "p95_ms":good[math.ceil(len(good)*.95)-1] if good else None}
        return {"collection_status":"ok" if len(good)==len(hosts) else "partial",
                "check":check,"requested":len(hosts),"items":items,"metrics":metrics,
                "server_elapsed_ms":round((time.monotonic()-start)*1000),
                "budget_seconds":budget_seconds,"max_parallel":_BATCH_WORKERS,
                "budget_note":"Admission and SSH timeout budget only; audit/cleanup can extend wall time. No background work after response."}
    finally:
        _BATCH_GATE.release()


def binary_info(host, binary):
    if binary not in BINARIES:
        raise ValueError("Unsupported binary")
    return _run(host, 'command -v "$1"', binary)

def process_inspect(host, pid):
    if type(pid) is not int or not 1 <= pid <= 4194304:
        raise ValueError("Invalid PID")
    return _run(host, 'cat "/proc/$1/status"', str(pid))

# Trusted roots are operator configuration, not model-controlled absolute paths.
# NAS read roots come from the owner configuration (nas.*.read_roots).
DEFAULT_ROOTS = {name: dict(spec["read_roots"]) for name, spec in core.CONFIG["nas"].items() if spec["read_roots"]}
FILE_PROBE = r'''
import hashlib, json, os, stat, sys
root, relative, mode = sys.argv[1:]
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# Resolve the configured root (QNAP share aliases may be symlinks).
if root == '@native-transfers':
    # Only the built-in alias selects this branch. Never follow a symlink
    # in the transfer directory itself; derive the login home on the host.
    home = os.path.expanduser('~')
    if not os.path.isabs(home) or home == '/':
        raise ValueError('Native home unavailable')
    parent = os.open(os.path.realpath(home), flags)
    try:
        fd = os.open('homelab-transfers', flags, dir_fd=parent)
    finally:
        os.close(parent)
else:
    fd = os.open(os.path.realpath(root), flags)
try:
    parts = relative.split("/")
    for part in parts[:-1]:
        child = os.open(part, flags, dir_fd=fd)
        os.close(fd)
        fd = child
    name = parts[-1]
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Regular file required")
    out = {"size_bytes": before.st_size, "mtime_ns": before.st_mtime_ns}
    if mode == "sha256":
        if before.st_size > 64 * 1024 * 1024:
            raise ValueError("File exceeds 64 MiB hash limit")
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise ValueError("File changed before hashing")
            h = hashlib.sha256()
            remaining = before.st_size
            while remaining:
                chunk = stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError("File shortened during hashing")
                h.update(chunk)
                remaining -= len(chunk)
            after = os.fstat(stream.fileno())
            current = os.stat(name, dir_fd=fd, follow_symlinks=False)
            signature = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
            if signature(before) != signature(after) or signature(after) != signature(current):
                raise ValueError("File changed during hashing")
            out["sha256"] = h.hexdigest()
    print(json.dumps(out))
finally:
    os.close(fd)
'''

def file_probe(host, root, relative, mode="stat"):
    core.ssh_target(host)
    roots = json.loads(os.getenv("READONLY_FILE_ROOTS", "{}"))
    # Explicit per-host configuration remains authoritative, including {}.
    native_transfers = core.managed_host(host) and host not in roots and root == "transfers"
    allowed = roots.get(host, DEFAULT_ROOTS.get(host, {}))
    if (not native_transfers and root not in allowed) or mode not in ("stat", "sha256"):
        raise ValueError("Unsupported file scope or operation")
    if not isinstance(relative, str) or len(relative.encode()) > 1024 or any(ord(c)<32 or ord(c)==127 for c in relative):
        raise ValueError("Invalid relative path")
    if any(not part or part.startswith(".") for part in relative.split("/")):
        raise ValueError("Absolute, hidden and traversal paths are not supported")
    path = "@native-transfers" if native_transfers else allowed[root]
    if not native_transfers and (not isinstance(path, str) or not path.startswith("/") or path == "/"):
        raise ValueError("Invalid configured root")
    result = _run(host, 'exec python3 -I -c "$1" "$2" "$3" "$4"', FILE_PROBE, path, relative, mode)
    return result


# Capacity of one exact mount point, selected from the existing fixed
# "storage" read (`df -k`, same SSH identity and host targets as
# node_diagnostic). The mount argument is only a selector over that output:
# it is never sent to the host, never resolved as a path and never matched by
# prefix. Only capacity numbers are returned; no device/export names, files,
# contents or logs.
MOUNT_MAX = 1024
CAPACITY_FIELDS = ("size_bytes", "used_bytes", "available_bytes", "use_percent")


def _mount_selector(mount):
    if (not isinstance(mount, str) or not mount.startswith("/") or len(mount.encode()) > MOUNT_MAX
            or any(ord(c) < 32 or ord(c) == 127 for c in mount) or "\\" in mount
            or (mount != "/" and (mount.endswith("/") or "//" in mount))
            or any(part in (".", "..") for part in mount.split("/"))):
        raise ValueError("mount must be an exact absolute mount point as reported by the host (no relative, traversal or shell text)")
    return mount


def parse_df(output):
    """Return ({mount: capacity}, {mount: error_kind}) from `df -k` output."""
    mounts, errors, pending = {}, {}, None
    for line in output.splitlines():
        if line.startswith("df: "):
            # GNU/busybox: "df: /mnt/x: Permission denied" or "Stale file handle".
            detail = line[4:]
            path, _, reason = detail.rpartition(": ")
            path = path.strip("'‘’")
            low = reason.lower()
            kind = "access_denied" if "permission denied" in low else "stale" if "stale" in low else "unavailable"
            if path.startswith("/"):
                errors[path] = kind
            continue
        fields = line.split()
        if pending is not None:
            fields = [pending] + fields
            pending = None
        if len(fields) == 1:
            pending = fields[0]  # wrapped long filesystem name
            continue
        if len(fields) < 6 or not all(f.isdigit() for f in fields[1:4]) or not fields[4].endswith("%"):
            continue  # header or unknown line
        mount = " ".join(fields[5:])
        size, used, available = (int(f) * 1024 for f in fields[1:4])
        percent = fields[4][:-1]
        mounts[mount] = {"size_bytes": size, "used_bytes": used, "available_bytes": available,
                         "use_percent": int(percent) if percent.isdigit() else None}
    return mounts, errors


def filesystem_capacity(host, mount):
    selector = _mount_selector(mount)
    core.ssh_target(host)
    observed = int(time.time())
    result = diagnostic(host, "storage")  # exact existing fixed read
    base = {"host": host, "mount": selector, "observed_at": observed,
            "source": "node_diagnostic storage (df -k, existing SSH identity, no sudo)",
            "duration_ms": result.get("duration_ms")}
    mounts, errors = parse_df(result.get("output") or "")
    if selector in errors:
        kind = errors[selector]
        message = {"access_denied": "De SSH-gebruiker mag dit doel niet uitlezen; geen sudo-fallback.",
                   "stale": "Mount reageert als verouderd (stale); geen actuele meting."}.get(kind, "Meting voor dit doel niet beschikbaar.")
        return {**base, "status": kind, "message": message}
    if selector in mounts:
        complete = result.get("exit_code") == 0 and not result.get("truncated")
        return {**base, "status": "ok" if complete else "partial_other_mounts_failed", **mounts[selector]}
    if result.get("exit_code") == 124 or not mounts:
        return {**base, "status": "measurement_unavailable",
                "message": "Geen bruikbare df-meting binnen de tijdslimiet (bijv. hangende netwerkmount); niets aangenomen."}
    return {**base, "status": "not_reported",
            "message": "Dit exacte mountpoint komt niet voor in de df-uitvoer van deze host; geen prefix- of padresolutie.",
            "reported_mounts": sorted(mounts)[:64]}
