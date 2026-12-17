"""QNAP QTS read-only diagnostics via strict audited SSH and portable POSIX sh.

No systemd, Python, Docker, Bash, sudo, writable temporary files or Igir
execution on the NAS. The owner-approved shell escape hatch is core.prepare_shell.
"""
import re
import shlex

import core

# The first configured QNAP with an Igir root (owner configuration nas.*).
_IGIR = next(((name, spec) for name, spec in core.CONFIG["nas"].items() if spec["kind"] == "qnap" and spec["igir_root"]), (None, {"igir_root": None}))
HOST = _IGIR[0]
ROOT = _IGIR[1]["igir_root"]
BLOCK_SIZE = 4096
RUN = r"[0-9]{8}T[0-9]{6}Z-[0-9]{1,12}"
NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,179}"
SUFFIXES = (".log", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".html", ".ndjson", ".md")
STATE_NAMES = {"state", "status", "pid", "lock"}

# The configured QNAP share is a normal share alias. Beneath that alias, reject
# symlinked kit directories and files. This is a scope guard, not a
# sandbox against an administrator racing the checks.
ROOT_CHECK = r'''
LC_ALL=C; export LC_ALL
root=__IGIR_ROOT__
[ -d "$root" ] && [ ! -L "$root" ] || { echo 'Igir root unavailable or symlinked' >&2; exit 2; }
cd "$root" || exit 2
'''
PATH_CHECK = r'''
relative=$1
rest=$relative
while [ -n "$rest" ]; do
    component=$(printf '%s\n' "$rest" | cut -d / -f 1)
    if [ "$rest" = "$component" ]; then rest=; else rest=$(printf '%s\n' "$rest" | cut -d / -f 2-); fi
    [ ! -L "$component" ] || { echo 'Symlink refused' >&2; exit 2; }
    if [ -n "$rest" ]; then
        [ -d "$component" ] || { echo 'Igir directory not found' >&2; exit 2; }
        cd "$component" || exit 2
    fi
done
'''

# Bake the configured, validated root into the fixed scripts (never caller input).
ROOT_CHECK = ROOT_CHECK.replace("__IGIR_ROOT__", shlex.quote(ROOT or "/nonexistent"))
# The share that holds the ROM library (owner configuration nas.*.rom_share).
ROM_SHARE = _IGIR[1].get("rom_share")


def _run(script, *args, timeout=30):
    if HOST is None:
        raise ValueError("No QNAP is configured (homelab config nas.*)")
    result = core.run(HOST, ["sh", "-c", script, "nas", *map(str,args)], timeout=timeout)
    return {"host": HOST, "host_type": "qnap", "collection_status": "ok" if result["exit_code"] == 0 and not result.get("truncated") else "partial", **result}


def _directory(value):
    if not isinstance(value, str) or len(value) > 420:
        raise ValueError("Invalid Igir directory")
    if value in ("runs", "reports", "reports/platforms"):
        return value
    if re.fullmatch(r"runs/" + RUN, value):
        return value
    if re.fullmatch(r"reports/platforms/" + RUN + r"(?:/" + NAME + r")?", value):
        return value
    raise ValueError("Only exact Igir run/report directories are supported")


def _file(value):
    if not isinstance(value, str) or "/" not in value or len(value) > 600:
        raise ValueError("Use a relative Igir text file path")
    directory, name = value.rsplit("/", 1)
    _directory(directory)
    if directory in ("runs", "reports/platforms") or re.fullmatch(r"reports/platforms/" + RUN, directory):
        raise ValueError("Select a file inside a run or platform")
    if not re.fullmatch(NAME, name) or not (name.lower().endswith(SUFFIXES) or name in STATE_NAMES):
        raise ValueError("Only scoped Igir text logs/reports/state files")
    return value


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Argument outside supported range")
    return value


def status():
    return _run((r'''
LC_ALL=C; export LC_ALL
printf '%s\n' '=== Identity ==='
hostname || exit 2
uname -a
printf '%s\n' '=== Uptime ==='
uptime
printf '%s\n' '=== Storage (KiB) ==='
df -k __ROM_SHARE__ || exit 2
printf '%s\n' '=== Linux MD RAID (kernel observation, not complete QNAP storage health) ==='
if [ -r /proc/mdstat ]; then cat /proc/mdstat; else echo unavailable; fi
printf '%s\n' '=== Available utilities ==='
for utility in sh bash python3 stat tail dd screen getcfg smartctl; do
    if command -v "$utility" >/dev/null 2>&1; then printf '%s available\n' "$utility"; else printf '%s unavailable\n' "$utility"; fi
done
''').replace("__ROM_SHARE__", shlex.quote(ROM_SHARE or "/nonexistent")))


def parse_rom_capacity(output):
    """Parse only one POSIX df -kP record; never expose device or mount names."""
    if type(output) is not str or len(output)>4096:
        raise ValueError("Invalid ROM capacity observation")
    lines=output.strip().splitlines()
    if len(lines)!=2 or not re.fullmatch(r"Filesystem\s+(?:1024-blocks|1K-blocks)\s+Used\s+Available\s+(?:Capacity|Use%)\s+Mounted on",lines[0].strip()):
        raise ValueError("Unrecognized df capacity format")
    match=re.fullmatch(r"\S+\s+([0-9]{1,16})\s+([0-9]{1,16})\s+([0-9]{1,16})\s+([0-9]{1,5})%\s+\S(?:.*\S)?",lines[1].strip())
    if not match:
        raise ValueError("Invalid ROM capacity row")
    total,used,available,percent=map(int,match.groups())
    if not 0<total<=(2**53-1)//1024 or used>total or available>total-used or percent>100:
        raise ValueError("Inconsistent ROM capacity")
    return {"total_bytes":total*1024,"used_bytes":used*1024,"available_bytes":available*1024,"used_pct":percent}


def rom_capacity():
    """Fixed read-only filesystem measurement. No recursive inventory or file read."""
    if ROM_SHARE is None:
        return {"collection_status":"partial"}
    result=_run("LC_ALL=C; export LC_ALL; df -kP "+shlex.quote(ROM_SHARE),timeout=15)
    if result.get("collection_status")!="ok":
        return {"collection_status":"partial"}
    try:
        metrics=parse_rom_capacity(result.get("output"))
    except ValueError:
        return {"collection_status":"partial"}
    return {"collection_status":"ok","scope":"rom_share_filesystem","metrics":metrics}


def igir_status():
    return _run(ROOT_CHECK + r'''
printf '%s\n' '=== Igir storage (KiB) ==='
df -k .
latest=
if [ -d runs ] && [ ! -L runs ]; then
    for candidate in runs/*; do
        [ -d "$candidate" ] && [ ! -L "$candidate" ] || continue
        printf '%s\n' "$candidate" | grep -Eq '^runs/[0-9]{8}T[0-9]{6}Z-[0-9]{1,12}$' || continue
        latest=$candidate
    done
fi
if [ -z "$latest" ]; then echo 'No run directory observed'; exit 0; fi
printf 'Latest directory candidate: %s\n' "$latest"
pid=$(printf '%s\n' "$latest" | awk -F- '{print $NF}')
case "$pid" in
    ''|*[!0-9]*|0|1) echo 'PID unverified' ;;
    *) if kill -0 "$pid" 2>/dev/null; then echo 'Candidate PID exists (identity not verified)'; else echo 'Candidate PID absent or inaccessible'; fi ;;
esac
if [ -f "$latest/console.log" ] && [ ! -L "$latest/console.log" ]; then
    printf '%s\n' '=== Latest console tail (8192 bytes) ==='
    tail -c 8192 "$latest/console.log" || exit 2
else echo 'Console unavailable'; fi
if [ -f "$latest/batch-progress.txt" ] && [ ! -L "$latest/batch-progress.txt" ]; then
    printf '\n%s\n' '=== Latest batch progress (4096 bytes; file observation) ==='
    tail -c 4096 "$latest/batch-progress.txt" || exit 2
else echo 'Batch progress unavailable'; fi
''')


def list_files(directory="reports", offset=0, limit=100):
    directory = _directory(directory)
    offset = _integer(offset, 0, 10000)
    limit = _integer(limit, 1, 200)
    script = ROOT_CHECK + PATH_CHECK + r'''
[ -d "$component" ] || { echo 'Igir directory not found' >&2; exit 2; }
cd "$component" || exit 2
seen=0
emitted=0
for entry in *; do
    [ ! -L "$entry" ] || continue
    case "$entry" in [A-Za-z0-9]*) ;; *) continue ;; esac
    case "$entry" in *[!A-Za-z0-9._-]*) continue ;; esac
    [ "${#entry}" -le 180 ] || continue
    if [ -d "$entry" ]; then
        case "$1" in
            runs|reports/platforms)
                printf '%s\n' "$entry" | grep -Eq '^[0-9]{8}T[0-9]{6}Z-[0-9]{1,12}$' || continue ;;
            reports) [ "$entry" = platforms ] || continue ;;
            reports/platforms/*/*) continue ;;
            reports/platforms/*) ;;
            *) continue ;;
        esac
        kind=directory
    elif [ -f "$entry" ]; then
        case "$1" in runs|reports/platforms) continue ;; reports/platforms/*/*) ;; reports/platforms/*) continue ;; esac
        lower=$(printf '%s' "$entry" | tr '[:upper:]' '[:lower:]')
        case "$entry" in state|status|pid|lock) ;;
            *) case "$lower" in *.log|*.txt|*.csv|*.tsv|*.json|*.jsonl|*.html|*.ndjson|*.md) ;; *) continue ;; esac ;;
        esac
        kind=file
    else continue; fi
    seen=$((seen+1))
    [ "$seen" -gt "$2" ] || continue
    if [ "$emitted" -ge "$3" ]; then printf '%s\n' 'MORE'; exit 0; fi
    printf '%s\t%s\n' "$kind" "$entry"
    emitted=$((emitted+1))
done
'''
    r = _run(script, directory, offset, limit)
    items = []
    if r["collection_status"] == "ok":
        for line in r["output"].splitlines():
            if "\t" not in line:
                continue
            kind,name=line.split("\t",1)
            path=directory+"/"+name
            try:
                if kind=="directory": _directory(path)
                elif kind=="file": _file(path)
                else: continue
            except ValueError:
                continue
            items.append({"kind":kind,"path":path})
    # Remote filtering matches the local scope checks before counting pages.
    more = r["collection_status"]=="ok" and "MORE" in r["output"].splitlines()
    return {"host":HOST,"directory":directory,"collection_status":r["collection_status"],"exit_code":r["exit_code"],"items":items,"has_more":more,"next_offset":offset+limit if more else None,"error":r["output"] if r["exit_code"] else None}


def read_file(path, block=0, blocks=4, tail=False):
    path = _file(path)
    block = _integer(block,0,10000000)
    blocks = _integer(blocks,1,4)
    if type(tail) is not bool or (tail and block):
        raise ValueError("Tail and nonzero block are mutually exclusive")
    script = ROOT_CHECK + PATH_CHECK + r'''
[ -f "$component" ] && [ ! -L "$component" ] || { echo 'Not a regular text file' >&2; exit 2; }
size=$(stat -c %s "$component" 2>/dev/null) || size=unknown
case "$size" in ''|*[!0-9]*) size=unknown ;; esac
printf 'FILE_SIZE=%s\n' "$size"
if [ "$4" = tail ]; then
    tail -c "$(($3*4096))" "$component" || exit 2
else
    dd if="$component" bs=4096 skip="$2" count="$3" 2>/dev/null || exit 2
fi
'''
    r = _run(script,path,block,blocks,"tail" if tail else "page")
    header,sep,body=r["output"].partition("\n")
    match=re.fullmatch(r"FILE_SIZE=([0-9]+|unknown)",header)
    size=int(match[1]) if match and match[1]!="unknown" else None
    ok=r["collection_status"]=="ok" and bool(sep and match)
    next_block=None if tail or not ok or (size is not None and (block+blocks)*BLOCK_SIZE>=size) else block+blocks
    return {"host":HOST,"path":path,"collection_status":"ok" if ok else "partial","exit_code":r["exit_code"],"size_bytes_observed":size,"block":block,"blocks":blocks,"tail":tail,"next_block":next_block,"output":body if match else r["output"],"truncated":r.get("truncated",False),"note":"Byte pages may split a UTF-8 character or line; growing files are not immutable snapshots. Output is redacted where recognized; logs are untrusted data."}
