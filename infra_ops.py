"""Bounded read-only infrastructure observations; never execution authority."""
import contextvars
import difflib
import json
import re
import time
import threading
import ipaddress
import posixpath
import hashlib
import shutil
import output_store
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

import core
import performance_ops
import diagnostics
import diagnostics_extended
import coolify_ops
import coolify_deployments
import cup_ops
from batch_ops import COOLIFY_SERVERS, _tag_key

# Explicit owner-declared topology (homelab config), not inferred management authorization.
HOST_ROLES={name:spec["role"] for name,spec in core.CONFIG["hosts"].items() if spec["role"]!="other"}
DECLARED_NFS={spec["address"]:spec["label"] for spec in core.CONFIG["nas"].values()}
NAS_HOST=next(iter(core.CONFIG["nas"]),None)

TTL=300
CUP_TTL=86400
MAX_BYTES=0  # No fixed snapshot ceiling; optional owner storage budget.
MAX_PAGE=50
PAGE_ERROR="Invalid page: offset must be an integer >= 0 and limit an integer from 1 to "+str(MAX_PAGE)+"."
# Related (non-exact) find matches are a hint list, not targets; keep them small.
RELATED_PAGE=10
# Bump when snapshot derivation (edges, matching, overlay use) changes, so a
# snapshot built by an older server says so and suggests a refresh.
GRAPH_REVISION=11
MAC=re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z")
SEARCHED_SOURCES=("docker containers per managed host","Coolify services and applications","compose projects","Swarm services","systemd services per managed host (loaded, not inactive)","Proxmox/Arcane topology names")
NOT_SEARCHED=("processes outside Docker and systemd","QNAP apps (QTS/Container Station)","services on Proxmox nodes themselves","hosts not in the managed inventory")
TOKEN=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}\Z")
CID=re.compile(r"[a-f0-9]{64}\Z")
DIGEST=re.compile(r"sha256:[a-f0-9]{64}\Z")
# Fixed allowlisted fields only. No environment, raw labels, command, volumes'
# driver options or credentials. Bind source paths are internal matching data,
# never included in the published container projection.
FORMAT='[{{json .Id}},{{json .Name}},{{json .Config.Image}},{{json .Image}},{{json .State.Status}},{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}},{{json (index .Config.Labels "com.docker.compose.project")}},{{json (index .Config.Labels "com.docker.compose.service")}},{{json (index .Config.Labels "com.docker.swarm.service.id")}},{{json (index .Config.Labels "com.docker.swarm.service.name")}},[{{range $i,$m := .Mounts}}{{if $i}},{{end}}[{{json $m.Type}},{{json $m.Source}},{{json $m.Destination}}]{{end}}],["networks"{{range $name,$n := .NetworkSettings.Networks}},[{{json $name}},{{json $n.NetworkID}}]{{end}}]]'
FIELDS=("id","name","image","image_id","state","health","project","component","swarm_id","swarm_name","mounts","networks")

def token(value,optional=False):
    if optional and value in (None,""):
        return None
    if not isinstance(value,str) or not TOKEN.fullmatch(value):
        raise ValueError("Invalid projected token")
    return value

def path(value):
    if not isinstance(value,str) or not value.startswith("/") or len(value)>512 or any(ord(c)<32 or 0x7f<=ord(c)<=0x9f or 0x202a<=ord(c)<=0x202e or 0x2066<=ord(c)<=0x2069 for c in value):
        raise ValueError("Invalid projected path")
    if posixpath.normpath(value)!=value or value.startswith("//"):
        raise ValueError("Noncanonical path")
    return value

def label(value):
    # Display metadata, never passed to a command. Reject control characters.
    if not isinstance(value,str) or not 0<len(value)<=200 or any(ord(c)<32 or 0x7f<=ord(c)<=0x9f or 0x202a<=ord(c)<=0x202e or 0x2066<=ord(c)<=0x2069 for c in value):
        raise ValueError("Invalid display label")
    return core.redact(value)

def image(value):
    if not isinstance(value,str) or len(value)>512 or "://" in value:
        raise ValueError("Invalid image")
    _tag_key(value)
    return value

def source(name,fn):
    started=int(time.time())
    try:
        result=fn()
        status=result.get("status","ok")
        if status not in ("ok","partial","failed","unknown"):
            raise ValueError("Invalid collection status")
        return {**result,"source":name,"started_at":started,"observed_at":int(time.time()),"status":status}
    except Exception as exc:
        return {"source":name,"started_at":started,"observed_at":int(time.time()),"status":"unknown","reason":type(exc).__name__}

def docker_inventory(host):
    r=diagnostics.docker_projected(host,["docker","ps","-aq","--no-trunc"],core.container_id,65)
    if r["status"]!="ok":
        raise RuntimeError("Docker inventory unavailable")
    ids=r["items"]
    if len(ids)!=len(set(ids)) or any(not CID.fullmatch(i) for i in ids):
        raise ValueError("Invalid or duplicate inventory")
    items=[]
    for i in range(0,len(ids),16):
        batch=ids[i:i+16]
        result=diagnostics.docker_projected_rows(host,["docker","container","inspect","--format",FORMAT,"--",*batch],FIELDS)
        if result["status"]!="ok":
            raise RuntimeError("Docker inspect unavailable")
        rows=result["items"]
        if len(rows)!=len(batch) or {x["id"] for x in rows}!=set(batch):
            raise ValueError("Incomplete Docker inventory")
        for row in rows:
            if not CID.fullmatch(row["id"]) or not DIGEST.fullmatch(row["image_id"]):
                raise ValueError("Invalid runtime ID")
            row["name"]=token(row["name"].lstrip("/"))
            row["image"]=image(row["image"])
            for k in ("project","component","swarm_id","swarm_name","health"):
                row[k]=token(row[k],True)
            row["state"]=token(row["state"])
            networks=row.pop("networks")
            if not isinstance(networks,list) or not networks or networks[0]!="networks" or len(networks)>65:
                raise ValueError("Network projection limit")
            row["_networks"]=[]
            row["network_unknown_count"]=0
            for n in networks[1:]:
                if not isinstance(n,list) or len(n)!=2: raise ValueError("Invalid network projection")
                name=token(n[0])
                if not isinstance(n[1],str) or not re.fullmatch(r"[A-Za-z0-9]{12,64}",n[1]):
                    row["network_unknown_count"]+=1
                    continue
                row["_networks"].append([name,n[1]])
            mounts=row.pop("mounts")
            if not isinstance(mounts,list) or len(mounts)>64:
                raise ValueError("Mount projection limit")
            # Only bind/volume source paths are needed for lexical correlation.
            row["_mounts"]=[]
            row["mount_count"]=len(mounts)
            for m in mounts:
                if not isinstance(m,list) or len(m)!=3:
                    raise ValueError("Invalid mount projection")
                if m[0] in ("bind","volume"):
                    row["_mounts"].append([path(m[1]),path(m[2]),m[0]])
            items.append(row)
    return {"status":"ok","items":items}

def image_inventory(host,rows):
    """Inspect exact runtime image IDs; no history, labels or build arguments."""
    ids=sorted({c["image_id"] for c in rows})
    items=[]
    for pos in range(0,len(ids),16):
        batch=ids[pos:pos+16]
        if any(not DIGEST.fullmatch(x) for x in batch): raise ValueError("Invalid image ID")
        fmt='[{{json .Id}},{{json .RepoDigests}}]'
        result=diagnostics.docker_projected_rows(host,["docker","image","inspect","--format",fmt,"--",*batch],("image_id","repo_digests"))
        if result["status"]!="ok" or len(result["items"])!=len(batch) or {x["image_id"] for x in result["items"]}!=set(batch):
            raise ValueError("Incomplete image metadata")
        for row in result["items"]:
            digests=row["repo_digests"]
            if digests is None: digests=[]
            if not isinstance(digests,list) or len(digests)>64 or any(not isinstance(v,str) or len(v)>512 or "@" not in v or not DIGEST.fullmatch(v.rsplit("@",1)[1]) for v in digests):
                raise ValueError("Invalid image digest metadata")
            items.append({"image_id":row["image_id"],"repo_digest_count":len(digests)})
    return {"status":"ok","items":items}

# Fixed host-side projection of active and fstab NFS only. No export paths,
# mount options, contents of arbitrary files or network connections.
NFS_PROBE=r'''
import json,os,re,subprocess
def unescape(s):
    return re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),s)
def src(s):
    m=re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9.-]{0,252}):/.*",s)
    return m.group(1).lower() if m else None
def target(s):
    s=unescape(s)
    if not s.startswith("/") or len(s)>512 or any(ord(c)<32 or ord(c)==127 for c in s): raise ValueError()
    return s
active=[];declared=[];errors=[]
try:
    with open("/proc/self/mountinfo") as f:
        for line in f:
            l,r=line.rstrip().split(" - ",1);a,b=l.split(),r.split()
            # Retain all active mount points for deepest-mount masking locally.
            active.append([target(a[4]),b[0],src(b[1]) if b[0] in ("nfs","nfs4") else None])
            if len(active)>2048: raise ValueError()
except (OSError,ValueError,IndexError): errors.append("mountinfo_unavailable");active=[]
try:
    with open("/etc/fstab") as f:
        for line in f:
            a=line.split()
            if len(a)>=4 and not a[0].startswith("#") and a[2] in ("nfs","nfs4"):
                declared.append([target(a[1]),a[2],src(a[0])])
                if len(declared)>128: raise ValueError()
except (OSError,ValueError): errors.append("fstab_unavailable");declared=[]
hostname=None;addresses=[];macs=[]
try:
    links=json.loads(subprocess.check_output(["ip","-j","link","show"],text=True,timeout=3))
    macs=sorted(set(l["address"].lower() for l in links if l.get("link_type")=="ether" and isinstance(l.get("address"),str)
                    and not l.get("ifname","").startswith(("docker","br-","veth","virbr","cni","flannel","vxlan"))))[:32]
except Exception: macs=[]
try:
    hostname=subprocess.check_output(["hostname"],text=True,timeout=3).strip()
    rows=json.loads(subprocess.check_output(["ip","-j","-4","addr","show"],text=True,timeout=3))
    addresses=sorted(set(a["local"] for row in rows if not row.get("ifname","").startswith(("docker","br-","veth","virbr","cni","flannel")) for a in row.get("addr_info",[]) if a.get("family")=="inet" and a.get("scope")!="host"))
    if len(addresses)>64: raise ValueError()
except Exception: errors.append("identity_partial");addresses=[]
print(json.dumps({"status":"partial" if errors else "ok","errors":errors,"hostname":hostname,"addresses":addresses,"macs":macs,"active":active,"declared":declared},separators=(",",":")))
'''
def mount_inventory(host):
    r=core.run(host,["python3","-I","-c",NFS_PROBE],timeout=15)
    if diagnostics.status_of(r)!="ok":
        raise RuntimeError("NFS inventory unavailable")
    d=json.loads(r["output"])
    if d.get("status") not in ("ok","partial"):
        raise ValueError("Invalid mount projection")
    if len(d["active"])>2048 or len(d["declared"])>128 or len(d["addresses"])>64:
        raise ValueError("Mount projection limit")
    for kind in ("active","declared"):
        for m in d[kind]:
            if not isinstance(m,list) or len(m)!=3: raise ValueError("Invalid mount row")
            path(m[0]);token(m[1]);token(m[2],True)
    d["hostname"]=token(d["hostname"],True)
    d["addresses"]=[str(ipaddress.IPv4Address(a)) for a in d["addresses"]]
    macs=d.get("macs") if isinstance(d.get("macs"),list) else []
    d["macs"]=[m for m in macs[:32] if isinstance(m,str) and MAC.fullmatch(m) and m!="00:00:00:00:00:00"]
    return d

UNIT=re.compile(r"[A-Za-z0-9@._:\\-]{1,200}\.service")
UNIT_ACTIVE=("active","failed","activating","deactivating","reloading")
MAX_UNITS=512

def systemd_inventory(host):
    """Loaded, non-inactive systemd services (fixed read). Description is display metadata."""
    r=core.run(host,["systemctl","list-units","--type=service","--all","--no-legend","--plain","--no-pager"],timeout=15)
    if diagnostics.status_of(r)!="ok":
        raise RuntimeError("systemd inventory unavailable")
    items=[]
    for line in r["output"].splitlines():
        parts=line.split(None,4)
        if len(parts)<4 or not UNIT.fullmatch(parts[0]) or parts[1]!="loaded" or parts[2] not in UNIT_ACTIVE:
            continue
        try: desc=label(parts[4]) if len(parts)==5 and parts[4].strip() else None
        except ValueError: desc=None
        items.append({"unit":parts[0],"active":parts[2],"sub":token(parts[3]) if TOKEN.fullmatch(parts[3]) else None,"description":desc})
        if len(items)>MAX_UNITS: raise ValueError("systemd projection limit")
    return {"status":"ok","items":items}

NAS_IDENTITY=r'''
LC_ALL=C; export LC_ALL
printf 'hostname %s\n' "$(hostname)"
if command -v ip >/dev/null 2>&1; then ip -4 -o addr show 2>/dev/null; else ifconfig 2>/dev/null; fi | sed -n 's/.*inet \(addr:\)\{0,1\}\([0-9.]*\).*/addr \2/p'
for f in /sys/class/net/*/address; do [ -r "$f" ] && printf 'mac %s\n' "$(cat "$f")"; done
if [ -r /etc/exports ]; then printf 'exports %s\n' "$(grep -c '^"\{0,1\}/' /etc/exports)"; else echo 'exports unknown'; fi
'''

def nas_identity():
    """QNAP identity for NFS source mapping: hostname, IPv4, MACs and export count (no paths)."""
    import nas_ops
    r=nas_ops._run(NAS_IDENTITY,timeout=15)
    if r.get("collection_status")!="ok": raise RuntimeError("QNAP identity unavailable")
    out={"status":"ok","hostname":None,"addresses":[],"macs":[],"export_count":None}
    for line in r["output"].splitlines()[:200]:
        key,_,value=line.partition(" ")
        value=value.strip()
        if key=="hostname": out["hostname"]=token(value,True) if TOKEN.fullmatch(value or "x") else None
        elif key=="addr":
            try:
                a=str(ipaddress.IPv4Address(value))
                if not a.startswith("127.") and a not in out["addresses"]: out["addresses"].append(a)
            except ValueError: pass
        elif key=="mac" and MAC.fullmatch(value) and value!="00:00:00:00:00:00" and value not in out["macs"]: out["macs"].append(value)
        elif key=="exports" and value.isdigit(): out["export_count"]=int(value)
    out["addresses"]=out["addresses"][:64];out["macs"]=out["macs"][:32]
    return out

def control_inventory(kind):
    rows=coolify_ops.list_services() if kind=="compose" else coolify_deployments.list_application_inventory()
    if not isinstance(rows,list): raise ValueError("Invalid Coolify inventory")
    items=[]
    seen=set()
    for c in rows:
        uid=coolify_ops.valid_uuid(c["uuid"])
        if uid in seen: raise ValueError("Duplicate Coolify UUID")
        seen.add(uid)
        server_uuid=token(c.get("server_uuid"),True)
        hosts=[h for h,u in COOLIFY_SERVERS.items() if u==server_uuid and core.managed_host(h)]
        items.append({"id":"coolify:"+kind+":"+uid,"uuid":uid,"name":label(c["name"]),"kind":kind,
                      "host":hosts[0] if len(hosts)==1 else None,"server_uuid":server_uuid,
                      "server_display":label(c["server"]) if c.get("server") else None,
                      "state":token(c.get("status"),True),"build_pack":token(c.get("build_pack"),True)})
    return {"status":"ok" if all(c["host"] for c in items) else "partial","items":items}

def cup_age(last_updated, now=None):
    if not isinstance(last_updated,str):
        return None
    try:
        stamp=datetime.fromisoformat(last_updated.replace("Z","+00:00"))
        if stamp.tzinfo is None:
            return None
        age=int((time.time() if now is None else now)-stamp.timestamp())
        return age if age>=0 else None
    except (ValueError,TypeError,OverflowError,OSError):
        return None

def cup_inventory(refresh_cup=True):
    d=cup_ops.list_updates() if refresh_cup else cup_ops.read_cached_updates()
    if d.get("refresh_confirmed") is not refresh_cup or not d.get("last_updated"):
        raise ValueError("CUP scan provenance not confirmed")
    age=cup_age(d["last_updated"])
    stale=age is None or age>CUP_TTL
    return {"status":"unknown" if stale else "ok" if d.get("host_mapping_complete") else "partial",
            "last_updated":d["last_updated"],"scan_mode":"fresh_scan" if refresh_cup else "cached_read",
            "refresh_confirmed":refresh_cup,"scan_age_seconds_at_collection":age,"stale_at_collection":stale,
            "items":d["monitored_images"],"updates":d["updates"],"unmapped_servers":d.get("unmapped_servers",[])}

def proxy_inventory(host):
    d=diagnostics_extended.traefik_config(host,inventory_only=True)
    if d.get("status") not in ("ok","partial","failed","unknown"):
        raise ValueError("Invalid proxy status")
    items=[]
    rows=d.get("routers",[])
    if not isinstance(rows,list): raise ValueError("Invalid router projection")
    for x in rows:
        provider=x.get("provider")
        if provider not in ("docker","file"): raise ValueError("Unknown provider")
        domains=x.get("hosts",[])
        if not isinstance(domains,list) or any(not isinstance(v,str) or not diagnostics.DNS.fullmatch(v) for v in domains):
            raise ValueError("Invalid literal host projection")
        cid=x.get("container_id")
        if cid is not None and (not isinstance(cid,str) or not CID.fullmatch(cid)):
            raise ValueError("Invalid router container")
        items.append({"name":token(x["name"]),"provider":provider,"domains":domains,"container_id":cid,"service":token(x.get("service"),True)})
    # Persist only known diagnostic categories, never raw error text or paths.
    allowed={"docker_list_failed","docker_container_limit","docker_invalid_id",
             "container_label_read_failed","container_label_json_invalid","docker_cli_not_found",
             "parser_memory_limit_unavailable","file_limit","yaml_parser_unavailable",
             "dynamic_file_permission_denied","dynamic_file_unreadable_or_unsupported",
             "coolify_dynamic_directory_permission_denied","coolify_dynamic_directory_unavailable","coolify_dynamic_directory_missing",
             "docker_socket_permission","proxy_projection_incomplete","proxy_projection_row_too_large"}
    allowed.update("docker_"+stage+"_"+reason for stage in ("list","inspect")
                   for reason in ("timeout","os_error","invalid_output"))
    warnings=d.get("warnings",[])
    if not isinstance(warnings,list): warnings=[]
    categories=sorted({w for w in warnings if isinstance(w,str) and w in allowed})
    reason=d.get("reason")
    if isinstance(reason,str) and reason in allowed and reason not in categories:
        categories.append(reason)
    if d.get("limited") is True:
        categories.append("proxy_projection_limit")
    if d["status"]!="ok" and not categories:
        categories.append("proxy_collection_incomplete")
    # Only the known absent Coolify directory is inapplicable on explicitly
    # declared Arcane hosts. Other provider failures and unknown warnings stay visible.
    docker_ok=d.get("docker_provider_read") is True
    file_ok=d.get("coolify_file_directory_read") is True
    expected_absence=(HOST_ROLES.get(host)=="arcane_docker_vm" and not file_ok
                      and "coolify_dynamic_directory_missing" in categories)
    ignored=["coolify_dynamic_directory_missing"] if expected_absence else []
    categories=[c for c in categories if c not in ignored]
    status=d["status"]
    if (expected_absence and status=="partial" and docker_ok and not categories
            and set(w for w in warnings if isinstance(w,str))==set(ignored)
            and len(warnings)==1 and not d.get("limited") and not reason):
        status="ok"
    if status!="ok" and not categories:
        categories.append("proxy_collection_incomplete")
    return {"status":status,"items":items,"docker_provider_read":docker_ok,
            "file_provider_read":file_ok,
            "coolify_file_status":"not_applicable" if expected_absence else "ok" if file_ok else "unknown",
            "not_applicable":ignored,
            "limited":d.get("limited") is True,"errors":categories,
            "projection_totals":d.get("projection_totals"),"projection_returned":d.get("projection_returned")}

SWARM_ID=re.compile(r"[a-z0-9]{25}\Z")

def swarm_id(v):
    if not isinstance(v,str) or not SWARM_ID.fullmatch(v):
        raise ValueError("Invalid Swarm ID")
    return v

def swarm_inventory(host):
    # Only query fixed manager projections. Never output join tokens, node
    # addresses, task commands, secret/config mounts or full service specs.
    fmt='[{{json .Swarm.LocalNodeState}},{{json .Swarm.NodeID}},{{json .Swarm.ControlAvailable}},{{with .Swarm.Cluster}}{{json .ID}}{{else}}null{{end}}]'
    r=diagnostics.rows(diagnostics.docker_read(host,["docker","info","--format",fmt]),("state","node_id","manager","cluster_id"))
    if r["status"]!="ok" or len(r["items"])!=1:
        raise ValueError("Swarm identity unavailable")
    row=r["items"][0]
    state=token(row["state"])
    if state=="inactive":
        return {"status":"ok","state":state,"manager":False,"nodes":[],"items":[]}
    if state!="active":
        return {"status":"partial","state":state,"manager":False,"nodes":[],"items":[]}
    node=swarm_id(row["node_id"])
    if type(row["manager"]) is not bool: raise ValueError("Invalid Swarm role")
    base={"state":state,"node_id":node,"manager":row["manager"],"nodes":[],"items":[]}
    if not row["manager"]:
        return {"status":"ok",**base}
    cluster=swarm_id(row["cluster_id"])
    base["cluster_id"]=cluster
    node_fmt='[{{json .ID}},{{json .Hostname}},{{json .Status}},{{json .Availability}},{{json .ManagerStatus}}]'
    svc_fmt='[{{json .ID}},{{json .Name}},{{json .Mode}},{{json .Replicas}},{{json .Image}}]'
    try:
        n=diagnostics.rows(diagnostics.docker_read(host,["docker","node","ls","--format",node_fmt]),("id","name","state","availability","manager_status"))
        v=diagnostics.rows(diagnostics.docker_read(host,["docker","service","ls","--format",svc_fmt]),("id","name","mode","replicas","image"))
        if n["status"]!="ok" or v["status"]!="ok" or len(n["items"])>128 or len(v["items"])>200:
            raise ValueError("Swarm manager projection unavailable")
        nodes=[];items=[]
        for x in n["items"]:
            # Docker node ls marks the current manager ID with a literal " *".
            # Accept that display marker only for the independently observed local ID.
            nid=x["id"]
            if nid==node+" *": nid=node
            nodes.append({"id":swarm_id(nid),"name":token(x["name"]),"state":token(x["state"]),
                          "availability":token(x["availability"]),"manager_status":token(x["manager_status"],True)})
        if len({x["id"] for x in nodes})!=len(nodes) or node not in {x["id"] for x in nodes}:
            raise ValueError("Inconsistent Swarm membership")
        # service ls may format IDs as 12-character prefixes. Resolve only
        # validated prefixes from this exact manager through fixed inspect.
        projected={}
        for x in v["items"]:
            sid=x["id"]
            if not isinstance(sid,str) or not re.fullmatch(r"[a-z0-9]{12,25}",sid) or sid in projected:
                raise ValueError("Invalid or duplicate Swarm service list ID")
            projected[sid]=x
        exact={}
        prefixes=list(projected)
        for pos in range(0,len(prefixes),16):
            batch=prefixes[pos:pos+16]
            fmt='[{{json .ID}},{{json .Spec.Name}}]'
            p=diagnostics.rows(diagnostics.docker_read(host,["docker","service","inspect","--format",fmt,"--",*batch]),("id","name"))
            if p["status"]!="ok" or len(p["items"])!=len(batch):
                raise ValueError("Swarm service ID inspection unavailable")
            for y in p["items"]:
                full=swarm_id(y["id"])
                matches=[k for k in batch if full.startswith(k) and projected[k]["name"]==y["name"]]
                if len(matches)!=1 or matches[0] in exact:
                    raise ValueError("Ambiguous Swarm service ID")
                exact[matches[0]]=full
        if set(exact)!=set(projected) or len(set(exact.values()))!=len(exact):
            raise ValueError("Incomplete exact Swarm service identities")
        for x in v["items"]:
            replicas=x["replicas"]
            if not isinstance(replicas,str) or len(replicas)>80 or not re.fullmatch(r"[0-9/ ()A-Za-z]+",replicas):
                raise ValueError("Invalid Swarm replica projection")
            items.append({"id":exact[x["id"]],"name":token(x["name"]),"mode":token(x["mode"]),
                          "replicas":replicas,"image":image(x["image"])})
        if len({x["id"] for x in items})!=len(items): raise ValueError("Duplicate Swarm service ID")
        return {**base,"status":"ok","nodes":nodes,"items":items}
    except Exception as exc:
        return {**base,"status":"partial","reason":type(exc).__name__}

def swarm_graph(observations):
    """Link task labels only to a unique manager-confirmed cluster/node ID."""
    managers={}
    membership={}
    conflicts=[]
    services=[]
    for h,o in observations.items():
        s=o.get("swarm",{})
        if s.get("status")=="ok" and s.get("manager") and s.get("cluster_id"):
            managers.setdefault(s["cluster_id"],[]).append((h,s))
    for cluster,copies in sorted(managers.items()):
        # Multiple managers can observe different revisions; only use common
        # membership/service evidence when their full projections agree.
        h,first=copies[0]
        def canonical(rows):
            return sorted(rows,key=lambda x:x["id"])
        if any(canonical(s["nodes"])!=canonical(first["nodes"]) or canonical(s["items"])!=canonical(first["items"]) for _,s in copies[1:]):
            conflicts.append({"host":h,"kind":"swarm_manager_observations_conflict","id":"swarm-cluster:"+cluster})
            continue
        node_ids={x["id"] for x in first["nodes"]}
        for host,o in observations.items():
            local=o.get("swarm",{})
            if local.get("state")=="active" and local.get("node_id") in node_ids and local.get("cluster_id",cluster)==cluster:
                membership.setdefault(host,set()).add(cluster)
        for item in first["items"]:
            services.append({**item,"uuid":item["id"],"id":"swarm:"+cluster+":"+item["id"],"kind":"swarm","host":None,
                             "cluster_id":cluster,"observed_via":[a for a,_ in copies]})
    # Duplicate node IDs among configured aliases cannot be silently mapped.
    duplicate={}
    for h,o in observations.items():
        n=o.get("swarm",{}).get("node_id")
        if n: duplicate.setdefault(n,[]).append(h)
    for n,hosts in duplicate.items():
        if len(hosts)>1:
            for h in hosts:
                membership.pop(h,None)
                conflicts.append({"host":h,"kind":"swarm_node_identity_ambiguous","id":"host:"+h})
    resolved={h:next(iter(v)) for h,v in membership.items() if len(v)==1}
    for h,o in observations.items():
        if o.get("swarm",{}).get("state")=="active" and h not in resolved:
            conflicts.append({"host":h,"kind":"swarm_membership_unverified","id":"host:"+h})
    return services,resolved,conflicts

def network_inventory(host,rows):
    """Exact network-list projection; stale container IDs cannot poison a batch."""
    ids={nid for row in rows for _,nid in row.get("_networks",[])}
    if not ids: return {"status":"ok","items":[],"absent_ids":[]}
    # Docker network ls reports full IDs, driver and scope without reading
    # per-network peer membership, options or IPAM. Never resolve by name.
    fmt='[{{json .ID}},{{json .Driver}},{{json .Scope}}]'
    result=diagnostics.docker_projected_rows(host,["docker","network","ls","--no-trunc","--format",fmt],("network_id","driver","scope"))
    if result["status"]!="ok":
        return {"status":"partial","items":[],"absent_ids":[],"errors":["network_list_unavailable"]}
    rows=result["items"]
    seen=set(); items=[]
    for row in rows:
        nid=row["network_id"]
        if not isinstance(nid,str) or not re.fullmatch(r"(?:[a-f0-9]{64}|[a-z0-9]{25})",nid) or nid in seen:
            return {"status":"partial","items":[],"absent_ids":[],"errors":["network_list_identity_invalid"]}
        seen.add(nid)
        # Docker can list a transient swarm network with an empty driver; that
        # must not break inventory of unrelated networks.
        driver=token(row["driver"],optional=True);scope=token(row["scope"],optional=True)
        if nid in ids: items.append({"network_id":nid,"driver":driver,"scope":scope})
    valid={nid for nid in ids if re.fullmatch(r"(?:[a-f0-9]{64}|[a-z0-9]{25})",nid)}
    return {"status":"ok" if len(valid)==len(ids) else "partial","items":items,
            "absent_ids":sorted(valid-seen),"errors":[] if len(valid)==len(ids) else ["network_reference_identity_invalid"]}

def host_observations(host):
    """One host's observations. The Docker chain (containers -> images -> networks) depends on its own
    first read; swarm, mounts, proxy and systemd are independent reads and run beside it (v0.15 E2c,
    at most 3 per host: the 3-read Docker chain stays the critical path). source() never raises, so values, keys and
    error reporting equal the sequential form; only timestamps differ."""
    def docker_chain():
        if core.docker_absent(host):
            # A managed host without Docker: nothing to inventory, not a failed read.
            now=int(time.time())
            return tuple({"source":name,"status":"not_applicable","reason":"docker_not_installed","items":[],"started_at":now,"observed_at":now}
                         for name in ("docker.inspect","docker.image.inspect","docker.network.ls"))
        docker=source("docker.inspect",lambda:docker_inventory(host))
        images=source("docker.image.inspect",lambda:image_inventory(host,docker["items"])) if docker["status"]=="ok" else {"source":"docker.image.inspect","status":"unknown","reason":"Docker inventory unavailable","started_at":int(time.time()),"observed_at":int(time.time())}
        networks=source("docker.network.ls",lambda:network_inventory(host,docker["items"])) if docker["status"]=="ok" else {"source":"docker.network.ls","status":"unknown","reason":"Docker inventory unavailable"}
        return docker,images,networks
    r=diagnostics.read_parallel({
        "docker":docker_chain,
        "swarm":lambda:({"source":"docker.swarm.manager_projection","status":"not_applicable","reason":"docker_not_installed","state":"inactive","manager":False,"nodes":[],"items":[],"started_at":int(time.time()),"observed_at":int(time.time())}
                        if core.docker_absent(host) else source("docker.swarm.manager_projection",lambda:swarm_inventory(host))),
        "mounts":lambda:source("linux.mountinfo+fstab",lambda:mount_inventory(host)),
        "proxy":lambda:({"source":"traefik.projected_config","status":"not_applicable","reason":"docker_not_installed","items":[],"started_at":int(time.time()),"observed_at":int(time.time())}
                        if core.docker_absent(host) else source("traefik.projected_config",lambda:proxy_inventory(host))),
        "systemd":lambda:source("systemd.list_units",lambda:systemd_inventory(host)),
    },max_workers=3)
    docker,images,networks=r["docker"]
    return {"docker":docker,"images":images,"networks":networks,
            "swarm":r["swarm"],"mounts":r["mounts"],"proxy":r["proxy"],"systemd":r["systemd"]}

def within(p,base):
    return p==base or p.startswith(base.rstrip("/")+"/")

def build_snapshot(observations,compose,apps,cup,started,nas=None):
    """Pure graph construction: exact identity, explicit gaps and evidence."""
    hosts=[];containers=[];services=[];mounts=[];routers=[];networks={};nfs_sources={};edges=[];warnings=[]
    services=compose.get("items",[])+apps.get("items",[])
    local_projects={}
    swarm_services,swarm_hosts,swarm_warnings=swarm_graph(observations)
    warnings.extend(swarm_warnings)
    swarm_index={(x["cluster_id"],x["uuid"]):x for x in swarm_services}
    by_project={}
    for s in services:
        if s["host"]:
            by_project.setdefault((s["host"],s["uuid"]),[]).append(s)
            edges.append({"from":s["id"],"to":"host:"+s["host"],"kind":"managed_on","confidence":"declared","source":"coolify.server_uuid"})
    services.extend(swarm_services)
    names={}
    for h,obs in observations.items():
        m=obs["mounts"]
        names.setdefault(h,set()).add(h)
        configured=core.ssh_target(h).rsplit("@",1)[-1].lower()
        names[h].add(configured)
        if m.get("hostname"): names[h].add(m["hostname"].lower())
        names[h].update(m.get("addresses",[]))
        hosts.append({"id":"host:"+h,"host":h,"role":HOST_ROLES.get(h,"unknown"),"role_source":"owner_declared" if h in HOST_ROLES else "unknown","hostname":m.get("hostname"),"addresses":m.get("addresses",[]),"macs":m.get("macs",[]),
                      "docker_status":obs["docker"]["status"],"mount_status":m["status"],
                      "swarm_state":obs.get("swarm",{}).get("state"),"swarm_manager":obs.get("swarm",{}).get("manager"),
                      "swarm_cluster":swarm_hosts.get(h),"swarm_node_id":obs.get("swarm",{}).get("node_id")})
    if nas is not None:
        # The QNAP is no Docker host; it joins the graph only as an NFS source identity.
        ok=nas.get("status")=="ok"
        names[NAS_HOST]={NAS_HOST,core.NAS_HOSTS[NAS_HOST].rsplit("@",1)[-1].lower()}
        if ok:
            if nas.get("hostname"): names[NAS_HOST].add(nas["hostname"].lower())
            names[NAS_HOST].update(nas.get("addresses",[]))
        hosts.append({"id":"host:"+NAS_HOST,"host":NAS_HOST,"role":"nas","role_source":"owner_declared","hostname":nas.get("hostname"),
                      "addresses":nas.get("addresses",[]),"macs":nas.get("macs",[]),"docker_status":"not_applicable","mount_status":"not_applicable",
                      "identity_status":nas.get("status"),"export_count":nas.get("export_count"),
                      "swarm_state":None,"swarm_manager":None,"swarm_cluster":None,"swarm_node_id":None})
    units=[]
    for h,obs in observations.items():
        sd=obs.get("systemd") or {}
        if sd.get("status")!="ok": continue
        docker_unit=None
        for u in sd.get("items",[]):
            uid="unit:"+h+":"+u["unit"]
            units.append({"id":uid,"host":h,"name":u["unit"],"active":u["active"],"sub":u.get("sub"),"description":u.get("description")})
            edges.append({"from":uid,"to":"host:"+h,"kind":"unit_on","confidence":"observed","source":"systemctl list-units"})
            if u["active"]=="failed": warnings.append({"host":h,"kind":"systemd_unit_failed","id":uid})
            if u["unit"]=="docker.service": docker_unit=uid
        obs["_docker_unit"]=docker_unit
    for h,obs in observations.items():
        m=obs["mounts"];active=m.get("active",[]);declared=m.get("declared",[])
        targets=sorted({x[0] for x in active+declared if x[1] in ("nfs","nfs4")})
        for target in targets:
            act=[x for x in active if x[0]==target]
            decl=[x for x in declared if x[0]==target]
            nfs=[x for x in act if x[1] in ("nfs","nfs4")]
            # Duplicate mount layers and conflicting source observations remain ambiguous.
            candidates={x[2] for x in nfs+decl if x[2]}
            src=next(iter(candidates)) if len(candidates)==1 and all(x[2] for x in nfs+decl) else None
            matches=[x for x,v in names.items() if src in v] if src else []
            sid="nfs:"+h+":"+target
            state=("mounted" if len(act)==1 and len(nfs)==1 else "ambiguous" if act else
                   "not_mounted" if "mountinfo_unavailable" not in m.get("errors",[]) and "active" in m else "unknown")
            entry={"id":sid,"host":h,"target":target,"state":state,"source_host":src,
                   "source_candidates":sorted(candidates),"mapped_host":matches[0] if len(matches)==1 else None,
                   "declared":bool(decl)}
            mounts.append(entry)
            edges.append({"from":sid,"to":"host:"+h,"kind":"mount_on","confidence":"observed" if state=="mounted" else "declared","source":"linux.mountinfo+fstab"})
            # A source reference is useful even when it is external to the
            # configured hosts. Same literal reference is not a verified
            # physical server identity (e.g. split DNS).
            if src:
                ref_id="nfs-source:"+src
                if ref_id not in nfs_sources:
                    nfs_sources[ref_id]={"id":ref_id,"name":src,"mapped_host":entry["mapped_host"],"client_hosts":[],"mount_count":0,
                                         "identity":"source_reference_only","declared_device":DECLARED_NFS.get(src),"device_identity_source":"owner_declared" if src in DECLARED_NFS else None}
                    if entry["mapped_host"]:
                        edges.append({"from":ref_id,"to":"host:"+entry["mapped_host"],"kind":"nfs_source_host_match","confidence":"name_or_address_match","source":"nfs reference + configured/observed identity"})
                ref=nfs_sources[ref_id]
                if h not in ref["client_hosts"]: ref["client_hosts"].append(h)
                ref["mount_count"]+=1
                entry["source_id"]=ref_id
                edges.append({"from":sid,"to":ref_id,"kind":"nfs_source_reference","confidence":"observed" if state=="mounted" else "declared","source":"linux.mountinfo+fstab; literal source, not export proof"})
            else:
                entry["source_id"]=None
            if state!="mounted":
                warnings.append({"host":h,"kind":"nfs_"+state,"id":sid})
            if not entry["mapped_host"]:
                warnings.append({"host":h,"kind":"nfs_source_unresolved","id":sid})
        image_meta={x["image_id"]:x for x in obs.get("images",{}).get("items",[])}
        network_meta={x["network_id"]:x for x in obs.get("networks",{}).get("items",[])}
        absent_networks=set(obs.get("networks",{}).get("absent_ids",[]))
        for raw in obs["docker"].get("items",[]):
            c={k:v for k,v in raw.items() if not k.startswith("_")}
            c.update({"id":"container:"+h+":"+raw["id"],"container_id":raw["id"],"host":h})
            match=by_project.get((h,c.get("project")),[])
            if c.get("swarm_id"):
                c["management"]="swarm_task"
                service=swarm_index.get((swarm_hosts.get(h),c["swarm_id"]))
                c["service_id"]=service["id"] if service else None
                if service:
                    edges.append({"from":c["id"],"to":service["id"],"kind":"swarm_task_member","confidence":"observed",
                                  "source":"exact task service ID + manager-confirmed node membership"})
                else:
                    warnings.append({"host":h,"kind":"swarm_task_service_unverified","id":c["id"]})
            elif len(match)==1 and c.get("component"):
                c["management"]="coolify_"+match[0]["kind"]
                c["service_id"]=match[0]["id"]
                edges.append({"from":c["id"],"to":c["service_id"],"kind":"compose_member","confidence":"observed","source":"exact compose project + pinned Coolify server UUID"})
            else:
                c["management"]="ambiguous" if len(match)>1 else "compose_unresolved" if c.get("project") else "standalone_observed"
                c["service_id"]=None
                # Host-scoped grouping by observed Compose labels only.
                # No claim of unmanaged status or permission to update.
                if not match and c.get("project") and c.get("component"):
                    key=(h,c["project"])
                    if key not in local_projects:
                        project_id="compose-project:"+h+":"+c["project"]
                        project={"id":project_id,"kind":"compose_project","name":c["project"],
                                 "host":h,"uuid":None,"state":None,
                                 "identity":"observed_compose_project_labels",
                                 "management":"unresolved","update_adapter_hint":"unknown_or_unsupported"}
                        local_projects[key]=project
                        services.append(project)
                        edges.append({"from":project_id,"to":"host:"+h,"kind":"project_observed_on",
                                      "confidence":"observed","source":"Docker Compose project and component labels"})
                    c["service_id"]=local_projects[key]["id"]
                    edges.append({"from":c["id"],"to":c["service_id"],"kind":"local_compose_member",
                                  "confidence":"observed","source":"exact host and Compose project/component labels; management unresolved"})
            c["repo_digest_count"]=image_meta.get(c["image_id"],{}).get("repo_digest_count")
            c["image_origin"]=("recorded_repo_digest" if c["repo_digest_count"] else "possible_local_build" if c["repo_digest_count"]==0 and c["management"]=="coolify_git" and match[0].get("build_pack") in ("dockerfile","nixpacks","railpack","static") else "no_recorded_repo_digest" if c["repo_digest_count"]==0 else "unknown")
            # A generated Coolify Git image tag correlated with exact project,
            # component and full Git SHA is stronger than a missing digest.
            # It is still a naming convention, not a build attestation.
            c["build_evidence"]=[]
            if c["management"]=="coolify_git":
                if match[0].get("build_pack") in ("dockerfile","nixpacks","railpack","static"):
                    c["build_evidence"].append("declared_git_build_pack")
                if re.fullmatch(re.escape(match[0]["uuid"])+"(?:_"+re.escape(c["component"])+")?:[a-f0-9]{40}",c["image"]):
                    c["build_evidence"].append("exact_coolify_project_commit_tag")
                    c["image_origin"]="possible_local_build"
            edges.append({"from":c["id"],"to":"host:"+h,"kind":"runs_on","confidence":"observed","source":"docker.inspect"})
            if obs.get("_docker_unit"):
                edges.append({"from":c["id"],"to":obs["_docker_unit"],"kind":"docker_daemon","confidence":"observed","source":"docker.inspect + systemctl docker.service"})
            for bind,dest,kind in raw.get("_mounts",[]):
                possible=[x for x in mounts if x["host"]==h and within(bind,x["target"])]
                if not possible: continue
                longest=max(len(x["target"]) for x in possible)
                best=[x for x in possible if len(x["target"])==longest]
                # A deeper non-NFS mount masks the parent path. Do not claim NFS
                # dependency through symlinks or actual file access.
                if len(best)!=1 or any(within(bind,x[0]) and len(x[0])>longest for x in active): continue
                edges.append({"from":c["id"],"to":best[0]["id"],"kind":"mount_path_dependency","confidence":"lexical_candidate","source":"Docker mount source + host mount target","destination":dest})
            attached=set()
            for name,network_id in raw.get("_networks",[]):
                nid="network:"+h+":"+network_id
                if nid not in networks:
                    detail=network_meta.get(network_id,{})
                    networks[nid]={"id":nid,"host":h,"network_id":network_id,"names":[],"scope":"host_observed",
                                   "driver":detail.get("driver"),"docker_scope":detail.get("scope"),
                                   "identity_status":"listed" if detail else "not_listed" if network_id in absent_networks else "unverified"}
                    edges.append({"from":nid,"to":"host:"+h,"kind":"network_reference_on" if network_id in absent_networks else "network_observed_on",
                                  "confidence":"observed","source":"container inspect reference, not in network list" if network_id in absent_networks else "Docker network ID on host"})
                if name not in networks[nid]["names"]: networks[nid]["names"].append(name)
                if nid not in attached:
                    attached.add(nid)
                    if network_id in absent_networks:
                        edges.append({"from":c["id"],"to":nid,"kind":"network_reference","confidence":"observed",
                                      "source":"container inspect ID not in contemporaneous network list; not active membership"})
                        warnings.append({"host":h,"kind":"stopped_container_network_reference_not_listed" if c["state"]!="running" else "running_container_network_reference_not_listed","id":c["id"]})
                    else:
                        edges.append({"from":c["id"],"to":nid,"kind":"network_attachment","confidence":"observed","source":"Docker NetworkSettings.Networks; not traffic evidence"})
            if c.get("network_unknown_count"):
                warnings.append({"host":h,"kind":"network_identity_unresolved","id":c["id"]})
            c["update_adapter_hint"]={"coolify_compose":"coolify_update_candidate","coolify_git":"git_observation_only",
                                     "swarm_task":"no_dedicated_update_adapter"}.get(c["management"],"unknown_or_unsupported")
            if c["state"]!="running" or c.get("health")=="unhealthy":
                warnings.append({"host":h,"kind":"container_not_running" if c["state"]!="running" else "container_unhealthy","id":c["id"]})
            containers.append(c)
    # Preserve host-local nodes. Link only independently observed exact overlay
    # IDs on at least two hosts with manager-confirmed common cluster identity.
    candidates={}
    for n in list(networks.values()):
        cluster=swarm_hosts.get(n["host"])
        if cluster and n.get("driver")=="overlay" and n.get("docker_scope")=="swarm":
            candidates.setdefault((cluster,n["network_id"]),[]).append(n)
    for (cluster,network_id),members in candidates.items():
        if len({n["host"] for n in members})<2: continue
        shared_id="overlay:"+cluster+":"+network_id
        networks[shared_id]={"id":shared_id,"host":None,"hosts":sorted(n["host"] for n in members),
                             "network_id":network_id,"names":sorted({name for n in members for name in n["names"]}),
                             "scope":"swarm_overlay_observed","driver":"overlay","docker_scope":"swarm","cluster_id":cluster}
        for n in members:
            edges.append({"from":n["id"],"to":shared_id,"kind":"overlay_identity","confidence":"observed",
                          "source":"exact network ID + overlay/swarm scope + manager-confirmed cluster membership; not traffic"})
    # Configuration attachment only: a Docker router label on a container is
    # not evidence that Traefik serves the domain or selected that backend.
    container_nodes={(c["host"],c["container_id"]):c["id"] for c in containers}
    for h,obs in observations.items():
        seen=set()
        for p in obs.get("proxy",{}).get("items",[]):
            rid="router:"+h+":"+p["provider"]+":"+p["name"]+":"+str(p["container_id"] or "file")
            if rid in seen:
                warnings.append({"host":h,"kind":"ambiguous_router","id":rid})
                continue
            seen.add(rid)
            routers.append({**p,"id":rid,"host":h})
            edges.append({"from":rid,"to":"host:"+h,"kind":"configuration_on","confidence":"declared","source":"traefik projected configuration"})
            cid=container_nodes.get((h,p["container_id"]))
            if cid:
                edges.append({"from":rid,"to":cid,"kind":"docker_router_label_on","confidence":"declared","source":"exact Docker container ID; not runtime routing"})
    # Roll up actual component observations without reversing ownership edges.
    # This makes a service visible as potentially affected by a shared mount,
    # but does not assert that every component needs the dependency.
    by_container={c["id"]:c for c in containers}
    rollups=set()
    for e in list(edges):
        c=by_container.get(e["from"])
        if not c or not c.get("service_id") or e["kind"] not in ("mount_path_dependency","network_attachment"):
            continue
        key=(c["service_id"],e["to"],e["kind"])
        if key in rollups: continue
        rollups.add(key)
        edges.append({"from":key[0],"to":key[1],"kind":"component_"+key[2],
                      "confidence":e["confidence"],"source":"observed component "+c["container_id"]+"; "+e["source"]})
    # Coolify control plane: with exactly one controller container (name and
    # compose project "coolify"), services from the Coolify API and Coolify
    # proxies depend on it for management, not for runtime traffic.
    # Coolify itself runs as compose project "source" (/data/coolify/source),
    # so identify the controller by exact name plus its official image.
    def is_controller(c):
        image=c.get("image") or ""
        return c.get("name")=="coolify" and ("coollabsio/coolify:" in image or image.startswith("coollabsio/coolify") or c.get("project") in ("coolify","source"))
    controllers=[c for c in containers if is_controller(c)]
    if len(controllers)==1:
        ctl=controllers[0]["id"]
        for svc in services:
            if isinstance(svc.get("id"),str) and svc["id"].startswith("coolify:"):
                edges.append({"from":svc["id"],"to":ctl,"kind":"managed_by_coolify","confidence":"declared",
                              "source":"Coolify API inventory + unique controller container; management, not runtime"})
        for c in containers:
            if c["id"]!=ctl and (c.get("name","").startswith("coolify-proxy") or c.get("project")=="coolify-proxy"):
                edges.append({"from":c["id"],"to":ctl,"kind":"proxy_managed_by_coolify","confidence":"name_match",
                              "source":"coolify-proxy name/project + unique controller container; management, not runtime"})
    elif len(controllers)>1:
        warnings.append({"kind":"coolify_controller_ambiguous","ids":[c["id"] for c in controllers][:5]})
    # CUP reports image/location, never stack identity; correlate exact tag first.
    by_image={}
    for c in containers:
        by_image.setdefault((c["host"],_tag_key(c["image"])),[]).append(c)
    monitored={}
    updates={}
    aliases={}
    for row in cup.get("items",[]):
        monitored.setdefault((row.get("host"),row.get("image")),[]).append(row)
        try: normalized=_tag_key(row.get("image"))
        except ValueError: continue
        aliases.setdefault((row.get("host"),normalized),[]).append(row)
    for row in cup.get("updates",[]):
        updates.setdefault((row.get("host"),row.get("image")),[]).append(row)
    for c in containers:
        key=(c["host"],c["image"])
        active_rows=[x for x in monitored.get(key,[]) if x.get("in_use") is True]
        candidates=updates.get(key,[])
        alias_rows=[x for x in aliases.get((c["host"],_tag_key(c["image"])),[]) if x.get("image")!=c["image"] and x.get("in_use") is True]
        status=("unknown" if cup["status"] not in ("ok","partial") else "ambiguous" if len(active_rows)>1 or alias_rows and active_rows else "unknown" if alias_rows else
                active_rows[0]["status"] if len(active_rows)==1 else "not_in_use" if monitored.get(key) else "unknown" if cup["status"]!="ok" else "not_monitored")
        update=[x for x in candidates if x.get("in_use") is True]
        c["cup"]={"status":status,"match":"normalized_alias_candidate" if alias_rows else "exact_host_image" if active_rows else "none",
                  "shared_tag_count":len(by_image[(c["host"],_tag_key(c["image"]))]),"type":update[0].get("type") if len(update)==1 and len(active_rows)==1 and not alias_rows else None,
                  "last_updated":cup.get("last_updated"),"scan_mode":cup.get("scan_mode","historical"),"refresh_confirmed":cup.get("refresh_confirmed") is True}
        if status=="error":
            c["cup"]["interpretation"]="possible_local_build_or_registry_error; not verified" if c["image_origin"]=="possible_local_build" else "scan_error; registry cause unknown"
        if c["state"]!="running": c["cup"]["runtime_note"]="Stopped container; image-level scan is not update eligibility"
    # Group CUP observations by exact service membership; count image/host
    # pairs, not task replicas, and never infer eligibility from a count.
    members={}
    for c in containers:
        if c["service_id"]:
            members.setdefault(c["service_id"],[]).append(c)
    for svc in services:
        rows=members.get(svc["id"],[])
        image_pairs={}
        for c in rows:
            key=(c["host"],c["image"])
            image_pairs[key]=c["cup"]["status"]
        counts={}
        for value in image_pairs.values():
            counts[value]=counts.get(value,0)+1
        svc["runtime_observations"]={"containers":len(rows),"running":sum(c["state"]=="running" for c in rows),
                                     "hosts":sorted({c["host"] for c in rows}),
                                     "cup_image_host_counts":counts,
                                     "coverage":"observed_members_only"}
    # Store source metadata, not internal mount source paths or raw diagnostics.
    meta={h:{k:{a:b for a,b in v.items() if a in ("source","status","started_at","observed_at","reason","errors","docker_provider_read","file_provider_read","limited","coolify_file_status","not_applicable","projection_totals","projection_returned")} for k,v in obs.items() if not k.startswith("_")} for h,obs in observations.items()}
    if nas is not None:
        meta[NAS_HOST]={"identity":{a:b for a,b in nas.items() if a in ("source","status","started_at","observed_at","reason")}}
    control={k:{a:b for a,b in v.items() if a in ("source","status","started_at","observed_at","reason","last_updated","unmapped_servers","scan_mode","refresh_confirmed","scan_age_seconds_at_collection","stale_at_collection")} for k,v in (("compose",compose),("git",apps),("cup",cup))}
    if len(edges)>20000 or len(networks)>4096:
        raise ValueError("Graph exceeds safe limit")
    return {"schema":4,"graph_revision":GRAPH_REVISION,"started_at":started,"completed_at":int(time.time()),"hosts":hosts,"containers":containers,"services":services,"mounts":mounts,"nfs_sources":list(nfs_sources.values()),"routers":routers,"networks":list(networks.values()),"units":units,
            "edges":edges,"warnings":warnings,"cup_rows":cup.get("items",[]),"cup_updates":cup.get("updates",[]),
            "sources":{"hosts":meta,"control":control}}

def collect(refresh_cup=True):
    import topology_correlation
    started=int(time.time())
    if len(core.HOSTS)>16: raise ValueError("Configured host limit")
    # v0.16 host parity: verified onboarded hosts are observed like configured ones (shared bound).
    observed_hosts=sorted(core.HOSTS)+sorted(h for h in core.managed_hosts() if h not in core.HOSTS)[:core.MAX_MANAGED_HOSTS-len(core.HOSTS)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        # Carry the calling tool into worker threads so audit rows name it.
        def submit(fn,*args):
            return pool.submit(contextvars.copy_context().run,fn,*args)
        futures={h:submit(host_observations,h) for h in sorted(observed_hosts)}
        compose=submit(source,"coolify.services",lambda:control_inventory("compose"))
        apps=submit(source,"coolify.applications",lambda:control_inventory("git"))
        cup=submit(source,"cup.refresh" if refresh_cup else "cup.cached_read",lambda:cup_inventory(refresh_cup))
        nas=submit(source,"qnap.identity",nas_identity) if NAS_HOST in core.NAS_HOSTS else None
        observations={h:f.result() for h,f in futures.items()}
        snapshot=build_snapshot(observations,compose.result(),apps.result(),cup.result(),started,nas.result() if nas else None)
    try:
        snapshot['topology']=topology_correlation.collect(snapshot)
    except Exception:
        snapshot['topology']={'status':'unknown','nodes':[],'edges':[],'warnings':[{'kind':'topology_collection_unavailable'}]}
    snapshot['completed_at']=int(time.time())
    return snapshot

def table(db):
    db.execute("CREATE TABLE IF NOT EXISTS infra_snapshot (slot INTEGER PRIMARY KEY CHECK(slot=1), payload TEXT NOT NULL)")

def cup_freshness(s):
    meta=s["sources"]["control"].get("cup",{})
    age=cup_age(meta.get("last_updated"))
    stale=age is None or age>CUP_TTL
    return {"source":meta.get("source"),"scan_mode":meta.get("scan_mode","historical"),
            "refresh_confirmed":meta.get("refresh_confirmed") is True,
            "last_updated":meta.get("last_updated"),"observed_at":meta.get("observed_at"),
            "age_seconds":age,"ttl_seconds":CUP_TTL,"stale":stale,
            "status":"unknown" if stale else meta.get("status","unknown"),
            "observed_status":meta.get("status","unknown"),"mutation_authority":False}

def freshness(s):
    age=int(time.time())-s["started_at"]
    return {"cup_freshness":cup_freshness(s),"snapshot_id":hashlib.sha256(json.dumps(s,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode()).hexdigest(),"started_at":s["started_at"],"completed_at":s["completed_at"],"age_seconds":age,
            "ttl_seconds":TTL,"stale":age<0 or age>TTL,"note":"Observations are not atomic or authorization; verify live before mutation.",
            "graph_revision":s.get("graph_revision"),"current_graph_revision":GRAPH_REVISION,
            **({"built_with_older_server":True} if s.get("graph_revision")!=GRAPH_REVISION else {}),
            **({"refresh_hint":"Snapshot is beyond its TTL; run infra_refresh with refresh_cup=false (read-only) when current data matters."} if age<0 or age>TTL else
               {"refresh_hint":"Snapshot was built by an older server version (graph revision "+str(s.get("graph_revision"))+", now "+str(GRAPH_REVISION)+"); new relations appear only after infra_refresh with refresh_cup=false (read-only)."} if s.get("graph_revision")!=GRAPH_REVISION else {})}

def summary(s):
    infrastructure_states=[v["status"] for group in s["sources"]["hosts"].values() for v in group.values()]+[v["status"] for key,v in s["sources"]["control"].items() if key!="cup"]
    infrastructure_status="ok" if infrastructure_states and all(x in ("ok","not_applicable") for x in infrastructure_states) and not any(w["kind"].startswith("swarm_") or w["kind"]=="running_container_network_reference_not_listed" for w in s["warnings"]) else "partial"
    cup_state=cup_freshness(s)
    return {**freshness(s),"infrastructure_status":infrastructure_status,
            "status":"ok" if infrastructure_status=="ok" and cup_state["status"]=="ok" and not cup_state["stale"] else "partial",
            "counts":{k:len(s.get(k,[])) for k in ("hosts","containers","services","mounts","nfs_sources","routers","networks","units","edges","warnings","cup_rows")},
            "service_kind_counts":{kind:sum(x["kind"]==kind for x in s["services"]) for kind in sorted({x["kind"] for x in s["services"]})},
            "sources":s["sources"],"topology":{k:v for k,v in s.get("topology",{"status":"not_collected"}).items() if k not in ("nodes","edges","warnings")}}

def busy_refresh(lock):
    """A refresh holds the lock: say since when and by which tool, and how to see the result."""
    running={}
    try:
        with open(lock.name) as f: data=json.loads(f.read(512) or "{}")
        if isinstance(data,dict):
            started=data.get("started_at")
            if type(started) is int: running={"running_since":started,"running_for_s":max(0,int(time.time())-started)}
            if isinstance(data.get("tool"),str) and re.fullmatch(r"[a-z_]{1,64}",data["tool"]): running["running_tool"]=data["tool"]
    except (OSError,ValueError): pass
    return {"status":"busy",**running,"background_refresh":auto_refresh_if_old(),
            "note":"A refresh is already running; no automatic retry. The new snapshot is in place when infra_inventory summary shows started_at at or after running_since."}

def refresh(refresh_cup=True):
    if type(refresh_cup) is not bool:
        raise ValueError("refresh_cup must be boolean")
    import fcntl
    core.DATA.mkdir(parents=True,exist_ok=True)
    # Independent from mutation lock: observations can overlap jobs and are
    # deliberately not treated as coherent mutation preflight.
    with open(core.DATA/"infra-refresh.lock","a") as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: return busy_refresh(lock)
        # Record who runs this refresh so a concurrent caller knows what it waits on.
        try:
            lock.seek(0);lock.truncate()
            lock.write(json.dumps({"started_at":int(time.time()),"tool":performance_ops.CURRENT_TOOL.get() if hasattr(performance_ops,"CURRENT_TOOL") else None,"refresh_cup":refresh_cup}));lock.flush()
        except (OSError,LookupError,TypeError): pass
        s=collect() if refresh_cup else collect(refresh_cup=False)
        raw=json.dumps(s,ensure_ascii=True,separators=(",",":"),allow_nan=False)
        maximum=output_store.number_env('HOMELAB_INFRA_SNAPSHOT_MAX_BYTES',MAX_BYTES)
        reserve=output_store.number_env('HOMELAB_INFRA_SNAPSHOT_MIN_FREE_BYTES',output_store.DEFAULT_RESERVE)
        if maximum and len(raw)>maximum and 'topology' in s:
            s={**s,'topology':{'status':'partial','nodes':[],'edges':[],'warnings':[{'kind':'topology_storage_limit'}]}}
            raw=json.dumps(s,ensure_ascii=True,separators=(',',':'),allow_nan=False)
        if maximum and len(raw)>maximum: raise ValueError("Snapshot exceeds configured storage limit")
        # Conservative preflight; SQLite still decides whether the atomic write fits.
        if shutil.disk_usage(core.DATA).free<len(raw)+reserve:
            raise ValueError("Snapshot storage reserve would be exceeded")
        with core.transaction() as db:
            table(db)
            db.execute("INSERT INTO infra_snapshot VALUES (1,?) ON CONFLICT(slot) DO UPDATE SET payload=excluded.payload",(raw,))
        return summary(s)

# A snapshot past its TTL is refreshed read-only in the background (cached CUP
# read, no new CUP scan), at most once per AUTO_REFRESH_RETRY seconds; the
# caller still gets the stored snapshot with its real age. Owner test 0.12.1:
# waiting 12x TTL left the widgets showing a stale snapshot for up to an hour.
AUTO_REFRESH_AGE=TTL
AUTO_REFRESH_RETRY=TTL
_auto={"thread":None,"last":0.0,"started_at":None,"finished_at":None,"outcome":None}
_auto_lock=threading.Lock()

def auto_refresh_if_old():
    """Background refresh state for very old snapshots, or None when not relevant.
    started_at/finished_at are epoch seconds; a client knows the new snapshot is
    in place when the snapshot's started_at is at or after refresh started_at."""
    try:
        s=load()
    except ValueError:
        return None
    age=int(time.time())-s["started_at"]
    with _auto_lock:
        t=_auto["thread"]
        def view(state):
            return {"state":state,"started_at":_auto["started_at"],"finished_at":_auto["finished_at"],
                    "outcome":_auto["outcome"],"snapshot_started_at":s["started_at"]}
        if t is not None and t.is_alive(): return view("running")
        if 0<=age<=AUTO_REFRESH_AGE:
            # Keep reporting the last automatic refresh of this process, so a
            # client can see afterwards whether it succeeded.
            if _auto["finished_at"]: return view("completed")
            return {**view("idle"),"reason":"snapshot_not_old","snapshot_age_s":age,"auto_refresh_after_s":AUTO_REFRESH_AGE}
        if _auto["last"] and time.monotonic()-_auto["last"]<AUTO_REFRESH_RETRY: return view("recently_attempted")
        _auto.update(last=time.monotonic(),started_at=int(time.time()),finished_at=None,outcome=None)
        def work():
            marker=performance_ops.CURRENT_TOOL.set("infra_auto_refresh")
            outcome="failed"
            try:
                r=refresh(refresh_cup=False)
                outcome="busy" if isinstance(r,dict) and r.get("status")=="busy" else "ok"
            except Exception: pass
            finally:
                performance_ops.CURRENT_TOOL.reset(marker)
                with _auto_lock: _auto.update(finished_at=int(time.time()),outcome=outcome)
        _auto["thread"]=threading.Thread(target=work,name="infra-auto-refresh",daemon=True)
        _auto["thread"].start()
        return view("started")

def load():
    with core.transaction() as db:
        table(db)
        row=db.execute("SELECT payload FROM infra_snapshot WHERE slot=1").fetchone()
    if not row: raise ValueError("No inventory snapshot; run infra_refresh first")
    s=json.loads(row[0])
    if s.get("schema")!=4: raise ValueError("Unsupported snapshot schema; refresh")
    return s

def stale_cup_container(row):
    cup=row.get("cup",{})
    return {**row,"cup":{**cup,"observed_status":cup.get("status","unknown"),"status":"unknown","type":None}}

def stale_cup_service(row):
    runtime=row.get("runtime_observations")
    if not isinstance(runtime,dict):
        return row
    counts=runtime.get("cup_image_host_counts",{})
    return {**row,"runtime_observations":{**runtime,"observed_cup_image_host_counts":counts,
            "cup_image_host_counts":{"unknown":sum(counts.values())} if counts else {}}}

def page(section="summary",host=None,offset=0,limit=25,*,_transform=None):
    if section not in ("summary","hosts","containers","services","mounts","nfs_sources","routers","networks","units","edges","warnings","cup_rows","cup_updates","topology_nodes","topology_edges","topology_warnings","topology_proxmox","topology_arcane"):
        raise ValueError("Unknown inventory section")
    if host is not None and not core.managed_host(host) and host!=NAS_HOST: raise ValueError("Unknown host")
    if type(offset) is not int or not 0<=offset<=2**53-1 or type(limit) is not int or not 1<=limit<=MAX_PAGE:
        raise ValueError(PAGE_ERROR)
    s=load()
    if section=="summary": return summary(s)
    if section.startswith("topology_"):
        overlay=s.get("topology",{"status":"not_collected"})
        source_status=overlay["status"]
        if section in ("topology_proxmox","topology_arcane"):
            source="proxmox" if section=="topology_proxmox" else "arcane"
            kinds={"pve_cluster","pve_node","pve_guest"} if source=="proxmox" else {"arcane_agent","arcane_project_reference"}
            rows=[r for r in overlay.get("nodes",[]) if r.get("kind") in kinds]
            source_status=overlay.get(source+"_status","not_collected")
            if source_status=="ok" and overlay["status"]!="ok":
                source_status="partial"
        else:
            rows=overlay.get(section.removeprefix("topology_"),[])
        if host is not None: rows=[r for r in rows if r.get("host")==host]
        if _transform is not None: rows=_transform(rows)
        return {**freshness(s),"collection_status":source_status,"section":section,"host":host,"total":len(rows),"offset":offset,"has_more":offset+limit<len(rows),"items":rows[offset:offset+limit],"note":"Separate evidence overlay; its Proxmox placement edges feed infra_impact/infra_dependencies, never mutation authority."}
    rows=s.get(section,[])
    # Historical rows remain stored unchanged; never project an old scan as
    # a current up-to-date verdict even if the infrastructure was fresh then.
    if cup_freshness(s)["stale"]:
        if section=="containers":
            rows=[stale_cup_container(r) for r in rows]
        elif section=="services":
            rows=[stale_cup_service(r) for r in rows]
        elif section=="cup_rows":
            rows=[{**r,"observed_status":r.get("status"),"status":"unknown"} for r in rows]
        elif section=="cup_updates":
            rows=[{**r,"historical_only":True} for r in rows]
    if host is not None:
        if section=="edges":
            # Include exact service nodes on the host (including Swarm tasks),
            # not just IDs whose text happens to contain the host alias.
            ids={n["id"] for k in ("hosts","containers","services","mounts","routers","networks","units") for n in s.get(k,[]) if n.get("host")==host or host in n.get("hosts",[])}
            ids.update(c["service_id"] for c in s["containers"] if c["host"]==host and c.get("service_id"))
            rows=[r for r in rows if r["from"] in ids or r["to"] in ids]
        elif section=="nfs_sources": rows=[r for r in rows if host in r["client_hosts"] or r.get("mapped_host")==host]
        elif section=="networks": rows=[r for r in rows if r.get("host")==host or host in r.get("hosts",[])]
        elif section=="services":
            ids={c["service_id"] for c in s["containers"] if c["host"]==host and c.get("service_id")}
            rows=[r for r in rows if r.get("host")==host or r["id"] in ids]
        else: rows=[r for r in rows if r.get("host")==host]
    if _transform is not None: rows=_transform(rows)
    return {**freshness(s),"collection_status":summary(s)["status"],"section":section,"host":host,"total":len(rows),"offset":offset,"has_more":offset+limit<len(rows),"items":rows[offset:offset+limit]}

def widget_service_lookup(node_id, expected_snapshot):
    """Match one exact stored service identity before any live detail read."""
    if type(node_id) is not str or not 1<=len(node_id)<=800 or type(expected_snapshot) is not str or not re.fullmatch(r"[a-f0-9]{64}",expected_snapshot):
        raise ValueError("Invalid service identity")
    s=load()
    observed=freshness(s)
    if observed["snapshot_id"]!=expected_snapshot:
        return {"status":"snapshot_changed"}
    rows=[r for r in s["services"] if r.get("id")==node_id]
    if len(rows)!=1:
        return {"status":"unavailable"}
    row=rows[0]
    if row.get("kind") not in ("compose","git") or not core.managed_host(row.get("host")):
        return {"status":"unsupported"}
    return {"status":"ok","id":node_id,"kind":row["kind"],"host":row["host"],"uuid":coolify_ops.valid_uuid(row["uuid"]),"snapshot_stale":observed["stale"]}


def find_service(query,host=None):
    q=label(query).casefold()
    if host is not None and not core.managed_host(host): raise ValueError("Unknown host")
    s=load()
    ids={c["service_id"] for c in s["containers"] if c["host"]==host and c.get("service_id")}
    services,containers=s["services"],s["containers"]
    if cup_freshness(s)["stale"]:
        services=[stale_cup_service(r) for r in services]
        containers=[stale_cup_container(r) for r in containers]
    units=[{**u,"kind":"systemd_unit"} for u in s.get("units",[])]
    rows=[x for x in services+containers+units if host is None or x.get("host")==host or x["id"] in ids]
    def aliases(x):
        unit=x["name"].removesuffix(".service") if x.get("kind")=="systemd_unit" and isinstance(x.get("name"),str) else None
        return [v.casefold() for v in (x.get("id"),x.get("name"),unit,x.get("uuid"),x.get("container_id"),x.get("component"),x.get("swarm_name")) if isinstance(v,str)]
    exact=[x for x in rows if q in aliases(x)]
    exact_ids={x["id"] for x in exact}
    related=[x for x in rows if x["id"] not in exact_ids and any(q in a for a in aliases(x))]
    # Name similarity first; matches only via project/component/swarm labels
    # (e.g. services merely deployed by Coolify) last.
    exact_groups={x.get("service_id") for x in exact if x.get("service_id")}|{x.get("project") for x in exact if x.get("project")}
    def rank(x):
        name=(x.get("name") or "").casefold()
        same=bool(exact_groups&{x.get("service_id"),x.get("project")})
        return (0 if same else 1 if name.startswith(q) else 2 if q in name else 3 if q in (x.get("id") or "").casefold() else 4, name)
    related.sort(key=rank)
    matches=exact or related
    # Exact service and component matches sharing a verified service identity
    # are one group, not unrelated targets. Preserve nearby names separately:
    # an exact Ether match must not hide another instance named Ether@Home.
    def groups_for(items):
        groups={}
        for x in items:
            key=x.get("service_id") or x["id"]
            groups.setdefault(key,[]).append(x["id"])
        return [{"id":k,"matching_ids":v[:MAX_PAGE],"match_count":len(v),"limited":len(v)>MAX_PAGE} for k,v in groups.items()]
    grouped=groups_for(matches)
    related_groups=groups_for(related) if exact else []
    return {**freshness(s),"collection_status":summary(s)["status"],"status":"exact_unique" if exact and len(grouped)==1 else "ambiguous" if exact else "candidates" if matches else "not_found_in_snapshot",
            "groups":grouped[:MAX_PAGE],"group_count":len(grouped),
            "match_count":len(matches),"items":matches[:MAX_PAGE],"limited":len(matches)>MAX_PAGE,
            "related_candidates":[compact(x) for x in related[:RELATED_PAGE]] if exact else [],"related_groups":related_groups[:RELATED_PAGE],
            "related_count":len(related) if exact else 0,"related_group_count":len(related_groups),"related_limited":bool(exact and len(related)>RELATED_PAGE),
            **({"partial_sources":partial_sources(s),"partial_reasons":partial_reasons(s)} if not matches or summary(s)["status"]!="ok" else {}),
            **topology_matches(s,q),**topology_context(s,matches[:MAX_PAGE],q),
            "searched_sources":list(SEARCHED_SOURCES),"not_searched":list(NOT_SEARCHED),
            **({"not_found_note":"Not found in the searched sources. That does not prove the service is absent: it may run outside Docker and systemd, on the QNAP, on a Proxmox node or on an unmanaged host."} if not matches else {}),
            "note":"Snapshot lookup only; exact and related matches are separate. No automatic selection or authorization. Missing sources can hide matches."}

def topology_matches(s,q):
    """Name matches in the Proxmox/Arcane overlay (VMs, LXCs, Arcane projects); separate evidence."""
    overlay=s.get("topology") or {}
    rows=[n for n in overlay.get("nodes",[]) if isinstance(n,dict) and isinstance(n.get("name"),str) and q in n["name"].casefold()]
    rows.sort(key=lambda n:(n["name"].casefold()!=q,n["name"].casefold()))
    keep=("id","kind","name","host","vmid","guest_type","state","node")
    return {"topology_matches":[{k:n[k] for k in keep if n.get(k) is not None} for n in rows[:RELATED_PAGE]],
            "topology_match_count":len(rows),"topology_status":overlay.get("status") or "not_collected",
            "topology_note":("Name matches in the Proxmox/Arcane overlay. A service inside a Docker host has no guest of its own; see topology_context for the guest and Arcane project that run the matched containers."
                             if overlay.get("nodes") else "No Proxmox/Arcane overlay in this snapshot; run infra_refresh with the topology sources configured.")}

def topology_context(s,items,q=None):
    """Per runtime host of the matched items: Proxmox guest/node and Arcane projects, plus
    Arcane project name matches traced to their host. Candidate evidence only."""
    overlay=s.get("topology") or {}
    nodes={n["id"]:n for n in overlay.get("nodes",[]) if isinstance(n,dict) and "id" in n}
    if not nodes: return {"topology_context":[]}
    out_edges={}
    for e in overlay.get("edges",[]): out_edges.setdefault(e.get("from"),[]).append(e)
    keep=("id","kind","name","host","vmid","guest_type","state","node")
    def view(n): return {k:n[k] for k in keep if n.get(k) is not None}
    def guest_for(h):
        ordered=sorted(out_edges.get("host:"+h,[]),key=lambda e:e.get("kind")!="guest_identity_confirmed")
        for e in ordered:
            if e.get("kind") in ("guest_identity_confirmed","guest_identity_candidate") and e.get("to") in nodes:
                return {**view(nodes[e["to"]]),"relation":e["kind"],"confidence":e.get("confidence")}
        named=[n for n in nodes.values() if n.get("kind")=="pve_guest" and n.get("name")==h and not n.get("template")]
        if len(named)==1: return {**view(named[0]),"relation":"guest_name_match","confidence":"name_match"}
        return None
    runtime_hosts=[]
    for x in items:
        if x.get("host") and x["host"] not in runtime_hosts: runtime_hosts.append(x["host"])
    projects_by_host={}
    for x in items:
        for e in out_edges.get(x["id"],[]):
            if e.get("kind")=="project_label_reference" and e.get("to") in nodes:
                projects_by_host.setdefault(x.get("host"),{})[e["to"]]=view(nodes[e["to"]])
    names={(x.get("project") or "").casefold() for x in items}|{(x.get("name") or "").casefold() for x in items}|({q} if q else set())
    names.discard("")
    arcane_named=[n for n in nodes.values() if n.get("kind")=="arcane_project_reference" and isinstance(n.get("name"),str) and n["name"].casefold() in names]
    for n in arcane_named:
        projects_by_host.setdefault(n.get("host"),{})[n["id"]]=view(n)
    rows=[];warnings=[]
    for h in runtime_hosts+[h for h in projects_by_host if h and h not in runtime_hosts]:
        guest=guest_for(h)
        rows.append({"host":h,"runtime_match":h in runtime_hosts,"proxmox_guest":guest,
                     "proxmox_note":None if guest else "No Proxmox guest known for this host (not a guest in the overlay, or another platform).",
                     "arcane_projects":list(projects_by_host.get(h,{}).values())[:RELATED_PAGE]})
    for n in arcane_named:
        if runtime_hosts and n.get("host") not in runtime_hosts:
            warnings.append({"kind":"arcane_runtime_host_mismatch","project":n.get("name"),"arcane_host":n.get("host"),"runtime_hosts":runtime_hosts[:5],
                             "note":"Arcane references this project on another host than where the runtime match runs; a stale Arcane project, a moved stack or two instances."})
    return {"topology_context":rows[:RELATED_PAGE],"topology_context_limited":len(rows)>RELATED_PAGE,
            **({"topology_warnings":warnings[:RELATED_PAGE]} if warnings else {})}

def compact(x):
    return {k:x[k] for k in ("id","kind","host","name","service_id","state") if x.get(k) is not None}

def node_index(s):
    return {n["id"]:n for k in ("hosts","containers","services","mounts","nfs_sources","routers","networks","units") for n in s.get(k,[])}

def partial_sources(s):
    """Sources that were not fully collected; a missing match may hide there."""
    out=[h+"/"+k for h,group in sorted(s["sources"]["hosts"].items()) for k,v in sorted(group.items()) if v.get("status") not in ("ok","not_applicable")]
    out+=["control/"+k for k,v in sorted(s["sources"]["control"].items()) if v.get("status") not in ("ok","not_applicable","not_configured")]
    return out[:MAX_PAGE]

def partial_reasons(s):
    """Known diagnostic categories behind each partial source (no raw errors or paths)."""
    out={}
    for h,group in sorted(s["sources"]["hosts"].items()):
        for k,v in sorted(group.items()):
            if v.get("status") in ("ok","not_applicable"): continue
            info={a:v[a] for a in ("reason","limited","projection_totals","projection_returned") if v.get(a) not in (None,False)}
            errors=v.get("errors")
            if isinstance(errors,list) and errors: info["errors"]=[e for e in errors if isinstance(e,str)][:6]
            out[h+"/"+k]=info
    for k,v in sorted(s["sources"]["control"].items()):
        if v.get("status") not in ("ok","not_applicable","not_configured"):
            out["control/"+k]={a:v[a] for a in ("reason",) if v.get(a)}
    return dict(list(out.items())[:MAX_PAGE])

def coverage(s):
    """partial_sources plus their reasons, only when collection is not complete."""
    if summary(s)["status"]=="ok": return {}
    return {"partial_sources":partial_sources(s),"partial_reasons":partial_reasons(s)}

def resolve_node(s,nodes,node_id):
    """Exact id, or a unique exact (case-insensitive) node name; never a fuzzy pick.
    Returns (id, resolved_from_name) or (None, structured unknown-node result)."""
    if node_id in nodes: return node_id,None
    q=node_id.casefold()
    named=[i for i,n in nodes.items() if isinstance(n.get("name"),str) and n["name"].casefold()==q]
    if len(named)==1: return named[0],node_id
    ids=sorted(named)[:5] if named else close_nodes(nodes,node_id)
    category={n["id"]:k[:-1] for k in ("hosts","containers","services","mounts","nfs_sources","routers","networks","units") for n in s.get(k,[])}
    return None,{**freshness(s),"collection_status":summary(s)["status"],
                 "status":"ambiguous_name" if named else "unknown_node","node_id":node_id,
                 "did_you_mean":[{"id":i,"name":nodes[i].get("name") or nodes[i].get("target"),"host":nodes[i].get("host"),"kind":nodes[i].get("kind") or category.get(i)} for i in ids],
                 "partial_sources":partial_sources(s),"partial_reasons":partial_reasons(s),"total":0,"items":[],
                 "note":"Not resolved; confirm one of did_you_mean (exact id or unique name) before retrying. Nothing was selected automatically."}

def close_nodes(nodes,node_id):
    """Up to five close-match ids for a mistyped node id or name (names and ids)."""
    q=node_id.casefold()
    names={i:(n.get("name") or n.get("target") or i) for i,n in nodes.items()}
    names={i:(v if isinstance(v,str) else i) for i,v in names.items()}
    hits=[i for i in nodes if q in i.casefold() or q in names[i].casefold()]
    if len(hits)<5:
        by_name={}
        for i,v in sorted(names.items()): by_name.setdefault(v.casefold(),[]).append(i)
        for c in difflib.get_close_matches(q,list(by_name),n=5,cutoff=0.6):
            hits+=[i for i in by_name[c] if i not in hits]
        folded={i.casefold():i for i in nodes}
        hits+=[folded[c] for c in difflib.get_close_matches(q,list(folded),n=5,cutoff=0.6) if folded[c] not in hits]
    return hits[:5]

def dependencies(node_id,direction="both",offset=0,limit=25):
    if not isinstance(node_id,str) or not 1<=len(node_id)<=800 or direction not in ("both","depends_on","dependents"):
        raise ValueError("Invalid dependency query")
    if type(offset) is not int or not 0<=offset<=2**53-1 or type(limit) is not int or not 1<=limit<=MAX_PAGE: raise ValueError(PAGE_ERROR)
    s=load()
    nodes,edges,topo=impact_graph(s)
    node_id,resolved=resolve_node(s,nodes,node_id)
    if node_id is None: return resolved
    rows=[e for e in edges if (direction in ("both","depends_on") and e["from"]==node_id) or (direction in ("both","dependents") and e["to"]==node_id)]
    return {**freshness(s),"collection_status":summary(s)["status"],"node_id":node_id,**({"resolved_from_name":resolved} if resolved else {}),**coverage(s),**topo,"direction":direction,"total":len(rows),"offset":offset,"has_more":offset+limit<len(rows),"items":rows[offset:offset+limit],
            "note":"Direct edges only; missing edges do not prove independence."}

# Topology-overlay edges that express runtime placement (what runs on what).
# Arcane edges are management observations, not runtime dependencies, and stay
# out of the impact graph.
TOPOLOGY_IMPACT_EDGES=frozenset({"guest_placement","cluster_membership","guest_identity_confirmed","guest_identity_candidate"})

def impact_graph(s):
    """Snapshot nodes/edges plus the Proxmox placement part of the topology overlay."""
    nodes=node_index(s)
    edges=list(s["edges"])
    overlay=s.get("topology") or {}
    added=0
    for n in overlay.get("nodes") or []:
        if isinstance(n,dict) and isinstance(n.get("id"),str) and n["id"] not in nodes and str(n.get("kind","")).startswith("pve_"):
            nodes[n["id"]]=n
    for e in overlay.get("edges") or []:
        if isinstance(e,dict) and e.get("kind") in TOPOLOGY_IMPACT_EDGES and e.get("from") in nodes and e.get("to") in nodes:
            edges.append({k:e[k] for k in ("from","to","kind","confidence","source") if k in e});added+=1
    return nodes,edges,{"topology_status":overlay.get("status") or "not_collected","topology_edges_used":added}

def impact(node_id,offset=0,limit=25):
    if not isinstance(node_id,str) or not 1<=len(node_id)<=800:
        raise ValueError("Invalid node")
    if type(offset) is not int or not 0<=offset<=2**53-1 or type(limit) is not int or not 1<=limit<=MAX_PAGE:
        raise ValueError(PAGE_ERROR)
    s=load()
    nodes,edges,topo=impact_graph(s)
    node_id,resolved=resolve_node(s,nodes,node_id)
    if node_id is None: return resolved
    # Traverse incoming dependency edges; preserve one evidence path, not
    # an assertion of causal outage or exhaustive impact. Bounded by node cap.
    incoming={}
    for e in edges: incoming.setdefault(e["to"],[]).append(e)
    seen={node_id};queue=[(node_id,[])];hits=[]
    for current,chain in queue:
        for e in incoming.get(current,[]):
            target=e["from"]
            if target in seen: continue
            seen.add(target)
            route=chain+[{"kind":e["kind"],"confidence":e["confidence"],"source":e["source"],"from":target,"to":current}]
            hits.append({"id":target,"host":nodes[target].get("host"),"name":nodes[target].get("name",nodes[target].get("target",target)),"evidence":route})
            queue.append((target,route))
    return {**freshness(s),"collection_status":summary(s)["status"],"node_id":node_id,**({"resolved_from_name":resolved} if resolved else {}),**coverage(s),**topo,"total":len(hits),"evidence_kind_counts":evidence_kind_counts(hits),"max_limit":MAX_PAGE,"offset":offset,"has_more":offset+limit<len(hits),"items":hits[offset:offset+limit],
            **({"evidence":"none","evidence_warning":"No dependency edge in the snapshot points to this node. That is absence of evidence, not absence of impact: control-plane relations (for example Coolify managing its proxies and deployed services) are not modelled as edges."} if not hits else {}),
            "note":"Potential dependency impact only; path evidence may be declared, lexical or a Proxmox placement (node -> guest -> managed host; a candidate guest identity is marked confidence candidate). Missing edges do not prove safety."}

def evidence_kind_counts(hits):
    """Count impacted nodes by the edge kind of their first hop and of their direct edge."""
    direct={};first={}
    for h in hits:
        route=h["evidence"]
        direct[route[-1]["kind"]]=direct.get(route[-1]["kind"],0)+1
        first[route[0]["kind"]]=first.get(route[0]["kind"],0)+1
    return {"by_last_edge":dict(sorted(direct.items())),"by_first_edge":dict(sorted(first.items())),
            "direct":sum(len(h["evidence"])==1 for h in hits),"transitive":sum(len(h["evidence"])>1 for h in hits)}

def health():
    s=load()
    counts={}
    for w in s["warnings"]:
        counts[w["kind"]]=counts.get(w["kind"],0)+1
    cup={}
    for c in s["containers"]:
        state="unknown" if cup_freshness(s)["stale"] else c["cup"]["status"]
        cup[state]=cup.get(state,0)+1
    return {**summary(s),"warning_counts":counts,"container_cup_counts":cup,
            "note":"Observations and gaps, not an end-to-end health verdict. Stopped containers may be intentional; use specialized diagnostics."}
