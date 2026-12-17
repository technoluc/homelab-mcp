"""Fixed local-host configuration projections; never expose raw configuration."""
import json
import re
from diagnostics import checked_host, status_of, aggregate, policy
from core import run, ProjectedLines, docker_needs_sudo

MOUNT_UNIT = re.compile(r"[A-Za-z0-9_.:@\\-]{1,200}\.mount\Z")

# Read systemd and the kernel's mount table without traversing mountpoints.
# Never output fstab sources/options, journal lines or systemd Exec fields.
MOUNTS = r'''
import json,os,re,subprocess,sys,socket,ipaddress,time
unit_filter,cidrs=json.loads(sys.argv[1])
allowed_networks=[ipaddress.ip_network(x) for x in cidrs]
def call(args,timeout=4):
    try:
        r=subprocess.run(args,capture_output=True,text=True,timeout=timeout,errors="replace")
        return r.returncode,r.stdout,r.stderr
    except (OSError,subprocess.TimeoutExpired): return 1,"",""
def unescape(s):
    return re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),s)
def kind(source,fs):
    if fs in ("cifs","smb3","nfs","nfs4","sshfs","fuse.sshfs","ceph","glusterfs"): return "network"
    if source.startswith(("UUID=","LABEL=","PARTUUID=","/dev/")): return "block"
    if source.startswith("/"): return "path"
    return "other"
def safe_path(s):
    return s if isinstance(s,str) and s.startswith("/") and len(s)<=300 and not any(ord(c)<32 for c in s) else None
def nfs_host(source):
    # No export path, options, credentials or model-controlled network target.
    if not isinstance(source,str) or len(source)>2048: return None
    m=re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9.-]{0,252}):/.*",source)
    return m.group(1).lower() if m else None
def rpc_check(addr):
    # Read-only RPC NULL call to the NFS service (v4, then v3): an open TCP port
    # alone does not prove the NFS server answers. Binary from native PATH only.
    import shutil
    if not shutil.which("rpcinfo"): return {"status":"unavailable","reason":"rpcinfo_not_installed"}
    for version in ("4","3"):
        rc,out,err=call(["rpcinfo","-T","tcp",addr,"nfs",version],5)
        if rc==0: return {"status":"ok","nfs_version":int(version)}
    text=(out+err).lower()
    reason="timeout" if "timed out" in text or "timeout" in text else ("program_not_registered" if "not registered" in text or "unavailable" in text else "no_answer")
    return {"status":"failed","reason":reason}
def nfs_check(host):
    if host is None: return {"status":"unknown","reason":"unsupported_nfs_source"}
    out={"host":host,"port":2049,"status":"unknown"}
    # Resolve on this host, then pin one IPv4 from configured CIDRs.
    try:
        r=subprocess.run(["getent","ahostsv4",host],capture_output=True,text=True,timeout=2)
        if r.returncode: return {**out,"status":"failed","reason":"dns_resolution_failed"}
        addresses=list(dict.fromkeys(line.split()[0] for line in r.stdout.splitlines() if line.split()))
        if not addresses or len(addresses)>16: return {**out,"status":"unknown","reason":"invalid_dns_result"}
        ips=[ipaddress.ip_address(a) for a in addresses]
        if not all(ip.version==4 and not (ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or str(ip)=="100.100.100.200") and any(ip in n for n in allowed_networks) for ip in ips):
            return {**out,"status":"unknown","reason":"nfs_address_outside_allowlist"}
        out["addresses"]=addresses
        start=time.monotonic()
        with socket.create_connection((addresses[0],2049),timeout=2):
            out={**out,"status":"ok","tcp_ms":round((time.monotonic()-start)*1000),"connected_address":addresses[0]}
        out["rpc"]=rpc_check(addresses[0])
        return out
    except subprocess.TimeoutExpired: return {**out,"status":"failed","reason":"dns_timeout"}
    except TimeoutError: return {**out,"status":"failed","reason":"tcp_timeout"}
    except (OSError,ValueError) as exc: return {**out,"status":"failed","reason":type(exc).__name__}
active={}
try:
    with open("/proc/self/mountinfo") as f:
        for line in f:
            left,right=line.rstrip().split(" - ",1)
            a,b=left.split(),right.split()
            active[unescape(a[4])]=b[0]
    kernel_ok=True
except (OSError,ValueError,IndexError): kernel_ok=False
fstab={}
try:
    with open("/etc/fstab") as f:
        for line in f:
            a=line.split()
            if len(a)>=4 and not a[0].startswith("#"):
                fstab[unescape(a[1])]={"filesystem":a[2],"source_kind":kind(a[0],a[2]),
                    "nofail":"nofail" in a[3].split(","),"automount":"x-systemd.automount" in a[3].split(",")}
            if len(a)>=4 and not a[0].startswith("#") and a[2] in ("nfs","nfs4"):
                fstab[unescape(a[1])]["nfs_host"]=nfs_host(a[0])
    fstab_ok=True
except OSError: fstab_ok=False
code,output,_=call(["systemctl","list-units","--type=mount","--state=failed","--no-legend","--plain","--no-pager"])
units=[line.split()[0] for line in output.splitlines() if line.split() and line.split()[0].endswith(".mount")]
if unit_filter is not None: units=[unit_filter]
patterns={
 "authentication_or_permission":r"permission denied|access denied|authentication fail|logon failure|status_access_denied|mount error\(13\)",
 "network_unreachable":r"network is unreachable|no route to host|connection refused|host is down|connection timed out",
 "dns_resolution":r"could not resolve|name or service not known|temporary failure in name resolution",
 "missing_source_or_path":r"no such file or directory|does not exist|special device .* not exist",
 "filesystem_or_options":r"wrong fs type|bad option|unknown filesystem|invalid argument|mount error\(22\)",
 "timeout":r"timed out|timeout",
 "dependency_failed":r"dependency failed|dependency job"
}
items=[];nfs_results={}
for unit in units[:12]:
    if not re.fullmatch(r"[A-Za-z0-9_.:@\\-]{1,200}\.mount",unit): continue
    rc,raw,_=call(["systemctl","show","--no-pager","--property=LoadState,ActiveState,SubState,Result,Where,Type,TimeoutUSec","--",unit])
    p=dict(line.split("=",1) for line in raw.splitlines() if "=" in line)
    where=safe_path(p.get("Where"))
    if rc or p.get("LoadState") in ("not-found","error") or not where:
        items.append({"unit":unit,"status":"unknown","health":"unknown","reason":"Mount unit unavailable"});continue
    jc,log,err=call(["journalctl","--unit",unit,"--lines=40","--no-pager","--output=cat"],3)
    categories=[k for k,v in patterns.items() if re.search(v,log,re.I)] if jc==0 else []
    journal_denied=bool(re.search(r"not seeing messages|insufficient permissions|permission denied|access denied",err,re.I))
    journal_available=jc==0 and bool(log.strip()) and not journal_denied
    state=p.get("ActiveState")
    mounted=where in active if kernel_ok else None
    health="unhealthy" if state=="failed" or (state=="active" and mounted is False) else ("healthy" if state=="active" and mounted is True else "unknown")
    entry=fstab.get(where)
    nfs=None
    if entry and entry.get("filesystem") in ("nfs","nfs4"):
        h=entry.get("nfs_host")
        if h not in nfs_results: nfs_results[h]=nfs_check(h) if len(nfs_results)<4 else {"status":"unknown","reason":"nfs_probe_limit"}
        nfs=nfs_results[h]
    risks=[]
    if entry and entry.get("source_kind")=="network" and not entry.get("nofail") and not entry.get("automount"):
        risks.append("network_mount_without_nofail_can_block_boot_and_dependent_units")
    items.append({"unit":unit,"risks":risks,"status":"ok" if kernel_ok and fstab_ok and journal_available and (nfs is None or nfs["status"]!="unknown") else "partial",
       "health":health,"target":where,"active_state":state,"sub_state":p.get("SubState"),"result":p.get("Result"),
       "mounted":mounted,"actual_filesystem":active.get(where),"fstab":fstab.get(where),
       "journal_available":journal_available,"journal_permission_denied":journal_denied,"error_categories":categories,"nfs":nfs})
print(json.dumps({"status":"partial" if code or not kernel_ok or not fstab_ok or len(units)>12 or any(x["status"]!="ok" for x in items) else "ok",
 "health":"unhealthy" if any(x["health"]=="unhealthy" for x in items) else ("unknown" if code or not kernel_ok or any(x["health"]=="unknown" for x in items) else "healthy"),
 "mounts":items,"failed_discovery_ok":code==0,"kernel_mount_table_ok":kernel_ok,"fstab_read_ok":fstab_ok,"limited":len(units)>12}))
'''

# Docker and file provider snapshots. Docker inspect output stays on the
# selected host. Only allowlisted fields are projected; no middleware values,
# header definitions, arbitrary labels, credentials, raw rules or raw URLs.
TRAEFIK = r'''
import hashlib,ipaddress,json,os,re,stat,subprocess,sys,urllib.parse,resource
resource.setrlimit(resource.RLIMIT_CPU,(8,9))
arg=json.loads(sys.argv[1])
# Legacy scalar input remains supported by the fixed script tests.
domain=arg.get("domain") if isinstance(arg,dict) else arg
inventory_only=arg.get("inventory_only",False) if isinstance(arg,dict) else False
offset=arg.get("offset",0) if isinstance(arg,dict) else 0
stream=arg.get("stream",False) if isinstance(arg,dict) else False
if type(offset) is not int or offset<0: raise ValueError("Invalid projection offset")
def token(s):
    return s if isinstance(s,str) and re.fullmatch(r"[A-Za-z0-9_.@-]{1,150}",s) else None
def refs(v):
    if isinstance(v,str): v=v.split(",")
    return [x for x in (token(s.strip()) for s in v if isinstance(s,str)) if x] if isinstance(v,list) else []
def rule_hosts(rule):
    if not isinstance(rule,str): return []
    # Only expose literal Host(...) arguments; never raw rules/headers/paths.
    out=[]
    for expr in re.findall(r"\bHost\s*\(([^)]+)\)",rule):
        for h in re.findall(r'[\x60"]([A-Za-z0-9.-]{1,253})[\x60"]',expr):
            if h.lower() not in out: out.append(h.lower())
    return out
def router(name,r,source):
    if not token(name) or not isinstance(r,dict): return None
    hosts=rule_hosts(r.get("rule"))
    return {"name":name,"provider":source,"hosts":hosts,"rule_present":bool(r.get("rule")),"service":token(r.get("service")),
       "middlewares":refs(r.get("middlewares",[])),"entrypoints":refs(r.get("entrypoints",[]))}
def endpoint(value):
    if not isinstance(value,str) or len(value)>2048: return None
    try:
        u=urllib.parse.urlsplit(value)
        h=u.hostname
        if u.scheme not in ("http","https","h2c","tcp") or not h or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}",h): return None
        if u.username is not None or u.password is not None: return {"credentials_present":True}
        return {"scheme":u.scheme,"host":h,"port":u.port or (443 if u.scheme=="https" else 80),"path_present":u.path not in ("","/")}
    except ValueError: return None
routers=[];services=[];middlewares=[];errors=[];docker_ok=False;file_ok=False
docker_exit_code=None;docker_stage="list"
def project_labels(cid,labels):
    rr={};ss={};mm={}
    for k,v in labels.items():
        if not isinstance(k,str) or not isinstance(v,str): continue
        parts=k.lower().split(".")
        if len(parts)<5 or parts[:2]!=["traefik","http"] or not token(parts[3]): continue
        typ,name,prop=parts[2],parts[3],".".join(parts[4:])
        if typ=="routers" and prop in ("rule","service","middlewares","entrypoints"): rr.setdefault(name,{})[prop]=v
        if typ=="services" and prop in ("loadbalancer.server.port","loadbalancer.server.scheme"):
            ss.setdefault(name,{})[prop]=v
        if typ=="middlewares" and token(parts[4]):
            mm.setdefault(name,set()).add(parts[4])
    for name,r in rr.items():
        item=router(name,r,"docker")
        if item:
            item["container_id"]=cid;routers.append(item)
    for name,s in ss.items():
        port=s.get("loadbalancer.server.port","")
        services.append({"name":name,"provider":"docker","container_id":cid,
            "port":int(port) if port.isdecimal() and len(port)<=5 and 1<=int(port)<=65535 else None,
            "scheme":s.get("loadbalancer.server.scheme") if s.get("loadbalancer.server.scheme") in ("http","https","h2c") else None})
    for name,kinds in mm.items(): middlewares.append({"name":name,"provider":"docker","types":sorted(kinds)})

try:
    p=subprocess.run(["docker","ps","-q","--no-trunc"],capture_output=True,text=True,timeout=4)
    docker_exit_code=p.returncode
    if p.returncode:
        msg=p.stderr.lower()
        if "permission denied" in msg and ("docker.sock" in msg or "docker daemon socket" in msg):
            failure={"status":"failed","reason":"docker_socket_permission"}
            print("PROXY_ROW:"+json.dumps(["error",0,failure]) if stream else json.dumps(failure));sys.exit(0)
        errors.append("docker_list_failed");raise ValueError("docker list")
    ids=p.stdout.split()
    docker_stage="inspect"
    valid=list(dict.fromkeys(cid for cid in ids if re.fullmatch(r"[a-f0-9]{64}",cid)))
    if len(valid)!=len(ids): errors.append("docker_invalid_id")
    inspected=0
    for pos in range(0,len(valid),20):
        batch=valid[pos:pos+20]
        p=subprocess.run(["docker","container","inspect","--format","{{json .Config.Labels}}","--",*batch],capture_output=True,text=True,timeout=6)
        docker_exit_code=p.returncode
        lines=p.stdout.splitlines()
        if p.returncode or len(p.stdout)>2*1024*1024 or len(lines)!=len(batch):
            errors.append("container_label_read_failed");continue
        for cid,line in zip(batch,lines):
            try:
                labels=json.loads(line) or {}
                if not isinstance(labels,dict): raise ValueError()
                project_labels(cid,labels)
                inspected+=1
            except (ValueError,TypeError): errors.append("container_label_json_invalid")
    docker_ok=inspected==len(ids) and not any(w.startswith("docker_invalid") for w in errors)
except FileNotFoundError: errors.append("docker_cli_not_found")
except subprocess.TimeoutExpired: errors.append("docker_"+docker_stage+"_timeout")
except OSError: errors.append("docker_"+docker_stage+"_os_error")
except (ValueError,TypeError): errors.append("docker_"+docker_stage+"_invalid_output")


# Apply address-space cap only after Docker CLI children have exited. Go CLI
# can reserve virtual address space far above its physical memory footprint.
try: resource.setrlimit(resource.RLIMIT_AS,(384*1024*1024,384*1024*1024))
except (ValueError,OSError): errors.append("parser_memory_limit_unavailable")
# Fixed Coolify dynamic directory only. No model-controlled paths, no
# symlink following. JSON or safe YAML; unavailable parser => explicit gap.
root="/data/coolify/proxy/dynamic"
try:
    if os.path.realpath(root)!=root: raise OSError("symlink")
    entries=sorted(os.listdir(root))
    candidates=[n for n in entries if n.endswith((".yml",".yaml",".json"))]
    for n in candidates:
        try:
            fd=os.open(os.path.join(root,n),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as f:
                st=os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size>131072: raise ValueError()
                raw=f.read(131073)
            if len(raw)>131072: raise ValueError()
            if n.endswith(".json"): data=json.loads(raw)
            else:
                try: import yaml
                except ImportError:
                    errors.append("yaml_parser_unavailable");continue
                # Do not expand aliases or anchors from configuration.
                if any(isinstance(t,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken)) for t in yaml.scan(raw)): raise ValueError()
                data=yaml.safe_load(raw)
            if not isinstance(data,dict): continue
            http=data.get("http",{})
            if not isinstance(http,dict): continue
            for name,r in (http.get("routers") or {}).items():
                item=router(name,r,"file")
                if item: routers.append(item)
            for name,s in (http.get("services") or {}).items():
                if not token(name) or not isinstance(s,dict): continue
                lb=s.get("loadBalancer")
                urls=lb.get("servers",[]) if isinstance(lb,dict) else []
                services.append({"name":name,"provider":"file","backends":[x for x in (endpoint(v.get("url")) for v in urls if isinstance(v,dict)) if x] if isinstance(urls,list) else []})
            for name,m in (http.get("middlewares") or {}).items():
                if token(name) and isinstance(m,dict):
                    middlewares.append({"name":name,"provider":"file","types":[k for k in m if token(k)]})
        except PermissionError: errors.append("dynamic_file_permission_denied")
        except Exception: errors.append("dynamic_file_unreadable_or_unsupported")
    file_ok=True
except PermissionError: errors.append("coolify_dynamic_directory_permission_denied")
except FileNotFoundError: errors.append("coolify_dynamic_directory_missing")
except OSError: errors.append("coolify_dynamic_directory_unavailable")

if domain is not None:
    routers=[r for r in routers if domain in r["hosts"]]
    svc=set();mid=set()
    for r in routers:
        if r["service"]: svc.add(r["service"].split("@")[0])
        mid.update(x.split("@")[0] for x in r["middlewares"])
    # Without explicit service, keep services belonging to router container.
    cids={r.get("container_id") for r in routers if r.get("container_id")}
    services=[s for s in services if s["name"] in svc or s.get("container_id") in cids]
    middlewares=[m for m in middlewares if m["name"] in mid]
# One-pass production projection; the legacy diagnostic fixture page mode
# remains for compatibility tests. Only allowlisted projection fields are hashed.
def compact(value):
    return json.dumps(value,ensure_ascii=True,separators=(",",":"),sort_keys=True)
totals={"routers":len(routers),"services":len(services),"middlewares":len(middlewares)}
if inventory_only:
    routers=[{k:r.get(k) for k in ("name","provider","hosts","container_id","service")} for r in routers]
    services=[];middlewares=[]
keys=("routers","services","middlewares")
rows=[(key,row) for key,items in zip(keys,(routers,services,middlewares)) for row in sorted(items,key=compact)]
base={"status":"ok" if docker_ok and file_ok and not errors else ("partial" if docker_ok or file_ok else "unknown"),
 "health":"unknown","docker_provider_read":docker_ok,"docker_stage":docker_stage,"docker_exit_code":docker_exit_code,
 "coolify_file_directory_read":file_ok,"warnings":sorted(set(errors)),"limited":False,"projection_totals":totals,
 "note":"Declared configuration only; not proof of Traefik runtime selection. HostRegexp, TCP and other providers not resolved."}
digest=hashlib.sha256(compact([base,rows]).encode()).hexdigest()
if stream:
    def emit(kind,index,value): print("PROXY_ROW:"+compact([kind,index,value]))
    emit("meta",0,{**base,"projection_digest":digest,"projection_count":len(rows)})
    for i,(kind,row) in enumerate(rows): emit(kind,i,row)
    emit("end",0,[len(rows),digest])
    sys.exit(0)
page={**base,**{key:[] for key in keys},"projection_page":{"offset":offset,"next_offset":None,"total":len(rows),"digest":digest}}
# Account for the exact encoded envelope and row separators; reserve space
# for cursor digits rather than relying on an arbitrary number of objects.
used=len(compact(page).encode())+32
pos=offset
while pos<len(rows):
    key,row=rows[pos]
    size=len(compact(row).encode())+bool(page[key])
    if used+size>48*1024: break
    page[key].append(row);used+=size;pos+=1
if pos<len(rows):
    if pos==offset:
        page["limited"]=True;page["status"]="partial"
        page["warnings"]=sorted(set(page["warnings"]+["proxy_projection_row_too_large"]))
    else: page["projection_page"]["next_offset"]=pos
print(compact(page))
'''

def remote(host, script, arg, *, elevate=False, timeout=35):
    checked_host(host)
    r=run(host,["python3","-I","-c",script,json.dumps(arg)],elevate=elevate,timeout=timeout)
    if status_of(r)!="ok":
        return {"status":status_of(r),"health":"unknown","exit_code":r["exit_code"]}
    try:
        data=json.loads(r["output"])
        if not isinstance(data,dict) or data.get("status") not in ("ok","partial","failed","unknown"):
            raise ValueError()
        return data
    except (ValueError,TypeError):
        return {"status":"unknown","health":"unknown","reason":"Invalid diagnostic output"}

def mount_diagnose(host,unit=None):
    if unit is not None and (not isinstance(unit,str) or not MOUNT_UNIT.fullmatch(unit) or unit.startswith("-")):
        raise ValueError("Use an exact systemd .mount unit")
    # Retry once when a failed mount has no readable journal, including empty output.
    cidrs,_=policy()
    arg=[unit,cidrs]
    r=remote(host,MOUNTS,arg,timeout=65)
    elevated=False
    if any(x.get("journal_permission_denied") or (x.get("health")=="unhealthy" and not x.get("journal_available")) for x in r.get("mounts",[])):
        elevated=True
        retry=remote(host,MOUNTS,arg,elevate=True,timeout=65)
        if retry.get("mounts") is not None:
            r=retry
        else:
            r={**r,"sudo_retry_failed":True,
               "journal_note":"The journal is not readable as the SSH user and the configured sudo retry failed (for example, sudo needs a password on this host). "
                              "For journal evidence the owner can add the SSH user to the systemd-journal group; nothing was changed."}
    for m in r.get("mounts") or []:
        nfs=m.get("nfs") if isinstance(m,dict) else None
        if isinstance(nfs,dict) and m.get("health")=="unhealthy" and nfs.get("status")=="ok" and (nfs.get("rpc") or {}).get("status")=="ok":
            m["assessment"]="likely_transient_failure"
            m["next_step"]=("The NFS server answers TCP and RPC now, but the unit kept its failed state. Clearing it is a change: "
                            "prepare a remount (for example systemctl restart "+str(m.get("unit"))+") with sudo_exec or ssh_exec and let the owner approve the card. Nothing was changed.")
    return {"host":host,"collection_status":r["status"],"elevated_retry":elevated,**r}

PROJECTION_KEYS=("routers","services","middlewares")
PROJECTION_MAX_BYTES=2_000_000  # existing infrastructure snapshot budget


def assemble_proxy_pages(first,fetch,inventory_only=False):
    """Never combine changing projections or silently discard a page."""
    if "projection_page" not in first:
        return first if "routers" not in first else {**first,"status":"partial","limited":True,"projection_complete":False}
    result={**first,**{k:[] for k in PROJECTION_KEYS}}
    manifest=first["projection_page"]
    totals=first.get("projection_totals")
    def valid_totals(value):
        return (isinstance(value,dict) and set(value)==set(PROJECTION_KEYS) and
                all(type(n) is int and n>=0 for n in value.values()))
    def incomplete():
        result.update(status="partial",limited=True,projection_complete=False)
        result["warnings"]=sorted(set(result.get("warnings",[])+["proxy_projection_incomplete"]))
    page=first;offset=0;used=0
    while True:
        p=page.get("projection_page")
        if (not isinstance(p,dict) or not isinstance(manifest,dict) or not valid_totals(totals)
                or not isinstance(manifest.get("digest"),str) or not re.fullmatch(r"[a-f0-9]{64}",manifest["digest"])
                or type(manifest.get("total")) is not int or manifest["total"]!=(totals["routers"] if inventory_only else sum(totals.values()))
                or p.get("digest")!=manifest["digest"] or p.get("total")!=manifest["total"]
                or p.get("offset")!=offset or page.get("projection_totals")!=totals
                or page.get("limited") is not False or page.get("status")!=first.get("status")
                or any(not isinstance(page.get(k),list) or any(not isinstance(x,dict) for x in page[k]) for k in PROJECTION_KEYS)):
            incomplete();break
        count=sum(len(page[k]) for k in PROJECTION_KEYS)
        end=offset+count;next_offset=p.get("next_offset")
        if (end>manifest["total"] or (next_offset is None and end!=manifest["total"])
                or (next_offset is not None and (type(next_offset) is not int or next_offset!=end or end<=offset or end>=manifest["total"]))
                or any(len(result[k])+len(page[k])>(0 if inventory_only and k!="routers" else totals[k]) for k in PROJECTION_KEYS)):
            incomplete();break
        used+=len(json.dumps({k:page[k] for k in PROJECTION_KEYS},ensure_ascii=True,separators=(",",":")).encode())
        if used>PROJECTION_MAX_BYTES:
            incomplete();break
        for k in PROJECTION_KEYS: result[k].extend(page[k])
        if next_offset is None:
            result["projection_complete"]=True;break
        offset=next_offset;page=fetch(offset)
    result.pop("projection_page",None)
    result["projection_returned"]={k:len(result[k]) for k in PROJECTION_KEYS}
    return result


def proxy_frame(line):
    if not line.startswith("PROXY_ROW:"): raise ValueError("Invalid proxy frame")
    value=json.loads(line[10:])
    if not isinstance(value,list) or len(value)!=3 or type(value[1]) is not int:
        raise ValueError("Invalid proxy frame")
    return value


def assemble_proxy_records(records, inventory_only):
    """Verify one observation, including the exact projected rows and metadata."""
    import hashlib
    if records==[["error",0,{"status":"failed","reason":"docker_socket_permission"}]]:
        return records[0][2]
    if not isinstance(records,list) or len(records)<2:
        raise ValueError("Missing proxy projection")
    kind,index,meta=records[0]
    if kind!="meta" or index!=0 or not isinstance(meta,dict): raise ValueError("Invalid proxy metadata")
    base=dict(meta)
    digest=base.pop("projection_digest",None);count=base.pop("projection_count",None)
    totals=base.get("projection_totals")
    if (type(count) is not int or count<0 or len(records)!=count+2
            or not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest)
            or records[-1]!=["end",0,[count,digest]]
            or base.get("status") not in ("ok","partial","unknown")
            or base.get("limited") is not False or not isinstance(totals,dict)
            or set(totals)!=set(PROJECTION_KEYS) or any(type(n) is not int or n<0 for n in totals.values())):
        raise ValueError("Invalid proxy manifest")
    rows=[];items={k:[] for k in PROJECTION_KEYS}
    for i,(kind,index,row) in enumerate(records[1:-1]):
        if kind not in items or index!=i or not isinstance(row,dict):
            raise ValueError("Invalid proxy sequence")
        rows.append([kind,row]);items[kind].append(row)
    expected={k:0 if inventory_only and k!="routers" else totals[k] for k in PROJECTION_KEYS}
    actual={k:len(items[k]) for k in PROJECTION_KEYS}
    encoded=json.dumps([base,rows],ensure_ascii=True,separators=(",",":"),sort_keys=True).encode()
    if actual!=expected or hashlib.sha256(encoded).hexdigest()!=digest:
        raise ValueError("Proxy record counts or digest mismatch")
    return {**base,**items,"projection_complete":True,"projection_returned":actual}


def proxy_stream(host,domain,inventory_only,*,elevate=False):
    checked_host(host)
    arg={"domain":domain,"inventory_only":inventory_only,"stream":True}
    r=run(host,["python3","-I","-c",TRAEFIK,json.dumps(arg)],elevate=elevate,timeout=45,
          projection=ProjectedLines(proxy_frame,2*1024*1024))
    if r.get("exit_code")!=0 or r.get("projection_complete") is not True:
        return {"status":"unknown","health":"unknown","reason":"proxy_projection_incomplete","projection_complete":False}
    try:
        return assemble_proxy_records(r.get("projection_records"),inventory_only)
    except (ValueError,TypeError,KeyError):
        return {"status":"unknown","health":"unknown","reason":"proxy_projection_incomplete","projection_complete":False}


def traefik_config(host,domain=None,*,inventory_only=False):
    from diagnostics import DNS
    if domain is not None:
        if not isinstance(domain,str) or not DNS.fullmatch(domain.lower()):
            raise ValueError("Use a literal DNS name")
        domain=domain.lower()
    # Existing elevation policy: only explicit permission denial retries.
    elevated=docker_needs_sudo(host)
    r=proxy_stream(host,domain,inventory_only,elevate=elevated)
    if not elevated and (r.get("reason")=="docker_socket_permission" or any(w in ("coolify_dynamic_directory_permission_denied","dynamic_file_permission_denied") for w in r.get("warnings",[]))):
        elevated=True
        retry=proxy_stream(host,domain,inventory_only,elevate=elevated)
        if retry.get("routers") is not None:
            r=retry
        else:
            # Keep the first observation, but never mix two privilege levels.
            return {"host":host,"collection_status":"partial","elevated":elevated,**r,"status":"partial","sudo_retry_failed":True,"limited":True,"projection_complete":False}
    return {"host":host,"collection_status":r["status"],"elevated":elevated,**r}
