"""Fixed, audited diagnostics. No user-supplied shell, templates, headers or argv."""
import ipaddress
import json
import os
import re
import core
from core import HOSTS, run

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
DNS = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# Defaults come from the owner configuration; the environment may override them
# (both sources are validated again in policy()).
DEFAULT_CIDRS = ",".join(core.CONFIG["diagnostics"]["cidrs"])
DEFAULT_SUFFIXES = ",".join(core.CONFIG["diagnostics"]["dns_suffixes"])
PATHS = {"/", "/health", "/healthz", "/ready", "/readyz", "/status"}

def host_clock(host):
    """Fixed date read; skew includes SSH latency, so only differences above a few seconds matter."""
    import time
    from datetime import datetime, timezone
    checked_host(host)
    before = time.time(); r = run(host, ["date", "+%s %z %Z"]); after = time.time()
    try:
        epoch, offset, zone = str(r.get("output", "")).split()[:3]
        epoch = int(epoch)
        if not re.fullmatch(r"[+-]\d{4}", offset) or not re.fullmatch(r"[A-Za-z0-9+_-]{1,16}", zone):
            raise ValueError()
    except (ValueError, TypeError):
        return {"status": "unknown", "exit_code": r.get("exit_code")}
    skew = round(epoch - (before + after) / 2)
    return {"status": "ok", "utc": datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "utc_offset": offset, "zone": zone, "skew_seconds": skew,
            "skew_suspect": abs(skew) > max(5, round(after - before) + 2)}

def checked_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError("Use an exact Docker name or ID")
    return value

def checked_host(host):
    """Configured or verified onboarded managed host (v0.16 host parity)."""
    import core
    if not core.managed_host(host):
        raise ValueError("Unknown managed host")
    return host

def checked_system_host(host):
    """Managed hosts, Proxmox nodes (root SSH) and verified onboarded hosts: for host-level, non-Docker reads."""
    import core
    if host not in HOSTS and host not in core.PVE_HOSTS and core.onboarded_entry(host) is None:
        raise ValueError("Unknown configured host")
    return host

def docker_read(host, args, elevate=False, *, projection_factory=None):
    """Internal only: callers construct fixed Docker read-only argv."""
    checked_host(host)
    actual = bool(elevate or core.docker_needs_sudo(host))
    def attempt(elevated):
        kwargs={"projection":projection_factory()} if projection_factory else {}
        return run(host,args,elevate=elevated,timeout=20,**kwargs)
    r = attempt(actual)
    msg = r["output"].lower()
    # Retry only an explicit Docker socket permission error; never a generic
    # failure, missing object, daemon outage or timeout.
    if (not actual and r["exit_code"] not in (0, 124, 255)
            and "permission denied" in msg
            and ("docker.sock" in msg or "docker daemon socket" in msg)):
        actual = True
        r = attempt(True)
    return {**r, "elevated": actual}

def docker_projected(host,args,decode,max_record_bytes):
    """Fixed read-only projection; preview truncation is not record loss."""
    from core import ProjectedLines
    r=docker_read(host,args,projection_factory=lambda:ProjectedLines(decode,max_record_bytes))
    if r.get("exit_code")!=0 or r.get("projection_complete") is not True or not isinstance(r.get("projection_records"),list):
        return {"status":"unknown","elevated":r.get("elevated",False)}
    return {"status":"ok","elevated":r["elevated"],"items":r["projection_records"]}


def docker_projected_rows(host,args,fields):
    def decode(line):
        row=json.loads(line)
        if not isinstance(row,list) or len(row)!=len(fields): raise ValueError("Invalid projected row")
        return dict(zip(fields,row))
    # Per-record guard; total count/bytes are not tied to preview size.
    return docker_projected(host,args,decode,2*1024*1024)


def status_of(r):
    if r.get("truncated") or r.get("exit_code") in (124, 255):
        return "unknown"
    return "ok" if r.get("exit_code") == 0 else "failed"

# Fixed classification of Docker CLI failures; the raw message is never returned.
FAILURES = (("no such container","not_found"),("no such object","not_found"),("no such network","not_found"),
            ("cannot connect to the docker daemon","docker_unavailable"),("permission denied","permission_denied"))

def failure_reason(r):
    msg = str(r.get("output") or "").lower()
    return next((reason for needle, reason in FAILURES if needle in msg), None)

def rows(r, fields):
    if status_of(r) != "ok":
        out = {"status": status_of(r), "exit_code": r["exit_code"], "elevated": r["elevated"]}
        reason = failure_reason(r) if status_of(r) == "failed" else None
        return {**out, "reason": reason} if reason else out
    try:
        values = [json.loads(line) for line in r["output"].splitlines() if line.strip()]
        if any(not isinstance(row, list) or len(row) != len(fields) for row in values):
            raise ValueError()
        return {"status": "ok", "elevated": r["elevated"],
                "items": [dict(zip(fields, v)) for v in values]}
    except (ValueError, TypeError):
        return {"status": "unknown", "reason": "Invalid or redacted Docker output",
                "elevated": r["elevated"]}

# Only explicit fields are emitted by Docker. No Env, labels, log entries,
# mount source paths, commands, arguments, driver options or raw inspect JSON.
CONTAINER = '[{{json .Id}},{{json .Name}},{{json .Config.Image}},{{json .Image}},{{json .State.Status}},{{json .State.Running}},{{json .RestartCount}},{{json .State.ExitCode}},{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}},{{json .State.OOMKilled}},{{json .State.StartedAt}},{{json .NetworkSettings.Ports}}]'
CF = ("id","name","image","image_id","state","running","restart_count","exit_code","health","oom_killed","started_at","ports")
NETWORKS = '{{range $name, $n := .NetworkSettings.Networks}}[{{json $name}},{{json $n.IPAddress}},{{json (index $n "GlobalIPv6Address")}},{{json (index $n "Gateway")}},{{json (index $n "Aliases")}}]{{println}}{{end}}'
NF = ("network","ipv4","ipv6","gateway","aliases")
NET = '[{{json .Id}},{{json .Name}},{{json .Driver}},{{json .Scope}},{{json .Internal}},{{json .EnableIPv6}}]'
NETF = ("id","name","driver","scope","internal","ipv6_enabled")
SUBNETS = '{{range .IPAM.Config}}[{{json .Subnet}},{{json (index . "Gateway")}}]{{println}}{{end}}'
MEMBERS = '{{range $id, $c := .Containers}}[{{json $id}},{{json $c.Name}},{{json $c.IPv4Address}},{{json (index $c "IPv6Address")}}]{{println}}{{end}}'

def aggregate(parts):
    states = [v["status"] for v in parts.values()]
    if all(s == "ok" for s in states):
        return "ok"
    if any(s in ("ok", "partial") for s in states):
        return "partial"
    return "unknown" if "unknown" in states else "failed"

def outcome(result, health):
    return {**result, "collection_status":result["status"], "health":health}

def http_health(result):
    code=result.get("http_status")
    if result.get("status")=="failed":
        return "unhealthy"
    if not isinstance(code,int):
        return "unknown"
    if 200<=code<300: return "healthy"
    if code in (401,403): return "auth_required"
    if 300<=code<400: return "redirect"
    if 500<=code<600: return "unhealthy"
    if code in (404,405): return "inconclusive"
    return "degraded" if 400<=code<500 else "unknown"

def container_health(item):
    if not item: return "unknown"
    if not item.get("running") or item.get("health")=="unhealthy" or item.get("oom_killed"):
        return "unhealthy"
    if item.get("health")=="healthy": return "healthy"
    if item.get("health")=="starting": return "degraded"
    return "unknown"

def combined_health(values):
    if "unhealthy" in values: return "unhealthy"
    if "degraded" in values: return "degraded"
    if "unknown" in values or "inconclusive" in values: return "unknown"
    if "auth_required" in values: return "auth_required"
    if "redirect" in values: return "redirect"
    return "healthy" if values and all(v=="healthy" for v in values) else "unknown"

def similar_containers(host, wanted):
    """Up to five container names on the host resembling the requested one; a hint, never a selection."""
    import difflib
    r = docker_read(host, ["docker", "ps", "-a", "--format", "{{.Names}}"])
    if status_of(r) != "ok":
        return None
    names = [n for n in (line.strip() for line in str(r.get("output", "")).splitlines()[:500]) if NAME.fullmatch(n)]
    q = wanted.casefold()
    hits = [n for n in names if q in n.casefold() or n.casefold() in q]
    hits += [n for n in difflib.get_close_matches(q, names, n=5, cutoff=0.5) if n not in hits]
    return sorted(hits, key=lambda n: (not n.casefold().startswith(q), n))[:5]

def docker_inspect(host, container):
    c = checked_name(container)
    identity = rows(docker_read(host, ["docker","container","inspect","--format",CONTAINER,"--",c]), CF)
    if identity["status"] != "ok" or len(identity["items"]) != 1:
        result = {"status": identity["status"] if identity["status"] != "ok" else "unknown", "host":host, "identity":identity}
        if identity.get("reason") == "not_found":
            result["hint"] = "No container with this exact name or id on this host; list names with docker_containers or infra_find_service."
            close = similar_containers(host, c)
            if close is not None: result["similar_containers"] = close
        return result
    item = identity["items"][0]
    if c not in (item["id"], item["name"].lstrip("/")):
        return {"status":"failed","reason":"Use exact full ID or name","host":host}
    # Follow the immutable full ID, not a mutable name.
    if not re.fullmatch(r"[a-f0-9]{64}", item["id"]):
        return {"status":"unknown","reason":"Unexpected container ID","host":host}
    networks = rows(docker_read(host, ["docker","container","inspect","--format",NETWORKS,"--",item["id"]]), NF)
    return {"status":aggregate({"identity":identity,"networks":networks}),"host":host,
            "container":item,"networks":networks,"elevated":identity["elevated"] or networks["elevated"]}

def docker_network_inspect(host, network):
    n = checked_name(network)
    identity = rows(docker_read(host, ["docker","network","inspect","--format",NET,"--",n]), NETF)
    if identity["status"] != "ok" or len(identity["items"]) != 1:
        return {"status":identity["status"] if identity["status"] != "ok" else "unknown","host":host,"identity":identity}
    item = identity["items"][0]
    if n not in (item["id"], item["name"]) or not re.fullmatch(r"[a-f0-9]{64}", item["id"]):
        return {"status":"failed","reason":"Use exact full ID or name","host":host}
    subnets = rows(docker_read(host, ["docker","network","inspect","--format",SUBNETS,"--",item["id"]]), ("subnet","gateway"))
    members = rows(docker_read(host, ["docker","network","inspect","--format",MEMBERS,"--",item["id"]]), ("id","name","ipv4","ipv6"))
    return {"status":aggregate({"identity":identity,"subnets":subnets,"members":members}),
            "host":host,"network":item,"subnets":subnets,"members":members}

EXEC = {"identity":["id"],"hostname":["hostname"],"interfaces":["ip","-brief","address"],"routes":["ip","route","show"]}
def docker_exec_diagnostic(host, container, check):
    if check not in EXEC:
        raise ValueError("Unsupported container diagnostic")
    c = checked_name(container)
    # Resolve exact identity before exec, even for a user-supplied name.
    info = docker_inspect(host, c)
    if info["status"] != "ok":
        return {"status":info["status"],"reason":"Container identity or network verification failed"}
    item = info["container"]
    if not item["running"]:
        return {"status":"failed","reason":"Container is not running"}
    # A short-lived unprivileged process, never shell/root/privileged/interactive.
    r = docker_read(host, ["docker","exec","--user","65534:65534","--",item["id"],*EXEC[check]])
    # Output is untrusted (the executable lives in the image).
    return {"status":status_of(r),"host":host,"check":check,"container_id":item["id"],
            "exit_code":r["exit_code"],"elevated":r["elevated"],"output":r["output"][:4000],
            "truncated":bool(r.get("truncated") or len(r["output"])>4000)}

def _env_list(name, default):
    """An environment value overrides the configuration file. Empty or blank counts as not set (a deployment
    platform passes empty variables through; 0.13.0-0.15.0 read that as an empty allowlist); 'none' means
    an explicitly empty list."""
    value = os.getenv(name, "").strip()
    if not value: value = default
    return [] if value.lower() == "none" else [s.strip() for s in value.split(",") if s.strip()]

def policy():
    cidrs = [str(ipaddress.ip_network(s,strict=True)) for s in _env_list("DIAGNOSTIC_CIDRS",DEFAULT_CIDRS)]
    suffixes = [s.lower().rstrip(".") for s in _env_list("DIAGNOSTIC_DNS_SUFFIXES",DEFAULT_SUFFIXES)]
    if len(cidrs)>32 or len(suffixes)>16 or any(not DNS.fullmatch(s) or "." not in s for s in suffixes):
        raise ValueError("Invalid administrator diagnostic target policy")
    return cidrs, suffixes

def host_target(target):
    """Map a managed host alias to its inventory DNS name (host-to-host checks).

    Reuses the existing SSH inventory; the mapped name still has to pass the
    administrator allowlist below, so no new reachability is granted.
    """
    dest = HOSTS.get(target)
    if isinstance(dest, str):
        name = dest.rsplit("@", 1)[-1].lower()
        if DNS.fullmatch(name):
            return name
        return target
    # Resource-based target: a verified onboarded host resolves to its current approved address at call
    # time. The address still has to pass the administrator allowlist below.
    entry = core.onboarded_entry(target)
    if entry is not None:
        return entry["address"]
    return target

def validate_target(target, port):
    if not isinstance(target,str) or len(target)>253 or not isinstance(port,int) or isinstance(port,bool) or not 1<=port<=65535:
        raise ValueError("Invalid target or TCP port")
    target=host_target(target.lower())
    cidrs,suffixes=policy()
    try:
        ip=ipaddress.ip_address(target)
    except ValueError:
        if not DNS.fullmatch(target) or not any(target==s or target.endswith("."+s) for s in suffixes):
            raise ValueError("DNS target outside administrator allowlist")
    else:
        if ip.version!=4 or not any(ip in ipaddress.ip_network(c) for c in cidrs):
            raise ValueError("IP target outside administrator allowlist")
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or str(ip)=="100.100.100.200":
            raise ValueError("Special-use target denied")
        target=str(ip)
    return target, cidrs, suffixes

# Runs on selected SSH host, not the gateway. Python argv only, no shell
# interpolation. IPv4 only in v0.9; resolve once and pin selected address.
# No proxy, redirects followed, headers from model, auth or body reads.
PROBE = r'''
import ipaddress,json,socket,ssl,sys,time,subprocess,http.client,urllib.parse
mode,target,port,path,scheme,cidrs = json.loads(sys.argv[1])
networks=[ipaddress.ip_network(c) for c in cidrs]
port=int(port)
out={"target":target,"port":port,"status":"unknown"}
def redirect(response):
    # Location host and a forward-auth path marker only; no path or query values leave the host.
    loc=response.getheader("Location") or ""
    out["redirect_present"]=bool(loc)
    if loc:
        try:
            u=urllib.parse.urlsplit(loc)
            out["redirect_host"]=(u.hostname or target)[:253]
            out["redirect_auth_path"]=u.path.startswith(("/outpost.goauthentik.io/","/oauth2/","/application/o/authorize"))
        except ValueError:
            pass
def allowed(addr):
    ip=ipaddress.ip_address(addr)
    if ip.version!=4 or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or addr=="100.100.100.200":
        return False
    return any(ip in n for n in networks) or (ip.is_global and not target.replace(".","").isdigit())
try:
    addresses=list(dict.fromkeys(x[4][0] for x in socket.getaddrinfo(target,port,socket.AF_INET,socket.SOCK_STREAM)))
    if not addresses or len(addresses)>16 or not all(allowed(a) for a in addresses):
        out.update(status="failed",reason="DNS returned disallowed or excessive addresses")
    else:
        addr=addresses[0]
        out.update(addresses=addresses,connected_address=addr)
        if mode=="network":
            try:
                r=subprocess.run(["ip","-4","route","get",addr],capture_output=True,text=True,timeout=3)
                out["route"]={"exit_code":r.returncode,"output":r.stdout[:1000]}
            except (OSError,subprocess.TimeoutExpired):
                out["route"]={"exit_code":1}
        start=time.monotonic()
        with socket.create_connection((addr,port),timeout=4) as raw:
            out["tcp_ms"]=round((time.monotonic()-start)*1000)
            if mode=="network":
                out["status"]="ok" if out["route"]["exit_code"]==0 else "partial"
            else:
                sock=raw
                if scheme=="https":
                    context=ssl.create_default_context()
                    with context.wrap_socket(raw,server_hostname=target) as tls:
                        cert=tls.getpeercert()
                        out.update(tls_version=tls.version(),expires=cert.get("notAfter"),
                                   days_remaining=round((ssl.cert_time_to_seconds(cert["notAfter"])-time.time())/86400,1))
                        if mode=="http":
                            host_header=target if port==443 else target+":"+str(port)
                            tls.sendall(("HEAD "+path+" HTTP/1.1\r\nHost: "+host_header+"\r\nConnection: close\r\n\r\n").encode("ascii"))
                            response=http.client.HTTPResponse(tls,method="HEAD")
                            response.begin()
                            out["http_status"]=response.status
                            redirect(response)
                            response.close()
                elif mode=="http":
                    host_header=target if port==80 else target+":"+str(port)
                    sock.sendall(("HEAD "+path+" HTTP/1.1\r\nHost: "+host_header+"\r\nConnection: close\r\n\r\n").encode("ascii"))
                    response=http.client.HTTPResponse(sock,method="HEAD")
                    response.begin()
                    out["http_status"]=response.status
                    redirect(response)
                    response.close()
                out["status"]="ok"
                out["elapsed_ms"]=round((time.monotonic()-start)*1000)
except ssl.SSLCertVerificationError:
    out.update(status="failed",reason="TLS certificate verification failed")
except (socket.gaierror,TimeoutError,OSError,http.client.HTTPException,ValueError) as e:
    out.update(status="failed",reason=type(e).__name__)
print(json.dumps(out))
'''

def probe(host, target, port, mode, scheme="http", path="/"):
    checked_host(host)
    target,cidrs,_=validate_target(target,port)
    if path not in PATHS or scheme not in ("http","https") or mode not in ("network","http","tls"):
        raise ValueError("Unsupported fixed probe")
    r=run(host,["python3","-I","-c",PROBE,json.dumps([mode,target,port,path,scheme,cidrs])],timeout=18)
    if status_of(r)!="ok":
        return {"host":host,"target":target,"status":status_of(r),"exit_code":r["exit_code"],
                "reason":"Remote Python probe unavailable or interrupted"}
    try:
        result=json.loads(r["output"])
        if result["status"] not in ("ok","partial","failed","unknown"):
            raise ValueError()
        if not (isinstance(result.get("redirect_host"),str) and DNS.fullmatch(result["redirect_host"].lower())):
            result.pop("redirect_host",None)
        if not isinstance(result.get("redirect_auth_path"),bool):
            result.pop("redirect_auth_path",None)
        return {"host":host,**result}
    except (ValueError,KeyError,TypeError):
        return {"host":host,"target":target,"status":"unknown","reason":"Invalid probe output"}

def network_diagnose(host,target,port):
    r=probe(host,target,port,"network")
    if isinstance(target,str) and (target.lower() in HOSTS or core.onboarded_entry(target.lower()) is not None): r={**r,"target_host":target.lower()}
    return outcome(r,"healthy" if r["status"]=="ok" else ("unhealthy" if r["status"]=="failed" else "unknown"))

def http_probe(host,target,port,scheme="https",path="/"):
    r=probe(host,target,port,"http",scheme,path)
    return outcome(r,http_health(r))

# The page the public address serves against the page this server's own proxy serves. Only equality leaves the host.
SAME_PAGE = r'''
import http.client,ipaddress,json,re,socket,ssl,sys
target=sys.argv[1]
def page(addr,context):
    with socket.create_connection((addr,443),timeout=5) as raw:
        with context.wrap_socket(raw,server_hostname=target) as tls:
            tls.sendall(("GET / HTTP/1.1\r\nHost: "+target+"\r\nConnection: close\r\n\r\n").encode("ascii"))
            response=http.client.HTTPResponse(tls);response.begin()
            body=response.read(262144)
    title=re.search(rb"<title[^>]*>(.*?)</title>",body,re.S|re.I)
    return response.status,response.getheader("Location"),body.strip(),title.group(1).strip() if title else b""
same=False
try:
    addr=socket.getaddrinfo(target,443,socket.AF_INET,socket.SOCK_STREAM)[0][4][0]
    if ipaddress.ip_address(addr).is_global:
        local=ssl.create_default_context();local.check_hostname=False;local.verify_mode=ssl.CERT_NONE  # loopback only
        a,b=page(addr,ssl.create_default_context()),page("127.0.0.1",local)
        same=a[:2]==b[:2] and any(x and x==y for x,y in zip(a[1:],b[1:]))
except (OSError,ValueError,http.client.HTTPException):
    pass
print(json.dumps(same))
'''

def same_page(host,target):
    """True when the public HTTPS address serves the same page (redirect, body or title) as this host's own proxy."""
    checked_host(host)
    target,_,_=validate_target(target,443)
    r=run(host,["python3","-I","-c",SAME_PAGE,target],timeout=30)
    return status_of(r)=="ok" and r["output"].strip()=="true"

def tls_check(host,target,port=443):
    r=probe(host,target,port,"tls","https")
    days=r.get("days_remaining")
    return outcome(r,"degraded" if r["status"]=="ok" and isinstance(days,(int,float)) and days<14 else ("healthy" if r["status"]=="ok" else ("unhealthy" if r["status"]=="failed" else "unknown")))

def proxy_diagnose(host, frontend, backend, backend_port, frontend_port=443, backend_scheme="http", path="/"):
    # Validate both before initiating any probes.
    validate_target(frontend,frontend_port)
    validate_target(backend,backend_port)
    if path not in PATHS or backend_scheme not in ("http","https"):
        raise ValueError("Unsupported fixed probe")
    parts={"frontend":http_probe(host,frontend,frontend_port,"https",path),
           "backend":http_probe(host,backend,backend_port,backend_scheme,path)}
    return outcome({"status":aggregate(parts),"host":host,"checks":parts,
            "note":"HEAD observations only; health describes observed endpoint response, not full application health."},combined_health([v["health"] for v in parts.values()]))

def service_diagnose(host,container,target=None,port=443,scheme="https"):
    if target is not None:
        validate_target(target,port)
        if scheme not in ("http","https"):
            raise ValueError("Unsupported scheme")
    parts={"container":docker_inspect(host,container)}
    if target is not None:
        parts["http"]=http_probe(host,target,port,scheme)
    healths=[container_health(parts["container"].get("container"))]
    if "http" in parts: healths.append(parts["http"]["health"])
    result={"status":aggregate(parts),"host":host,"checks":parts,
            "note":"Health describes observed container and endpoint signals, not full application functionality."}
    c=parts["container"]
    if c.get("identity",{}).get("reason"):
        result["container_reason"]=c["identity"]["reason"]
        if c.get("hint"): result["hint"]=c["hint"]
        if "similar_containers" in c: result["similar_containers"]=c["similar_containers"]
    return outcome(result,combined_health(healths))

HEALTH = r'''
import json,os,subprocess,time,re
out={}
def read(path):
    with open(path) as f: return f.read(131072)
def put(name,data,status="ok"):
    out[name]={"status":status,**data}
def fail(name):
    put(name,{},"unknown")
try:
    load=os.getloadavg()
    put("uptime",{"seconds":float(read("/proc/uptime").split()[0]),"load_1":load[0],"load_5":load[1],"load_15":load[2],"logical_cpus":os.cpu_count()})
except (OSError,ValueError,IndexError): fail("uptime")
try:
    def sample():
        a=[int(x) for x in read("/proc/stat").splitlines()[0].split()[1:9]]
        return sum(a),a[3]+a[4],a[4]
    a=sample();time.sleep(.25);b=sample();total=b[0]-a[0]
    if total<=0: raise ValueError()
    put("cpu",{"usage_pct":round(100*(total-(b[1]-a[1]))/total,2),"iowait_pct":round(100*(b[2]-a[2])/total,2),"sample_seconds":.25})
except (OSError,ValueError,IndexError): fail("cpu")
try:
    m={k.split(":")[0]:int(k.split()[1])*1024 for k in read("/proc/meminfo").splitlines() if len(k.split())>=3 and k.split()[2]=="kB"}
    total=m["MemTotal"];avail=m["MemAvailable"];swap=m["SwapTotal"]
    put("memory",{"total_bytes":total,"available_bytes":avail,"used_bytes":total-avail,"used_pct":round(100*(total-avail)/total,2),"swap_total_bytes":swap,"swap_used_bytes":swap-m["SwapFree"]})
except (OSError,KeyError,ValueError,ZeroDivisionError): fail("memory")
try:
    r=subprocess.run(["df","-B1","-P","-x","tmpfs","-x","devtmpfs"],capture_output=True,text=True,timeout=5,env={**os.environ,"LC_ALL":"C"})
    items=[];bad=0
    for line in r.stdout.splitlines()[1:]:
        a=line.split(None,5)
        try:
            if len(a)!=6: raise ValueError()
            items.append({"target":a[5],"total_bytes":int(a[1]),"used_bytes":int(a[2]),"available_bytes":int(a[3]),"used_pct":int(a[4].rstrip("%"))})
        except ValueError: bad+=1
    put("disk",{"mounts":items[:100],"limited":len(items)>100},"ok" if r.returncode==0 and not bad and len(items)<=100 else ("partial" if items else "failed"))
except (OSError,subprocess.TimeoutExpired): fail("disk")
try:
    r=subprocess.run(["systemctl","--failed","--no-legend","--no-pager","--plain"],capture_output=True,text=True,timeout=4)
    units=[line.split()[0] for line in r.stdout.splitlines() if line.split()]
    put("failed_units",{"count":len(units),"units":units[:100],"limited":len(units)>100},"ok" if r.returncode==0 and len(units)<=100 else "partial")
except (OSError,subprocess.TimeoutExpired): fail("failed_units")
pressure={}
for name in ("cpu","memory","io"):
    try:
        data={}
        for line in read("/proc/pressure/"+name).splitlines():
            key,*fields=line.split()
            data[key]={k:(int(v) if k=="total" else float(v)) for k,v in (f.split("=") for f in fields)}
        pressure[name]=data
    except (OSError,ValueError): pressure[name]=None
put("pressure",{"data":pressure},"ok" if all(v is not None for v in pressure.values()) else "partial")
zombies=[];count=0;unreadable=0
for pid in os.listdir("/proc"):
    if not pid.isdecimal(): continue
    try:
        rest=read("/proc/"+pid+"/stat").rsplit(")",1)[1].split()
        if rest[0]=="Z":
            count+=1
            if len(zombies)<30: zombies.append({"pid":int(pid),"ppid":int(rest[1])})
    except FileNotFoundError: continue
    except (OSError,IndexError,ValueError): unreadable+=1
put("zombies",{"count":count,"sample":zombies,"unreadable":unreadable},"partial" if unreadable else "ok")
# Uninterruptible (D-state) tasks seen in two samples 0.3 s apart; the kernel
# wait channel shows whether they wait on NFS/RPC. Only fixed labels leave the host.
def dstate():
    found={}
    for pid in os.listdir("/proc"):
        if not pid.isdecimal(): continue
        try:
            if read("/proc/"+pid+"/stat").rsplit(")",1)[1].split()[0]=="D": found[pid]=True
        except (OSError,IndexError): continue
    return found
def diskstats():
    rows={}
    try:
        for line in read("/proc/diskstats").splitlines():
            f=line.split()
            if len(f)<14 or re.match(r"(loop|ram|zram|sr|fd)",f[2]) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}",f[2]): continue
            rows[f[2]]=(int(f[5]),int(f[9]),int(f[12]),int(f[11]))
    except (OSError,ValueError): return None
    return rows
try:
    d1=diskstats(); t1=time.monotonic()
    first=dstate(); time.sleep(0.3); second=dstate()
    d2=diskstats(); elapsed=max(0.001,time.monotonic()-t1)
    if d1 is not None and d2 is not None:
        devices=[]
        for name,(r2,w2,busy2,inflight) in d2.items():
            if name not in d1: continue
            r1,w1,busy1,_=d1[name]
            devices.append({"device":name,"util_pct":round(min(100.0,(busy2-busy1)/(elapsed*1000)*100),1),
                            "read_kib_s":round((r2-r1)*0.5/elapsed),"write_kib_s":round((w2-w1)*0.5/elapsed),"in_flight":inflight})
        devices.sort(key=lambda x:-x["util_pct"])
        put("disk_io",{"devices":devices[:6],"sample_seconds":round(elapsed,2)})
    else: fail("disk_io")
    # cgroup v2 IO pressure per group (depth <= 3): who is stalling on IO.
    groups=[];seen=0
    root="/sys/fs/cgroup"
    for dirpath,dirnames,filenames in os.walk(root):
        depth=dirpath[len(root):].count("/")
        if depth>=3: dirnames[:]=[]
        seen+=1
        if seen>600: break
        if "io.pressure" not in filenames or dirpath==root: continue
        try:
            for line in read(dirpath+"/io.pressure").splitlines():
                if line.startswith("full "):
                    v=dict(x.split("=") for x in line.split()[1:])
                    rel=dirpath[len(root)+1:]
                    if re.fullmatch(r"[A-Za-z0-9_.@:/\\-]{1,200}",rel):
                        groups.append({"cgroup":rel,"full_avg10":float(v["avg10"]),"full_avg60":float(v["avg60"])})
        except (OSError,ValueError,KeyError): continue
    groups.sort(key=lambda g:-max(g["full_avg10"],g["full_avg60"]))
    # Inside an LXC or other container the cgroup tree and diskstats are a
    # view of the guest only: the host's IO (other guests, ZFS, NFS export)
    # is invisible, so empty results do not mean "no source".
    try: container=read("/run/systemd/container").strip()
    except OSError: container=""
    if not re.fullmatch(r"[a-z0-9_-]{1,32}",container): container=""
    put("io_cgroups",{"top":[g for g in groups if max(g["full_avg10"],g["full_avg60"])>=1][:5],"scanned":seen,"limited":seen>600,
                      "container":container or None,"container_scope_limited":bool(container)})
    stuck=[p for p in first if p in second]
    waits={}
    for pid in stuck[:200]:
        try: w=read("/proc/"+pid+"/wchan").strip()
        except OSError: w=""
        label=w if re.fullmatch(r"[A-Za-z0-9_.]{1,64}",w or "") else "unknown"
        waits[label]=waits.get(label,0)+1
    nfs=sum(n for w,n in waits.items() if re.search(r"nfs|rpc",w,re.I))
    put("blocked",{"count":len(stuck),"nfs_or_rpc_waits":nfs,"wait_channels":dict(sorted(waits.items(),key=lambda kv:-kv[1])[:8])})
except OSError: fail("blocked")
print(json.dumps(out))
'''
def guest_placement(host):
    """Proxmox guest/node for a managed host from the stored topology overlay; None when unknown.
    identity is confirmed (MAC match) or candidate (historical id/name)."""
    try:
        import infra_ops
        overlay=infra_ops.load().get("topology") or {}
    except Exception:
        return None
    nodes={n.get("id"):n for n in overlay.get("nodes",[]) if isinstance(n,dict)}
    found=None
    for e in overlay.get("edges",[]):
        if e.get("from")=="host:"+host and e.get("kind") in ("guest_identity_confirmed","guest_identity_candidate") and e.get("to") in nodes:
            g=nodes[e["to"]]
            view={**{k:g[k] for k in ("id","name","vmid","guest_type","node","cluster_slot") if g.get(k) is not None},
                  "identity":"confirmed" if e["kind"]=="guest_identity_confirmed" else "candidate"}
            if view["identity"]=="confirmed": return view
            found=found or view
    return found

def node_io_step(guest):
    """Name proxmox_node_io only when that cluster slot is configured; it is a newer tool, so say how to get it."""
    slot=guest.get("cluster_slot") or (guest.get("id","").split(":")[1] if guest.get("id","").count(":")>=2 else None)
    try:
        import proxmox_ops
        if slot not in proxmox_ops.SLOTS or proxmox_ops.config(slot) is None or not guest.get("node"): return None
    except Exception:
        return None
    return {"tool":"proxmox_node_io","arguments":{"cluster_slot":slot,"node":guest["node"]},
            "tool_note":"If your client does not list proxmox_node_io, reconnect the Homelab MCP connector (or start a new chat) to refresh its tool list."}

def system_health(host):
    checked_system_host(host)
    r=run(host,["python3","-I","-c",HEALTH],timeout=25)
    if status_of(r)!="ok":
        return {"host":host,"status":status_of(r),"exit_code":r["exit_code"]}
    try:
        checks=json.loads(r["output"])
        findings=[]
        if checks.get("failed_units",{}).get("count",0): findings.append("failed_systemd_units")
        if checks.get("zombies",{}).get("count",0): findings.append("zombie_processes")
        if checks.get("memory",{}).get("used_pct",0)>=90: findings.append("high_memory_usage")
        if any(m.get("used_pct",0)>=90 for m in checks.get("disk",{}).get("mounts",[])): findings.append("high_disk_usage")
        psi=checks.get("pressure",{}).get("data",{}) or {}
        cpu=psi.get("cpu") or {}
        if cpu.get("some",{}).get("avg10",0)>=10: findings.append("cpu_pressure")
        # "full" means every non-idle task stalled at once; sustained values indicate real starvation.
        for name in ("io","memory"):
            full=(psi.get(name) or {}).get("full") or {}
            if max(full.get("avg10",0),full.get("avg60",0))>=10: findings.append(name+"_pressure")
        # A 0.25 s sample; 20% of CPU time waiting on IO is a real signal next to PSI.
        if (checks.get("cpu",{}).get("iowait_pct") or 0)>=20: findings.append("high_iowait")
        units=checks.get("failed_units",{}).get("units") or []
        mounts=[u for u in units if isinstance(u,str) and u.endswith((".mount",".automount"))]
        blocked=checks.get("blocked",{})
        if (blocked.get("count") or 0)>=3: findings.append("blocked_processes")
        busy=[x for x in checks.get("disk_io",{}).get("devices") or [] if isinstance(x,dict) and (x.get("util_pct") or 0)>=90]
        if busy: findings.append("device_saturated")
        # PSI says tasks stall on IO, but no local device is busy and nothing is
        # stuck in D-state: the source is elsewhere (network FS, throttling, host).
        unexplained=("io_pressure" in findings and not busy and not (blocked.get("count") or 0)
                     and checks.get("disk_io",{}).get("status")=="ok" and checks.get("blocked",{}).get("status")=="ok")
        if unexplained: findings.append("io_pressure_unexplained")
        correlations=[]
        if mounts and ("io_pressure" in findings or "high_iowait" in findings):
            findings.append("failed_mount_with_io_stall")
            nfs_waits=blocked.get("nfs_or_rpc_waits") or 0
            correlations.append({"finding":"failed_mount_with_io_stall","units":mounts[:10],"busy_devices":[x.get("device") for x in busy][:4],
                                 "evidence":"observed" if nfs_waits else "suspected",
                                 "blocked_processes":blocked.get("count"),"nfs_or_rpc_waits":nfs_waits,
                                 "suggestion":("Tasks are blocked in NFS/RPC waits: a hung network mount is observed. " if nfs_waits else "Possibly a hung or unavailable (NFS/SMB) mount. ")
                                              +"Inspect read-only with mount_diagnose for these units."})
        status=aggregate(checks)
        # Per check: status is collection completeness, assessment the health
        # judgement, so a degraded host never shows only "ok" sub-checks.
        owner={"failed_systemd_units":"failed_units","zombie_processes":"zombies","high_memory_usage":"memory",
               "high_disk_usage":"disk","cpu_pressure":"pressure","io_pressure":"pressure","memory_pressure":"pressure",
               "high_iowait":"cpu","failed_mount_with_io_stall":"failed_units","blocked_processes":"blocked","device_saturated":"disk_io",
               "io_pressure_unexplained":"pressure"}
        flagged={owner[f] for f in findings}
        for name,check in checks.items():
            if isinstance(check,dict):
                check["assessment"]="degraded" if name in flagged else ("ok" if check.get("status")=="ok" else "unknown")
        if unexplained:
            io_groups=checks.get("io_cgroups",{})
            limited=bool(io_groups.get("container_scope_limited"))
            guest=guest_placement(host) if limited else None
            next_step=node_io_step(guest) if guest else None
            correlations.append({"finding":"io_pressure_unexplained","top_cgroups":(io_groups.get("top") or [])[:5],
                                 "container_scope_limited":limited,**({"proxmox_guest":guest} if guest else {}),**({"next_step":next_step} if next_step else {}),
                                 "suggestion":("This host is a "+str(io_groups.get("container"))+" container: its cgroups and disk counters show only the guest, so the stall source is likely on the Proxmox node"
                                               +(" "+guest["node"] if guest and guest.get("node") else "")+" (other guests, ZFS/storage, NFS). "
                                               +("Check that node read-only with the next_step tool. " if next_step else "")
                                               if limited else "")+"No local device is busy and no task is blocked in the sample. Check the top cgroups; for a VM/LXC the host may throttle or its storage may be saturated (inspect the Proxmox node). Network filesystems can also stall without D-state in a short sample."})
        return outcome({"host":host,"status":status,"checks":checks,"findings":findings,**({"correlations":correlations} if correlations else {}),
                        "note":"checks.*.status is collection completeness; checks.*.assessment is the health judgement."},
                       "degraded" if findings else ("healthy" if status=="ok" else "unknown"))
    except (ValueError,KeyError,TypeError):
        return {"host":host,"status":"unknown","reason":"Invalid system diagnostic output"}


def read_parallel(calls, max_workers=4):
    """Run independent read-only calls concurrently (bounded), keeping key order,
    values, first-error propagation and performance attribution of the sequential form.
    Only for reads: never for actions, where parallelism could duplicate effects.
    Inside an approved job (core.JOB is thread-local: audit links and output capture)
    the calls run sequentially, exactly as before."""
    import contextvars
    from concurrent.futures import ThreadPoolExecutor
    if getattr(core.JOB, "live_id", None) is not None or len(calls) < 2:
        return {k: fn() for k, fn in calls.items()}
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(calls)))) as pool:
        futures = {k: pool.submit(contextvars.copy_context().run, fn) for k, fn in calls.items()}
        return {k: f.result() for k, f in futures.items()}
