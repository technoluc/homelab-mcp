"""Fixed read-only topology discovery; historical identity is never execution authority."""
import json
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor

import core
import diagnostics

# Owner-declared inventory (homelab_config). A reachable IP is not verified node identity.
HISTORICAL_DATE="owner_config"
NODES=core.PVE_NODES
GUESTS=tuple((g["host"],g["node"],g["kind"],g["vmid"]) for g in core.CONFIG["proxmox"]["guests"])
ORIGINS=tuple(core.CONFIG["topology"]["origins"])
MANAGER=core.CONFIG["arcane"]["manager_host"]
ARCANE_ENDPOINTS=frozenset((e["address"],443) for e in core.CONFIG["arcane"]["endpoints"])
STATES={"ok","partial","failed","unknown"}
VIRT={"kvm","qemu","lxc","lxc-libvirt","openvz","systemd-nspawn",
      "docker","podman","oracle","vmware","microsoft","xen","bhyve","none"}
# Explicitly safe unauthenticated documentation, never a server-supplied URL,
# arbitrary API path, OpenAPI execution, credentials, or raw response content.
API_PATHS=("/api/agents","/api/agents/{id}/projects","/api/agents/{id}/projects/references","/api/agents/{id}/containers",
           "/api/environments","/api/environments/{id}/projects","/api/environments/{id}/containers")
SPEC_PROBE=r'''
import http.client,json,re
allowed=("/api/agents","/api/agents/{id}/projects","/api/agents/{id}/projects/references","/api/agents/{id}/containers",
         "/api/environments","/api/environments/{id}/projects","/api/environments/{id}/containers")
out={"status":"unknown","reason":"spec_unavailable"}
conn=http.client.HTTPConnection("127.0.0.1",3552,timeout=4)
try:
    conn.request("GET","/api/openapi.json",headers={"Accept":"application/json","Accept-Encoding":"identity"})
    resp=conn.getresponse()
    if resp.status!=200:
        out={"status":"failed","http_status":resp.status,"reason":"spec_http_status"}
    else:
        raw=resp.read(2_000_001)
        if len(raw)>2_000_000:
            out={"status":"partial","reason":"spec_size_limit"}
        else:
            doc=json.loads(raw)
            paths=doc.get("paths")
            info=doc.get("info")
            if not isinstance(paths,dict) or not isinstance(info,dict):
                raise ValueError()
            version=info.get("version")
            if not isinstance(version,str) or not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]{1,40})?",version):
                version=None
            # OpenAPI versions use different parameter names for the same
            # documented route family. Normalize only one known path segment;
            # never return untrusted path text or construct an API request.
            found=set()
            for p,operations in paths.items():
                if not isinstance(p,str) or not isinstance(operations,dict) or not isinstance(operations.get("get"),dict):
                    continue
                normalized=re.sub(r"/\{(?:id|agentId|agent_id|environmentId|environment_id)\}/","/{id}/",p)
                # Huma v3.1.1 publishes /api in servers, not paths.
                # Resolve only known relative path literals, never a server URL.
                if normalized in allowed: found.add(normalized)
                elif '/api'+normalized in allowed: found.add('/api'+normalized)
            found=sorted(found)
            out={"status":"ok" if found else "partial","version":version,"get_paths":found,
                 "reason":None if found else "known_get_paths_not_found"}
except Exception:
    pass
finally:
    conn.close()
print(json.dumps(out,separators=(",",":")))
'''

def route_probe(host,address,port=8006):
    try:
        if not core.managed_host(host): return {"status":"unknown","reason":"origin_not_configured"}
        r=diagnostics.network_diagnose(host,address,port)
        status=r.get("status")
        if status not in STATES: status="unknown"
        route=r.get("route")
        output=route.get("output","") if isinstance(route,dict) and route.get("exit_code")==0 else ""
        match=re.search(r"(?:^|\s)dev ([A-Za-z0-9_.-]{1,32})(?:\s|$)",output) if isinstance(output,str) else None
        # Do not echo arbitrary routing output or interface names.
        interface=("tailscale0" if match and match[1]=="tailscale0" else
                   "other_interface" if match else None)
        ms=r.get("tcp_ms")
        return {"status":status,"route_interface":interface,
                "tcp_ms":ms if type(ms) is int and 0<=ms<=18000 else None}
    except Exception:
        return {"status":"unknown","reason":"route_probe_unavailable"}

def virtualization(host):
    try:
        if not core.managed_host(host): return {"status":"unknown","kind":None}
        r=core.run(host,["systemd-detect-virt"],timeout=8)
        kind=r.get("output","").strip()
        if not r.get("truncated") and ((r.get("exit_code")==0 and kind in VIRT-{"none"}) or
                                       (r.get("exit_code")==1 and kind=="none")):
            return {"status":"ok","kind":kind}
    except Exception:
        pass
    return {"status":"unknown","kind":None}

def arcane_spec():
    if MANAGER not in core.HOSTS: return {"status":"unknown","reason":"manager_not_configured"}
    try:
        r=core.run(MANAGER,["python3","-I","-c",SPEC_PROBE],timeout=12)
        if diagnostics.status_of(r)!="ok": return {"status":"unknown","reason":"spec_probe_unavailable"}
        value=json.loads(r["output"])
        status=value.get("status")
        if status not in STATES: raise ValueError()
        version=value.get("version")
        if version is not None and (not isinstance(version,str) or not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]{1,40})?",version)):
            raise ValueError()
        paths=value.get("get_paths",[])
        if not isinstance(paths,list) or len(paths)>len(API_PATHS) or any(not isinstance(p,str) or p not in API_PATHS for p in paths) or len(set(paths))!=len(paths):
            raise ValueError()
        if status=="ok" and not paths: raise ValueError()
        code=value.get("http_status")
        reason=value.get("reason")
        if reason not in ("spec_unavailable","spec_http_status","spec_size_limit","known_get_paths_not_found",None):
            reason="spec_probe_incomplete"
        return {"status":status,"version":version,"get_paths":paths,
                "http_status":code if type(code) is int and 100<=code<=599 else None,"reason":reason}
    except Exception:
        return {"status":"unknown","reason":"invalid_or_unavailable_spec_projection"}

def arcane_manager():
    try:
        if MANAGER not in core.HOSTS: return {"status":"unknown","reason":"manager_not_configured"}
        result=diagnostics.docker_inspect(MANAGER,"arcane")
        c=result.get("container") or {}
        image=c.get("image","")
        repo=image.split("@",1)[0].rsplit(":",1)[0] if isinstance(image,str) else ""
        if (result.get("status")!="ok" or c.get("name") not in ("arcane","/arcane") or
            repo not in ("ghcr.io/getarcaneapp/manager","ghcr.io/getarcaneapp/arcane")):
            return {"status":"unknown","reason":"manager_identity_unverified"}
        cid=c.get("id")
        if not isinstance(cid,str) or not re.fullmatch(r"[a-f0-9]{64}",cid):
            return {"status":"unknown","reason":"manager_identity_unverified"}
        ports=c.get("ports")
        bindings=ports.get("3552/tcp") if isinstance(ports,dict) else None
        loopback=bool(isinstance(bindings,list) and any(
            isinstance(b,dict) and b.get("HostPort")=="3552" and
            b.get("HostIp") in ("0.0.0.0","127.0.0.1") for b in bindings))
        return {"status":"ok","container_id":cid,"repository":repo,
                "loopback_port_observed":loopback,"running":c.get("running") is True,
                "health":c.get("health") if c.get("health") in ("healthy","unhealthy","starting") else None}
    except Exception:
        return {"status":"unknown","reason":"manager_inspect_unavailable"}

def direct_tcp(address,port):
    # Fixed already-known endpoints, actual MCP process network namespace.
    if (address,port) not in {(a,8006) for _,a,_ in NODES}|ARCANE_ENDPOINTS:
        raise ValueError('unsupported_fixed_endpoint')
    started=time.monotonic()
    try:
        with socket.create_connection((address,port),timeout=3):
            return {'status':'ok','tcp_ms':round((time.monotonic()-started)*1000)}
    except ConnectionRefusedError: return {'status':'failed','reason':'connection_refused'}
    except TimeoutError: return {'status':'failed','reason':'connection_timeout'}
    except OSError: return {'status':'failed','reason':'transport_unavailable'}

def discover():
    """No user-supplied targets, credentials, root, topology mutation or cache."""
    started=int(time.time())
    with ThreadPoolExecutor(max_workers=3) as pool:
        routes={(name,origin):pool.submit(route_probe,origin,address) for name,address,_ in NODES for origin in ORIGINS}
        direct={name:pool.submit(direct_tcp,address,8006) for name,address,_ in NODES}
        https={address:pool.submit(direct_tcp,address,443) for address,_ in sorted(ARCANE_ENDPOINTS)}
        virt={host:pool.submit(virtualization,host) for host,_,_,_ in GUESTS}
        manager=pool.submit(arcane_manager)
        # Probe only a verified running manager, not an arbitrary service on
        # the loopback port. No credentials or fallback path.
        m=manager.result()
        spec=pool.submit(arcane_spec) if m.get("running") is True and m.get("loopback_port_observed") is True else None
        nodes=[{"name":name,"address":address,"historical_cluster":cluster,
                "identity_status":"historical_candidate",
                "api_port":8006,"routes":{origin:routes[name,origin].result() for origin in ORIGINS},
                "direct_mcp_tcp":direct[name].result(),"authenticated_inventory":"not_configured"} for name,address,cluster in NODES]
        guests=[]
        for host,node,kind,vmid in GUESTS:
            v=virt[host].result()
            observed=v["kind"]
            observed_type=("qemu" if observed in ("kvm","qemu") else
                           "lxc" if observed in ("lxc","lxc-libvirt") else None)
            guests.append({"host":host,"historical_node":node,"historical_type":kind,
                           "historical_vmid":vmid,"placement_status":"historical_candidate_only",
                           "virtualization":v,
                           "type_consistency":"consistent" if observed_type==kind else "conflicting" if observed_type else "unknown"})
        api=spec.result() if spec else {"status":"unknown","reason":"manager_or_loopback_port_unverified"}
    return {"status":"partial","started_at":started,"completed_at":int(time.time()),
            "historical_inventory_date":HISTORICAL_DATE,"proxmox_nodes":nodes,"guests":guests,
            "arcane":{"host":MANAGER,"manager":m,"api_documentation":api,
                      "direct_mcp_https_tcp":{address:f.result() for address,f in https.items()},
                      "authenticated_inventory":"not_configured","service_management":"unverified"},
            "note":"Reachability and virtualization type do not establish Proxmox node identity or live placement. No credentials, TLS trust change, Arcane authorization or execution authority."}
