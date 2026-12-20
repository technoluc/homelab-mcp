"""Opt-in Arcane contract-validated inventory. Fixed GETs, no arbitrary transport or secret output."""
import http.client
import performance_ops
import json
import os
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from inventory_secrets import read_secret
import homelab_config

# Owner-declared endpoints only (homelab_config arcane.endpoints). Administrator
# selects verified HTTPS ingress; plaintext manager port 3552 is intentionally excluded.
_ARCANE=homelab_config.CONFIG["arcane"]
ADDRESSES={e["address"] for e in _ARCANE["endpoints"]}
# An endpoint's own tls_name is always accepted for that address; otherwise the
# TLS name must sit under one of the declared suffixes.
PAIRED_TLS_NAMES={(e["address"],e["tls_name"]) for e in _ARCANE["endpoints"] if e["tls_name"]}
TLS_SUFFIXES=tuple(_ARCANE["tls_suffixes"])
_LABEL=r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
def tls_name_allowed(name):
    return isinstance(name,str) and any(re.fullmatch(r"(?:"+_LABEL+r"\.)+"+re.escape(suffix),name) for suffix in TLS_SUFFIXES)
KEY=re.compile(r"arc_[A-Za-z0-9_-]{16,160}\Z")
ID=re.compile(r"(?:0|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\Z")
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,127}\Z")
CID=re.compile(r"[a-f0-9]{64}\Z")
HOSTS=set(_ARCANE["agent_hosts"])
PATHS={"/api/agents","/api/agents/{id}/projects/references","/api/agents/{id}/containers"}
MAX_BODY=2_000_000
MAX_ROWS=256
PAGE_SIZE=100

def text_name(v):
    return v if isinstance(v,str) and NAME.fullmatch(v) else None

def identifier(v):
    return v if isinstance(v,str) and ID.fullmatch(v) else None

def config():
    enabled=os.getenv("ARCANE_INVENTORY_ENABLED","false")
    if enabled=="false": return None
    if enabled!="true": raise ValueError()
    address=os.getenv("ARCANE_INVENTORY_ADDRESS","")
    name=os.getenv("ARCANE_INVENTORY_TLS_NAME","")
    name_ok=tls_name_allowed(name) or (address,name) in PAIRED_TLS_NAMES
    if address not in ADDRESSES or not name_ok:
        raise ValueError()
    # Explicit, unique per-host agent IDs. Never follow addresses from the API (onboarded hosts: onboarded_agents).
    mapping={}
    for host in sorted(HOSTS):
        # Agent IDs are non-secret configuration; the legacy per-host variable
        # still works, but both sources must agree when both are set.
        raw=os.getenv("ARCANE_AGENT_"+host.upper().replace("-","_"),"")
        declared=_ARCANE["agent_ids"].get(host,"")
        if raw and declared and raw!=declared: raise ValueError()
        raw=declared or raw
        if raw:
            if not identifier(raw) or raw in mapping: raise ValueError()
            mapping[raw]=host
    key=read_secret(os.getenv("ARCANE_INVENTORY_SECRET_SOURCE","env"),"ARCANE_INVENTORY_API_KEY","arcane.key")
    if not KEY.fullmatch(key):
        raise ValueError()
    return {"address":address,"tls_name":name,"key":key,"mapping":mapping}

class FixedTLSConnection(http.client.HTTPSConnection):
    def __init__(self,c,context):
        super().__init__(c["tls_name"],port=443,timeout=5,context=context)
        self.address=c["address"]
    def connect(self):
        raw=socket.create_connection((self.address,443),timeout=self.timeout)
        try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:
            raw.close()
            raise

@performance_ops.measured('api','arcane_read')
def read(c,kind,agent=None):
    paths={"spec":"/api/openapi.json","agents":"/api/agents?start=0&limit=100"}
    if kind in ("projects","containers"):
        if not identifier(agent) or agent not in c["mapping"]: raise ValueError("unknown_configured_agent")
        path="/api/agents/"+agent+("/projects/references" if kind=="projects" else "/containers?start=0&limit=100")
    elif kind in paths and agent is None: path=paths[kind]
    else: raise ValueError("unsupported_read")
    conn=None
    try:
        ctx=ssl.create_default_context()
        if not ctx.check_hostname or ctx.verify_mode!=ssl.CERT_REQUIRED:
            return {"status":"failed","reason":"tls_policy_invalid"}
        conn=FixedTLSConnection(c,ctx)
        conn.connect()
        headers={"Accept":"application/json","Accept-Encoding":"identity","Connection":"close"}
        if kind!="spec": headers["X-Api-Key"]=c["key"]
        conn.request("GET",path,headers=headers)
        response=conn.getresponse()
        code=response.status
        if code!=200:
            return {"status":"failed","reason":"authentication_failed" if code==401 else
                    "permission_denied" if code==403 else "redirect_refused" if 300<=code<400 else "unexpected_http_status",
                    "http_status":code}
        if response.getheader("Content-Encoding","identity").lower()!="identity":
            return {"status":"partial","reason":"unsupported_content_encoding"}
        raw=response.read(MAX_BODY+1)
        if len(raw)>MAX_BODY: return {"status":"partial","reason":"response_size_limit"}
        value=json.loads(raw)
        if not isinstance(value,dict): return {"status":"unknown","reason":"invalid_response"}
        return {"status":"ok","value":value}
    except ssl.SSLCertVerificationError: return {"status":"failed","reason":"tls_verification_failed"}
    except ssl.SSLError: return {"status":"failed","reason":"tls_unavailable"}
    except (TimeoutError,socket.timeout): return {"status":"failed","reason":"connection_timeout"}
    except (OSError,http.client.HTTPException): return {"status":"failed","reason":"transport_unavailable"}
    except Exception: return {"status":"unknown","reason":"invalid_response"}
    finally:
        if conn is not None:
            try: conn.close()
            except Exception: pass

def spec_version(value):
    info=value.get("info")
    version=info.get("version") if isinstance(info,dict) else None
    if not isinstance(version,str) or not re.fullmatch(r"v?[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}",version): return None
    return version.removeprefix("v")

def spec_valid(value):
    info=value.get("info")
    paths=value.get("paths")
    if not isinstance(info,dict) or not isinstance(paths,dict):
        return False
    found=set()
    for p,methods in paths.items():
        if isinstance(p,str) and isinstance(methods,dict) and isinstance(methods.get("get"),dict):
            if p in PATHS: found.add(p)
            elif "/api"+p in PATHS: found.add("/api"+p)
    return found==PATHS

def project(kind,value,agent=None):
    rows=value.get("data")
    if value.get("success") is not True or not isinstance(rows,list):
        return {"status":"unknown","reason":"invalid_envelope"}
    if len(rows)>MAX_ROWS: return {"status":"partial","reason":"row_limit"}
    partial=bool(value.get("failedEnvironments"))
    if kind in ("agents","containers"):
        pagination=value.get("pagination")
        if not isinstance(pagination,dict): partial=True
        else:
            total=pagination.get("totalItems")
            partial=partial or pagination.get("hasNextPage") is not False or type(total) is not int or total!=len(rows)
    seen=set();items=[]
    for row in rows:
        if not isinstance(row,dict): partial=True;continue
        ident=row.get("id")
        if kind=="containers":
            if not isinstance(ident,str) or not CID.fullmatch(ident): partial=True;continue
        elif not identifier(ident): partial=True;continue
        if ident in seen: return {"status":"partial","reason":"duplicate_identity","items":[]}
        seen.add(ident)
        if kind!="agents" and row.get("environmentId") not in (None,"",agent):
            partial=True;continue
        if kind=="agents":
            host=row.get("agentHost")
            hostname=text_name(host.get("hostname")) if isinstance(host,dict) else None
            items.append({"id":ident,"name":text_name(row.get("name")),
                          "hostname":hostname,"connected":row.get("connected") if type(row.get("connected")) is bool else None,
                          "enabled":row.get("enabled") if type(row.get("enabled")) is bool else None})
        elif kind=="projects":
            name=text_name(row.get("name"))
            if name is None: partial=True;continue
            items.append({"id":ident,"name":name})
        else:
            names=row.get("names")
            name=text_name(names[0].lstrip("/")) if isinstance(names,list) and names and isinstance(names[0],str) else None
            labels=row.get("labels")
            compose=text_name(labels.get("com.docker.compose.project")) if isinstance(labels,dict) else None
            component=text_name(labels.get("com.docker.compose.service")) if isinstance(labels,dict) else None
            state=row.get("state")
            items.append({"id":ident,"name":name,"compose_project":compose,"compose_service":component,
                          "state":state if state in ("running","exited","paused","created","dead","restarting") else "unknown"})
    return {"status":"partial" if partial else "ok","items":items,
            "reason":"incomplete_or_invalid_rows" if partial else None}

def read_projected(c,kind,agent=None):
    response=read(c,kind,agent)
    if response["status"]!="ok": return response
    return project(kind,response["value"],agent)

def onboarded_agents(c,items):
    """agent ID -> verified onboarded alias, proven by a shared Docker container ID (256-bit, unique per daemon):
    the agent's containers (fixed Arcane read) and the host's own `docker ps` (its account's real Docker rights).
    Host parity (v0.16 §5f): no configuration and no card; an agent without containers, or any ambiguity, maps nothing."""
    import core
    import onboarding
    if not onboarding.enabled(): return {}
    taken=set(c["mapping"].values())
    aliases=[r["alias"] for r in onboarding.registered()
             if r["state"]=="verified" and r["alias"] not in taken and core.onboarded_entry(r["alias"]) is not None][:8]
    candidates=[a["id"] for a in items if a["id"] not in c["mapping"]][:4]
    if not aliases or not candidates: return {}
    ours={}
    for host in aliases:
        try:
            if core.docker_absent(host): continue
            r=core.run(host,["docker","ps","-aq","--no-trunc"],timeout=30)
        except Exception: continue  # one unreachable host never hides another's proof
        if r["exit_code"] or r.get("truncated"): continue
        ids={x for x in r["output"].split() if CID.fullmatch(x)}
        if ids: ours[host]=ids
    if not ours: return {}
    probe={**c,"mapping":{**c["mapping"],**{a:None for a in candidates}}}
    theirs={a:{i["id"] for i in read_projected(probe,"containers",a).get("items",[])} for a in candidates}
    pairs=[(a,h) for a in theirs for h in ours if theirs[a]&ours[h]]
    agents=[a for a,_ in pairs]; hosts=[h for _,h in pairs]
    return {a:h for a,h in pairs if agents.count(a)==1 and hosts.count(h)==1}

def one_agent(c,agent):
    aid=agent["id"]
    host=c["mapping"].get(aid)
    if host is None: return {**agent,"host_candidate":None,"inventory_status":"not_selected"}
    # A local agent may have no hostname. Configuration alone is not identity proof.
    identity="hostname_match_candidate" if agent["hostname"]==host else "configured_candidate_only"
    if aid in c.get("proven",()): identity="container_id_match"  # onboarded alias need not equal the hostname
    elif agent["hostname"] and agent["hostname"]!=host:
        return {**agent,"host_candidate":host,"host_identity":"hostname_conflict","inventory_status":"partial"}
    projects=read_projected(c,"projects",aid)
    containers=read_projected(c,"containers",aid)
    # Match project names within this agent only; never claim management from a label.
    by_name={}
    for p in projects.get("items",[]): by_name.setdefault(p["name"],[]).append(p["id"])
    for item in containers.get("items",[]):
        match=by_name.get(item["compose_project"],[])
        item["project_candidate"]=match[0] if len(match)==1 else None
    return {**agent,"host_candidate":host,"host_identity":identity,
            "inventory_status":"ok" if projects["status"]==containers["status"]=="ok" else "partial",
            "projects":projects,"containers":containers}

def collect():
    started=int(time.time())
    try: c=config()
    except Exception: return {"status":"failed","reason":"invalid_admin_configuration"}
    if c is None: return {"status":"not_configured"}
    # Version is diagnostic only; require fixed GET routes before sending credentials.
    spec=read(c,"spec")
    if spec["status"]!="ok": return spec
    version=spec_version(spec["value"])
    if not spec_valid(spec["value"]): return {"status":"partial","reason":"unsupported_api_contract","observed_version":version}
    agents=read_projected(c,"agents")
    if agents["status"] not in ("ok","partial"): return agents
    items=agents.get("items",[])
    try: proven=onboarded_agents(c,items)
    except Exception: proven={}  # no evidence, no mapping; configured agents are unaffected
    configured=c["mapping"]
    c={**c,"mapping":{**configured,**proven},"proven":set(proven)}
    # Max 4 configured agent IDs (plus at most 4 proven onboarded), no fanout to unknown API-provided addresses.
    with ThreadPoolExecutor(max_workers=2) as pool:
        result=list(pool.map(lambda a:one_agent(c,a),items))
    missing=sorted(set(configured)-{a["id"] for a in items})
    complete=agents["status"]=="ok" and not missing and all(a["inventory_status"] in ("ok","not_selected") for a in result)
    return {"status":"ok" if complete else "partial","started_at":started,"completed_at":int(time.time()),
            "version":version,"agents":result,"configured_agents_not_observed":missing,
            "coverage":"token_visible_selected_agents_single_page",
            "note":"Agent and project correlations are candidates; archived project references have no runtime state. No ownership or update authority."}
