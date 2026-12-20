"""Separate read-only topology evidence overlay; not mutation or impact authority."""
import time
import proxmox_ops
import arcane_ops
import network_discovery
import diagnostics

MAX_NODES=2048
MAX_EDGES=4096

def discovery_state(guest,configured,onboarded):
    """A1 discovery: which management path covers a guest. Grants nothing; identity is verified elsewhere."""
    if guest["template"]: return "template"
    # A registration names exactly this guest; snapshot hosts include verified onboarded hosts (v0.16 parity).
    if onboarded.get((guest["_slot"],guest["vmid"])): return "onboarded"
    if guest.get("host_candidate") in configured: return "configured"
    return "discovered"

def build(snapshot,pve,arcane,onboarded=None,network=None,onboarded_addresses=None):
    onboarded=onboarded or {}
    guest_macs={}
    nodes=[];edges=[];warnings=[]
    discovery={"configured":0,"onboarded":0,"discovered":0,"template":0}
    def node(id,kind,**fields):
        nodes.append({"id":id,"kind":kind,**fields})
    def edge(a,b,kind,confidence,source,host=None):
        edges.append({"from":a,"to":b,"kind":kind,"confidence":confidence,"source":source,"host":host})
    hosts={x["host"]:x for x in snapshot.get("hosts",[])}
    containers={}
    for c in snapshot.get("containers",[]):
        containers.setdefault(c["container_id"],[]).append(c)
    for cl in pve.get("clusters",[]):
        slot=cl["cluster_slot"];cluster=cl.get("cluster")
        if not cluster: continue
        cid="pve-cluster:"+slot
        node(cid,"pve_cluster",name=cluster["name"],quorate=cluster["quorate"],coverage=cl.get("coverage","token_visible_only"))
        for n in cluster["nodes"]:
            nid="pve-node:"+slot+":"+n["name"]
            node(nid,"pve_node",name=n["name"],online=n["online"],cluster_slot=slot)
            edge(nid,cid,"cluster_membership","api_reported","pve.cluster/status")
        for g in cl.get("guests",[]):
            gid=g["id"]
            host=g.get("host_candidate")
            managed=discovery_state({**g,"_slot":slot},hosts,onboarded)
            discovery[managed]+=1
            extra={"onboarded_alias":onboarded[(slot,g["vmid"])][0],"onboarded_state":onboarded[(slot,g["vmid"])][1]} if managed=="onboarded" else {}
            node(gid,"pve_guest",name=g["name"],vmid=g["vmid"],guest_type=g["type"],state=g["state"],
                 host=host,template=g["template"],cluster_slot=slot,node=g["node"],management=managed,**extra)
            edge(gid,"pve-node:"+slot+":"+g["node"],"guest_placement","api_reported","pve.cluster/resources")
            if not g["template"]:
                for mac in g.get("macs") or []:
                    # A MAC on two guests identifies neither of them.
                    guest_macs[mac]=None if mac in guest_macs else (gid,g["name"],managed)
            # A MAC from the guest's Proxmox config seen on exactly one managed
            # host's interfaces confirms the identity; otherwise stay candidate.
            mac_hosts=sorted(h for h,x in hosts.items() if set(g.get("macs") or [])&set(x.get("macs") or []))
            if len(mac_hosts)==1 and not g["template"]:
                edge("host:"+mac_hosts[0],gid,"guest_identity_confirmed","mac_match","pve guest config hwaddr equals a host interface MAC",mac_hosts[0])
                if host and host!=mac_hosts[0]:
                    warnings.append({"kind":"guest_identity_conflict","id":gid,"candidate_host":host,"mac_host":mac_hosts[0]})
            elif host in hosts and not g["template"]:
                edge("host:"+host,gid,"guest_identity_candidate","candidate","historical cluster/id/type/name; not SSH identity",host)
                if g.get("macs") is not None and hosts[host].get("macs"):
                    warnings.append({"kind":"guest_identity_mac_mismatch","id":gid,"host":host})
            if len(mac_hosts)>1: warnings.append({"kind":"guest_mac_ambiguous","id":gid,"hosts":mac_hosts[:5]})
    for a in arcane.get("agents",[]):
        aid="arcane-agent:"+a["id"]
        host=a.get("host_candidate")
        node(aid,"arcane_agent",name=a["name"],host=host,hostname=a["hostname"],connected=a["connected"])
        if host not in hosts or a.get("host_identity")=="hostname_conflict":
            if host: warnings.append({"kind":"arcane_host_unverified","host":host,"id":aid})
            continue
        # No assertion of management ownership from labels, configuration or hostname alone.
        matched=0;conflicting=0;missing=0
        projects={p["id"]:p for p in a.get("projects",{}).get("items",[])}
        for p in projects.values():
            pid="arcane-project:"+a["id"]+":"+p["id"]
            node(pid,"arcane_project_reference",name=p["name"],host=host)
            edge(pid,aid,"project_reference","api_reported","arcane.projects/references",host)
        for item in a.get("containers",{}).get("items",[]):
            refs=containers.get(item["id"],[])
            if len(refs)!=1 or refs[0].get("host")!=host:
                if refs: conflicting+=1
                else: missing+=1
                continue
            ref=refs[0]
            # Require successful independent Docker inventory for this host.
            if hosts[host].get("docker_status")!="ok":
                missing+=1;continue
            matched+=1
            edge(ref["id"],aid,"arcane_container_observation","exact_container_id","arcane.containers + docker.inspect",host)
            p=projects.get(item.get("project_candidate"))
            if p and p["name"]==item.get("compose_project")==ref.get("project"):
                edge(ref["id"],"arcane-project:"+a["id"]+":"+p["id"],"project_label_reference",
                     "corroborated_label","arcane project reference + exact container ID + Docker label",host)
        if matched and not conflicting:
            edge(aid,"host:"+host,"agent_host_correlation","corroborated_container_id",
                 "configured agent + exact Docker IDs; not management authority",host)
        if conflicting or missing or not matched:
            warnings.append({"kind":"arcane_container_correlation_incomplete","host":host,"id":aid,
                             "matched":matched,"conflicting":conflicting,"not_observed":missing})
    network_summary=None
    if network is not None and network.get("status")!="not_configured":
        net_nodes,net_edges,network_summary=network_discovery.merge(
            network,hosts,{m:v for m,v in guest_macs.items() if v},onboarded_addresses or {})
        nodes.extend(net_nodes);edges.extend(net_edges)
    status=("not_configured" if pve.get("status")==arcane.get("status")=="not_configured"
            else "ok" if pve.get("status")==arcane.get("status")=="ok" and not warnings else "partial")
    if len(nodes)>MAX_NODES or len(edges)>MAX_EDGES:
        return {"status":"partial","proxmox_status":pve.get("status"),"arcane_status":arcane.get("status"),
                "nodes":[],"edges":[],"warnings":[{"kind":"topology_projection_limit"}]}
    return {"status":status,"proxmox_status":pve.get("status"),"arcane_status":arcane.get("status"),
            "nodes":nodes,"edges":edges,"warnings":warnings,
            "discovery":{**discovery,"note":"discovered = seen in Proxmox, neither configured nor onboarded; no access, identity or reachability implied"},
            **({"network":network_summary} if network_summary is not None else {})}

def registry():
    """(cluster slot, vmid) -> (alias, state) from the local onboarding registry; read-only, no network."""
    try:
        import onboarding
        return {(r["slot"],r["vmid"]):(r["alias"],r["state"]) for r in onboarding.registered()}
    except Exception:
        return {}

def registry_addresses():
    """Registered address -> alias from the local onboarding registry; read-only, no network."""
    try:
        import onboarding
        return {r["address"]:r["alias"] for r in onboarding.registered() if isinstance(r.get("address"),str)}
    except Exception:
        return {}

def network_hosts(snapshot):
    """Configured hosts whose fixed python3 read worked in this snapshot (no NAS, no unreachable host)."""
    return {x["host"] for x in snapshot.get("hosts",[]) if x.get("mount_status")=="ok"}

def collect(snapshot):
    # All adapters perform zero network I/O when disabled; they run side by side.
    # Explicit infra_refresh only; no scheduled polling and no changes to legacy graph.
    def guarded(fn):
        def call():
            try: return fn()
            except Exception: return {"status":"unknown"}
        return call
    r=diagnostics.read_parallel({
        "pve":guarded(lambda:proxmox_ops.collect({x["host"] for x in snapshot.get("hosts",[])})),
        "arcane":guarded(arcane_ops.collect),
        "network":guarded(lambda:network_discovery.collect(network_hosts(snapshot))),
    },max_workers=3)
    pve,arcane,network=r["pve"],r["arcane"],r["network"]
    onboarded=registry()
    # If collection took longer than the infrastructure TTL, do not persist
    # time-inconsistent correlation edges. API data may be re-read explicitly.
    now=int(time.time())
    start=snapshot.get('started_at',now)
    if now-start>300 or now<start:
        return {'status':'partial','proxmox_status':pve.get('status'),'arcane_status':arcane.get('status'),
                'observed_at':now,'nodes':[],'edges':[],'warnings':[{'kind':'topology_observation_window_exceeded'}]}
    result=build(snapshot,pve,arcane,onboarded,network,registry_addresses())
    result["observed_at"]=int(time.time())
    return result
