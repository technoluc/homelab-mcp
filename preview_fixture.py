"""Preview-only fixtures. No production host, command or adapter dispatch."""
import json
import time
from pathlib import Path
import re

HOST = "preview-fixture"
CONTAINER = "f"*64
CONTAINER_ACTIONS = frozenset(("start","stop","restart"))
SCRIPTS = {"success": "printf 'PREVIEW fixture success\\n'",
           "failure": "printf 'PREVIEW fixture failure\\n'; exit 1"}


def valid_scope(host, kind, payload):
    if host != HOST:
        return False
    if kind in CONTAINER_ACTIONS:
        return payload == CONTAINER
    if kind != "shell":
        return False
    try:
        p = json.loads(payload)
        return (isinstance(p,dict) and set(p)=={"script","elevate","timeout"}
                and p["script"] in SCRIPTS.values() and p["elevate"] is False
                and type(p["timeout"]) is int and p["timeout"]==120)
    except (ValueError,TypeError,KeyError):
        return False


def configure_core(core):
    if core.HOSTS != {HOST: "fixture.invalid"}:
        raise RuntimeError("Only fixture host configuration permitted")
    core.NAS_HOSTS = {}
    core.PASSWORD_HOSTS = set()
    def denied(*args, **kwargs):
        raise RuntimeError("Remote execution disabled in preview")
    def fixture_run(host, argv, *, elevate=False, timeout=30):
        if host != HOST or elevate is not False or not isinstance(argv,list):
            raise ValueError("Non-fixture execution refused")
        if timeout==30 and argv==["docker","inspect","--format","{{.Id}}",CONTAINER]:
            return {"exit_code":0,"output":CONTAINER,"fixture":True}
        if timeout==30 and len(argv)==3 and argv[0]=="docker" and argv[1] in CONTAINER_ACTIONS and argv[2]==CONTAINER:
            return {"exit_code":0,"output":"PREVIEW: simulated container "+argv[1]+"; no Docker or host contacted","fixture":True}
        if timeout==120 and len(argv)==3 and argv[:2]==["bash","-c"]:
            for outcome, script in SCRIPTS.items():
                if argv[2]==script:
                    return {"exit_code":0 if outcome=="success" else 1,
                            "output":"PREVIEW: simulated "+outcome+"; no shell or host contacted","fixture":True}
        raise ValueError("Unknown fixture operation")
    core.ssh_command = core.ssh_target = denied
    # Keep the actual audited run wrapper; replace only its lowest I/O boundary.
    core._run = fixture_run
    original = core.execute_claimed
    def execute(token, row):
        if not valid_scope(row[0], row[2], row[1]):
            core.finish_job(token, "failed_or_unknown", {"exit_code":1,"output":"PREVIEW: non-fixture action refused","fixture":True})
            return
        return original(token,row)
    core.execute_claimed = execute


def action(core, action_id):
    if not isinstance(action_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}", action_id):
        raise ValueError("Invalid fixture action")
    state = core.status(action_id)
    if not valid_scope(state["host"],state["action"],state["container"]):
        raise ValueError("Not a fixture action")
    return state


def prepare(core, outcome):
    if outcome not in SCRIPTS:
        raise ValueError("Unknown fixture outcome")
    return core.prepare_shell(HOST, SCRIPTS[outcome], False, 120)["id"]


def prepare_container(core, operation):
    if operation not in CONTAINER_ACTIONS:
        raise ValueError("Unknown fixture container action")
    return core.prepare(HOST, CONTAINER, operation)["id"]


def fixture_page(section="summary", offset=0, limit=25):
    """Fixed synthetic snapshot; no I/O. All names are marked preview."""
    rows = {
        "hosts": [{"id":"host:"+HOST,"host": HOST, "role": "fixture", "docker_status": "unknown", "mount_status": "unknown"}],
        "containers": [{"id":"container:"+HOST+":"+CONTAINER,"host": HOST, "name": "preview-container", "state": "running", "health": "unknown", "image": "fixture:1"}],
        "services": [
            {"id":"coolify:compose:preview-compose","uuid":"preview-compose","host":HOST,"name":"PREVIEW compose","kind":"compose","state":"unknown","update_adapter_hint":"unsupported_fixture"},
            {"id":"coolify:git:preview-app","uuid":"preview-app","host":HOST,"name":"PREVIEW git app","kind":"git","state":"unknown","update_adapter_hint":"unsupported_fixture"},
        ],
        "cup_updates": [{"host": HOST, "image": "fixture:1", "type": "unknown", "status": "unknown"}],
        "warnings": [{"host": HOST, "kind": "synthetic_only"}],
        "topology_nodes": [{"id": "fixture-node", "name": "preview-node", "kind": "fixture", "state": "unknown"}],
        "topology_edges": [],
        "topology_proxmox": [],
        "topology_arcane": [],
    }
    meta = {"snapshot_id": "f"*64, "age_seconds": 0, "stale": False, "status": "partial", "preview": True,
            "cup_freshness": {"stale": True, "age_seconds": None, "scan_mode": "fixture", "status": "unknown"}}
    if section == "summary":
        return {**meta, "counts": {key: len(rows[key]) for key in ("hosts", "containers", "services", "warnings")}}
    values = rows[section]
    return {**meta, "collection_status": "not_configured" if section in ("topology_proxmox", "topology_arcane") else "partial", "section": section, "offset": offset, "total": len(values),
            "has_more": offset+limit < len(values), "items": values[offset:offset+limit]}

def fixture_health(host):
    if host != HOST:
        raise ValueError("Not a fixture host")
    return {"host":HOST,"collection_status":"partial","checks":{
        "cpu":{"status":"ok","usage_pct":12.5,"iowait_pct":0.1,"sample_seconds":0.25},
        "memory":{"status":"ok","used_pct":40.0,"total_bytes":8589934592,"available_bytes":5153960755},
        "disk":{"status":"ok","mounts":[{"target":"/","used_pct":35,"total_bytes":107374182400,"available_bytes":69793218560}]},
        "uptime":{"status":"ok","logical_cpus":4,"load_1":0.4},
    }}


def fixture_service_lookup(node_id,snapshot_id):
    if snapshot_id!="f"*64:
        return {"status":"snapshot_changed"}
    for kind,uuid in (("compose","preview-compose"),("git","preview-app")):
        if node_id=="coolify:"+kind+":"+uuid:
            return {"status":"ok","id":node_id,"kind":kind,"host":HOST,"uuid":uuid}
    return {"status":"unavailable"}


def fixture_deployments(uuid,limit=5,offset=0):
    if uuid!="preview-app" or limit!=5 or offset!=0:
        raise ValueError("Invalid fixture deployment")
    return {"application_uuid":uuid,"offset":offset,"has_more":False,"items":[
        {"deployment_uuid":"preview-deploy-1","commit":"a"*40,"deployment_state":"succeeded","created_at":"2026-01-01T00:00:00Z"},
        {"deployment_uuid":"preview-deploy-2","commit":"b"*40,"deployment_state":"failed","created_at":"2025-12-31T23:00:00Z"}
    ]}


def fixture_configuration(host,uuid):
    if host!=HOST or uuid!="preview-compose":
        raise ValueError("Invalid fixture configuration")
    return {"service_uuid":uuid,"managed_native":True,"approved_env_matches":True,"approved_env_keys":["TZ"]}


def fixture_igir_reports(directory="reports",offset=0,limit=25):
    if directory!="reports" or limit!=25 or type(offset) is not int or not 0<=offset<=10000:
        raise ValueError("Invalid fixture listing")
    rows=[{"kind":"file","path":"reports/preview-report.json"}]
    return {"collection_status":"ok","items":rows[offset:offset+limit],"has_more":offset+limit<len(rows)}


def fixture_rom_capacity():
    return {"collection_status":"ok","scope":"rom_share_filesystem","metrics":{
        "total_bytes":1099511627776,"used_bytes":549755813888,"available_bytes":549755813888,"used_pct":50}}


def fixture_dependencies(node_id,direction="depends_on",offset=0,limit=25):
    allowed=("host:"+HOST,"container:"+HOST+":"+CONTAINER,"coolify:compose:preview-compose","coolify:git:preview-app")
    if node_id not in allowed or direction!="depends_on" or offset!=0 or limit!=25:
        raise ValueError("Invalid fixture dependency request")
    rows=[] if node_id=="host:"+HOST else [{"from":node_id,"to":"host:"+HOST,"kind":"fixture_placement","confidence":"declared","source":"fixture_only"}]
    return {"node_id":node_id,"snapshot_id":"f"*64,"stale":False,"collection_status":"partial",
            "offset":0,"direction":direction,"total":len(rows),"has_more":False,"items":rows}


def fixture_impact(node_id,offset=0,limit=25):
    allowed=("host:"+HOST,"container:"+HOST+":"+CONTAINER,"coolify:compose:preview-compose","coolify:git:preview-app")
    if node_id not in allowed or offset!=0 or limit!=25:
        raise ValueError("Invalid fixture impact request")
    rows=[] if node_id!="host:"+HOST else [
        {"id":target,"host":HOST,"name":"PREVIEW "+str(i+1),"evidence":[{"from":target,"to":node_id,"kind":"fixture_placement","confidence":"declared","source":"fixture_only"}]}
        for i,target in enumerate(allowed[1:])]
    return {"node_id":node_id,"snapshot_id":"f"*64,"stale":False,"collection_status":"partial",
            "offset":0,"total":len(rows),"has_more":False,"items":rows}
