"""Typed Ubuntu VM provisioning on one explicit Proxmox node.

One predefined operation only: full clone of an existing Ubuntu cloud-init
template on the same node, then a fixed cloud-init/hardware configuration.
No model-provided API paths, shell, permission or authentication changes.
Reads use the existing inventory token; the clone and configuration use a
separate, disabled-by-default provisioning token chosen by the owner. The
existing approval card and ledger are the only route to execution.
"""

import base64
import hashlib
import json
import os
import re
import secrets
import time
from urllib.parse import quote, unquote

import core
import proxmox_ops as pve
import proxmox_transport as transport
from inventory_secrets import read_secret


KIND = "proxmox_vm_create"
PROVISION_TOKEN_ID = "homelab-mcp-provision@pve!provision"
# Documented defaults. Anything material and not uniquely derivable is asked.
DEFAULTS = {"cores": 2, "memory_mib": 2048, "ciuser": "ubuntu", "ipconfig0": "ip=dhcp"}
LIMITS = {"cores": (1, 16), "memory_mib": (512, 65536)}
VMID_MIN, VMID_MAX = 100, 999999999
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
STORAGE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
BRIDGE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,14}\Z")
KEY = re.compile(r"(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) "
                 r"([A-Za-z0-9+/]{40,8192}={0,3})(?: ([ -~]{1,100}))?\Z")
DIGEST = re.compile(r"[a-f0-9]{40}\Z")
CLONE_TIMEOUT = 900
RECONCILE_TIMEOUT = 60
UBUNTU = re.compile(r"ubuntu", re.I)


class RouteUnavailable(ValueError):
    pass


def marker(action_id):
    # Ownership proof stored in the new VM's description; never a secret.
    return "homelab-mcp-action:" + action_id


def ssh_key(value):
    """Validate one public key; never accept private material or passwords."""
    if not isinstance(value, str) or "PRIVATE KEY" in value or "\n" in value.strip():
        return None
    match = KEY.fullmatch(value.strip())
    if not match:
        return None
    try:
        blob = base64.b64decode(match.group(2), validate=True)
    except ValueError:
        return None
    # The blob must start with its own algorithm name (RFC 4253 string).
    kind = match.group(1).encode()
    if len(blob) < 4 + len(kind) or blob[4:4 + len(kind)] != kind or int.from_bytes(blob[:4], "big") != len(kind):
        return None
    if match.group(1) == "ssh-rsa" and len(blob) < 270:
        return None
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return {"key": match.group(0), "type": match.group(1), "fingerprint": fingerprint,
            "comment": match.group(3)}


def configs(slot):
    """Inventory read config and the separate provisioning credential."""
    if slot not in pve.SLOTS:
        raise ValueError("Ongeldig Proxmox-clusterslot")
    try:
        read_config = pve.config(slot)
    except ValueError:
        read_config = None
    if not read_config:
        raise RouteUnavailable("inventory_unavailable")
    if os.getenv(f"PVE_CLUSTER_{slot}_PROVISION_ENABLED", "false") != "true":
        return read_config, None
    try:
        secret = read_secret("file", "", f"pve-cluster-{slot}.provision-token")
    except ValueError:
        return read_config, None
    if not pve.TOKEN_SECRET.fullmatch(secret):
        return read_config, None
    return read_config, {**read_config, "token_id": PROVISION_TOKEN_ID, "secret": secret}


def data(result):
    if not isinstance(result, dict) or result.get("status") != "ok":
        raise ValueError("Proxmox API-controle is onvolledig")
    return result["data"]


def rows(result):
    value = data(result)
    if not isinstance(value, list) or len(value) > pve.MAX_ROWS or any(not isinstance(r, dict) for r in value):
        raise ValueError("Proxmox API-controle is onvolledig")
    return value


def qemu_path(node, vmid):
    if not NODE.fullmatch(node) or type(vmid) is not int or not VMID_MIN <= vmid <= VMID_MAX:
        raise ValueError("Ongeldig Proxmox-doel")
    return f"/api2/json/nodes/{node}/qemu/{vmid}"


def cluster_view(read, slot, node):
    status = pve.get(read, pve.PATHS[0])
    cluster = pve.project_cluster(status.get("rows", []), read) if status.get("status") == "ok" else None
    if not cluster or cluster["quorate"] is not True:
        raise ValueError("Proxmox-clusteridentiteit of quorum kon niet worden bevestigd")
    if not any(n["name"] == node and n["online"] is True for n in cluster["nodes"]):
        raise ValueError("De gekozen Proxmox-node is niet online bevestigd in dit cluster")
    resources = pve.get(read, pve.PATHS[1])
    if resources.get("status") != "ok":
        raise ValueError("Proxmox-gastenlijst is onvolledig")
    guests = [r for r in resources["rows"] if isinstance(r, dict) and type(r.get("vmid")) is int]
    return cluster, guests


def node_choices(writer, node):
    """Storage and bridges need reads the inventory token does not grant."""
    if writer is None:
        return None, None
    try:
        storages = rows(writer.listing(node, "storage"))
        bridges = rows(writer.listing(node, "network"))
    except ValueError:
        return None, None
    storage = sorted(r["storage"] for r in storages
                     if isinstance(r.get("storage"), str) and STORAGE.fullmatch(r["storage"])
                     and r.get("active") in (1, True) and r.get("enabled", 1) in (1, True)
                     and "images" in str(r.get("content", "")).split(","))
    bridge = sorted(r["iface"] for r in bridges
                    if isinstance(r.get("iface"), str) and BRIDGE.fullmatch(r["iface"])
                    and r.get("type") in ("bridge", "OVSBridge") and r.get("active") in (1, True))
    return storage, bridge


def choose(field, given, options, unverifiable_reason, questions, blockers, defaults, pattern):
    """Derive only a unique value; otherwise ask exactly one material question."""
    if given is not None:
        if not isinstance(given, str) or not pattern.fullmatch(given):
            blockers.append(f"Ongeldige waarde voor {field}")
            return None
        if options is None:
            questions.append({"field": field, "reason": unverifiable_reason, "options": []})
            return None
        if given not in options:
            blockers.append(f"{field} {given} is niet beschikbaar op deze node")
            return None
        return given
    if options is None:
        questions.append({"field": field, "reason": unverifiable_reason, "options": []})
        return None
    if len(options) == 1:
        defaults.append(field)
        return options[0]
    if not options:
        blockers.append(f"Geen bruikbare {field} op deze node gevonden")
        return None
    questions.append({"field": field, "reason": "Meerdere geldige keuzes; niet verantwoord af te leiden", "options": options})
    return None


def preflight(slot, node, name, template_vmid=None, storage=None, bridge=None, vmid=None,
              cores=None, memory_mib=None, ssh_public_key=None, route="api"):
    """Read-only resolution of a VM request. Never writes, never creates a card."""
    result = {"schema": 1, "kind": KIND, "status": "blocked", "questions": [], "blockers": [],
              "defaults_used": [], "route": {"inventory": "unavailable", "provisioning": "disabled"},
              "target": None, "resolved": None,
              "note": "Alleen voorbereiding; geen VM aangemaakt, geen kaart en geen wijziging."}
    questions, blockers, defaults = result["questions"], result["blockers"], result["defaults_used"]
    if slot not in pve.SLOTS or not isinstance(node, str) or not NODE.fullmatch(node) or route not in transport.ROUTES:
        blockers.append("Ongeldig clusterslot, node of route")
        return result
    if not isinstance(name, str) or not NAME.fullmatch(name):
        blockers.append("Ongeldige VM-naam (kleine letters, cijfers en '-', max. 63)")
    values = {}
    for field, given in (("cores", cores), ("memory_mib", memory_mib)):
        low, high = LIMITS[field]
        if given is None:
            values[field] = DEFAULTS[field]
            defaults.append(field)
        elif type(given) is not int or not low <= given <= high:
            blockers.append(f"{field} moet tussen {low} en {high} liggen")
        else:
            values[field] = given
    key = None
    if ssh_public_key is None:
        questions.append({"field": "ssh_public_key", "reason": "Inlogmethode voor de gast: publieke SSH-sleutel vereist; wachtwoorden worden niet ondersteund", "options": []})
    else:
        key = ssh_key(ssh_public_key)
        if key is None:
            blockers.append("Geen geldige publieke SSH-sleutel (geen privésleutel of wachtwoord opgeven)")
    defaults.append("ciuser")
    try:
        read, provision = configs(slot)
    except RouteUnavailable:
        result["status"] = "route_unavailable"
        blockers.append("Proxmox-inventaris voor dit cluster is niet geconfigureerd of niet leesbaar")
        return result
    writer, missing = transport.select(route, node, provision)
    result["route"] = {"inventory": "ok", "provisioning": "ok" if provision else "disabled",
                       "selected": route, "write": "ok" if writer else "unavailable", "missing": missing,
                       "ssh": transport.ssh_route(node)}
    try:
        cluster, guests = cluster_view(read, slot, node)
    except ValueError as exc:
        blockers.append(str(exc))
        return result
    result["target"] = {"slot": slot, "cluster": cluster["name"], "node": node}
    used = {g["vmid"] for g in guests}
    templates = {g["vmid"]: g for g in guests if g.get("template") in (1, True) and g.get("type") == "qemu"
                 and g.get("node") == node and pve.safe_name(g.get("name"))}
    template = None
    if template_vmid is not None:
        if type(template_vmid) is not int or template_vmid not in templates:
            blockers.append("Template bestaat niet als QEMU-template op deze node")
        else:
            template = templates[template_vmid]
    else:
        ubuntu = [t for t in templates.values() if UBUNTU.search(t["name"])]
        if len(ubuntu) == 1:
            template = ubuntu[0]
            defaults.append("template_vmid")
        elif not ubuntu:
            blockers.append("Geen Ubuntu-template op deze node gevonden")
        else:
            questions.append({"field": "template_vmid", "reason": "Meerdere Ubuntu-templates op deze node",
                              "options": sorted(f"{t['vmid']} {t['name']}" for t in ubuntu)})
    if vmid is None:
        vmid = next(v for v in range(VMID_MIN, VMID_MAX) if v not in used)
        defaults.append("vmid")
    elif type(vmid) is not int or not VMID_MIN <= vmid <= VMID_MAX:
        blockers.append("Ongeldige VMID")
        vmid = None
    elif vmid in used:
        blockers.append(f"VMID {vmid} is al in gebruik; bestaande gasten worden nooit overschreven")
        vmid = None
    if isinstance(name, str) and any(g.get("name") == name for g in guests):
        blockers.append(f"Er bestaat al een gast met de naam {name}")
    storages, bridges = node_choices(writer, node)
    reason = "Niet controleerbaar zonder beschikbare schrijfroute (eigenaarbeslissing: " + ", ".join(missing) + ")"
    storage = choose("storage", storage, storages, reason, questions, blockers, defaults, STORAGE)
    bridge = choose("bridge", bridge, bridges, reason, questions, blockers, defaults, BRIDGE)
    template_digest = None
    if template is not None:
        try:
            config = data(pve._request(read, "GET", qemu_path(node, template["vmid"]) + "/config?current=1"))
            template_digest = config.get("digest") if isinstance(config, dict) else None
            if not isinstance(template_digest, str) or not DIGEST.fullmatch(template_digest) or config.get("template") not in (1, True):
                raise ValueError()
        except ValueError:
            blockers.append("Templateconfiguratie kon niet worden bevestigd")
            template_digest = None
    result["resolved"] = {"name": name if isinstance(name, str) and NAME.fullmatch(name) else None, "vmid": vmid,
                          "template_vmid": template["vmid"] if template else None,
                          "template_name": template["name"] if template else None,
                          "storage": storage, "bridge": bridge, **values,
                          "ciuser": DEFAULTS["ciuser"], "ipconfig0": DEFAULTS["ipconfig0"],
                          "ssh_key_fingerprint": key["fingerprint"] if key else None,
                          "start_after_create": False}
    if blockers:
        result["status"] = "blocked"
    elif questions:
        result["status"] = "needs_input"
    elif writer is None:
        result["status"] = "route_unavailable"
    else:
        result["status"] = "ready"
        result["plan"] = {"target": result["target"], "route": route,
                          "params": {**result["resolved"], "ssh_key": key["key"]},
                          "template_digest": template_digest}
    return result


def summary(plan):
    p = plan["params"]
    return (f"Cluster {plan['target']['cluster']} (slot {plan['target']['slot']})\n"
            f"Node {plan['target']['node']}\n"
            f"Nieuwe QEMU-VM {p['vmid']} · {p['name']}\n"
            f"Volledige kloon van template {p['template_vmid']} · {p['template_name']}\n"
            f"Opslag {p['storage']} · bridge {p['bridge']}\n"
            f"{p['cores']} vCPU · {p['memory_mib']} MiB RAM · cloud-init gebruiker {p['ciuser']} · {p['ipconfig0']}\n"
            f"Publieke SSH-sleutel {p['ssh_key_fingerprint']}\n"
            f"Schrijfroute {'Proxmox API (provisioningtoken)' if plan.get('route', 'api') == 'api' else 'vaste qm-opdrachten via SSH'}\n"
            "Niet starten na aanmaken")


def review(action_id, plan):
    p = plan["params"]
    return {"id": action_id, "host": plan["target"]["node"], "action": KIND,
            "title": f"Ubuntu-VM aanmaken · {p['name']} ({p['vmid']})",
            "script": summary(plan),
            "impact": f"Nieuwe VM met nieuwe VMID; gebruikt opslag op {p['storage']}. Bestaande gasten worden niet gewijzigd. De VM wordt niet gestart.",
            "target": {**plan["target"], "vmid": p["vmid"], "name": p["name"]}}


def prepare(slot, node, name, template_vmid=None, storage=None, bridge=None, vmid=None,
            cores=None, memory_mib=None, ssh_public_key=None, route="api"):
    check = preflight(slot, node, name, template_vmid, storage, bridge, vmid, cores, memory_mib, ssh_public_key, route)
    if check["status"] != "ready":
        detail = "; ".join(check["blockers"] + [q["field"] + ": " + q["reason"] for q in check["questions"]])
        raise ValueError("VM-aanvraag niet gereed (" + check["status"] + "): " + detail)
    action_id = secrets.token_urlsafe(24)
    plan = {**check["plan"], "marker": marker(action_id)}
    expires = int(time.time()) + 600
    with core.transaction() as db:
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                   (action_id, plan["target"]["node"], json.dumps(plan), KIND, expires, "pending", ""))
    return {**review(action_id, plan), "expires": expires}


def owned_task(task, node, token_id, kinds, vmids):
    if not isinstance(task, str) or len(task) > 256:
        return False
    parts = task.split(":")
    return (len(parts) == 9 and parts[0] == "UPID" and parts[1] == node
            and all(re.fullmatch(r"[0-9a-fA-F]{1,16}", part) for part in parts[2:5])
            and parts[5] in kinds and parts[6] in {str(v) for v in vmids}
            and parts[7] == token_id and parts[8] == "")


def owns(config, mark):
    # Proxmox may return the stored description with a trailing newline.
    description = config.get("description") if isinstance(config, dict) else None
    return isinstance(description, str) and description.rstrip("\n") == mark


def find_owned(read, node, vmid, mark):
    """Return 'ours', 'foreign' or None for a VMID; reads only."""
    resources = pve.get(read, pve.PATHS[1])
    if resources.get("status") != "ok":
        raise ValueError("Proxmox-gastenlijst is onvolledig")
    matches = [r for r in resources["rows"] if isinstance(r, dict) and r.get("vmid") == vmid]
    if not matches:
        return None
    if len(matches) != 1 or matches[0].get("node") != node or matches[0].get("type") != "qemu":
        return "foreign"
    config = data(pve._request(read, "GET", qemu_path(node, vmid) + "/config?current=1"))
    return "ours" if owns(config, mark) else "foreign"


def wait_task(provision, node, task, timeout):
    path = f"/api2/json/nodes/{node}/tasks/{quote(task, safe='')}/status"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = pve._request(provision, "GET", path).get("data")
        if isinstance(response, dict) and response.get("upid") == task and response.get("status") == "stopped":
            return response.get("exitstatus") == "OK"
        time.sleep(2)
    return None


def verify(read, plan):
    p, node = plan["params"], plan["target"]["node"]
    config = data(pve._request(read, "GET", qemu_path(node, p["vmid"]) + "/config?current=1"))
    live = data(pve._request(read, "GET", qemu_path(node, p["vmid"]) + "/status/current"))
    net = str(config.get("net0", "")) if isinstance(config, dict) else ""
    checks = {
        "marker": owns(config, plan["marker"]),
        "name": config.get("name") == p["name"],
        "cores": config.get("cores") in (p["cores"], str(p["cores"])),
        "memory": config.get("memory") in (p["memory_mib"], str(p["memory_mib"])),
        "ciuser": config.get("ciuser") == p["ciuser"],
        "sshkeys": isinstance(config.get("sshkeys"), str) and p["ssh_key"] in unquote(config["sshkeys"]).splitlines(),
        "ipconfig0": config.get("ipconfig0") == p["ipconfig0"],
        "bridge": "bridge=" + p["bridge"] in net.split(","),
        "not_template": config.get("template") in (None, 0, False),
        "stopped": isinstance(live, dict) and live.get("status") == "stopped",
    }
    return checks


def execute(action_id, plan):
    p, node, slot = plan["params"], plan["target"]["node"], plan["target"]["slot"]
    card = review(action_id, plan)
    details = {"title": card["title"], "target": card["target"], "stage_evidence": []}

    def result(code, message, outcome, **extra):
        return {"exit_code": code, "output": message, "outcome": outcome,
                "verification": {**details, **extra},
                "claims": {"boot": "not_verified", "cloud_init": "not_verified", "ssh_reachable": "not_verified"}}

    route = plan.get("route", "api")
    details["route"] = route
    core.job_update(action_id, "preflight", details)
    try:
        read, provision = configs(slot)
        # Only the route fixed in the approved plan; never another one.
        writer, missing = transport.select(route, node, provision)
        if writer is None:
            return result(1, "Goedgekeurde schrijfroute is niet beschikbaar (" + ", ".join(missing) + "); niets aangemaakt, geen andere route geprobeerd.",
                          "blocked_route_unavailable")
        cluster, guests = cluster_view(read, slot, node)
        template = [g for g in guests if g.get("vmid") == p["template_vmid"]]
        config = data(pve._request(read, "GET", qemu_path(node, p["template_vmid"]) + "/config?current=1"))
        storages, bridges = node_choices(writer, node)
        existing = find_owned(read, node, p["vmid"], plan["marker"])
    except (RouteUnavailable, ValueError):
        return result(1, "Proxmox-doel kon bij uitvoering niet opnieuw worden bevestigd; niets aangemaakt.", "blocked_preflight")
    if (cluster["name"] != plan["target"]["cluster"] or len(template) != 1 or template[0].get("node") != node
            or template[0].get("name") != p["template_name"] or not isinstance(config, dict)
            or config.get("digest") != plan["template_digest"] or storages is None or p["storage"] not in storages
            or bridges is None or p["bridge"] not in bridges):
        return result(1, "Template, opslag, bridge of cluster is gewijzigd sinds goedkeuring; niets aangemaakt.", "blocked_scope_changed")
    if existing == "foreign":
        return result(1, f"VMID {p['vmid']} is inmiddels door een andere gast in gebruik; niets overschreven.", "blocked_vmid_taken")

    if existing is None:
        core.job_update(action_id, "cloning", details)
        # Exactly one clone claim per action.
        submitted = writer.clone(node, plan)
        task = submitted.get("task")
        if submitted["state"] == "denied":
            return result(1, "Proxmox heeft de machtiging geweigerd; geen nieuwe poging en geen andere route.", "rejected_by_proxmox")
        if submitted["state"] == "done":
            details["stage_evidence"].append("clone_command_exit_0")
        elif submitted["state"] == "task" and owned_task(task, node, PROVISION_TOKEN_ID, ("qmclone",), (p["template_vmid"], p["vmid"])):
            details["task_id"] = task
            core.job_update(action_id, "cloning", details)
            done = wait_task(provision, node, task, CLONE_TIMEOUT)
            if done is None:
                return result(124, "Kloontaak heeft binnen de wachttijd geen eindresultaat; niet opnieuw aangemaakt. Controleer VMID en takenlijst.", "task_unconfirmed")
            if not done:
                return result(1, "Proxmox rapporteert dat de kloontaak is mislukt.", "task_failed")
            details["stage_evidence"].append("clone_task_ok")
        else:
            # Lost or unrecognised response: never resubmit. Reconcile by the
            # exact VMID plus this action's ownership marker only.
            deadline = time.monotonic() + RECONCILE_TIMEOUT
            state = None
            while time.monotonic() < deadline:
                try:
                    state = find_owned(read, node, p["vmid"], plan["marker"])
                except ValueError:
                    state = None
                if state is not None:
                    break
                time.sleep(2)
            if state != "ours":
                return result(1, "Aanmaakverzoek niet bevestigd en geen VM met dit actiekenmerk gevonden; niet opnieuw verstuurd.", "submission_unconfirmed")
            details["stage_evidence"].append("reconciled_by_marker")
    else:
        details["stage_evidence"].append("existing_vm_with_action_marker")

    # Configure only the exact VMID that carries this action's marker, and
    # only after Proxmox released the clone lock.
    lock_deadline = time.monotonic() + CLONE_TIMEOUT
    while True:
        try:
            current = data(pve._request(read, "GET", qemu_path(node, p["vmid"]) + "/config?current=1"))
        except ValueError:
            current = None
        if isinstance(current, dict) and not owns(current, plan["marker"]):
            return result(1, f"VMID {p['vmid']} draagt niet het kenmerk van deze actie; niets geconfigureerd.", "blocked_ownership_unconfirmed", vmid=p["vmid"])
        if isinstance(current, dict) and "lock" not in current:
            break
        if time.monotonic() >= lock_deadline:
            return result(124, "VM met dit actiekenmerk niet vrijgegeven binnen de wachttijd; niet verder geconfigureerd.", "clone_observed_unfinished", vmid=p["vmid"])
        time.sleep(2)

    core.job_update(action_id, "configuring", details)
    configured = writer.configure(node, plan)
    if configured == "denied":
        return result(1, "VM aangemaakt; Proxmox weigerde de configuratie. Niet opnieuw geprobeerd.", "created_config_rejected", vmid=p["vmid"])
    core.job_update(action_id, "verifying", details)
    try:
        checks = verify(read, plan)
    except ValueError:
        return result(1, "VM aangemaakt; configuratie kon niet worden geverifieerd.", "created_unverified", vmid=p["vmid"])
    details["checks"] = checks
    if not all(checks.values()):
        failed = sorted(k for k, ok in checks.items() if not ok)
        return result(1, "VM aangemaakt; configuratie wijkt af: " + ", ".join(failed) + ".", "created_config_mismatch", vmid=p["vmid"])
    return result(0, f"VM {p['vmid']} ({p['name']}) aangemaakt en geconfigureerd op {node}; niet gestart. Boot, cloud-init en SSH-bereikbaarheid zijn niet vastgesteld.",
                  "verified_created_not_started", vmid=p["vmid"])
