"""Verified guest lifecycle operations behind the existing approval worker."""

import json
import os
import re
import secrets
import time
from urllib.parse import quote

import core
import proxmox_ops as pve
from inventory_secrets import read_secret


KIND = "proxmox_power"
OPERATIONS = {
    "start": ("Starten", "stopped", "running", "De gast wordt gestart."),
    "shutdown": ("Afsluiten", "running", "stopped", "De gast krijgt een normaal afsluitverzoek. Diensten worden onbereikbaar."),
    "reboot": ("Herstarten", "running", "running", "De gast start opnieuw. Diensten worden tijdelijk onderbroken."),
    "stop": ("Hard stoppen", "running", "stopped", "De gast wordt direct gestopt. Lopende schrijfacties en gegevens kunnen verloren gaan."),
}
HA_TASKS = {"start": "hastart", "shutdown": "hastop", "stop": "hastop"}
TASK_PREFIX = {"qemu": "qm", "lxc": "vz"}
DIGEST = re.compile(r"[a-f0-9]{40}\Z")
POWER_TOKEN_ID = "homelab-mcp-power@pve!lifecycle"
TASK_POLL_TIMEOUT = 120


def configs(slot):
    if slot not in pve.SLOTS or os.getenv(f"PVE_CLUSTER_{slot}_POWER_ENABLED", "false") != "true":
        raise ValueError("Proxmox-stroomacties zijn uitgeschakeld voor dit cluster")
    try:
        read_config = pve.config(slot)
        if read_config and read_config.get("transport") == "ssh":
            # Root SSH: the same verified node connection reads and acts; no token.
            return read_config, read_config
        secret = read_secret("file", "", f"pve-cluster-{slot}.power-token")
        if not read_config or not pve.TOKEN_SECRET.fullmatch(secret):
            raise ValueError()
    except ValueError:
        raise ValueError("Proxmox-inventaris of actietoken is niet beschikbaar") from None
    return read_config, {**read_config, "token_id": POWER_TOKEN_ID, "secret": secret}


def api_data(result):
    if result["status"] != "ok":
        raise ValueError("Proxmox API-controle is onvolledig")
    return result["data"]


def guest_path(target):
    return f"/api2/json/nodes/{target['node']}/{target['type']}/{target['vmid']}"


def observe(config, slot, vmid):
    status = pve.get(config, pve.PATHS[0])
    cluster = pve.project_cluster(status.get("rows", []), config)
    if not cluster or cluster["quorate"] is not True:
        raise ValueError("Proxmox-clusteridentiteit of quorum kon niet worden bevestigd")
    resources = pve.get(config, pve.PATHS[1])
    matches = [row for row in resources.get("rows", [])
               if isinstance(row, dict) and type(row.get("vmid")) is int and row["vmid"] == vmid]
    if len(matches) != 1:
        raise ValueError("De VM of container is niet uniek gevonden in dit cluster")
    projection = pve.project_guests(matches, slot, cluster)
    guests = projection.get("guests", [])
    if len(guests) != 1 or guests[0]["template"]:
        raise ValueError("De Proxmox-gast is geen bevestigd actiedoel")
    guest = guests[0]
    if not any(node["name"] == guest["node"] and node["online"] is True for node in cluster["nodes"]):
        raise ValueError("De Proxmox-node van deze gast is niet online bevestigd")
    path = guest_path(guest)
    data = api_data(pve._request(config, "GET", path + "/config?current=1"))
    digest = data.get("digest") if isinstance(data, dict) else None
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ValueError("De Proxmox-gastconfiguratie kon niet worden bevestigd")
    # Cluster resources provide placement. Ask the exact node for the live state.
    live = api_data(pve._request(config, "GET", path + "/status/current"))
    if (not isinstance(live, dict) or live.get("vmid") not in (vmid, str(vmid)) or live.get("template")
            or live.get("name") not in (None, guest["name"]) or live.get("status") not in ("running", "stopped")):
        raise ValueError("De actuele Proxmox-gaststatus kon niet worden bevestigd")
    return {"slot": slot, "cluster": cluster["name"], "endpoint": config["node"],
            "vmid": vmid, "node": guest["node"], "type": guest["type"], "name": guest["name"],
            "state": live["status"], "digest": digest}


def review(action_id, plan):
    target = plan["target"]
    label, _, _, impact = OPERATIONS[plan["operation"]]
    title = f"{label} · {target['name']} ({target['vmid']})"
    scope = (f"Cluster {target['cluster']} (slot {target['slot']})\n"
             f"Node {target['node']}\nGast {target['type']} {target['vmid']} · {target['name']}\n"
             f"Status bij voorbereiding {target['state']}\nActie {label}")
    return {"id": action_id, "host": target["node"], "action": KIND, "title": title,
            "script": scope, "impact": impact, "operation": plan["operation"],
            "target": {k: v for k, v in target.items() if k != "digest"}}


def prepare(slot, vmid, operation, workflow_id=None, step_key=None):
    if operation not in OPERATIONS or type(vmid) is not int or not 100 <= vmid <= 999999999:
        raise ValueError("Ongeldig Proxmox-actiedoel")
    import workflow_ops
    if slot not in pve.SLOTS:
        raise ValueError('Ongeldig Proxmox-clusterslot')
    workflow_host='proxmox:'+slot
    workflow_op='proxmox:'+operation
    workflow_ops.adapter_preflight(workflow_id,step_key,workflow_host,workflow_op,str(vmid),{})
    config, _ = configs(slot)
    target = observe(config, slot, vmid)
    if target["state"] != OPERATIONS[operation][1]:
        raise ValueError("De huidige status past niet bij deze Proxmox-actie")
    plan = {"target": target, "operation": operation}
    action_id = secrets.token_urlsafe(24)
    expires = int(time.time()) + 600
    with core.transaction() as db:
        if workflow_id is not None:
            db.execute('BEGIN IMMEDIATE')
            workflow_ops.bind_adapter(db,workflow_id,step_key,workflow_host,workflow_op,str(vmid),{},action_id)
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                   (action_id, target["node"], json.dumps(plan), KIND, expires, "pending", ""))
    return {**review(action_id, plan), "expires": expires}


def owned_task(task, target, token_id, operation):
    if not isinstance(task, str) or len(task) > 256:
        return False
    parts = task.split(":")
    expected_types = (TASK_PREFIX[target["type"]] + operation, HA_TASKS.get(operation))
    return (len(parts) == 9 and parts[0] == "UPID" and parts[1] == target["node"]
            and all(re.fullmatch(r"[0-9a-fA-F]{1,16}", part) for part in parts[2:5])
            and parts[5] in expected_types
            and parts[6] == str(target["vmid"]) and parts[7] == token_id and parts[8] == "")


def execute(action_id, plan):
    target = plan["target"]
    operation = plan["operation"]
    label, before, after, _ = OPERATIONS[operation]
    card = review(action_id, plan)
    details = {"title": card["title"], "operation": operation, "target": card["target"]}

    def result(code, message, outcome):
        return {"exit_code": code, "output": message, "outcome": outcome, "verification": details}

    core.job_update(action_id, "preflight", details)
    try:
        config, power = configs(target["slot"])
        current = observe(config, target["slot"], target["vmid"])
    except ValueError:
        return result(1, "Proxmox-doel kon bij uitvoering niet opnieuw worden bevestigd.", "blocked_preflight")
    if current != target or current["state"] != before:
        return result(1, "Proxmox-doel of gaststatus is gewijzigd sinds goedkeuring.", "blocked_scope_changed")

    core.job_update(action_id, "starting", details)
    submitted = pve._request(power, "POST", guest_path(target) + "/status/" + operation)
    task = submitted.get("data")
    if not owned_task(task, target, power["token_id"], operation):
        if submitted.get("http_status") in (401, 403):
            return result(1, "Proxmox heeft de machtiging geweigerd.", "rejected_by_proxmox")
        return result(1, "Proxmox-taak niet bevestigd. Controleer de gast en de takenlijst.", "submission_unconfirmed")

    details["task_id"] = task
    core.job_update(action_id, "verifying", details)
    deadline = time.monotonic() + TASK_POLL_TIMEOUT
    task_path = f"/api2/json/nodes/{target['node']}/tasks/{quote(task, safe='')}/status"
    while time.monotonic() < deadline:
        response = pve._request(power, "GET", task_path).get("data")
        if isinstance(response, dict) and response.get("upid") == task:
            if response.get("status") == "stopped":
                if response.get("exitstatus") != "OK":
                    return result(1, "Proxmox rapporteert dat de taak is beëindigd zonder succes.", "task_failed")
                break
        time.sleep(2)
    else:
        return result(124, "Proxmox-taak heeft binnen de wachttijd geen bevestigd eindresultaat.", "task_unconfirmed")

    try:
        final = observe(config, target["slot"], target["vmid"])
    except ValueError:
        return result(1, "Proxmox-taak geslaagd. Actuele gaststatus kon niet worden bevestigd.", "task_succeeded_state_unverified")
    details["final_state"] = final["state"]
    identity_keys = ("slot", "cluster", "node", "type", "vmid", "name")
    if any(final[k] != target[k] for k in identity_keys) or final["state"] != after:
        return result(1, "Proxmox-taak geslaagd. De waargenomen gaststatus wijkt af.", "task_succeeded_state_unverified")
    return result(0, f"{label} geslaagd. Proxmox bevestigt de gaststatus {after}.", "verified")
