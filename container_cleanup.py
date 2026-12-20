"""Remove exactly one stopped container behind the existing approval worker.

Cleanup is deliberately narrow: `docker rm` without force and without volume
removal, only for a container that is not running at preparation and again at
execution, with the same ID, name and image. Images, volumes and networks stay.
"""

import json
import secrets
import time

import core

KIND = "container_remove"
REMOVABLE = ("exited", "created", "dead")
FORMAT = "[{{json .Id}},{{json .Name}},{{json .State.Status}},{{json .Config.Image}},{{json .Config.Labels}}]"


def observe(host, container):
    """Exact container identity and state; None when Docker reports no such container."""
    r = core.run(host, ["docker", "inspect", "--type", "container", "--format", FORMAT, container], timeout=20)
    if r.get("exit_code") != 0:
        if "no such" in str(r.get("output", "")).lower():
            return None
        raise ValueError("Container kon niet worden gecontroleerd")
    try:
        cid, name, state, image, labels = json.loads(r["output"].strip())
    except (ValueError, TypeError):
        raise ValueError("Onverwachte Docker-inspectie") from None
    if cid != container or not isinstance(name, str) or not isinstance(state, str) or not isinstance(image, str):
        raise ValueError("Container-identiteit niet bevestigd")
    labels = labels if isinstance(labels, dict) else {}
    project = labels.get("com.docker.compose.project")
    return {"host": host, "container": cid, "name": name.lstrip("/")[:200], "state": state, "image": image[:300],
            "compose_project": project[:200] if isinstance(project, str) else None,
            "coolify_managed": labels.get("coolify.managed") == "true"}


def review(action_id, plan):
    t = plan["target"]
    title = "Container verwijderen · " + t["name"]
    scope = (f"Host {t['host']}\nContainer {t['name']}\nID {t['container']}\nImage {t['image']}\n"
             f"Status bij voorbereiding {t['state']}"
             + (f"\nCompose-project {t['compose_project']}" if t.get("compose_project") else "")
             + ("\nBeheerd door Coolify" if t.get("coolify_managed") else ""))
    impact = ("Verwijdert alleen deze gestopte container (docker rm, zonder -f en zonder volumes). "
              "Images, volumes en netwerken blijven staan. Niet terug te draaien"
              + ("; Coolify of compose kan hem bij een volgende deployment opnieuw aanmaken." if t.get("coolify_managed") or t.get("compose_project") else "."))
    return {"id": action_id, "host": t["host"], "action": KIND, "title": title, "script": scope,
            "impact": impact, "container": t["container"], "target": dict(t)}


def prepare(host, container):
    if not core.managed_host(host):
        raise ValueError("Onbekende host")
    core.container_id(container)
    target = observe(host, container)
    if target is None:
        raise ValueError("Container bestaat niet (meer)")
    if target["state"] not in REMOVABLE:
        raise ValueError("Alleen een gestopte container kan worden verwijderd; status is " + target["state"])
    plan = {"target": target}
    action_id = secrets.token_urlsafe(24)
    expires = int(time.time()) + 600
    with core.transaction() as db:
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                   (action_id, host, json.dumps(plan), KIND, expires, "pending", ""))
    return {**review(action_id, plan), "expires": expires}


def execute(action_id, plan):
    target = plan["target"]
    details = {"title": review(action_id, plan)["title"], "target": target}

    def result(code, message, outcome):
        return {"exit_code": code, "output": message, "outcome": outcome, "verification": details}

    core.job_update(action_id, "preflight", details)
    try:
        current = observe(target["host"], target["container"])
    except ValueError:
        return result(1, "Container kon bij uitvoering niet opnieuw worden bevestigd.", "blocked_preflight")
    if current is None:
        return result(1, "Container bestond bij uitvoering niet meer; er is niets verwijderd.", "already_absent")
    same = all(current[k] == target[k] for k in ("host", "container", "name", "image"))
    if not same or current["state"] not in REMOVABLE:
        return result(1, "Container of status is gewijzigd sinds goedkeuring; niets verwijderd.", "blocked_scope_changed")
    core.job_update(action_id, "running", details)
    removed = core.run(target["host"], ["docker", "rm", target["container"]], timeout=60)
    if removed.get("exit_code") != 0:
        return result(1, "Docker weigerde het verwijderen.", "remove_failed")
    core.job_update(action_id, "verifying", details)
    try:
        after = observe(target["host"], target["container"])
    except ValueError:
        return result(1, "Verwijderopdracht geslaagd; afwezigheid niet bevestigd.", "removed_unverified")
    if after is not None:
        return result(1, "Container bestaat na verwijderen nog.", "removed_unverified")
    return result(0, "Container " + target["name"] + " verwijderd en afwezigheid bevestigd.", "removed_verified")
