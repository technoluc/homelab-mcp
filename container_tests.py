"""Temporary, isolated test containers without an approval card.

Policy: builds, tests, QA and temporary test
containers run without a card because they change no existing application
data, operational configuration or active infrastructure. The server, not the
agent, enforces that: the container is started with --rm, a fixed name and
label, no volumes or bind mounts, no host network or privileges (all
capabilities dropped, no-new-privileges, read-only root with a /tmp tmpfs),
CPU/memory/pid limits and a hard timeout, and it is removed and confirmed
absent afterwards. The caller chooses image, optional entrypoint and argv; the
host shell never interprets them.
"""
import json
import re
import secrets
import time

import core

KIND = "test_container"
IMAGE = re.compile(r"[a-z0-9][a-z0-9._/-]{0,199}(:[A-Za-z0-9_.-]{1,128})?(@sha256:[0-9a-f]{64})?\Z")
NAME = "hmcp-test-"
MAX_ARGS = 64


def validate(host, image, command, entrypoint, network, timeout, pull):
    if not core.managed_host(host):
        raise ValueError("Test containers run on a managed Docker host")
    if not isinstance(image, str) or not IMAGE.fullmatch(image):
        raise ValueError("Image: registry/name[:tag][@sha256:digest]")
    if command is None:
        command = []
    if not isinstance(command, list) or len(command) > MAX_ARGS or not all(isinstance(a, str) and len(a) <= 2000 and "\x00" not in a for a in command):
        raise ValueError("command: list of at most 64 strings (argv, no shell on the host)")
    if entrypoint is not None and (not isinstance(entrypoint, str) or not re.fullmatch(r"[A-Za-z0-9_./-]{1,200}", entrypoint)):
        raise ValueError("entrypoint: one program name or path")
    if network not in ("none", "bridge"):
        raise ValueError("network: none or bridge")
    if type(timeout) is not int or not 10 <= timeout <= 900:
        raise ValueError("timeout 10-900 seconds")
    if type(pull) is not bool:
        raise ValueError("pull must be boolean")
    return command


def docker_args(name, rid, image, command, entrypoint, network, pull):
    args = ["docker", "run", "--rm", "--name", name, "--label", "homelab-mcp.test=" + rid,
            "--pull", "missing" if pull else "never", "--network", network,
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m", "--memory", "1g", "--memory-swap", "1g",
            "--cpus", "1", "--pids-limit", "256", "--stop-timeout", "5"]
    if entrypoint:
        args += ["--entrypoint", entrypoint]
    return args + ["--", image, *command]


def request(host, image, command=None, entrypoint=None, network="none", timeout=300, pull=False):
    command = validate(host, image, command, entrypoint, network, timeout, pull)
    rid = secrets.token_urlsafe(24)
    body = {"image": image, "command": command, "entrypoint": entrypoint, "network": network, "timeout": timeout, "pull": pull,
            "name": NAME + re.sub(r"[^A-Za-z0-9]", "", rid)[:16].lower()}
    import latency_ops
    with core.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)", (rid, host, json.dumps(body), KIND, int(time.time()) + 3600, "queued", ""))
        latency_ops.enqueue(db, rid)
    return {"id": rid, "state": "queued", "host": host, "image": image, "container_name": body["name"], "approval": "none_required",
            "authority": "risk_profile:isolated_test_container (no mounts, no privileges, removed afterwards)",
            "next_step": "Call job_wait with this id; no card is needed and none will appear."}


def execute(action_id, host, raw):
    body = json.loads(raw)
    core.job_update(action_id, "running", {"image": body["image"], "container": body["name"], "network": body["network"]})
    args = docker_args(body["name"], action_id, body["image"], body["command"], body["entrypoint"], body["network"], body["pull"])
    started = time.monotonic()
    try:
        result = core.run(host, args, timeout=body["timeout"] + (300 if body["pull"] else 30))
    except Exception as exc:  # timeout or transport failure: still clean up below
        result = {"exit_code": None, "output": type(exc).__name__}
    seconds = round(time.monotonic() - started, 1)
    core.run(host, ["docker", "rm", "-f", body["name"]], timeout=30)
    left = core.run(host, ["docker", "ps", "-a", "--filter", "label=homelab-mcp.test=" + action_id, "--format", "{{.ID}}"], timeout=30)
    removed = left.get("exit_code") == 0 and not (left.get("output") or "").strip()
    code = result.get("exit_code")
    output = core.redact(result.get("output") or "")[-20000:]
    if "No such image" in output or "pull access denied" in output:
        outcome = "image_not_available"
    elif code == 0:
        outcome = "test_passed"
    elif code is None or (code == 124 and seconds >= body["timeout"]):
        outcome = "test_timed_out"
    else:
        outcome = "test_failed"
    verification = {"image": body["image"], "container": body["name"], "exit_code": code, "seconds": seconds,
                    "container_removed": removed, "isolation": "no mounts, network " + body["network"] + ", caps dropped, read-only root, 1 CPU/1 GiB"}
    return {"exit_code": code if code is not None else 124, "output": output, "outcome": outcome if removed else outcome + "_cleanup_unconfirmed",
            "verification": verification}
