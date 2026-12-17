"""Write transports for typed Proxmox VM provisioning.

The route is chosen and stored in the plan before approval. Execution uses
only that route: no fallback to another transport after a refusal or an
uncertain result. Reads for reconciliation and postflight always use the
existing inventory API token, independent of the write channel.

Transports expose only fixed operations with validated arguments:
storage list, bridge list, full clone, fixed cloud-init configuration.
"""
import json
import re
from urllib.parse import quote

import core
import proxmox_ops as pve

NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
STORAGE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
BRIDGE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,14}\Z")
MARKER = re.compile(r"homelab-mcp-action:[A-Za-z0-9_-]{32}\Z")
ROUTES = ("api", "ssh")

# There is no application authorization for root SSH as a Proxmox write
# backend. AGENTS.md forbids mandatory root SSH; the documented temporary
# bootstrap key is scheduled for removal and is not an application route.
# Enabling requires a reviewed code change plus owner decision, never an
# environment variable, model argument or inferred configuration.
SSH_WRITE_AUTHORIZED = False


def ssh_route(node):
    """Report whether a pre-authorized SSH write route exists for this node."""
    missing = []
    if not isinstance(node, str) or not NODE.fullmatch(node):
        return {"status": "unavailable", "missing": ["valid_node"]}
    if node not in core.HOSTS:
        # hosts.json lists only Docker hosts; no Proxmox node identity/user.
        missing.append("ssh_host_identity")
        # Proxmox nodes are not on Tailscale; core.ssh_command has no jump host.
        missing.append("network_route")
        # A configured alias would get StrictHostKeyChecking against the
        # private /ssh/known_hosts; for Proxmox nodes no pinned entry is known.
        missing.append("pinned_host_key")
    if not SSH_WRITE_AUTHORIZED:
        missing.append("application_authorization")
    return {"status": "available" if not missing else "unavailable", "missing": missing}


def _vmid(value):
    if type(value) is not int or not 100 <= value <= 999999999:
        raise ValueError("Ongeldige VMID")
    return str(value)


def clone_argv(template_vmid, vmid, name, storage, mark):
    if not NAME.fullmatch(name) or not STORAGE.fullmatch(storage) or not MARKER.fullmatch(mark):
        raise ValueError("Ongeldige kloonparameters")
    return ["qm", "clone", _vmid(template_vmid), _vmid(vmid), "--name", name, "--full", "1",
            "--storage", storage, "--description", mark]


def set_argv(vmid, cores, memory_mib, ciuser, ipconfig0, bridge):
    if (type(cores) is not int or type(memory_mib) is not int or ciuser != "ubuntu" or ipconfig0 != "ip=dhcp"
            or not BRIDGE.fullmatch(bridge)):
        raise ValueError("Ongeldige configuratieparameters")
    # The public key is passed on stdin, never on the command line.
    return ["qm", "set", _vmid(vmid), "--cores", str(cores), "--memory", str(memory_mib), "--ciuser", ciuser,
            "--ipconfig0", ipconfig0, "--net0", "virtio,bridge=" + bridge, "--sshkeys", "/dev/stdin"]


def list_argv(node, kind):
    if not NODE.fullmatch(node) or kind not in ("storage", "network"):
        raise ValueError("Ongeldige leesopdracht")
    if kind == "storage":
        return ["pvesh", "get", f"/nodes/{node}/storage", "--content", "images", "--enabled", "1", "--output-format", "json"]
    return ["pvesh", "get", f"/nodes/{node}/network", "--type", "any_bridge", "--output-format", "json"]


class ApiTransport:
    """Existing provisioning-token API route (unchanged behaviour)."""
    route = "api"

    def __init__(self, provision):
        self.provision = provision

    def listing(self, node, kind):
        path = f"/api2/json/nodes/{node}/storage?content=images&enabled=1" if kind == "storage" else f"/api2/json/nodes/{node}/network?type=any_bridge"
        return pve._request(self.provision, "GET", path)

    def clone(self, node, plan):
        p = plan["params"]
        submitted = pve._request(self.provision, "POST", f"/api2/json/nodes/{node}/qemu/{p['template_vmid']}/clone", form={
            # Same-node full clone only; no target node, no linked clone.
            "newid": p["vmid"], "name": p["name"], "storage": p["storage"],
            "full": 1, "description": plan["marker"]})
        if submitted.get("http_status") in (401, 403):
            return {"state": "denied"}
        task = submitted.get("data") if submitted.get("status") == "ok" else None
        return {"state": "task", "task": task} if isinstance(task, str) else {"state": "uncertain"}

    def configure(self, node, plan):
        p = plan["params"]
        configured = pve._request(self.provision, "PUT", f"/api2/json/nodes/{node}/qemu/{p['vmid']}/config", form={
            "cores": p["cores"], "memory": p["memory_mib"], "ciuser": p["ciuser"],
            # Proxmox requires the sshkeys value itself to be URL-encoded.
            "sshkeys": quote(p["ssh_key"] + "\n", safe=""), "ipconfig0": p["ipconfig0"],
            "net0": "virtio,bridge=" + p["bridge"]})
        if configured.get("http_status") in (401, 403):
            return "denied"
        return "ok" if configured.get("status") == "ok" else "uncertain"


class SshTransport:
    """Fixed qm/pvesh argv through an injected runner; no free shell.

    runner(argv, stdin_text, timeout) -> {"exit_code": int, "output": str}.
    No production runner exists: ssh_route() reports what is missing.
    """
    route = "ssh"

    def __init__(self, runner):
        self.runner = runner

    def listing(self, node, kind):
        result = self.runner(list_argv(node, kind), None, 30)
        if result.get("exit_code") != 0:
            return {"status": "failed", "reason": "ssh_read_failed"}
        try:
            value = json.loads(result.get("output", ""))
        except ValueError:
            return {"status": "unknown", "reason": "invalid_response"}
        return {"status": "ok", "data": value}

    def clone(self, node, plan):
        p = plan["params"]
        result = self.runner(clone_argv(p["template_vmid"], p["vmid"], p["name"], p["storage"], plan["marker"]), None, 900)
        # qm clone is synchronous. Any non-zero exit (including SSH 255 and a
        # possible refusal) is uncertain: reconcile by marker, never resubmit.
        return {"state": "done"} if result.get("exit_code") == 0 else {"state": "uncertain"}

    def configure(self, node, plan):
        p = plan["params"]
        result = self.runner(set_argv(p["vmid"], p["cores"], p["memory_mib"], p["ciuser"], p["ipconfig0"], p["bridge"]),
                             p["ssh_key"] + "\n", 120)
        return "ok" if result.get("exit_code") == 0 else "uncertain"


def production_ssh_runner(node):
    """No authorized production runner exists; see ssh_route()."""
    return None


def select(route, node, provision, ssh_runner=None):
    """Return (transport, missing) for the route fixed in the plan."""
    if route == "api":
        return (ApiTransport(provision), []) if provision is not None else (None, ["provisioning_token"])
    if route == "ssh":
        status = ssh_route(node)
        runner = ssh_runner or production_ssh_runner(node)
        if status["status"] != "available" or runner is None:
            return None, status["missing"] or ["ssh_runner"]
        return SshTransport(runner), []
    return None, ["valid_route"]
