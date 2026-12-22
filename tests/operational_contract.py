"""Operational behavior contract (characterization, v0.13.0 baseline).

Complements behavior_contract.py (tool metadata, prompts and approval
presentation per client) with the decisions that make an action card-free or
card-bound, all captured without infrastructure:

- approval_path: for every @mcp.tool in the root modules, whether it can return an
  approval card (calls card()/shell_card()) or acts directly (read or
  card-free routine), from the source AST;
- readonly_profile: the server-validated read-only shell profile over a fixed
  command corpus and host kinds: accepted (exact argv, elevation, timeout sent
  to core.run) or refused (message);
- risk_for: the risk label of every action type and operation;
- safe_diagnostics: the fixed diagnostic commands.

Generate:  HOMELAB_CONFIG=tests/fixtures/homelab.json python3 tests/operational_contract.py generate OUT [SRC]
Compare:   HOMELAB_CONFIG=tests/fixtures/homelab.json python3 tests/operational_contract.py check GOLDEN [SRC]
SRC is the source tree to characterize (default: the repository of this file).
Only synthetic fixture hosts are used.
"""
import ast
import json
import sys
from pathlib import Path
from unittest.mock import patch

CORPUS = [
    "uptime", "ls -la /var/log", "cat /var/log/syslog | tail -n 50", "grep -i error /var/log/syslog | head -n 20",
    "journalctl -u nginx.service --no-pager -n 20", "journalctl --vacuum-time=1d", "systemctl status nginx",
    "systemctl restart nginx", "df -h | sort -k5", "du -sh /srv", "ps aux", "ss -tlnp", "ip route", "dmesg | tail",
    "docker ps", "docker ps -a --format '{{.Names}}'", "docker stats", "docker stats --no-stream",
    "docker inspect web", "docker inspect --format '{{.State.Status}}' web", "docker inspect --format '{{.Config.Env}}' web",
    "docker logs --tail 20 web", "docker rm web", "docker exec web ls", "timeout 5 ls /", "timeout x ls",
    "find / -name x", "find / -name x -delete", "find / -exec cat {} +", "sed -n 1,5p /etc/hosts", "sed -i s/a/b/ /etc/hosts",
    "awk '{print $1}' /etc/hosts", "tee /tmp/x", "curl https://example.org", "rm -rf /tmp/x", "cat ~/.ssh/id_rsa",
    "cat /etc/shadow", "cat .env", "ls; id", "echo $(id)", "ls `id`", "ls 'a;b'", "ls > /tmp/x", "/bin/ls",
    "sudo ls", "kill 1", "env", "cat a | b | c | d | e | f | g | h | i", "ls ||| x", "a" * 2001, "ls\nid",
    "openssl x509 -in cert.pem -noout -text", "stat /etc/hosts", "wc -l /etc/hosts", "jq . /tmp/a.json",
]
HOST_CASES = [("node-a", False, None), ("node-a", True, None), ("node-a", False, "web"), ("qnap", False, None),
              ("qnap", True, None), ("pve-1", False, None), ("unknown-host", False, None)]
RISK_ACTIONS = [
    {"action": "test_container"}, {"action": "app_routine"}, {"action": "file_upload"}, {"action": "file_download"},
    {"action": "file_page"}, {"action": "coolify_provision", "operation": "configure"},
    {"action": "coolify_provision", "operation": "apply_config"}, {"action": "coolify_provision", "operation": "create"},
    {"action": "coolify_app_config", "operation": "configure_redeploy"}, {"action": "coolify_app_config", "operation": "configure"},
    {"action": "coolify_update"}, {"action": "coolify_batch_update"},
    *({"action": "proxmox_power", "operation": op} for op in ("start", "shutdown", "reboot", "stop", "other")),
    {"action": "proxmox_vm_create"}, {"action": "container_remove"}, {"action": "start"}, {"action": "stop"},
    {"action": "restart"}, {"action": "shell"}, {"action": "unknown"},
]


def approval_paths(src):
    """Every @mcp.tool in the root modules (nested registrations included)."""
    out = {}
    for path in sorted(Path(src).glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            decorators = [d for d in node.decorator_list if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                          and d.func.attr == "tool" and isinstance(d.func.value, ast.Name) and d.func.value.id == "mcp"]
            if not decorators:
                continue
            name = next((k.value.value for k in decorators[0].keywords if k.arg == "name" and isinstance(k.value, ast.Constant)), node.name)
            calls = {c.func.id if isinstance(c.func, ast.Name) else c.func.attr
                     for c in ast.walk(node) if isinstance(c, ast.Call) and isinstance(c.func, (ast.Name, ast.Attribute))}
            out[name] = "card" if calls & {"card", "shell_card"} else "direct"
    return dict(sorted(out.items()))


def readonly_profile(src):
    import core
    import readonly_exec
    hosts = {"pve-1": next(iter(core.PVE_HOSTS), "pve-1")}
    out = {}
    for host, elevate, container in HOST_CASES:
        real = hosts.get(host, host)
        for command in CORPUS:
            sent = []
            def fake_run(h, args, elevate=False, timeout=30, **kw):
                sent.append({"args": list(args), "elevate": elevate, "timeout": timeout})
                return {"exit_code": 0, "output": ""}
            key = f"{host}|elevate={elevate}|container={container}|{command[:80]}"
            try:
                with patch.object(core, "run", side_effect=fake_run):
                    readonly_exec.run(real, command, elevate, 30, container)
                out[key] = {"accepted": sent}
            except ValueError as exc:
                out[key] = {"refused": str(exc).replace(real, "<host>")}
    return out


def capture(src):
    src = Path(src).resolve()
    sys.path.insert(0, str(src))
    import core
    return {
        "approval_path": approval_paths(src),
        "readonly_profile": readonly_profile(src),
        "risk_for": {json.dumps(a, sort_keys=True): core.risk_for(dict(a)) for a in RISK_ACTIONS},
        "safe_diagnostics": core.SAFE,
    }


def compare(golden, current):
    diffs = []
    for section, expected in golden.items():
        got = current.get(section)
        if got is None:
            diffs.append(f"{section}: missing")
            continue
        for key in sorted(set(expected) | set(got)):
            if key not in got:
                diffs.append(f"{section}: removed {key}")
            elif key not in expected:
                diffs.append(f"{section}: added {key} (record it in ADDITIONS_ALLOWED)")
            elif expected[key] != got[key]:
                diffs.append(f"{section}: changed {key}")
    return diffs


ADDITIONS_ALLOWED = {
    # "approval_path:<tool>": "reason",
    "approval_path:homelab_overview": "direct: read-only composite of the stored snapshot and the job ledger, no SSH, no card",
    # v0.14 candidate, reviewed 2026-12-18 (design doc: docs/design/v0.14-autonomous-infrastructure.md).
    "approval_path:proxmox_guest_info": "direct: fixed guest-agent read endpoints, no exec; one central switch (HOMELAB_QGA_INFO), deny tag respected",
    "approval_path:proxmox_guest_check": "direct: five fixed read-only profiles inside the verified identity scope",
    "approval_path:onboarded_hosts": "direct: registry listing, no guest or host contact",
    "approval_path:onboarded_host_check": "direct: fixed hostname/uptime over the pinned key; address follow needs verified identity",
    "approval_path:secret_sink_link": "direct: reserves one owner slot; the owner's own submit on the Authentik page writes",
    "approval_path:secret_sink_status": "direct: slot state only, never the value",
    "approval_path:prepare_host_onboarding": "card: new SSH access (security/access change)",
    "approval_path:prepare_host_offboarding": "card: revokes access",
    "approval_path:prepare_secret_delivery": "card: provider secret written to a host",
    "approval_path:prepare_guest_service_action": "card: service restart inside a guest (interruption)",
    # v0.17 Coolify application lifecycle (docs/design/v0.17-coolify-app-lifecycle.md), owner approval 2026-12-21.
    "approval_path:coolify_app_sources": "direct: GitHub Apps, repositories, branches and deploy-key identities, no key material",
    "approval_path:coolify_app_inspect": "direct: application configuration projection without credentials, commands or values",
    "approval_path:coolify_app_provision": "card: new application, deployment and possible public exposure (one card per bounded workflow)",
    "approval_path:coolify_app_clone": "card: new application with copied secrets, deployment and possible public exposure",
    "approval_path:coolify_app_delete": "card: destructive delete, always its own card",
    "approval_path:dns_record_status": "direct: DNS lookup and Coolify zone names, no token value",
    "approval_path:coolify_app_dns_create": "card: new public DNS record; existing records never changed",
}


def filtered(diffs):
    return [d for d in diffs if not any(d == f"{k.split(':', 1)[0]}: added {k.split(':', 1)[1]} (record it in ADDITIONS_ALLOWED)"
                                        for k in ADDITIONS_ALLOWED)]


if __name__ == "__main__":
    cmd, path = sys.argv[1], sys.argv[2]
    src = sys.argv[3] if len(sys.argv) > 3 else Path(__file__).resolve().parents[1]
    data = capture(src)
    if cmd == "generate":
        Path(path).write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
        print({k: len(v) for k, v in data.items()})
    else:
        problems = filtered(compare(json.loads(Path(path).read_text()), json.loads(json.dumps(data))))
        print("\n".join(problems) or "operational contract: no differences")
        sys.exit(1 if problems else 0)
