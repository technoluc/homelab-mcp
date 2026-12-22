"""Behavioral contract snapshot of the public MCP surface (v0.13.1 Reliability, R0).

Captures, per client profile and protocol era, what a real FastMCP client sees:
tool names, input/output schemas, annotations, visibility metadata and
descriptions; resources, templates and prompts; the auth_check shape; and the
approval presentation (card, web review, server CLI, report path) of one
prepare-only action in a disposable ledger. No SSH, network, worker or secrets.

Run inside an image-equivalent tree (packaged widget artifacts present) so the
Control Center callbacks are part of the snapshot:

    python behavior_contract.py write tests/fixtures/behavior_contract_v0.13.0.json
    python behavior_contract.py check tests/fixtures/behavior_contract_v0.13.0.json

The golden file is the compatibility contract. Names, schemas, annotations,
metadata, visibility, approval routing and auth_check fields must stay equal;
description and prompt text may only change for entries listed in
TEXT_CHANGES_ALLOWED, each with its reason (R2.4/R2.5 text corrections).
"""
import asyncio
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

UI = "io.modelcontextprotocol/ui"
ERAS = ("legacy", "2026-07-28")
# (label, clientInfo.name, announces MCP Apps UI extension)
CLIENTS = (
    ("chatgpt_ui", "openai-mcp", True),
    ("chatgpt_info_only", "openai-mcp", False),
    ("claude_code", "claude-code", False),
    ("codex", "codex-mcp-client", False),
    ("claude_web_ui", "claude-ai", True),
    ("unknown", None, False),
)
SAMPLE_HOST = "node-a"  # tests/fixtures/homelab.json
SAMPLE_SCRIPT = "touch /tmp/homelab-approval-test"

# Text corrections reviewed for v0.13.1: key -> (reason, sha256 of the approved new text).
# Any other text change, or a further edit of these texts, fails until reviewed here.
TEXT_CHANGES_ALLOWED = {
    "secret_sink_link": (
        "v0.16.4 host parity + phase 7: managed hosts (configured or onboarded) with passwordless or password sudo",
        "ee252528aa942cb8005ef8e3ce30d9a108dc40556deb520722e657baf4a801d5"),
    "list_servers": (
        "v0.16 host parity (owner 20:44): list every managed host, configured and verified onboarded",
        "2e9ecd991c29ce8c7f0b7a9ca06040955349ad62dde24bff1ceca821dfd87842"),
    "ssh_exec": (
        "v0.16 host parity + redirect (owner 20:44): onboarded hosts equal; a script the read-only profile covers is redirected to readonly_exec_command",
        "c9cea4455ea69dd5482ca6cb62ca66f2e1bdc10e97f69c3b20ffe13620e50df2"),
    "sudo_exec": (
        "v0.16 host parity + redirect (owner 20:44): central sudo on onboarded hosts; read-only sudo diagnostics redirected to readonly_exec_command",
        "dcda337c352574be1e4a67abb1e2cdbc5415c5143b294ba9e8be79c491fa2e1a"),
    "prepare_host_onboarding": (
        "v0.16 Option S1 (owner decision): no sudo unless the owner switches on the central sudo password; Docker never",
        "f72da233e85677a685b9a79570d00fd49f9e8455065077ff771201491e5e59d3"),
    "prepare_container_action": (
        "v0.15: name the required full 64-character container ID (OpenBot acceptance: a name was refused); validation unchanged",
        "73e3b34879162b40c7bcd25390f836c5aba4344162250db5df57765139b77602"),
    "coolify_app_configure": (
        "v0.17 Coolify application lifecycle (owner 2026-12-21): optional settings for any Coolify application field, security-relevant fields flagged, secret fields refused",
        "b5b76f206d72a678f956183213b4fcaf5743ba06b8d5eaf9f949c93d33be9fec"),
    "cup_list_updates": (
        "R2.5: describe the fresh scan; drop the phantom host parameter; name the cached read",
        "1c433202a56ec5350b7a31ea955cecf6809fcfcb889ac66e71362edc32b2714d"),
    "prompt:homelab_status": (
        "R2.4: one follow-up path; RULES defer to the per-action approval instruction (report_default ends the turn, job_wait only when instructed, no channel = pending)",
        "1bba28e9b3d1fa8edbdb51351b85f5677c8800101647bdd0eb8a96d36b853ddd"),
    "prompt:homelab_diagnose": (
        "R2.4: one follow-up path; RULES defer to the per-action approval instruction (report_default ends the turn, job_wait only when instructed, no channel = pending)",
        "dcdbd6d04b8ef390547560b31a30c6b96971ab61347846537408f916b66ff07f"),
    "prompt:homelab_follow_job": (
        "R2.4: one follow-up path; RULES defer to the per-action approval instruction (report_default ends the turn, job_wait only when instructed, no channel = pending)",
        "762c159669378ed2b3bf768f52371239563fb05b2c8124ff915f6510fa0e5dce"),
    "prompt:homelab_upload": (
        "R2.4: one follow-up path; RULES defer to the per-action approval instruction (report_default ends the turn, job_wait only when instructed, no channel = pending)",
        "9cbd6874b28671fcd59d197cee9528ffadf7cab98082381dc7b33cefa7f6aef8"),
    "prompt:homelab_updates": (
        "R2.4: one follow-up path; RULES defer to the per-action approval instruction (ChatGPT report_default ends the turn); R2.5: read cached CUP results unless a fresh scan is asked; old scans reported as unknown",
        "33677cbbaca27d18f9c8d5fe51a4d78fa7ddd23a180ca7f196b1aa7b417ce9e6"),
}


# Additive surface reviewed for this candidate: "tool:<name>", "prompt:<name>", "resource:<uri>",
# "client_profile:<field>", "param:<tool>.<property>" (optional input property with a default) -> reason. Anything added without an entry fails, so nothing is added silently.
# Existing client_profile fields are still compared exactly.
ADDITIONS_ALLOWED = {
    "tool:homelab_overview": "v0.15 E4: one compact read-only status from the stored snapshot and job ledger (no SSH, no card); replaces five status calls",
    "tool:proxmox_guest_info": "v0.14 A1: read-only QEMU guest agent info on fixed GET endpoints (no exec/file-read)",
    "tool:proxmox_guest_check": "v0.14 A2: fixed read-only guest-agent profiles behind one central policy, default off",
    "tool:secret_sink_link": "v0.14 A4: owner-only entry into a centrally enabled built-in sink (default none); owner submit authorises one slot",
    "tool:secret_sink_status": "v0.14 A4: read-only slot status, never returns the value",
    "tool:prepare_secret_delivery": "v0.14 A5: card-bound provider-to-host delivery (Cloudflare tunnel token), off without central account, token file and sink",
    "tool:prepare_guest_service_action": "v0.14 A6: card-bound systemd restart in a QEMU guest via the agent, central HOMELAB_QGA_ACTIONS default off",
    "tool:prepare_host_onboarding": "v0.14 A3: one card onboards a guest (key via agent, pinned host key, nonce proof), HOMELAB_ONBOARDING default off, no sudo",
    "tool:prepare_host_offboarding": "v0.14 A3: card-bound revocation of an onboarded host",
    "tool:onboarded_hosts": "v0.14 A3: read-only registry listing",
    "tool:onboarded_host_check": "v0.14 A3: fixed read-only identity check (hostname, uptime) with the pinned key",
    "client_profile:oauth_client": "0.13.3: OAuth registration label (openbot/chatgpt/claude/loopback/other/unknown); presentation only",
    "client_profile:oauth_client_basis": "0.13.3: fixed basis 'oauth_registration' for oauth_client",
    "client_profile:elicitation_modes_declared": "0.16 research: elicitation modes the request declares ([], form, url); evidence only, nothing branches on it",
    "tool:coolify_app_sources": "v0.17: read-only Git source discovery (GitHub Apps, repositories, branches, deploy-key identities; no key material)",
    "tool:coolify_app_inspect": "v0.17: read-only application configuration without credentials, commands or values",
    "tool:coolify_app_provision": "v0.17: one card for create, configure, owner secret entry, deploy and verify of a Git application",
    "tool:coolify_app_clone": "v0.17: one card for clone, adjust, deploy and verify; secrets copied inside Coolify",
    "tool:coolify_app_delete": "v0.17: separate card for a controlled delete; data and backups kept by default",
    "tool:dns_record_status": "v0.18: read-only own/wildcard/none answer for one allowlisted hostname from the authoritative nameservers",
    "tool:coolify_app_dns_create": "v0.18: one card for one new DNS record of a saved application domain; never changes existing records",
    "param:coolify_app_configure.settings": "v0.17: optional settings (default none = unchanged behaviour) for any Coolify application field behind the same card",
    "param:job_progress.detail": "v0.15 E3: optional detail='full'|'compact' (default full = unchanged result); compact drops only repeated or bookkeeping fields",
    "param:job_wait.detail": "v0.15 E3: optional detail='full'|'compact' (default full = unchanged result); compact drops only repeated or bookkeeping fields",
}


def _input_schema_ok(name, golden_schema, current_schema):
    """Equal, or equal after removing reviewed optional properties ("param:<tool>.<name>").

    An addition passes only if it is listed, optional (never in "required"), has a default,
    and every golden property, the required list and all other keys stay exactly as they were."""
    if golden_schema == current_schema:
        return True
    if not isinstance(golden_schema, dict) or not isinstance(current_schema, dict):
        return False
    gprops, cprops = golden_schema.get("properties") or {}, current_schema.get("properties") or {}
    added = set(cprops) - set(gprops)
    if not added or set(gprops) - set(cprops):
        return False
    for prop in added:
        if f"param:{name}.{prop}" not in ADDITIONS_ALLOWED:
            return False
        if prop in (current_schema.get("required") or []) or "default" not in cprops[prop]:
            return False
    stripped = dict(current_schema, properties={k: v for k, v in cprops.items() if k not in added})
    if "properties" not in golden_schema and not stripped["properties"]:
        stripped.pop("properties")
    return stripped == golden_schema


def _text_ok(key, golden_text, current_text):
    if golden_text == current_text:
        return True
    entry = TEXT_CHANGES_ALLOWED.get(key)
    return bool(entry) and hashlib.sha256(current_text.encode()).hexdigest() == entry[1]

_HASH = re.compile(r"[a-f0-9]{64}")


def normalize(value):
    """Replace content-addressed artifact digests so the contract is about shape, not bytes."""
    if isinstance(value, str):
        return _HASH.sub("<sha256>", value)
    if isinstance(value, list):
        return [normalize(v) for v in value]
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in value.items()}
    return value


def shape(value):
    """Recursive key structure with JSON types, without values."""
    if isinstance(value, dict):
        return {k: shape(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [shape(value[0])] if value else []
    return type(value).__name__


def _dump(model):
    return json.loads(model.model_dump_json(by_alias=True, exclude_none=True))


async def _client_view(server, name, ui, era):
    from fastmcp import Client
    from mcp.client import advertise
    from mcp.types import Implementation
    kwargs = {"mode": era}
    if name:
        kwargs["client_info"] = Implementation(name=name, version="0.0.0-contract")
    if ui:
        kwargs["extensions"] = [advertise(UI, {"mimeTypes": ["text/html;profile=mcp-app"]})]
    async with Client(server.mcp, **kwargs) as client:
        tools = {}
        for t in await client.list_tools():
            d = _dump(t)
            tools[t.name] = {
                "title": d.get("title"),
                "description": d.get("description", ""),
                "inputSchema": d.get("inputSchema"),
                "outputSchema": d.get("outputSchema"),
                "annotations": d.get("annotations"),
                "meta": normalize(d.get("_meta")),
            }
        resources = sorted(normalize(str(r.uri)) for r in await client.list_resources())
        templates = sorted(str(getattr(t, "uri_template", None) or t.uriTemplate) for t in await client.list_resource_templates())
        prompts = {}
        for p in await client.list_prompts():
            args = {a.name: "sample" for a in (p.arguments or [])}
            if p.name == "homelab_updates":
                args = {}
            rendered = await client.get_prompt(p.name, args)
            text = "\n".join(getattr(m.content, "text", "") for m in rendered.messages)
            prompts[p.name] = {"arguments": [a.name for a in (p.arguments or [])], "text": text}
        auth = (await client.call_tool("auth_check", {})).structured_content
        action = await client.call_tool("ssh_exec", {"host": SAMPLE_HOST, "script": SAMPLE_SCRIPT})
        sc = action.structured_content
        approval = {
            "approval_primary": sc.get("approval_primary"),
            "approval": normalize(re.sub(r"[A-Za-z0-9_-]{32}", "<action_id>", sc.get("approval", ""))),
            "report_default": sc.get("report_default"),
            "channels": [{k: v for k, v in c.items() if k != "url"} for c in sc.get("approval_channels", [])],
            "has_approval_url": "approval_url" in sc,
            "nonce_in_meta": bool((action.meta or {}).get("approval_nonce")),
            "result_keys": sorted(sc.keys()),
        }
    return {
        "tools": tools,
        "resources": resources,
        "resource_templates": templates,
        "prompts": prompts,
        "auth_check": {
            "shape": shape({k: v for k, v in auth.items() if k != "tool_catalog"}),
            "client_profile": auth.get("client_profile"),
            "tool_catalog": {k: auth["tool_catalog"].get(k) for k in ("status", "count", "model_visible_count", "app_only_count", "recent_tools", "schema_markers")},
        },
        "approval": approval,
    }


def capture():
    """Snapshot of the server importable from the current directory."""
    sys.path.insert(0, os.getcwd())
    import runtime_security
    from pathlib import Path as _P
    out = {}
    with tempfile.TemporaryDirectory() as data:
        env = {**runtime_security.ENV, "XDG_DATA_HOME": data,
               "HOMELAB_CONFIG": os.environ.get("HOMELAB_CONFIG", "")}
        with patch.dict(os.environ, env, clear=True):
            import core
            with patch.object(core, "DATA", _P(data)):
                import server
                for era in ERAS:
                    for label, name, ui in CLIENTS:
                        out[f"{label}@{era}"] = asyncio.run(_client_view(server, name, ui, era))
    return out


def approval_matrix(snapshot):
    """approval_presentation for every observed client profile x UI/web flag combination."""
    import client_compat
    out = {}
    for key, view in sorted(snapshot.items()):
        prof = view["auth_check"]["client_profile"] or {}
        for ui_on in (True, False):
            for web_on in (True, False):
                r = client_compat.approval_presentation(
                    "<action_id>", prof, ui_enabled=ui_on, web_enabled=web_on,
                    approval_url="https://mcp.example.test/approve/x")
                out[f"{key}|ui={int(ui_on)}|web={int(web_on)}"] = {
                    "primary": r["approval_primary"],
                    "report_default": r["report_default"],
                    "available": [c["kind"] for c in r["approval_channels"] if c["available"]],
                    "text": r["approval"],
                }
    return out


def compact(snapshot):
    """Golden structure: shared tool definitions once, per-client deltas only."""
    defs = {}
    views = {}
    for key, view in snapshot.items():
        for name, tool in view["tools"].items():
            if name in defs and defs[name] != tool:
                raise AssertionError(f"Tool {name} differs between clients; contract assumes one definition")
            defs[name] = tool
        views[key] = {
            "visible_tools": sorted(view["tools"]),
            "resources": view["resources"],
            "resource_templates": view["resource_templates"],
            "prompts": view["prompts"],
            "auth_check": view["auth_check"],
            "approval": view["approval"],
        }
    return {"schema": 1, "tool_definitions": dict(sorted(defs.items())), "clients": views,
            "approval_matrix": approval_matrix(snapshot)}


def compare(golden, current):
    """Return a list of human-readable contract violations."""
    problems = []
    gdefs, cdefs = golden["tool_definitions"], current["tool_definitions"]
    for name in sorted(set(gdefs) - set(cdefs)):
        problems.append(f"tool removed: {name}")
    for name in sorted(set(cdefs) - set(gdefs)):
        if f"tool:{name}" not in ADDITIONS_ALLOWED:
            problems.append(f"tool added without ADDITIONS_ALLOWED entry: {name}")
    for name in sorted(set(gdefs) & set(cdefs)):
        g, c = gdefs[name], cdefs[name]
        for field in ("title", "inputSchema", "outputSchema", "annotations", "meta"):
            if field == "inputSchema" and _input_schema_ok(name, g.get(field), c.get(field)):
                continue
            if g.get(field) != c.get(field):
                problems.append(f"tool {name}: {field} changed")
        if not _text_ok(name, g.get("description", ""), c.get("description", "")):
            problems.append(f"tool {name}: description changed without matching TEXT_CHANGES_ALLOWED entry "
                            f"(sha256 {hashlib.sha256(c.get('description', '').encode()).hexdigest()})")
    for key, g in golden.get("approval_matrix", {}).items():
        c = current.get("approval_matrix", {}).get(key)
        if c is None:
            problems.append(f"approval matrix case missing: {key}")
            continue
        if {k: v for k, v in g.items() if k != "text"} != {k: v for k, v in c.items() if k != "text"}:
            problems.append(f"approval routing changed: {key}")
        elif not _text_ok("approval_presentation:" + key, g["text"], c["text"]):
            problems.append(f"approval text changed: {key}")
    for key in sorted(golden["clients"]):
        if key not in current["clients"]:
            problems.append(f"client view missing: {key}")
            continue
        g, c = golden["clients"][key], current["clients"][key]
        removed = sorted(set(g["visible_tools"]) - set(c["visible_tools"]))
        if removed:
            problems.append(f"{key}: tools no longer visible: {removed}")
        added_hidden = sorted(set(c["visible_tools"]) - set(g["visible_tools"]))
        for name in added_hidden:
            if name in gdefs:
                problems.append(f"{key}: existing tool newly visible: {name}")
        for field in ("resources", "resource_templates", "approval"):
            if field == "approval":
                ga, ca = dict(g[field]), dict(c[field])
                text_ok = _text_ok("approval_text:" + key, ga.get("approval", ""), ca.get("approval", ""))
                ga.pop("approval"), ca.pop("approval")
                if ga != ca:
                    problems.append(f"{key}: approval routing changed")
                if not text_ok:
                    problems.append(f"{key}: approval instruction text changed")
            else:
                if set(g[field]) - set(c[field]):
                    problems.append(f"{key}: {field} removed: {sorted(set(g[field]) - set(c[field]))}")
                for uri in sorted(set(c[field]) - set(g[field])):
                    if f"resource:{uri}" not in ADDITIONS_ALLOWED:
                        problems.append(f"{key}: {field} added without ADDITIONS_ALLOWED entry: {uri}")
        gp, cp = g["auth_check"]["client_profile"], c["auth_check"]["client_profile"]
        if not isinstance(cp, dict) or not isinstance(gp, dict) or {k: cp.get(k) for k in gp} != gp:
            problems.append(f"{key}: client profile changed")
        for extra in sorted(set(cp) - set(gp)) if isinstance(cp, dict) and isinstance(gp, dict) else ():
            if f"client_profile:{extra}" not in ADDITIONS_ALLOWED:
                problems.append(f"{key}: client profile field added without ADDITIONS_ALLOWED entry: {extra}")
        if not _shape_contains(c["auth_check"]["shape"], g["auth_check"]["shape"]):
            problems.append(f"{key}: auth_check lost or retyped fields")
        gt, ct = g["auth_check"]["tool_catalog"], c["auth_check"]["tool_catalog"]
        if gt["app_only_count"] != ct["app_only_count"] or gt["schema_markers"] != ct["schema_markers"]:
            problems.append(f"{key}: auth_check tool catalog markers changed")
        for name in sorted(set(c["prompts"]) - set(g["prompts"])):
            if f"prompt:{name}" not in ADDITIONS_ALLOWED:
                problems.append(f"{key}: prompt added without ADDITIONS_ALLOWED entry: {name}")
        for name, prompt in g["prompts"].items():
            cp = c["prompts"].get(name)
            if cp is None:
                problems.append(f"{key}: prompt removed: {name}")
            elif cp["arguments"] != prompt["arguments"]:
                problems.append(f"{key}: prompt {name} arguments changed")
            elif not _text_ok(f"prompt:{name}", prompt["text"], cp["text"]):
                problems.append(f"{key}: prompt {name} text changed without matching TEXT_CHANGES_ALLOWED entry "
                                f"(sha256 {hashlib.sha256(cp['text'].encode()).hexdigest()})")
    return problems


def _shape_contains(current, golden):
    """Every golden field still exists with the same type; additive fields are allowed."""
    if isinstance(golden, dict):
        return isinstance(current, dict) and all(k in current and _shape_contains(current[k], v) for k, v in golden.items())
    if isinstance(golden, list):
        return isinstance(current, list) and (not golden or (bool(current) and _shape_contains(current[0], golden[0])))
    # A None-typed golden value (e.g. an unset build id) may become a string, nothing else.
    return current == golden or (golden == "NoneType" and current == "str")


def main(argv):
    if len(argv) != 3 or argv[1] not in ("write", "check"):
        print(__doc__)
        return 2
    current = compact(capture())
    path = Path(argv[2])
    if argv[1] == "write":
        path.write_text(json.dumps(current, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {path}: {len(current['tool_definitions'])} tools, {len(current['clients'])} client views")
        return 0
    problems = compare(json.loads(path.read_text(encoding="utf-8")), current)
    for p in problems:
        print("CONTRACT:", p)
    print("PASS" if not problems else f"FAIL ({len(problems)})")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
