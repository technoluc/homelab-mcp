"""Coolify application environment configuration behind human approval.

Reads run through the existing fixed control-plane projection and never return
secret-looking values. Writes use the owner-configured provisioning API
credential inside an approved job only: non-secret environment set/unset and an
optional redeploy of exactly one application. No secret values in tool
arguments, results, reviews, logs or job details.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import time
from urllib.parse import urlsplit

import core
import coolify_ops as cf
import coolify_deployments as deployments
import coolify_provision as provision
from batch_ops import COOLIFY_SERVERS


KIND = "coolify_app_config"
MAX_CHANGES = 16
# Coolify generates these (magic variables, FQDN/URL/password helpers) or uses
# them internally; owner configuration happens in Coolify itself.
PROTECTED_PREFIX = ("SERVICE_", "COOLIFY_")
# Keys the running MCP needs to stay reachable and keep its identity.
SELF_PROTECTED = frozenset({"PUBLIC_URL", "DATA_DIR", "XDG_DATA_HOME", "HOSTS_FILE"})
DEPLOY_STATES_DONE = ("succeeded", "failed", "cancelled")

# A value is shown only if the key is not secret-looking, Coolify does not mark
# it shown-once, and the value itself is short, simple and not token-like.
# Infrastructure identifiers (Arcane agent ids, inventory address) are hidden
# too. Decided on the controller, so hidden values
# never leave Coolify.
PROJECTION = r'''
function mcp_app_env($a, $want) {
  $sensitive = '/(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY|CREDENTIALS?|COOKIE|AUTH|PRIVATE|SALT)(?:_|$)/';
  $infra_ids = '/^ARCANE_(?:AGENT_|INVENTORY_ADDRESS$)/';
  $rows = $a->environment_variables()->get();
  $items = []; $all = []; $other = [];
  foreach ($rows as $e) {
    $k = (string)$e->key; $v = (string)$e->value;
    $flags = ["literal"=>(bool)$e->is_literal, "multiline"=>(bool)$e->is_multiline,
              "shown_once"=>(bool)$e->is_shown_once,
              "buildtime"=>(bool)($e->is_buildtime ?? $e->is_build_time ?? false),
              "runtime"=>(bool)($e->is_runtime ?? true)];
    $line = json_encode([$k, $v, $flags], JSON_THROW_ON_ERROR);
    $all[] = $line;
    if (!array_key_exists($k, $want)) { $other[] = $line; }
    $show = !preg_match($sensitive, $k) && !preg_match($infra_ids, $k) && !$flags["shown_once"] && !$flags["multiline"]
      && preg_match('/\A[A-Za-z0-9_.\/:+,-]{0,128}\z/', $v) && !preg_match('/[A-Za-z0-9]{24,}/', $v);
    $item = ["key"=>$k, "uuid"=>$e->uuid, "flags"=>$flags, "empty"=>$v === "",
             "value"=>$show ? $v : null, "value_hidden"=>!$show];
    if (array_key_exists($k, $want)) {
      $w = $want[$k];
      $item["matches_requested"] = is_array($w) ? (isset($w["sha256"]) && hash_equals((string)$w["sha256"], hash("sha256", $v)))
        : ($w !== null && hash_equals((string)$w, $v));
    }
    $items[] = $item;
  }
  sort($all); sort($other);
  $domains = [];
  foreach (explode(",", (string)$a->fqdn) as $d) { if (trim($d) !== "") { $domains[] = trim($d); } }
  $raw = $a->docker_compose_domains; $compose = is_array($raw) ? $raw : json_decode((string)($raw ?? ""), true);
  if (is_array($compose)) { foreach ($compose as $svc) { if (is_array($svc)) { foreach (explode(",", (string)($svc["domain"] ?? "")) as $d) { if (trim($d) !== "") { $domains[] = trim($d); } } } } }
  return ["uuid"=>$a->uuid, "name"=>$a->name, "build_pack"=>$a->build_pack, "git_branch"=>$a->git_branch,
          "status"=>$a->status, "server_uuid"=>$a->destination?->server?->uuid,
          "server"=>$a->destination?->server?->name, "domains"=>array_values(array_unique($domains)),
          "destination_uuid"=>$a->destination?->uuid, "environment_uuid"=>$a->environment?->uuid,
          "preview_count"=>$a->environment_variables_preview()->count(),
          "env"=>$items, "env_digest"=>hash("sha256", implode("\n", $all)),
          "other_digest"=>hash("sha256", implode("\n", $other))];
}
'''


def observe(app_uuid, want=None):
    """want: {key: desired value or None}. Only compared on the controller."""
    cf.valid_uuid(app_uuid)
    encoded = base64.b64encode(json.dumps(want or {}).encode()).decode("ascii")
    code = (PROJECTION + r'$a=\App\Models\Application::with("destination.server")->where("uuid",'
            + json.dumps(app_uuid) + r')->firstOrFail(); $want=json_decode(base64_decode('
            + json.dumps(encoded) + r'),true,512,JSON_THROW_ON_ERROR); if(!is_array($want)){$want=[];} '
            + r'echo "MCP_JSON:".json_encode(mcp_app_env($a,$want),JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE)."\n";')
    s = cf.php_json(code)
    if not isinstance(s, dict) or s.get("uuid") != app_uuid or not isinstance(s.get("env"), list):
        raise RuntimeError("Coolify application identity not confirmed")
    return s


def non_secret_switch(key, value):
    """Owner switches whose name holds a secret word but whose value is a fixed, non-secret vocabulary."""
    if not isinstance(value, str):
        return False
    if re.fullmatch(r"[A-Z0-9_]+_(?:SECRET|TOKEN)_SOURCE", key):
        return value in ("env", "file")
    if key == "HOMELAB_SECRET_SINKS":
        import secret_sinks
        return all(x in secret_sinks.TEMPLATES for x in filter(None, (p.strip() for p in value.split(","))))
    return False


def host_for(server_uuid):
    hosts = [h for h, u in COOLIFY_SERVERS.items() if u == server_uuid and core.managed_host(h)]
    if len(hosts) != 1:
        raise ValueError("Application server has no confirmed Coolify host mapping")
    if COOLIFY_SERVERS.confirm(hosts[0]) != server_uuid:
        raise ValueError("Application server has no confirmed Coolify host mapping")
    return hosts[0]


def hostnames(domains):
    names = set()
    for d in domains:
        try:
            p = urlsplit(d if "://" in d else "https://" + d)
        except ValueError:
            continue
        if p.hostname:
            names.add(p.hostname.lower())
    return sorted(names)


def own_host():
    try:
        return (urlsplit(os.environ.get("PUBLIC_URL", "")).hostname or "").lower() or None
    except ValueError:
        return None


def self_check(s):
    """Is this the MCP's own application, and does its saved PUBLIC_URL fit?"""
    me = own_host()
    names = hostnames(s["domains"])
    is_self = bool(me) and me in names
    rows = {e["key"]: e for e in s["env"]}
    saved = rows.get("PUBLIC_URL")
    saved_host = None
    if saved and saved.get("value"):
        saved_host = hostnames([saved["value"]])[0] if hostnames([saved["value"]]) else None
    result = {"self_app": is_self, "domain_hosts": names}
    if is_self:
        result.update(server_public_host=me,
                      saved_public_url=("not_in_coolify_env" if saved is None else
                                        "hidden" if saved.get("value") is None else saved["value"]),
                      public_url_matches_domain=(saved_host in names) if saved_host else None,
                      redeploy_note="Een redeploy herstart deze MCP-server zelf; open kaarten en job_wait vallen kort weg.")
    return result


def public_view(s):
    view = {k: s[k] for k in ("uuid", "name", "build_pack", "git_branch", "status", "server", "server_uuid", "domains", "preview_count")}
    view["env"] = [{k: e[k] for k in ("key", "flags", "empty", "value", "value_hidden")} for e in s["env"]]
    view["env_count"] = len(s["env"])
    view["hidden_count"] = sum(1 for e in s["env"] if e["value_hidden"])
    try:
        view["host"] = host_for(s["server_uuid"])
    except ValueError:
        view["host"] = None
    view.update(self_check(s))
    view["note"] = ("Secret-looking, infrastructure-id (ARCANE_AGENT_*, ARCANE_INVENTORY_ADDRESS), shown-once, multiline or token-like values are never returned. "
                    "Change non-secret values with coolify_app_configure (human approval). Secrets: set them in Coolify yourself.")
    return view


def env_overview(app_uuid):
    return public_view(observe(app_uuid))


def check_key(key):
    if not isinstance(key, str) or not provision.ENV.fullmatch(key):
        raise ValueError("Invalid environment key " + repr(key)[:40])
    if key.startswith(PROTECTED_PREFIX):
        raise ValueError(key + " is generated or used by Coolify; change it in Coolify itself")
    return key


def settings_value(response, key):
    """Saved value of one Coolify field from GET /applications/{uuid}, or None if not readable."""
    if key == "domains":
        return hostnames([d for d in str(response.get("fqdn") or "").split(",") if d.strip()])
    nested = response.get("settings") if isinstance(response.get("settings"), dict) else {}
    value = response[key] if key in response else nested.get(key)
    return None if value is None else json.dumps(value, sort_keys=True)


def settings_match(key, wanted, saved):
    if key == "domains":
        return saved == hostnames([d for d in wanted.split(",") if d.strip()])
    if saved is None:
        return None
    if isinstance(wanted, bool) and saved in ("0", "1"):
        return wanted == (saved == "1")
    return saved == json.dumps(wanted, sort_keys=True) or (isinstance(wanted, (int, str)) and saved == json.dumps(str(wanted)))


def make_plan(app_uuid, set_env, unset, redeploy, timeout, settings=None):
    import coolify_app_lifecycle as lifecycle
    settings = lifecycle.check_settings(settings, frozenset({"instant_deploy"}))
    set_env = {} if set_env is None else set_env
    unset = [] if unset is None else unset
    if not isinstance(set_env, dict) or not isinstance(unset, list) or type(redeploy) is not bool:
        raise ValueError("Use set as object, unset as list and redeploy as boolean")
    if type(timeout) is not int or not 120 <= timeout <= 1800:
        raise ValueError("Timeout must be 120-1800 seconds")
    if len(set_env) + len(unset) > MAX_CHANGES:
        raise ValueError("At most sixteen environment changes")
    if not set_env and not unset and not redeploy and not settings:
        raise ValueError("No change requested")
    if len(set(unset)) != len(unset) or set(unset) & set(set_env):
        raise ValueError("A key can be set or unset once")
    for k, v in set_env.items():
        check_key(k)
        if provision.SENSITIVE.search(k) and not non_secret_switch(k, v):
            raise ValueError(k + " looks secret; never pass secret values in tool arguments. Set it in Coolify yourself")
        provision.config_literal(k, v)
    for k in unset:
        check_key(k)
    s = observe(app_uuid, {**{k: v for k, v in set_env.items()}, **{k: None for k in unset}})
    host = host_for(s["server_uuid"])
    check = self_check(s)
    if check["self_app"]:
        blocked = [k for k in unset if k in SELF_PROTECTED]
        if blocked:
            raise ValueError("Refused on the MCP's own application: unset " + ", ".join(blocked))
        if "PUBLIC_URL" in set_env and hostnames([set_env["PUBLIC_URL"]]) != [check["server_public_host"]]:
            raise ValueError("Refused on the MCP's own application: PUBLIC_URL must stay https://" + check["server_public_host"])
        for k in ("DATA_DIR", "XDG_DATA_HOME", "HOSTS_FILE"):
            if k in set_env:
                raise ValueError("Refused on the MCP's own application: " + k + " is fixed by the deployment")
        if "domains" in settings and check["server_public_host"] not in hostnames([d for d in settings["domains"].split(",") if d.strip()]):
            raise ValueError("Refused on the MCP's own application: domains must keep https://" + check["server_public_host"])
    rows = {}
    for e in s["env"]:
        rows.setdefault(e["key"], []).append(e)
    before = {}
    for k in list(set_env) + unset:
        found = rows.get(k, [])
        if len(found) > 1:
            raise ValueError(k + " exists more than once; reconcile in Coolify first")
        e = found[0] if found else None
        before[k] = {"exists": e is not None,
                     "value": None if e is None else e["value"],
                     "hidden": False if e is None else e["value_hidden"],
                     "uuid": None if e is None else e["uuid"],
                     "matches": bool(e and e.get("matches_requested"))}
    for k in unset:
        if not before[k]["exists"]:
            raise ValueError(k + " does not exist; nothing to unset")
        if not isinstance(before[k]["uuid"], str) or not cf.UUID.fullmatch(before[k]["uuid"]):
            raise ValueError(k + " has no confirmed Coolify identity")
    effective_set = {k: v for k, v in set_env.items() if not before[k]["matches"]}
    if not effective_set and not unset and not redeploy and not settings:
        raise ValueError("Configuration is already set; no action required")
    try:
        response = provision.request("GET", "/applications/" + app_uuid)
    except (provision.ApiError, ValueError):
        raise ValueError("The Coolify API credential could not read this application; nothing was prepared") from None
    if not isinstance(response, dict) or response.get("uuid") != app_uuid:
        raise ValueError("Coolify API application identity not confirmed")
    app = {k: s[k] for k in ("uuid", "name", "build_pack", "git_branch", "server", "server_uuid", "domains")}
    plan = {"operation": "configure", "host": host, "app": app, "set": dict(sorted(set_env.items())),
            "effective_set": dict(sorted(effective_set.items())), "unset": sorted(unset),
            "before": before, "env_digest": s["env_digest"], "other_digest": s["other_digest"],
            "redeploy": redeploy, "timeout": timeout, "self": check}
    if settings:  # absent otherwise, so cards prepared before settings existed still match
        plan.update(settings=settings, settings_before={k: settings_value(response, k) for k in settings},
                    security_fields=sorted(k for k in settings if k in lifecycle.SECURITY_FIELDS))
    return plan


def digest(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def checked(envelope):
    if (not isinstance(envelope, dict) or set(envelope) != {"plan", "fingerprint"}
            or digest(envelope["plan"]) != envelope["fingerprint"]):
        raise ValueError("Stored configuration scope mismatch")
    return envelope["plan"]


def shown(entry):
    if not entry["exists"]:
        return "(nieuw)"
    if entry["hidden"]:
        return "(bestaand, waarde verborgen)"
    return entry["value"] if entry["value"] != "" else "(leeg)"


def review(action_id, envelope):
    p = checked(envelope)
    a = p["app"]
    lines = [f"Applicatie: {a['name']} ({a['uuid']})", f"Server: {p['host']} ({a['server']})",
             f"Build: {a['build_pack']} · branch {a['git_branch']}",
             "Domeinen: " + (", ".join(a["domains"]) or "(geen)"), f"Scope SHA-256: {envelope['fingerprint']}", ""]
    if p["set"]:
        lines.append("Zetten (niet-geheim):")
        for k, v in p["set"].items():
            mark = "  (al zo, geen write)" if k not in p["effective_set"] else ""
            lines.append(f"  {k}: {shown(p['before'][k])} -> {v}{mark}")
    if p["unset"]:
        lines.append("Verwijderen:")
        for k in p["unset"]:
            lines.append(f"  {k}: {shown(p['before'][k])} -> (weg)")
    if p.get("settings"):
        lines.append("Instellingen:")
        for k, v in p["settings"].items():
            text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
            limit = 4000 if k in p["security_fields"] else 200
            text = text if len(text) <= limit else text[:limit] + f"… ({len(text)} tekens; volledige waarde valt onder de scope-hash)"
            lines.append(f"  {k}: {p['settings_before'][k] if p['settings_before'][k] is not None else '(niet leesbaar)'} -> {text}"
                         + ("  [beveiligingsrelevant]" if k in p["security_fields"] else ""))
    lines.append("Redeploy na opslaan: " + ("ja" if p["redeploy"] else "nee"))
    for f in p.get("earlier_failures", []):
        lines.append(f"Eerdere actie {f['action_id']} eindigde als {f['outcome']}; de stand hierboven is opnieuw gelezen.")
    if p["self"]["self_app"]:
        lines.append("")
        lines.append("LET OP: dit is de applicatie van deze MCP-server zelf.")
    impact = "Slaat uitsluitend deze wijzigingen op. Geen geheime waarden. Geen automatische rollback of retry."
    if p.get("security_fields"):
        impact += " Bevat beveiligingsrelevante velden: " + ", ".join(p["security_fields"]) + "."
    if p["redeploy"]:
        impact += " Daarna een redeploy van deze ene applicatie: de dienst is kort onbereikbaar en draait daarna met de nieuwe configuratie."
        if p["self"]["self_app"]:
            impact += (" Dit herstart de MCP-server zelf: open kaarten en job_wait vallen kort weg. De job meldt alleen dat de"
                       " deployment in de wachtrij staat; controleer daarna met coolify_deployment_status en auth_check.")
    else:
        impact += " Zonder redeploy merkt de draaiende dienst de wijziging pas bij de volgende deployment."
    title = ("Coolify-config + redeploy: " if p["redeploy"] and (p["effective_set"] or p["unset"] or p.get("settings"))
             else "Coolify-redeploy: " if p["redeploy"] else "Coolify-config: ") + a["name"]
    return {"id": action_id, "host": p["host"], "action": KIND, "title": title,
            "script": "\n".join(lines), "impact": impact, "operation": "configure_redeploy" if p["redeploy"] else "configure",
            "app_uuid": a["uuid"], "self_app": p["self"]["self_app"], "config_fingerprint": envelope["fingerprint"]}


def earlier_failures(app_uuid, limit=3):
    """Finished-but-failed actions for this app, shown on the new card."""
    rows = []
    with core.transaction() as db:
        for old_id, raw, result in db.execute(
                "SELECT id,container,result FROM actions WHERE action=? AND state='failed_or_unknown' ORDER BY rowid DESC", (KIND,)).fetchall():
            try:
                old = checked(json.loads(raw))
                outcome = json.loads(result or "{}").get("outcome", "unknown")
            except (ValueError, TypeError, AttributeError):
                continue
            if old["app"]["uuid"] == app_uuid:
                rows.append({"action_id": old_id, "outcome": str(outcome)[:64]})
            if len(rows) >= limit:
                break
    return rows


def prepare(app_uuid, set_env=None, unset=None, redeploy=False, timeout=900, settings=None):
    plan = make_plan(app_uuid, set_env, unset, redeploy, timeout, settings)
    previous = earlier_failures(app_uuid)
    if previous:
        plan["earlier_failures"] = previous
    envelope = {"plan": plan, "fingerprint": digest(plan)}
    token = secrets.token_urlsafe(24)
    expires = int(time.time()) + 600
    with core.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        # Only an action that can still run blocks a new one. A finished or
        # failed action never runs again; the new plan is built from freshly
        # read state, so it is a new decision, not a replay.
        for old_id, raw, state, old_expiry in db.execute(
                "SELECT id,container,state,expires FROM actions WHERE action=? AND state IN ('pending','queued','executing')", (KIND,)).fetchall():
            old = checked(json.loads(raw))
            if old["app"]["uuid"] == app_uuid and not (state == "pending" and old_expiry <= time.time()):
                raise ValueError("Open configuration action " + old_id + " for this application; approve, reject or let it expire first")
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                   (token, plan["host"], json.dumps(envelope), KIND, expires, "pending", ""))
    return {**review(token, envelope), "expires": expires}


def verified(p, s):
    rows = {}
    for e in s["env"]:
        rows.setdefault(e["key"], []).append(e)
    return (s["other_digest"] == p["other_digest"]
            and all(len(rows.get(k, [])) == 1 and rows[k][0].get("matches_requested") is True for k in p["set"])
            and all(k not in rows for k in p["unset"]))


def execute(action_id, envelope):
    p = checked(envelope)
    a = p["app"]
    details = {"title": review(action_id, envelope)["title"], "app_uuid": a["uuid"], "app": a["name"],
               "host": p["host"], "set_keys": sorted(p["set"]), "unset_keys": p["unset"],
               "redeploy": p["redeploy"], "self_app": p["self"]["self_app"], "fingerprint": envelope["fingerprint"]}

    def result(code, message, outcome):
        return {"exit_code": code, "output": message, "outcome": outcome, "verification": details}

    core.job_update(action_id, "preflight", details)
    try:
        fresh = make_plan(a["uuid"], p["set"], p["unset"], p["redeploy"], p["timeout"], p.get("settings"))
    except (provision.ApiError, ValueError, RuntimeError):
        return result(1, "Configuration preflight not confirmed (changed or already set); no write sent.", "blocked_preflight")
    if fresh != {k: v for k, v in p.items() if k != "earlier_failures"}:
        return result(1, "Application configuration changed after review; no write sent.", "blocked_scope_changed")

    try:
        if p.get("settings"):
            details["failed_step"] = "settings"
            core.job_update(action_id, "configuring", details)
            provision.request("PATCH", "/applications/" + a["uuid"], p["settings"])
            details["last_write"] = "settings"
            saved = provision.request("GET", "/applications/" + a["uuid"])
            checks = {k: settings_match(k, v, settings_value(saved, k)) for k, v in p["settings"].items()}
            details["settings_unreadable"] = sorted(k for k, ok in checks.items() if ok is None)
            details["settings_differ"] = sorted(k for k, ok in checks.items() if ok is False)
            if details["settings_differ"]:
                return result(1, "Saved settings differ from the card: " + ", ".join(details["settings_differ"])
                              + "; no redeploy. Inspect with coolify_app_inspect, no retry.", "configured_partial")
        if p["effective_set"]:
            details["failed_step"] = "set"
            core.job_update(action_id, "configuring", details)
            data = []
            for k, v in p["effective_set"].items():
                item = {"key": k, "value": v}
                if not p["before"][k]["exists"]:
                    item.update(is_literal=True, is_preview=False)
                data.append(item)
            provision.request("PATCH", "/applications/" + a["uuid"] + "/envs/bulk", {"data": data})
            details["last_write"] = "set"
        for k in p["unset"]:
            details["failed_step"] = "unset:" + k
            core.job_update(action_id, "configuring", details)
            provision.request("DELETE", "/applications/" + a["uuid"] + "/envs/" + p["before"][k]["uuid"])
            details["last_write"] = "unset:" + k
        details.pop("failed_step", None)
        core.job_update(action_id, "verifying", details)
        after = observe(a["uuid"], {**p["set"], **{k: None for k in p["unset"]}})
        if not verified(p, after):
            return result(1, "Saved environment not fully confirmed; inspect the application, no retry or rollback.", "configured_partial")
        details["env_verified"] = True
    except provision.ApiError as e:
        details["api_status"] = e.status
        step = "delete" if details.get("failed_step", "").startswith("unset") else "write"
        hint = ""
        if e.status in (401, 403):
            hint = (" The Coolify API token probably lacks the '" + step + "' permission; adjust it in Coolify"
                    " (Keys & Tokens), then prepare a new card.")
        return result(1, "Coolify API refused or did not confirm the " + step + (f" (HTTP {e.status})" if e.status else "")
                      + "; inspect the application, no automatic retry." + hint,
                      "configured_partial" if "last_write" in details else "write_refused")
    except (ValueError, RuntimeError):
        return result(1, "Configuration outcome not confirmed; inspect the application, no retry.", "configured_partial")

    unread = details.get("settings_unreadable") or []
    unread_text = "; settings not readable back, so not verified: " + ", ".join(unread) if unread else ""
    if not p["redeploy"]:
        if unread:
            return result(1, "Environment saved and verified" + unread_text + ". No redeploy requested.", "configured_unverified")
        core.job_update(action_id, "verified", details)
        return result(0, "Environment saved and verified. No redeploy requested; the running app uses it from its next deployment.", "configured_verified")

    try:
        core.job_update(action_id, "deployment", details)
        response = provision.request("POST", "/applications/" + a["uuid"] + "/start?force=false")
        deployment = response.get("deployment_uuid") if isinstance(response, dict) else None
        cf.valid_uuid(deployment)
        details["deployment_uuid"] = deployment
    except provision.ApiError as e:
        details["api_status"] = e.status
        return result(1, "Environment verified, but Coolify did not accept the redeploy" + (f" (HTTP {e.status})" if e.status else "") + ".", "redeploy_refused")
    except (ValueError, RuntimeError):
        return result(1, "Environment verified; redeploy submission not confirmed. Check coolify_list_deployments before any new attempt.", "redeploy_unconfirmed")

    if p["self"]["self_app"]:
        # The deployment replaces the container running this job. Report the
        # queued deployment now; verification happens after the restart.
        if not unread:
            core.job_update(action_id, "verified", details)
        return result(0, "Environment verified and redeploy of this MCP server queued (" + deployment
                      + ")" + unread_text + ". The server restarts shortly; check coolify_deployment_status and auth_check afterwards.", "redeploy_queued_self")

    deadline = time.monotonic() + p["timeout"]
    state = "unknown"
    while time.monotonic() < deadline:
        try:
            d = deployments.deployment_status(a["uuid"], deployment)
            state = d.get("deployment_state", "unknown")
            details["deployment_state"] = state
            core.job_update(action_id, "deployment", details)
        except (ValueError, RuntimeError):
            pass
        if state in DEPLOY_STATES_DONE:
            break
        time.sleep(5)
    if state != "succeeded":
        if state in ("failed", "cancelled"):
            return result(1, "Environment verified; deployment " + state + ". Read coolify_deployment_logs.", "deployment_failed")
        return result(124, "Environment verified; deployment not finished within the timeout. Check coolify_deployment_status.", "deployment_unconfirmed")
    try:
        after = observe(a["uuid"], {**p["set"], **{k: None for k in p["unset"]}})
        details["app_status"] = after["status"]
        if not verified(p, after) or not str(after["status"]).startswith("running"):
            return result(1, "Deployment finished, but status or environment is not confirmed (" + str(after["status"]) + ").", "deployed_unverified")
    except (ValueError, RuntimeError):
        return result(1, "Deployment finished; application status not confirmed.", "deployed_unverified")
    if unread:
        return result(1, "Deployment succeeded and the application reports " + str(after["status"]) + unread_text + ".", "deployed_unverified")
    core.job_update(action_id, "verified", details)
    return result(0, "Environment verified, deployment succeeded and the application reports " + str(after["status"]) + ".", "deployed_verified")
