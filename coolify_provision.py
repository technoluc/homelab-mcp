"""Approval-bound custom Compose provisioning on the existing Coolify controller.

The first slice is deliberately limited to image-only, private Compose stacks
and non-secret configuration. API credentials come from owner-configured
runtime environment or the existing private mount. No credential is accepted
in a tool argument.
"""
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import time
from urllib.parse import urlsplit

import yaml

import core
import coolify_ops as cf
from batch_ops import COOLIFY_SERVERS
from inventory_secrets import read_secret


KIND = "coolify_provision"
MAX_COMPOSE = 16384
MAX_RESPONSE = 2 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .@_-]{0,79}\Z")
PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")
ENV = re.compile(r"[A-Z_][A-Z0-9_]{0,79}\Z")
SENSITIVE = re.compile(r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY|CREDENTIALS?|COOKIE|AUTH)(?:_|$)")
LITERAL = re.compile(r"[A-Za-z0-9_./:+,-]{0,256}\Z")
REFERENCE = re.compile(r"\$\{([A-Z_][A-Z0-9_]{0,79})(?::-(.*))?\}\Z")
IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,511}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
PORT = re.compile(r"127\.0\.0\.1:([0-9]{1,5}):([0-9]{1,5})(?:/tcp)?\Z")
FIELDS = {"image", "restart", "environment", "volumes", "ports", "expose",
          "shm_size", "stop_grace_period", "logging"}


class ApiError(RuntimeError):
    """No response bodies, endpoint, token or upstream exception text."""
    def __init__(self, status=None):
        self.status = status
        super().__init__("Coolify API request not confirmed" if status is None
                         else f"Coolify API HTTP {status}")


def config():
    try:
        # Explicit runtime token selects the complete environment credential pair.
        # Never combine an environment token with a file URL, or silently fall
        # back after an invalid environment configuration.
        token = os.getenv("COOLIFY_API_TOKEN", "")
        if token:
            url = os.getenv("COOLIFY_API_URL", "")
        else:
            url = read_secret("file", "", "coolify-api-url")
            token = read_secret("file", "", "coolify-provision-token")
        p = urlsplit(url)
        if (p.scheme != "https" or not p.hostname or p.username or p.password
                or p.path.rstrip("/") not in ("", "/api/v1") or p.query or p.fragment
                or p.port not in (None, 443) or not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", p.hostname)
                or not re.fullmatch(r"[A-Za-z0-9|_-]{16,256}", token)):
            raise ValueError()
        return p.hostname, token
    except (ValueError, OSError):
        raise ValueError("Coolify provisioning credential is missing or unsafe") from None


def request(method, path, body=None):
    """Internal fixed callers only; normal CA/hostname validation, no redirect."""
    host, token = config()
    connection = http.client.HTTPSConnection(host, 443, timeout=30,
                                             context=ssl.create_default_context())
    try:
        encoded = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        connection.request(method, "/api/v1" + path, body=encoded,
                           headers={"Authorization": "Bearer " + token,
                                    "Accept": "application/json",
                                    "Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status not in (200, 201):
            raise ApiError(response.status)
        if "application/json" not in response.getheader("Content-Type", "").lower():
            raise ApiError()
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ApiError()
        return json.loads(raw)
    except ApiError:
        raise
    except (OSError, ValueError, http.client.HTTPException):
        raise ApiError() from None
    finally:
        connection.close()


def target(host, project_uuid=None, environment_uuid=None, destination_uuid=None):
    if not core.managed_host(host) or host not in COOLIFY_SERVERS:
        raise ValueError("Host has no confirmed Coolify server mapping")
    for value in (project_uuid, environment_uuid, destination_uuid):
        if value is not None:
            cf.valid_uuid(value)
    server_uuid = COOLIFY_SERVERS.confirm(host)
    matches = []
    for group in cf.list_provision_targets()["groups"]:
        for s in group["servers"]:
            if s["uuid"] != server_uuid or not s["can_host_resources"]:
                continue
            for p in group["projects"]:
                if project_uuid is not None and p["uuid"] != project_uuid:
                    continue
                for e in p["environments"]:
                    if environment_uuid is not None and e["uuid"] != environment_uuid:
                        continue
                    for d in s["destinations"]:
                        if destination_uuid is not None and d["uuid"] != destination_uuid:
                            continue
                        matches.append({"host": host, "server_uuid": server_uuid, "server": s["name"],
                                        "project_uuid": p["uuid"], "project": p["name"],
                                        "environment_uuid": e["uuid"], "environment": e["name"],
                                        "destination_uuid": d["uuid"], "destination": d["name"]})
    if len(matches) != 1:
        raise ValueError("Coolify placement is missing or ambiguous; use coolify_list_targets")
    return matches[0]


def access_check(t):
    env = request("GET", "/projects/" + t["project_uuid"] + "/" + t["environment_uuid"])
    server = request("GET", "/servers/" + t["server_uuid"])
    if (not isinstance(env, dict) or env.get("uuid") != t["environment_uuid"]
            or not isinstance(server, dict) or server.get("uuid") != t["server_uuid"]):
        raise ValueError("Coolify API target identity not confirmed")


OBSERVE = r'''
function mcp_provision_observe($s) {
    $envs=$s->environment_variables()->orderBy("id")->limit(201)->get();
    if($envs->count()>200){throw new \RuntimeException("Environment limit");}
    $apps=$s->applications()->orderBy("name")->limit(33)->get();
    $dbs=$s->databases()->orderBy("name")->limit(33)->get();
    if($apps->count()+$dbs->count()>32){throw new \RuntimeException("Component limit");}
    // Hash only ciphertext and flags; no cleartext value leaves Coolify.
    $state=$envs->map(fn($e)=>[$e->uuid,$e->key,$e->getRawOriginal("value"),
        $e->is_literal,$e->is_multiline,$e->is_shown_once,$e->is_preview,
        $e->is_runtime,$e->is_buildtime])->values()->all();
    return ["uuid"=>$s->uuid,"name"=>$s->name,"server_uuid"=>$s->server?->uuid,
        "project_uuid"=>$s->environment?->project?->uuid,"environment_uuid"=>$s->environment?->uuid,
        "destination_uuid"=>$s->destination?->uuid,
        "compose_hash"=>hash("sha256",(string)$s->docker_compose_raw),
        "generated_hash"=>hash("sha256",(string)$s->docker_compose),
        "env_hash"=>hash("sha256",json_encode($state,JSON_THROW_ON_ERROR)),
        "applications"=>$apps->pluck("name")->values()->all(),
        "databases"=>$dbs->pluck("name")->values()->all(),
        "has_domains"=>$apps->contains(fn($a)=>filled($a->fqdn)),
        "public_databases"=>$dbs->contains(fn($d)=>(bool)$d->is_public),
        "status"=>(string)$s->status];
}
'''


def observe(uuid):
    cf.valid_uuid(uuid)
    result = cf.php_json(OBSERVE + r'$s=\App\Models\Service::whereUuid(' + json.dumps(uuid)
                         + r')->firstOrFail(); echo "MCP_JSON:".json_encode(mcp_provision_observe($s),JSON_THROW_ON_ERROR)."\n";')
    if not isinstance(result, dict) or result.get("uuid") != uuid:
        raise ValueError("Coolify service identity not confirmed")
    for key in ("server_uuid", "project_uuid", "environment_uuid", "destination_uuid"):
        cf.valid_uuid(result.get(key))
    for key in ("compose_hash", "generated_hash", "env_hash"):
        if not isinstance(result.get(key), str) or not HASH.fullmatch(result[key]):
            raise ValueError("Coolify configuration fingerprint not confirmed")
    for key in ("applications", "databases"):
        if not isinstance(result.get(key), list) or not all(isinstance(n, str) and PART.fullmatch(n) for n in result[key]):
            raise ValueError("Coolify component inventory not confirmed")
    if len(result["applications"] + result["databases"]) > 32:
        raise ValueError("Coolify component inventory too large")
    if not isinstance(result.get("status"), str) or type(result.get("has_domains")) is not bool or type(result.get("public_databases")) is not bool:
        raise ValueError("Coolify exposure not confirmed")
    return result


def provision_status(host, reference_service_uuid=None):
    if host not in COOLIFY_SERVERS:
        raise ValueError("Host has no confirmed Coolify mapping")
    info = {"host": host, "server_uuid": COOLIFY_SERVERS[host],
            "credential_configured": False, "api_read_verified": False}
    try:
        config()
        info["credential_configured"] = True
    except ValueError:
        pass
    if reference_service_uuid is not None:
        s = observe(reference_service_uuid)
        t = target(host, s["project_uuid"], s["environment_uuid"], s["destination_uuid"])
        if s["server_uuid"] != t["server_uuid"]:
            raise ValueError("Reference service is not on the selected host")
        info["target"] = t
        if info["credential_configured"]:
            try:
                access_check(t)
                info["api_read_verified"] = True
            except (ApiError, ValueError):
                info["api_read_verified"] = False
    return info


class UniqueLoader(yaml.SafeLoader):
    pass


def unique_mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result:
            raise ValueError("Compose mapping keys must be unique strings")
        result[key] = loader.construct_object(value_node)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def env_key(key):
    if (not isinstance(key, str) or not ENV.fullmatch(key) or SENSITIVE.search(key)
            or key.startswith("SERVICE_")):
        raise ValueError("Only non-secret, non-magic environment keys supported")
    return key


def literal(value):
    if not isinstance(value, str) or not LITERAL.fullmatch(value) or "://" in value:
        raise ValueError("Only simple non-secret configuration values supported")
    return value


def validate_compose(raw, env, *, config_urls=False):
    if not isinstance(raw, str) or not 1 <= len(raw.encode()) <= MAX_COMPOSE or "\x00" in raw:
        raise ValueError("Invalid Compose size or encoding")
    if not isinstance(env, dict) or len(env) > 40:
        raise ValueError("Invalid environment mapping")
    for key, value in env.items():
        env_key(key)
        config_literal(key, value) if config_urls else literal(value)
    try:
        if any(isinstance(t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken, yaml.tokens.TagToken))
               for t in yaml.scan(raw)):
            raise ValueError("Compose anchors, aliases and tags not supported")
        doc = yaml.load(raw, Loader=UniqueLoader)
    except yaml.YAMLError:
        raise ValueError("Invalid Compose YAML") from None
    if not isinstance(doc, dict) or set(doc) - {"services", "volumes"}:
        raise ValueError("Only image-only Compose with local named volumes is supported")
    services = doc.get("services")
    volumes = doc.get("volumes", {})
    if not isinstance(services, dict) or not 1 <= len(services) <= 16 or not isinstance(volumes, dict):
        raise ValueError("Invalid Compose services or volumes")
    if len(volumes) > 32 or any(not PART.fullmatch(k) or v not in (None, {}) for k, v in volumes.items()):
        raise ValueError("Only plain local named volumes supported")
    referenced = set()
    for name, spec in services.items():
        if not PART.fullmatch(name) or not isinstance(spec, dict) or set(spec) - FIELDS:
            raise ValueError("Unsupported Compose service field; no privileged, bind mount, build or proxy configuration")
        img = spec.get("image")
        if not isinstance(img, str) or not IMAGE.fullmatch(img) or "://" in img:
            raise ValueError("Literal registry image required")
        if spec.get("restart", "unless-stopped") not in ("no", "always", "unless-stopped", "on-failure"):
            raise ValueError("Invalid restart policy")
        if "shm_size" in spec and (not isinstance(spec["shm_size"], str) or not re.fullmatch(r"[0-9]{1,4}(?:m|mb|g|gb)", spec["shm_size"])):
            raise ValueError("Invalid shared memory size")
        if "stop_grace_period" in spec and (not isinstance(spec["stop_grace_period"], str) or not re.fullmatch(r"[0-9]{1,3}s", spec["stop_grace_period"])):
            raise ValueError("Invalid stop grace period")
        if "logging" in spec:
            log = spec["logging"]
            if not isinstance(log, dict) or set(log) != {"driver", "options"} or log["driver"] != "json-file":
                raise ValueError("Only bounded json-file logging supported")
            opts = log["options"]
            if (not isinstance(opts, dict) or set(opts) != {"max-size", "max-file"}
                    or not isinstance(opts["max-size"], str) or not re.fullmatch(r"[0-9]{1,3}m", opts["max-size"])
                    or not isinstance(opts["max-file"], str) or not re.fullmatch(r"[1-9]", opts["max-file"])):
                raise ValueError("Invalid log rotation")
        mapping = spec.get("environment", {})
        if not isinstance(mapping, dict) or len(mapping) > 80:
            raise ValueError("Use environment mapping syntax")
        for key, value in mapping.items():
            env_key(key)
            if not isinstance(value, str):
                raise ValueError("Quote Compose environment values")
            m = REFERENCE.fullmatch(value)
            if m:
                env_key(m[1])
                referenced.add(m[1])
                if m[2] is not None:
                    literal(m[2])
                elif m[1] not in env:
                    raise ValueError("Required environment value missing")
            else:
                literal(value)
        mounts = spec.get("volumes", [])
        if not isinstance(mounts, list) or len(mounts) > 32:
            raise ValueError("Invalid named volume mapping")
        for mount in mounts:
            if not isinstance(mount, str):
                raise ValueError("Use short named volume syntax")
            bits = mount.split(":")
            if (len(bits) not in (2, 3) or bits[0] not in volumes
                    or not re.fullmatch(r"/[A-Za-z0-9_./-]{1,200}", bits[1])
                    or ".." in bits[1].split("/") or "//" in bits[1]
                    or (len(bits) == 3 and bits[2] not in ("ro", "rw"))):
                raise ValueError("Only local named-volume mounts supported")
        ports = spec.get("ports", [])
        if not isinstance(ports, list) or len(ports) > 16:
            raise ValueError("Invalid ports")
        for port in ports:
            m = PORT.fullmatch(port) if isinstance(port, str) else None
            if not m or not all(1 <= int(v) <= 65535 for v in m.groups()):
                raise ValueError("Only explicit IPv4 loopback TCP port mappings supported")
        expose = spec.get("expose", [])
        if not isinstance(expose, list) or len(expose) > 16 or any(
                type(p) not in (str, int) or not str(p).isdigit() or not 1 <= int(p) <= 65535 for p in expose):
            raise ValueError("Invalid internal exposed ports")
    if set(env) - referenced:
        raise ValueError("Environment values must be referenced in Compose")
    return sorted(services)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def checked(envelope):
    if (not isinstance(envelope, dict) or set(envelope) != {"plan", "fingerprint"}
            or digest(envelope["plan"]) != envelope["fingerprint"]):
        raise ValueError("Stored provisioning scope mismatch")
    return envelope["plan"]


def review(action_id, envelope):
    p = checked(envelope)
    t = p["target"]
    title = {"create": "Coolify-service aanmaken: ", "deploy": "Coolify-service starten: ",
             "configure": "Coolify-service configureren: ", "apply_config": "Coolify-configuratie toepassen: "}[p["operation"]] + p["name"]
    scope = (f"Server: {t['host']} ({t['server']})\nProject: {t['project']}\n"
             f"Environment: {t['environment']}\nDestination: {t['destination']}\n"
             f"Naam: {p['name']}\nScope SHA-256: {envelope['fingerprint']}\n")
    if p["operation"] == "create":
        scope += "\nCompose (exact):\n" + p["compose"] + "\nEnvironment (niet-geheim):\n"
        scope += "\n".join(f"{k}={v}" for k, v in sorted(p["env"].items()))
        impact = "Maakt een nieuwe Coolify-resource aan en slaat configuratie op. Geen deployment, geen publiek domein. Coolify kan een gedeeltelijke wijziging opslaan bij een fout; geen automatische retry of verwijdering."
    elif p["operation"] == "configure":
        scope += f"\nService UUID: {p['before']['uuid']}\nComponent: {p['component']} ({p['app_uuid']})\n"
        scope += f"Compose SHA-256 vóór: {p['before']['compose_hash']}\n"
        scope += f"Compose SHA-256 na: {hashlib.sha256(p['compose'].encode()).hexdigest()}\n"
        for evidence in p.get("reconciled_applies", []):
            scope += "\nEerdere deployment read-only bevestigd: " + evidence["action_id"] + " (Coolify activity " + str(evidence["activity_id"]) + "). Geen herhaling.\n"
        scope += "\nDomeinen vóór: " + (", ".join(p["old_domains"]) or "(geen)") + "\n"
        scope += "Domeinen na: " + (", ".join(p["new_domains"]) or "(geen)") + "\n"
        scope += "\nEnvironment (niet-geheim; alleen deze wijzigingen):\n"
        scope += "\n".join(f"{k}: {p['old_env'].get(k, '(nieuw)')} -> {v}" for k, v in sorted(p["env"].items())) or "(geen)"
        impact = ("Slaat configuratie op; geen automatische deployment. Domeinen kunnen de dienst publiek bereikbaar maken, "
                  "bestaande toegang vervangen of verwijderen en Coolify kan beheerde DNS-records bijwerken. "
                  "Gedeeltelijke wijzigingen zijn mogelijk; geen automatische retry of rollback. "
                  "Afzonderlijke deployment vereist; beveiliging en bereikbaarheid daarna controleren.")
    elif p["operation"] == "apply_config":
        scope += f"\nService UUID: {p['before']['uuid']}\nConfiguratieactie: {p['configuration_action_id']}\n"
        scope += f"Compose SHA-256: {p['before']['compose_hash']}\nEnvironment SHA-256: {p['before']['env_hash']}\n"
        scope += "\nDomeinen per component:\n" + "\n".join(f"{n}: {', '.join(a['domains']) or '(geen)'}" for n,a in sorted(p["routes"].items()))
        if p.get("reconciled_configuration") is True:
            scope += "\nEerdere gedeeltelijke actie: exact opgeslagen domein/poort en ongewijzigde hashes read-only bevestigd; geen configuratiewrite herhaald.\n"
        scope += "\nContainers worden opnieuw aangemaakt:\n" + "\n".join(c["name"] + " " + c["image_id"] for c in p["runtime"])
        impact = ("Past uitsluitend de eerder geverifieerde configuratie toe. De hele stack kan kort onbereikbaar zijn. "
                  "Publieke domeinen kunnen actief worden. Geen expliciete image-pull, geen rollback of automatische retry. "
                  "Lokale image-identiteit, vervanging en gezondheid worden gecontroleerd; applicatielogin niet.")
    else:
        scope += f"\nService UUID: {p['before']['uuid']}\nCompose SHA-256: {p['before']['compose_hash']}\n"
        scope += "Componenten: " + ", ".join(p["before"]["applications"] + p["before"]["databases"])
        impact = "Start uitsluitend deze nog niet gedeployde stack, trekt images en maakt containers/volumes aan. Geen publiek domein ingesteld. Images kunnen externe code bevatten."
    return {"id": action_id, "host": t["host"], "action": KIND, "title": title,
            "script": scope, "impact": impact, "operation": p["operation"],
            "provision_fingerprint": envelope["fingerprint"]}


def reserve(plan):
    token = secrets.token_urlsafe(24)
    envelope = {"plan": plan, "fingerprint": digest(plan)}
    expires = int(time.time()) + 600
    with core.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        # A lost response must not turn a create into a second create. Owner can
        # inspect the original job, never automatically retry an uncertain one.
        active = db.execute("SELECT id,container,state,expires,result FROM actions WHERE action=? AND state NOT IN ('rejected','expired')", (KIND,)).fetchall()
        # A successfully applied, reconciled action supersedes only its exact
        # historical partial configuration for future reservations.
        reconciled = set()
        resolved_applies = set()
        for _, raw, state, _, result in active:
            old = checked(json.loads(raw))
            if state == "succeeded" and old["operation"] == "configure":
                if json.loads(result).get("outcome") == "configured_verified":
                    for evidence in old.get("reconciled_applies", []):
                        resolved_applies.add(evidence["action_id"])
                        reconciled.add(evidence["configuration_action_id"])
            if (state == "succeeded" and old["operation"] == "apply_config"
                    and old.get("reconciled_configuration") is True
                    and json.loads(result).get("outcome") == "verified_runtime"):
                reconciled.add(old["configuration_action_id"])
        # A new configure plan can carry exact read-only recovery evidence for
        # a legacy timeout. Never bypass unrelated failed/pending actions.
        for evidence in plan.get("reconciled_applies", []):
            resolved_applies.add(evidence["action_id"])
            reconciled.add(evidence["configuration_action_id"])
        for old_id, raw, state, old_expiry, _ in active:
            old = checked(json.loads(raw))
            if state == "failed_or_unknown" and old["operation"] == "apply_config" and old_id in resolved_applies:
                if (plan["operation"] == "apply_config"
                        and plan["configuration_action_id"] == old["configuration_action_id"]):
                    raise ValueError("Original apply already executed; never replay")
                continue
            if (state == "failed_or_unknown" and old["operation"] == "configure"
                    and (old_id in reconciled or (plan["operation"] == "apply_config"
                         and plan.get("reconciled_configuration") is True
                         and plan["configuration_action_id"] == old_id
                         and old["before"]["uuid"] == plan["before"]["uuid"]))):
                continue
            if old["operation"] != plan["operation"]:
                if (old["operation"] in ("configure", "apply_config") and plan["operation"] in ("configure", "apply_config")
                        and old["before"]["uuid"] == plan["before"]["uuid"]
                        and state in ("pending", "queued", "executing", "failed_or_unknown")
                        and not (state == "pending" and old_expiry <= time.time())):
                    raise ValueError("Existing configuration action " + old_id + "; reconcile before changing or applying configuration")
                continue
            same = (old["name"].casefold() == plan["name"].casefold() if plan["operation"] == "create"
                    else old["before"]["uuid"] == plan["before"]["uuid"])
            if same and state == "succeeded":
                if plan["operation"] == "configure":
                    continue
                if plan["operation"] == "apply_config" and old["configuration_action_id"] != plan["configuration_action_id"]:
                    continue
            if same and not (state == "pending" and old_expiry <= time.time()):
                raise ValueError("Existing provisioning action " + old_id + "; inspect original result, do not replay")
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                   (token, plan["target"]["host"], json.dumps(envelope), KIND, expires, "pending", ""))
    return {**review(token, envelope), "expires": expires}


def matching_name(name):
    rows = cf.list_services()
    if not isinstance(rows, list) or any(not isinstance(x, dict) or not isinstance(x.get("name"), str) for x in rows):
        raise ValueError("Coolify service inventory not confirmed")
    return [x for x in rows if x["name"].casefold() == name.casefold()]


def prepare_create(host, name, compose, env=None, project_uuid=None, environment_uuid=None, destination_uuid=None):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("Invalid service name")
    env = {} if env is None else env
    validate_compose(compose, env)
    t = target(host, project_uuid, environment_uuid, destination_uuid)
    if matching_name(name):
        raise ValueError("Service name already exists; no overwrite")
    access_check(t)
    return reserve({"operation": "create", "target": t, "name": name, "compose": compose, "env": env})


def placement_matches(s, t):
    return all(s[k] == t[k] for k in ("project_uuid", "environment_uuid", "server_uuid", "destination_uuid"))


def verify_env(uuid, env):
    cf.valid_uuid(uuid)
    if not env:
        return True
    encoded = base64.b64encode(json.dumps(env).encode()).decode("ascii")
    # Only non-secret, validated expected values are sent; no actual values
    # are returned, not even on mismatch.
    result = cf.php_json(r'$s=\App\Models\Service::whereUuid(' + json.dumps(uuid)
        + r')->firstOrFail(); $want=json_decode(base64_decode(' + json.dumps(encoded)
        + r'),true,512,JSON_THROW_ON_ERROR); $ok=true; foreach($want as $k=>$v){$rows=$s->environment_variables()->where("key",$k)->limit(2)->get(); if($rows->count()!==1 || (string)$rows[0]->value!==$v){$ok=false;}} echo "MCP_JSON:".json_encode(["matched"=>$ok])."\n";')
    return isinstance(result, dict) and result.get("matched") is True


def same_config(left, right):
    return {k: v for k, v in left.items() if k != "status"} == {k: v for k, v in right.items() if k != "status"}


def same_applied_config(left, right):
    # StartService regenerates derived Compose (including proxy labels). The
    # authoritative raw Compose, environment and placement must remain exact.
    # Only use this comparison AFTER a confirmed exact deployment activity.
    return {k:v for k,v in left.items() if k not in ("status","generated_hash")} == {
            k:v for k,v in right.items() if k not in ("status","generated_hash")}


def applied_runtime_matches(p, after):
    old = {c["name"]:c for c in p["runtime"]}
    return (len(after) == len(old) and {c["name"] for c in after} == set(old)
            and all(c["id"] != old[c["name"]]["id"]
                    and c["tag"] == old[c["name"]]["tag"]
                    and c["image_id"] == old[c["name"]]["image_id"]
                    and c["state"] == "running"
                    and c["health"] in ("healthy","none")
                    and (old[c["name"]]["health"] == "none" or c["health"] == "healthy")
                    for c in after))


def prepare_deploy(host, service_uuid, timeout=900, configuration_action_id=None):
    if configuration_action_id is not None:
        return reserve(make_apply_plan(host, service_uuid, timeout, configuration_action_id))
    if type(timeout) is not int or not 120 <= timeout <= 1800:
        raise ValueError("Timeout must be 120-1800 seconds")
    s = observe(service_uuid)
    t = target(host, s["project_uuid"], s["environment_uuid"], s["destination_uuid"])
    if not placement_matches(s, t) or s["has_domains"] or s["public_databases"]:
        raise ValueError("Service placement or private scope not confirmed")
    if cf.snapshot(host, service_uuid) or "running" in s["status"] or not s["applications"] + s["databases"]:
        raise ValueError("First deploy requires a non-running stack without existing containers")
    # Only stacks created by this adapter, verified at the same config state,
    # are eligible. Never use this for existing arbitrary Coolify resources.
    with core.transaction() as db:
        rows = db.execute("SELECT result FROM actions WHERE action=? AND state='succeeded'", (KIND,)).fetchall()
    if not any((lambda r: r.get("outcome") == "created_verified" and same_config(r.get("verification", {}).get("saved", {}), s))(json.loads(row[0])) for row in rows):
        raise ValueError("No matching verified provisioning result; reconcile current configuration first")
    return reserve({"operation": "deploy", "target": t, "name": s["name"], "before": s, "timeout": timeout})


def start_initial(s):
    uuid = cf.valid_uuid(s["uuid"])
    encoded = base64.b64encode(json.dumps(s, ensure_ascii=False).encode()).decode("ascii")
    return cf.php_json(OBSERVE + r'$s=\App\Models\Service::whereUuid(' + json.dumps(uuid)
        + r')->firstOrFail(); $expected=json_decode(base64_decode(' + json.dumps(encoded)
        + r'),true,512,JSON_THROW_ON_ERROR);  $current=mcp_provision_observe($s); if(str_contains($current["status"],"running")){throw new \RuntimeException("Service already running");} unset($current["status"],$expected["status"]); if($current!==$expected){throw new \RuntimeException("Saved configuration changed");} $a=\App\Actions\Service\StartService::run(service:$s,pullLatestImages:true); if(!$a || !$a->id){throw new \RuntimeException("Missing activity");} echo "MCP_JSON:".json_encode(["activity_id"=>$a->id])."\n";', timeout=120)


def activity_state(uuid, aid):
    cf.valid_uuid(uuid)
    if type(aid) is not int or aid < 1:
        raise ValueError("Invalid activity")
    return cf.php_json(r'$a=\Spatie\Activitylog\Models\Activity::query()->whereKey(' + str(aid)
        + r')->where("properties->type_uuid",' + json.dumps(uuid)
        + r')->firstOrFail(); $p=$a->properties; echo "MCP_JSON:".json_encode(["status"=>$p->get("status"),"exit_code"=>$p->get("exitCode")])."\n";')


def execute(action_id, envelope):
    p = checked(envelope)
    t = p["target"]
    details = {"title": review(action_id, envelope)["title"], "target": t,
               "name": p["name"], "operation": p["operation"], "fingerprint": envelope["fingerprint"]}
    def result(code, message, outcome):
        return {"exit_code": code, "output": message, "outcome": outcome, "verification": details}
    core.job_update(action_id, "preflight", details)
    if p["operation"] == "configure":
        return execute_configure(action_id, p, details)
    try:
        if target(t["host"], t["project_uuid"], t["environment_uuid"], t["destination_uuid"]) != t:
            return result(1, "Coolify placement changed since approval.", "blocked_scope_changed")
        if p["operation"] == "create":
            components = validate_compose(p["compose"], p["env"])
            if matching_name(p["name"]):
                return result(1, "Service already exists. No create sent.", "blocked_duplicate")
            access_check(t)
        elif p["operation"] == "deploy":
            current = observe(p["before"]["uuid"])
            if not same_config(current, p["before"]) or "running" in current["status"] or cf.snapshot(t["host"], p["before"]["uuid"]):
                return result(1, "Service/configuration changed after review.", "blocked_scope_changed")
        elif p["operation"] == "apply_config":
            fresh = make_apply_plan(t["host"], p["before"]["uuid"], p["timeout"], p["configuration_action_id"])
            if fresh != p:
                return result(1, "Saved configuration or runtime changed after review.", "blocked_scope_changed")
        else:
            raise ValueError("Unknown provisioning operation")
    except (ApiError, ValueError, RuntimeError):
        return result(1, "Provisioning preflight could not be confirmed; no write sent.", "blocked_preflight")

    core.job_update(action_id, "starting", details)
    if p["operation"] == "create":
        body = {k: t[k] for k in ("project_uuid", "environment_uuid", "server_uuid", "destination_uuid")}
        body.update(name=p["name"], docker_compose_raw=base64.b64encode(p["compose"].encode()).decode("ascii"),
                    description="Homelab MCP provisioning " + action_id, instant_deploy=False,
                    connect_to_docker_network=False, redact_all_env_values_in_logs=True)
        try:
            response = request("POST", "/services", body)
            uuid = cf.valid_uuid(response.get("uuid") if isinstance(response, dict) else None)
            details["service_uuid"] = uuid
            core.job_update(action_id, "verifying", details)
            s = observe(uuid)
            if (s["name"] != p["name"] or not placement_matches(s, t)
                    or s["compose_hash"] != hashlib.sha256(p["compose"].encode()).hexdigest()
                    or s["has_domains"] or s["public_databases"] or "running" in s["status"]
                    or sorted(s["applications"] + s["databases"]) != components
                    or cf.snapshot(t["host"], uuid)
                    or len(matching_name(p["name"])) != 1):
                return result(1, "Resource created but saved scope not confirmed; inspect exact UUID, no retry.", "created_unverified")
            if p["env"]:
                core.job_update(action_id, "configuring", details)
                request("PATCH", "/services/" + uuid + "/envs/bulk",
                        {"data": [{"key": k, "value": v, "is_literal": True}
                                  for k, v in sorted(p["env"].items())]})
            after = observe(uuid)
            # Ignore only env hash; all other observed config must be unchanged.
            if ({k: v for k, v in after.items() if k not in ("env_hash","status")} !=
                    {k: v for k, v in s.items() if k not in ("env_hash","status")} or "running" in after["status"] or not verify_env(uuid, p["env"])
                    or cf.snapshot(t["host"], uuid)):
                return result(1, "Resource exists; environment or scope not confirmed. Inspect before any deployment.", "created_partial")
            details["saved"] = after
            details["env_keys_verified"] = sorted(p["env"])
            core.job_update(action_id, "verified", details)
            return result(0, "Coolify resource and requested configuration verified. No deployment requested.", "created_verified")
        except (ApiError, ValueError, RuntimeError):
            return result(1, "Create/configuration outcome not confirmed; inspect exact UUID or service name. No retry or cleanup.", "created_partial" if "service_uuid" in details else "submission_unconfirmed")

    uuid = p["before"]["uuid"]
    details["service_uuid"] = uuid
    try:
        aid = (start_configured(p["before"], p["routes"]) if p["operation"] == "apply_config"
               else start_initial(p["before"]))["activity_id"]
        if type(aid) is not int or aid < 1:
            raise ValueError("Missing activity")
        details["activity_id"] = aid
        deadline = time.monotonic() + p["timeout"]
        core.job_update(action_id, "deployment", details)
        while time.monotonic() < deadline:
            a = activity_state(uuid, aid)
            details["coolify_status"] = a["status"]
            details["coolify_exit_code"] = a["exit_code"]
            core.job_update(action_id, "deployment", details)
            if a["status"] == "finished" and a["exit_code"] == 0:
                break
            if a["status"] in ("error", "killed", "cancelled", "closed") or a["exit_code"] not in (None, 0):
                return result(1, "Coolify deployment failed.", "deployment_failed")
            time.sleep(4)
        else:
            return result(124, "Activity not confirmed; inspect before retry.", "deployment_unconfirmed")
        expected = {"/" + name + "-" + uuid for name in p["before"]["applications"] + p["before"]["databases"]}
        while time.monotonic() < deadline:
            after = cf.snapshot(t["host"], uuid)
            details["containers"] = after
            core.job_update(action_id, "verifying", details)
            if ({c["name"] for c in after} == expected and all(
                    c["state"] == "running" and c["health"] in ("healthy", "none") for c in after)):
                checks = []
                for c in after:
                    if not IMAGE.fullmatch(c["tag"]):
                        raise ValueError("Invalid runtime image")
                    local = core.run(t["host"], ["docker", "image", "inspect", "--format", "{{.Id}}", "--", c["tag"]])
                    checks.append(local["exit_code"] == 0 and local["output"].strip() == c["image_id"])
                if p["operation"] == "apply_config":
                    checks.append(applied_runtime_matches(p, after))
                    current = observe(uuid)
                    checks.append(same_applied_config(current, p["before"]) and app_routes(current) == p["routes"])
                    details["generated_hash_before"] = p["before"]["generated_hash"]
                    details["generated_hash_after"] = current["generated_hash"]
                if all(checks):
                    details["health_without_check"] = [c["name"] for c in after if c["health"] == "none"]
                    details["registry_digest_verified"] = False
                    core.job_update(action_id, "verified", details)
                    return result(0, "Exact Coolify activity and running containers/local images verified. Application login not verified.", "verified_runtime")
            time.sleep(5)
        return result(124, "Activity finished but runtime not confirmed.", "runtime_unverified")
    except (ValueError, RuntimeError, KeyError):
        return result(1, "Deployment outcome unknown; inspect original activity and containers. No retry.", "deployment_unconfirmed")


# Existing service configuration: only managed, previously verified image-only
# stacks. Recover approved Compose locally by hash; no raw controller Compose,
# existing secrets, or upstream response bodies enter review or tool results.
HTTPS_URL = re.compile(r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?::[0-9]{1,5})?\Z")


def https_url(value):
    if not isinstance(value, str) or len(value) > 256 or not HTTPS_URL.fullmatch(value):
        raise ValueError("Only canonical HTTPS DNS hostnames and optional internal port supported")
    p = urlsplit(value)
    if p.port is not None and not 1 <= p.port <= 65535:
        raise ValueError("Invalid HTTPS target port")
    return value


def config_literal(key, value):
    env_key(key)
    if key.endswith("_URL") and isinstance(value, str) and value.startswith("https://"):
        return https_url(value)
    return literal(value)


def domain_list(domains):
    if not isinstance(domains, list) or len(domains) > 8:
        raise ValueError("Expected at most eight explicit HTTPS domains")
    values = [https_url(v) for v in domains]
    if len(set(values)) != len(values) or len({urlsplit(v).hostname for v in values}) != len(values):
        raise ValueError("Duplicate domain hostname")
    return sorted(values)


# Coolify v4.7.10 stores canonical fqdn and hidden domain_port_overrides
# separately. ServiceApplication.url is the upstream editable URL accessor
# combining both (including legacy embedded ports). Use the same projection
# when observing and immediately before submitting a deployment.
ROUTE_PROJECTION = r'''
$routes=[]; foreach($s->applications()->orderBy("name")->limit(33)->get() as $a){
    $url=$a->url;
    if(filled($a->fqdn)!==filled($url) || array_key_exists($a->name,$routes)){
        throw new \RuntimeException("Domain inventory not confirmed");
    }
    $domains=filled($url)?explode(",",$url):[]; sort($domains,SORT_STRING);
    $routes[$a->name]=["uuid"=>$a->uuid,"domains"=>$domains];
}
if(count($routes)>32){throw new \RuntimeException("Application inventory limit");}
ksort($routes);
'''


def app_routes(s):
    uuid = cf.valid_uuid(s["uuid"])
    rows = cf.php_json(r'$s=\App\Models\Service::whereUuid(' + json.dumps(uuid)
                       + r')->firstOrFail();' + ROUTE_PROJECTION
                       + r' echo "MCP_JSON:".json_encode((object)$routes,JSON_THROW_ON_ERROR)."\n";')
    if not isinstance(rows, dict) or len(rows) > 32:
        raise ValueError("Service application inventory not confirmed")
    routes = {}
    for name, row in rows.items():
        if (not isinstance(name, str) or not PART.fullmatch(name)
                or not isinstance(row, dict) or set(row) != {"uuid", "domains"}):
            raise ValueError("Invalid service application identity")
        routes[name] = {"uuid": cf.valid_uuid(row["uuid"]),
                        "domains": domain_list(row["domains"])}
    if set(routes) != set(s["applications"]) or len({v["uuid"] for v in routes.values()}) != len(routes):
        raise ValueError("Service application inventory changed")
    return routes

def config_env_state(uuid, keys):
    # Only hashes of unrelated rows and editability/count for selected names.
    # No actual values, decrypted or encrypted, leave the controller.
    cf.valid_uuid(uuid)
    encoded = base64.b64encode(json.dumps(sorted(keys)).encode()).decode("ascii")
    result = cf.php_json(r'$s=\App\Models\Service::whereUuid(' + json.dumps(uuid)
        + r')->firstOrFail(); $keys=json_decode(base64_decode(' + json.dumps(encoded)
        + r'),true,512,JSON_THROW_ON_ERROR); $rows=$s->environment_variables()->orderBy("id")->limit(201)->get();'
        + r' if($rows->count()>200){throw new \RuntimeException("Environment limit");}'
        + r' $other=[]; $selected=[]; foreach($keys as $k){$selected[$k]=["count"=>0,"editable"=>true];}'
        + r' foreach($rows as $e){if(in_array($e->key,$keys,true)){ $selected[$e->key]["count"]++;'
        + r' if($e->is_shown_once || $e->is_multiline || $e->is_preview){$selected[$e->key]["editable"]=false;} }'
        + r' else{$other[]=[$e->uuid,$e->key,$e->getRawOriginal("value"),$e->is_literal,$e->is_multiline,'
        + r' $e->is_shown_once,$e->is_preview,$e->is_runtime,$e->is_buildtime];}}'
        + r' echo "MCP_JSON:".json_encode(["other_hash"=>hash("sha256",json_encode($other,JSON_THROW_ON_ERROR)),'
        + r' "selected"=>(object)$selected],JSON_THROW_ON_ERROR)."\n";')
    if (not isinstance(result, dict) or not isinstance(result.get("other_hash"), str)
            or not HASH.fullmatch(result["other_hash"]) or not isinstance(result.get("selected"), dict)
            or set(result["selected"]) != set(keys)):
        raise ValueError("Environment metadata not confirmed")
    for item in result["selected"].values():
        if (not isinstance(item, dict) or type(item.get("count")) is not int
                or item["count"] not in (0, 1) or item.get("editable") is not True):
            raise ValueError("Protected, duplicate or unsupported environment row")
    return result


def known_compose(s):
    # Only recover a prior approved configuration whose exact raw hash matches.
    with core.transaction() as db:
        rows = db.execute("SELECT container,result FROM actions WHERE action=? AND state='succeeded' ORDER BY rowid DESC", (KIND,)).fetchall()
    for raw, stored in rows:
        p = checked(json.loads(raw))
        r = json.loads(stored)
        if p["operation"] not in ("create", "configure") or r.get("outcome") not in ("created_verified", "configured_verified"):
            continue
        saved = r.get("verification", {}).get("saved", {})
        if saved.get("uuid") != s["uuid"] or saved.get("compose_hash") != s["compose_hash"]:
            continue
        if not all(saved.get(k) == s.get(k) for k in ("server_uuid", "project_uuid", "environment_uuid", "destination_uuid")):
            continue
        if hashlib.sha256(p["compose"].encode()).hexdigest() != s["compose_hash"]:
            raise ValueError("Stored Compose fingerprint mismatch")
        env = p["env"] if p["operation"] == "create" else p["full_env"]
        validate_compose(p["compose"], env, config_urls=True)
        return p["compose"], dict(env)
    raise ValueError("No matching verified native Compose history; arbitrary existing stack edits are not supported")


def config_edit(raw, known, component, changes, domains):
    validate_compose(raw, known, config_urls=True)
    doc = yaml.load(raw, Loader=UniqueLoader)
    services = doc["services"]
    if component not in services:
        raise ValueError("Component not in approved Compose")
    spec = services[component]
    ports = {int(PORT.fullmatch(p)[2]) for p in spec.get("ports", [])}
    ports.update(int(p) for p in spec.get("expose", []))
    if domains is not None:
        for d in domains:
            if (urlsplit(d).port or 80) not in ports:
                raise ValueError("Domain must select an explicitly declared internal HTTP port")
    if not changes:
        return raw, dict(known), {}
    mapping = spec.setdefault("environment", {})
    old = {}
    full_env = dict(known)
    for k, v in changes.items():
        config_literal(k, v)
        for name, part in services.items():
            for mk, mv in part.get("environment", {}).items():
                ref = REFERENCE.fullmatch(mv)
                if (name, mk) != (component, k) and (mk == k or (ref and ref[1] == k)):
                    raise ValueError("Environment change could affect another component/key")
        if k in mapping:
            ref = REFERENCE.fullmatch(mapping[k])
            if ref:
                if ref[1] != k:
                    raise ValueError("Shared or differently named environment reference")
                if k in known:
                    old[k] = known[k]
                elif ref[2] is not None:
                    old[k] = ref[2]
            else:
                old[k] = mapping[k]
        elif k in known:
            raise ValueError("Environment key belongs to another configuration")
        mapping[k] = "$" + "{" + k + "}"
        full_env[k] = v
    updated = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
    validate_compose(updated, full_env, config_urls=True)
    return updated, full_env, old


def reconcile_legacy_applies(t, s, routes):
    """Observe only a legacy completed apply with exact recorded replacement.
    Keep the failed job immutable. Bind evidence to a new configure approval;
    no start, replay, or generic override of uncertain actions.
    """
    with core.transaction() as db:
        rows = db.execute("SELECT id,container,result,state FROM actions WHERE action=? AND state IN ('succeeded','failed_or_unknown')", (KIND,)).fetchall()
    resolved = set()
    for _, raw, result, state in rows:
        old = checked(json.loads(raw))
        if (state == "succeeded" and old["operation"] == "configure"
                and json.loads(result).get("outcome") == "configured_verified"):
            resolved.update(e["action_id"] for e in old.get("reconciled_applies", []))
    evidence = []
    for action_id, raw, stored, state in rows:
        p = checked(json.loads(raw))
        if (state != "failed_or_unknown" or p["operation"] != "apply_config"
                or p["before"]["uuid"] != s["uuid"] or action_id in resolved):
            continue
        r = json.loads(stored)
        v = r.get("verification", {})
        if (p["target"] != t or r.get("outcome") != "runtime_unverified"
                or r.get("exit_code") != 124
                or r.get("output") != "Activity finished but runtime not confirmed."
                or v.get("service_uuid") != s["uuid"] or v.get("target") != t
                or v.get("operation") != "apply_config" or v.get("fingerprint") != digest(p)
                or v.get("coolify_status") != "finished" or v.get("coolify_exit_code") != 0
                or not same_applied_config(s,p["before"]) or routes != p["routes"]
                or s["generated_hash"] == p["before"]["generated_hash"]):
            raise ValueError("Earlier apply not eligible for exact derived-Compose reconciliation")
        aid = v.get("activity_id")
        if activity_state(s["uuid"],aid) != {"status":"finished","exit_code":0}:
            raise ValueError("Earlier apply activity no longer confirmed")
        runtime = cf.snapshot(t["host"],s["uuid"])
        recorded = v.get("containers",[])
        if (not applied_runtime_matches(p,runtime)
                or sorted(runtime,key=lambda c:c["name"]) != sorted(recorded,key=lambda c:c["name"])):
            raise ValueError("Earlier apply replacement runtime changed")
        for item in runtime:
            if not IMAGE.fullmatch(item["tag"]):
                raise ValueError("Invalid runtime image")
            local = core.run(t["host"], ["docker","image","inspect","--format","{{.Id}}","--",item["tag"]])
            if local["exit_code"] != 0 or local["output"].strip() != item["image_id"]:
                raise ValueError("Earlier apply local image changed")
        evidence.append({"action_id":action_id,"configuration_action_id":p["configuration_action_id"],
                         "activity_id":aid,"generated_hash_before":p["before"]["generated_hash"],
                         "generated_hash_after":s["generated_hash"],"runtime":runtime})
    return sorted(evidence,key=lambda e:e["action_id"])


def make_config_plan(host, service_uuid, component, domains, env):
    cf.valid_uuid(service_uuid)
    if domains is None and not env:
        raise ValueError("No explicit configuration change")
    if env is None:
        env = {}
    if not isinstance(env, dict) or len(env) > 16:
        raise ValueError("At most sixteen non-secret environment changes")
    for k, v in env.items():
        config_literal(k, v)
    domains = domain_list(domains) if domains is not None else None
    s = observe(service_uuid)
    t = target(host, s["project_uuid"], s["environment_uuid"], s["destination_uuid"])
    if not placement_matches(s, t) or s["public_databases"]:
        raise ValueError("Service placement or database exposure not confirmed")
    access_check(t)
    routes = app_routes(s)
    if component is None and len(routes) == 1:
        component = next(iter(routes))
    if not isinstance(component, str) or component not in routes:
        raise ValueError("Select one exact service application component")
    raw, known = known_compose(s)
    updated, full_env, old = config_edit(raw, known, component, env, domains)
    metadata = config_env_state(service_uuid, env)
    existing = {k: old[k] for k, item in metadata["selected"].items() if item["count"] and k in old}
    if any(item["count"] and k not in old for k, item in metadata["selected"].items()):
        raise ValueError("Existing environment value is not part of approved configuration")
    if not verify_env(service_uuid, {**known, **existing}):
        raise ValueError("Previously approved non-secret environment changed; reconcile first")
    old_domains = routes[component]["domains"]
    new_domains = old_domains if domains is None else domains
    if old_domains == new_domains and all(k in old and old[k] == v for k,v in env.items()):
        raise ValueError("Configuration is already set; no action required")
    evidence = reconcile_legacy_applies(t,s,routes)
    before = {k:v for k,v in s.items() if k != "status"}
    return {"operation":"configure", "target":t, "name":s["name"], "before":before,
            "component":component, "app_uuid":routes[component]["uuid"], "routes":routes,
            "old_domains":old_domains, "new_domains":new_domains, "domain_requested":domains is not None,
            "env":dict(env), "old_env":old, "full_env":full_env, "compose":updated,
            "env_state":metadata,
            **({"reconciled_applies":evidence} if evidence else {})}


def prepare_configure(host, service_uuid, component=None, domains=None, env=None):
    return reserve(make_config_plan(host, service_uuid, component, domains, env))


def config_verified(p, after, routes, metadata, *, final):
    # No unrelated configuration or environment changes. Generated Compose may
    # legitimately change with the selected environment/domain.
    keys = ("uuid", "name", "project_uuid", "environment_uuid", "server_uuid",
            "destination_uuid", "applications", "databases", "public_databases")
    if (any(after.get(k) != p["before"].get(k) for k in keys)
            or after["compose_hash"] != hashlib.sha256(p["compose"].encode()).hexdigest()
            or metadata["other_hash"] != p["env_state"]["other_hash"]):
        return False
    expected = {k:dict(v) for k,v in p["routes"].items()}
    if final:
        expected[p["component"]]["domains"] = p["new_domains"]
    return (routes == expected and all(v["count"] == 1 for v in metadata["selected"].values())
            and verify_env(after["uuid"], p["full_env"]))


def execute_configure(action_id, p, details):
    uuid = p["before"]["uuid"]
    details["service_uuid"] = uuid
    details["component"] = p["component"]
    details["domains_requested"] = p["new_domains"]
    details["env_keys_requested"] = sorted(p["env"])
    def result(code, message, outcome):
        return {"exit_code":code, "output":message, "outcome":outcome, "verification":details}
    try:
        # Rebuild the entire review from current controller state and approved history.
        fresh = make_config_plan(p["target"]["host"], uuid, p["component"],
                                 p["new_domains"] if p["domain_requested"] else None, p["env"])
        if fresh != p:
            return result(1, "Saved configuration changed after review; no write sent.", "blocked_scope_changed")
        before_runtime = cf.snapshot(p["target"]["host"], uuid)
    except (ApiError, ValueError, RuntimeError, KeyError):
        return result(1, "Configuration preflight not confirmed; no write sent.", "blocked_preflight")

    try:
        if p["env"]:
            core.job_update(action_id, "configuring", details)
            request("PATCH", "/services/" + uuid,
                    {"docker_compose_raw":base64.b64encode(p["compose"].encode()).decode("ascii"),
                     "instant_deploy":False})
            details["last_write"] = "compose"
            core.job_update(action_id, "configuring", details)
            request("PATCH", "/services/" + uuid + "/envs/bulk",
                    {"data":[{"key":k,"value":v,"is_literal":True} for k,v in sorted(p["env"].items())]})
            details["last_write"] = "environment"
        after = observe(uuid)
        if not config_verified(p, after, app_routes(after), config_env_state(uuid, p["env"]), final=False):
            return result(1, "Saved configuration not fully confirmed; no domain write sent. Inspect exact service; no retry.", "configured_partial")
        if p["new_domains"] != p["old_domains"]:
            core.job_update(action_id, "configuring", details)
            request("PATCH", "/services/" + uuid + "/applications/" + p["app_uuid"],
                    {"url":",".join(p["new_domains"]) or None})
            details["last_write"] = "domain"
        core.job_update(action_id, "verifying", details)
        after = observe(uuid)
        if not config_verified(p, after, app_routes(after), config_env_state(uuid, p["env"]), final=True):
            return result(1, "Configuration or unrelated fields changed; inspect exact service; no retry.", "configured_partial")
        runtime = cf.snapshot(p["target"]["host"], uuid)
        identity = lambda rows: sorted((c["name"], c["id"], c["image_id"]) for c in rows)
        if identity(runtime) != identity(before_runtime):
            return result(1, "Configuration saved but runtime changed unexpectedly; reconcile before deployment.", "configured_partial")
        details["saved"] = after
        details["domains_verified"] = p["new_domains"]
        details["env_keys_verified"] = sorted(p["env"])
        core.job_update(action_id, "verified", details)
        return result(0, "Exact saved domain and environment configuration verified; no deployment requested.", "configured_verified")
    except (ApiError, ValueError, RuntimeError, KeyError):
        return result(1, "Configuration write outcome not confirmed; inspect exact service. No retry or rollback.", "configured_partial")


def make_apply_plan(host, service_uuid, timeout, configuration_action_id):
    cf.valid_uuid(service_uuid)
    if type(timeout) is not int or not 120 <= timeout <= 1800:
        raise ValueError("Timeout must be 120-1800 seconds")
    if not isinstance(configuration_action_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}", configuration_action_id):
        raise ValueError("Exact configuration action ID required")
    with core.transaction() as db:
        row = db.execute("SELECT container,result,state FROM actions WHERE id=? AND action=? AND state IN ('succeeded','failed_or_unknown')",
                         (configuration_action_id, KIND)).fetchone()
    if not row:
        raise ValueError("No matching completed configuration action")
    previous = checked(json.loads(row[0]))
    result = json.loads(row[1])
    if previous["operation"] != "configure":
        raise ValueError("Configuration was not verified")
    # Narrow recovery of the legacy port-normalization false negative only.
    # Do not change the original action, replay a write, or accept other partial
    # outcomes. Revalidate exact approved scope, port and unrelated hashes live.
    recovered = (row[2] == "failed_or_unknown"
                 and result.get("outcome") == "configured_partial"
                 and result.get("exit_code") == 1
                 and result.get("output") == "Configuration or unrelated fields changed; inspect exact service; no retry."
                 and result.get("verification", {}).get("last_write") == "domain"
                 and not previous["env"] and previous["domain_requested"]
                 and previous["new_domains"] != previous["old_domains"])
    if not recovered and (row[2] != "succeeded" or result.get("outcome") != "configured_verified"):
        raise ValueError("Configuration was not verified")
    s = observe(service_uuid)
    t = target(host, s["project_uuid"], s["environment_uuid"], s["destination_uuid"])
    if t != previous["target"] or not placement_matches(s, t):
        raise ValueError("Verified configuration or target changed")
    if recovered:
        if any(s[k] != previous["before"][k] for k in ("compose_hash", "generated_hash", "env_hash")):
            raise ValueError("Partial configuration has other changes; manual reconciliation required")
    elif not same_config(s, result["verification"]["saved"]):
        raise ValueError("Verified configuration or target changed")
    access_check(t)
    routes = app_routes(s)
    if not config_verified(previous, s, routes, config_env_state(service_uuid, previous["env"]), final=True):
        raise ValueError("Current domain or environment does not match verified configuration")
    runtime = cf.snapshot(host, service_uuid)
    expected = {"/" + name + "-" + service_uuid for name in s["applications"] + s["databases"]}
    if not runtime or {c["name"] for c in runtime} != expected or any(
            c["state"] != "running" or c["health"] not in ("healthy", "none") for c in runtime):
        raise ValueError("Exact running stack not healthy; reconcile first")
    for c in runtime:
        if not IMAGE.fullmatch(c["tag"]):
            raise ValueError("Invalid runtime image")
        local = core.run(host, ["docker", "image", "inspect", "--format", "{{.Id}}", "--", c["tag"]])
        if local["exit_code"] != 0 or local["output"].strip() != c["image_id"]:
            raise ValueError("Local image tag changed; separate image update review required")
    return {"operation":"apply_config", "target":t, "name":s["name"],
            "before":{k:v for k,v in s.items() if k != "status"}, "routes":routes,
            "runtime":runtime, "configuration_action_id":configuration_action_id, "timeout":timeout,
            **({"reconciled_configuration":True} if recovered else {})}


def start_configured(s, routes):
    # Recheck the full saved state, including component UUIDs and exact domains,
    # within the same fixed controller command that submits the activity.
    uuid = cf.valid_uuid(s["uuid"])
    encoded = base64.b64encode(json.dumps({"saved":s, "routes":routes}, ensure_ascii=False).encode()).decode("ascii")
    return cf.php_json(OBSERVE + r'$s=\App\Models\Service::whereUuid(' + json.dumps(uuid)
        + r')->firstOrFail(); $e=json_decode(base64_decode(' + json.dumps(encoded)
        + r'),true,512,JSON_THROW_ON_ERROR); $current=mcp_provision_observe($s);'
        + r' unset($current["status"]); if($current!==$e["saved"]){throw new \RuntimeException("Saved configuration changed");}'
        + ROUTE_PROJECTION + r' ksort($e["routes"]);'
        + r' if($routes!==$e["routes"]){throw new \RuntimeException("Saved domain scope changed");}'
        + r' $a=\App\Actions\Service\StartService::run(service:$s,pullLatestImages:false);'
        + r' if(!$a || !$a->id){throw new \RuntimeException("Missing activity");}'
        + r' echo "MCP_JSON:".json_encode(["activity_id"=>$a->id])."\n";', timeout=120)


def configuration_status(host, service_uuid):
    """Read-only scoped configuration projection; never return environment values."""
    s = observe(service_uuid)
    t = target(host, s["project_uuid"], s["environment_uuid"], s["destination_uuid"])
    if not placement_matches(s, t):
        raise ValueError("Service is not on selected host")
    access_check(t)
    info = {"target":t, "service_uuid":s["uuid"], "name":s["name"],
            "compose_hash":s["compose_hash"], "generated_hash":s["generated_hash"],
            "env_hash":s["env_hash"], "applications":app_routes(s),
            "managed_native":False, "approved_env_keys":[], "approved_env_matches":False,
            "public_databases":s["public_databases"]}
    info["configuration_comparison"]=cf.configuration_comparison(host,s,info["applications"],check_plan=checked,placement_matches=placement_matches)
    try:
        _, env = known_compose(s)
    except ValueError:
        return info
    info["managed_native"] = True
    info["approved_env_keys"] = sorted(env)
    info["approved_env_matches"] = verify_env(service_uuid, env)
    return info
