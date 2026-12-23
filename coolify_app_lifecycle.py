"""Coolify application lifecycle over the official REST API.

Create a Git application (public repository, GitHub App or deploy key), clone
one, configure, deploy, verify and delete it. Reads need no card. A complete,
bounded provisioning (create or clone, configure, optional secret entry by the
owner, deploy, verify) is one approval card; delete is always its own card.
All calls use the existing provisioning credential (coolify_provision.request);
nothing here accepts a URL to call, a token or a secret value.
"""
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
import coolify_app_config as cac
import coolify_dns


KIND = "coolify_app_lifecycle"
BUILD_PACKS = ("nixpacks", "railpack", "static", "dockerfile", "dockercompose")
SOURCES = ("public", "github_app", "deploy_key")
CREATE_PATH = {"public": "/applications/public", "github_app": "/applications/private-github-app",
               "deploy_key": "/applications/private-deploy-key"}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .:@_-]{2,99}\Z")  # Coolify: min 3
REPO = re.compile(r"(?!\.{1,2}/)[A-Za-z0-9_.-]{1,100}/(?!\.{1,2}\Z)[A-Za-z0-9_.-]{1,100}\Z")
SSH_REPO = re.compile(r"git@[A-Za-z0-9.-]{1,253}:[A-Za-z0-9_./-]{1,200}\Z")
BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\Z")
PORTS = re.compile(r"[0-9]{1,5}(,[0-9]{1,5}){0,15}\Z")
DEPLOY_ACTIVE = ("pending", "running")
DEPLOY_DONE = ("succeeded", "failed", "cancelled")
SECRET_WAIT = 600  # seconds the job waits for the owner's secret links
VERIFY_WAIT = 300  # seconds to wait for a healthy container and working HTTPS after a deployment
DELETE_WAIT = 180  # seconds the job waits for Coolify to finish a delete

# Fields of PATCH /applications/{uuid} in Coolify 4.7.13 (plus create-only
# autogenerate_domain/static_image), by JSON type. Coolify validates values.
STRING_FIELDS = frozenset("""base_directory build_command build_pack custom_container_name_prefix custom_docker_run_options
custom_internal_name custom_labels description docker_compose_custom_build_command docker_compose_custom_start_command
docker_compose_location docker_registry_image_name docker_registry_image_tag dockerfile dockerfile_location
dockerfile_target_build domains git_branch git_commit_sha git_https_username git_repository gitea_app_uuid github_app_uuid
gpu_count gpu_device_ids gpu_driver gpu_options health_check_host health_check_method health_check_path health_check_port
health_check_response_text health_check_scheme http_basic_auth_hash_algorithm install_command limits_cpus limits_cpuset
limits_memory limits_memory_reservation limits_memory_swap name ports_exposes ports_mappings post_deployment_command
post_deployment_command_container pre_deployment_command pre_deployment_command_container preview_url_template
publish_directory redirect start_command traefik_certificate_resolver watch_paths static_image""".split())
BOOL_FIELDS = frozenset("""connect_to_docker_network disable_build_cache force_domain_override health_check_enabled
include_coolify_default_variables include_network_hosts_in_build include_source_commit_in_build
inject_build_args_to_dockerfile is_auto_cancel_building_deployments_enabled is_auto_cancel_queued_deployments_enabled
is_auto_deploy_enabled is_consistent_container_name_enabled is_container_label_escape_enabled
is_container_label_readonly_enabled is_env_sorting_enabled is_force_https_enabled is_git_lfs_enabled
is_git_shallow_clone_enabled is_git_submodules_enabled is_gpu_enabled is_gzip_enabled is_image_scan_enabled
is_log_drain_enabled is_permanent_redirect_enabled is_pr_deployments_public_enabled is_preserve_repository_enabled
is_preview_deployments_enabled is_raw_compose_deployment_enabled is_spa is_static is_stripprefix_enabled
redact_all_env_values_in_logs use_build_secrets use_build_server autogenerate_domain""".split())
INT_FIELDS = frozenset("""docker_images_to_keep health_check_interval health_check_retries health_check_return_code
health_check_start_period health_check_timeout http_basic_auth_argon2id_memory_cost http_basic_auth_argon2id_time_cost
http_basic_auth_bcrypt_cost limits_cpu_shares limits_memory_swappiness max_restart_count rolling_update_drain_seconds
stop_grace_period""".split())
LIST_FIELDS = frozenset({"docker_compose_domains", "noindex_domains"})
# Secret-valued fields never pass through tool arguments.
# shortcut: not settable here yet, roadmap item "secret application fields via the owner secret link".
SECRET_FIELDS = frozenset({"git_https_password", "http_basic_auth_password", "manual_webhook_secret_github",
                           "manual_webhook_secret_gitlab", "manual_webhook_secret_bitbucket", "manual_webhook_secret_gitea"})
# Allowed, but flagged on the card: command execution, host/network reach, raw build input or a source switch.
SECURITY_FIELDS = frozenset({"custom_docker_run_options", "custom_labels", "pre_deployment_command",
                             "pre_deployment_command_container", "post_deployment_command",
                             "post_deployment_command_container", "connect_to_docker_network", "is_gpu_enabled",
                             "gpu_count", "gpu_device_ids", "gpu_driver", "gpu_options", "is_raw_compose_deployment_enabled",
                             "dockerfile", "git_repository", "github_app_uuid", "gitea_app_uuid", "git_https_username",
                             "is_container_label_readonly_enabled", "force_domain_override", "include_network_hosts_in_build"})
# Set by the plan itself, never through settings.
PLAN_FIELDS = frozenset({"name", "domains", "git_repository", "git_branch", "build_pack", "ports_exposes",
                         "github_app_uuid", "gitea_app_uuid", "instant_deploy"})
MAX_STRING = 65536
# Env keys that usually point at data or other resources; a clone shares them.
DATA_KEY = re.compile(r"(?:^|_)(?:DATABASE|DB|POSTGRES|PG|MYSQL|MARIADB|MONGO|MONGODB|REDIS|VALKEY|SQLITE|S3|BUCKET|STORAGE|AMQP|RABBITMQ|KAFKA|SMTP)(?:_|$)")


# ---------- validation ----------

DESCRIPTION_EXTRA = set(" \t\n\r-_.,!?()'\"+=*@/&")


def coolify_description(v):
    """Coolify 4.7.13 ValidationPatterns::DESCRIPTION_PATTERN (letters, marks, digits, whitespace and - _ . , ! ? ( ) ' " + = * @ / &), max 255."""
    import unicodedata
    return len(v) <= 255 and all(c.isalnum() or c in DESCRIPTION_EXTRA or unicodedata.category(c)[0] in "LMN" for c in v)


def check_settings(settings, forbid=frozenset()):
    """Validate a settings object by Coolify's field types; returns a sorted copy."""
    if settings is None:
        return {}
    if not isinstance(settings, dict) or len(settings) > 64:
        raise ValueError("settings must be an object with at most 64 Coolify fields")
    out = {}
    for k, v in settings.items():
        if k in SECRET_FIELDS:
            raise ValueError(k + " holds a secret; never pass it in a tool argument (roadmap: owner secret link)")
        if k in forbid:
            raise ValueError(k + " is set by its own argument, not through settings")
        if k in STRING_FIELDS:
            ok = isinstance(v, str) and len(v) <= MAX_STRING and "\x00" not in v
        elif k in BOOL_FIELDS:
            ok = type(v) is bool
        elif k in INT_FIELDS:
            ok = type(v) is int and -1 <= v <= 10 ** 9
        elif k in LIST_FIELDS:
            ok = (isinstance(v, list) and len(v) <= 32
                  and all(isinstance(i, str) and len(i) <= 512 or isinstance(i, dict) and set(i) <= {"name", "domain"}
                          and all(isinstance(x, str) and len(x) <= 2048 for x in i.values()) for i in v))
        else:
            raise ValueError("Unknown Coolify application field " + repr(k)[:60])
        if not ok:
            raise ValueError("Invalid value type for " + k)
        if k == "description" and v and not coolify_description(v):
            raise ValueError("description: at most 255 characters; Coolify allows letters, digits, spaces and - _ . , ! ? ( ) ' \" + = * @ / & only")
        if core.redact(json.dumps(v, ensure_ascii=False)) != json.dumps(v, ensure_ascii=False):
            raise ValueError(k + " seems to contain a secret (password/token=, --password, URL credentials or a private key). "
                             "Put the secret in an env var via secret_keys and reference it instead")
        out[k] = v
    return dict(sorted(out.items()))


def check_env(env):
    env = {} if env is None else env
    if not isinstance(env, dict) or len(env) > 32:
        raise ValueError("env must be an object with at most 32 non-secret keys")
    for k, v in env.items():
        cac.check_key(k)
        if provision.SENSITIVE.search(k) and not cac.non_secret_switch(k, v):
            raise ValueError(k + " looks secret; list it in secret_keys, the owner enters it through a secret link")
        provision.config_literal(k, v)
    return dict(sorted(env.items()))


def check_secret_keys(keys, env):
    keys = [] if keys is None else keys
    if not isinstance(keys, list) or len(keys) > 16 or len(set(keys)) != len(keys):
        raise ValueError("secret_keys must be a list of at most 16 distinct keys")
    for k in keys:
        cac.check_key(k)
        if k in env:
            raise ValueError(k + " is both a plain env key and a secret key")
    return sorted(keys)


def check_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("Name: 3-100 characters, letters, digits, space . : @ _ -")
    return name


def check_timeout(timeout, low=120, high=1800):
    if type(timeout) is not int or not low <= timeout <= high:
        raise ValueError(f"Timeout must be {low}-{high} seconds")
    return timeout


def git_https(value):
    """Public repository URL without credentials, query or fragment."""
    try:
        p = urlsplit(value) if isinstance(value, str) and len(value) <= 300 else None
    except ValueError:
        p = None
    if (p is None or p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment
            or p.port not in (None, 443) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", p.hostname)
            or not re.fullmatch(r"(/[A-Za-z0-9_.-]{1,100}){2,4}/?", p.path or "")):
        raise ValueError("Public repository must be https://host/owner/name without credentials")
    return value


def strip_userinfo(url):
    if not isinstance(url, str):
        return None
    try:
        p = urlsplit(url)
        if p.username or p.password:
            return p._replace(netloc=p.hostname + (f":{p.port}" if p.port else "")).geturl()
    except ValueError:
        return None
    return url


# ---------- reads (no card) ----------

def api(method, path, body=None):
    return provision.request(method, path, body)


def github_apps():
    rows = api("GET", "/github-apps")
    if not isinstance(rows, list):
        raise RuntimeError("GitHub App list not confirmed")
    return [{"uuid": r.get("uuid"), "id": r.get("id"), "name": r.get("name"), "organization": r.get("organization"),
             "is_public": bool(r.get("is_public")), "is_system_wide": bool(r.get("is_system_wide"))}
            for r in rows if isinstance(r, dict) and isinstance(r.get("uuid"), str)]


def github_app(app_uuid):
    cf.valid_uuid(app_uuid)
    match = [a for a in github_apps() if a["uuid"] == app_uuid and type(a["id"]) is int]
    if len(match) != 1:
        raise ValueError("Unknown GitHub App; use coolify_app_sources")
    return match[0]


def repositories(app):
    r = api("GET", f"/github-apps/{app['id']}/repositories")
    rows = r.get("repositories") if isinstance(r, dict) else None
    if not isinstance(rows, list):
        raise RuntimeError("Repository list not confirmed")
    return [{"repository": x.get("full_name"), "private": bool(x.get("private")), "default_branch": x.get("default_branch")}
            for x in rows if isinstance(x, dict) and isinstance(x.get("full_name"), str)]


def branches(app, repository):
    if not isinstance(repository, str) or not REPO.fullmatch(repository):
        raise ValueError("Repository must be owner/name")
    r = api("GET", f"/github-apps/{app['id']}/repositories/{repository}/branches")
    rows = r.get("branches") if isinstance(r, dict) else None
    if not isinstance(rows, list):
        raise RuntimeError("Branch list not confirmed")
    return sorted(x["name"] for x in rows if isinstance(x, dict) and isinstance(x.get("name"), str))


def deploy_keys():
    rows = api("GET", "/security/keys")
    if not isinstance(rows, list):
        raise RuntimeError("Key list not confirmed")
    # Key material is never returned; only identity and public fingerprint.
    return [{"uuid": r.get("uuid"), "name": r.get("name"), "description": r.get("description"),
             "fingerprint": r.get("fingerprint"), "is_git_related": bool(r.get("is_git_related"))}
            for r in rows if isinstance(r, dict) and isinstance(r.get("uuid"), str)]


def sources(github_app_uuid=None, repository=None):
    if github_app_uuid is None:
        if repository is not None:
            raise ValueError("repository needs github_app_uuid")
        return {"github_apps": [{k: v for k, v in a.items() if k != "id"} for a in github_apps()],
                "deploy_keys": deploy_keys(),
                "public": "Any https://host/owner/name repository without credentials (source='public').",
                "note": "Use a GitHub App for private GitHub repositories. Registering new GitHub Apps or deploy keys is done in Coolify by the owner."}
    app = github_app(github_app_uuid)
    if repository is None:
        return {"github_app": app["name"], "repositories": repositories(app)}
    return {"github_app": app["name"], "repository": repository, "branches": branches(app, repository)}


INSPECT_FIELDS = ("uuid", "name", "description", "build_pack", "git_branch", "git_commit_sha", "base_directory",
                  "publish_directory", "ports_exposes", "ports_mappings", "dockerfile_location", "docker_compose_location",
                  "install_command", "start_command", "health_check_enabled", "health_check_path", "health_check_port",
                  "limits_memory", "limits_cpus", "status", "watch_paths", "redirect", "docker_registry_image_name",
                  "docker_registry_image_tag")
SETTINGS_FIELDS = ("is_auto_deploy_enabled", "is_force_https_enabled", "is_preview_deployments_enabled", "is_static",
                   "is_spa", "is_raw_compose_deployment_enabled", "connect_to_docker_network", "is_gpu_enabled",
                   "is_container_label_readonly_enabled", "is_git_submodules_enabled", "is_git_lfs_enabled")


def read_app(app_uuid):
    cf.valid_uuid(app_uuid)
    r = api("GET", "/applications/" + app_uuid)
    if not isinstance(r, dict) or r.get("uuid") != app_uuid:
        raise RuntimeError("Coolify application identity not confirmed")
    return r


def scheduled_tasks(app_uuid):
    rows = api("GET", f"/applications/{app_uuid}/scheduled-tasks")
    if not isinstance(rows, list):
        raise RuntimeError("Scheduled tasks not confirmed")
    # Commands can hold secrets; only identity, schedule and state.
    return [{"uuid": t.get("uuid"), "name": t.get("name"), "frequency": t.get("frequency"), "enabled": bool(t.get("enabled"))}
            for t in rows if isinstance(t, dict) and isinstance(t.get("uuid"), str)]


def storages(app_uuid):
    r = api("GET", f"/applications/{app_uuid}/storages")
    rows = r.get("persistent_storages") if isinstance(r, dict) else None
    files = r.get("file_storages") if isinstance(r, dict) else None
    if not isinstance(rows, list):
        raise RuntimeError("Storages not confirmed")
    return {"volumes": [{"name": v.get("name"), "mount_path": v.get("mount_path")} for v in rows if isinstance(v, dict)],
            "file_mounts": len(files) if isinstance(files, list) else None}


def source_type(r):
    if r.get("private_key_id"):
        return "deploy_key"
    if r.get("source_id") and "Github" in str(r.get("source_type")):
        return "github_app"
    if r.get("source_id") and "Gitea" in str(r.get("source_type")):
        return "gitea_app"
    return "public" if r.get("git_repository") else "other"


def inspect(app_uuid):
    r = read_app(app_uuid)
    s = cac.observe(app_uuid)
    out = {k: r.get(k) for k in INSPECT_FIELDS if k in r}
    raw_settings = r.get("settings") if isinstance(r.get("settings"), dict) else {}
    out["settings"] = {k: raw_settings[k] for k in SETTINGS_FIELDS if k in raw_settings}
    out["repository"] = strip_userinfo(r.get("git_repository"))
    out["source"] = source_type(r)
    out["domains"] = s["domains"]
    out["server"] = s["server"]
    try:
        out["host"] = cac.host_for(s["server_uuid"])
    except ValueError:
        out["host"] = None
    out["env_keys"] = sorted({e["key"] for e in s["env"]})
    out["data_keys"] = sorted({e["key"] for e in s["env"] if DATA_KEY.search(e["key"])})
    out["scheduled_tasks"] = scheduled_tasks(app_uuid)
    out["storages"] = storages(app_uuid)
    out["self_app"] = cac.self_check(s)["self_app"]
    try:
        latest = deployments.list_deployments(app_uuid, 1).get("items", [])
        out["last_deployment"] = latest[0] if latest else None
    except (ValueError, RuntimeError):
        out["last_deployment"] = None
    out = core._redact_tree(out)
    out["note"] = ("No credentials or secret values are returned; free text fields are redacted. Clone with coolify_app_clone, change with "
                   "coolify_app_configure(settings=...), delete with coolify_app_delete.")
    return out


# ---------- plans ----------

def server_domains(server_uuid):
    rows = api("GET", f"/servers/{server_uuid}/domains")
    if not isinstance(rows, list):
        raise RuntimeError("Server domain inventory not confirmed")
    return set(cac.hostnames([d for r in rows if isinstance(r, dict) for d in r.get("domains") or [] if isinstance(d, str)]))


def compose_domains(settings):
    return [d.strip() for i in settings.get("docker_compose_domains") or [] if isinstance(i, dict)
            for d in str(i.get("domain", "")).split(",") if d.strip()]


def requested_hosts(domains, settings):
    for d in compose_domains(settings):
        provision.https_url(d)
    return cac.hostnames(list(domains) + compose_domains(settings))


def free_domains(server_uuid, hosts, own=()):
    taken = sorted(set(hosts) & (server_domains(server_uuid) - set(own)))
    if taken:
        raise ValueError("Domain already used on this server: " + ", ".join(taken))


def name_free(name):
    names = {r.get("name") for r in deployments.list_application_inventory()}
    if name in names:
        raise ValueError("An application with this name already exists; choose another name")


def planned_dns(server_uuid, hosts):
    """DNS facts for the card; any application on the server tells which public addresses Coolify uses for it."""
    if not hosts:
        return []
    app = next((r["uuid"] for r in deployments.list_application_inventory() if r.get("server_uuid") == server_uuid), None)
    return coolify_dns.planned(hosts, coolify_dns.server_addresses(app) if app else set())


def flags(settings):
    return sorted(k for k in settings if k in SECURITY_FIELDS)


def make_provision(host, name, source, repository, branch, build_pack, ports_exposes, domains, settings, env,
                   secret_keys, project_uuid, environment_uuid, destination_uuid, github_app_uuid, private_key_uuid,
                   deploy, timeout):
    check_name(name)
    if source not in SOURCES:
        raise ValueError("source must be public, github_app or deploy_key")
    if build_pack not in BUILD_PACKS:
        raise ValueError("build_pack must be one of " + ", ".join(BUILD_PACKS))
    if not isinstance(branch, str) or not BRANCH.fullmatch(branch) or ".." in branch:
        raise ValueError("Invalid branch")
    if build_pack != "dockercompose" and (not isinstance(ports_exposes, str) or not PORTS.fullmatch(ports_exposes)):
        raise ValueError("ports_exposes: comma-separated port numbers (not needed for dockercompose)")
    if build_pack == "dockercompose" and (ports_exposes is not None or domains):
        raise ValueError("dockercompose takes no ports_exposes or domains; set docker_compose_domains in settings")
    if type(deploy) is not bool:
        raise ValueError("deploy must be a boolean")
    domains = provision.domain_list([] if domains is None else domains)
    settings = check_settings(settings, PLAN_FIELDS | {"private_key_uuid"})
    env = check_env(env)
    secret_keys = check_secret_keys(secret_keys, env)
    check_timeout(timeout)
    t = provision.target(host, project_uuid, environment_uuid, destination_uuid)
    src = {"type": source}
    if source == "public":
        src["repository"] = git_https(repository)
        if github_app_uuid is not None or private_key_uuid is not None:
            raise ValueError("A public source takes no GitHub App or deploy key")
    elif source == "github_app":
        app = github_app(github_app_uuid)
        if not isinstance(repository, str) or not REPO.fullmatch(repository):
            raise ValueError("GitHub App repository must be owner/name")
        if repository.lower() not in {r["repository"].lower() for r in repositories(app)}:
            raise ValueError("The GitHub App cannot access this repository")
        if branch not in branches(app, repository):
            raise ValueError("Branch not found in the repository")
        src.update(repository=repository, github_app_uuid=github_app_uuid, github_app=app["name"])
    else:
        cf.valid_uuid(private_key_uuid)
        if not any(k["uuid"] == private_key_uuid for k in deploy_keys()):
            raise ValueError("Unknown deploy key; use coolify_app_sources")
        if not isinstance(repository, str) or not SSH_REPO.fullmatch(repository):
            raise ValueError("Deploy-key repository must be git@host:owner/name.git")
        src.update(repository=repository, private_key_uuid=private_key_uuid)
    name_free(name)
    hosts = requested_hosts(domains, settings)
    free_domains(t["server_uuid"], hosts)
    return {"operation": "provision", "host": host, "target": t, "name": name, "source": src, "branch": branch,
            "build_pack": build_pack, "ports_exposes": ports_exposes, "domains": domains, "domain_hosts": hosts,
            "settings": settings, "security_fields": flags(settings), "env": env, "secret_keys": secret_keys,
            "deploy": deploy, "timeout": timeout, "dns": planned_dns(t["server_uuid"], hosts)}


def make_clone(app_uuid, name, domains, host, destination_uuid, environment_uuid, settings, env, secret_keys,
               clone_volumes, keep_scheduled_tasks, auto_deploy, deploy, timeout):
    check_name(name)
    for v in (clone_volumes, keep_scheduled_tasks, deploy):
        if type(v) is not bool:
            raise ValueError("clone_volumes, keep_scheduled_tasks and deploy must be booleans")
    if auto_deploy is not None and type(auto_deploy) is not bool:
        raise ValueError("auto_deploy must be a boolean or omitted")
    if domains is None:
        raise ValueError("domains is required: new HTTPS domains for the clone, or [] for none")
    domains = provision.domain_list(domains)
    settings = check_settings(settings, PLAN_FIELDS - {"git_branch", "ports_exposes", "github_app_uuid", "gitea_app_uuid"})
    env = check_env(env)
    secret_keys = check_secret_keys(secret_keys, env)
    check_timeout(timeout)
    r = read_app(app_uuid)
    s = cac.observe(app_uuid)
    if cac.self_check(s)["self_app"]:
        raise ValueError("Refused: cloning the MCP's own application would start a second server with its identity")
    src_host = cac.host_for(s["server_uuid"])
    host = src_host if host is None else host
    t = destination(host, destination_uuid)
    compose = r.get("build_pack") == "dockercompose"
    if compose and domains:
        raise ValueError("A Compose application routes per service: pass docker_compose_domains in settings, domains=[]")
    if compose and s["domains"] and "docker_compose_domains" not in settings:
        raise ValueError("The source has Compose domains; the clone needs its own docker_compose_domains in settings")
    if environment_uuid is not None:
        cf.valid_uuid(environment_uuid)
        envs = [e for g in cf.list_provision_targets()["groups"] for p in g["projects"] for e in p["environments"]
                if e["uuid"] == environment_uuid]
        if len(envs) != 1:
            raise ValueError("Unknown target environment; use coolify_list_targets")
        environment = envs[0]["name"]
    else:
        environment = None
    name_free(name)
    hosts = requested_hosts(domains, settings)
    free_domains(t["server_uuid"], hosts)
    branch = settings.get("git_branch", r.get("git_branch"))
    same_branch = branch == r.get("git_branch")
    if auto_deploy is None:
        # Same repository and branch: every push would deploy source and clone.
        auto_deploy = not same_branch
    tasks = scheduled_tasks(app_uuid)
    vols = storages(app_uuid)["volumes"]
    data = sorted({e["key"] for e in s["env"] if DATA_KEY.search(e["key"])} - set(env) - set(secret_keys))
    return {"operation": "clone", "host": t["host"], "target": t, "name": name,
            "source_app": {"uuid": app_uuid, "name": s["name"], "host": src_host, "build_pack": r.get("build_pack"),
                           "git_branch": r.get("git_branch"), "domains": s["domains"],
                           "environment_uuid": s.get("environment_uuid"),
                           "repository": core.redact(strip_userinfo(r.get("git_repository")) or "")},
            "environment_uuid": environment_uuid, "environment": environment, "domains": domains, "domain_hosts": hosts, "branch": branch,
            "settings": settings, "security_fields": flags(settings), "env": env, "secret_keys": secret_keys,
            "clone_volumes": clone_volumes, "volumes": vols, "scheduled_tasks": tasks,
            "keep_scheduled_tasks": keep_scheduled_tasks, "auto_deploy": auto_deploy, "shared_data_keys": data,
            "copied_secret_count": sum(1 for e in s["env"] if e["value_hidden"]), "deploy": deploy, "timeout": timeout,
            "dns": planned_dns(t["server_uuid"], hosts)}


def destination(host, destination_uuid=None):
    """Clone placement: a destination on the host's confirmed Coolify server (project/environment come from the source)."""
    from batch_ops import COOLIFY_SERVERS
    if not core.managed_host(host) or host not in COOLIFY_SERVERS:
        raise ValueError("Host has no confirmed Coolify server mapping")
    if destination_uuid is not None:
        cf.valid_uuid(destination_uuid)
    server_uuid = COOLIFY_SERVERS.confirm(host)
    found = [{"host": host, "server_uuid": server_uuid, "server": s["name"], "destination_uuid": d["uuid"], "destination": d["name"]}
             for g in cf.list_provision_targets()["groups"] for s in g["servers"]
             if s["uuid"] == server_uuid and s["can_host_resources"]
             for d in s["destinations"] if destination_uuid in (None, d["uuid"])]
    if len(found) != 1:
        raise ValueError("Coolify destination is missing or ambiguous; pass destination_uuid from coolify_list_targets")
    return found[0]


def verified_backups(app_uuid, max_age=86400):
    """Successful backups of this app within max_age with a successful verification, newest first."""
    import app_routines
    since = int(time.time()) - max_age
    found = []
    with core.transaction() as db:
        app_routines.tables(db)
        rows = db.execute("SELECT id,result FROM app_routines WHERE app=? AND mode='backup' AND created>=? ORDER BY created DESC",
                          (app_uuid, since)).fetchall()
        for rid, result in rows:
            if not result or not json.loads(result).get("ok"):
                continue
            if any(vres and json.loads(vres).get("ok") for (vres,) in
                   db.execute("SELECT result FROM app_routines WHERE mode='verify' AND source=?", (rid,)).fetchall()):
                found.append(rid)
    return found


def recent_verified_backup(app_uuid, max_age=86400):
    found = verified_backups(app_uuid, max_age)
    return found[0] if found else None


def scope_changes(plan, fresh, ignore=()):
    """Top-level plan keys whose fresh value differs from the approved card."""
    return sorted(k for k in set(plan) | set(fresh) if k not in ignore and plan.get(k) != fresh.get(k))


def make_delete(app_uuid, delete_volumes, delete_backups, delete_configurations, delete_connected_networks, docker_cleanup):
    opts = {"delete_volumes": delete_volumes, "delete_backups": delete_backups,
            "delete_configurations": delete_configurations, "delete_connected_networks": delete_connected_networks,
            "docker_cleanup": docker_cleanup}
    if any(type(v) is not bool for v in opts.values()):
        raise ValueError("Delete options must be booleans")
    r = read_app(app_uuid)
    s = cac.observe(app_uuid)
    if cac.self_check(s)["self_app"]:
        raise ValueError("Refused: this is the MCP server's own application")
    host = cac.host_for(s["server_uuid"])
    latest = deployments.list_deployments(app_uuid, 5).get("items", [])
    if any(d.get("deployment_state") in DEPLOY_ACTIVE for d in latest):
        raise ValueError("A deployment of this application is queued or running; wait for it to finish")
    backup = None
    if delete_volumes or delete_backups:
        backup = recent_verified_backup(app_uuid)
        if backup is None:
            raise ValueError("Deleting data needs a verified backup of this application from the last 24 hours: "
                             "run app_backup, then app_backup_verify (no card), and prepare again")
    return {"operation": "delete", "host": host, "server_uuid": s["server_uuid"], "app": {"uuid": app_uuid, "name": s["name"], "build_pack": r.get("build_pack"),
                                                         "domains": s["domains"], "status": s["status"]},
            "options": opts, "volumes": storages(app_uuid)["volumes"], "scheduled_tasks": scheduled_tasks(app_uuid),
            "backup_id": backup}


# ---------- card ----------

def digest(plan):
    return provision.digest(plan)


def checked(envelope):
    if (not isinstance(envelope, dict) or set(envelope) != {"plan", "fingerprint"}
            or digest(envelope["plan"]) != envelope["fingerprint"]):
        raise ValueError("Stored lifecycle scope mismatch")
    return envelope["plan"]


def subject(p):
    return p["app"]["uuid"] if "app" in p else "name:" + p["name"]


def store(plan):
    envelope = {"plan": plan, "fingerprint": digest(plan)}
    token = secrets.token_urlsafe(24)
    expires = int(time.time()) + 600
    with core.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        for (raw,) in db.execute("SELECT container FROM actions WHERE action=? AND (state IN ('queued','executing') "
                                 "OR (state='pending' AND expires>?))", (KIND, time.time())).fetchall():
            if subject(checked(json.loads(raw))) == subject(plan):
                raise ValueError("An open lifecycle action exists for this application; approve, reject or let it expire first")
        db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?)",
                   (token, plan["host"], json.dumps(envelope), KIND, expires, "pending", ""))
    return {**review(token, envelope), "expires": expires}


def shown(v, limit=200):
    text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + f"… ({len(text)} tekens; volledige waarde valt onder de scope-hash)"


def review(action_id, envelope):
    p = checked(envelope)
    op = p["operation"]
    lines = []
    if op in ("provision", "clone"):
        t = p["target"]
        lines += [f"Naam: {p['name']}", f"Server: {p['host']} ({t['server']}) · bestemming {t['destination']}"]
        if op == "provision":
            s = p["source"]
            lines += [f"Project/omgeving: {t['project']} / {t['environment']}",
                      f"Bron: {s['type']} · {s['repository']}" + (f" via GitHub App {s['github_app']}" if s.get("github_app") else ""),
                      f"Branch: {p['branch']} · build: {p['build_pack']}" + (f" · poorten {p['ports_exposes']}" if p["ports_exposes"] else "")]
        else:
            a = p["source_app"]
            lines += [f"Kloon van: {a['name']} ({a['uuid']}) op {a['host']}", f"Bron: {a['repository']} · branch {p['branch']} · build {a['build_pack']}"]
            if p["environment_uuid"]:
                lines.append(f"Verplaatsen naar omgeving: {p.get('environment') or ''} ({p['environment_uuid']})")
            lines.append(f"Geheimen: {p['copied_secret_count']} verborgen waarden worden binnen Coolify gekopieerd (nooit getoond)")
            if p["shared_data_keys"]:
                lines.append("LET OP data: de kloon gebruikt dezelfde " + ", ".join(p["shared_data_keys"])
                             + " als het origineel (mogelijk productiedata), tenzij overschreven")
            lines.append("Volumedata: " + ("WORDT GEKOPIEERD; het origineel stopt tijdens het kopiëren" if p["clone_volumes"]
                                           else f"niet gekopieerd ({len(p['volumes'])} lege volumes)"))
            if p["scheduled_tasks"]:
                lines.append(f"Geplande taken ({len(p['scheduled_tasks'])}): " + ("blijven actief op de kloon" if p["keep_scheduled_tasks"]
                                                                                   else "uitgeschakeld op de kloon"))
            lines.append("Auto-deploy bij push: " + ("aan" if p["auto_deploy"] else "uit")
                         + (" (zelfde branch als origineel)" if p["branch"] == a["git_branch"] else ""))
        lines.append("Domeinen: " + (", ".join(p["domains"] + compose_domains(p["settings"])) or "(geen)"))
        lines += coolify_dns.planned_lines(p.get("dns", []))
        for k, v in p["settings"].items():
            security = k in SECURITY_FIELDS
            lines.append(f"  {k}: {shown(v, 4000 if security else 200)}" + ("  [beveiligingsrelevant]" if security else ""))
        for k, v in p["env"].items():
            lines.append(f"  env {k}={v}")
        if p["secret_keys"]:
            lines.append("Geheimen via jouw secret-link (wacht max 10 min): " + ", ".join(p["secret_keys"]))
        lines.append("Daarna: " + ("deployen en verifiëren" if p["deploy"] else "niet deployen"))
        impact = ("Maakt één nieuwe Coolify-applicatie" + (" en deployt die" if p["deploy"] else "")
                  + ". Domeinen kunnen publiek bereikbaar worden. Geen automatische retry of opruiming; een mislukte stap laat de applicatie staan voor een aparte verwijderkaart.")
        if p["security_fields"]:
            impact += " Bevat beveiligingsrelevante velden: " + ", ".join(p["security_fields"]) + "."
        title = ("Coolify-app klonen: " if op == "clone" else "Coolify-app aanmaken: ") + p["name"]
    elif op == coolify_dns.OPERATION:
        lines, impact, title = coolify_dns.card(p)
    else:
        a, o = p["app"], p["options"]
        lines += [f"Applicatie: {a['name']} ({a['uuid']}) · {a['build_pack']} · {a['status']}",
                  f"Server: {p['host']}", "Domeinen: " + (", ".join(a["domains"]) or "(geen)"),
                  "Volumes: " + (", ".join(v["name"] or "?" for v in p["volumes"]) or "(geen)")
                  + (" → WORDEN GEWIST" if o["delete_volumes"] else " → blijven bewaard"),
                  "Back-ups: " + ("WORDEN GEWIST" if o["delete_backups"] else "blijven bewaard"),
                  f"Geplande taken: {len(p['scheduled_tasks'])} (verdwijnen met de applicatie)"]
        if p["backup_id"]:
            lines.append(f"Geverifieerde back-up: {p['backup_id']}")
        lines.append("Opties: " + ", ".join(f"{k}={'ja' if v else 'nee'}" for k, v in o.items()))
        impact = "Verwijdert deze applicatie definitief uit Coolify en stopt haar containers. Niet terug te draaien."
        if o["delete_volumes"]:
            impact += " Ook de persistente data wordt gewist (alleen terug te halen uit de genoemde back-up)."
        title = "Coolify-app verwijderen: " + a["name"]
    lines.append(f"Scope SHA-256: {envelope['fingerprint']}")
    return {"id": action_id, "host": p["host"], "action": KIND, "title": title, "script": "\n".join(lines),
            "impact": impact, "operation": operation_label(p), "config_fingerprint": envelope["fingerprint"]}


def operation_label(p):
    if p["operation"] == "delete":
        return "delete_data" if p["options"]["delete_volumes"] or p["options"]["delete_backups"] else "delete"
    return p["operation"] + ("_deploy" if p.get("deploy") else "")


def risk(operation):
    return {"provision": "change / Coolify application provisioning",
            "clone": "change / Coolify application provisioning",
            "provision_deploy": "disruptive / Coolify application provisioning and deployment",
            "clone_deploy": "disruptive / Coolify application provisioning and deployment",
            "dns_record": "change / create public DNS record",
            "delete": "destructive / delete Coolify application",
            "delete_data": "high / delete Coolify application and its data"}.get(operation)


def prepare_provision(*args):
    return store(make_provision(*args))


def prepare_clone(*args):
    return store(make_clone(*args))


def prepare_delete(*args):
    return store(make_delete(*args))


def prepare_dns(app_uuid, hostname):
    return store(coolify_dns.make(app_uuid, hostname))


# ---------- execution ----------

def stored_secrets(app_uuid, since):
    """Keys the owner stored and the controller verified through a secret link since `since`."""
    import secret_entry
    with core.transaction() as db:
        secret_entry.tables(db)
        rows = db.execute("SELECT key FROM web_secret_slots WHERE app_uuid=? AND state='stored_verified' AND finished>=?",
                          (app_uuid, since)).fetchall()
    return {k for (k,) in rows}


def wait_secrets(action_id, details, app_uuid, keys, since):
    """A value copied by a clone or present before is no proof: each key needs a new verified secret entry."""
    if not keys:
        return True
    deadline = time.monotonic() + SECRET_WAIT
    while True:
        missing = [k for k in keys if k not in stored_secrets(app_uuid, since)]
        details["secret_keys_missing"] = missing
        if not missing:
            return True
        details["next_step"] = ("Call coolify_app_secret_link(application_uuid, key) for each missing key and show the "
                                "links to the owner; the job continues by itself once all are stored.")
        core.job_update(action_id, "awaiting_secrets", details)
        if time.monotonic() >= deadline:
            return False
        time.sleep(10)


def follow(action_id, details, app_uuid, timeout):
    response = api("POST", "/applications/" + app_uuid + "/start?force=false")
    deployment = response.get("deployment_uuid") if isinstance(response, dict) else None
    cf.valid_uuid(deployment)
    details["deployment_uuid"] = deployment
    deadline = time.monotonic() + timeout
    state = "unknown"
    while time.monotonic() < deadline:
        try:
            state = deployments.deployment_status(app_uuid, deployment).get("deployment_state", "unknown")
            details["deployment_state"] = state
            core.job_update(action_id, "deployment", details)
        except (ValueError, RuntimeError):
            pass
        if state in DEPLOY_DONE:
            break
        time.sleep(5)
    return state


def auth_hosts():
    """Hosts of the configured authentication providers: the OIDC issuer plus HOMELAB_AUTH_REDIRECT_HOSTS."""
    hosts = {h.strip().lower() for h in os.environ.get("HOMELAB_AUTH_REDIRECT_HOSTS", "").split(",") if h.strip()}
    issuer = urlsplit(os.environ.get("OIDC_ISSUER", "")).hostname
    return hosts | ({issuer} if issuer else set())


def reach(probe, auth=frozenset()):
    """What one HTTPS probe of a domain proves: ok (2xx), auth_redirect (redirect to a configured authentication
    provider or a forward-auth path), auth_required (401/403), responds (another answer), unhealthy or unverified."""
    health = probe.get("health")
    if health == "redirect" and (probe.get("redirect_auth_path") is True or probe.get("redirect_host") in auth):
        return "auth_redirect"
    return {"healthy": "ok", "auth_required": "auth_required", "redirect": "responds", "inconclusive": "responds",
            "degraded": "responds", "unhealthy": "unhealthy"}.get(health, "unverified")


def probe_domains(host, hosts, addresses=frozenset()):
    """addresses: the server's public addresses. An answer from elsewhere (a wildcard) says nothing about the application."""
    import diagnostics
    auth, out = auth_hosts(), {}
    for h in hosts:
        try:
            probe = diagnostics.http_probe(host, h, 443)
            out[h] = coolify_dns.misrouted(h, probe, addresses) or reach(probe, auth)
        except (ValueError, RuntimeError):
            out[h] = "unverified"
    return out


def verify_runtime(details, uuid, host, hosts, unreadable=()):
    """(exit code, outcome, text). Four separate findings: container health (Coolify health check), reachability
    per domain, expected authentication, and application verification (internal health check or a 2xx answer).
    An expected authentication redirect or prompt is never a failure."""
    # Coolify can still report the container of the previous deployment, and the TLS certificate for a new
    # domain may arrive later: read both again until verified or VERIFY_WAIT, then judge the last reading.
    addresses = coolify_dns.server_addresses(uuid) if hosts else set()
    for attempt in range(max(1, VERIFY_WAIT // 5)):
        if attempt:
            time.sleep(5)
        try:
            status = str(cac.observe(uuid)["status"])
        except (ValueError, RuntimeError):
            status = "unknown"
        http = probe_domains(host, hosts, addresses)
        container = ("healthy" if status == "running:healthy" else "unhealthy" if "unhealthy" in status or (status != "unknown" and not status.startswith("running"))
                     else "unknown" if status == "unknown" else "running_no_health_check")
        application = ("verified_internal_health_check" if container == "healthy" else
                       "verified_http" if "ok" in http.values() else "not_verified")
        if (application != "not_verified" and container in ("healthy", "running_no_health_check")
                and all(c in ("ok", "auth_redirect", "auth_required") for c in http.values())):
            break
    details.update(app_status=status, container=container, runtime=container, http=http, application=application,
                   authentication=sorted(h for h, c in http.items() if c in ("auth_redirect", "auth_required")),
                   verify_attempts=attempt + 1)
    text = ("container " + status + (", HTTP " + ", ".join(f"{h} {c}" for h, c in http.items()) if http else ", no domains")
            + ", application " + application.replace("_", " "))
    if container == "unhealthy" or "unhealthy" in http.values():
        return 1, "deployed_unhealthy", text + ". Read coolify_deployment_logs."
    gaps = [f"{h}: {c}" for h, c in http.items() if c not in ("ok", "auth_redirect", "auth_required")]
    if container == "unknown" or {"unverified", "wildcard_dns", "stale_dns"} & set(http.values()) or unreadable or (application == "not_verified" and not http):
        if container == "unknown":
            gaps.append("container status not readable")
        if application == "not_verified" and not http:
            gaps.append("no health check and no domain")
        if unreadable:
            gaps.append("settings not readable back: " + ", ".join(unreadable))
        return 1, "deployed_unverified", text + ". Not verified: " + "; ".join(gaps) + "."
    if application != "not_verified" and not gaps:
        return 0, "deployed_verified", text + "."
    if application == "not_verified":
        gaps.append("application not verified behind " + ("authentication" if details["authentication"] else "its domains")
                    + ": enable the Coolify health check (settings health_check_enabled, health_check_path) for an internal check")
    return 0, "deployed_reachable", text + ". Deployment succeeded; not fully verified: " + "; ".join(gaps) + "."


def repo_key(value):
    v = (strip_userinfo(value) or "").strip().lower().rstrip("/")
    v = v[:-4] if v.endswith(".git") else v
    return re.sub(r"^https://github\.com/", "", v)


NOT_COMPARED = frozenset({"domains", "docker_compose_domains", "autogenerate_domain"})  # domains are checked on the projection


def verify_saved(p, uuid, s):
    """Compare the saved application with the card: placement, source, branch, settings, auto-deploy, tasks."""
    r = read_app(uuid)
    t = p["target"]
    want = dict(p["settings"], name=p["name"])
    differ, unreadable = [], []
    if p["operation"] == "provision":
        want.update(git_branch=p["branch"], build_pack=p["build_pack"])
        if p["ports_exposes"]:
            want["ports_exposes"] = p["ports_exposes"]
        if repo_key(r.get("git_repository")) != repo_key(p["source"]["repository"]):
            differ.append("git_repository")
        if source_type(r) != p["source"]["type"]:
            differ.append("source")
        environment = t["environment_uuid"]
    else:
        want["is_auto_deploy_enabled"] = p["auto_deploy"]
        if "git_repository" not in p["settings"] and repo_key(r.get("git_repository")) != repo_key(p["source_app"]["repository"]):
            differ.append("git_repository")
        environment = p["environment_uuid"] or p["source_app"].get("environment_uuid")
        tasks = scheduled_tasks(uuid)
        if len(tasks) != len(p["scheduled_tasks"]) or (not p["keep_scheduled_tasks"] and any(x["enabled"] for x in tasks)):
            differ.append("scheduled_tasks")
    if s.get("server_uuid") != t["server_uuid"] or s.get("destination_uuid") != t["destination_uuid"]:
        differ.append("placement")
    if environment and s.get("environment_uuid") != environment:
        differ.append("environment")
    for k, v in want.items():
        if k in NOT_COMPARED:
            continue
        ok = cac.settings_match(k, v, cac.settings_value(r, k))
        (unreadable if ok is None else differ if ok is False else []).append(k)
    return sorted(differ), sorted(unreadable)


def docker_names(host, what, uuid):
    """Container or volume names on the host that carry this application's uuid."""
    cf.valid_uuid(uuid)
    argv = (["docker", "ps", "-a", "--format", "{{.Names}}", "--filter", "name=" + uuid] if what == "containers"
            else ["docker", "volume", "ls", "-q", "--filter", "name=" + uuid])

    def name(line):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", line):
            raise ValueError("Unexpected docker name")
        return line
    r = core.run(host, argv, projection=core.ProjectedLines(name, 300))
    if r.get("exit_code") != 0 or r.get("projection_complete") is not True:
        raise RuntimeError("Docker listing not confirmed")
    return sorted(r["projection_records"])


def local_backups(app_uuid):
    import app_routines
    with core.transaction() as db:
        app_routines.tables(db)
        return db.execute("SELECT COUNT(*) FROM app_routines WHERE app=? AND mode='backup'", (app_uuid,)).fetchone()[0]


def execute(action_id, envelope):
    p = checked(envelope)
    if p["operation"] == "delete":
        return execute_delete(action_id, p, envelope)
    details = {"title": review(action_id, envelope)["title"], "operation": p["operation"], "name": p["name"] if "name" in p else p["app"]["name"],
               "host": p["host"], "fingerprint": envelope["fingerprint"]}

    def result(code, message, outcome):
        return {"exit_code": code, "output": message, "outcome": outcome, "verification": details}

    core.job_update(action_id, "preflight", details)
    if p["operation"] == coolify_dns.OPERATION:
        return coolify_dns.execute(p, details, result, lambda stage, d: core.job_update(action_id, stage, d))
    started = int(time.time())
    try:
        name_free(p["name"])
        free_domains(p["target"]["server_uuid"], p["domain_hosts"])
        if p["operation"] == "clone":
            # Re-read the source: configuration, branch, domains, tasks, volumes and data keys must still match the card.
            fresh = make_clone(p["source_app"]["uuid"], p["name"], p["domains"], p["host"], p["target"]["destination_uuid"],
                               p["environment_uuid"], p["settings"], p["env"], p["secret_keys"], p["clone_volumes"],
                               p["keep_scheduled_tasks"], p["auto_deploy"], p["deploy"], p["timeout"])
            changed = scope_changes(p, fresh, ignore=("dns",))
            if changed:
                details["scope_changed"] = changed
                return result(1, "Source application changed after review (" + ", ".join(changed) + "); nothing created.",
                              "blocked_scope_changed")
    except (provision.ApiError, ValueError, RuntimeError) as e:
        return result(1, "Preflight failed, nothing created: " + str(e)[:200], "blocked_preflight")

    try:
        details["failed_step"] = "create"
        core.job_update(action_id, "creating", details)
        if p["operation"] == "provision":
            t, s = p["target"], p["source"]
            body = {"project_uuid": t["project_uuid"], "environment_uuid": t["environment_uuid"],
                    "server_uuid": t["server_uuid"], "destination_uuid": t["destination_uuid"],
                    "git_repository": s["repository"], "git_branch": p["branch"], "build_pack": p["build_pack"],
                    "name": p["name"], "instant_deploy": False, "autogenerate_domain": False, **p["settings"]}
            if p["ports_exposes"]:
                body["ports_exposes"] = p["ports_exposes"]
            if p["domains"]:
                body["domains"] = ",".join(p["domains"])
            if s["type"] == "github_app":
                body["github_app_uuid"] = s["github_app_uuid"]
            if s["type"] == "deploy_key":
                body["private_key_uuid"] = s["private_key_uuid"]
            created = api("POST", CREATE_PATH[s["type"]], body)
        else:
            created = api("POST", f"/applications/{p['source_app']['uuid']}/clone",
                          {"destination_uuid": p["target"]["destination_uuid"], "name": p["name"],
                           "clone_volumes": p["clone_volumes"]})
        uuid = created.get("uuid") if isinstance(created, dict) else None
        cf.valid_uuid(uuid)
        details["app_uuid"] = uuid
        core.job_update(action_id, "configuring", details)
        if p["operation"] == "clone":
            details["failed_step"] = "clone_adjust"
            if p["environment_uuid"]:
                api("POST", f"/applications/{uuid}/move", {"environment_uuid": p["environment_uuid"]})
            patch = {**p["settings"], "is_auto_deploy_enabled": p["auto_deploy"]}
            if p["source_app"]["build_pack"] != "dockercompose":
                patch["domains"] = ",".join(p["domains"])
            api("PATCH", "/applications/" + uuid, patch)
            if not p["keep_scheduled_tasks"]:
                for task in scheduled_tasks(uuid):
                    if task["enabled"]:
                        api("PATCH", f"/applications/{uuid}/scheduled-tasks/{task['uuid']}", {"enabled": False})
        if p["env"]:
            details["failed_step"] = "env"
            api("PATCH", f"/applications/{uuid}/envs/bulk",
                {"data": [{"key": k, "value": v, "is_literal": True, "is_preview": False} for k, v in p["env"].items()]})
        details.pop("failed_step", None)
        core.job_update(action_id, "verifying", details)
        s = cac.observe(uuid, p["env"])
        rows = {e["key"]: e for e in s["env"]}
        if not all(rows.get(k, {}).get("matches_requested") for k in p["env"]):
            return result(1, "Application " + uuid + " created; environment not confirmed. Inspect it; no retry.", "created_unverified")
        saved = cac.hostnames(s["domains"])
        if not set(p["domain_hosts"]) <= set(saved) or (saved != p["domain_hosts"] and not p["settings"].get("autogenerate_domain")):
            details["domains_saved"] = s["domains"]
            return result(1, "Application " + uuid + " created; saved domains differ from the plan. Not deployed.", "created_unverified")
        differ, unreadable = verify_saved(p, uuid, s)
        details["settings_differ"], details["settings_unreadable"] = differ, unreadable
        if differ:
            return result(1, "Application " + uuid + " created; saved configuration differs from the card: " + ", ".join(differ)
                          + ". Not deployed; inspect with coolify_app_inspect.", "created_unverified")
        details["configured"] = True
    except provision.ApiError as e:
        details["api_status"] = e.status
        hint = (" The Coolify API token may lack the required permission." if e.status in (401, 403) else
                " Coolify rejected a field value (validation); it does not say which. Check the text fields on the card against"
                " Coolify's rules and prepare a new card." if e.status == 422 else "")
        made = "app_uuid" in details
        return result(1, ("Application " + details["app_uuid"] + " was created, but " if made else "Nothing created: ")
                      + "Coolify refused step " + details.get("failed_step", "?") + (f" (HTTP {e.status})" if e.status else "")
                      + ". No retry or cleanup." + hint, "created_partial" if made else "create_refused")
    except (ValueError, RuntimeError):
        made = "app_uuid" in details
        return result(1, ("Application " + details["app_uuid"] + " created; " if made else "")
                      + "outcome of step " + details.get("failed_step", "verify") + " not confirmed. Check coolify_list_applications before any new attempt.",
                      "created_partial" if made else "create_unconfirmed")

    if not wait_secrets(action_id, details, uuid, p["secret_keys"], started):
        return result(1, "Application " + uuid + " configured, but secrets " + ", ".join(details["secret_keys_missing"])
                      + " were not entered in time. Not deployed; enter them and redeploy with coolify_app_configure.", "awaiting_secrets_timeout")
    if not p["deploy"]:
        if unreadable:
            return result(1, "Application " + uuid + " created and configured; not deployed (as planned). Not verifiable: "
                          + ", ".join(unreadable) + ".", "created_unverified")
        core.job_update(action_id, "verified", details)
        return result(0, "Application " + uuid + " created and configured; every requested setting verified; not deployed (as planned).", "created_verified")
    try:
        core.job_update(action_id, "deployment", details)
        state = follow(action_id, details, uuid, p["timeout"])
    except provision.ApiError as e:
        details["api_status"] = e.status
        return result(1, "Application " + uuid + " configured; Coolify refused the deployment" + (f" (HTTP {e.status})" if e.status else "") + ".", "deploy_refused")
    except (ValueError, RuntimeError):
        return result(1, "Application " + uuid + " configured; deployment submission not confirmed. Check coolify_list_deployments.", "deploy_unconfirmed")
    if state != "succeeded":
        return result(124 if state not in ("failed", "cancelled") else 1,
                      "Application " + uuid + " configured; deployment " + state + ". Read coolify_deployment_logs.", "deployment_failed")
    core.job_update(action_id, "verifying", details)
    code, outcome, summary = verify_runtime(details, uuid, p["host"], p["domain_hosts"], unreadable)
    if outcome == "deployed_verified":
        core.job_update(action_id, "verified", details)
    return result(code, "Application " + uuid + ": deployment " + ("succeeded; " if code == 0 else "finished; ") + summary, outcome)


def execute_delete(action_id, p, envelope):
    a, o = p["app"], p["options"]
    details = {"title": review(action_id, envelope)["title"], "operation": "delete", "app_uuid": a["uuid"],
               "app": a["name"], "host": p["host"], "options": o, "fingerprint": envelope["fingerprint"]}

    def result(code, message, outcome):
        return {"exit_code": code, "output": message, "outcome": outcome, "verification": details}

    core.job_update(action_id, "preflight", details)
    try:
        fresh = make_delete(a["uuid"], **o)
    except (provision.ApiError, ValueError, RuntimeError) as e:
        return result(1, "Preflight failed, nothing deleted: " + str(e)[:200], "blocked_preflight")
    # Status may move between card and approval; everything else (domains, volumes, tasks, placement) must not.
    changed = scope_changes({**p, "app": {**a, "status": None}}, {**fresh, "app": {**fresh["app"], "status": None}}, {"backup_id"})
    if p["backup_id"] is not None and p["backup_id"] not in verified_backups(a["uuid"]):
        changed.append("backup_id")
    if changed:
        details["scope_changed"] = changed
        return result(1, "Application or its approved backup changed after review (" + ", ".join(changed) + "); nothing deleted.",
                      "blocked_scope_changed")
    try:
        volumes_before = docker_names(p["host"], "volumes", a["uuid"])
        details["volumes_before"] = volumes_before
        details["local_backups_before"] = local_backups(a["uuid"])
    except (ValueError, RuntimeError):
        return result(1, "Could not list the application's volumes before deleting; nothing deleted.", "blocked_preflight")
    try:
        core.job_update(action_id, "deleting", details)
        query = "&".join(f"{k}={'true' if v else 'false'}" for k, v in o.items())
        api("DELETE", f"/applications/{a['uuid']}?{query}")
    except provision.ApiError as e:
        details["api_status"] = e.status
        hint = " The Coolify API token lacks the 'delete' permission (owner decision)." if e.status in (401, 403) else ""
        return result(1, "Coolify refused the delete" + (f" (HTTP {e.status})" if e.status else "") + "." + hint, "delete_refused")
    except (ValueError, RuntimeError):
        return result(1, "Delete submission not confirmed; check coolify_app_inspect.", "delete_unconfirmed")
    core.job_update(action_id, "verifying", details)
    hosts = cac.hostnames(a["domains"])
    deadline = time.monotonic() + DELETE_WAIT
    checks = {}
    while True:
        try:
            try:
                read_app(a["uuid"])
                checks["api_gone"] = False
            except provision.ApiError as e:
                checks["api_gone"] = e.status == 404
            checks["containers_gone"] = not docker_names(p["host"], "containers", a["uuid"])
            checks["routing_gone"] = not set(hosts) & server_domains(fresh["server_uuid"])
            left = docker_names(p["host"], "volumes", a["uuid"])
            checks["volumes_as_agreed"] = (not left) if o["delete_volumes"] else set(details["volumes_before"]) <= set(left)
            checks["local_backups_kept"] = local_backups(a["uuid"]) == details["local_backups_before"]
        except (ValueError, RuntimeError):
            checks["listing"] = "not confirmed"
        details["checks"] = dict(checks)
        if all(v is True for v in checks.values()):
            core.job_update(action_id, "verified", details)
            return result(0, "Application deleted and verified: gone from Coolify, no containers, no routing for "
                          + (", ".join(hosts) or "(no domains)") + "; volumes " + ("deleted" if o["delete_volumes"] else "kept")
                          + ", backups kept.", "deleted_verified")
        if time.monotonic() >= deadline:
            break
        time.sleep(5)
        checks.pop("listing", None)
    open_checks = [k for k, v in details.get("checks", {}).items() if v is not True]
    return result(124, "Delete sent, but not everything is confirmed in time: " + ", ".join(open_checks)
                  + ". Check coolify_app_inspect and the host.", "delete_unconfirmed")
