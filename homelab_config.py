"""Owner-declared, non-secret homelab configuration (schema v1).

One file describes the installation: managed hosts, NAS devices, Proxmox nodes
and guests, and the integration mappings that used to be constants in the code.
Secrets never live here; they stay in the environment or the secrets mount.

Source, in order (first match wins, never merged):
  1. HOMELAB_CONFIG=<path>  (.json read with json, anything else as YAML)
  2. legacy: HOSTS_FILE or hosts.json beside this module (hosts only)
  3. nothing: an empty configuration, every integration disabled

Every host, address, path and mapping a tool may touch comes from here. Tool
arguments can only select among configured entries; they can never add one.
Invalid configuration raises ConfigError at import, so the server fails closed.
Standard library only (YAML is imported lazily, only for a YAML file).
"""
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

SCHEMA_VERSION = 1
SUPPORTED_SCHEMA_VERSIONS = (1,)

NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\Z")
DNS = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
LABEL_PREFIX = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*\Z")
COOLIFY_UUID = re.compile(r"[a-z0-9]{20,40}\Z")
DOCKER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
ARCANE_ID = re.compile(r"(?:0|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\Z")
ABS_PATH = re.compile(r"/(?:[A-Za-z0-9._@+-]+/?)*\Z")
ROLES = ("coolify", "arcane_docker_vm", "docker", "other")
SUDO = ("nopasswd", "password", "none")
GUEST_KINDS = ("qemu", "lxc")
NAS_KINDS = ("qnap",)


class ConfigError(ValueError):
    pass


def _fail(path, message):
    raise ConfigError(f"homelab config: {path}: {message}")


def _mapping(value, path, allowed, required=()):
    if not isinstance(value, dict):
        _fail(path, "must be a mapping")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        _fail(path, "unknown key(s) " + ", ".join(map(str, unknown)))
    for key in required:
        if key not in value:
            _fail(path, f"missing required key '{key}'")
    return value


def _name(value, path):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        _fail(path, "must be a lowercase name (a-z, 0-9, '-')")
    return value


def _choice(value, path, choices):
    if value not in choices:
        _fail(path, "must be one of " + ", ".join(choices))
    return value


def _bool(value, path):
    if type(value) is not bool:
        _fail(path, "must be true or false")
    return value


def _address(value, path):
    """An IP address or DNS name. Hostnames are lowercased by the caller."""
    if not isinstance(value, str) or not value:
        _fail(path, "must be an IP address or DNS name")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if not DNS.fullmatch(value):
        _fail(path, "must be an IP address or DNS name")
    return value


def _ip(value, path):
    try:
        return str(ipaddress.ip_address(value))
    except (TypeError, ValueError):
        _fail(path, "must be an IP address")


def _ssh(value, path):
    if not isinstance(value, str) or value.count("@") != 1:
        _fail(path, "must be user@address")
    user, address = value.split("@")
    if not USER.fullmatch(user):
        _fail(path, "invalid SSH user")
    return user + "@" + _address(address.lower(), path)


def _path(value, path, allow_none=True):
    if value is None and allow_none:
        return None
    if (not isinstance(value, str) or not ABS_PATH.fullmatch(value) or value == "/"
            or "/../" in value + "/" or "/./" in value + "/" or "//" in value):
        _fail(path, "must be a plain absolute path")
    return value.rstrip("/")


def _list(value, path):
    if not isinstance(value, list):
        _fail(path, "must be a list")
    return value


def _unique(items, path):
    if len(set(items)) != len(items):
        _fail(path, "contains duplicates")
    return items


def validate(raw):
    """Return a normalized configuration dict, or raise ConfigError."""
    data = _mapping(raw, "<root>", ("schema_version", "instance", "hosts", "nas", "proxmox",
                                    "coolify", "cup", "arcane", "topology", "diagnostics"),
                    ("schema_version",))
    version = data["schema_version"]
    if type(version) is not int or version not in SUPPORTED_SCHEMA_VERSIONS:
        _fail("schema_version", f"unsupported (this server supports {list(SUPPORTED_SCHEMA_VERSIONS)})")

    instance = _mapping(data.get("instance", {}), "instance", ("id", "label_prefix"))
    out = {"schema_version": version, "instance": {
        "id": _name(instance.get("id", "homelab"), "instance.id"),
        "label_prefix": instance.get("label_prefix", "io.homelab-mcp")}}
    if not isinstance(out["instance"]["label_prefix"], str) or not LABEL_PREFIX.fullmatch(out["instance"]["label_prefix"]):
        _fail("instance.label_prefix", "must be a reverse-DNS style label prefix")

    hosts = {}
    for name, spec in _mapping(data.get("hosts", {}), "hosts", data.get("hosts", {}) or {}).items():
        p = f"hosts.{name}"
        _name(name, p)
        spec = _mapping(spec, p, ("ssh", "role", "sudo", "docker_requires_sudo"), ("ssh",))
        hosts[name] = {"ssh": _ssh(spec["ssh"], p + ".ssh"),
                       "role": _choice(spec.get("role", "other"), p + ".role", ROLES),
                       "sudo": _choice(spec.get("sudo", "nopasswd"), p + ".sudo", SUDO),
                       "docker_requires_sudo": _bool(spec.get("docker_requires_sudo", False), p + ".docker_requires_sudo")}

    nas = {}
    for name, spec in _mapping(data.get("nas", {}), "nas", data.get("nas", {}) or {}).items():
        p = f"nas.{name}"
        _name(name, p)
        spec = _mapping(spec, p, ("kind", "ssh", "label", "rom_share", "igir_root", "read_roots"), ("kind", "ssh"))
        ssh = _ssh(spec["ssh"], p + ".ssh")
        root = _path(spec.get("igir_root"), p + ".igir_root")
        share = _path(spec.get("rom_share"), p + ".rom_share")
        roots = {}
        for alias, path in _mapping(spec.get("read_roots", {}), p + ".read_roots", spec.get("read_roots", {}) or {}).items():
            _name(alias, f"{p}.read_roots.{alias}")
            roots[alias] = _path(path, f"{p}.read_roots.{alias}", False)
        label = spec.get("label", name)
        if not isinstance(label, str) or not 0 < len(label) <= 64:
            _fail(p + ".label", "must be a short text")
        nas[name] = {"kind": _choice(spec["kind"], p + ".kind", NAS_KINDS), "ssh": ssh,
                     "address": ssh.split("@", 1)[1], "label": label, "rom_share": share,
                     "igir_root": root, "read_roots": roots}

    pve = _mapping(data.get("proxmox", {}), "proxmox", ("ssh_user", "nodes", "guests"))
    pve_user = pve.get("ssh_user", "root")
    if not isinstance(pve_user, str) or not USER.fullmatch(pve_user):
        _fail("proxmox.ssh_user", "invalid SSH user")
    nodes = []
    for i, spec in enumerate(_list(pve.get("nodes", []), "proxmox.nodes")):
        p = f"proxmox.nodes[{i}]"
        spec = _mapping(spec, p, ("name", "address", "cluster"), ("name", "address", "cluster"))
        nodes.append({"name": _name(spec["name"], p + ".name"), "address": _ip(spec["address"], p + ".address"),
                      "cluster": _name(spec["cluster"], p + ".cluster")})
    _unique([n["name"] for n in nodes], "proxmox.nodes (names)")
    _unique([n["address"] for n in nodes], "proxmox.nodes (addresses)")
    node_names = {n["name"] for n in nodes}
    guests = []
    for i, spec in enumerate(_list(pve.get("guests", []), "proxmox.guests")):
        p = f"proxmox.guests[{i}]"
        spec = _mapping(spec, p, ("host", "node", "kind", "vmid"), ("host", "node", "kind", "vmid"))
        if spec["host"] not in hosts:
            _fail(p + ".host", "must be a configured host")
        if spec["node"] not in node_names:
            _fail(p + ".node", "must be a configured Proxmox node")
        if type(spec["vmid"]) is not int or not 100 <= spec["vmid"] <= 999999999:
            _fail(p + ".vmid", "must be a Proxmox VMID")
        guests.append({"host": spec["host"], "node": spec["node"],
                       "kind": _choice(spec["kind"], p + ".kind", GUEST_KINDS), "vmid": spec["vmid"]})
    _unique([g["host"] for g in guests], "proxmox.guests (hosts)")
    out["proxmox"] = {"ssh_user": pve_user, "nodes": nodes, "guests": guests}

    overlap = (set(hosts) & set(nas)) | (set(hosts) & node_names) | (set(nas) & node_names)
    if overlap:
        _fail("hosts/nas/proxmox", "names must be unique across sections: " + ", ".join(sorted(overlap)))
    out["hosts"], out["nas"] = hosts, nas

    def host_ref(value, path, allow_none=True):
        if value is None and allow_none:
            return None
        if value not in hosts:
            _fail(path, "must be a configured host")
        return value

    coolify = _mapping(data.get("coolify", {}), "coolify", ("control_host", "servers"))
    servers = {}
    for host, uuid in _mapping(coolify.get("servers", {}), "coolify.servers", coolify.get("servers", {}) or {}).items():
        host_ref(host, f"coolify.servers.{host}", False)
        if not isinstance(uuid, str) or not COOLIFY_UUID.fullmatch(uuid):
            _fail(f"coolify.servers.{host}", "must be a Coolify server UUID")
        servers[host] = uuid
    _unique(list(servers.values()), "coolify.servers (UUIDs)")
    out["coolify"] = {"control_host": host_ref(coolify.get("control_host"), "coolify.control_host"), "servers": servers}

    cup = _mapping(data.get("cup", {}), "cup", ("control_host", "container", "network"))
    out["cup"] = {"control_host": host_ref(cup.get("control_host"), "cup.control_host")}
    for key in ("container", "network"):
        value = cup.get(key)
        if value is not None and (not isinstance(value, str) or not DOCKER_NAME.fullmatch(value)):
            _fail(f"cup.{key}", "must be a Docker container/network name")
        out["cup"][key] = value
    if (out["cup"]["container"] is None) != (out["cup"]["network"] is None):
        _fail("cup", "container and network must be set together")

    arcane = _mapping(data.get("arcane", {}), "arcane", ("manager_host", "endpoints", "tls_suffixes", "agent_hosts", "agent_ids"))
    endpoints = []
    for i, spec in enumerate(_list(arcane.get("endpoints", []), "arcane.endpoints")):
        p = f"arcane.endpoints[{i}]"
        spec = _mapping(spec, p, ("address", "tls_name"), ("address",))
        tls = spec.get("tls_name")
        if tls is not None:
            tls = _address(str(tls).lower(), p + ".tls_name")
        endpoints.append({"address": _ip(spec["address"], p + ".address"), "tls_name": tls})
    _unique([e["address"] for e in endpoints], "arcane.endpoints (addresses)")
    suffixes = []
    for i, suffix in enumerate(_list(arcane.get("tls_suffixes", []), "arcane.tls_suffixes")):
        if not isinstance(suffix, str) or "." not in suffix or not DNS.fullmatch(suffix.lower()):
            _fail(f"arcane.tls_suffixes[{i}]", "must be a DNS suffix with at least two labels")
        suffixes.append(suffix.lower())
    agents = [host_ref(h, f"arcane.agent_hosts[{i}]", False) for i, h in enumerate(_list(arcane.get("agent_hosts", []), "arcane.agent_hosts"))]
    agent_ids = {}
    for host, ident in _mapping(arcane.get("agent_ids", {}), "arcane.agent_ids", arcane.get("agent_ids", {}) or {}).items():
        if host not in agents:
            _fail(f"arcane.agent_ids.{host}", "must be listed in arcane.agent_hosts")
        if not isinstance(ident, str) or not ARCANE_ID.fullmatch(ident):
            _fail(f"arcane.agent_ids.{host}", "must be an Arcane agent ID (0 or a UUID)")
        agent_ids[host] = ident
    _unique(list(agent_ids.values()), "arcane.agent_ids (IDs)")
    out["arcane"] = {"manager_host": host_ref(arcane.get("manager_host"), "arcane.manager_host"),
                     "endpoints": endpoints, "tls_suffixes": suffixes, "agent_hosts": _unique(agents, "arcane.agent_hosts"),
                     "agent_ids": agent_ids}

    topology = _mapping(data.get("topology", {}), "topology", ("origins",))
    origins = [host_ref(h, f"topology.origins[{i}]", False) for i, h in enumerate(_list(topology.get("origins", []), "topology.origins"))]
    out["topology"] = {"origins": _unique(origins, "topology.origins")}

    diag = _mapping(data.get("diagnostics", {}), "diagnostics", ("cidrs", "dns_suffixes"))
    cidrs = []
    for i, cidr in enumerate(_list(diag.get("cidrs", []), "diagnostics.cidrs")):
        try:
            net = ipaddress.ip_network(cidr, strict=True)
        except (TypeError, ValueError):
            _fail(f"diagnostics.cidrs[{i}]", "must be a CIDR network")
        if net.version != 4 or not (net.is_private or net in ipaddress.ip_network("100.64.0.0/10") or net.subnet_of(ipaddress.ip_network("100.64.0.0/10"))):
            _fail(f"diagnostics.cidrs[{i}]", "must be a private, loopback or CGNAT IPv4 range")
        cidrs.append(str(net))
    dns = []
    for i, suffix in enumerate(_list(diag.get("dns_suffixes", []), "diagnostics.dns_suffixes")):
        if not isinstance(suffix, str) or "." not in suffix or not DNS.fullmatch(suffix.lower()):
            _fail(f"diagnostics.dns_suffixes[{i}]", "must be a DNS suffix with at least two labels")
        dns.append(suffix.lower())
    out["diagnostics"] = {"cidrs": _unique(cidrs, "diagnostics.cidrs"), "dns_suffixes": _unique(dns, "diagnostics.dns_suffixes")}
    return out


def _legacy(path):
    hosts = json.loads(Path(path).read_text())
    if not isinstance(hosts, dict):
        raise ConfigError("homelab config: legacy hosts file must map host -> user@address")
    return {"schema_version": SCHEMA_VERSION, "hosts": {h: {"ssh": t} for h, t in hosts.items()}}


def read(path):
    text = Path(path).read_text()
    if str(path).endswith(".json"):
        return json.loads(text)
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - production image ships PyYAML
        raise ConfigError("homelab config: PyYAML is required for a YAML file; use .json instead") from exc
    return yaml.safe_load(text)


def load(environ=None):
    """Return (config, source) where source says where the configuration came from."""
    env = os.environ if environ is None else environ
    path = env.get("HOMELAB_CONFIG", "")
    if path:
        return validate(read(path)), "file"
    legacy = env.get("HOSTS_FILE") or str(Path(__file__).with_name("hosts.json"))
    if Path(legacy).is_file():
        print("homelab config: legacy hosts file in use; move to HOMELAB_CONFIG (schema v1)", file=sys.stderr)
        return validate(_legacy(legacy)), "legacy_hosts_file"
    return validate({"schema_version": SCHEMA_VERSION}), "empty"


CONFIG, SOURCE = load() if __name__ != "__main__" else (None, "cli")


def summary(config=None):
    """Bounded, non-secret description for status tools (no addresses)."""
    c = CONFIG if config is None else config
    return {"schema_version": c["schema_version"], "source": SOURCE, "instance": c["instance"]["id"],
            "hosts": len(c["hosts"]), "nas": len(c["nas"]), "proxmox_nodes": len(c["proxmox"]["nodes"]),
            "proxmox_guests": len(c["proxmox"]["guests"]), "coolify_servers": len(c["coolify"]["servers"]),
            "arcane_agent_hosts": len(c["arcane"]["agent_hosts"])}


if __name__ == "__main__":  # python homelab_config.py validate <path>
    if len(sys.argv) != 3 or sys.argv[1] != "validate":
        print("usage: python homelab_config.py validate <homelab.yaml|homelab.json>", file=sys.stderr)
        sys.exit(2)
    try:
        cfg = validate(read(sys.argv[2]))
    except (ConfigError, OSError, ValueError) as exc:
        print(f"invalid: {exc}", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(summary(cfg) | {"source": "file"}, sort_keys=True))
