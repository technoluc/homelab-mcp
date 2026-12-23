# Configuration (schema v1)

Homelab MCP reads one owner-declared, **non-secret** configuration file that
describes the installation. Every host, address, path and mapping a tool may
touch comes from this file; tool arguments can only select among configured
entries and can never add one. Secrets stay in the environment or the
read-only secrets mount (see [the security model](SECURITY.md)).

## Source and precedence

Exactly one source is used, never merged:

1. `HOMELAB_CONFIG=/path/homelab.yaml` (or `.json`). Invalid or unreadable =
   the server refuses to start (fail-closed).
2. Legacy: `HOSTS_FILE` or a `hosts.json` beside the code. Only `hosts` is
   filled; every other integration is disabled. A warning is printed.
3. Nothing: an empty configuration, every integration disabled.

`DIAGNOSTIC_CIDRS` / `DIAGNOSTIC_DNS_SUFFIXES` in the environment still
override the `diagnostics` defaults (validated the same way). An empty or blank
value counts as not set (0.16.0; before, it emptied the list); `none` sets an
explicitly empty list. Integration
switches and secrets (`PVE_CLUSTER_*`, `ARCANE_INVENTORY_*`, `COOLIFY_API_*`,
`OIDC_*`, `SUDO_PASSWORD_*`) remain environment variables in v1.

Central sudo password (0.16.0): `HOMELAB_SUDO_PASSWORD_DEFAULT` is used for every
password-sudo host without its own `SUDO_PASSWORD_<ALIAS>`. Enter it with
`coolify_app_secret_link` (never in chat) and pass it through compose like the
other secrets. Verified onboarded hosts are password-sudo hosts and use it too
(0.16.2 host parity; `HOMELAB_ONBOARDED_SUDO=off` opts out); sudo follows the same
rules as on configured hosts: every `sudo_exec`/elevated `ssh_exec` is a card and the
fixed read-only profile may elevate without one. Every `SUDO_PASSWORD_*` value and
the default are redacted from outputs and logs.

Network discovery (0.16.0): `infra_refresh` also runs two fixed reads on each
configured host whose inventory read worked (at most 16): `tailscale status --json`
and `ip -j neigh show`, projected on the host to names, Tailscale IPs, OS, online
state, subnet routes and neighbour IP/MAC. Neighbours outside `diagnostics.cidrs`
are dropped; user, login, key and endpoint data never leave the host. The result
is topology evidence only (management configured, onboarded or discovered) and
adds no host, address or access. Nothing to configure per host; set
`HOMELAB_NETWORK_DISCOVERY=off` to send none of these reads (any other value than
`on` or empty also counts as off).

Coolify application verification treats a redirect to an authentication provider as an
expected login, not a failure. The OIDC issuer host counts automatically; list the hosts
of any other provider (comma-separated) in `HOMELAB_AUTH_REDIRECT_HOSTS`. Redirects to
an Authentik forward-auth path (`/outpost.goauthentik.io/`) or `/oauth2/` count on any host.

DNS records for application domains (`coolify_app_dns_create`) use Coolify's own Cloudflare
integration; nothing is configured here. Add a token in Coolify under Keys & Tokens >
Integration Tokens with only Zone > Zone > Read and Zone > DNS > Edit, limited to the zones
you want to allow: that token is the zone allowlist. Turn "Automatically configure DNS" off
to keep every new record behind its own card; when it is on, Coolify creates records itself
and the provision and clone cards say so. Do not reuse the certificate (DNS challenge) token
of the proxy. `COOLIFY_API_TOKEN` must belong to a team admin or owner to read the zones.
`dns_record_status` follows the diagnostics DNS allowlist and needs outbound DNS (port 53).

Validate before deploying:

```
python homelab_config.py validate homelab.yaml
```

## Reference

See [examples/homelab.example.yaml](../examples/homelab.example.yaml) for a
complete, commented example.

| Key | Meaning |
|---|---|
| `schema_version` | Required. This server supports `1`. |
| `instance.id` | Short instance name. |
| `instance.label_prefix` | Reverse-DNS prefix for Docker labels on routine test containers (default `io.homelab-mcp`). Changing it changes the routine-test recipe digest. |
| `hosts.<alias>.ssh` | `user@address` used with strict known_hosts. |
| `hosts.<alias>.role` | `coolify`, `arcane_docker_vm`, `docker` or `other` (topology label only, never authority). |
| `hosts.<alias>.sudo` | `nopasswd` (default), `password` (needs `SUDO_PASSWORD_<ALIAS>` or the central `HOMELAB_SUDO_PASSWORD_DEFAULT`; the per-host value wins), `none`. |
| `hosts.<alias>.docker_requires_sudo` | Docker reads/actions on this host always elevate. |
| `nas.<alias>` | `kind: qnap`, `ssh`, `label`, `rom_share`, `igir_root`, `read_roots` (alias → absolute path for read-only file tools). |
| `proxmox.ssh_user` | SSH user for the nodes (default `root`; reads are fixed `pvesh get`, changes need approval). |
| `proxmox.nodes[]` | `name`, `address` (IP), `cluster`. |
| `proxmox.guests[]` | Which managed host is which guest: `host`, `node`, `kind` (`qemu`/`lxc`), `vmid`. |
| `coolify.control_host` / `coolify.servers` | Host running Coolify; SSH alias → Coolify server UUID. |
| `cup.control_host` | Host running Cup. |
| `cup.container`, `cup.network` | Docker container name of Cup and the Compose network it joins (set both, or neither to disable Cup). The adapter still checks the image version, running state and a private network address before calling Cup. |
| `arcane.manager_host`, `endpoints[]`, `tls_suffixes`, `agent_hosts`, `agent_ids` | Allowed Arcane HTTPS endpoints (an endpoint's own `tls_name` is accepted for that address; other TLS names must sit under a suffix), the hosts that may map to agents, and their agent IDs (`0` or a UUID; the legacy `ARCANE_AGENT_<HOST>` variable must agree when both are set). |
| `topology.origins` | Hosts that probe routes to the Proxmox nodes. |
| `diagnostics.cidrs` / `dns_suffixes` | Default diagnostic target policy. Only private, loopback or CGNAT IPv4 ranges. |

Guest-agent diagnostics (`proxmox_guest_check`) are governed by one central
environment policy, not per guest: `HOMELAB_QGA_PROFILES`. The fixed information reads of `proxmox_guest_info` have their own central switch, `HOMELAB_QGA_INFO=on` (unset: off); the Proxmox tag `mcp-qga-deny` excludes a guest from both. Unset, empty or
`none` keeps them off. `default` enables the five fixed read-only profiles
(`failed_units`, `service_status`, `listening_ports`, `resources`, `readiness`);
a list enables exactly those (`default` may stand for the five in a list); an
unknown entry disables all. The guest agent runs
commands as root inside the guest. `journal_tail` carries the most risk (its
redaction is best-effort pattern matching) and is only enabled when listed
explicitly. Which guests the enabled profiles may reach is a
second central value, `HOMELAB_QGA_TARGETS`: `configured` (the default: guests
nominated by a configured managed host or a verified onboarding, and only
after their instance identity is verified: the guest's host key, read once
through the agent, must equal the key the server already trusts, and a second
fixed agent read must show the server's live SSH session to that trusted host
(the configured user, no sudo): its TCP connection, or, for SSH servers without
a kernel socket per session such as Tailscale SSH, the session's own process
carrying a fresh server nonce and the PID the host reports; bound to the
hypervisor's SMBIOS UUID and VM generation ID; a clone, restore, rollback or
reused VMID is re-verified automatically and a different key is refused),
`tag:<name>`
(guests carrying that Proxmox tag, set by the owner on the hypervisor), `all`
(every running QEMU guest with an agent in the configured clusters) or `none`;
anything else disables every target. The Proxmox tag `mcp-qga-deny` always
excludes a guest. `proxmox_guest_info` needs no policy: it uses only fixed read
endpoints of the agent.

Guest service actions (`prepare_guest_service_action`) are a separate central
switch, `HOMELAB_QGA_ACTIONS` (only `restart`; empty, the default, disables
them; an unknown entry disables all). They reach the same guests as the target
policy above, always need one approval card, never touch the guest agent's
own unit and are never retried after a timeout.

Onboarding (`prepare_host_onboarding`) registers a running QEMU guest as an
SSH host with one approval card, without editing this file. It is off unless
`HOMELAB_ONBOARDING=qga`. The guest must report exactly one IPv4 address inside
`diagnostics.cidrs` (when it reports several, exactly one Tailscale address in
`100.64.0.0/10` wins if that range is in `diagnostics.cidrs`; otherwise nothing
is guessed), an ed25519 host key and have the central user
`HOMELAB_ONBOARDING_USER` (default `homelab-mcp`, never uid 0; an existing
everyday account such as your own login user is allowed) and `runuser`
(util-linux; images without it, such as busybox-based ones, are refused safely
and cannot be onboarded). `HOMELAB_QGA_TARGETS=none` or `tag:<name>` also narrows which
guests can be onboarded, and the guest needs an SMBIOS UUID in its hypervisor
configuration (its instance identity is bound at approval). Registered hosts
live in the data volume with their own `known_hosts`. Host parity (0.16.2): once
verified, a registered host is a managed host like any configured one, for every
tool (Docker, container actions, transfers, routines, node diagnostics, workflows,
infrastructure snapshot and widgets), with the account's real rights: Docker
directly when the account is in the `docker` group, otherwise through sudo with the
central password; approval follows risk exactly as on configured hosts. The
installed key line is `restrict`ed but runs as that account, so before the card the
server reads the account's groups inside the guest and the card names any of
`sudo`, `wheel`, `admin` or `docker` (sudo rules outside groups are not read).
Coolify and Arcane mappings follow automatically (0.16.4), only on proven identity:
a Coolify server maps to an onboarded host when its IP is the registration address and it
presents the registration's pinned host key to the Coolify host (an equal IP on another
network proves nothing); the mapping is re-proven before every Coolify mutation and dropped
at once on revocation, re-onboarding or an address change. An Arcane agent maps when it
reports a Docker container ID that the host's own `docker ps` also lists. Configured
mappings always win. An expired shell card for an alias is renewed only while the
registration is the same one the card was reviewed for. A guest whose account
already holds the server key without the onboarding tag is refused: that key
would bypass `restrict` and could not be revoked by offboarding. Once verified, the alias
works in every tool that takes a host, without editing this file or redeploying. `onboarded_host_check`
follows an address change only when the instance identity is still verified
and SSH at the new address proves the pinned key. A revocation removes local use
at once; if removal inside the guest is not confirmed the row stays `revoking`
until a new card finishes it. Names, addresses and guests in this file always win.

Secret sinks (`secret_sink_link`) are built-in templates enabled centrally with
`HOMELAB_SECRET_SINKS` (comma list; empty, the default, disables them). The only
template is `host_credstore`: one file `/etc/credstore/<name>` (root, 0600, for
systemd `LoadCredential=`) on a managed host with passwordless sudo or with its
sudo password available (host, central default, or onboarded with central sudo on;
the password unlocks sudo first and never shares a stream with the secret),
never the NAS or a hypervisor. There is no per-host, per-secret or per-service
setting. The owner types the value on the Authentik-protected web page
(`WEB_APPROVALS_ENABLED=true`); it travels on stdin to a fixed program that
verifies its SHA-256 on the host before an atomic rename, and is never placed in
arguments, results, logs or the database. Failed or uncertain writes are not
retried. One writer per target file at a time (a durable lease, also across
restarts); a replace only overwrites the file generation (inode, mtime and size,
never content) that the link or card saw, so a file changed in between is left
alone; temp files of an interrupted write are removed by the next write; and
there is no rollback copy: before the rename the old file is untouched, after it
the new file is verified, and an unverified result is reported, never undone.

Provider delivery (`prepare_secret_delivery`) lets the server fetch a secret
from a provider after one approval card and hand it straight to a sink. The
only provider is `cloudflare_tunnel` (the connector token of one Cloudflare
Tunnel, fetched from the fixed host `api.cloudflare.com`). It is off unless the
operator sets `CLOUDFLARE_ACCOUNT_ID` (32 hex characters), places an API token
with only the Cloudflare Tunnel read permission in the server-side secret file
`/run/secrets/homelab-inventory/cloudflare.api-token` (mode 0400, owned by the
server user) or, with `CLOUDFLARE_API_TOKEN_SOURCE=env`, enters it as the Coolify
secret `CLOUDFLARE_API_TOKEN` through `coolify_app_secret_link` (no SSH step; the
value is redacted from every output), and enables the `host_credstore` sink. Tool arguments only choose
a tunnel UUID within that account and a configured managed host. Manual entry
with `secret_sink_link` remains the fallback.

Validation rejects unknown keys, references to unconfigured hosts or nodes,
names reused across `hosts`/`nas`/`proxmox`, duplicate addresses or UUIDs,
non-absolute or traversing paths, public diagnostic ranges and unsupported
schema versions.

## Migrating from hosts.json and built-in constants

1. Start from the example; copy each `hosts.json` entry to `hosts.<alias>.ssh`.
2. Move what used to be code constants into the file: NAS, Proxmox nodes and
   guests, Coolify server UUIDs, Cup/Coolify control host, Arcane endpoints and
   agent hosts, topology origins, diagnostic defaults, sudo profiles.
3. `python homelab_config.py validate`, then mount the file read-only and set
   `HOMELAB_CONFIG`. Compare `server_capabilities`/`auth_check` and the tool
   catalog before and after; they must be identical.

Schema changes bump `schema_version`; a server only starts with a version it
lists in `SUPPORTED_SCHEMA_VERSIONS`.
