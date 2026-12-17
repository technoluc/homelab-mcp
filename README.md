# Homelab MCP

Self-hosted MCP server for managing a homelab from ChatGPT, Claude (Code, web,
desktop) and Codex: one backend, one approval policy, native widgets where the
client supports them and equivalent text results everywhere else. No paid model
API is required; the server only talks to your own hosts.

## What it does

- **Inventory and diagnostics:** SSH/Docker inventory, host status, fixed
  read-only diagnostics, a server-validated read-only shell profile, logs,
  processes, filesystems, network/proxy/TLS/HTTP probes.
- **Infrastructure intelligence:** a dependency graph across hosts, Coolify,
  Arcane, Proxmox and NAS mounts, with impact analysis and automatic snapshot
  refresh.
- **Coolify:** services, applications, deployments and logs, configuration
  changes, provisioning, Cup-based image updates and batch updates.
- **Proxmox:** inventory over `pvesh` (SSH) or the API, VM preflight and
  provisioning, guest power actions.
- **QNAP:** status and read-only Igir reports; file uploads and downloads.
- **Routines:** backups, backup verification with isolated restore tests,
  data baselines and retention checks, temporary isolated test containers.
- **Jobs and approvals:** a durable job engine with `job_wait`, progress,
  automatic reporting and an audit log; approval cards (native widget or web
  fallback) for every risky action.

Approval follows **risk, not the tool**: fixed read-only tools, the validated
read-only shell and additive routines run without a card; destructive or
overwriting changes, restores over live data, security/access changes,
deployments and shell outside the read-only profile always need a human
approval. The server enforces this; an agent can never approve its own card.

## Quick start

1. Write a configuration file from [examples/homelab.example.yaml](examples/homelab.example.yaml)
   and validate it: `python homelab_config.py validate homelab.yaml`
   ([reference](docs/CONFIGURATION.md)).
2. Provide an SSH key and `known_hosts` for the hosts in the file (mounted
   read-only at `/ssh`), and optional integration credentials in the
   read-only secrets mount `/run/secrets/homelab-inventory`.
3. Configure an OIDC provider (owner-only) and the environment variables in
   [.env.example](.env.example).
4. Start with [compose.yaml](compose.yaml), mounting the configuration
   read-only and setting `HOMELAB_CONFIG`.
5. Connect your clients: [docs/CLIENTS.md](docs/CLIENTS.md).

Without a configuration file the server starts with every integration
disabled. Invalid configuration stops the server (fail-closed).

## Documentation

- [Configuration](docs/CONFIGURATION.md) and [example](examples/homelab.example.yaml)
- [Clients](docs/CLIENTS.md): ChatGPT, Claude Code, Claude web/desktop, Codex
- [Security model](docs/SECURITY.md), [OAuth revocation](docs/OAUTH_REVOCATION.md)
- [Native-first discovery](docs/NATIVE_FIRST.md), [dependencies](docs/DEPENDENCIES.md)
- [Releasing and repository protection](docs/RELEASING.md)
- [Skill](skills/homelab-mcp/SKILL.md)
- [Contributing](CONTRIBUTING.md), [agent rules](AGENTS.md)

## Development

```
HOMELAB_CONFIG=tests/fixtures/homelab.json python -m unittest discover -s tests -v
docker build -t homelab-mcp:local .
```

Tests use fictional infrastructure only. CI additionally runs runtime
security, cross-client, widget and browser tests against the built image.
