# Native-first maintenance policy

Use existing native host profiles, inventory and authenticated connectors. Discover changing state rather than copying previous observations as configuration. Add operator configuration only for a documented unmet requirement, with owner review. Never infer authorization from a discovered target.

## Current configuration audit

- QNAP: existing native profile wrapper resolves Entware and Container Station. Do not assign PATH in model-generated commands, scripts or launchers. Known legacy prefix rejected before card; no general shell parsing. Igir #24 separately removes the two script assignments. Actual installed kit still requires version/release and controlled upgrade verification.
- GitHub: existing authenticated connector; no extra token or duplicate adapter. Exact SHA/event CI and Coolify runtime evidence remain independent.
- Read-only transfer metadata/hash: regular-host logical `transfers` derives native home; no absolute username or new variable. Explicit per-host scopes (including empty) remain authoritative, no symlink transfer root, no traversal or content export. QNAP scoped ROM roots unchanged. Missing directory is partial, not auto-created.
- SSH host inventory/MagicDNS and live container/service/guest identity are discovery inputs; `hosts.json`, NAS address, Proxmox node/TLS/expected cluster and Arcane address/agent mappings currently retain explicit trust/identity boundaries. Do not automatically widen trust or guess identity. Evaluate authoritative discovery and deduplicated mapping in follow-up before removing existing config.
- Keep Authentik owner restriction, TLS pinning/host keys, network and ingress allowlists, existing scoped Proxmox/Arcane credentials, optional sudo and approval flags. These are security boundaries, not avoidable duplication. No secrets read or changed in this audit.
- `.env.example` and compose contain historical/optional credential-source and feature flags; review docs versus actual deployment before removing or consolidating. Do not change runtime variables as part of this candidate.

## Acceptance

Run normal hostname/id diagnostics with no MCP approval card; test approval mechanics only when explicitly requested. Test QNAP native binary resolution, rejection of the known legacy prefix before card creation, scoped file hash with native home and explicit override, symlink/traversal rejection. Validate fresh loaded skills and tool descriptions. No arbitrary shell auto-approval, extra credentials, automatic replay or configuration migration.
