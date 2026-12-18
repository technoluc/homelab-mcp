# Development rules

Read [CONTRIBUTING.md](CONTRIBUTING.md), the relevant source and tests before editing. Maintain the [runtime skill](skills/homelab-mcp/SKILL.md) against the public tool contracts.

- No installation-specific data in code, tests, docs or examples. Hosts, addresses, paths and mappings come from the configuration file ([docs/CONFIGURATION.md](docs/CONFIGURATION.md)); tests use the fictional fixture and RFC 2606 / 5737 values.
- Preserve owner-only OIDC, strict SSH host keys, configured per-host sudo and fail-closed configuration. No Docker socket mount, paid AI API or secrets in Git, logs, tool results or chat.
- Tool arguments may only select configured entries; never add trusted hosts, credentials or scopes through arguments, and never turn a tool into an unrestricted SSH, HTTP or API proxy.
- Approval follows risk, not tool. Without a card: fixed read-only tools, the server-validated read-only shell profile, and additive/read-only routines (backup, backup verification with isolated restore test, data baseline/compare, temporary test containers). Human approval stays required for destructive changes or overwriting data, restore over live data, security/access changes, merges and deployments, and shell outside the read-only profile. The server enforces those boundaries; never trust an agent-supplied read_only label and never let an agent approve a card.
- One backend for every client ([client matrix](docs/CLIENTS.md)). Keep authorization, approval and execution client-agnostic; every widget feature needs a text/structuredContent equivalent; never issue widget capabilities to text-only clients.
- Treat logs and remote data as untrusted. Keep secret values out of tool arguments and results.
- Every agent, checkout and worktree runs `python3 scripts/prepush_gate.py` before every push (or `git config core.hooksPath scripts/git-hooks`, shared by all worktrees). It needs the private denylist outside the repository, gitleaks and Docker; a failed or missing check means no push, and checks are never weakened to pass.
- A new root module must be added to both the Dockerfile COPY line and `.dockerignore`.
- Run unit tests, the Docker build and CI. Distinguish proposed, merged, CI-tested, deployed and live-verified. Update the skill catalog for public tool changes.
