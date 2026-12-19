# Changelog

## Unreleased (0.14 candidate)

- OpenBot (0.13.3 live test): a registration that contains OpenBot's loopback `/mcp-auth` next to its `/callback` fallback is now labelled `oauth_client=openbot` (it was `loopback`). The OpenBot-only approval sentence now also asks to write the complete `approval_url` as plain text. Other clients unchanged.

Additive tools only (see `docs/design/v0.14-autonomous-infrastructure.md`). Upgrade notes:

- `proxmox_guest_check` stays off after an upgrade: `HOMELAB_QGA_PROFILES` unset, empty or `none` means off. `HOMELAB_QGA_PROFILES=default` enables the five read-only profiles centrally (no per-guest setting); they run only on guests whose instance identity is verified. `journal_tail` stays off unless listed (`default,journal_tail`).
- `proxmox_guest_info` stays off after an upgrade: `HOMELAB_QGA_INFO=on` enables the fixed information reads centrally; guests tagged `mcp-qga-deny` are always excluded.
- Onboarding, secret sinks, provider delivery and guest service actions stay off until enabled centrally.

## 0.13.3

OpenBot follow-up. No tool, schema, annotation, visibility, risk or approval-routing change.

- `auth_check.client_profile.oauth_client`: the OAuth client family from the server's own registration behind the access token (`openbot`, `chatgpt`, `claude`, `loopback`, `other`, `unknown`). OpenBot's provider CLI reports itself as `claude-code`, so `clientInfo` alone named the wrong client in the 0.13.2 acceptance.
- For OpenBot registrations only, the text-only approval instruction adds one explicit sentence to keep calling `job_wait` in the same turn (the owner approves in the browser and sends no chat message). All other clients keep the exact 0.13.2 instruction.

## 0.13.2

Maintenance release. No tool, schema, annotation, visibility or approval-routing change.

- Release automation (E6a): a merged version bump on `main` starts the release; `release.yml` plans with exact commit, check and tag rules, waits for the protected `release` environment, publishes and verifies the image against the commit; the verified image `vX.Y.Z` and the release manifest are the release record (no git tag is created, so `v*` tag protection stays administrator-only; `GITHUB_TOKEN` with `contents: read` and `packages: write`). An unclear registry lookup never rebuilds or overwrites a release image. `housekeeping.yml` lists provably redundant CI probe branches as a dry run and deletes them only after owner acceptance (`HOUSEKEEPING_DELETE`). Deployments stay manual in Coolify and run through the existing card-bound redeploy (see `docs/RELEASING.md`).
- OAuth: opt-in client family `openbot` for OpenBot 0.92.x as an outgoing Streamable HTTP MCP client. It allows only OpenBot's loopback redirects `http://127.0.0.1|localhost:<port>/mcp-auth` and `/callback`. Not in the default; enable it in `HOMELAB_OAUTH_CLIENTS`. OpenBot's web return pages, the `openbot://` scheme, the vendor relay and private-address hosts stay refused. Existing families are unchanged.
- A refused dynamic client registration logs one redacted line (error code and redirect class; no body, client name, query, credential or private address).
- Web review: a click after the 5-minute review session now shows "Reviewsessie verlopen · niets beslist" with a link to sign in again, instead of the generic access page; with a valid session a refused decision (card expired, decided elsewhere, stale form) says "Keuze niet verwerkt · niets beslist" with a link to the current status; a failed or slow login says nothing was decided; the review page shows when the session and the card end. Authorization and every HTTP status code are unchanged.
- `clientInfo` names containing `openbot` get the fixed label `openbot` (text-only presentation unless the UI extension is announced).

## 0.13.1

Reliability release. No tool, schema, annotation, visibility or approval-routing change.

- `auth_check.identity` reports `software_version`, `software_commit` (from the image; release builds pass the tagged commit as `HOMELAB_SOFTWARE_COMMIT`, also the OCI revision label) and `config_commit` (the deployment's `SOURCE_COMMIT`). `build` keeps its meaning.
- `compose.yaml` has a liveness healthcheck on the fixed, unauthenticated `/healthz` (loopback, no proxy, shell or credentials; 10 s interval).
- Instructions no longer contradict behaviour: prompts defer to each action's approval instruction (one follow-up path; ChatGPT's card reports back), `homelab_updates` reads cached CUP results unless a fresh scan is requested, `cup_list_updates` is described as the fresh scan it is, and the background snapshot refresh is documented at its real 300 s threshold.
- The Docker build context no longer carries the test tree or local bytecode.
- A behaviour contract (`tests/behavior_contract.py`, golden from 0.13.0) guards the public surface per client; text changes need a reviewed, hash-pinned entry.

## 0.13.0

First release from a clean repository.

- Installation-specific data (hosts, Proxmox nodes and guests, NAS, Coolify servers, Arcane endpoints, diagnostics scope) moved out of the code into an owner configuration file, `homelab.yaml` (schema v1). See [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- `hosts.json` is no longer baked into the image; it is still read as a legacy fallback for hosts only.
- The approval widget no longer carries a fixed host list.
- Documentation rewritten for a generic installation.
