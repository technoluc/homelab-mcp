# Changelog

## 0.18.1

- `coolify_app_dns_create` can now end `created_verified` for a record behind the Cloudflare proxy. The job compares the page the public domain serves with the page the application's own server serves (same redirect, body or title), because an answer from the proxy alone does not show which server is behind it. Before, every proxied record ended `created_app_unverified`.

## 0.18.0

DNS for Coolify application domains (owner request 2026-12-22). Uses the Cloudflare DNS integration built into Coolify 4.7; this server gets no Cloudflare DNS token and no new setting.

- Cause: a new app with a new domain could end `deployed_verified` while the domain had no DNS record. A proxied wildcard sent visitors to another server, which answered HTTP 200.
- New card-free read `dns_record_status`: asks the zone's authoritative nameservers whether a hostname has its own record or only a wildcard answer, also when both give the same proxy addresses, and which Coolify DNS zone manages it.
- New `coolify_app_dns_create`: one card (zone, name, type, target, proxy status) for one new A or AAAA record of a saved application domain, pointing at that application's server. An existing record, identical or conflicting, is refused; nothing is ever changed or removed. After a timeout the job reads back and never sends the request again. `created_verified` needs the record in the zone, a connection to this server and a proxy route to this application.
- `coolify_app_provision` and `coolify_app_clone` cards show the DNS state of every new domain and warn when it has no own record or only resolves through a wildcard, or when Coolify will create the record itself.
- Deployment verification no longer accepts an answer from another server: a domain that only resolves through a wildcard elsewhere is `wildcard_dns` and an old cached answer `stale_dns`; both end `deployed_unverified`.

## 0.17.2

Fixes from the v0.17.1 live acceptance (2026-12-21). No tool name, schema, description, risk class or approval route changed; no extra cards.

- Deployment verification read Coolify's status and the domains once. The first reading could still be the previous container (`exited:unhealthy`) or HTTPS before the new certificate, so working apps ended `deployed_unhealthy`. The job now reads both again every 5 seconds until verified or 5 minutes, then judges the last reading (`verify_attempts` in the result). A lasting failure is still reported as such.
- A `description` with characters Coolify 4.7.13 refuses (for example `;`) is refused before the card instead of costing a card with HTTP 422; names need at least 3 characters like in Coolify. A 422 from Coolify now says that a field value was rejected.
- The clone card names the target environment instead of only its uuid.

## 0.17.1

Independent review fixes for the Coolify application lifecycle. No tool name, schema, description, risk class or approval route changed; no extra cards.

- `coolify_app_clone` re-reads the source application right before cloning (repository, branch, build pack, domains, environment, scheduled tasks, volumes, data-related keys, secret count) and stops with `blocked_scope_changed`, nothing created, when it no longer matches the card.
- `coolify_app_delete` compares the whole approved scope again before deleting (placement, domains, build pack, volumes, scheduled tasks) and requires the exact approved backup to still be a verified backup; a newer backup does not stand in for it. A changed runtime status alone does not block.
- `coolify_app_configure` with `settings`: a requested setting that Coolify does not return can no longer end as `configured_verified` or `deployed_verified`; the job ends `configured_unverified` or `deployed_unverified` and names the fields.

## 0.17.0

Coolify application lifecycle for Git applications (owner approval 2026-12-21; design: docs/design/v0.17-coolify-app-lifecycle.md). Uses the official Coolify REST API with the existing provisioning credential; the built-in Coolify MCP server stays off.

- New card-free reads: `coolify_app_sources` (GitHub Apps, their repositories and branches; deploy keys by identity and fingerprint, never key material) and `coolify_app_inspect` (configuration without credentials, commands or values; data-related env keys, scheduled tasks, volumes, last deployment).
- `coolify_app_provision`: one card for a complete new application from a public repository, a GitHub App or a deploy key: create (never instant-deploy), configure, owner secret entry (job stage `awaiting_secrets`, max 10 minutes, through `coolify_app_secret_link`), deploy and verify (deployment, runtime status, HTTP probe of the domains).
- `coolify_app_clone`: one card to clone, adjust and optionally deploy and verify. Coolify copies settings and secrets server-side. New domains are required and checked against every domain on the server; scheduled tasks are disabled and auto-deploy is off on a same-branch clone unless asked; env keys that point at data are listed on the card; volume data is copied only with `clone_volumes=true`.
- `coolify_app_delete`: always its own card. Every Coolify delete option is sent explicitly (Coolify defaults to deleting everything); volumes and backups are kept by default; deleting data needs a verified backup of the app from the last 24 hours. Refused for this server's own app and during a deployment.
- `coolify_app_configure` takes `settings`: any Coolify application field by its API name and type, including Docker options, labels, deploy commands, networks, GPU, raw Compose and a Git source switch. Security-relevant fields are flagged on the card. Secret-valued fields are refused for now (roadmap: owner secret link).
- Verification (independent review 2026-12-21): after create or clone the job compares placement, environment, Git source and branch, every requested setting, auto-deploy and scheduled tasks before deploying; `deployed_verified` only when the application is verified (Coolify health check healthy, or a 2xx answer) and every domain answers or expects authentication; `deployed_reachable` when the deployment succeeded but the application behind authentication has no health check; otherwise `deployed_unverified` or `deployed_unhealthy` with the reason. Container health, reachability, expected authentication and application verification are reported separately. A redirect to the configured authentication provider (OIDC issuer host, `HOMELAB_AUTH_REDIRECT_HOSTS`, or an Authentik forward-auth path) is an expected authentication, never a deployment failure; `http_probe` now also reports the redirect host and a forward-auth marker (never the path or query); a key in `secret_keys` counts only after a new verified owner secret entry; delete verifies API, containers, routing, volumes and local backups. Secret-looking values in free fields are refused and `coolify_app_inspect` is redacted.
- New risk labels for provisioning, provisioning with deployment, delete and delete with data. Existing tools, cards and approval routes are unchanged.

## 0.16.7

Phase 8 preparation. No tool name, schema, description, risk class or approval route changed.

- The Cloudflare API token for `prepare_secret_delivery` can come from the Coolify secret `CLOUDFLARE_API_TOKEN` (`CLOUDFLARE_API_TOKEN_SOURCE=env`, entered with `coolify_app_secret_link`) instead of a file placed over SSH. The file stays the default.
- `coolify_app_configure` accepts owner switches whose name holds a secret word but whose value is a fixed vocabulary (`HOMELAB_SECRET_SINKS` with known sink names, `*_SECRET_SOURCE`/`*_TOKEN_SOURCE` with `env` or `file`), so activating phase 7 is one deploy card instead of a secret link plus a card. Any other value under such a name is still refused.
- `CLOUDFLARE_API_TOKEN` and `ARCANE_INVENTORY_API_KEY` values are redacted from stored job output like the other server secrets.
- Fix (phase 7 live acceptance): secret sinks on password-sudo hosts failed with every write, because the writer relied on a cached sudo credential that `sudo -k` never records (sudo-rs, the Ubuntu 26.04 default, and classic sudo). sudo's stdin now only ever holds the password line; the secret reaches the root writer through a FIFO in a private directory (kernel pipe, never a file). A wrong password, a refused second prompt or NOPASSWD sudo can therefore never read secret data as a password attempt, and NOPASSWD hosts no longer get the password line in front of the data. A refused sudo reports `refused_sudo` instead of the misleading `refused_target`.

## 0.16.6

Findings from the 0.16.5 live acceptance. No tool name, schema, description, risk class or approval route changed.

- An unknown Coolify service UUID now says so (`Unknown Coolify service`) instead of the generic "Coolify command failed".
- `coolify_service_status` reads onboarded hosts on the same bounded parallel path as configured hosts.
- `coolify_service_status` adds `placement` (`match`, `server_mismatch` or `unmapped`), so a service on another Coolify server than the host's is visible instead of an empty container list.

## 0.16.5

Host parity (owner review 2026-12-20). No tool name, schema, description, risk class or approval route changed.

- `coolify_update` (single service) accepted only configured hosts. It now uses the same host rule as every tool (`core.managed_host`), keeps its identity check (the service's named components on the host, read over the pinned SSH key) and its card, and on a mapped host also requires the service's Coolify server to be that host's (freshly proven for onboarded hosts), like the batch route.
- Regression test: no tool refuses a host on configuration alone.

## 0.16.4

Host parity work packages and network segments (owner assignment of 2026-12-20). No tool name, input schema, annotation, risk class or approval route changed.

- Network discovery: neighbours are grouped per network segment (identified by the default gateway's MAC), so the same private subnet at home and at a cloud provider no longer produces IP/MAC conflicts. The primary segment keeps `lan:<ip>` ids; other segments use `lan:segment-N:<ip>`; the summary lists the segments. An observer without gateway data gets a provisional segment (`unverified-N`, `segment_proven: false`): its neighbours stay listed but are never merged with a proven segment or linked to a host by address.
- Coolify server mapping for verified onboarded hosts, on proven identity: the server's IP is the registration address and it presents the pinned host key to the Coolify host. Re-proven before every Coolify mutation; dropped at once on revocation, re-onboarding or an address change. Configured mappings win.
- Arcane agent mapping for verified onboarded hosts: an agent maps when it reports a container ID that the host's own `docker ps` lists. Configured agents win.
- Shell card renewal for onboarded hosts, bound to the registration the card was reviewed for.
- Secret sinks (phase 7) on password-sudo hosts, configured or onboarded: the password unlocks sudo first and never shares a stream with the secret. Sinks stay off until `HOMELAB_SECRET_SINKS` is set.

## 0.16.3

Hotfix from the live acceptance of 0.16.2 on the test VM. No tool name, schema, description, risk class or approval route changed.

- Docker access probe on onboarded hosts: the probe ran as a `docker` command, which the SSH layer routes back through the same access check. With an empty cache that recursed, and each level ran its own SSH call (live: about 215 logins in 3 minutes on a host without Docker). The probe now runs through `sh`, holds a per-host lock and makes exactly one SSH call per host per 5 minutes. A host without Docker is reported as such and never falls back to sudo; a failed probe is not cached and never triggers sudo.
- Infrastructure snapshot: a managed host without Docker reports its Docker, image, network, Swarm and proxy reads as `not_applicable` (`docker_not_installed`) instead of failed reads, so the overall status no longer degrades.
- Network discovery: the configured NAS (and Proxmox nodes) are `configured`, not `onboarded`; a verified onboarded host found by address or MAC now carries its `onboarded_alias`.

## 0.16.2

Host parity (owner principle and approval of 2026-12-19): a verified onboarded host is a managed host like a configured one. No tool name, input schema, annotation, risk class or approval route changed; three reviewed tool descriptions (list_servers, ssh_exec, sudo_exec).

- Every tool decides "may I use this host" with one rule (`core.managed_host`): diagnostics, read-only shell, Docker diagnostics and container actions, transfers, routines, workflows, infra snapshot, network discovery and host health accept verified onboarded hosts. `list_servers` lists both.
- Docker on onboarded hosts uses the account's real rights (docker group, else sudo with the central password). Onboarded hosts use the central sudo password unless `HOMELAB_ONBOARDED_SUDO=off`.
- Redirect instead of a card: a single-line `ssh_exec`/`sudo_exec` request that the card-free read-only profile provably covers gets "call readonly_exec_command(...)" back with the exact arguments (host, command, elevate, timeout); no card, nothing ran. Covered means: bash reads the same words (a quoted glob, a brace or mixed quoting keeps the card), the same rights (`sudo <one command>` is that command elevated; `sudo a | b` keeps the card because sudo covers only `a`) and the same timeout (1–120 s). The only difference: the profile runs pipelines with `pipefail`, so the exit code also reports a failing earlier stage; output is the same. Docker follows the account's own Docker route, as when readonly_exec_command is called directly. Every other free shell stays a card.
- Docker on onboarded hosts: access is proven against the daemon (`docker version` as the account, cached 300 s), not read from group membership.
- Output redaction is JSON-safe (live finding on 0.16.0): JSON and JSON-lines outputs are redacted per string value, so a secret-looking value no longer breaks the document (`journal_tail` timed out and held the guest for 300 s). Redaction also covers URL userinfo, `--password x` flags and names such as `DB_PASSWORD=`.
- Remaining differences with a technical or identity reason are listed in docs/design/v0.16-host-parity.md.

## 0.16.1

- Network discovery (live finding on 0.16.0): neighbours on host-local container and overlay bridges (`docker0`, `br-<id>`, `veth*`, `docker_gwbridge`, CNI/flannel/calico/vxlan, `tailscale0`) are no longer reported as LAN devices. Docker reuses the same private addresses on every host, which showed up as IP/MAC conflicts. Real LAN interfaces and bridges (`eth0`, `br0`, `vmbr0`) are unchanged.

## 0.16.0

Owner decisions of 2026-12-19 (S1 central sudo, combined discovery, journal_tail). No tool name, input schema, annotation, risk class or approval route changed; one reviewed tool description (prepare_host_onboarding). Everything new is off or evidence-only until the owner switches it on.

- Central sudo password (Option S1): `HOMELAB_SUDO_PASSWORD_DEFAULT` serves every password-sudo host without its own `SUDO_PASSWORD_<ALIAS>`; onboarded hosts may elevate only when `HOMELAB_ONBOARDED_SUDO=password` (default off), then with the same card rules as configured hosts and never for Docker. A literal `sudo` command is refused (request elevation instead). Every `SUDO_PASSWORD_*` value and the default are now redacted from outputs, logs and stored job output (before, only the configured hosts' names were). The onboarding card and `prepare_host_onboarding` text follow the switch; registrations list `server_sudo` (not_needed, host, default or missing).
- Network discovery: the topology overlay gains `tailscale_peer`, `lan_subnet` and `lan_neighbour` nodes from fixed reads on configured hosts (`tailscale status --json`, `ip -j neigh`), with MagicDNS names where available, subnet routes marked `authorised`, neighbours limited to `diagnostics.cidrs`, MAC matches to Proxmox guests, and management configured, onboarded or discovered. Summary in `topology.network`. No scan, API token, new credential or per-host configuration; `HOMELAB_NETWORK_DISCOVERY=off` turns it off. Discovery never grants access.
- `journal_tail` redaction: provider tokens (AWS, GitHub, GitLab, Slack, `sk-`), separate-value flags (`--password x`), private-key blocks and the server's own secret values are redacted before lines are cut to 512 characters. The profile stays off until listed in `HOMELAB_QGA_PROFILES`.
- A stale revoke card that finds nothing to revoke reports `stale_no_op` (or `stale_old_line_removed`) instead of `revoked`; the current registration is untouched.
- An empty or blank list variable (`DIAGNOSTIC_CIDRS`, policy lists) counts as not set; `none` means an explicitly empty list.

## 0.15.4

- Guest identity on Tailscale SSH hosts (live acceptance of 0.15.3): the configured host still stayed `verification_pending` although its journal shows the session ran. The single process read could come before the session's own process existed (the SSH handshake to the tailnet outlasted the 1-second settle time). The process listing is now read again every 0.5 s, at most 12 times, until it shows a non-launcher process with this nonce or the session ends; the proof is unchanged (exactly one match with the reported PID, at most four matches, boot_id refutes).
- A `verification_pending` identity result now carries `proof`: whether the host session ran, boot match, number of process reads and nonce matches, PID match and socket match. Counts and booleans only; never the nonce, addresses or process lines.

## 0.15.3

- Guest identity on Tailscale SSH hosts (live acceptance of 0.15.2): `tailscaled be-child ssh ... --cmd=<whole command>` launches the session, so the launcher carries the nonce too, under another PID. 0.15.2 demanded exactly one matching process and therefore never proved a Tailscale SSH host. The proof now needs exactly one matching process with the PID the trusted host reported, among at most four matches. A foreign guest still cannot know the nonce.

## 0.15.2

Guest identity on hosts reached through Tailscale SSH (v0.14 live acceptance). No tool name, schema, annotation, risk class or approval route changed.

- The live-session proof read the guest's TCP connections only. Tailscale SSH serves sessions from `tailscaled`, with no kernel socket on the SSH port, so configured hosts reached that way stayed `verification_pending`. The trusted-host session now also carries a fresh server nonce as its `$0` and reports its PID; one more fixed guest-agent read (`pgrep -af mcp-proof-`) proves the same machine when it lists exactly one process ending in that nonce with that PID. Either proof suffices; a different boot_id still refutes, and nothing is written in the guest.

## 0.15.1

Onboarding with an existing everyday account (owner decision: `HOMELAB_ONBOARDING_USER` set to the login user present on nearly every guest). No tool name, input schema, annotation, risk class or approval route changed; one reviewed evidence-only output field.

- The onboarding card reads the account's groups inside the guest first (one fixed, allowlisted guest-agent probe under the same claim) and names `sudo`, `wheel`, `admin` or `docker` membership instead of stating "no sudo". The server itself still never uses sudo or Docker on registered hosts. A group change between card and approval blocks the install (`blocked_scope_changed`).
- Refused at prepare, before any card: an account that does not exist or has no home directory, and an account whose `authorized_keys` already holds the server key without the onboarding tag (it would bypass `restrict` and could not be revoked). Registering such existing access is a later design step.
- Address choice: a guest on LAN and Tailscale reports two addresses inside `diagnostics.cidrs`; exactly one Tailscale (`100.64.0.0/10`) address now wins, otherwise the single LAN address; anything else is still refused.
- `auth_check` reports `client_profile.elicitation_modes_declared`: the elicitation modes (`form`, `url`) the current request declares, also on 2026-07-28 where they ride the request itself. Evidence only for the v0.16 approval-link research (`docs/design/v0.16-approval-link-elicitation.md`); no behaviour depends on it.

## 0.15.0

Efficiency & Intelligence. One additive tool and two optional parameters; no existing tool name, annotation, visibility, risk class or approval route changed. Details and measurements: `docs/design/v0.15-efficiency.md`.

- `homelab_overview` (E4): one compact read-only status from the stored snapshot and the job ledger (no SSH, no card); replaces five status calls.
- `job_progress` and `job_wait` accept `detail='full'|'compact'` (E3, default `full` = unchanged). Compact keeps state, stage, result, report and details, and reduces the output run list to a count and the last run, leaves out logs repeated in `result.output` and drops scheduler coverage; about 50 % fewer bytes per call on the synthetic benchmark. The tool catalog hash changes because of the two optional properties.
- Bounded parallel reads in `server_status`, `coolify_service_status` and `infra_refresh` (E2a–c, same results as sequential), and a worker wake-up right after an approved job is queued (E2d).
- `prepare_container_action` names the required full 64-character container ID.
- Behaviour contract: a reviewed optional input parameter (`param:<tool>.<name>`, with a default) is the only accepted input-schema change.
- E5 (widget polling, report latency) assessed: not built without a measured need.
- `oauth_client` label (OpenBot 0.14.0 live test): behind the OAuth proxy the label was derived from the upstream identity, whose synthesized client always classified as `loopback`, for every client. It now comes from the registration bound to the presented access token; a token without one is `unknown`. No reconnect needed, no OAuth change. This also makes the OpenBot-only approval sentence from 0.14.0 apply for the first time.

## 0.14.0

Autonomous Infrastructure & Secret Management. Ten additive tools; no existing tool name, schema, annotation, visibility, risk class or approval route changed. Every new capability that reads inside a guest or changes anything is off until the owner sets one central value. Design, review history and roadmap check: `docs/design/v0.14-autonomous-infrastructure.md`.

- Guest agent reads without SSH: `proxmox_guest_info` (fixed info endpoints) and `proxmox_guest_check` (five read-only profiles plus a separate, redacted `journal_tail`), bound to a verified instance identity (host key the server already trusts, live session proof, SMBIOS UUID and VM generation ID; clone, restore and VMID reuse force re-verification).
- Onboarding: `prepare_host_onboarding` (one card: pinned host key, restricted key line, registry row, SSH proof), `onboarded_hosts`, `onboarded_host_check` (follows an address change only with a verified identity), `prepare_host_offboarding`. Onboarded aliases work in the existing SSH read tools and as `network_diagnose` / `http_probe` / `tls_check` targets inside the unchanged administrator allowlist; never sudo or Docker.
- Secret delivery: `secret_sink_link` / `secret_sink_status` (owner page, value on stdin only, atomic verified write to `/etc/credstore/<name>`), `prepare_secret_delivery` (card-bound Cloudflare Tunnel token, provider to host, no value in any result, log or audit).
- Guest actions: `prepare_guest_service_action` (card-bound `systemctl restart` through the guest agent, never retried).
- Discovery: Proxmox guests in the topology overlay carry `management` (`configured`, `onboarded`, `discovered`, `template`); `infra_inventory` summary counts them under `topology.discovery`. Discovered grants nothing.
- Release automation from 0.13.3 (GitHub Release drafts) included.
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
