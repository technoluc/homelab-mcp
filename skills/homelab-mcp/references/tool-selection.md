# Public tool selection

Use the current schema for arguments, limits and supported values. Resolve names to exact IDs before mutations.

| Goal | Tools |
| --- | --- |
| One compact status (identity, snapshot age, warnings, CUP freshness, open work) in one call | `homelab_overview` |
| Connection and identity | `auth_check`, `list_servers`, `ssh_check`, `server_capabilities` |
| Infrastructure snapshot and resolution | `infra_refresh`, `infra_inventory`, `infra_find_service`, `infra_dependencies`, `infra_impact`, `infra_health` |
| Proxmox/Arcane reachability and API discovery | `topology_discover` |
| Authenticated Arcane inventory (opt-in) | `arcane_inventory` |
| Authenticated Proxmox inventory (opt-in) | `proxmox_inventory` |
| IO delay and busiest guests on one Proxmox node | `proxmox_node_io` |
| OS, hostname, IPs/MACs and filesystems inside one running QEMU VM (guest agent, no SSH) | `proxmox_guest_info` |
| Failed units, one unit's state/readiness, listening ports, load/memory or a redacted journal tail inside one QEMU VM | `proxmox_guest_check` |
| Root shell on a Proxmox node (approval card) | `ssh_exec` |
| Host status | `system_health`, `server_status`, `diagnostic_exec`, `node_diagnostic`, `binary_info`, `process_inspect`, `node_diagnostic_batch` |
| Free space on one exact mount point | `filesystem_capacity` (existing df -k read, exact mount selector, capacity numbers only, no card; access_denied/stale/not_reported are explicit, no sudo fallback) |
| Scoped file metadata/hash | `filesystem_probe` (QNAP inbox/sorted/duplicates; regular hosts default transfers alias, explicit host roots override; no content export) |
| Containers | `docker_containers`, `docker_stats`, `docker_inspect`, `docker_logs` |
| Docker networking | `docker_network_inspect`, `docker_exec_diagnostic` |
| DNS, TCP, TLS | `network_diagnose`, `http_probe`, `tls_check` |
| Service and proxy | `service_diagnose`, `proxy_diagnose`, `traefik_config` |
| NFS and mounts | `mount_diagnose` |
| Updates | `cup_list_updates`, `coolify_batch_discover`, `coolify_batch_prepare` |
| Private Coolify provisioning (initial image-only scope) | `coolify_provision_status`, `coolify_create_service`, `coolify_deploy_service`; discover exact placement, separate original approvals, no secrets, no public domains or bind mounts, no automatic retry. |
| Coolify provisioning target discovery | `coolify_list_targets` (projects, environments, servers and standalone destinations grouped by team; read-only, no create authority) |
| Coolify application env vars, settings, redeploy (incl. this MCP's own app) | `coolify_app_env` (read, hidden secret values, self-check) or `coolify_app_inspect`, then `coolify_app_configure` for non-secret set/unset, any Coolify application field in settings (domains, branch, build, health, limits, Docker options, labels, deploy commands, networks, GPU, raw Compose, source switch) and optional redeploy behind one approval card; job_wait afterwards. No secrets in arguments. |
| New Coolify Git application (public repo, GitHub App, deploy key) | `coolify_list_targets` + `coolify_app_sources` (card-free), then `coolify_app_provision`: ONE card for create, configure, owner secret entry, deploy and verification; job_wait. |
| Clone a Coolify application | `coolify_app_inspect` (card-free: data keys, tasks, volumes), then `coolify_app_clone` with new domains: ONE card for clone, adjust, deploy and verification; job_wait. |
| Domain shows the wrong site, or a new domain needs a DNS record | `dns_record_status` (card-free: own record or only a wildcard), then `coolify_app_dns_create` for a saved application domain: one card for one new record, never changes existing records; job_wait. |
| Delete a Coolify application | `coolify_app_inspect`; for data deletion first `app_backup` + `app_backup_verify` (card-free); then `coolify_app_delete` (its own card, keeps volumes and backups by default); job_wait. |
| Existing native-managed Compose configuration | `coolify_service_status(include_configuration=true)` for domains/hashes/key names and comparison with verified native history (never env values; not rollback proof), `coolify_configure_service` for exact HTTPS domain and/or non-secret env changes; use `coolify_deploy_service(configuration_action_id=...)` for a separate approved application. No automatic deployment, force-domain override, unknown stack edits, secret values or retry of partial/unknown results. Public exposure requires review; check HTTPS and authentication afterwards. |
| Compose inventory and update | `coolify_list_services`, `coolify_service_status`, `coolify_update` |
| Git application/deployment | `coolify_list_applications`, `coolify_list_deployments`, `coolify_deployment_status`, `coolify_deployment_logs` |
| QNAP / Igir | `qnap_status`, `qnap_igir_status`, `qnap_igir_list`, `qnap_igir_read`; exact bounded read-only logs/reports, no archive/copy. Approved `ssh_exec(host="qnap")` uses POSIX sh as admin, not sudo. |
| Secret env value for a Coolify application | `coolify_app_secret_link` with application UUID and key, show secret_url, then `coolify_app_secret_status` (timeout up to 50) until stored_verified. Never ask for or pass the value in chat. No redeploy; follow with `coolify_app_configure` redeploy=true if needed. |
| Secret file for a service on a managed host (systemd credential) | Only when the operator enabled the sink (HOMELAB_SECRET_SINKS). `secret_sink_link` with sink host_credstore, a managed host (configured or onboarded, passwordless or password sudo) and one file name, show secret_url, then `secret_sink_status` (timeout up to 50) until stored_verified. Stored as /etc/credstore/<name> (root, 0600). Never ask for or pass the value in chat; no restart and no automatic retry. |
| Cloudflare Tunnel token for cloudflared on a managed host | `prepare_secret_delivery` with provider cloudflare_tunnel, tunnel UUID and configured host (file name defaults to cloudflared.token); show its single approval card, then `job_wait`. The server fetches the token only after approval and verifies it on the host. If it reports disabled, use `secret_sink_link` as the manual fallback. |
| Restart a failed service inside a QEMU guest without SSH | Diagnose first with `proxmox_guest_check`. Then `prepare_guest_service_action` with cluster slot, VMID and the .service unit; show its single approval card, then `job_wait`. Off unless the owner enabled it centrally. A timeout is unconfirmed: inspect, never repeat automatically. |
| Bring a new VM under management without editing the config file | Only when the owner enabled onboarding. `prepare_host_onboarding` with cluster slot, VMID and a new alias; show its single card (the owner can compare the host key fingerprint on the console), then `job_wait`. After that the alias is a managed host exactly like a configured one, in every tool (Docker, sudo with the central password, transfers, routines, workflows, infra snapshot), with the same approval rules; the card shows the account's own privileged groups; list with `onboarded_hosts`, check with `onboarded_host_check` (it follows an address change itself), revoke with `prepare_host_offboarding` (a revoking row needs a new card, never a retry). |
| Read-only shell (logs, inspections, diagnostics) — no card | `readonly_exec_command` with host and a plain pipeline of read-only programs; add container to run it inside a running container; refused commands go to `ssh_exec` (card) only if they really change state. |
| Temporary test container (tests, QA, smoke test of an image) — no card | `test_container_run` with host, image and argv; isolated (no mounts, no privileges, limits, removed afterwards). |
| Backup, verification, baseline, data retention — no card | `app_backup` (application or service UUID, or its exact Coolify name such as `example-app:staging`), then `app_backup_verify` with the backup job id (restore_test true by default); before a deployment `app_data_baseline`, afterwards `app_data_compare` with the baseline id. Each returns a job id: use `job_wait`. Outcome retained or data_loss_suspected. Never use ssh_exec for these. |
| Cleanup: remove one stopped container | `prepare_container_remove` with host and the full container ID (exited/created/dead only; docker rm without -f or volumes; images/volumes/networks stay). One card per container; job_wait afterwards (outcome removed_verified). Candidates: container_not_running warnings in `infra_inventory`. Never bulk-remove; the owner decides each one. |
| Other changes | `prepare_container_action`, `ssh_exec`, `sudo_exec`, `ssh_exec_file` |
| Proxmox guest power | `proxmox_inventory` to resolve cluster slot and exact guest, then `prepare_proxmox_power` for the original approval card. Prefer *shutdown* for a normal shutdown. *Stop* cuts power. |
| New Ubuntu VM on one Proxmox node | `proxmox_vm_preflight` (read-only; derives unique template/storage/bridge/VMID and documented defaults, returns only material questions), then `prepare_proxmox_vm` for the original approval card. Public SSH key only, never passwords. Not started after creation; boot, cloud-init and SSH reachability are not claimed. Requires the owner-enabled provisioning route. |
| Persistent workflow tracking | `workflow_open`, `workflow_status`, `workflow_list`, `workflow_control`, `workflow_collect` (ordered shell/sudo, fixed node checks, exact Docker container actions, Coolify single/batch, Proxmox power, direct file upload/download and terminal transfer pages; no execution authority) |
| Approvals and jobs | `approval_inbox`, `approval_card`, `approval_renew_shell`, `approval_link`, `action_status`, `job_progress`, `job_wait`, `job_dashboard`, `jobs_list`, `audit_log` (filter by origin or host; consecutive identical read-only events are grouped; pre-tracking rows are legacy_unknown) |
| Control Center / Service Manager widgets | homelab_control_center and homelab_service_manager open the inline view; the buttons inside (runtime per container, deployments, endpoint check, batch candidates, migration evidence) are widget-only owner steps and not model-callable. For the same facts as the model use `coolify_service_status`, `docker_containers`, `coolify_list_deployments`, `http_probe`, `coolify_batch_discover`/`cup_list_updates`, `infra_dependencies`/`infra_impact`. |
| Durable SSH job output | `job_output_runs`, `job_output_page`, `job_output_download` |
| Reusable routine scopes | `routine_policy_status`, `routine_backup_volume`, `routine_verify_backup`, `routine_test_restore`, `routine_test_image` |
| Managed transfer reconciliation | `transfer_session_status` |
| Performance samples | `performance_summary` (bounded server-side tool/SSH/API/job timing; not end-to-end latency) |
| Mobile compatibility | `mobile_ui_check`, `mobile_native_check` |
| Transfers | `file_ingress_probe`, `file_upload`, `file_download`, `file_download_result`, `file_download_part` (including QNAP; explicit destination_path for NAS upload), `file_upload_page`, `file_download_page` (regular hosts only); `file_upload_link`, `file_upload_link_status` (owner web upload for clients without a file parameter, including QNAP) |

Private callbacks are intentionally excluded. Generic container restart is not a Compose update. Git deployment tools verify deployments through read-only operations. Proxmox and Arcane inventory supply evidence without granting mutation authority. Arcane management, standalone DB updates, independent registry digest verification and general running-process cancellation/live rollback are not shipped dedicated operations. Managed transfer stop and isolated routine archive restore-test are narrower supported operations. Prefer specialized checks over generic fixed commands, then approval-gated arbitrary shell only when necessary. Routine hostname/id and supported fixed sudo checks must not use ssh_exec/sudo_exec; use diagnostic_exec or ssh_check directly, including QNAP identity. An explicit approval-chain test is the only exception for a supported diagnostic. Resolve current targets rather than repeat operator configuration; do not set QNAP PATH in generated commands.

For human copy-paste Bash fallback use one subshell per host, clear, set -euo pipefail, numbered sections, bounded output and no SIGPIPE-sensitive pipelines. Never use fallback to bypass approval.

For topology evidence overlay use `infra_refresh` followed by `infra_inventory(section='topology_nodes'|'topology_edges'|'topology_warnings')`; legacy impact intentionally excludes unaccepted overlay.

For frequent infrastructure monitoring pass refresh_cup=false to infra_refresh when the current schema supports it. Observe infrastructure_status separately from cup_freshness; cup_list_updates remains the sole explicit fresh scan for update decisions. Never use cached CUP data for mutation preflight.

## Reusable routine maintenance

For an ordinary local Docker volume backup, first check routine_policy_status. If an exact configured owner scope matches, call routine_backup_volume with the host, volume and one UUIDv4 request key. It queues a fixed archive/verification recipe without a new human card, and does not authorize restore, live database consistency, deployment, arbitrary scripts or access to other volumes. Verify the original job_progress; reuse the request key after an uncertain submission. If policy does not cover the task, retain the original human-reviewed path. Do not equate the model's risk label with authorization. This backup tool does not authorize build/test/rollback. For the fixed packaged web-review suite, routine_test_image requires an existing owner image-test policy with exact image ID, revision/tree, dedicated builder and configured resource budgets. No build, arbitrary test command, pull, host mount or deploy; re-use request_key after uncertainty and verify cleanup in the original job. General isolated build/test remains open.

For SSH job output beyond the compact preview use job_output_runs, job_output_page and finalized job_output_download (native parts); exact existing action ID/run ID only, never repeat the operation to recover missing output. These are sanitized UTF-8, not arbitrary binary exports or complete data from every adapter.

For a previously successful routine archive use routine_verify_backup; use routine_test_restore only if routine_policy_status confirms a configured dedicated scratch directory and reserve. These use exact prior backup action ID, not arbitrary paths. No actual deployment or live restore is authorized; app/database-specific restore tests still need an isolated supported adapter or original human-reviewed route.

For stopping an existing managed Tailscale file_page, open the exact job in Control Center and use the active session stop confirmation; transfer_session_status is read-only reconciliation. Do not enqueue an SSH stop behind the same blocked transfer. No generic active process stop exists yet.

Large approved native export: prefer file_download, original job_progress, file_download_result and file_download_part with exact next_offset for multipart. No new remote action for subsequent parts; original full SHA-256 verifies reassembly. Resource links are capability-dependent; no claim of receipt or automatic client reassembly.

Native uploads use capacity-aware streaming; new native upload requests are not restricted to 256 MiB or 1 GiB staging by default. Check actual provider capability, configured owner storage policy, verified digest and receipt. Tailscale fallback is separate; avoid it when native transfer works. Original human approval remains mandatory for file creation.

Workflow plans are no longer limited to 16 steps by the ledger; the default response page contains up to 16 steps. Read first_unfinished_step and step_count; use `workflow_status` with step_offset=next_step_offset and optional step_limit (1–50) for all pages. State and can_prepare cover the entire immutable workflow, not just the visible page. Do not prepare a later step or replay a failed/uncertain action.

For a real attached UTF-8 shell script use ssh_exec_file instead of copying bytes into the model. Exact script is still shown in the original human review; no remote upload or execution until approval. For a workflow commit the exact script SHA256 and timeout and supply expected_sha256. Native ingress policies still apply.

Redirect instead of a card: when ssh_exec or sudo_exec answers "Read-only profile covers this exactly: call readonly_exec_command(...)", nothing ran and no card exists; call readonly_exec_command yourself at once with exactly those arguments and use its result. Its exit code also reports a failing earlier pipeline stage (pipefail); judge by the output. Do not ask the owner. A free shell that the profile does not cover stays a card, whatever words it contains.
