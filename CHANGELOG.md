# Changelog

## Unreleased (0.14 candidate)

Additive tools only (see `docs/design/v0.14-autonomous-infrastructure.md`). Upgrade notes:

- `proxmox_guest_check` stays off after an upgrade: `HOMELAB_QGA_PROFILES` unset, empty or `none` means off. `HOMELAB_QGA_PROFILES=default` enables the five read-only profiles centrally (no per-guest setting); they run only on guests whose instance identity is verified. `journal_tail` stays off unless listed (`default,journal_tail`).
- `proxmox_guest_info` stays off after an upgrade: `HOMELAB_QGA_INFO=on` enables the fixed information reads centrally; guests tagged `mcp-qga-deny` are always excluded.
- Onboarding, secret sinks, provider delivery and guest service actions stay off until enabled centrally.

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
