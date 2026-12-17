# Changelog

## 0.13.0

First release from a clean repository.

- Installation-specific data (hosts, Proxmox nodes and guests, NAS, Coolify servers, Arcane endpoints, diagnostics scope) moved out of the code into an owner configuration file, `homelab.yaml` (schema v1). See [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- `hosts.json` is no longer baked into the image; it is still read as a legacy fallback for hosts only.
- The approval widget no longer carries a fixed host list.
- Documentation rewritten for a generic installation.
