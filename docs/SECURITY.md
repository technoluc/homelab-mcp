# Security model

| Boundary | Implementation | Tests |
| --- | --- | --- |
| OAuth | Owner-only: FastMCP JWT verification (RS256, issuer, audience, scopes) followed by an owner-subject check; HTTPS-only configuration; PKCE (S256) and an owner consent screen through the OAuth proxy; allowed client families (`HOMELAB_OAUTH_CLIENTS`) fail closed when unknown. | `runtime_security`, `runtime_oauth_lifecycle`, `runtime_oauth_revocation`, `runtime_cross_client` |
| Approval | Hashed single-use capability bound to the action ID; SQLite `BEGIN IMMEDIATE` claim; the stored payload is executed, never a client-side preview; rotation never extends expiry. Agents cannot approve; text-only clients get an owner web review link. | `test_security_approvals`, `runtime_web_review`, `runtime_decision_log` |
| Risk profile | Read-only tools, the server-validated read-only shell grammar and additive routines run without a card; everything destructive, overwriting, security-related, deploying or outside the read-only grammar needs a card. Agent-supplied `read_only` labels are ignored. | `test_readonly_exec`, `test_app_routines`, `test_routine_*` |
| Widgets | Private visibility markers for app-only callbacks, result metadata, trusted-click guard; text-only clients never see widget capabilities. | `test_widget_*`, `test_client_compat`, browser tests |
| Web fallback | Cookie/state, PKCE, owner token check, action-bound CSRF, exact Origin, session expiry. | `runtime_web_review`, `runtime_web_upload`, `runtime_secret_entry` |
| Configuration | One validated, non-secret configuration file; unknown keys, unconfigured references, public diagnostic ranges and unsupported schema versions stop the server. Tool arguments only select configured entries. | `test_homelab_config` |
| SSH | One identity, strict `known_hosts`, `BatchMode`, no agent forwarding; per-host sudo profile; QNAP via POSIX `sh` without sudo. | `test_core*`, `test_readonly_exec` |
| Secrets | Environment or the read-only secrets mount only; never in tool arguments, results, logs or Git. Output is redacted where recognised. | `test_output_store`, `test_inventory_secrets` |
| Dependencies | Hash-locked Python wheels per architecture, pinned base images by digest, locked npm tree; see [DEPENDENCIES.md](DEPENDENCIES.md). | `dependency-lock` workflow |

Report vulnerabilities privately to the repository owner rather than in a public issue.
