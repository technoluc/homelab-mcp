# Behavior contracts and where they are tested

v0.13.0 is the accepted baseline. Two goldens pin it; existing suites cover the
operational flows. A row is only as strong as its environment: unit tests run
everywhere, `runtime_*` run inside the built image (CI) or a staged app tree,
`browser_*` need Chromium, `verify_*_docker.py` need Docker. Real client
delivery (ChatGPT callbacks, widget rendering in a client) is outside every
suite here and needs live acceptance.

| Contract | Pinned or tested by | Environment |
| --- | --- | --- |
| Tool names, schemas, annotations, visibility, resources, prompts | `behavior_contract_v0.13.0.json` via `runtime_behavior_contract` | image (CI) |
| Approval presentation per client and protocol era (report_default, job_wait, owner_web_review, server_cli) | same golden (`clients`, `approval_matrix`); `test_client_compat`, `test_instruction_consistency` | image (CI); unit |
| Card versus direct path of every tool (135) | `operational_contract_v0.13.0.json` `approval_path` via `test_operational_contract` | unit |
| Read-only shell profile decisions (corpus × host kinds: argv, elevation, refusal) | same golden `readonly_profile` | unit |
| Risk label per action type and operation | same golden `risk_for` | unit |
| Fixed read-only diagnostics | same golden `safe_diagnostics` | unit |
| Approve, reject, expiry, nonce/replay, CSRF, single use of a decision | `runtime_web_review`, `runtime_decision_log`, `runtime_cross_client`, `runtime_coolify_*`, `browser_approval_compact` | image (CI), Chromium |
| Job ledger: claim, terminal states, duplicate/replay protection, uncertain outcome | `runtime_security`, `test_action_intent`, `test_batch_ops`, `test_job_output_integration` | image (CI); unit |
| Card-free routines: backup, verify with isolated restore test, baseline/compare, temporary test containers | `test_app_routines`, `test_routine_ledger`, `test_routine_archive_ledger`, `test_routine_test_ops`, `test_container_tests`, `runtime_security` | unit; image (CI) |
| Approved container lifecycle on a disposable fixture | `verify_container_workflow_docker.py` | Docker (CI) |
| Infrastructure projections (snapshot, topology) | `test_infra_ops`, `verify_infra_docker.py` | unit; Docker (CI) |
| File transfers: upload, download/export, transfer pages, cancellation, cleanup | `runtime_web_upload`, `test_export_store`, `test_upload_store`, `test_transfer_lane`, `runtime_cross_client` | image (CI); unit |
| CUP: cached read versus fresh scan, update workflows (coolify_update, batch) | `test_cup_freshness`, `runtime_cross_client`, `test_batch_ops`, `runtime_web_review` | unit; image (CI) |
| Widgets: build identity, compact approval, center jobs, native candidates | Node tests, `browser_*`, widget hash check in CI | Node, Chromium |
| OAuth lifecycle, revocation, client profiles | `runtime_oauth_lifecycle`, `runtime_oauth_revocation`, `cross_major_oauth` | image (CI) |
| Secret entry (owner page) | `runtime_secret_entry` | image (CI) |
| Build identity, healthcheck, release validation call | `test_release_identity`, `test_compose_healthcheck`, CI release validation step | unit; Docker (CI) |
| Privacy (generic rules, gitleaks, local denylist gate) | `privacy.yml`, `scripts/prepush_gate.py`, `test_prepush_gate` | CI; local |

Not a contract in v0.13.0: `tools/list_changed` (the server does not emit it).

Changing a pinned decision is a contract change: it needs an owner decision and
an explicit entry (`TEXT_CHANGES_ALLOWED` / `ADDITIONS_ALLOWED`), never a
regenerated golden.
