# Known failure patterns

| Observation | Next action |
| --- | --- |
| Tool missing | auth_check and actual discovery; refresh tools after deployment; report gap |
| Docker permission failure | Check collection status and server_capabilities; existing fixed sudo adapter; no guessed success |
| Traefik Docker provider failure | Inspect safe stage/category; file provider separate; v0.9.2 likely CLI memory-limit fix, not guaranteed |
| Failed NFS / empty journal | mount_diagnose, classify DNS/TCP/journal; adapter retries missing failed-mount journal once with sudo |
| Frontend 503, backend 401 | Compare verified origins and declared config; backend auth required, not proven healthy |
| CUP scan stale/failed | Report failure, no guesses |
| Merge with no deployment | Exact SHA history and webhook first, no redundant deployment |
| Missing approval | approval_card for same pending action |
| Missing result | job_progress/action_status, dashboard only for nonpending |
| Missing chat report | Read the exact action using job_progress only; the terminal dashboard has a manual recovery request. Never rerun the action. Accepted/unconfirmed is not proof of chat delivery. |
| iOS rendering failure | mobile_ui_check; no approval bypass |
| Native download unsupported | Approved expiring Tailscale transfer page |

Separate diagnosis and repair. Incomplete evidence is not root cause. Proposed fixes are not executed fixes.

Capability evidence in auth_check describes only the current request; announced does not prove delivery, absent declarations do not establish permanent lack of support. No capability grants approval. If auth_check cannot be called, the server cannot diagnose that failed client request from inside it; recover connection and use independent provider/transport observations.

Native Skills: use the advertised skill URI with skills/get on a negotiated modern client or the ordinary skill resources and manifest on a legacy client that can read resources. The current ChatGPT connector did not advertise Skills on 2026-12-09; keep the private plugin installed until actual client consumption is proven. Published instructions are not approval or a substitute for live verification.
