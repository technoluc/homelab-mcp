# MCP clients: ChatGPT, Codex and Claude Code

One Homelab MCP backend serves every client. Tools, owner-only Authentik OAuth,
the job ledger, idempotency, audit and the human-only approval paths are the same
for all clients. Only the presentation differs: ChatGPT gets the interactive MCP
Apps widgets, text-only clients get the same data as JSON text plus
`structuredContent` and an owner web review link for approvals.

Implementation: [`client_compat.py`](../client_compat.py) (profile, OAuth client
families, approval presentation, app-only tool filter), `card()` and `job_wait`
in [`server.py`](../server.py). Tests: `tests/test_client_compat.py`,
`tests/runtime_cross_client.py`, OAuth cases in `tests/runtime_security.py` and
`tests/runtime_oauth_lifecycle.py`.

## Compatibility matrix

| | ChatGPT (apps/connectors) | Codex CLI 0.177.4 | Claude Code 2.1.347 |
|---|---|---|---|
| Transport | Streamable HTTP | Streamable HTTP | Streamable HTTP |
| Protocol seen | 2026-07-28 | 2026-07-28 | 2026-07-28 |
| OAuth client registration | ChatGPT redirect | CIMD (`https://chatgpt.com/oauth/codex/<id>/client.json`), DCR with `--oauth-client-registration dcr` | CIMD (`https://claude.ai/oauth/claude-code-client-metadata`), DCR fallback |
| Redirect URI | `https://chatgpt.com/connector/oauth/*` | `http://127.0.0.1:<port>/callback/<id>` | `http://localhost:<port>/callback` |
| MCP Apps widgets | yes (announces `io.modelcontextprotocol/ui`) | no | no (CLI) |
| Private widget callbacks in tools/list | yes | hidden | hidden (94 of 118 tools listed) |
| Approval | widget card (+ web link) | owner web review link + `job_wait` | owner web review link + `job_wait` |
| Elicitation | not used for approval | not used for approval | declared; never used as approval |
| ChatGPT file params (`file_upload`, `ssh_exec_file`) | yes | no (ChatGPT-only parameter type) | no |
| Native output/file parts (`resource_link`) | yes | capability-dependent | capability-dependent |

Observed 2026-12-18 (v0.13.1, `auth_check` from a ChatGPT conversation): ChatGPT
reported a `clientInfo` that maps to `codex` and announced the UI extension. The
widget card rendered and was approved, and ChatGPT followed with `job_wait` and continued
by itself; the card's report box was off by default (codex family). One follow-up
path, no extra card. This is the documented behaviour for a non-ChatGPT label; the
owner can tick the report box on a card. Earlier (2026-12-17) ChatGPT was labelled
`chatgpt` and the card's automatic report applied. The server keeps classifying by
the fixed labels only; it does not treat every `openai/*` request as ChatGPT.

Evidence for the coding clients: real CLI binaries against the production
`server.py` over HTTPS on a local machine with a disposable ledger and a
simulated OIDC issuer (not Authentik). Claude Code completed CIMD + owner consent
+ token exchange and reported `Connected`; Codex completed DCR + consent + token
exchange (`Successfully logged in`). The tokens they obtained were then used for
`auth_check`, `ssh_exec` (stays `pending`, `owner_web_review`, no capability),
`job_wait` and a refused `approval_decide`. With the previous ChatGPT-only redirect
list the same Claude Code authorize request was rejected (`Redirect URI ... does not
match allowed patterns`). Not covered by that test: a real OIDC provider, the Codex CIMD document fetch (the sandbox could not reach
chatgpt.com) and model-driven tool use inside both CLIs (no model login in the test
environment).

## Server configuration

- `HOMELAB_OAUTH_CLIENTS` (optional): comma-separated OAuth client families.
  `compose.yaml` defaults to `chatgpt,claude-code,codex,claude`; an empty value in
  code means `chatgpt,claude-code,codex`. `claude` adds Claude web/desktop custom
  connectors (CIMD `https://claude.ai/oauth/mcp-oauth-client-metadata`, redirect
  `https://claude.ai/api/mcp/auth_callback`). Unknown or empty explicit values fail closed at startup.
  `chatgpt` alone restores the previous behaviour. `openbot` (opt-in) adds OpenBot
  0.92.x: loopback `/mcp-auth` and `/callback` on any port only (its web return pages
  are not admitted until a need is shown). OpenBot registers by DCR
  and, after a refusal (HTTP 400 `invalid_redirect_uri`), only retries other host
  spellings, so without this family it reports that the login server does not accept it.
- OpenBot runs its agents through provider CLIs (for example the Claude Code or Codex
  CLI), so `clientInfo` names that CLI (`claude-code`), not OpenBot. The server
  therefore also labels each request with `oauth_client`, taken from its own OAuth
  registration behind the access token: `openbot` (DCR registration containing the loopback `/mcp-auth`, also next to its `/callback` fallback),
  `chatgpt` / `claude` (CIMD host), `loopback` (a plain `/callback`, shared by Claude
  Code, Codex and OpenBot), `other` or `unknown`. `auth_check.client_profile` shows both.
  The label selects presentation text only; authorization, risk and approval never read it.
- Follow-up for OpenBot (text-only, job_wait path): in the 0.13.2 acceptance its agent
  ended the turn right after the approval link and continued only after an extra owner
  message. For `oauth_client=openbot` the approval instruction adds one sentence: the
  owner sends no chat message, so write the complete `approval_url` as plain text and call
  `job_wait` in the same turn until the state is terminal, then report and continue. Every other client keeps the exact 0.13.2 text.
  If OpenBot's runtime still ends the turn, the remaining route is OpenBot's own signed
  webhook routine (mechanism B): the server would post the terminal outcome to a routine
  URL of the agent. That needs a new per-agent signing secret and an outbound
  notification path, so it is a separate owner decision, not enabled.
- A refused registration is logged once, redacted: `OAuth client registration refused:
  error=<code> redirect=<class>` (for example `loopback /mcp-auth`); no body or credential.
- Loopback redirects only reach a process on the owner's own computer. Authentik
  owner login, owner consent screen, PKCE (S256) and the owner subject check stay
  mandatory for every client.
- CIMD: the server fetches the client's metadata document over HTTPS
  (`claude.ai`, `chatgpt.com`) with FastMCP's SSRF guard. The host needs normal
  outbound HTTPS for that; otherwise use DCR.
- `WEB_APPROVALS_ENABLED=true` is required for approvals from text-only clients.
  Without it a text-only client can prepare an action, but it stays pending until
  it expires unless the owner reviews it in ChatGPT or with `approve.py`.

## Client setup

Endpoint: your server's `PUBLIC_URL` plus `/mcp`, here `https://mcp.example.org/mcp`
(server name `homelab`). No tokens go into these files.

### Claude Code

```bash
claude mcp add --transport http homelab https://mcp.example.org/mcp
claude mcp login homelab # or /mcp inside Claude Code; --no-browser on SSH
claude mcp list                 # homelab ... Connected
```

Project-scoped alternative: copy [examples/claude-code.mcp.json](examples/claude-code.mcp.json)
to `.mcp.json` in a private working copy. Long jobs: tool calls return quickly
(actions are queued); use `job_wait`/`job_progress`. Raise `MCP_TOOL_TIMEOUT` only
if a read-only collector needs more than the default.

### Claude web, desktop and Claude projects (custom connector)

Settings → Connectors → Add custom connector, URL `https://mcp.example.org/mcp`,
no client ID/secret (Claude uses its CIMD document). Requires the `claude` family and a
Cloudflare rule that lets Anthropic's outbound IP ranges reach the hostname.

Widgets: Claude web and desktop chats announce the MCP Apps extension
(`io.modelcontextprotocol/ui`) and render the same `ui://` widgets as ChatGPT, so the
server gives those chats the approval card and dashboards. Claude Code and Claude
projects/agent sessions built on it (clientInfo `claude-code`) do not render MCP Apps;
they get the text/web-review path.

Client identity: Claude's backend reports clientInfo `claude-code` for claude.ai chats
too, so `client_profile.client` (basis `self_reported_client_info`) is a label, not proof of
the app. The UI decision rests on the announced extension (`ui_basis`).
`client_profile.tasks` is true only when the client announces the tasks extension
and the server enables it (not yet); `tasks_client_announced` shows the client side.
`client_profile.elicitation` reports what the server can actually use: under the
modern stateless protocol (2026-07-28) it is `false` with basis
`unavailable_in_protocol`, even if the client declares the capability; legacy
sessions report the declared capability.

Result without a prompt: every client follows an approved
action itself with `job_wait` right after showing the card and reports the result from
that evidence. `job_wait` returns at once (`terminal: true`) when the action already
finished; pass `last_seen_state` from the previous result so a transition between two
calls is reported immediately (`wait.changed_before_call: true`). A client that caches its tool
list can miss new parameters: `auth_check.tool_catalog.schema_markers` lists them from the live
schemas (e.g. `job_wait.last_seen_state`, `infra_inventory.limit.maximum: 50`) and
`schema_sha256_16` changes with any schema change; when the client's own schema lacks a marker,
reconnect the connector.

Final report per client (0.12.4, DEF-01). The server sets `report_default` per client
profile; the owner can untick the option on every card, and that choice is stored with
the decision:

| Client | Mechanism that delivers the final report | `report_default` |
| --- | --- | --- |
| Claude (claude.ai, Claude Code with widget) | the model keeps its turn open with the `job_wait` long-poll loop and reports itself; the card adds the outcome silently with `ui/update-model-context` | `false` (option in Details, unticked) |
| ChatGPT (clientInfo or `openai/*` request metadata) | the model shows the card and ends its turn (no `job_wait` loop, since 0.12.5); the card itself sends one `ui/message` (MCP Apps bridge) or `sendFollowUpMessage` (legacy bridge) after the action ends, also after a reject (`rejected_nothing_ran`); claimed once via `job_notification_claim`, never re-executed. That report turn is the only one that continues the task, so no parallel turns prepare follow-up cards. If the owner unticks the option, they ask for the result themselves | `true` (ticked, next to the buttons) |
| Codex, Claude Code without widget | owner web review link + `job_wait`; no widget, no chat report request | not applicable |

Control Center and Service Manager: the buttons inside these widgets
call widget-only tools (`ui.visibility: ["app"]`); a model cannot press them and no extra
model tool is added, because each has a read-only model equivalent (see the runtime
skill's tool-selection table). Opening the view is model-callable; using it is a human step.

Native host notifications are not used. A chat report is only text based on
`job_progress` of the same action; it never approves or runs anything.

### Codex (CLI and IDE extension)

```bash
codex mcp add homelab --url https://mcp.example.org/mcp   # starts OAuth login
codex mcp login homelab                                           # re-login; --no-browser on SSH
codex mcp list
```

Or use [examples/codex-config.toml](examples/codex-config.toml) in
`~/.codex/config.toml`. Codex' default `tool_timeout_sec` is 60 s; `job_wait`
never waits longer than 50 s per call. If CIMD cannot be used, add
`--oauth-client-registration dcr` to `codex mcp login`.

### ChatGPT

Unchanged: add the connector in ChatGPT (developer mode / apps). After a widget
build changes, refresh the connector's actions instead of re-registering it.

## Approval behaviour for text-only clients

1. The agent prepares the action with the normal tool (`ssh_exec`,
   `prepare_container_action`, `coolify_update`, ...). Nothing executes.
2. The result contains `approval_primary: owner_web_review`, `approval_url` and
   `approval_channels`. The agent shows the link; the owner opens it, signs in with
   Authentik and approves or rejects the exact stored action.
3. The agent calls `job_wait(action_id)` (1–50 s, read-only) or `job_progress`.
4. A text-only client never receives the single-use widget capability, and the
   private callbacks (`approval_decide`, `job_notification_*`, `homelab_*` widget
   callbacks) are neither listed nor callable for it. A local client permission
   prompt, an elicitation answer or chat text is never an approval.

Unknown request context (internal calls) is treated as widget-capable so ChatGPT
keeps its cards; ChatGPT is recognised by the announced UI extension, ChatGPT host
request metadata or its client name.

## Prompts (slash commands)

The server publishes five MCP prompts: `homelab_status`, `homelab_diagnose(target,
symptom)`, `homelab_updates(scope)`, `homelab_follow_job(action_id)` and
`homelab_upload(host, destination)`. Claude Code lists them as slash commands
(`/mcp__homelab__homelab_status`); other clients may list them too. They only
describe an approach with existing public tools and restate the approval rules; a
runtime test checks that every tool they mention is visible to text-only and widget
clients.

## Cancelling without widgets

The widget offers private cancel controls. For every client, the owner web review
page of a queued (approved, not yet claimed) action now shows "Intrekken vóór
uitvoering": an owner-session, same-origin form with its own CSRF that uses the same
server rule as the widget (`transfer_control.offer_action`/`confirm_action`) and never
stops active work. Pending actions are rejected with the normal "Afwijzen" button.
Text clients reach the page with `approval_link(action_id)`. Stopping an already
running managed transfer remains widget-only.

Decision channel: every human decision is stored with its channel (`widget`,
`web_review`, `server_cli`) and time. `job_status` shows it under `decision`, and
`audit_recent` marks each event as `approved_action` (with action id, approval channel
and time), `action` or `direct_read_only`, so fixed diagnostics are no longer
indistinguishable from approved shell.

## Files from clients without a file parameter

ChatGPT passes attachments through `openai/fileParams` (`file_upload`, `ssh_exec_file`).
Codex, Claude Code and Claude chats cannot, so they use an owner web upload:
`file_upload_link(host, destination_name|destination_path)` fixes host and destination
and returns `upload_url`; the owner signs in with Authentik (same flow and cookie scope
as web review, `WEB_APPROVALS_ENABLED=true`), picks exactly one file, and the bytes
stream into the native staging directory under the existing upload policy (size, disk
reserve, SHA-256). The result is an ordinary pending `file_upload` action; the owner is
redirected to its review page and the original approval is still required.
`file_upload_link_status(slot_id, timeout)` reports `awaiting_upload`, `receiving`,
`staged` (with `action_id`) or `expired`. The page sends a raw same-origin `PUT` with a
session-bound CSRF header and a nonce-only script CSP; it cannot change host, path or
filename. Slots expire after 10 minutes and accept one successful upload. Downloads
already work for every client through `file_download_result`/`file_download_part`.

## Repository instructions for agents

`AGENTS.md` is the single rule set (read natively by Codex). `CLAUDE.md` only
imports it for Claude Code. The operational skill in `skills/homelab-mcp/` uses the
common `SKILL.md` format and can be copied to `~/.claude/skills/homelab-mcp/` or a
Codex skills directory; the server also publishes it as a native skill resource.
