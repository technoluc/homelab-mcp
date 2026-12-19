# Releasing and repository protection

## Release flow (automated, E6a)

The owner decides; automation does the mechanical steps. Nobody copies a digest or
deletes a branch by hand. The release record is the verified image `vX.Y.Z` (its
`org.opencontainers.image.revision` names the commit) plus the release manifest. The
GitHub Release and its tag `vX.Y.Z` are created by the workflow with `GITHUB_TOKEN` at
the verified commit; existing `v*` tags stay immutable (ruleset: update, deletion and
non-fast-forward restricted; immutable releases on). Two owner decision moments per
release: the release pull request (step 2) and production (steps 7 and 7a, asked together;
from v0.16 one deploy card that also covers the configuration merge). Settings and the reasons:
[release-two-decisions.md](design/release-two-decisions.md).

| Step | Who | What happens |
| --- | --- | --- |
| 1 | agent | Release pull request: `plugin.json` version bump, `CHANGELOG.md`, evidence (CI, privacy gate, contracts). |
| 2 | **owner decision** | "Release vX.Y.Z" approved; the agent merges at the exact reviewed head (`sha` guard). |
| 3 | automation | `CI` on `main` → `release.yml` `plan` reads the registry first: an existing image `vX.Y.Z` of this commit means already released; of another commit it refuses a version bump (never a quiet skip); an image without identity, a git tag and image that name different commits, or an unclear registry lookup (never counted as "absent") are refused; an existing release tag must carry a verified image of that commit. Then: version newer than every tag, tag and image free, commit equals `main`, the commit is the merge commit of a merged pull request into `main` (its number and reviewed head go into the summary and the release manifest), required checks `checks` and `scan` green on that exact commit (waits up to 10 minutes for them). Anything else: skip (no version bump) or refuse (drift, red or missing check, older version, no merged pull request). A tag run never publishes: it verifies the existing image of the tagged commit or is refused. |
| 4 | automation | Environment `release`: deployment branch `main` only, no reviewer. Publication approval rests on the merge process (pull request required, green required checks, the plan's pull request and sha rules) and the agent mandate (an agent merges only after the owner's release decision, at the exact reviewed head), not on a GitHub gate. Production still needs the card (7a). Until the settings decision the existing reviewer rule applies here. |
| 5 | automation | Privacy check, multi-arch build with provenance, `scripts/verify_release_image.py` (tag resolves to the built digest, amd64 + arm64, provenance per platform, `org.opencontainers.image.revision` and `HOMELAB_SOFTWARE_COMMIT` equal the commit), release manifest as artifact and step summary. Then `github_release` (no environment, `contents: write` only) creates the GitHub Release and tag `vX.Y.Z` at the exact commit, with the CHANGELOG section and the image digest (`scripts/release_notes.py`). An existing tag must already name this commit; an existing published release is left alone; an earlier draft is first pinned to the commit, then published. Afterwards the tag is read back and must name exactly the release commit. A tag created with `GITHUB_TOKEN` starts no workflow run. Only a ruleset refusal falls back to a draft that the owner publishes; any other API error fails the job (re-run it). |
| 5a | automation | Nothing to do for the owner. Only in the draft fallback: the owner publishes the draft in GitHub → Releases. |
| 6 | agent | Reads the manifest, validates the private configuration with the exact image in a trusted environment (configuration repository's own CI, or `scripts/validate.sh <image@digest>` locally), takes and verifies the state backup (`app_backup`, `app_backup_verify`), records baseline and rollback digest, opens the configuration pull request with the digest bump. |
| 7 | **owner decision** | "Deploy" approved; the agent merges the configuration pull request at its exact head. The application stays on manual deployments only, so merging changes nothing in production. |
| 7a | agent → **owner approval card** | The agent prepares the existing card-bound redeploy of the server's own application (`coolify_app_configure`, `redeploy=true`, no environment change). The card binds application, server and configuration fingerprint; the owner approves it once through the approval link or widget (never in Coolify). The job queues the deployment (`redeploy_queued_self`: the server restarts itself). |
| 7b | agent | Deployment verification: `coolify_list_deployments` shows a new deployment of exactly the merged configuration commit, `coolify_deployment_status` finished, container healthy (`/healthz`), and `auth_check.identity` reports `software_commit` = the release commit and `config_commit` = the merged configuration commit. |
| 8 | agent | Technical acceptance (identity, catalog and widget hashes, health, card-free routines, one approval round trip per client). On a confirmed regression: revert the configuration merge on `main` (previous digest), then the same card-bound redeploy (7a) and the same verification (7b); restore the state backup only with its own card. Updates the release checkpoint. |
| weekly | automation | `housekeeping.yml` lists `claude/ci-probe-*` branches that are provably redundant (`scripts/stale_probe_refs.py`) as a dry run; it deletes them only after the owner accepted a dry run once by setting the repository variable `HOUSEKEEPING_DELETE=true`. Actions runs are kept. Prefer draft pull requests over probe branches for CI. |

**GitHub Releases and tags.** Every version gets a GitHub Release with tag, notes and the
exact commit, created by `github_release` with `GITHUB_TOKEN` (no PAT, deploy key or other
credential). This needs the `release tags` ruleset without its `creation` rule; `update`,
`deletion` and `non_fast_forward` stay, so nobody but an administrator moves or deletes a
`v*` tag, and immutable releases fix a published release and its tag.

A tag never builds, publishes or deploys:

- `release.yml` has no tag trigger, and a tag created by `GITHUB_TOKEN` starts no run at all.
- Older workflow versions (every `release.yml` since v0.13.0) do have a `v*.*.*` tag trigger,
  and GitHub runs the workflow version of the tagged commit. In every one of those versions
  the only job that can push an image (`image`, later `publish`) runs in the environment
  `release`. With the environment's deployment policy limited to the branch `main` (no `v*`
  tag policy), GitHub refuses that job for any tag before it starts.
- Even an allowed job would not touch production: the deployment pins a digest in the private
  configuration repository and deploys manually only, behind a card.

If someone pushes a `v*` tag by hand anyway (a person or tool with write access can create
one), the old tag runs fail at the environment and nothing is built. A tag squatted on the
next version before its release makes `plan` refuse (`tag_exists_at_another_commit`) until
an administrator removes it.

Retrospective release (an image was published without a GitHub Release), from the
owner's terminal with GitHub CLI, on the exact verified commit; nothing is rebuilt:

```sh
python3 scripts/release_notes.py --version X.Y.Z --commit <commit> --digest <sha256:...> \
  --image ghcr.io/<owner>/homelab-mcp --run-url <release run URL> > notes.md
gh release create vX.Y.Z --repo <owner>/<repo> --target <commit> \
  --title "Homelab MCP vX.Y.Z" --notes-file notes.md --latest
```

**Settings this flow needs (owner decision, apply once).** Every other boundary stays
(pull requests and required checks on `main`, administrator-only tag moves and deletions,
manual deployments only in Coolify):

1. Environment `release`: no required reviewer; deployment branches and tags limited to the
   branch `main` (remove the `v*` tag policy).
2. Ruleset `release tags`: remove only "Restrict creations"; keep "Restrict updates",
   "Restrict deletions" and "Block force pushes"; bypass administrators unchanged.
3. Settings → General → Releases: "Enable release immutability" on.
4. Actions → General → Workflow permissions: "Read repository contents and packages
   permissions" as the default (every job asks for what it needs), and "Allow GitHub
   Actions to create and approve pull requests" off.
5. Private configuration repository: an Actions budget for `validate.yml`, or keep the
   agent-side validation in a trusted environment (step 6) as the release evidence.

**Break-glass (when the MCP server itself is down or broken after a deployment).**
Steps 1–5 need no MCP. Deployment, verification and rollback (7a, 7b, 8) normally run
through MCP; if it cannot be used:

1. Owner, in GitHub: revert the configuration merge commit on `main` (previous digest).
2. Owner, in Coolify: press Deploy once for the Homelab MCP application (manual
   deployments only stays on).
3. Check without MCP: `curl -fsS https://<public-host>/healthz` returns OK, and a
   connected client's `auth_check` shows the previous `software_commit`.
4. Restore the state backup only if the failed version wrote state the previous one
   cannot read (its own owner decision).

A configuration merge that is not yet deployed (7 done, 7a not possible) is reverted
the same way, so `main` never names a digest that is not running unless a deployment
is pending with the owner.

No personal access token, no new credential: the workflow uses `GITHUB_TOKEN` with
`contents: read`, `checks: read` and `pull-requests: read` in `plan`, `contents: read` and
`packages: write` in `publish` (environment `release`), and `contents: write` only in the
separate `github_release` job after a verified publication. No job writes git refs
directly; the tag comes only from the Releases API.

## Repository settings (apply once, as an administrator)

Branch ruleset for `main`: no force pushes or deletion, pull request required, required checks `checks` (CI) and `scan` (privacy).

```sh
gh api -X POST repos/<owner>/<repo>/rulesets --input - <<'JSON'
{"name":"main","target":"branch","enforcement":"active",
 "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
 "rules":[{"type":"deletion"},{"type":"non_fast_forward"},
  {"type":"pull_request","parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":true,
   "require_code_owner_review":false,"require_last_push_approval":false,"required_review_thread_resolution":true}},
  {"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,
   "required_status_checks":[{"context":"checks"},{"context":"scan"}]}}]}
JSON
```

Tag ruleset: only administrators move or delete `v*` tags; creating one is allowed (the
release workflow creates the tag with `GITHUB_TOKEN`).

```sh
gh api -X POST repos/<owner>/<repo>/rulesets --input - <<'JSON'
{"name":"release tags","target":"tag","enforcement":"active",
 "conditions":{"ref_name":{"include":["refs/tags/v*"],"exclude":[]}},
 "rules":[{"type":"update"},{"type":"deletion"},{"type":"non_fast_forward"}],
 "bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]}
JSON
```

Environment `release` without reviewer, deployments limited to the branch `main` (no tag
policy: a tag-triggered job of an older workflow version is refused before it starts):

```sh
gh api -X PUT repos/<owner>/<repo>/environments/release --input - <<'JSON'
{"reviewers":[],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
JSON
gh api -X POST repos/<owner>/<repo>/environments/release/deployment-branch-policies -f name=main -f type=branch
```

Release immutability: Settings → General → Releases → "Enable release immutability".

Also enable secret scanning and push protection under Settings → Code security.

## Local checks before a release

```sh
python3 -m unittest discover -s tests          # with HOMELAB_CONFIG=tests/fixtures/homelab.json
python3 scripts/privacy_check.py .              # add --denylist <file outside the repo> for your installation
python3 tests/behavior_contract.py check tests/fixtures/behavior_contract_v0.13.0.json  # CI runs it inside the image (runtime security step)
gitleaks git . --redact --log-opts="--all"
python3 scripts/prepush_gate.py --denylist <file outside the repo>   # all of the privacy checks above plus history, binary files and Docker build context
docker build --target default-runtime -t homelab-mcp:local .
```

## Candidate acceptance (all clients) and rollback

One procedure per release candidate. Production keeps its pinned digest until every step below passed; a skipped step is UNVERIFIED, not PASS.

**Before** (read-only, from any connected client):

1. Record the rollback target: the currently pinned digest in the configuration repository, plus `auth_check.identity` and the tool count from `server_capabilities`.
2. Back up the server state volume with the existing backup routine and verify it (`routine_backup_volume`, then `routine_verify_backup`); keep the job ids.

**Candidate image and private configuration** (on the owner's machine, nothing leaves it):

3. Build from the exact candidate commit: `git worktree add ../rc <commit> && docker build --target default-runtime -t homelab-mcp:rc ../rc`. After release, use the published digest instead.
4. Validate the deployment configuration with that image: `docker run --rm --network none --read-only --cap-drop ALL --mount type=bind,source=$PWD/homelab.yaml,target=/config/homelab.yaml,readonly --entrypoint python homelab-mcp:rc homelab_config.py validate /config/homelab.yaml`. With a published digest, the configuration repository's own validation script runs the same check plus Compose and secret checks.

**Switch** (owner decision; one change):

5. Bump the digest in the configuration repository and deploy. Then `auth_check.identity.software_commit` must equal the candidate commit, `config_commit` the deployed configuration commit, the container must report healthy (`/healthz`) and the tool count must equal step 1 plus documented additions.

**Per client.** Each client gets its own PASS/FAIL/UNVERIFIED. Use the existing connection; no auth change.

| Check | ChatGPT | Claude Code | Codex | Claude web |
| --- | --- | --- | --- | --- |
| Connect, `auth_check` shows the candidate commit | yes | yes | yes | yes |
| Fixed read-only tool (`server_status`, `infra_health`) runs without a card | yes | yes | yes | yes |
| Read-only shell profile (`readonly_exec_command`) runs without a card | yes | yes | yes | yes |
| Additive routine (`test_container_run` or a volume backup) runs without a card | yes | yes | yes | yes |
| Card action on a harmless target (restart of a temporary test container): approve | widget card, automatic report | `job_wait`, then continues | text approval link or web review, then `action_status` | widget, or link fallback |
| Same card: reject, then confirm nothing ran | yes | yes | yes | yes |
| Text fallback: a card is also usable without widgets (`approval_link`) | n/a | yes | yes | yes |
| `cup_list_updates` reports its source and scan moment | yes | yes | yes | yes |
| Small file upload and download through the existing transfer flow | yes | yes | yes | where supported |
| Prompts and skill load (`server_capabilities`, skill version) | yes | yes | yes | yes |

A FAIL on any row means rollback, unless the same row also fails on the previous digest.

**Rollback** (no data migration in this release line unless the changelog says so):

6. Revert the digest commit in the configuration repository and deploy; the previous image starts with the same state volume.
7. Check `auth_check.identity` against step 1 and repeat the fixed read-only check per client.
8. Restore the state volume backup from step 2 only if the candidate wrote state that the previous version cannot read. This overwrites live data and needs its own approval card.
