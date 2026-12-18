# Releasing and repository protection

## Release flow

1. Merge to `main` through a pull request with green `CI` and `privacy` checks.
2. Bump `plugin.json` and `CHANGELOG.md`, then tag the commit on `main` as `vX.Y.Z`.
3. The `release` workflow waits for approval in the protected `release` environment, checks that the tag is on `main`, runs the privacy check and publishes `ghcr.io/<owner>/homelab-mcp:vX.Y.Z` for amd64 and arm64.
4. Deployments pin the published digest (`image: ghcr.io/<owner>/homelab-mcp@sha256:…`), never a tag.
5. Before changing the pinned digest, validate the deployment's own configuration with the new image, without network:
   `docker run --rm --network none --mount type=bind,source=$PWD/homelab.yaml,target=/config/homelab.yaml,readonly --entrypoint python ghcr.io/<owner>/homelab-mcp@sha256:… homelab_config.py validate /config/homelab.yaml`
6. After the deployment, `auth_check.identity.software_commit` must equal the tagged commit and `config_commit` the deployed configuration commit; the container healthcheck reads only `/healthz`.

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

Tag ruleset: only administrators create, move or delete `v*` tags.

```sh
gh api -X POST repos/<owner>/<repo>/rulesets --input - <<'JSON'
{"name":"release tags","target":"tag","enforcement":"active",
 "conditions":{"ref_name":{"include":["refs/tags/v*"],"exclude":[]}},
 "rules":[{"type":"creation"},{"type":"update"},{"type":"deletion"}],
 "bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]}
JSON
```

Environment `release` with the owner as required reviewer and deployments limited to `v*` tags:

```sh
gh api -X PUT repos/<owner>/<repo>/environments/release --input - <<'JSON'
{"reviewers":[{"type":"User","id":<owner-user-id>}],"prevent_self_review":false,
 "deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
JSON
gh api -X POST repos/<owner>/<repo>/environments/release/deployment-branch-policies -f name='v*' -f type=tag
```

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
