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
