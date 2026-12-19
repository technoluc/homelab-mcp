# Release in two owner decisions

Status (2026-12-19): **approved by the owner (15:26 UTC): option A without wait timer, B2
and immutable releases; P1 for v0.16 (B1 was tried first and is not possible, see below).
Nothing applied yet: the changes below are applied only after v0.15 is completed, and the
first automatic release is an explicit live acceptance test.** v0.14 and v0.15 are released with the current
procedure in [RELEASING.md](../RELEASING.md) and the interim P0 below.

Owner conditions (first decision; the tag-protection condition is replaced by the B2
conditions below): no new credential; B1 must be proven with the existing GitHub identity
first; image publication after an explicitly
approved release pull request keeps the sha guard, required checks, privacy, provenance
and identity verification; a tag push never publishes an image on its own; removing the
environment reviewer is stated explicitly as moving publication approval to the merge
process and the agent mandate; production deployments keep a human, technically
enforced approval.

## Goal

| # | Today (per version) | Target |
| --- | --- | --- |
| 1 | Release pull request decision (agent merges at the exact head) | **Decision 1** |
| 2 | Approve the `release` environment | automatic (option A) |
| 3 | Publish the draft GitHub Release | automatic (B2) |
| 4 | Configuration pull request decision (agent merges) | part of decision 2 (P1) |
| 5 | Approve the redeploy card | **Decision 2** (one card, P1) |

Publishing an image is not a production change: production pins a digest in the private
configuration repository and the application deploys manually only.

## Facts

- Agents push and merge under the owner's own GitHub identity. GitHub cannot tell an
  agent merge from an owner merge, and it does not accept an approving review from the
  author of a pull request (the owner's identity here). The `main` ruleset has no bypass
  actors: every change to `main` goes through a pull request with green `checks` and `scan`.
- Owner-only technical gates today: the `release` environment reviewer and the server's
  approval cards. Everything else (merge only after an owner decision, sha guard) is agent
  policy.
- The tag ruleset (`creation`, `update`, `deletion`, `non_fast_forward` on `refs/tags/v*`,
  bypass: repository administrators) stays unchanged.
- GitHub immutable releases (generally available since 2025-10-28): once a release is
  published, its tag cannot be moved or deleted and its assets cannot change.

## B1 result: not possible

Tested 2026-12-19 with a temporary probe (tag name outside the release pattern); nothing
was created. Creating or publishing a release through the API is refused for cloud agent
sessions, and pushing a `v*` tag from an agent session (administrator bypass under the
owner's identity) is blocked by the agent's own safety controls as undermining oversight.
B1 would have meant an agent using the owner's administrator bypass; it is dropped.

## B2: the workflow creates the release and tag (owner decision 2026-12-19, in principle)

Owner's conditions for B2: remove only "Restrict creations" on `v*`; keep "Restrict
updates", "Restrict deletions", "Block force pushes", the `main` protection, immutable
releases, every release identity check and digest pinning, and human approval for
production. New tags must never start an image build, publication or deployment, through
the new workflow or any older workflow version.

**Workflow (in the accompanying pull request).** `github_release` (needs a successful
`publish`, no environment, `contents: write` only) creates the GitHub Release with
`target_commitish` = the verified commit, which creates the tag. Guards (owner conditions
of 15:26 UTC):

- Tag conflicts: an existing tag must already name this commit (a release on an existing
  tag ignores `target_commitish`; annotated tags are peeled), otherwise nothing is created.
- Concurrent release actions: one `github_release` run per tag (`concurrency` group, no
  cancellation), one `publish` at a time, one `plan` per commit; every action is idempotent
  (an existing published release is left alone after its tag is checked).
- Earlier draft without a tag: its `target_commitish` is first set to the verified commit
  (editing a draft creates no tag), then it is published.
- After every publication the job reads the tag back and requires that it names exactly the
  release commit; otherwise it fails with an alert in the summary.
- A ruleset refusal (HTTP 422 "Repository rule violations") falls back to a draft for the
  owner; any other API error fails the job without a fallback, so it is re-run, never
  mistaken for a refusal. The exact refusal text is confirmed in the live acceptance test. The `push: tags` trigger is removed: `release.yml` starts only
from `CI` on `main`.

**Exact permissions.**

| Job | Permissions | Why |
| --- | --- | --- |
| `plan` | `contents: read`, `checks: read`, `pull-requests: read` | read tags, check runs, the merged pull request |
| `publish` (environment `release`) | `contents: read`, `packages: write` | push and verify the image |
| `github_release` | `contents: write` | create the release and its tag (Releases API); nothing else |

No `actions`, `deployments`, `workflows` or `id-token` permission; no job writes git refs
directly. Tested by unit tests on the workflow text and by running the real step script
against a stub `gh` (create, fallback to draft, tag at another commit, annotated tag,
existing release, earlier draft). Not testable before the ruleset change: that
`GITHUB_TOKEN` then actually creates the tag. The first release after the change is that
test; if it is refused, the fallback leaves a draft and nothing else changes.

**Can a new tag start a build, publication or deployment?** Checked for every version of
every workflow file in the repository history (all branches):

- Only `release.yml` has a tag trigger (`v*.*.*`), in every version from v0.13.0 to now.
  GitHub runs the workflow version of the tagged commit, so old versions matter.
- In every version, the only job that can push an image (`image` in the first versions,
  later `publish`) runs in the environment `release`. The only other jobs with write access
  are `github_release` (needs a successful `publish`) and `housekeeping` probes (branch
  cleanup, no tag trigger).
- A tag created by `GITHUB_TOKEN` starts no workflow run at all (GitHub rule against
  recursive runs). A tag pushed by a person or tool with write access does start the old
  tag-triggered versions. Their image job is then stopped by the environment: with option A
  the reviewer is gone, so the environment's deployment policy must allow **only the branch
  `main`** and no `v*` tag pattern. GitHub then refuses the job for any tag before it
  starts. This setting is required for B2 together with A; without it an old workflow
  version could build an image from a hand-pushed tag.
- Production is never reached by a tag: the deployment pins a digest in the private
  configuration repository and deploys manually only, behind a card.

**Consequences.** Anyone with write access to the repository (the owner, tools acting as
the owner, the Claude GitHub App, workflows with `contents: write`) can create a new `v*`
tag; nobody but an administrator can move or delete one. A tag squatted on the next version
blocks that release (`plan` refuses `tag_exists_at_another_commit`) until an administrator
removes it; it can never publish. Agent policy: agents never create tags; the workflow does.
With immutable releases a published version can never be redone under the same number; a
mistake means a new patch version.

## Decision 1: release (option A)

Prepared in the pull request that accompanies this document (no setting changes):

- `release_plan.py`: a merge run publishes only the merge commit of a merged pull request
  into `main` (`commits/{sha}/pulls`; reason `not_a_merged_pull_request` otherwise). The
  pull request number and its reviewed head go into the run summary and the release
  manifest (`pull_request`, `reviewed_head`). The plan job gains `pull-requests: read`.
- No tag trigger in `release.yml` (see B2). `release_plan.py` also refuses a tag event
  without a release image of the tagged commit (`tag_without_release_image`) or with an
  unclear lookup (`registry_uncertain`), as a second line of defence.
- Unchanged: required checks on the exact commit, version and registry rules, refusal on
  drift, privacy check, multi-arch build with provenance, `verify_release_image.py`,
  manifest, no rebuild or move of an existing image.

This code is safe with or without the environment reviewer; with the reviewer still in
place the flow only becomes stricter.

**What removing the reviewer means.** Without a required reviewer on `release`, nothing
in GitHub asks the owner before an image is published. Publication approval then rests on
the merge process (pull request required, green required checks, the plan's pull request
and sha rules) and on the agent mandate (an agent merges a release pull request only after
the owner's explicit decision, at the exact reviewed head). Production is not affected:
it changes only through decision 2.

## Live acceptance test (first automatic release after the change)

The first release after applying the settings is run as an explicit acceptance test, with
the result recorded in the checkpoint:

1. Before: the settings are as listed below (environment `release` without reviewer and
   only `main`; ruleset without "Restrict creations"; immutability on); no open release run.
2. Owner decision 1 on the release pull request; the agent merges at the exact head.
3. Expected without any further owner action: `plan` → `release` with the pull request
   number and reviewed head; `publish` starts without a review request, builds, verifies;
   `github_release` reports "GitHub Release and tag … created" and "Tag … verified".
4. Checks by the agent: the tag names the release commit; the release is published, latest,
   marked immutable; the image digest in the release notes equals the manifest; no other
   workflow run was started by the tag.
5. Negative check (no tag needed): the environment shows only the `main` policy, so a
   tag-triggered job of an older workflow version cannot start.
6. Result PASS, or FAIL with the fallback state (a draft, nothing else changed) and the
   exact API message. Production follows the normal decision 2.

## Decision 2: production (P1, v0.16)

### Interim P0 (v0.14, v0.15)

Agent prepares validation, backup and the configuration pull request, asks once
"Deploy vX.Y.Z"; on yes it merges at the exact head and presents the existing redeploy
card, which the owner approves in the same moment.

### P1 design

One new card kind, `release_deploy`, for the server's own application only. The agent
supplies references; the server reads and checks every fact itself where it can.

**Prepare** (agent, after decision 1 and its automatic steps):

1. Validate the configuration with the exact image digest; take and verify the state
   backup (`app_backup`, `app_backup_verify`).
2. Merge the configuration pull request at its exact validated head (policy change:
   allowed only as preparation for a release deploy card). This changes nothing in
   production because the deployment is pinned (step 3) and manual-only.
3. Call `prepare_release_deploy(version, config_commit, image_digest, backup_id)`. The
   server checks and binds in the card fingerprint:
   - `config_commit`: 40 hex; the deployment is **pinned** to it through the application's
     configured commit (`git_commit_sha`, already read by `coolify_list_applications`), so
     later commits on the configuration `main` can never slip into this deployment;
   - `image_digest`: format; checked after deployment against the running image;
   - `backup_id`: exists in the server's own ledger, verified (including restore test),
     for this application's state volume, younger than a fixed limit;
   - rollback: the currently running image digest, software commit and configured commit,
     read by the server itself (not supplied by the agent);
   - application: the server's own application, manual deployments only, no other open
     configuration or deploy action for it.
   Card text shows version, both commits, both digests, backup id and rollback target.
   Expiry: longer than today's 10 minutes (proposal 12 hours) for this kind only, because
   every fact is checked again at execution.

To verify at the start of v0.16 (read-only): that Coolify deploys the configured commit
for this application's build pack, and how a failed compose deployment leaves the old
container.

**Execute** (after the owner approves the card): fresh preflight of every bound fact
(running identity still equals the recorded rollback target, backup still present and
verified, no other open action, manual deployments only); any difference → no write,
`blocked_scope_changed`. Then pin `config_commit`, queue the redeploy, and record the
expected identity. The new instance completes the job at start-up: `software_commit`,
`config_commit` and the running image digest must equal the card; health must pass.
Otherwise the job ends `deployed_mismatch` and the agent reports it.

**Situations**

| Situation | Behaviour |
| --- | --- |
| Concurrent configuration changes by other agents | Pinning makes the deployed commit exact. Preflight refuses when the running identity changed since preparation (someone else deployed). A newer commit on `main` is not deployed and does not block. |
| Card expires | Nothing ran. Agent runs the revert procedure below, or prepares at most one new card when the owner asks. |
| Card rejected | Nothing ran. Revert procedure. |
| Deployment fails, old instance still running | Job reports failure; pin restored to the recorded configured commit (within the approved card scope); revert procedure. |
| New instance up but wrong identity or failed acceptance | `deployed_mismatch`; rollback is a production change: one rollback card pinning the recorded previous commit (prepared automatically, owner approves). Option for the owner: include "rollback to the recorded target on failed identity/health" in the deploy card's scope. |
| New instance does not start (server down) | No self-healing possible; break-glass in RELEASING.md (owner). |

**Revert safety (never overwrite newer work).** The automatic revert of an unapplied
configuration merge is a new revert commit through a pull request, never a reset or force
push, and only when all of these hold: the merge being reverted is the one bound to the
card; the revert applies cleanly on the current `main`; every line it changes still has
exactly the content that merge introduced (for example the digest line in `compose.yaml`);
no later commit touched those lines. If any check fails, the agent does not revert and
asks the owner. Because the deployment is pinned, an unreverted merge cannot reach
production by accident.

## Exact changes for final approval

Apply only after v0.15 is completed and no release run is open, all in one go, then prove
the flow on the next patch release before calling it accepted.

Repository `technoluc/homelab-mcp`:

1. Merge the release-process pull request (plan rules, no tag trigger, `github_release`
   creates release and tag).
2. Environment `release` (Settings → Environments → release): remove the required
   reviewer; under "Deployment branches and tags" keep only the branch rule `main` and
   delete the tag rule `v*`. Optional: a wait timer (for example 10 minutes) as a cancel
   window.
3. Ruleset `release tags` (Settings → Rules → Rulesets → release tags): untick only
   "Restrict creations". "Restrict updates", "Restrict deletions", "Block force pushes",
   target `refs/tags/v*` and bypass "Repository admin" stay.
4. Settings → General → Releases: "Enable release immutability" on.
5. Unchanged: `main` ruleset, Actions workflow permissions (default read, no pull request
   approval by Actions), Coolify manual deployments only, no new credential.

Policy (Agent Operating Guide, owner decision):

6. Image publication approval = the owner's explicit decision on the exact release pull
   request; the agent merges only at that head. No separate environment approval: from then
   on, publication approval rests on the merge process and the agent mandate.
7. Agents never create, move or delete `v*` tags or GitHub Releases; the workflow does.
8. From v0.16: the agent may merge the validated configuration pull request only as
   preparation for one `release_deploy` card, and revert it under the revert-safety rules
   when the card is rejected, expires or the deployment fails before going live.
   Production changes only on the owner's card approval. Until then P0.
