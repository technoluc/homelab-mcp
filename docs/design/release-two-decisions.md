# Release in two owner decisions

Status (2026-12-19): **direction accepted in principle by the owner (A + B1 + immutable
releases + P1), with conditions. Final approval of the exact settings and policy changes
below is still open. Nothing applied.** v0.14 and v0.15 are released with the current
procedure in [RELEASING.md](../RELEASING.md) and the interim P0 below.

Owner conditions: full existing tag protection stays; no new credential; B1 must be
proven with the existing GitHub identity first; image publication after an explicitly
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
| 3 | Publish the draft GitHub Release | one non-blocking click (see B1 result) |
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

## B1 result: not provable within the conditions

Tested 2026-12-19 with a temporary probe (tag name outside the release pattern); nothing
was created:

- Creating or publishing a release through the API is refused for cloud agent sessions
  ("Creating, editing, or deleting releases is not permitted for this session type").
- Pushing a `v*` tag from an agent session (administrator bypass under the owner's
  identity) is blocked by the agent's own safety controls as undermining oversight. That
  is the right outcome: B1 would have meant an agent using the owner's administrator
  bypass of the tag protection.

Consequence: within "no new credential" and "full tag protection", the tag and the
published GitHub Release stay **one owner click** (publish the draft that the workflow
prepares). It is not on the path to production: the deployment never depends on the tag,
so the click can wait until any convenient moment. B2 (drop the `creation` rule) and B3
(new credential) are excluded by the conditions. Immutable releases are still
recommended: they protect the record once the owner publishes.

## Decision 1: release (option A)

Prepared in the pull request that accompanies this document (no setting changes):

- `release_plan.py`: a merge run publishes only the merge commit of a merged pull request
  into `main` (`commits/{sha}/pulls`; reason `not_a_merged_pull_request` otherwise). The
  pull request number and its reviewed head go into the run summary and the release
  manifest (`pull_request`, `reviewed_head`). The plan job gains `pull-requests: read`.
- A tag run never publishes: with no release image of the tagged commit it is refused
  (`tag_without_release_image`), with an unclear lookup too (`registry_uncertain`).
- Unchanged: required checks on the exact commit, version and registry rules, refusal on
  drift, privacy check, multi-arch build with provenance, `verify_release_image.py`,
  manifest, no rebuild or move of an existing image, draft GitHub Release.

This code is safe with or without the environment reviewer; with the reviewer still in
place the flow only becomes stricter.

**What removing the reviewer means.** Without a required reviewer on `release`, nothing
in GitHub asks the owner before an image is published. Publication approval then rests on
the merge process (pull request required, green required checks, the plan's pull request
and sha rules) and on the agent mandate (an agent merges a release pull request only after
the owner's explicit decision, at the exact reviewed head). Production is not affected:
it changes only through decision 2.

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

Repository `technoluc/homelab-mcp`, after v0.15 is released and no release run is open:

1. Merge the release-process pull request (plan rules above).
2. Environment `release`: remove the required reviewer; keep deployment branch policy
   `main`; remove the `v*` tag policy (tag runs never reach `publish`). Optional: wait
   timer (for example 10 minutes) as a cancel window.
3. Settings → General → Releases: enable immutable releases.
4. Unchanged: `main` ruleset, `release tags` ruleset, Actions workflow permissions,
   Coolify manual deployments only, no new credential.

Policy (Agent Operating Guide, owner decision):

5. Image publication approval = the owner's explicit decision on the exact release pull
   request; the agent merges only at that head. No separate environment approval.
6. The published GitHub Release (tag) stays one owner click, not on the production path.
7. From v0.16: the agent may merge the validated configuration pull request only as
   preparation for one `release_deploy` card, and revert it under the revert-safety rules
   when the card is rejected, expires or the deployment fails before going live.
   Production changes only on the owner's card approval.

Order: apply 1–3 together between two releases; prove the flow on the next patch release
before calling it accepted.
