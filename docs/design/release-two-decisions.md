# Proposal: a release in two owner decisions

Status: **proposal, not decided, nothing applied.** Written 2026-12-19. No repository
setting, environment rule, ruleset, credential, workflow or approval mechanism changes
until the owner decides on each item below. The current procedure in
[RELEASING.md](../RELEASING.md) stays in force until then.

## Goal

Today the owner performs five separate actions per version:

| # | Today | Kind |
| --- | --- | --- |
| 1 | Approve the release pull request (agent merges at the exact head) | decision |
| 2 | Approve the protected `release` environment | click |
| 3 | Publish the draft GitHub Release (creates the `v*` tag) | click |
| 4 | Approve the configuration pull request (agent merges) | decision |
| 5 | Approve the redeploy card | click (server-enforced) |

Target: at most two explicit decisions, with every automatic check kept.

1. **Release** — the exact release pull request, including automatic image publication
   after green CI and identity verification, plus the GitHub Release and tag.
2. **Production** — the exact validated configuration and the redeploy.

Publishing an image is not a production change: production pins a digest in the private
configuration repository and the application deploys manually only. Production changes
only at decision 2.

## Facts this proposal rests on

- Agents push and merge under the owner's own GitHub identity. GitHub therefore cannot
  tell an agent merge from an owner merge, and GitHub does not accept an approving
  review from the author of a pull request, which is the owner's identity here. A "required
  approving review" on `main` is not usable as a technical owner gate.
- The only owner-only technical gates today are the `release` environment reviewer
  (the agent environments used so far cannot reach the deployment approval API, and agent policy forbids it) and the server's approval cards
  (agents can never approve a card).
- Everything else (merge only after an owner decision, sha guard) is enforced by agent
  policy, not by GitHub.
- A release or tag created with `GITHUB_TOKEN` does not start another workflow run.
- GitHub "immutable releases" (generally available since 2025-10-28): once published,
  the tag of a release cannot be moved or deleted and its assets cannot change.

## Decision 1: release

### 1a. Environment approval

| Option | What changes | Consequence |
| --- | --- | --- |
| **A (recommended)** | Environment `release` keeps existing, without required reviewer; deployment branch policy `main` only (the `v*` tag policy goes). Workflow: tag runs only verify, never build. | Merging the release pull request publishes the image automatically after CI, privacy, provenance and identity checks. The owner decision moves fully to the pull request. Image publication then rests on agent policy (merge only after the owner decision, sha guard), not on a GitHub gate. Production is unaffected: it needs decision 2. |
| A+ | As A, plus a wait timer (for example 10 minutes) on `release`. | Same, with a window in which the owner can cancel the run. Adds latency, no click. |
| B | Keep the reviewer; agents merge release pull requests on green CI without a separate decision; the environment approval becomes decision 1. | Keeps a technical owner gate, but `main` then holds unreleased versions without an owner decision, and a rejection needs a revert. Conflicts with the merge rule in the Agent Operating Guide. Not recommended. |
| C | Status quo. | Five actions stay. |

Kept in every option: required checks `checks` and `scan` on the exact commit,
`release_plan.py` (version, registry and tag rules, refusal on drift), privacy check in
the publish job, multi-arch build with provenance, `verify_release_image.py`, release
manifest, no rebuild or move of an existing image.

Workflow hardening that belongs with option A (one pull request after the decision):

- A tag run never builds: with no verified image of the tagged commit it fails loudly
  instead of planning a publication. This closes the only path where a tag alone could
  publish once the reviewer is gone.
- `plan` additionally requires that the commit on `main` is the merge of a pull request
  whose head had green required checks (audit trail; no new permission beyond
  `pull-requests: read`).

### 1b. GitHub Release and tag

| Option | What changes | Consequence |
| --- | --- | --- |
| **B1 (recommended, after one test)** | No setting changes. The workflow keeps drafting the release; the agent publishes that draft right after a verified publication, as part of decision 1. | Uses the existing identity (administrator bypass of the tag ruleset). The tag run that follows only verifies. Must first be proven once that the agent's GitHub token is allowed to publish a draft that creates a `v*` tag; until then: unverified. |
| B2 | Tag ruleset: drop the `creation` rule, keep `update`, `deletion`, `non_fast_forward`. The `github_release` job publishes the release directly (not a draft). | Fully automatic, no agent step. Anyone with write access can create a new `v*` tag; existing tags stay immutable. Security setting change. |
| B3 | Deploy key or GitHub App with tag bypass. | New credential. Rejected earlier; not recommended. |
| B4 | Status quo: owner publishes the draft. | One extra click; it is not on the critical path to production and can be done any time later. |

With B1 or B2: enable **immutable releases** (Settings → General → Releases). Consequence:
a published version can never be redone under the same number; a mistake means a new
patch version. Recommended, because the release record must not move.

## Decision 2: production

The redeploy card is server-enforced and stays. The question is how the configuration
merge falls under the same decision.

| Option | Flow | Consequence |
| --- | --- | --- |
| **P1 (recommended target)** | Agent validates the configuration with the exact image, takes and verifies the state backup, records the rollback digest, merges the configuration pull request at its exact validated head and immediately prepares one deploy card. The card is the only owner action. Rejected or expired: the agent reverts the configuration merge on its own (production was never touched). | One action. Needs a policy decision (agent merges the configuration pull request as preparation for a pending card, with automatic revert) and a server change for v0.16: the self-redeploy card shows and binds the expected configuration commit, image digest, backup id and rollback digest in its fingerprint, rechecks them before deploying, and gets a longer expiry (for example 12 hours) so the owner does not have to be present at the moment it is prepared. Preflight keeps checking that the application deploys manually only, so a merged but unapproved configuration cannot reach production. |
| **P0 (available now, no change)** | Agent prepares everything and asks one "Deploy vX.Y.Z" question; on yes it merges at the exact head and immediately presents the card, which the owner approves in the same moment. | One decision moment, two taps. Works with today's 10-minute card expiry. Recommended as the interim until P1 is built. |
| P2 | Server merges the configuration pull request itself after card approval. | Needs a GitHub write credential on the server. Rejected. |
| P3 | Card pins the deployment to the pull request head commit, merge afterwards. | `config_commit` would not equal `main`; complicates rollback and identity checks. Not recommended. |

Kept in every option: configuration validation against the exact image digest, backup
plus verification with restore test, baseline and rollback digest, deployment
verification (`software_commit`, `config_commit`, `/healthz`), technical acceptance, and
rollback (revert + card-bound redeploy; restoring state over live data keeps its own
card).

## Recommended setup

| Moment | Owner | Automatic |
| --- | --- | --- |
| Decision 1 | "Release vX.Y.Z" on the exact pull request head | merge at that head, CI, plan, publish, verify, manifest, GitHub Release + tag (B1/B2), configuration validation, backup, configuration pull request |
| Decision 2 | Approve the deploy card | (P1) configuration merge before the card, redeploy, deployment verification, acceptance; revert on rejection or expiry |

Owner decisions needed, each separately: 1a option A (with or without wait timer);
1b B1 (after the test) or B2, plus immutable releases; decision 2 policy P1 with its
v0.16 server change, P0 in the meantime.

Order: apply nothing while a release run is open (a run waiting for the environment
behaves differently once its reviewer rule changes). Apply between two releases, then
prove the flow on the next patch release before calling it accepted.
