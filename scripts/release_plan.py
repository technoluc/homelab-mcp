#!/usr/bin/env python3
"""Decide whether a commit on main is a release, fail closed on drift (E6a).

A release is requested by merging a version bump (plugin.json) to main; nobody pushes
a tag by hand. This script only decides; the workflow publishes after the protected
`release` environment is approved and creates the tag itself.

    release_plan.py --sha SHA --event workflow_run|push [--tag-ref vX.Y.Z] --checks checks.json

Reads tags and origin/main from the local clone (fetch-depth 0). Prints key=value lines
for $GITHUB_OUTPUT. Exit 0 for release or skip, 1 for a refusal (with reason).
"""
import argparse
import json
import re
import subprocess
import sys

REQUIRED_CHECKS = ("checks", "scan")
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")


def parse_version(text):
    m = VERSION.fullmatch(text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def decide(*, version, sha, main_head, tags, checks, event, tag_ref=None, on_main=True, bumped=True, image=None):
    """Pure decision. tags: {"vX.Y.Z": commit sha}; checks: {name: [conclusions...]};
    bumped: this commit changed the plugin.json version against its first parent;
    image: registry record of the release image vX.Y.Z, {"state": present|absent|uncertain,
    "revision": commit or None}. The automation publishes images but creates no git tags (tag
    creation stays administrator-only), so a verified release image also counts as "released".
    Returns {"action": "release"|"skip"|"refuse", "reason": str, "tag": str}."""
    def out(action, reason):
        return {"action": action, "reason": reason, "tag": tag}

    tag = "v" + str(version)
    if parse_version(version) is None:
        return out("refuse", "invalid_version")
    if not SHA.fullmatch(sha or "") or not SHA.fullmatch(main_head or ""):
        return out("refuse", "invalid_sha")
    if not on_main:
        return out("refuse", "commit_not_on_main")
    if event == "push":
        # Manual tag fallback: the pushed tag must name this exact version and commit.
        if tag_ref != tag:
            return out("refuse", "tag_does_not_match_version")
        if tags.get(tag) != sha:
            return out("refuse", "tag_not_at_commit")
        # An owner-created tag (for example by publishing the draft GitHub Release) for a version
        # whose verified image already exists: only verify it, no second publication or approval.
        if image is not None:
            if image.get("state") not in ("present", "absent"):
                return out("refuse", "registry_uncertain")
            if image["state"] == "present":
                if image.get("revision") != sha:
                    return out("refuse", "tag_and_image_disagree")
                return out("skip", "already_released")
    elif event == "workflow_run":
        if image is not None:
            if image.get("state") not in ("present", "absent"):
                return out("refuse", "registry_uncertain")
            if image["state"] == "present":
                revision = image.get("revision")
                if not SHA.fullmatch(revision or ""):
                    return out("refuse", "release_image_without_identity")
                if tag in tags and tags[tag] != revision:
                    return out("refuse", "tag_and_image_disagree")
                tags = {**tags, tag: revision}
        if tag in tags:
            if tags[tag] == sha:
                # Released before: the workflow then verifies the existing image's identity and
                # fails loudly when it is missing or belongs to another commit.
                return out("skip", "already_released")
            if bumped:
                # A version bump whose tag already names another commit (squatted or stale tag):
                # never treated as "nothing to do".
                return out("refuse", "tag_exists_at_another_commit")
            return out("skip", "no_version_bump")
        if sha != main_head:
            return out("refuse", "main_moved")
        if not bumped:
            # Only the reviewed version-bump commit itself is released, never a later commit
            # that still carries the unreleased version.
            return out("refuse", "not_the_version_bump_commit")
        newest = max((v for v in (parse_version(t[1:]) for t in tags if t.startswith("v")) if v), default=None)
        if newest is not None and parse_version(version) <= newest:
            return out("refuse", "version_not_newer")
    else:
        return out("refuse", "unsupported_event")
    for name in REQUIRED_CHECKS:
        seen = checks.get(name) or []
        if not seen:
            return out("refuse", "check_missing:" + name)
        if any(c != "success" for c in seen):
            return out("refuse", "check_not_green:" + name)
    return out("release", "ready")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--sha", required=True)
    ap.add_argument("--event", required=True)
    ap.add_argument("--tag-ref")
    ap.add_argument("--checks", required=True, help="JSON file: GitHub check-runs response for --sha")
    ap.add_argument("--image-state", choices=("present", "absent", "uncertain"))
    ap.add_argument("--image-revision")
    a = ap.parse_args(argv)
    version = json.loads(git("show", a.sha + ":plugin.json")).get("version")
    try:
        parent = json.loads(git("show", a.sha + "^1:plugin.json")).get("version")
    except subprocess.CalledProcessError:
        parent = None
    bumped = parent != version
    tags = {}
    for line in git("for-each-ref", "--format=%(refname:short) %(*objectname) %(objectname)", "refs/tags").splitlines():
        name, *objs = line.split()
        tags[name] = next(o for o in objs if o)  # peeled commit for annotated tags
    main_head = git("rev-parse", "origin/main")
    on_main = subprocess.run(["git", "merge-base", "--is-ancestor", a.sha, "origin/main"]).returncode == 0
    with open(a.checks) as f:
        runs = json.load(f).get("check_runs", [])
    checks = {}
    for run in runs:
        checks.setdefault(run.get("name"), []).append(run.get("conclusion") if run.get("status") == "completed" else "pending")
    d = decide(version=version, sha=a.sha, main_head=main_head, tags=tags, checks=checks,
               event=a.event, tag_ref=a.tag_ref, on_main=on_main, bumped=bumped,
               image=None if a.image_state is None else {"state": a.image_state, "revision": a.image_revision})
    # Only validated values reach $GITHUB_OUTPUT (no newline injection from plugin.json).
    good = parse_version(version) is not None and SHA.fullmatch(a.sha or "")
    print(f"action={d['action'] if good else 'refuse'}\nreason={d['reason']}\ntag={d['tag'] if good else ''}\n"
          f"version={version if good else ''}\nsha={a.sha if good else ''}")
    return 1 if d["action"] == "refuse" else 0


if __name__ == "__main__":
    sys.exit(main())
