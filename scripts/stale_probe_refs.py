#!/usr/bin/env python3
"""List temporary CI probe branches that are provably redundant (E6a housekeeping).

    stale_probe_refs.py [--remote origin] [--prefix claude/ci-probe-]

A probe branch is redundant only when every commit it has beyond the non-probe branches is
either patch-identical to a commit on a non-probe branch (git cherry) or changes nothing but
the CI push trigger line in .github/workflows/ci.yml. Anything else keeps the branch.
Prints one "<branch> <sha>" line per deletable branch; never lists main or other prefixes.
Works on remote-tracking refs (fetch all branches first).
"""
import argparse
import re
import subprocess
import sys

TRIGGER = re.compile(r"^[-+] {4}branches: \[[A-Za-z0-9_./, -]+\]$")
SAFE_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,200}\Z")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def only_trigger_change(commit):
    files = [f for f in git("diff-tree", "--no-commit-id", "--name-only", "-r", commit).split("\n") if f]
    if files != [".github/workflows/ci.yml"]:
        return False
    body = git("diff-tree", "-p", "--no-commit-id", "-U0", commit)
    changed = [l for l in body.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    return len(changed) == 2 and all(TRIGGER.match(l) for l in changed)


def redundant(remote, prefix):
    refs = [r for r in git("for-each-ref", "--format=%(refname:short)", f"refs/remotes/{remote}").split()
            if r != f"{remote}/HEAD"]
    out = []
    for ref in refs:
        branch = ref[len(remote) + 1:]
        if not branch.startswith(prefix) or branch in ("main", "master") or not SAFE_BRANCH.fullmatch(branch):
            continue
        # Only non-probe branches count as "elsewhere": two probes must never vouch for each other.
        others = [r for r in refs if not r[len(remote) + 1:].startswith(prefix)]
        if not others:
            continue
        unique = git("rev-list", ref, "--not", *others).split()
        if not unique:
            out.append((branch, git("rev-parse", ref).strip()))
            continue
        # Commits with a patch-identical twin on any other branch are marked '-' by git cherry.
        twin = set()
        for other in others:
            for line in git("cherry", other, ref).splitlines():
                mark, commit = line.split()[:2]
                if mark == "-":
                    twin.add(commit)
        if all(c in twin or only_trigger_change(c) for c in unique):
            out.append((branch, git("rev-parse", ref).strip()))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--remote", default="origin")
    ap.add_argument("--prefix", default="claude/ci-probe-")
    a = ap.parse_args(argv)
    if not a.prefix.startswith("claude/") or len(a.prefix) < 10:
        print("refusing a broad prefix", file=sys.stderr)
        return 2
    for branch, sha in redundant(a.remote, a.prefix):
        print(branch, sha)
    return 0


if __name__ == "__main__":
    sys.exit(main())
