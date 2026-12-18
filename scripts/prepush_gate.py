#!/usr/bin/env python3
"""Local pre-push privacy gate (stdlib only). Exit 0 only if every check ran and passed.

Public repository (default):
  1. clean working tree (nothing staged, modified or untracked)
  2. gitleaks over every ref (pinned version, same as the privacy workflow)
  3. scripts/privacy_check.py rules plus the private denylist over tracked files
  4. private denylist over the bytes of every tracked file, binary and lock files included
  5. private denylist over all history: every diff (binary as text), commit
     message, ref name and tag message reachable from any ref
  6. the Docker build context exactly as the daemon receives it (.dockerignore
     applied): forbidden file names, privacy rules + denylist, gitleaks

Private repository (--private): checks 1 and 2 only; the denylist is derived
from it, so it cannot be scanned against itself.

The denylist (one regular expression per line, '#' lines are comments) is
installation data: it must exist outside the repository and is never printed.
Findings show category and location only, never the matched value.
A check that cannot run (missing tool, Docker unavailable) fails the gate.

Usage:
  python3 scripts/prepush_gate.py --denylist FILE [--gitleaks PATH] [REPO]
  python3 scripts/prepush_gate.py --private [--gitleaks PATH] [REPO]
PRIVACY_DENYLIST and GITLEAKS may be used instead of the options. Without
either, the denylist defaults to ${XDG_CONFIG_HOME:-~/.config}/homelab-mcp/
privacy-denylist.txt, where the private configuration repository writes it.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GITLEAKS_VERSION = "8.28.0"  # keep equal to .github/workflows/privacy.yml
FORBIDDEN = re.compile(r"(^|/)(\.git|\.env[^/]*|homelab\.ya?ml|[^/]+\.pem|id_[^/]+|[^/]+\.key|[^/]+\.db|"
                       r"[^/]+\.sqlite3?|known_hosts|authorized_keys|[^/]*denylist[^/]*)$")

sys.path.insert(0, str(Path(__file__).resolve().parent))
import privacy_check  # noqa: E402  (same directory, stdlib only)


class Gate:
    def __init__(self):
        self.results = []

    def record(self, name, ok, detail=()):
        self.results.append((name, "PASS" if ok is True else "MISSING" if ok is None else "FAIL"))
        print(f"{name:<52} {self.results[-1][1]}")
        for line in list(detail)[:20]:
            print(f"    {line}")

    @property
    def passed(self):
        return bool(self.results) and all(r == "PASS" for _, r in self.results)


def load_denylist(path, repo):
    """Compiled patterns, or an error string. Never returns or prints pattern text."""
    if not path:
        return "no denylist given (--denylist, PRIVACY_DENYLIST or the default path)"
    p = Path(path).resolve()
    if p == repo or repo in p.parents:
        return "the denylist must live outside the repository"
    if not p.is_file():
        return "denylist file not found"
    patterns = []
    for no, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip() and not line.startswith("#"):
            try:
                patterns.append(re.compile(line.strip().encode("utf-8"), re.I))
            except re.error:
                return f"denylist line {no} is not a valid regular expression"
    return patterns or "denylist is empty"


def scan_bytes(label, data, deny):
    """Locations (label:line) where a denylist pattern matches; values are never returned."""
    hits = []
    for no, line in enumerate(data.split(b"\n"), 1):
        if any(rx.search(line) for rx in deny):
            hits.append(f"{label}:{no}: denylist")
    return hits


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True).stdout


def tree_hits(repo, deny):
    hits = []
    for rel in git(repo, "ls-files", "-z").decode().split("\0"):
        path = repo / rel
        if rel and path.is_file() and not path.is_symlink():
            hits += scan_bytes(rel, path.read_bytes(), deny)
    return hits


def history_hits(repo, deny):
    log = git(repo, "log", "--all", "-p", "--text", "--no-color", "--no-ext-diff", "--format=commit %H%n%B")
    hits, commit, line_in_commit = [], "?", 0
    for line in log.split(b"\n"):
        if line.startswith(b"commit ") and len(line) == 47:
            commit, line_in_commit = line[7:19].decode(), 0
            continue
        line_in_commit += 1
        if any(rx.search(line) for rx in deny):
            hits.append(f"commit {commit} line {line_in_commit}: denylist")
    refs = git(repo, "for-each-ref", "--format=%(refname)%0a%(contents)")
    hits += [h.replace("refs:", "ref names/tag messages line ") for h in scan_bytes("refs", refs, deny)]
    return hits


def redacted(problems):
    return [f"{rel}:{no}: {kind}" for rel, no, kind, _ in problems]


def gitleaks_ok(binary):
    if not binary or not shutil.which(binary):
        return None
    out = subprocess.run([binary, "version"], capture_output=True, text=True)
    return out.stdout.strip().lstrip("v") == GITLEAKS_VERSION


def run_gitleaks(binary, *args):
    r = subprocess.run([binary, *args, "--redact", "--no-banner"], capture_output=True, text=True)
    lines = [l.strip() for l in (r.stdout + r.stderr).splitlines() if re.match(r"\s*(RuleID|File|Commit|Line):", l)]
    return r.returncode == 0, lines


def export_build_context(repo, dest):
    """Export the context the Docker daemon receives (with .dockerignore) via BuildKit."""
    if not (repo / "Dockerfile").is_file():
        return True, "no Dockerfile"
    if not shutil.which("docker"):
        return None, "docker is not available"
    with tempfile.TemporaryDirectory() as tmp:
        dockerfile = Path(tmp, "Dockerfile.context")
        dockerfile.write_text("FROM scratch\nCOPY . /context\n")
        r = subprocess.run(["docker", "build", "-q", "-f", str(dockerfile), "-o", f"type=local,dest={dest}", str(repo)],
                           capture_output=True, text=True, env={**os.environ, "DOCKER_BUILDKIT": "1"})
    if r.returncode != 0:
        return None, "build context export failed: " + (r.stderr.strip().splitlines() or ["?"])[-1][:200]
    return True, ""


def check_build_context(gate, repo, deny, gitleaks):
    with tempfile.TemporaryDirectory() as tmp:
        ok, why = export_build_context(repo, tmp)
        if ok is not True:
            gate.record("build context export", None, [why])
            return
        root = Path(tmp, "context")
        if not root.is_dir():
            gate.record("build context export", True, [why] if why else [])
            return
        files = [p for p in root.rglob("*") if p.is_file() or p.is_symlink()]
        bad = [str(p.relative_to(root)) for p in root.rglob("*") if FORBIDDEN.search(str(p.relative_to(root)))]
        gate.record(f"build context forbidden files ({len(files)} files)", not bad, bad)
        hits = []
        for p in files:
            if p.is_file() and not p.is_symlink():
                hits += scan_bytes(str(p.relative_to(root)), p.read_bytes(), deny)
        # Generic rules reuse privacy_check on a throwaway repository of the exported context.
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", "-A", "-f"], check=True)
        hits += redacted(privacy_check.check(root, []))
        gate.record("build context privacy rules + denylist", not hits, hits)
        ok, lines = run_gitleaks(gitleaks, "dir", str(root))
        gate.record("build context gitleaks", ok, lines)


def default_denylist():
    env = os.environ.get("PRIVACY_DENYLIST")
    if env:
        return env
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    path = os.path.join(base, "homelab-mcp", "privacy-denylist.txt")
    return path if os.path.exists(path) else None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--denylist", default=default_denylist())
    ap.add_argument("--gitleaks", default=os.environ.get("GITLEAKS", "gitleaks"))
    ap.add_argument("--private", action="store_true", help="private repository: clean tree and gitleaks only")
    args = ap.parse_args(argv)
    repo = Path(args.repo).resolve()
    gate = Gate()

    try:
        status = git(repo, "status", "--porcelain", "--untracked-files=all")
    except (subprocess.CalledProcessError, FileNotFoundError):
        gate.record("git repository", False, ["not a git repository"])
        print("GATE: FAIL — do not push")
        return 1
    gate.record("clean working tree", not status, ["commit or remove local changes first"] if status else [])

    version = gitleaks_ok(args.gitleaks)
    if version is not True:
        gate.record(f"gitleaks {GITLEAKS_VERSION} available", None if version is None else False)
    else:
        ok, lines = run_gitleaks(args.gitleaks, "git", str(repo), "--log-opts=--all")
        gate.record(f"gitleaks over all refs ({git(repo, 'rev-list', '--all', '--count').decode().strip()} commits)", ok, lines)

    if not args.private:
        deny = load_denylist(args.denylist, repo)
        if isinstance(deny, str):
            gate.record("private denylist", None, [deny])
        else:
            text_deny = [re.compile(rx.pattern.decode("utf-8"), re.I) for rx in deny]
            problems = privacy_check.check(repo, text_deny)
            gate.record("privacy_check rules + denylist (tracked text)", not problems, redacted(problems))
            hits = tree_hits(repo, deny)
            gate.record("denylist over tracked file bytes", not hits, hits)
            hits = history_hits(repo, deny)
            gate.record("denylist over all refs (diffs, messages, tags)", not hits, hits)
            if version is True:
                check_build_context(gate, repo, deny, args.gitleaks)
            else:
                gate.record("build context checks", None, ["needs gitleaks"])

    print("GATE: PASS" if gate.passed else "GATE: FAIL — do not push")
    return 0 if gate.passed else 1


if __name__ == "__main__":
    sys.exit(main())
