#!/usr/bin/env python3
"""Classify a registry lookup of one image reference (E6a): present, absent or uncertain.

    registry_state.py ghcr.io/<owner>/homelab-mcp:vX.Y.Z

Prints `state=<present|absent|uncertain>` and, when present, `digest=sha256:...` and
`revision=<commit>` (the OCI revision label, equal on every platform) for
$GITHUB_OUTPUT. Only an explicit "not found" answer counts as absent; any other failure
(network, authentication, rate limit, parse error) is uncertain, so a caller never
rebuilds and overwrites an existing release image because a lookup failed.
"""
import json
import re
import subprocess
import sys

NOT_FOUND = re.compile(r"(?i)\b(not found|manifest unknown|MANIFEST_UNKNOWN|NAME_UNKNOWN)\b")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def classify(returncode, stdout, stderr):
    if returncode == 0:
        try:
            digest = json.loads(stdout).get("digest")
        except (ValueError, AttributeError):
            return "uncertain", None
        return ("present", digest) if isinstance(digest, str) and DIGEST.fullmatch(digest) else ("uncertain", None)
    if NOT_FOUND.search(stderr or "") and not re.search(r"(?i)unauthori[sz]ed|denied|forbidden|timeout|toomanyrequests", stderr or ""):
        return "absent", None
    return "uncertain", None


def revision_of(images):
    """The commit recorded on every platform image, or None when absent or not identical."""
    if not isinstance(images, dict) or not images:
        return None
    seen = set()
    for cfg in images.values():
        labels = ((cfg or {}).get("config") or {}).get("Labels") or {}
        seen.add(labels.get("org.opencontainers.image.revision"))
    value = seen.pop() if len(seen) == 1 else None
    return value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) else None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or not re.fullmatch(r"[a-z0-9./-]+:[A-Za-z0-9._-]+", argv[0]):
        print("usage: registry_state.py <image:tag>", file=sys.stderr)
        return 2
    try:
        r = subprocess.run(["docker", "buildx", "imagetools", "inspect", argv[0], "--format", "{{json .Manifest}}"],
                           capture_output=True, text=True, timeout=120)
        state, digest = classify(r.returncode, r.stdout, r.stderr)
    except (OSError, subprocess.TimeoutExpired):
        state, digest = "uncertain", None
    revision = None
    if state == "present":
        try:
            r = subprocess.run(["docker", "buildx", "imagetools", "inspect", argv[0].rsplit(":", 1)[0] + "@" + digest,
                                "--format", "{{json .Image}}"], capture_output=True, text=True, timeout=120)
            revision = revision_of(json.loads(r.stdout)) if r.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired, ValueError):
            revision = None
    print("state=" + state)
    if digest:
        print("digest=" + digest)
    if revision:
        print("revision=" + revision)
    return 0


if __name__ == "__main__":
    sys.exit(main())
