#!/usr/bin/env python3
"""Classify a registry lookup of one image reference (E6a): present, absent or uncertain.

    registry_state.py ghcr.io/<owner>/homelab-mcp:vX.Y.Z

Prints `state=<present|absent|uncertain>` and, when present, `digest=sha256:...` for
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
    print("state=" + state)
    if digest:
        print("digest=" + digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
