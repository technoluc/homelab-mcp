#!/usr/bin/env python3
"""Verify a published release image against the exact commit (E6a).

    verify_release_image.py --sha SHA --digest sha256:... --tag-digest sha256:... \
        --index index.json --images images.json

index.json:  `docker buildx imagetools inspect --raw <image>@<digest>` (OCI image index)
images.json: `docker buildx imagetools inspect <image>@<digest> --format '{{json .Image}}'`
             (platform -> image config)
Fails unless: the tag resolves to the built digest, the index holds linux/amd64 and
linux/arm64 with provenance attestations, and every platform carries the commit as
org.opencontainers.image.revision and HOMELAB_SOFTWARE_COMMIT.
"""
import argparse
import json
import re
import sys

REQUIRED_PLATFORMS = ("linux/amd64", "linux/arm64")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def check(*, sha, digest, tag_digest, index, images):
    problems = []
    if not DIGEST.fullmatch(digest or ""):
        problems.append("invalid_digest")
    if tag_digest != digest:
        problems.append("tag_digest_differs")
    if index.get("mediaType") not in ("application/vnd.oci.image.index.v1+json",
                                      "application/vnd.docker.distribution.manifest.list.v2+json"):
        problems.append("not_an_index")
    manifests = index.get("manifests") or []
    platforms = {}
    attested = set()
    for m in manifests:
        p = m.get("platform") or {}
        ann = m.get("annotations") or {}
        if ann.get("vnd.docker.reference.type") == "attestation-manifest":
            attested.add(ann.get("vnd.docker.reference.digest"))
        elif p.get("os") and p.get("architecture"):
            platforms[p["os"] + "/" + p["architecture"]] = m.get("digest")
    for want in REQUIRED_PLATFORMS:
        if want not in platforms:
            problems.append("missing_platform:" + want)
        elif platforms[want] not in attested:
            problems.append("missing_provenance:" + want)
    extra = sorted(set(platforms) - set(REQUIRED_PLATFORMS))
    if extra:
        problems.append("unexpected_platforms:" + ",".join(extra))
    for want in REQUIRED_PLATFORMS:
        cfg = (images.get(want) or {}).get("config") or {}
        labels = cfg.get("Labels") or {}
        env = dict(e.split("=", 1) for e in cfg.get("Env") or [] if "=" in e)
        if labels.get("org.opencontainers.image.revision") != sha:
            problems.append("revision_label_mismatch:" + want)
        if env.get("HOMELAB_SOFTWARE_COMMIT") != sha:
            problems.append("software_commit_mismatch:" + want)
    return {"ok": not problems, "problems": problems,
            "platforms": {k: v for k, v in sorted(platforms.items()) if k in REQUIRED_PLATFORMS}}


def main(argv=None):
    ap = argparse.ArgumentParser()
    for name in ("--sha", "--digest", "--tag-digest", "--index", "--images"):
        ap.add_argument(name, required=True)
    a = ap.parse_args(argv)
    with open(a.index) as f:
        index = json.load(f)
    with open(a.images) as f:
        images = json.load(f)
    result = check(sha=a.sha, digest=a.digest, tag_digest=a.tag_digest, index=index, images=images)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
