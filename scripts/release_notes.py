#!/usr/bin/env python3
"""Release notes for a GitHub Release: the CHANGELOG section plus the verified release record.

Pure text: reads CHANGELOG.md, prints Markdown. Used by release.yml (draft release) and by the
owner for a retrospective release. Never contacts a registry or GitHub.
"""
import argparse
import re
import sys

SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def changelog_section(text, version):
    lines, out, inside = text.splitlines(), [], False
    for line in lines:
        if line.startswith("## "):
            if inside:
                break
            inside = line[3:].strip() == version
            continue
        if inside:
            out.append(line)
    return "\n".join(out).strip()


def notes(*, version, commit, digest, image, run_url, changelog):
    if not VERSION.fullmatch(version or ""):
        raise ValueError("invalid version")
    if not SHA.fullmatch(commit or ""):
        raise ValueError("invalid commit")
    if not DIGEST.fullmatch(digest or ""):
        raise ValueError("invalid digest")
    if not re.fullmatch(r"ghcr\.io/[a-z0-9._-]+/[a-z0-9._-]+", image or ""):
        raise ValueError("invalid image")
    if run_url and not re.fullmatch(r"https://github\.com/[A-Za-z0-9._/-]+/actions/runs/[0-9]+", run_url):
        raise ValueError("invalid run url")
    section = changelog_section(changelog, version)
    if not section:
        raise ValueError("no CHANGELOG section for " + version)
    record = ["## Release record", "",
              f"- Commit: `{commit}`",
              f"- Image: `{image}:v{version}` = `{image}@{digest}` (linux/amd64 + linux/arm64, provenance; "
              "OCI revision and `HOMELAB_SOFTWARE_COMMIT` = the commit)"]
    if run_url:
        record.append(f"- Built and verified by {run_url} after owner approval in the `release` environment.")
    return section + "\n\n" + "\n".join(record) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--digest", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--run-url", default="")
    ap.add_argument("--changelog", default="CHANGELOG.md")
    a = ap.parse_args(argv)
    try:
        with open(a.changelog, encoding="utf-8") as f:
            text = f.read()
        sys.stdout.write(notes(version=a.version, commit=a.commit, digest=a.digest, image=a.image,
                               run_url=a.run_url, changelog=text))
    except ValueError as e:
        print("release_notes: " + str(e), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
