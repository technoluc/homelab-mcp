"""Generate one exact, verified wheel lock on the target native architecture.

Run inside the reviewed pinned Python base, never with production secrets.
"""
import hashlib
import importlib.metadata
import json
import platform
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def main():
    source, output = map(Path, sys.argv[1:])
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    assert sys.version_info[:2] == (3, 12)
    pinned = {}
    for line in source.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, version = line.split("==")
        assert re.fullmatch(r"[A-Za-z0-9_.-]+", name)
        assert re.fullmatch(r"[A-Za-z0-9_.!+-]+", version)
        key = canonical(name)
        assert key not in pinned
        pinned[key] = version
    assert importlib.metadata.version("pip") == pinned.pop("pip"), "Unexpected base pip"
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        req = tmp / "input.txt"
        req.write_text("".join(f"{n}=={v}\n" for n, v in sorted(pinned.items())))
        wheels = tmp / "wheels"
        wheels.mkdir()
        subprocess.run([sys.executable, "-m", "pip", "--isolated", "download",
                        "--disable-pip-version-check", "--no-cache-dir", "--no-deps",
                        "--only-binary=:all:", "--index-url", "https://pypi.org/simple",
                        "-r", str(req), "-d", str(wheels)], check=True)
        found = {}
        for wheel in sorted(wheels.iterdir()):
            assert wheel.suffix == ".whl"
            name = canonical(wheel.name.split("-")[0])
            assert name in pinned and name not in found
            version = pinned[name]
            digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
            url = "https://pypi.org/pypi/" + urllib.parse.quote(name, safe="") + "/" + urllib.parse.quote(version, safe="") + "/json"
            with urllib.request.urlopen(url, timeout=30) as response:
                data = json.load(response)
            matches = [f for f in data["urls"] if f["filename"] == wheel.name]
            assert len(matches) == 1 and not matches[0]["yanked"], wheel.name
            assert matches[0]["digests"]["sha256"] == digest, wheel.name
            found[name] = digest
            print(f"Verified {wheel.name} sha256:{digest}", flush=True)
        assert found.keys() == pinned.keys(), "Missing or extra wheels"
        output.write_text(
            f"# Python 3.12 Linux {arch}; generated from requirements.baseline.txt\n"
            "# Wheel bytes verified against exact PyPI release metadata.\n" +
            "".join(f"{name}=={pinned[name]} --hash=sha256:{found[name]}\n" for name in sorted(found))
        )
        # Check the full dependency closure without contacting the network again.
        subprocess.run([sys.executable, "-m", "pip", "--isolated", "install",
                        "--disable-pip-version-check", "--no-index", "--find-links", str(wheels),
                        "--only-binary=:all:", "--require-hashes", "-r", str(output)], check=True)
        subprocess.run([sys.executable, "-m", "pip", "check"], check=True)
        actual = {canonical(d.metadata["Name"]): d.version for d in importlib.metadata.distributions()}
        assert actual == {**pinned, "pip": importlib.metadata.version("pip")}, (actual.keys() ^ (pinned.keys() | {"pip"}))
        print(f"Verified {len(found)} packages on {arch}", flush=True)

if __name__ == "__main__":
    main()
