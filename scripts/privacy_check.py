#!/usr/bin/env python3
"""Generic privacy check for a public repository (stdlib only).

Fails when tracked text files contain data that looks installation-specific:
IPv4 addresses outside documentation, loopback and well-known ranges,
e-mail addresses outside example domains, Tailscale tailnet names other than
example.ts.net, or private keys. The synthetic test world uses 192.168.40.0/24.

An installation-specific denylist (one regular expression per line) can be
added with --denylist FILE or PRIVACY_DENYLIST=FILE. Keep that file outside
this repository; it is never read from the working tree.

Usage: python3 scripts/privacy_check.py [--denylist FILE] [ROOT]
"""
import argparse
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

SKIP = re.compile(r"(^|/)(THIRD_PARTY_NOTICES\.txt|package-lock\.json|[^/]+\.lock|[^/]+\.sha256)$")
ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/32", "127.0.0.0/8", "169.254.169.254/32", "224.0.0.0/4", "255.255.255.255/32",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15",  # documentation/benchmark
    "192.168.40.0/24",                                                      # synthetic test world
    "100.64.0.0/24", "100.80.0.0/24", "100.100.100.100/31", "100.100.100.200/32",  # CGNAT examples, Tailscale fixed
    "172.17.0.0/16", "172.18.0.0/16",                                       # Docker defaults
    "8.8.8.8/32", "1.1.1.1/32", "1.2.3.4/32",                               # public examples
)]
NETWORK_LITERALS = {"10.0.0.0", "172.16.0.0", "192.168.0.0", "100.64.0.0"}
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
EMAIL_OK = re.compile(r"(^|\.)(example\.(org|com|net|test|invalid)|example\.ts\.net|invalid|test|localhost|pam|pve)$"
                      r"|^[\w-]+$|^[\d.]+$", re.I)  # bare hosts, addresses (checked as IPv4) and package@version
TAILNET = re.compile(r"\b([a-z0-9-]+)\.ts\.net\b", re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\n[A-Za-z0-9+/=]{40,}")


def tracked(root):
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [p for p in out.decode().split("\0") if p and not SKIP.search(p)]


def ip_allowed(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True  # versions like 1.2.3.4 that are not addresses are not data
    return text in NETWORK_LITERALS or any(ip in n for n in ALLOWED_NETS)


def check(root, deny):
    problems = []
    for rel in tracked(root):
        path = Path(root, rel)
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for no, line in enumerate(text.splitlines(), 1):
            for m in IPV4.finditer(line):
                if not ip_allowed(m.group(0)):
                    problems.append((rel, no, "ipv4", m.group(0)))
            for m in EMAIL.finditer(line):
                if not EMAIL_OK.search(m.group(1)):
                    problems.append((rel, no, "email", m.group(0)))
            for m in TAILNET.finditer(line):
                if m.group(1).lower() != "example":
                    problems.append((rel, no, "tailnet", m.group(0)))
            for rx in deny:
                if rx.search(line):
                    problems.append((rel, no, "denylist", "<private pattern>"))
        if PRIVATE_KEY.search(text):
            problems.append((rel, 0, "private-key", "<redacted>"))
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--denylist", default=os.environ.get("PRIVACY_DENYLIST"))
    args = ap.parse_args()
    root = Path(args.root).resolve()
    deny = []
    if args.denylist:
        dl = Path(args.denylist).resolve()
        if root in dl.parents:
            sys.exit("privacy_check: keep the denylist outside the repository")
        deny = [re.compile(l.strip(), re.I) for l in dl.read_text().splitlines() if l.strip() and not l.startswith("#")]
    problems = check(root, deny)
    for rel, no, kind, value in problems:
        print(f"{rel}:{no}: {kind}: {value}")
    print(f"privacy_check: {len(problems)} finding(s), denylist {'on' if deny else 'off'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
