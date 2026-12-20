"""Read-only shell without an approval card, bounded by a server-side grammar.

Policy: diagnostics, inspections and log analysis run
directly. The server does not trust a read_only label from the agent; it parses
the command itself and only runs it when every pipeline stage is a known
read-only program with no writing option. Shell control syntax (; & $ ` > <
( ) newlines, command substitution, redirection) is refused, so the command can
only be a pipeline of allowlisted programs. Paths that typically hold secrets
are refused. Anything else is not "read-only" and goes through ssh_exec with
its approval card.
"""
import re
import shlex

import core

MAX_COMMAND = 2000
FORBIDDEN_CHARS = set(';&$`><()\\')
SAFE_TOKEN = re.compile(r"[A-Za-z0-9_./*?~:=,@%+\[\]^-]+\Z")
SECRET_PATH = re.compile(r"(shadow|/\.ssh(/|$)|id_rsa|id_ed25519|id_ecdsa|id_dsa|\.pem$|\.key$|\.p12$|\.pfx$|/etc/sudoers|(^|/)\.env(\.|$)|"
                         r"inventory-secrets|secrets?(/|$)|credentials|\.netrc|\.pgpass|\.git-credentials|/proc/[0-9a-z]+/environ|kubeconfig|\.kube/config)",
                         re.IGNORECASE)

PLAIN = {"cat", "head", "ls", "stat", "du", "df", "wc", "uniq", "grep", "egrep", "fgrep", "zgrep", "zcat", "cut", "tr", "nl", "jq",
         "sha256sum", "sha1sum", "md5sum", "file", "ps", "free", "uptime", "uname", "hostname", "id", "whoami", "date", "lsblk",
         "findmnt", "ss", "dig", "nslookup", "host", "lscpu", "lsof", "getfacl", "namei", "readlink", "realpath", "basename",
         "dirname", "tree", "test", "true", "echo", "printf", "column", "numfmt", "comm", "diff", "cmp", "tac", "rev", "fold",
         "expand", "pgrep", "pidof", "nproc", "vmstat", "iostat", "mpstat", "sar", "pveversion", "arch", "ping", "traceroute",
         "getent", "last", "w", "who", "timeout", "sleep", "seq", "tail", "sort", "dmesg", "mount", "journalctl", "find"}
DENY_FLAGS = {
    "tail": {"-f", "-F", "--follow", "--retry"},
    "sort": {"-o", "--output", "--compress-program"},
    "dmesg": {"-c", "-C", "-D", "-E", "-n", "--clear", "--read-clear", "--console-off", "--console-on", "--console-level"},
    "journalctl": {"-f", "--follow", "--rotate", "--flush", "--sync", "--relinquish-var", "--smart-relinquish-var", "--setup-keys",
                   "--update-catalog", "--vacuum-size", "--vacuum-time", "--vacuum-files"},
    "find": {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"},
    "lsof": {"-K"},
    "ping": {"-f", "--flood"},
    "date": {"-s", "--set"},
    "hostname": {"-F", "--file", "-b", "--boot"},
    "diff": {"-o", "--output"},
}
SUBCOMMANDS = {
    "systemctl": {"status", "show", "list-units", "list-timers", "list-unit-files", "list-sockets", "list-dependencies",
                  "is-active", "is-enabled", "is-failed", "cat", "--failed"},
    "ip": {"a", "addr", "address", "r", "route", "l", "link", "n", "neigh", "-br", "-brief", "-4", "-6", "-j", "-s"},
    "git": {"log", "status", "diff", "show", "branch", "rev-parse", "ls-files", "describe", "shortlog", "tag"},
    "zpool": {"status", "list", "iostat", "get", "history"},
    "zfs": {"list", "get"},
    "pct": {"list", "config", "status"},
    "qm": {"list", "config", "status"},
    "pvesh": {"get"},
    "pvecm": {"status", "nodes"},
    "timedatectl": {"status", "show"},
    "hostnamectl": {"status"},
    "smartctl": {"-a", "-H", "-i", "-x", "--all", "--health", "--info"},
}
DOCKER = {
    "ps": set(), "logs": {"-f", "--follow"}, "inspect": set(), "images": set(), "stats": set(), "version": set(), "info": set(),
    "top": set(), "port": set(), "diff": set(),
    ("image", "ls"): set(), ("image", "inspect"): set(), ("image", "history"): set(),
    ("volume", "ls"): set(), ("volume", "inspect"): set(), ("network", "ls"): set(), ("network", "inspect"): set(),
    ("system", "df"): set(), ("container", "ls"): set(), ("container", "inspect"): set(), ("container", "logs"): {"-f", "--follow"},
    ("compose", "ps"): set(), ("compose", "logs"): {"-f", "--follow"}, ("compose", "ls"): set(), ("compose", "images"): set(),
}


def _flag_hit(args, deny):
    for a in args:
        if a in deny or any(a.startswith(d + "=") for d in deny if d.startswith("--")):
            return a
        # Combined short flags like -fn for tail.
        if re.fullmatch(r"-[A-Za-z]{2,}", a) and any(len(d) == 2 and d[1] in a[1:] for d in deny if re.fullmatch(r"-[A-Za-z]", d)):
            return a
    return None


def check_stage(argv, host):
    if not argv:
        raise ValueError("Empty pipeline stage")
    prog, args = argv[0], argv[1:]
    if "/" in prog:
        raise ValueError("Use the program name, not a path: " + prog)
    for a in args:
        if SECRET_PATH.search(a):
            raise ValueError("Refused: argument looks like a secret location (" + a[:60] + "); use ssh_exec with a card")
    if prog == "timeout":
        if not args or not re.fullmatch(r"[0-9]+[smh]?", args[0]):
            raise ValueError("timeout needs a duration then a read-only command")
        return check_stage(args[1:], host)
    if prog in PLAIN:
        hit = _flag_hit(args, DENY_FLAGS.get(prog, set()))
        if hit:
            raise ValueError(prog + " option " + hit + " is not read-only")
        if prog == "ps" and any(re.fullmatch(r"[A-Za-z]*e[A-Za-z]*", x) for x in args if not x.startswith("-")):
            raise ValueError("ps environment output (BSD 'e') is not allowed")
        if prog == "getent" and any(x in ("shadow", "gshadow") for x in args):
            raise ValueError("getent shadow is not allowed")
        if prog == "mount" and args:
            raise ValueError("mount only without arguments (list)")
        return prog
    if prog == "git":
        rest = list(args)
        while rest[:1] == ["-C"] and len(rest) >= 2:
            rest = rest[2:]
        if not rest or rest[0] not in SUBCOMMANDS["git"]:
            raise ValueError("git: only " + ", ".join(sorted(SUBCOMMANDS["git"])) + " (optionally after -C <dir>)")
        if any(a in ("-c", "--exec-path", "--config-env", "--output", "-o", "--ext-diff", "--textconv") or a.startswith(("--output=", "--exec-path=", "--config-env=")) for a in args):
            raise ValueError("git option not allowed in the read-only profile")
        if rest[0] in ("diff", "show", "log", "blame"):
            # Repository config could define external diff/textconv programs.
            argv[1:] = [*args[:len(args) - len(rest)], rest[0], "--no-ext-diff", "--no-textconv", *rest[1:]] if rest[0] != "blame" else argv[1:]
        return prog
    if prog in SUBCOMMANDS:
        first = next((a for a in args if not a.startswith("-")), None) if prog not in ("ip", "smartctl") else (args[0] if args else None)
        allowed = SUBCOMMANDS[prog]
        if prog == "ip":
            words = [a for a in args if not a.startswith("-")]
            if not words or words[0] not in allowed or any(w in ("add", "del", "delete", "change", "replace", "set", "flush", "append") for w in words):
                raise ValueError("ip: only show/list of addr/route/link/neigh")
            return prog
        if prog == "systemctl" and args == ["--failed"]:
            return prog
        if first not in allowed:
            raise ValueError(prog + " " + str(first) + " is not a read-only subcommand")
        if prog == "git" and any(a in ("--output", "-o") or a.startswith("--output=") for a in args):
            raise ValueError("git output files are not allowed")
        return prog
    if prog == "docker":
        words = [a for a in args if not a.startswith("-")]
        if not words:
            raise ValueError("docker needs a read-only subcommand")
        key = (words[0], words[1]) if len(words) > 1 and (words[0], words[1]) in DOCKER else words[0]
        if key not in DOCKER:
            raise ValueError("docker " + " ".join(words[:2]) + " is not read-only")
        hit = _flag_hit(args, DOCKER[key])
        if hit:
            raise ValueError("docker option " + hit + " is not allowed here")
        if key in ("stats",) and "--no-stream" not in args:
            raise ValueError("docker stats needs --no-stream")
        if key in ("inspect", ("container", "inspect"), ("image", "inspect")) and not any(a.startswith("--format") or a == "-f" for a in args):
            raise ValueError("docker inspect needs --format (full inspect shows environment secrets); or use docker_inspect")
        if any("Env" in a or "Secrets" in a for a in args):
            raise ValueError("Container environment is not shown here")
        return prog
    raise ValueError("Program not in the read-only profile: " + prog + ". Use ssh_exec (approval card) for anything else.")


def parse(command):
    if not isinstance(command, str) or not 0 < len(command) <= MAX_COMMAND:
        raise ValueError("Command must be 1-2000 characters")
    if "\n" in command or "\r" in command or "\x00" in command:
        raise ValueError("One line only")
    # Inside single quotes the shell expands nothing; the rendered command
    # re-quotes every token, so only unquoted text needs the character check.
    unquoted = re.sub(r"'[^']*'", "", command)
    bad = sorted(set(unquoted) & FORBIDDEN_CHARS)
    if bad:
        raise ValueError("Shell control characters are not allowed in the read-only profile: " + "".join(bad))
    lexer = shlex.shlex(command, posix=True, punctuation_chars="|")
    lexer.whitespace_split = True
    stages, current = [], []
    for tok in lexer:
        if tok == "|":
            stages.append(current); current = []
        elif set(tok) <= {"|"}:
            raise ValueError("Only simple pipes are allowed")
        else:
            current.append(tok)
    stages.append(current)
    if len(stages) > 8:
        raise ValueError("At most eight pipeline stages")
    return stages


def render(stages):
    def q(t):
        return t if SAFE_TOKEN.fullmatch(t) else shlex.quote(t)
    return " | ".join(" ".join(q(t) for t in s) for s in stages)


def plan(host, command, elevate=False, timeout=60, container=None):
    """Validate one read-only command for this host without running it: (stages, programs, elevate)."""
    if not core.known_host(host):
        raise ValueError("Unknown host")
    if type(timeout) is not int or not 1 <= timeout <= 120:
        raise ValueError("timeout 1-120 seconds")
    if type(elevate) is not bool:
        raise ValueError("elevate must be boolean")
    stages = parse(command)
    programs = [check_stage(s, host) for s in stages]
    if container is not None:
        if not isinstance(container, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", container):
            raise ValueError("container: a container name or id")
        if not core.managed_host(host):
            raise ValueError("Containers only on managed Docker hosts")
        if "docker" in programs:
            raise ValueError("docker is not available inside a container")
    if host in core.NAS_HOSTS and elevate:
        raise ValueError("QNAP: no sudo")
    if host in core.PVE_HOSTS:
        elevate = False  # already root
    if "docker" in programs and core.docker_needs_sudo(host):
        elevate = True
    return stages, programs, elevate


def run(host, command, elevate=False, timeout=60, container=None):
    stages, programs, elevate = plan(host, command, elevate, timeout, container)
    if container is not None:
        # Inside the container: POSIX sh (many images have no bash), same validated pipeline.
        args = ["docker", "exec", container, "sh", "-c", render(stages)]
        result = core.run(host, args, elevate=elevate, timeout=timeout)
    else:
        script = ("set -o pipefail; " if host not in core.NAS_HOSTS else "") + render(stages)
        result = core.run(host, [core.shell_for_host(host), "-c", script], elevate=elevate, timeout=timeout)
    output = core.redact(result.get("output", ""))
    out = {"host": host, "container": container, "command": render(stages), "programs": programs, "exit_code": result.get("exit_code"), "output": output,
           "truncated": bool(result.get("truncated")), "elevated": elevate, "approval": "none_required",
           "authority": "risk_profile:read_only (server-validated grammar)"}
    if "journalctl" in programs and not elevate and "-- No entries --" in output and host not in core.NAS_HOSTS:
        out["hint"] = "The SSH user may not read the system journal (adm/systemd-journal group); repeat with elevate=true."
    return out
