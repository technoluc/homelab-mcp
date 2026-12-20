"""Review basis for shell cards: backend facts apart from the AI's expectation.

The AI that prepares an action may describe what it expects (purpose, data,
reads/writes, side effects, reversibility, reason for its risk view). That
text is an explanation only: it never authorizes, never lowers the backend
risk label and never replaces a backend-established fact. Free shell text is
not parsed into a safe classification; lexical signals can only add warnings.
"""
import hashlib
import json
import re
import shlex

import core

# Fields the preparing AI may supply. Short, single purpose, bounded.
TEXT_FIELDS = {"purpose": 300, "scope": 200, "data": 300, "reads": 300, "writes": 300,
               "external_destination": 200, "side_effects": 300, "risk_reason": 400}
IMPACT = ("read_only", "routine_write", "change", "disruptive", "destructive", "unknown")
REVERSIBILITY = ("reversible", "partially_reversible", "irreversible", "unknown")
FIELDS = set(TEXT_FIELDS) | {"expected_impact", "reversibility"}
MAX_TOTAL = 2400
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f‪-‮⁦-⁩]")
# Refuse obvious credential material in explanatory text. Detection is a
# guard against accidental disclosure, not a promise that text is secret-free.
SECRET = re.compile(
    r"(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:password|passwd|pwd|secret|token|api[_-]?key|bearer)\s*[:=]\s*\S"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[abpr]-[A-Za-z0-9-]{10,}|\bAKIA[0-9A-Z]{16}\b|\b(?=[A-Za-z0-9+/]*[G-Zg-z+/])[A-Za-z0-9+/]{48,}={0,2})")
# Signals can only escalate attention. Absence proves nothing.
SIGNALS = (
    ("verwijderen", re.compile(r"(?:^|[\s;&|(`])(?:rm|rmdir|shred|unlink|wipefs|find\b[^\n]*-delete)\b")),
    # Writing files or metadata (DEF-02, 0.12.4). Redirects to /dev/null,
    # /dev/stdout or /dev/stderr and fd duplication (2>&1, >&2) are not writes.
    ("schrijven", re.compile(
        r"(?:^|[\s;&|(`])(?:touch|mkdir|ln|tee|cp|mv|install|rsync|tar|truncate|fallocate|chmod|chown|chgrp|chattr|sed\s+(?:-[a-zA-Z]*\s+)*-[a-zA-Z]*i)\b"
        r"|(?:^|[\s;&|(`])dd\b[^\n;|&]*\bof="
        r"|(?<![&<>])(?:\b[0-9])?>{1,2}(?![>&|])\s*(?!/dev/(?:null|stdout|stderr)\b)[^\s&|;>]")),
    ("overschrijven of formatteren", re.compile(r"(?:^|[\s;&|(`])(?:mkfs(?:\.\w+)?|fdisk|parted|sgdisk)\b|(?:^|[\s;&|(`])dd\b[^\n;|&]*\bof=/dev/")),
    ("service of container wijzigen", re.compile(r"(?:^|[\s;&|(`])(?:systemctl\s+(?:stop|restart|disable|mask|kill)|docker\s+(?:rm|rmi|stop|kill|restart|compose\s+(?:down|up|rm|pull))|docker\s+(?:volume|system|image|container)\s+(?:rm|prune))\b")),
    ("pakketten of systeem wijzigen", re.compile(r"(?:^|[\s;&|(`])(?:apt(?:-get)?|dnf|yum|apk|pip3?|npm)\s+(?:install|remove|purge|upgrade|uninstall)\b|(?:^|[\s;&|(`])(?:reboot|shutdown|poweroff|halt)\b")),
    ("netwerk naar buiten", re.compile(r"(?:^|[\s;&|(`])(?:curl|wget|scp|sftp|nc|ncat|ssh|rclone)\b")),
    ("dynamische of ingebedde code", re.compile(r"(?:\beval\b|\$\(|`|\bbash\s+-c\b|\bsh\s+-c\b|\bpython3?\s+-c\b|\bbase64\s+-d\b|\bsource\b|(?:^|[\s;&|])\.\s|(?:^|[\s;&|(])(?:bash|sh|zsh|python3?|perl|node|ruby)\s+(?!-)\S|(?:^|[\s;&|(])\.{0,2}/[\w./-]+\.(?:sh|py|pl)\b)")),
)
APPROVAL_REASON = ("Vrije shellopdracht: de backend stelt de werkelijke impact niet vast. "
                   "Elke vrije opdracht vereist jouw persoonlijke goedkeuring, ook bij een lage AI-inschatting.")


def validate(intent):
    """Return a normalized AI expectation or None; reject secrets and junk."""
    if intent is None:
        return None
    if not isinstance(intent, dict) or not intent or set(intent) - FIELDS:
        raise ValueError("intent: onbekende of ontbrekende velden; toegestaan: " + ", ".join(sorted(FIELDS)))
    out, total = {}, 0
    for field, limit in TEXT_FIELDS.items():
        value = intent.get(field)
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip() or len(value) > limit or CONTROL.search(value):
            raise ValueError(f"intent.{field}: korte tekst zonder stuurtekens (max {limit})")
        if SECRET.search(value):
            raise ValueError(f"intent.{field}: lijkt geheime gegevens te bevatten; beschrijf zonder waarden")
        out[field] = value.strip()
        total += len(value)
    if total > MAX_TOTAL:
        raise ValueError("intent: toelichting te lang")
    for field, allowed in (("expected_impact", IMPACT), ("reversibility", REVERSIBILITY)):
        value = intent.get(field)
        if value is None:
            continue
        if value not in allowed:
            raise ValueError(f"intent.{field}: één van " + ", ".join(allowed))
        out[field] = value
    if "purpose" not in out:
        raise ValueError("intent.purpose is verplicht als intent wordt meegegeven")
    return out


def schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS action_intent_v1 (id TEXT PRIMARY KEY, intent TEXT NOT NULL)")


def store(db, token, intent):
    if intent:
        schema(db)
        db.execute("INSERT INTO action_intent_v1 VALUES (?,?)", (token, json.dumps(intent, sort_keys=True)))


def copy(db, old, new):
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='action_intent_v1'").fetchone():
        db.execute("INSERT OR IGNORE INTO action_intent_v1 SELECT ?,intent FROM action_intent_v1 WHERE id=?", (new, old))


def load(token):
    with core.transaction() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='action_intent_v1'").fetchone():
            return None
        row = db.execute("SELECT intent FROM action_intent_v1 WHERE id=?", (token,)).fetchone()
    if not row:
        return None
    try:
        return validate(json.loads(row[0]))
    except (ValueError, TypeError):
        return None


def fixed_diagnostic(host, script, elevate):
    """Exact equality with a fixed diagnostic that already runs without a card.

    No normalization beyond surrounding whitespace, no flags, no shell syntax.
    QNAP keeps its narrower fixed set and never uses sudo.
    """
    if not isinstance(script, str):
        return None
    command = script.strip()
    if command not in core.SAFE or "\n" in command:
        return None
    if host in core.NAS_HOSTS:
        if elevate or core.SAFE[command] not in (["hostname"], ["id"], ["whoami"], ["uname", "-a"], ["uptime"]):
            return None
    elif not core.managed_host(host):
        return None
    return {"tool": "diagnostic_exec", "host": host, "command": command, "elevate": bool(elevate)}


EXPANDING = set("*?[]~")


def _same_words(command, stages):
    """True when bash reads `command` as exactly the words readonly_exec_command renders from `stages`.
    The profile re-quotes tokens, so a quoted glob or tilde would expand there, an unquoted brace or `#`
    would not: any such difference, or quoting this check cannot follow, keeps the card route."""
    import readonly_exec
    lexer = shlex.shlex(command, posix=False, punctuation_chars="|")
    lexer.whitespace_split = True
    raw = [t for t in lexer if t != "|"]
    words = [t for stage in stages for t in stage]
    if len(raw) != len(words):
        return False
    for r, t in zip(raw, words):
        q = readonly_exec.render([[t]])
        if r == q:
            continue
        quoted = len(r) >= 2 and r[0] == r[-1] and r[0] in "'\"" and r[0] not in r[1:-1] and r[1:-1] == t
        if not quoted or (q == t and EXPANDING & set(t)):
            return False
    return True


def readonly_route(host, script, elevate, timeout=None):
    """The card-free read-only profile provably does the same: one line the profile accepts for this host,
    read by bash as the same words, with the same rights (`sudo <one command>`, plain sudo without options,
    is that command elevated; a pipeline keeps the card because sudo would cover only its first stage).
    Words such as sudo or docker never block a script; anything else keeps the card route."""
    if not isinstance(script, str) or "\n" in script.strip() or (timeout is not None and not 1 <= timeout <= 120):
        return None
    command, elevated = script.strip(), bool(elevate)
    head, _, rest = command.partition(" ")
    if head == "sudo":
        rest = rest.strip()
        if not rest or rest.startswith("-"):
            return None
        command, sudo_prefix = rest, True
    else:
        sudo_prefix = False
    try:
        import readonly_exec
        # plan() changes elevation only where readonly_exec_command itself does: Docker through the account's
        # own Docker route (sudo when it cannot reach the daemon) and Proxmox nodes that already run as root.
        stages, _, _ = readonly_exec.plan(host, command, elevated or sudo_prefix, timeout or 60)
    except ValueError:
        return None
    if sudo_prefix and not elevated and len(stages) > 1:
        return None
    elevated = elevated or sudo_prefix
    if not _same_words(command, stages):
        return None
    return {"tool": "readonly_exec_command", "host": host, "command": command, "elevate": elevated}


def refuse_fixed_diagnostic(host, script, elevate, workflow_id=None, step_key=None, timeout=None):
    """Point an exact fixed diagnostic to its existing no-card route.

    Only outside workflows: a workflow step needs its own ledger action.
    Creates nothing; the caller must not prepare a card after this raises.
    """
    if workflow_id is not None or step_key is not None:
        return
    covered = fixed_diagnostic(host, script, elevate)
    if covered:
        raise ValueError("Exact fixed diagnostic: call diagnostic_exec(host=" + json.dumps(host) + ", command="
                         + json.dumps(covered["command"]) + ", elevate=" + ("true" if covered["elevate"] else "false")
                         + ") directly; no approval card was created. Owner-requested approval tests use a script "
                         "that is not exactly a fixed diagnostic.")
    route = readonly_route(host, script, elevate, timeout)
    if route:
        args = {"host": route["host"], "command": route["command"], "elevate": route["elevate"]}
        if timeout is not None:
            args["timeout"] = timeout
        raise ValueError("Read-only profile covers this exactly: call readonly_exec_command(" + ", ".join(k + "=" + json.dumps(v) for k, v in args.items())
                         + ") directly and use its result; no approval card was created and nothing ran. "
                         "Follow this redirect yourself; it needs no owner action.")


def signals(script):
    text = script if isinstance(script, str) else ""
    return [label for label, pattern in SIGNALS if pattern.search(text)]


def privilege(host, elevate):
    if host in core.NAS_HOSTS:
        return {"label": "QNAP admin (UID 0)", "elevated": True}
    return {"label": "sudo/root" if elevate else "Gewone SSH-gebruiker", "elevated": bool(elevate)}


def shell_basis(host, script, elevate, intent=None):
    """Facts the backend establishes, kept apart from the AI expectation."""
    raw = script.encode("utf-8") if isinstance(script, str) else b""
    found = signals(script)
    basis = {
        "schema": 1,
        "facts": {
            "source": "backend",
            "host": host,
            "privilege": privilege(host, elevate),
            "script_sha256": hashlib.sha256(raw).hexdigest(),
            "script_bytes": len(raw),
            "operational_impact": "niet_vastgesteld",
            "signals": found,
        },
        "approval": {"required": True, "basis": "free_shell", "reason": APPROVAL_REASON},
        "ai_expectation": None,
        "conflicts": [],
    }
    if intent:
        basis["ai_expectation"] = {**intent, "source": "ai", "verified": False}
        if intent.get("expected_impact") == "read_only" and found:
            basis["conflicts"].append("AI verwacht alleen-lezen, maar de opdracht bevat signalen voor: " + ", ".join(found))
        if intent.get("external_destination", "").strip().lower() in ("geen", "none") and "netwerk naar buiten" in found:
            basis["conflicts"].append("AI noemt geen externe bestemming, maar de opdracht bevat netwerkopdrachten")
    return basis
