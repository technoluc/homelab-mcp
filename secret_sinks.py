"""Centrally managed secret sinks: deliver one secret to a fixed place on a managed host.

A sink is a built-in template, never a path or command from a tool argument.
The operator enables sink kinds centrally with HOMELAB_SECRET_SINKS (default:
none). There is no configuration per host, secret or service: the target host
must be a managed host (configured or verified onboarded) with sudo, and the
secret name is a single validated file name inside the template's directory.

Two ways a value reaches a sink, both without passing through the model:

* the owner types it on the Authentik-protected page (generalised from the
  Coolify Secret Entry flow; submitting there is the owner's own act and
  authorises exactly one slot), or
* a provider delivery (see provider_delivery.py) fetches it server-side after
  its own approval card and hands the bytes to ``deliver``.

The writer is a fixed POSIX sh program. The value travels on stdin only,
after an expected SHA-256 line; it is never in argv, the audit digest, the
database, a log or a result. The target verifies the hash before the atomic
rename and again afterwards, and answers with status words only. Outcomes are
never retried automatically.
"""
import hashlib
import hmac
import os
import re
import secrets
import time

from urllib.parse import parse_qs

import core

# The owner page needs the web stack; the writer and policy stay stdlib-only.
ID = re.compile(r'[A-Za-z0-9_-]{32}\Z')


def _mr():
    import mobile_review
    return mobile_review

SINKS_ENV = 'HOMELAB_SECRET_SINKS'
SLOT_SECONDS = 600
PATH = '/approvals/sink/'
MAX_VALUE = 4096
NAME = re.compile(r'[a-z0-9][a-z0-9_.-]{0,63}\Z')
OUTCOMES = ('stored_verified', 'stored_unverified', 'blocked_scope_changed', 'blocked_busy', 'refused_target', 'refused_input',
            'input_mismatch', 'outcome_unknown', 'refused_sudo')
GENERATION = re.compile(r'[0-9]{1,20}:[0-9]{1,20}:[0-9]{1,20}\Z')  # inode:mtime:size, metadata only
LEASE_SECONDS = 120  # longer than one write (30 s); a lease left by a stopped process blocks until then

# Built-in templates. ``dir`` is fixed here; nothing about it comes from a caller.
TEMPLATES = {
    'host_credstore': {
        'dir': '/etc/credstore',
        'title': 'systemd credential store',
        'use': 'LoadCredential=<name> in a systemd unit, or a root-only bind mount',
    },
}

# Writer: $1 dir, $2 name, $3 expectation (new|replace), $4 generation the authorisation saw (replace only;
# inode:mtime:size, never content). stdin: sha256 hex line, then the value.
# Rollback policy: none. Nothing is copied aside (no plaintext .prev); before the rename the old file is
# untouched, after it the new file is verified; an unverified result is reported, never undone or retried.
WRITE_SCRIPT = r'''set -u
umask 077
d=$1; n=$2; e=$3; g=${4:-}
say() { echo "$1"; exit "$2"; }
case $n in ''|.*|*/*) say REFUSED_INPUT 3;; esac
[ "$(id -u)" = 0 ] || say REFUSED_TARGET 3
[ -L "$d" ] && say REFUSED_TARGET 3
if [ ! -e "$d" ]; then mkdir -m 0700 "$d" || say REFUSED_TARGET 3; fi
[ -d "$d" ] || say REFUSED_TARGET 3
set -- $(stat -c '%u %a' "$d") ; [ "$1" = 0 ] || say REFUSED_TARGET 3
case $2 in *[2367]?|*?[2367]) say REFUSED_TARGET 3;; esac
t=$d/$n
find "$d" -maxdepth 1 -type f -name '.mcp-sink.*' -mmin +10 -exec rm -f {} + 2>/dev/null
[ -L "$t" ] && say REFUSED_TARGET 3
if [ -e "$t" ]; then
  [ -f "$t" ] || say REFUSED_TARGET 3
  [ "$(stat -c %h "$t")" = 1 ] || say REFUSED_TARGET 3
  [ "$e" = replace ] || say BLOCKED_SCOPE_CHANGED 4
  [ -z "$g" ] || [ "$(stat -c '%i:%Y:%s' "$t")" = "$g" ] || say BLOCKED_SCOPE_CHANGED 4
else
  [ "$e" = new ] || say BLOCKED_SCOPE_CHANGED 4
fi
IFS= read -r want || say REFUSED_INPUT 3
[ ${#want} -eq 64 ] || say REFUSED_INPUT 3
case $want in *[!0-9a-f]*) say REFUSED_INPUT 3;; esac
tmp=$(mktemp "$d/.mcp-sink.XXXXXX") || say REFUSED_TARGET 3
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" || say REFUSED_INPUT 3
got=$(sha256sum "$tmp") ; got=${got%% *}
[ "$got" = "$want" ] || say INPUT_MISMATCH 5
chown 0:0 "$tmp" && chmod 0600 "$tmp" || say REFUSED_TARGET 3
sync
mv -f "$tmp" "$t" || say STORED_UNVERIFIED 6
trap - EXIT
sync
got=$(sha256sum "$t") ; got=${got%% *}
[ "$got" = "$want" ] && [ "$(stat -c '%u %a %h' "$t")" = "0 600 1" ] || say STORED_UNVERIFIED 6
say STORED_VERIFIED 0
'''

# Password-sudo hosts (v0.16 phase 7): stdin is the sudo password line, then the writer's input. sudo's own stdin
# only ever holds that one password line, so no sudo (wrong password, a second prompt, NOPASSWD) can read secret
# data as a password attempt. The data reaches the root writer through a FIFO in a private 0700 directory: a kernel
# pipe, never a file. No cached credential: sudo -k records none (sudo-rs, the Ubuntu 26.04 default, and classic
# sudo). A first check with the password line alone tells a refused sudo apart. Runs as the account; printf is a
# builtin, so the password is never in an argv. $1.. go to the writer unchanged.
PASSWORD_SUDO_WRAPPER = r'''IFS= read -r p || { echo REFUSED_INPUT; exit 3; }
printf '%s\n' "$p" | sudo -k -S -p '' -- true >/dev/null 2>&1 || { p=; echo REFUSED_SUDO; exit 3; }
f=$(mktemp -d) || { p=; echo REFUSED_INPUT; exit 3; }
c=
trap '[ -n "$c" ] && kill "$c" 2>/dev/null; rm -f "$f/in"; rmdir "$f"' EXIT
mkfifo -m 0600 "$f/in" || { p=; echo REFUSED_INPUT; exit 3; }
exec 3<&0
cat <&3 >"$f/in" & c=$!
exec 3<&-
printf '%s\n' "$p" | sudo -k -S -p '' -- sh -c 'exec <"$1" || exit 3; shift; exec sh -c "$@"' sh "$f/in" "$0" sh "$@"
r=$?; p=
kill "$c" 2>/dev/null; wait "$c" 2>/dev/null; c=
exit "$r"
'''

# Read: $1 dir, $2 name. Existence only; never the content.
PROBE_SCRIPT = r'''d=$1; t=$1/$2
[ -L "$d" ] && { echo REFUSED_TARGET; exit 0; }
[ -e "$d" ] || { echo ABSENT; exit 0; }
[ -L "$t" ] && { echo REFUSED_TARGET; exit 0; }
[ -e "$t" ] || { echo ABSENT; exit 0; }
[ -f "$t" ] && { echo "PRESENT $(stat -c '%i:%Y:%s' "$t")"; exit 0; }
echo REFUSED_TARGET
'''

_WORDS = {'STORED_VERIFIED': 'stored_verified', 'STORED_UNVERIFIED': 'stored_unverified',
          'BLOCKED_SCOPE_CHANGED': 'blocked_scope_changed', 'REFUSED_TARGET': 'refused_target',
          'REFUSED_INPUT': 'refused_input', 'INPUT_MISMATCH': 'input_mismatch', 'REFUSED_SUDO': 'refused_sudo'}


def enabled_sinks():
    raw = os.getenv(SINKS_ENV, '')
    names = [p.strip() for p in raw.split(',') if p.strip()]
    return tuple(n for n in names if n in TEMPLATES)


def check_sink(sink):
    if sink not in TEMPLATES:
        raise ValueError('Unknown sink; built-in sinks: ' + ', '.join(sorted(TEMPLATES)))
    if sink not in enabled_sinks():
        raise ValueError('Sink ' + sink + ' is disabled; the operator enables it centrally with ' + SINKS_ENV)
    return TEMPLATES[sink]


def check_host(host):
    """Managed hosts (configured or verified onboarded) with passwordless sudo or an available sudo password. Never NAS or hypervisors."""
    if not isinstance(host, str) or not core.managed_host(host):
        raise ValueError('Unknown host')
    if host in core.NAS_HOSTS or host in core.PVE_HOSTS:
        raise ValueError('Secret sinks target managed hosts only')
    if core.password_sudo_host(host):
        if not core.sudo_secret_ok(host):
            raise ValueError('Host needs its sudo password (or the central one) configured for a root-owned sink')
    elif host in core.HOSTS and core.CONFIG['hosts'][host].get('sudo') != 'nopasswd':
        raise ValueError('Host has no configured sudo for a root-owned sink')
    elif host not in core.HOSTS:
        raise ValueError('Onboarded host has sudo switched off by the owner; a root-owned sink needs sudo')
    return host


def check_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name) or '..' in name:
        raise ValueError('Secret name must be 1-64 characters: a-z, 0-9, ".", "_" or "-", starting with a letter or digit')
    return name


def valid_value(value):
    if not isinstance(value, str) or not 0 < len(value) <= MAX_VALUE:
        raise ValueError('Waarde ontbreekt of is te lang')
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Gebruik één regel zonder stuurtekens')
    return value


def _word(output):
    lines = [l.strip() for l in str(output).splitlines() if l.strip()]
    return lines[-1] if lines else ''


def probe_state(sink, host, name):
    """Existence and generation (inode:mtime:size, metadata only) of one sink entry.
    Raises when the target is unsafe or unknown."""
    t = check_sink(sink)
    check_host(host)
    check_name(name)
    r = core.run(host, ['sh', '-c', PROBE_SCRIPT, 'sh', t['dir'], name], elevate=True, timeout=20)
    word = _word(r.get('output'))
    if r.get('exit_code') == 0 and word == 'ABSENT':
        return {'state': 'absent', 'generation': None}
    parts = word.split()
    if r.get('exit_code') == 0 and len(parts) == 2 and parts[0] == 'PRESENT' and GENERATION.fullmatch(parts[1]):
        return {'state': 'present', 'generation': parts[1]}
    if word == 'REFUSED_TARGET':
        raise ValueError('Sink target is not a plain root-owned file location; inspect the host')
    raise ValueError('Could not read the sink target')


def probe(sink, host, name):
    """Existence of one sink entry: 'present' or 'absent'."""
    return probe_state(sink, host, name)['state']


def _leases(db):
    db.execute('CREATE TABLE IF NOT EXISTS sink_leases (host TEXT NOT NULL, dir TEXT NOT NULL, name TEXT NOT NULL, '
               'boot TEXT NOT NULL, until REAL NOT NULL, PRIMARY KEY (host, dir, name))')


BOOT = secrets.token_hex(8)


def _lease(host, d, name):
    """One writer per target file, durable across restarts: a lease left by a stopped process blocks until it expires."""
    with core.transaction() as db:
        _leases(db)
        db.execute('BEGIN IMMEDIATE')
        now = time.time()
        db.execute('DELETE FROM sink_leases WHERE host=? AND dir=? AND name=? AND until<?', (host, d, name, now))
        if db.execute('SELECT 1 FROM sink_leases WHERE host=? AND dir=? AND name=?', (host, d, name)).fetchone():
            return False
        db.execute('INSERT INTO sink_leases VALUES (?,?,?,?,?)', (host, d, name, BOOT, now + LEASE_SECONDS))
        return True


def _unlease(host, d, name):
    with core.transaction() as db:
        _leases(db)
        db.execute('DELETE FROM sink_leases WHERE host=? AND dir=? AND name=? AND boot=?', (host, d, name, BOOT))


def deliver(sink, host, name, value, expect, generation=None):
    """Write once and verify on the target. Returns an outcome word; never retries.
    generation: what the authorisation saw for a replace (probe_state); a changed file is not overwritten."""
    t = check_sink(sink)
    check_host(host)
    check_name(name)
    if expect not in ('new', 'replace') or not isinstance(value, (bytes, bytearray)) or not 0 < len(value) <= MAX_VALUE * 4:
        return 'refused_input'
    if generation is not None and (expect != 'replace' or not isinstance(generation, str) or not GENERATION.fullmatch(generation)):
        return 'refused_input'
    if not _lease(host, t['dir'], name):
        return 'blocked_busy'
    payload = hashlib.sha256(value).hexdigest().encode() + b'\n' + bytes(value)
    args = [t['dir'], name, expect] + ([generation] if generation else [])
    try:
        if core.password_sudo_host(host):
            password = core.sudo_password(host)
            if not password or '\n' in password or '\r' in password:
                return 'refused_sudo'
            r = core.run(host, ['sh', '-c', PASSWORD_SUDO_WRAPPER, WRITE_SCRIPT] + args, timeout=30,
                         input_data=password.encode() + b'\n' + payload, audit_label='secret_sink_write')
            password = None
        else:
            r = core.run(host, ['sh', '-c', WRITE_SCRIPT, 'sh'] + args, elevate=True, timeout=30,
                         input_data=payload, audit_label='secret_sink_write')
    except Exception:
        return 'outcome_unknown'
    finally:
        payload = None
        _unlease(host, t['dir'], name)
    word = _word(r.get('output'))
    outcome = _WORDS.get(word)
    if outcome is None or r.get('exit_code') in (124, 125):
        return 'outcome_unknown'
    if outcome == 'stored_verified' and r.get('exit_code') != 0:
        return 'outcome_unknown'
    return outcome


# Owner page slots ---------------------------------------------------------

def tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS sink_slots (id TEXT PRIMARY KEY, sink TEXT NOT NULL, host TEXT NOT NULL, '
               'name TEXT NOT NULL, existed INTEGER NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL, outcome TEXT, finished INTEGER, '
               'generation TEXT)')
    if 'generation' not in [r[1] for r in db.execute('PRAGMA table_info(sink_slots)')]:
        db.execute('ALTER TABLE sink_slots ADD COLUMN generation TEXT')


def _recover(db):
    """A write interrupted by a restart: a slot cannot still be writing long after it expired."""
    db.execute("UPDATE sink_slots SET state='failed', outcome='outcome_unknown', finished=? WHERE state='writing' AND expires<?",
               (int(time.time()), int(time.time()) - LEASE_SECONDS))


def slot_url(slot_id):
    mr = _mr()
    if not ID.fullmatch(slot_id):
        raise ValueError('Invalid sink slot')
    return mr.origin() + PATH + slot_id


def create(sink, host, name):
    """Reserve one owner entry for an exact sink, host and name. No write yet."""
    if not _mr().enabled():
        raise ValueError('Secret sinks require WEB_APPROVALS_ENABLED=true (owner web page)')
    t = check_sink(sink)
    check_host(host)
    check_name(name)
    seen = probe_state(sink, host, name)
    existed = seen['state'] == 'present'
    slot_id = secrets.token_urlsafe(24)
    expires = int(time.time()) + SLOT_SECONDS
    with core.transaction() as db:
        tables(db)
        db.execute('DELETE FROM sink_slots WHERE expires<=?', (int(time.time()) - 7 * 86400,))
        db.execute('INSERT INTO sink_slots (id,sink,host,name,existed,expires,state,outcome,finished,generation) VALUES (?,?,?,?,?,?,?,NULL,NULL,?)',
                   (slot_id, sink, host, name, int(existed), expires, 'open', seen['generation']))
    return {'slot_id': slot_id, 'state': 'awaiting_value', 'sink': sink, 'host': host, 'name': name,
            'location': t['dir'] + '/' + name, 'exists': existed, 'expires': expires, 'secret_url': slot_url(slot_id),
            'next_step': ('Show secret_url to the owner as a clickable link. The owner signs in with Authentik and types '
                          'the value there; never ask for the value in chat. Then call secret_sink_status with slot_id '
                          '(timeout up to 50) until state is stored_verified or failed. Nothing is restarted; the '
                          'service reads it via ' + t['use'] + '.')}


def lookup(slot_id):
    if not isinstance(slot_id, str) or not ID.fullmatch(slot_id):
        raise ValueError('Invalid sink slot')
    with core.transaction() as db:
        tables(db)
        _recover(db)
        row = db.execute('SELECT sink,host,name,existed,expires,state,outcome,finished FROM sink_slots WHERE id=?',
                         (slot_id,)).fetchone()
    if not row:
        raise ValueError('Unknown sink slot')
    sink, host, name, existed, expires, state, outcome, finished = row
    if state == 'open' and expires <= time.time():
        state = 'expired'
    return {'slot_id': slot_id, 'sink': sink, 'host': host, 'name': name, 'existed': bool(existed),
            'expires': expires, 'state': state, 'outcome': outcome, 'finished': finished}


def is_slot(token):
    try:
        lookup(token)
        return True
    except ValueError:
        return False


def status(slot_id):
    s = lookup(slot_id)
    out = {k: s[k] for k in ('slot_id', 'sink', 'host', 'name', 'state', 'expires')}
    out['state'] = {'open': 'awaiting_value'}.get(out['state'], out['state'])
    if s['outcome']:
        out['outcome'] = s['outcome']
    if s['state'] == 'stored_verified':
        out['next_step'] = 'Stored and verified on the host (root, 0600). No service was restarted.'
    elif s['state'] == 'failed':
        out['next_step'] = 'Not retried automatically. Inspect the host or create a new link.'
    return out


def _claim(slot_id):
    with core.transaction() as db:
        tables(db)
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT sink,host,name,existed,expires,state,generation FROM sink_slots WHERE id=?', (slot_id,)).fetchone()
        if not row or row[5] != 'open' or row[4] <= time.time():
            raise ValueError('Sink slot not open')
        db.execute("UPDATE sink_slots SET state='writing' WHERE id=?", (slot_id,))
    return row


def _finish(slot_id, outcome):
    state = 'stored_verified' if outcome == 'stored_verified' else 'failed'
    with core.transaction() as db:
        db.execute('UPDATE sink_slots SET state=?,outcome=?,finished=? WHERE id=?', (state, outcome, int(time.time()), slot_id))


def store(slot_id, value):
    """One owner submission writes at most once. The value only lives in this call's memory."""
    sink, host, name, existed, _, _, generation = _claim(slot_id)
    try:
        outcome = deliver(sink, host, name, value.encode('utf-8'), 'replace' if existed else 'new', generation if existed else None)
    except Exception:
        outcome = 'outcome_unknown'
    finally:
        value = None
    _finish(slot_id, outcome)
    return outcome


def csrf(secret, slot_id):
    return _mr().csrf_for(secret, slot_id, 'secret-sink')


OUTCOME_TEXT = {
    'stored_verified': 'Opgeslagen en op de host gecontroleerd (root, 0600). Er is geen dienst herstart.',
    'stored_unverified': 'Verstuurd, maar niet bevestigd. Controleer het bestand op de host; niet automatisch opnieuw geprobeerd.',
    'blocked_scope_changed': 'Het doel is gewijzigd sinds de link is gemaakt. Er is niets geschreven; vraag een nieuwe link aan.',
    'blocked_busy': 'Er wordt al naar dit bestand geschreven. Er is niets geschreven; vraag later een nieuwe link aan.',
    'refused_target': 'De doellocatie is niet veilig (eigenaar, rechten of symlink). Er is niets geschreven.',
    'refused_input': 'De waarde is geweigerd. Er is niets geschreven.',
    'refused_sudo': 'Sudo met het centrale wachtwoord werd op de host geweigerd. Er is niets geschreven.',
    'input_mismatch': 'De waarde kwam niet ongeschonden aan. Er is niets vervangen.',
    'outcome_unknown': 'Resultaat onbekend. Controleer het bestand op de host; niet automatisch opnieuw geprobeerd.',
}


def form_html(slot, secret):
    mr = _mr()
    t = TEMPLATES[slot['sink']]
    verb = 'vervangen' if slot['existed'] else 'toevoegen'
    return ('<h1>Geheim ' + verb + '</h1><p>Host: ' + mr.esc(slot['host']) + '</p><p>Locatie: <b>' +
            mr.esc(t['dir'] + '/' + slot['name']) + '</b> (' + mr.esc(t['title']) + ')</p>'
            '<p>Typ of plak de waarde hieronder. Ze gaat rechtstreeks naar de host en wordt niet aan Claude of ChatGPT '
            'getoond, niet opgeslagen in de MCP-database en niet gelogd. Er wordt geen dienst herstart.</p>'
            '<form method="post" action="' + PATH + slot['slot_id'] + '/value" autocomplete="off">'
            '<input type="hidden" name="csrf" value="' + mr.esc(csrf(secret, slot['slot_id'])) + '">'
            '<p><input type="password" name="value" required maxlength="' + str(MAX_VALUE) + '" autocomplete="new-password" '
            'style="font:inherit;width:100%;min-height:44px" aria-label="Waarde"></p>'
            '<p><button class="primary" type="submit">Opslaan op host</button></p></form>')


def register(mcp):
    import anyio
    mr = _mr()

    @mcp.custom_route(PATH + '{slot_id}', methods=['GET'])
    async def sink_page(request):
        if (r := mr.gate()) is not None:
            return r
        slot_id = request.path_params['slot_id']
        if not mr.ID.fullmatch(slot_id):
            return mr.page('<h1>Ongeldig verzoek</h1>', 404)
        try:
            slot = lookup(slot_id)
        except ValueError:
            return mr.page('<h1>Link niet beschikbaar</h1>', 404)
        s = mr.session(request.cookies.get(mr.COOKIE), slot_id)
        if not s:
            if slot['state'] != 'open':
                return mr.page('<h1>Link niet meer beschikbaar</h1><p>Vraag in de chat een nieuwe link aan.</p>', 410)
            state, url = mr.begin_login(slot_id)
            r = mr.redirect(url)
            mr.cookie(r, mr.LOGIN_COOKIE, state, 300)
            return r
        if slot['outcome']:
            return mr.page('<h1>Klaar</h1><p>' + mr.esc(OUTCOME_TEXT.get(slot['outcome'], slot['outcome'])) + '</p>')
        if slot['state'] != 'open':
            return mr.page('<h1>Link niet meer beschikbaar</h1><p>Vraag in de chat een nieuwe link aan.</p>', 410)
        return mr.page(form_html(slot, s[0]), approval_form=True)

    @mcp.custom_route(PATH + '{slot_id}/value', methods=['POST'])
    async def sink_value(request):
        if (r := mr.gate()) is not None:
            return r
        slot_id = request.path_params['slot_id']
        if not mr.ID.fullmatch(slot_id):
            return mr.page('<h1>Ongeldig verzoek</h1>', 404)
        if request.headers.get('origin') != mr.origin():
            return mr.deny()
        if request.headers.get('content-type', '').split(';')[0].strip() != 'application/x-www-form-urlencoded':
            return mr.page('<h1>Ongeldig verzoek</h1>', 415)
        length = request.headers.get('content-length', '')
        if not length.isdigit() or int(length) > MAX_VALUE * 4 + 512:
            return mr.page('<h1>Te groot</h1>', 413)
        s = mr.session(request.cookies.get(mr.COOKIE), slot_id)
        raw = await request.body()
        try:
            form = parse_qs(raw.decode(), strict_parsing=True, keep_blank_values=True)
        except (UnicodeDecodeError, ValueError):
            return mr.deny()
        finally:
            raw = None
        if set(form) != {'csrf', 'value'} or any(len(v) != 1 for v in form.values()):
            return mr.deny()
        if not s or not hmac.compare_digest(csrf(s[0], slot_id), form['csrf'][0]):
            return mr.deny()
        try:
            value = valid_value(form.pop('value')[0])
        except ValueError as e:
            return mr.page('<h1>Niet opgeslagen</h1><p>' + mr.esc(str(e)) + '</p>', 400)
        try:
            outcome = await anyio.to_thread.run_sync(store, slot_id, value)
        except ValueError:
            return mr.page('<h1>Link niet meer beschikbaar</h1><p>Vraag in de chat een nieuwe link aan.</p>', 410)
        finally:
            value = None
        ok = outcome == 'stored_verified'
        return mr.page('<h1>' + ('Opgeslagen' if ok else 'Niet bevestigd') + '</h1><p>' + mr.esc(OUTCOME_TEXT[outcome]) +
                       '</p><p>Je kunt terug naar de chat.</p>', 200 if ok else 502)
