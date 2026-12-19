"""Dynamic onboarding of a QEMU guest as a managed SSH host: one approval card, durable, revocable.

Off unless the owner sets HOMELAB_ONBOARDING=qga. One card authorises exactly
one guest, alias, address, user and pinned host key:

* prepare (no change anywhere): resolve the guest through the existing
  Proxmox precondition ladder, read its ed25519 host key with a fixed guest
  agent read, take the single private guest address inside the configured
  diagnostic ranges, and show the host key fingerprint on the card;
* execute (after approval): re-observe all of that, install this server's
  public key for the central onboarding user (HOMELAB_ONBOARDING_USER, never
  root) with a fixed script through the guest agent, tagged with a fresh
  nonce, pin the host key in a registry-owned known_hosts, and prove the
  identity over SSH by finding that nonce in the user's authorized_keys;
* revoke (own card): remove the tagged key line through the guest agent and
  delete the registry entry and its pinned key, also when the guest is gone.

Registered hosts get no sudo (v0.16: unless the owner sets HOMELAB_ONBOARDED_SUDO=password, then the
central sudo password, through a card or the fixed read-only profile) and are not merged into the configured host set:
the configuration file always wins and a conflicting alias, address or guest
is refused. They are reachable only through fixed read-only checks here.
Widening that is a policy decision (see docs/design/v0.14-autonomous-infrastructure.md).
Guest-reported data (address, host key) is untrusted on its own; the nonce
proof over strict-host-key SSH is what binds the registration.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import subprocess
import tempfile
import threading
import time

import core
import proxmox_ops
import proxmox_guest as pg

KIND = 'host_onboarding'
REVOKE_KIND = 'host_offboarding'
FLAG_ENV = 'HOMELAB_ONBOARDING'
USER_ENV = 'HOMELAB_ONBOARDING_USER'
DEFAULT_USER = 'homelab-mcp'
ALIAS = re.compile(r'[a-z][a-z0-9-]{1,30}[a-z0-9]\Z')
USER = re.compile(proxmox_ops.ONBOARD_USER + r'\Z')
KEY_LINE = re.compile(r'ssh-ed25519 ([A-Za-z0-9+/]{68}) ?.*\Z')
TAG_PREFIX = 'homelab-mcp-onboard:'
PRIVATE_KEY = '/ssh/id_ed25519'
PUBLIC_KEY = '/ssh/id_ed25519.pub'
EXEC_DEADLINE = 20
PENDING_GRACE = 120  # seconds a reserved row counts as an install in progress without a claim


def enabled():
    return os.getenv(FLAG_ENV, '').strip().lower() == 'qga'


def user():
    u = os.getenv(USER_ENV, DEFAULT_USER).strip()
    if not USER.fullmatch(u):
        raise ValueError('Onboarding user is invalid (never root): ' + USER_ENV)
    return u


def registry_dir():
    d = core.DATA / 'onboarding'
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def known_hosts():
    return registry_dir() / 'known_hosts'


def tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS onboarded_hosts (alias TEXT PRIMARY KEY, address TEXT NOT NULL UNIQUE, '
               'user TEXT NOT NULL, slot TEXT NOT NULL, vmid INTEGER NOT NULL, node TEXT NOT NULL, name TEXT NOT NULL, '
               'host_key TEXT NOT NULL, tag TEXT NOT NULL, created INTEGER NOT NULL, state TEXT NOT NULL DEFAULT \'verified\', '
               'UNIQUE(slot, vmid))')
    cols = {r[1] for r in db.execute('PRAGMA table_info(onboarded_hosts)')}
    if 'state' not in cols:
        # A table from an earlier candidate: its rows were only ever stored after the proof.
        db.execute("ALTER TABLE onboarded_hosts ADD COLUMN state TEXT NOT NULL DEFAULT 'verified'")


def registered(alias=None):
    with core.transaction() as db:
        tables(db)
        rows = db.execute('SELECT alias,address,user,slot,vmid,node,name,host_key,tag,created,state FROM onboarded_hosts ORDER BY alias').fetchall()
    out = [dict(zip(('alias', 'address', 'user', 'slot', 'vmid', 'node', 'name', 'host_key', 'tag', 'created', 'state'), r)) for r in rows]
    if alias is None:
        return out
    match = [r for r in out if r['alias'] == alias]
    if not match:
        raise ValueError('Unknown onboarded host')
    return match[0]


def usable(alias):
    """Entry for SSH use by existing tools: only verified rows, only while onboarding is enabled."""
    if not enabled() or not isinstance(alias, str) or not ALIAS.fullmatch(alias):
        return None
    with core.transaction() as db:
        tables(db)
        r = db.execute("SELECT alias,address,user FROM onboarded_hosts WHERE alias=? AND state='verified'", (alias,)).fetchone()
    return {'alias': r[0], 'address': r[1], 'user': r[2]} if r else None


def fingerprint(blob):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip('=')


def parse_host_key(text):
    """One ed25519 public key; the blob must be a well-formed ssh-ed25519 key."""
    lines = [l.strip() for l in str(text).splitlines() if l.strip()]
    if len(lines) != 1:
        return None
    m = KEY_LINE.fullmatch(lines[0])
    if not m:
        return None
    try:
        raw = base64.b64decode(m.group(1), validate=True)
    except ValueError:
        return None
    if len(raw) != 51 or raw[:15] != b'\x00\x00\x00\x0bssh-ed25519' or raw[15:19] != b'\x00\x00\x00\x20':
        return None
    return 'ssh-ed25519 ' + m.group(1)


def server_public_key():
    try:
        with open(PUBLIC_KEY) as f:
            text = f.read()
    except OSError:
        p = subprocess.run(['ssh-keygen', '-y', '-f', PRIVATE_KEY], capture_output=True, timeout=10)
        text = p.stdout.decode('ascii', 'replace') if p.returncode == 0 else ''
    key = parse_host_key(text)
    if key is None:
        raise ValueError('Server public key is not available as ssh-ed25519')
    return key


def _configured_addresses():
    out = set()
    for target in list(core.HOSTS.values()) + list(core.NAS_HOSTS.values()) + list(core.PVE_HOSTS.values()):
        out.add(target.rpartition('@')[2])
    return out


def _check_alias(alias):
    if not isinstance(alias, str) or not ALIAS.fullmatch(alias):
        raise ValueError('alias must be 3-32 characters: a-z, 0-9 and "-"')
    taken = set(core.HOSTS) | set(core.NAS_HOSTS) | set(core.PVE_HOSTS)
    if alias in taken:
        raise ValueError('alias is already a configured name; the configuration file wins')


TAILNET = ipaddress.ip_network('100.64.0.0/10')


def _pick_address(network):
    import diagnostics
    cidrs = [ipaddress.ip_network(c) for c in diagnostics.policy()[0]]  # same central policy as every probe
    found = set()
    for iface in (network or {}).get('interfaces', []):
        for a in iface.get('addresses', []):
            if a.get('family') != 'ipv4':
                continue
            try:
                ip = ipaddress.ip_address(a.get('address'))
            except ValueError:
                continue
            if not ip.is_loopback and any(ip in n for n in cidrs):
                found.add(str(ip))
    found -= _configured_addresses()
    if len(found) > 1:
        # Fixed central preference, no per-host config: a single Tailscale address (stable across DHCP,
        # the same network the configured MagicDNS hosts use) wins, else the single LAN address.
        tailnet = {a for a in found if ipaddress.ip_address(a) in TAILNET}
        lan = found - tailnet
        if len(tailnet) == 1:
            found = tailnet
        elif not tailnet and len(lan) == 1:
            found = lan
    if len(found) != 1:
        raise ValueError('Guest must report exactly one address inside the configured diagnostic ranges, or exactly '
                         'one Tailscale (100.64.0.0/10) address among them (found ' + str(len(found))
                         + '); nothing is guessed')
    return found.pop()


def _run_exec(resolved, vmid, argv, action=False, input_data=None, claim=None):
    """Start once (no failover), poll to exit. Returns (exit code, stdout) or raises ValueError.
    A timeout or uncertain start is left on the claim so the guest stays blocked for new commands."""
    start = proxmox_ops.qga_action if action else proxmox_ops.qga_exec
    kwargs = {'input_data': input_data} if input_data is not None else {}
    started = start(resolved['c'], resolved['base']['node'], vmid, argv, **kwargs)
    if started['status'] == 'unknown':
        if claim is not None:
            claim.keep = {'state': 'start_uncertain', 'pid': None}
        raise ValueError('start_uncertain')
    data = started.get('data') if started['status'] == 'ok' and isinstance(started.get('data'), dict) else {}
    pid = data.get('pid')
    if type(pid) is not int or pid < 0:
        raise ValueError('agent_not_responding')
    deadline = time.monotonic() + EXEC_DEADLINE
    delay = pg.POLL_SECONDS
    while True:
        r = proxmox_ops._pvesh(resolved['c'], pg._status_args(resolved, pid), timeout=pg.POLL_TIMEOUT)
        d = r.get('data') if r['status'] == 'ok' and isinstance(r.get('data'), dict) else None
        if d is not None and d.get('exited') in (1, True):
            out = d.get('out-data') if isinstance(d.get('out-data'), str) else ''
            return (d.get('exitcode') if type(d.get('exitcode')) is int else -1), out[:8192]
        if time.monotonic() >= deadline:
            if claim is not None:
                claim.keep = {'state': 'timeout', 'pid': pid}
            raise ValueError('timeout')
        time.sleep(delay)
        delay = min(delay * 2, 2) if delay else 0


def policy_allows(resolved):
    """Central target policy for onboarding. 'configured' (the default) means the owner did not narrow
    targets, so the onboarding switch alone decides; 'none' refuses; tag:<x> requires the tag."""
    policy = pg.target_policy()
    if policy == 'none':
        return False
    if isinstance(policy, tuple):
        return policy[1] in resolved.get('tags', frozenset())
    return True


class _Claim:
    """The per-guest in-flight claim shared with diagnostics and guest actions."""

    def __init__(self, resolved, vmid, owner='read'):
        self.key, self.resolved, self.keep, self.owner = (resolved['base']['cluster_slot'], vmid), resolved, None, owner

    def __enter__(self):
        prior = pg.acquire(self.resolved, self.key, self.owner)
        if prior:
            raise ValueError('busy')
        return self

    def __exit__(self, *exc):
        pg._release(self.key, self.keep)
        return False


PRIVILEGED_GROUPS = ('sudo', 'wheel', 'admin', 'docker')
GROUP = re.compile(r'[a-z_][a-z0-9_.-]{0,31}\Z')


def parse_probe(out):
    """Account probe output -> {'exists', 'groups', 'privileged', 'key_lines', 'untagged_key'}; None if unreadable."""
    lines = [l.strip() for l in (out or '').splitlines() if l.strip()]
    if lines[:1] == ['NO_USER']:
        return {'exists': False, 'groups': [], 'privileged': [], 'key_lines': 0, 'untagged_key': False}
    groups = keys = None
    for line in lines:
        word, _, rest = line.partition(' ')
        if word == 'GROUPS':
            groups = sorted({x for x in rest.split() if GROUP.fullmatch(x)})
        elif word == 'KEYS':
            parts = rest.split()
            if len(parts) == 2 and all(x.isdigit() for x in parts):
                keys = (int(parts[0]), int(parts[1]))
    if groups is None or keys is None:
        return None
    return {'exists': True, 'groups': groups, 'privileged': [x for x in PRIVILEGED_GROUPS if x in groups],
            'key_lines': keys[0], 'untagged_key': keys[0] > keys[1]}


def observe(cluster_slot, vmid, account=None):
    """Guest identity, address and host key, read with fixed endpoints only. No change.
    With account: also the account's groups and whether the server key is already authorised (read only)."""
    if cluster_slot not in proxmox_ops.SLOTS or type(vmid) is not int or not 100 <= vmid <= 999999999:
        raise ValueError('invalid target')
    resolved = pg._resolve(cluster_slot, vmid, transport='ssh')
    if 'status' in resolved:
        raise ValueError('Guest not available for onboarding (' + str(resolved['status']) + ')')
    if pg.DENY_TAG in resolved.get('tags', frozenset()):
        raise ValueError('Guest carries the Proxmox tag ' + pg.DENY_TAG)
    if not policy_allows(resolved):
        raise ValueError('Guest is outside the central target policy (' + pg.TARGETS_ENV + ')')
    if resolved['guest'].get('host_candidate') is not None:
        raise ValueError('Guest is already a configured host; the configuration file wins')
    if resolved.get('instance') is None:
        raise ValueError('Guest has no SMBIOS UUID in the hypervisor configuration; its instance identity cannot be bound')
    net = proxmox_ops._request(resolved['c'], 'GET', resolved['prefix'] + '/agent/network-get-interfaces')
    if net['status'] != 'ok':
        raise ValueError('Guest agent did not report its network')
    address = _pick_address(pg._project('network', net.get('data')))
    probe = None
    with _Claim(resolved, vmid) as claim:
        code, out = _run_exec(resolved, vmid, ['cat', '/etc/ssh/ssh_host_ed25519_key.pub'], claim=claim)
        if account is not None:
            blob = server_public_key().split()[1]
            pcode, pout = _run_exec(resolved, vmid, ['sh', '-c', proxmox_ops.ONBOARD_PROBE, 'sh', account, blob], claim=claim)
            probe = parse_probe(pout) if pcode == 0 else None
    key = parse_host_key(out) if code == 0 else None
    if key is None:
        raise ValueError('Guest has no readable ssh-ed25519 host key')
    b = resolved['base']
    target = {'slot': cluster_slot, 'vmid': vmid, 'node': b['node'], 'name': b['name'], 'address': address,
              'host_key': key, 'instance': resolved['instance']}
    if account is not None:
        if probe is None:
            raise ValueError('Guest did not report the onboarding account')
        if not probe['exists']:
            raise ValueError('Onboarding account ' + account + ' does not exist in the guest (or has no home directory)')
        if probe['untagged_key']:
            raise ValueError('The MCP key is already authorised for ' + account + ' without an onboarding tag: this guest is '
                             'already reachable, and a revocation could not remove that access. Nothing changed; registering '
                             'existing access is a later step (v0.16).')
        target['account'] = {'groups': probe['groups'], 'privileged': probe['privileged']}
    return resolved, target


def _conflicts(alias, target):
    for r in registered():
        if r['alias'] == alias or r['address'] == target['address'] or (r['slot'], r['vmid']) == (target['slot'], target['vmid']):
            return True
    return False


def review(action_id, plan):
    t = plan['target']
    if plan.get('revoke'):
        title = 'Toegang intrekken · ' + plan['alias']
        scope = ('Alias ' + plan['alias'] + '\nGast qemu ' + str(t['vmid']) + ' · ' + t['name'] + ' (slot ' + t['slot'] + ')\n'
                 'Adres ' + t['address'] + '\nGebruiker ' + plan['user'] + '\nVerwijdert de MCP-sleutelregel via de guest agent '
                 'en de registratie met de vastgepinde hostsleutel.')
        return {'id': action_id, 'host': t['node'], 'action': REVOKE_KIND, 'title': title, 'script': scope,
                'impact': 'De MCP-server verliest SSH-toegang tot deze gast.', 'operation': 'revoke',
                'target': {**t, 'alias': plan['alias'], 'fingerprint': fingerprint(t['host_key'].split()[1])}}
    title = 'Gast onboarden · ' + plan['alias']
    scope = ('Alias ' + plan['alias'] + '\nGast qemu ' + str(t['vmid']) + ' · ' + t['name'] + ' (slot ' + t['slot'] + ', node ' + t['node'] + ')\n'
             'Adres ' + t['address'] + ' (door de gast gemeld)\nHostsleutel ' + fingerprint(t['host_key'].split()[1]) + '\n'
             'Gebruiker ' + plan['user'] + ' · ' + account_text(t) + '\n'
             'Installeert de publieke MCP-sleutel via de guest agent (root in de gast).')
    impact = ('Nieuwe SSH-toegang van de MCP-server tot deze gast als ' + plan['user'] + '; intrekbaar met een eigen kaart. '
              + _server_sudo_sentence()
              + ('De sleutel krijgt wel de rechten van dit account (' + ', '.join(privileged(t)) + '), ook voor een latere '
                 'kaartplichtige ssh_exec. ' if privileged(t) else '')
              + 'Controleer de vingerafdruk op de Proxmox-console als je twijfelt.')
    return {'id': action_id, 'host': t['node'], 'action': KIND, 'title': title, 'script': scope, 'impact': impact,
            'operation': 'onboard', 'target': {**{k: v for k, v in t.items() if k not in ('host_key', 'instance')}, 'alias': plan['alias'],
                                               'fingerprint': fingerprint(t['host_key'].split()[1])}}


def _server_sudo():
    try:
        return core.onboarded_sudo_enabled()
    except ValueError:
        return False


def _server_sudo_sentence():
    if _server_sudo():
        return ('De server kan hier sudo gebruiken met het centrale sudo-wachtwoord, alleen via een eigen kaart of het vaste '
                'read-only profiel; nooit Docker. ')
    return 'De server gebruikt op geregistreerde hosts zelf geen sudo of Docker. '


def privileged(target):
    return list((target.get('account') or {}).get('privileged') or [])


def account_text(target):
    account = target.get('account')
    if account is None:
        return 'accountrechten niet gelezen'
    groups = privileged(target)
    note = ' (sudo-regels buiten groepen niet gecontroleerd)'
    return ('groepen met rechten: ' + ', '.join(groups) if groups else 'geen sudo-, wheel-, admin- of docker-groep') + note


def risk(action):
    if action.get('operation') == 'revoke':
        return 'security / revoke MCP SSH access to one guest'
    groups = privileged(action.get('target') or {})
    if groups:
        return ('security / new MCP SSH access to one guest (account groups: ' + ', '.join(groups) + '; '
                + ('server sudo with the central password, per card)' if _server_sudo() else 'server uses no sudo)'))
    return 'security / new MCP SSH access to one guest (' + ('server sudo with the central password, per card)' if _server_sudo() else 'no sudo)')


def _insert(kind, host, plan):
    action_id = secrets.token_urlsafe(24)
    expires = int(time.time()) + 600
    with core.transaction() as db:
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)', (action_id, host, json.dumps(plan), kind, expires, 'pending', ''))
    return {**review(action_id, plan), 'expires': expires}


def prepare(cluster_slot, vmid, alias):
    if not enabled():
        raise ValueError('Onboarding is disabled; the owner enables it centrally (' + FLAG_ENV + '=qga)')
    _check_alias(alias)
    u = user()
    server_public_key()
    _, target = observe(cluster_slot, vmid, account=u)
    if _conflicts(alias, target):
        raise ValueError('alias, address or guest is already registered')
    with core.transaction() as db:
        open_cards = db.execute("SELECT COUNT(*) FROM actions WHERE host=? AND ((state='pending' AND expires>?) OR state IN ('queued','executing'))",
                                (alias, int(time.time()))).fetchone()[0]
    if open_cards:
        # A card approved for a previous registration of this alias must never reach a new guest.
        raise ValueError('alias still has open approval cards from an earlier registration; wait until they expire')
    return _insert(KIND, target['node'], {'alias': alias, 'user': u, 'target': target})


def prepare_revoke(alias):
    r = registered(alias)
    target = {k: r[k] for k in ('slot', 'vmid', 'node', 'name', 'address', 'host_key')}
    return _insert(REVOKE_KIND, r['node'], {'alias': alias, 'user': r['user'], 'target': target, 'tag': r['tag'], 'revoke': True})


_KH_LOCK = threading.Lock()


def _sync_known_hosts():
    """Rewrite the registry known_hosts from verified rows only (card execution paths only)."""
    with _KH_LOCK:
        entries = [(r['alias'], r['host_key']) for r in registered() if r['state'] == 'verified']
        fd, tmp = tempfile.mkstemp(dir=registry_dir(), prefix='.known_hosts.')
        try:
            with os.fdopen(fd, 'w') as f:
                for alias, key in entries:
                    f.write('onboard-' + alias + ' ' + key + '\n')
            os.replace(tmp, known_hosts())
        except BaseException:
            try: os.unlink(tmp)
            except OSError: pass
            raise


def ssh_argv(entry, command, known=None):
    """Strict host keys against the registry's own known_hosts, keyed by alias (never the config file)."""
    return ['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UserKnownHostsFile=' + str(known or known_hosts()), '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'HostKeyAlias=onboard-' + entry['alias'], '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=8',
            '-i', PRIVATE_KEY, '-l', entry['user'], '--', entry['address'], command]


def _audit(alias, command, code):
    with core.transaction() as db:
        db.execute('CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, elevated INTEGER, command_hash TEXT, state TEXT, exit_code INTEGER)')
        db.execute('INSERT INTO audit VALUES (?,?,?,?,?,?,?)', (secrets.token_urlsafe(18), int(time.time()), 'onboard:' + alias, 0,
                                                                hashlib.sha256(json.dumps(command).encode()).hexdigest(),
                                                                'finished' if code != 124 else 'unknown', code))


def _ssh(entry, command, timeout=20, known=None):
    try:
        p = subprocess.run(ssh_argv(entry, command, known), capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        code, out = p.returncode, p.stdout.decode('utf-8', 'replace')
    except subprocess.TimeoutExpired:
        code, out = 124, ''
    _audit(entry['alias'], command, code)
    return code, out


def _prove(entry, host_key, tag):
    """Nonce proof with a one-entry known_hosts holding only the key on the approved card."""
    fd, path = tempfile.mkstemp(dir=registry_dir(), prefix='.proof.')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write('onboard-' + entry['alias'] + ' ' + host_key + '\n')
        code, out = _ssh(entry, 'grep -c -F -- ' + tag + ' .ssh/authorized_keys', known=path)
    finally:
        os.unlink(path)
    return code == 0 and out.strip() == '1'


def _set_state(alias, state, only_from=None, tag=None):
    """False when the row is gone, no longer in only_from (revoked meanwhile) or belongs to another
    registration (tag): the caller must not report success."""
    with core.transaction() as db:
        if only_from is None and tag is not None:
            return db.execute('UPDATE onboarded_hosts SET state=? WHERE alias=? AND tag=?', (state, alias, tag)).rowcount == 1
        if only_from is None:
            return db.execute('UPDATE onboarded_hosts SET state=? WHERE alias=?', (state, alias)).rowcount == 1
        return db.execute('UPDATE onboarded_hosts SET state=? WHERE alias=? AND state=? AND tag=?',
                          (state, alias, only_from, tag)).rowcount == 1


def _delete(alias, tag=None):
    """Delete a registration; with tag only this installation's own row, never a later re-registration."""
    with core.transaction() as db:
        tables(db)
        if tag is None:
            db.execute('DELETE FROM onboarded_hosts WHERE alias=?', (alias,))
        else:
            db.execute('DELETE FROM onboarded_hosts WHERE alias=? AND tag=?', (alias, tag))


def execute(action_id, plan):
    card = review(action_id, plan)
    details = {'title': card['title'], 'target': card['target']}

    def result(code, message, outcome):
        return {'exit_code': code, 'output': message, 'outcome': outcome, 'verification': details}

    if plan.get('revoke'):
        return _execute_revoke(plan, result)
    core.job_update(action_id, 'preflight', details)
    t = plan['target']
    try:
        if not enabled():
            raise ValueError('disabled')
        _check_alias(plan['alias'])
        if user() != plan['user']:
            raise ValueError('user changed')
        resolved, current = observe(t['slot'], t['vmid'], account=plan['user'] if 'account' in t else None)
        key = server_public_key()
    except ValueError:
        return result(1, 'Gast, beleid of sleutel kon bij uitvoering niet opnieuw worden bevestigd.', 'blocked_preflight')
    if current != t:
        return result(1, 'Gast, adres of hostsleutel is gewijzigd sinds goedkeuring. Niets geïnstalleerd.', 'blocked_scope_changed')
    if _conflicts(plan['alias'], t):
        return result(1, 'Alias, adres of gast is inmiddels geregistreerd.', 'blocked_scope_changed')
    tag = TAG_PREFIX + secrets.token_urlsafe(18)
    # Reserve first (pending): the UNIQUE constraints stop a concurrent second execution before any install,
    # and a pending row keeps an uncertain install revocable.
    import sqlite3
    try:
        with core.transaction() as db:
            tables(db)
            db.execute('INSERT INTO onboarded_hosts VALUES (?,?,?,?,?,?,?,?,?,?,?)', (plan['alias'], t['address'], plan['user'], t['slot'], t['vmid'],
                                                                                    t['node'], t['name'], t['host_key'], tag, int(time.time()), 'pending'))
    except sqlite3.IntegrityError:
        return result(1, 'Alias, adres of gast is inmiddels geregistreerd.', 'blocked_scope_changed')
    entry = {'alias': plan['alias'], 'address': t['address'], 'user': plan['user']}
    core.job_update(action_id, 'installing', details)
    claim = _Claim(resolved, t['vmid'], KIND)
    try:
        claim.__enter__()
    except ValueError:
        _delete(plan['alias'], tag)
        return result(1, 'Er loopt nog een guest-agentopdracht voor deze gast; niets geïnstalleerd.', 'blocked_busy')
    # The claim covers install and verification, so a revoke never mistakes a running install for an abandoned one.
    try:
        return _install_and_verify(action_id, plan, resolved, key, tag, entry, details, result, claim)
    finally:
        claim.__exit__(None, None, None)


def _install_and_verify(action_id, plan, resolved, key, tag, entry, details, result, claim):
    t = plan['target']
    try:
        code, out = _run_exec(resolved, t['vmid'], ['sh', '-c', proxmox_ops.ONBOARD_INSTALL, 'sh', plan['user']], action=True,
                              input_data='restrict ' + key + ' ' + tag + '\n', claim=claim)
    except ValueError as e:
        outcome = {'start_uncertain': 'start_uncertain', 'timeout': 'unconfirmed'}.get(str(e), 'install_unconfirmed')
        _set_state(plan['alias'], 'unverified', only_from='pending', tag=tag)
        return result(124, 'Installatie van de sleutel niet bevestigd (' + outcome + '). Niet opnieuw geprobeerd; de registratie blijft '
                           'onbruikbaar maar intrekbaar met prepare_host_offboarding.', outcome)
    word = (out.strip().splitlines() or [''])[-1]
    if code != 0 or word != 'INSTALLED':
        _delete(plan['alias'], tag)
        return result(1, 'De gast weigerde de installatie (' + {'NO_USER': 'gebruiker ontbreekt of is root', 'UNSAFE': 'onveilige .ssh',
                                                                  'BAD_KEY': 'sleutel'}.get(word, 'onbekend') + ').', 'install_refused')
    core.job_update(action_id, 'verifying', details)
    if _prove(entry, t['host_key'], tag):
        if not _set_state(plan['alias'], 'verified', only_from='pending', tag=tag):
            details['tag_installed'] = True
            return result(1, 'Sleutel geïnstalleerd en bewezen, maar de registratie is intussen ingetrokken. Verwijder de regel met '
                             'het tagvoorvoegsel homelab-mcp-onboard via de Proxmox-console.', 'revoked_during_install')
        pg.bind((t['slot'], t['vmid']), 'onboarded:' + plan['alias'], t['instance'], fingerprint(t['host_key'].split()[1]))
        _sync_known_hosts()
        return result(0, 'Gast geregistreerd als ' + plan['alias'] + '; SSH met vastgepinde hostsleutel bevestigt de identiteit (' + ('sudo alleen via kaart of het read-only profiel' if _server_sudo() else 'de server gebruikt geen sudo') + ').', 'verified')
    _set_state(plan['alias'], 'unverified', only_from='pending', tag=tag)
    details['tag_installed'] = True
    return result(1, 'Sleutel geïnstalleerd, maar identiteit over SSH niet bevestigd. De registratie is onbruikbaar en '
                     'intrekbaar met prepare_host_offboarding; niet opnieuw geprobeerd.', 'identity_unverified')


def _execute_revoke(plan, result):
    t = plan['target']
    removed = 'unconfirmed'
    # Only the registration this card was prepared for (its tag): a stale card never touches a later
    # registration of the same alias; it can still remove its own old key line in the guest.
    row = [r for r in registered() if r['alias'] == plan['alias'] and r['tag'] == plan['tag']]
    if row and effective_state(row[0]) == 'pending':
        return result(1, 'De onboarding van deze gast loopt nog; niets ingetrokken. Probeer het na afloop opnieuw.', 'blocked_busy')
    if row:
        _set_state(plan['alias'], 'revoking', tag=plan['tag'])  # unusable from now on, whatever happens next
        _sync_known_hosts()
    try:
        resolved = pg._resolve(t['slot'], t['vmid'], transport='ssh')
        # Placement is not identity: a migrated guest is still the one to clean up. The tagged line is the only
        # thing removed, so a different machine at this VMID loses nothing.
        if 'status' not in resolved and resolved['base']['name'] == t['name']:
            with _Claim(resolved, t['vmid'], REVOKE_KIND) as claim:
                code, out = _run_exec(resolved, t['vmid'], ['sh', '-c', proxmox_ops.ONBOARD_REVOKE, 'sh', plan['user']], action=True,
                                      input_data=plan['tag'] + '\n', claim=claim)
            word = (out.strip().splitlines() or [''])[-1]
            removed = 'removed' if code == 0 and word in ('REMOVED', 'ABSENT') else 'unconfirmed'
            if removed == 'removed' and not row:
                # Stale card: its registration is gone (revoked or replaced meanwhile). Say what really
                # happened; the current registration and its key line were never touched.
                _sync_known_hosts()
                if word == 'ABSENT':
                    return result(0, 'Verouderde kaart: er was niets meer in te trekken. De huidige registratie is niet aangeraakt.',
                                  'stale_no_op')
                return result(0, 'Verouderde kaart: alleen de oude sleutelregel van deze kaart is verwijderd. De huidige registratie '
                                 'is niet aangeraakt.', 'stale_old_line_removed')
    except ValueError as e:
        if str(e) == 'busy':
            # Another guest-agent command holds the guest: the key removal did not start. The row stays
            # recorded as 'revoking' (local use already removed); a new card finishes it.
            return result(1, 'Er loopt nog een guest-agentopdracht voor deze gast; de sleutelregel is niet verwijderd. De server '
                             'gebruikt de gast niet meer (status revoking); bereid later opnieuw prepare_host_offboarding voor.', 'blocked_busy')
        removed = 'unconfirmed'
    if row:
        pg.unbind((t['slot'], t['vmid']))
    if removed == 'removed':
        _delete(plan['alias'], plan['tag'])
        _sync_known_hosts()
        return result(0, 'Toegang ingetrokken: sleutelregel verwijderd en registratie gewist.', 'revoked')
    # Never drop the record of a key that may still be installed: keep it as 'revoking' (unusable,
    # listed, revocable again with a new card). No automatic retry.
    _sync_known_hosts()
    return result(1, 'De server gebruikt deze gast niet meer (status revoking). Verwijdering van de sleutelregel in de gast is '
                     'niet bevestigd; de registratie blijft bewaard. Bereid opnieuw prepare_host_offboarding voor zodra de gast '
                     'bereikbaar is, of verwijder de regel via de Proxmox-console.', 'revoke_incomplete')


def effective_state(row):
    """A pending row only counts as an install in progress while a guest claim is open; after a restart
    or an expired claim it is an unconfirmed install: unusable and revocable."""
    # A fresh row is reserved before the install claims the guest: count it as in progress for a while.
    if row['state'] == 'pending' and pg._get_claim((row['slot'], row['vmid'])) is None \
            and row['created'] < time.time() - PENDING_GRACE:
        return 'unverified'
    return row['state']


def check(alias):
    """Fixed read-only identity check of one verified onboarded host. Never rewrites known_hosts.
    When SSH to the approved address fails, the current address is re-resolved (see refresh_address)."""
    if not enabled():
        raise ValueError('Onboarding is disabled; the owner enables it centrally (' + FLAG_ENV + '=qga)')
    entry = registered(alias)
    if entry['state'] != 'verified':
        raise ValueError('Onboarded host is not verified (' + entry['state'] + '); revoke it with prepare_host_offboarding')
    code, out = _ssh(entry, 'hostname; uptime')
    moved = None
    if code == 255:
        moved = refresh_address(entry)
        if moved.get('status') == 'updated':
            entry = registered(alias)
            code, out = _ssh(entry, 'hostname; uptime')
    lines = [''.join(c for c in l if c.isprintable())[:200] for l in out.splitlines()[:2]]  # untrusted: no control characters
    result = {'alias': alias, 'address': entry['address'], 'reachable': code == 0, 'exit_code': code,
              'hostname': lines[0] if lines else None, 'uptime': lines[1] if len(lines) > 1 else None, 'trust': 'host_reported_untrusted'}
    if moved is not None:
        result['address_refresh'] = moved
    return result


def refresh_address(entry):
    """Follow an address change of an onboarded guest without a card and without new trust: the guest's
    instance identity must still be verified (B3), its single reported address must sit in the diagnostic
    ranges and be free, and SSH there must prove the pinned host key before the registry is updated."""
    if not enabled():
        return {'status': 'disabled'}
    try:
        resolved = pg._resolve(entry['slot'], entry['vmid'], transport='ssh')
        if 'status' in resolved:
            return {'status': 'unavailable', 'reason': str(resolved['status'])}
        # The same central guest-agent policy as everything else: deny tag, none, tag:<x>.
        if pg.DENY_TAG in resolved.get('tags', frozenset()) or not policy_allows(resolved):
            return {'status': 'policy_refused'}
        identity = pg.verify_identity(resolved)
        if identity['state'] != 'identity_verified' or identity.get('basis') != 'onboarded:' + entry['alias']:
            return {'status': 'identity_not_verified', 'identity': identity['state']}
        net = proxmox_ops._request(resolved['c'], 'GET', resolved['prefix'] + '/agent/network-get-interfaces')
        if net['status'] != 'ok':
            return {'status': 'unavailable', 'reason': 'agent_network'}
        address = _pick_address(pg._project('network', net.get('data')))
    except ValueError as e:
        return {'status': 'unavailable', 'reason': str(e)[:120]}
    if address == entry['address']:
        return {'status': 'unchanged'}
    if any(r['address'] == address for r in registered()):
        return {'status': 'conflict', 'reason': 'address registered for another onboarded host'}
    fd, path = tempfile.mkstemp(dir=registry_dir(), prefix='.proof.')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write('onboard-' + entry['alias'] + ' ' + entry['host_key'] + '\n')
        code, _ = _ssh({**entry, 'address': address}, 'true', known=path)
    finally:
        os.unlink(path)
    if code != 0:
        return {'status': 'not_proven', 'candidate': address}
    with core.transaction() as db:
        tables(db)
        updated = db.execute("UPDATE onboarded_hosts SET address=? WHERE alias=? AND address=? AND state='verified'",
                             (address, entry['alias'], entry['address'])).rowcount
    return {'status': 'updated', 'previous': entry['address'], 'address': address} if updated == 1 else {'status': 'changed_meanwhile'}


def listing():
    hosts = []
    for r in registered():
        state = effective_state(r)
        row = {**{k: r[k] for k in ('alias', 'address', 'user', 'slot', 'vmid', 'node', 'name', 'created')},
               'state': state, 'fingerprint': fingerprint(r['host_key'].split()[1]), 'sudo': 'none', 'server_sudo': core.sudo_secret_source(r['alias']) if _server_sudo() and state == 'verified' else 'none',
               'usable': state == 'verified'}
        if state in ('unverified', 'revoking'):
            row['next'] = 'prepare_host_offboarding'
        hosts.append(row)
    return {'enabled': enabled(), 'hosts': hosts}
