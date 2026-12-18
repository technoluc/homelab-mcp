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

Registered hosts get no sudo and are not merged into the configured host set:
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
               'host_key TEXT NOT NULL, tag TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(slot, vmid))')


def registered(alias=None):
    with core.transaction() as db:
        tables(db)
        rows = db.execute('SELECT alias,address,user,slot,vmid,node,name,host_key,tag,created FROM onboarded_hosts ORDER BY alias').fetchall()
    out = [dict(zip(('alias', 'address', 'user', 'slot', 'vmid', 'node', 'name', 'host_key', 'tag', 'created'), r)) for r in rows]
    if alias is None:
        return out
    match = [r for r in out if r['alias'] == alias]
    if not match:
        raise ValueError('Unknown onboarded host')
    return match[0]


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
        text = open(PUBLIC_KEY).read()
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


def _pick_address(network):
    import diagnostics
    cidrs = [ipaddress.ip_network(c) for c in diagnostics.DEFAULT_CIDRS.split(',') if c]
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
    if len(found) != 1:
        raise ValueError('Guest must report exactly one address inside the configured diagnostic ranges (found '
                         + str(len(found)) + '); nothing is guessed')
    return found.pop()


def _run_exec(resolved, vmid, argv, action=False, input_data=None):
    """Start once (no failover), poll to exit. Returns guest stdout text or raises ValueError."""
    start = proxmox_ops.qga_action if action else proxmox_ops.qga_exec
    kwargs = {'input_data': input_data} if input_data is not None else {}
    started = start(resolved['c'], resolved['base']['node'], vmid, argv, **kwargs)
    if started['status'] == 'unknown':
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
            raise ValueError('timeout')
        time.sleep(delay)
        delay = min(delay * 2, 2) if delay else 0


def observe(cluster_slot, vmid):
    """Guest identity, address and host key, read with fixed endpoints only. No change."""
    if cluster_slot not in proxmox_ops.SLOTS or type(vmid) is not int or not 100 <= vmid <= 999999999:
        raise ValueError('invalid target')
    resolved = pg._resolve(cluster_slot, vmid, transport='ssh')
    if 'status' in resolved:
        raise ValueError('Guest not available for onboarding (' + str(resolved['status']) + ')')
    if pg.DENY_TAG in resolved.get('tags', frozenset()):
        raise ValueError('Guest carries the Proxmox tag ' + pg.DENY_TAG)
    if resolved['guest'].get('host_candidate') is not None:
        raise ValueError('Guest is already a configured host; the configuration file wins')
    net = proxmox_ops._request(resolved['c'], 'GET', resolved['prefix'] + '/agent/network-get-interfaces')
    if net['status'] != 'ok':
        raise ValueError('Guest agent did not report its network')
    address = _pick_address(pg._project('network', net.get('data')))
    code, out = _run_exec(resolved, vmid, ['cat', '/etc/ssh/ssh_host_ed25519_key.pub'])
    key = parse_host_key(out) if code == 0 else None
    if key is None:
        raise ValueError('Guest has no readable ssh-ed25519 host key')
    b = resolved['base']
    return resolved, {'slot': cluster_slot, 'vmid': vmid, 'node': b['node'], 'name': b['name'], 'address': address,
                      'host_key': key}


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
             'Gebruiker ' + plan['user'] + ' (geen sudo)\nInstalleert de publieke MCP-sleutel via de guest agent (root in de gast).')
    impact = ('Nieuwe SSH-toegang van de MCP-server tot deze gast, zonder sudo; intrekbaar met een eigen kaart. '
              'Controleer de vingerafdruk op de Proxmox-console als je twijfelt.')
    return {'id': action_id, 'host': t['node'], 'action': KIND, 'title': title, 'script': scope, 'impact': impact,
            'operation': 'onboard', 'target': {**{k: v for k, v in t.items() if k != 'host_key'}, 'alias': plan['alias'],
                                               'fingerprint': fingerprint(t['host_key'].split()[1])}}


def risk(action):
    if action.get('operation') == 'revoke':
        return 'security / revoke MCP SSH access to one guest'
    return 'security / new MCP SSH access to one guest (no sudo)'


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
    _, target = observe(cluster_slot, vmid)
    if _conflicts(alias, target):
        raise ValueError('alias, address or guest is already registered')
    return _insert(KIND, target['node'], {'alias': alias, 'user': u, 'target': target})


def prepare_revoke(alias):
    r = registered(alias)
    target = {k: r[k] for k in ('slot', 'vmid', 'node', 'name', 'address', 'host_key')}
    return _insert(REVOKE_KIND, r['node'], {'alias': alias, 'user': r['user'], 'target': target, 'tag': r['tag'], 'revoke': True})


def _write_known_hosts(entries):
    path = known_hosts()
    tmp = path.with_suffix('.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        for alias, key in entries:
            f.write('onboard-' + alias + ' ' + key + '\n')
    os.replace(tmp, path)


def _sync_known_hosts():
    _write_known_hosts([(r['alias'], r['host_key']) for r in registered()])


def ssh_argv(entry, command):
    """Strict host keys against the registry's own known_hosts, keyed by alias (never the config file)."""
    return ['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UserKnownHostsFile=' + str(known_hosts()), '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'HostKeyAlias=onboard-' + entry['alias'], '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=8',
            '-i', PRIVATE_KEY, '-l', entry['user'], '--', entry['address'], command]


def _audit(alias, command, code):
    with core.transaction() as db:
        db.execute('CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, elevated INTEGER, command_hash TEXT, state TEXT, exit_code INTEGER)')
        db.execute('INSERT INTO audit VALUES (?,?,?,?,?,?,?)', (secrets.token_urlsafe(18), int(time.time()), 'onboard:' + alias, 0,
                                                                hashlib.sha256(json.dumps(command).encode()).hexdigest(),
                                                                'finished' if code != 124 else 'unknown', code))


def _ssh(entry, command, timeout=20):
    try:
        p = subprocess.run(ssh_argv(entry, command), capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        code, out = p.returncode, p.stdout.decode('utf-8', 'replace')
    except subprocess.TimeoutExpired:
        code, out = 124, ''
    _audit(entry['alias'], command, code)
    return code, out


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
        resolved, current = observe(t['slot'], t['vmid'])
        key = server_public_key()
    except ValueError:
        return result(1, 'Gast, beleid of sleutel kon bij uitvoering niet opnieuw worden bevestigd.', 'blocked_preflight')
    if current != t:
        return result(1, 'Gast, adres of hostsleutel is gewijzigd sinds goedkeuring. Niets geïnstalleerd.', 'blocked_scope_changed')
    if _conflicts(plan['alias'], t):
        return result(1, 'Alias, adres of gast is inmiddels geregistreerd.', 'blocked_scope_changed')
    tag = TAG_PREFIX + secrets.token_urlsafe(18)
    core.job_update(action_id, 'installing', details)
    try:
        code, out = _run_exec(resolved, t['vmid'], ['sh', '-c', proxmox_ops.ONBOARD_INSTALL, 'sh', plan['user']], action=True,
                              input_data=key + ' ' + tag + '\n')
    except ValueError as e:
        outcome = 'start_uncertain' if str(e) == 'start_uncertain' else 'unconfirmed' if str(e) == 'timeout' else 'install_failed'
        return result(124 if outcome != 'install_failed' else 1,
                      'Installatie van de sleutel niet bevestigd (' + outcome + '). Niet opnieuw geprobeerd; trek zo nodig in via de Proxmox-console.', outcome)
    word = (out.strip().splitlines() or [''])[-1]
    if code != 0 or word != 'INSTALLED':
        return result(1, 'De gast weigerde de installatie (' + {'NO_USER': 'gebruiker ontbreekt', 'UNSAFE': 'onveilige .ssh',
                                                                  'BAD_KEY': 'sleutel'}.get(word, 'onbekend') + ').', 'install_refused')
    entry = {'alias': plan['alias'], 'address': t['address'], 'user': plan['user']}
    with core.transaction() as db:
        tables(db)
        db.execute('INSERT INTO onboarded_hosts VALUES (?,?,?,?,?,?,?,?,?,?)', (plan['alias'], t['address'], plan['user'], t['slot'], t['vmid'],
                                                                              t['node'], t['name'], t['host_key'], tag, int(time.time())))
    _sync_known_hosts()
    core.job_update(action_id, 'verifying', details)
    code, out = _ssh(entry, 'grep -c -F -- ' + tag + ' .ssh/authorized_keys')
    if code == 0 and out.strip() == '1':
        return result(0, 'Gast geregistreerd als ' + plan['alias'] + '; SSH met vastgepinde hostsleutel bevestigt de identiteit (geen sudo).', 'verified')
    # Not proven: keep no usable registration; the installed key line stays tagged for revocation.
    with core.transaction() as db:
        db.execute('DELETE FROM onboarded_hosts WHERE alias=?', (plan['alias'],))
    _sync_known_hosts()
    details['tag_installed'] = True
    return result(1, 'Sleutel geïnstalleerd, maar identiteit over SSH niet bevestigd. Registratie niet bewaard; verwijder de regel '
                     'met tag ' + tag.split(':')[0] + ' handmatig of onboard opnieuw na controle.', 'identity_unverified')


def _execute_revoke(plan, result):
    t = plan['target']
    removed = 'unconfirmed'
    try:
        resolved = pg._resolve(t['slot'], t['vmid'], transport='ssh')
        if 'status' not in resolved and (resolved['base']['node'], resolved['base']['name']) == (t['node'], t['name']):
            code, out = _run_exec(resolved, t['vmid'], ['sh', '-c', proxmox_ops.ONBOARD_REVOKE, 'sh', plan['user']], action=True,
                                  input_data=plan['tag'] + '\n')
            word = (out.strip().splitlines() or [''])[-1]
            removed = 'removed' if code == 0 and word in ('REMOVED', 'ABSENT') else 'unconfirmed'
    except ValueError:
        removed = 'unconfirmed'
    with core.transaction() as db:
        tables(db)
        db.execute('DELETE FROM onboarded_hosts WHERE alias=?', (plan['alias'],))
    _sync_known_hosts()
    if removed == 'removed':
        return result(0, 'Toegang ingetrokken: sleutelregel verwijderd en registratie gewist.', 'revoked')
    return result(1, 'Registratie gewist (de server gebruikt deze gast niet meer). Verwijdering van de sleutelregel in de gast is '
                     'niet bevestigd; controleer via de Proxmox-console.', 'revoked_local_only')


def check(alias):
    """Fixed read-only identity check of one onboarded host."""
    entry = registered(alias)
    _sync_known_hosts()
    code, out = _ssh(entry, 'hostname; uptime')
    lines = [l[:200] for l in out.splitlines()[:2]]
    return {'alias': alias, 'reachable': code == 0, 'exit_code': code, 'hostname': lines[0] if lines else None,
            'uptime': lines[1] if len(lines) > 1 else None, 'trust': 'host_reported_untrusted'}


def listing():
    return {'enabled': enabled(), 'hosts': [{**{k: r[k] for k in ('alias', 'address', 'user', 'slot', 'vmid', 'node', 'name', 'created')},
                                             'fingerprint': fingerprint(r['host_key'].split()[1]), 'sudo': 'none'} for r in registered()]}
