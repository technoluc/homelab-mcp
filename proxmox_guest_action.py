"""Card-bound systemd service actions inside a QEMU guest through the guest agent.

Separate from the read-only diagnostic profiles: actions are enabled centrally
with HOMELAB_QGA_ACTIONS (default: none) and reach only guests the central
target policy allows (HOMELAB_QGA_TARGETS, Proxmox tag mcp-qga-deny always
excludes). No per-guest or per-service configuration. Every action needs one
human approval card; the guest is re-resolved at execution, the command runs
without node failover, one command per guest at a time, and a timeout or an
uncertain start is reported as unconfirmed and never retried.
"""
import json
import os
import secrets
import time

import core
import proxmox_ops
import proxmox_guest as pg

KIND = 'qga_service_action'
ACTIONS_ENV = 'HOMELAB_QGA_ACTIONS'
OPERATIONS = {
    'restart': ('Dienst herstarten', 'De dienst in de gast herstart; verbindingen ermee worden kort onderbroken.'),
}
# The agent itself must stay reachable to report the outcome (qemu-ga*/qemu-guest-agent* refused;
# a custom Alias= of the agent unit is not detected: residual risk, documented).
PROTECTED_UNITS = frozenset({'qemu-guest-agent.service'})
ACTION_DEADLINE = 60
VERIFY_DEADLINE = 15


def enabled_actions():
    raw = [x.strip() for x in os.getenv(ACTIONS_ENV, '').split(',') if x.strip()]
    # Same rule as profiles: any unknown entry disables everything.
    return frozenset(raw) if raw and all(x in OPERATIONS for x in raw) else frozenset()


def _check(cluster_slot, vmid, unit, operation):
    if operation not in OPERATIONS:
        raise ValueError('unknown operation')
    if cluster_slot not in proxmox_ops.SLOTS or type(vmid) is not int or not 100 <= vmid <= 999999999:
        raise ValueError('invalid target')
    pg._unit(unit)
    if not unit.endswith('.service') or unit in PROTECTED_UNITS or unit.startswith('qemu-g'):
        raise ValueError('only .service units other than the guest agent itself can be restarted')
    if operation not in enabled_actions():
        raise ValueError('Guest service actions are disabled; the owner enables them centrally (' + ACTIONS_ENV + ')')


def argv(operation, unit):
    return {'restart': ['systemctl', 'restart', unit]}[operation]


def _resolve_allowed(cluster_slot, vmid):
    resolved = pg._resolve(cluster_slot, vmid, transport='ssh')
    if 'status' in resolved:
        raise ValueError('Guest not available for actions (' + str(resolved['status']) + ')')
    if not pg.target_allowed(resolved):
        raise ValueError('Guest is outside the central target policy (' + pg.TARGETS_ENV + ')')
    return resolved


def review(action_id, plan):
    label, impact = OPERATIONS[plan['operation']]
    t = plan['target']
    title = label + ' · ' + plan['unit'] + ' op ' + t['name']
    scope = ('Cluster slot ' + t['slot'] + '\nNode ' + t['node'] + '\nGast qemu ' + str(t['vmid']) + ' · ' + t['name'] +
             '\nDienst ' + plan['unit'] + '\nOpdracht systemctl ' + plan['operation'] + ' (root in de gast, via de guest agent)')
    return {'id': action_id, 'host': t['node'], 'action': KIND, 'title': title, 'script': scope, 'impact': impact,
            'operation': plan['operation'], 'target': {**t, 'unit': plan['unit']}}


def risk(action):
    return 'onderbreking / dienst in Proxmox-gast herstarten'


def prepare(cluster_slot, vmid, unit, operation='restart'):
    _check(cluster_slot, vmid, unit, operation)
    resolved = _resolve_allowed(cluster_slot, vmid)
    b = resolved['base']
    target = {'slot': cluster_slot, 'vmid': vmid, 'node': b['node'], 'name': b['name']}
    plan = {'target': target, 'unit': unit, 'operation': operation, 'instance': resolved.get('instance')}
    action_id = secrets.token_urlsafe(24)
    expires = int(time.time()) + 600
    with core.transaction() as db:
        db.execute('INSERT INTO actions VALUES (?,?,?,?,?,?,?)', (action_id, b['node'], json.dumps(plan), KIND, expires, 'pending', ''))
    return {**review(action_id, plan), 'expires': expires}


def _exec(c, resolved, vmid, command, deadline, action=False):
    """Start once (no failover) and poll until exit or deadline.
    Returns ('ok', data) | ('timeout', pid) | ('start_uncertain', None) | ('failed', reason)."""
    start = proxmox_ops.qga_action if action else proxmox_ops.qga_exec
    try:
        started = start(c, resolved['base']['node'], vmid, command)
    except ValueError:
        return 'failed', 'unsupported_target'
    if started['status'] == 'unknown' and started.get('reason') == 'start_outcome_unknown':
        return 'start_uncertain', None
    data = started.get('data') if started['status'] == 'ok' and isinstance(started.get('data'), dict) else {}
    pid = data.get('pid')
    if type(pid) is not int or pid < 0:
        return 'failed', 'agent_not_responding'
    delay = pg.POLL_SECONDS
    while True:
        left = deadline - time.monotonic()
        r = proxmox_ops._pvesh(c, pg._status_args(resolved, pid), timeout=max(1, min(pg.POLL_TIMEOUT, int(left) + 1)))
        d = r.get('data') if r['status'] == 'ok' and isinstance(r.get('data'), dict) else None
        if d is not None and d.get('exited') in (1, True):
            return 'ok', d
        if time.monotonic() >= deadline:
            return 'timeout', pid
        time.sleep(delay)
        delay = min(delay * 2, 2) if delay else 0


def execute(action_id, plan):
    card = review(action_id, plan)
    t, unit, operation = plan['target'], plan['unit'], plan['operation']
    details = {'title': card['title'], 'target': card['target']}

    def result(code, message, outcome):
        return {'exit_code': code, 'output': message, 'outcome': outcome, 'verification': details}

    core.job_update(action_id, 'preflight', details)
    try:
        _check(t['slot'], t['vmid'], unit, operation)
        resolved = _resolve_allowed(t['slot'], t['vmid'])
    except ValueError:
        return result(1, 'Gast, beleid of dienst kon bij uitvoering niet opnieuw worden bevestigd.', 'blocked_preflight')
    b = resolved['base']
    # Identity, not placement: a migration keeps the instance; a clone, restore, rollback or reused VMID does not.
    if b['name'] != t['name'] or not plan.get('instance') or resolved.get('instance') != plan['instance']:
        return result(1, 'De gast is vervangen, teruggezet of hernoemd sinds goedkeuring (andere instance-identiteit).', 'blocked_scope_changed')
    key = (t['slot'], t['vmid'])
    prior = pg.acquire(resolved, key, owner=KIND)
    if prior:
        return result(1, 'Er loopt nog een guest-agentopdracht voor deze gast; niets gestart.', 'blocked_busy')
    keep = None
    try:
        core.job_update(action_id, 'starting', details)
        state, info = _exec(resolved['c'], resolved, t['vmid'], argv(operation, unit), time.monotonic() + ACTION_DEADLINE, action=True)
        if state == 'start_uncertain':
            keep = {'state': 'start_uncertain', 'pid': None}
            return result(124, 'De verbinding viel weg tijdens het starten; onbekend of de herstart is uitgevoerd. Niet opnieuw geprobeerd.', 'start_uncertain')
        if state == 'timeout':
            keep = {'state': 'timeout', 'pid': info}
            return result(124, 'Geen resultaat binnen de wachttijd; de herstart kan nog lopen. Niet opnieuw geprobeerd.', 'unconfirmed')
        if state != 'ok':
            return result(1, 'De guest agent bevestigde de start niet; niets bevestigd.', info)
        code = info.get('exitcode') if type(info.get('exitcode')) is int else -1
        details['exit_code'] = code
        if code != 0:
            return result(1, 'systemctl meldde een fout (exitcode ' + str(code) + '). Niet opnieuw geprobeerd.', 'command_failed')
        core.job_update(action_id, 'verifying', details)
        state, info = _exec(resolved['c'], resolved, t['vmid'], ['systemctl', 'is-active', unit], time.monotonic() + VERIFY_DEADLINE)
        if state == 'timeout':
            keep = {'state': 'timeout', 'pid': info}
        active = state == 'ok' and isinstance(info.get('out-data'), str) and info['out-data'].strip() == 'active'
        details['active_after'] = active if state == 'ok' else None
        if active:
            return result(0, 'Herstart uitgevoerd; de gast meldt de dienst als active (door de gast gerapporteerd).', 'verified')
        return result(1, 'Herstart uitgevoerd, maar de dienst is daarna niet als active bevestigd.', 'executed_state_unverified')
    finally:
        pg._release(key, keep)
