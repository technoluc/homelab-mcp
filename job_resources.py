"""Conservative resource claims for immutable native file jobs.

Admission is not authorization. The existing reviewed ledger and exact worker
claim remain authoritative. Do not infer independence from free shell text or
host aliases. Create-only writes never replace a file or directory.
"""
import json
import re

_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()-]{0,179}\Z')
_SHA = re.compile(r'[a-f0-9]{64}\Z')


def _path(value):
    if (not isinstance(value, str) or len(value) > 1024 or
            not value.startswith(('/', '~/')) or any(ord(c) < 32 for c in value) or
            '..' in value.split('/')):
        return None
    components = tuple(part for part in value.split('/') if part not in ('', '.', '~'))
    if not components or not _NAME.fullmatch(components[-1]):
        return None
    return components


def file_claim(action, raw):
    """Return (mode, components) or None for an unrecognized/malformed scope."""
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return None
        if action == 'file_upload':
            name = payload.get('name')
            size = payload.get('size')
            digest = payload.get('sha256')
            if (not isinstance(name, str) or not _NAME.fullmatch(name) or
                    type(size) is not int or size < 0 or not isinstance(digest, str) or
                    not _SHA.fullmatch(digest)):
                return None
            path = payload.get('path')
            components = ('homelab-transfers', name) if path is None else _path(path)
            if components and components[-1] == name:
                return 'create', components
        if action == 'file_download':
            components = _path(payload.get('path'))
            if components and payload.get('name') == components[-1]:
                return 'read', components
    except (ValueError, TypeError):
        pass
    return None


def compatible(left, right):
    """Decide only pairs involving a fixed native create-only upload.

    Return None for other operation families, preserving their existing policy.
    Different host names or parent paths cannot prove disjointness: aliases,
    shared storage and symlinks are possible. Conservatively conflict on the
    same leaf or a leaf used as another target's parent component. Distinct
    names cannot overwrite one another because the remote receiver publishes
    with atomic no-replace semantics. Storage exhaustion may still fail a job.
    """
    la, ra = left[1], right[1]
    if 'file_upload' not in (la, ra):
        return None
    if la not in ('file_upload', 'file_download') or ra not in ('file_upload', 'file_download'):
        return None
    lc = file_claim(la, left[2] if len(left) > 2 else None)
    rc = file_claim(ra, right[2] if len(right) > 2 else None)
    if not lc or not rc:
        return False
    lm, lp = lc
    rm, rp = rc
    # Casefold conservatively for case-insensitive NAS/shared filesystems.
    lp = tuple(p.casefold() for p in lp)
    rp = tuple(p.casefold() for p in rp)
    if lp[-1] == rp[-1]:
        return False
    if lm == 'create' and lp[-1] in rp[:-1]:
        return False
    if rm == 'create' and rp[-1] in lp[:-1]:
        return False
    return True


def first_queue_blocker(candidate, active, earlier, independent):
    """Use the worker's exact pair predicate and active/queue order."""
    for reason, rows in (('active_conflict', active), ('earlier_conflict', earlier)):
        for other in rows:
            if not independent(candidate, other):
                return reason, other[0]
    return None


def next_eligible(active, queued, capacity, independent):
    """Select an action, not an execution lane or authorization."""
    if len(active) >= capacity or not queued:
        return None
    if not active:
        return queued[0]
    earlier = []
    for candidate in queued:
        if first_queue_blocker(candidate, active, earlier, independent) is None:
            return candidate
        earlier.append(candidate)
    return None


def admission_observation(token, active, queued, capacity, independent):
    """Explain one snapshot without exposing persisted operation payloads.

    Ready means no observed admission barrier, not a worker lease or promise
    to start. Local execution locks and worker liveness are not observed here.
    Caller must exclude expired queued rows, and preserve queue order.
    """
    base = {'worker_capacity': capacity, 'active_count': len(active),
            'queued_count': len(queued)}
    if any(row[0] == token for row in active):
        return {**base, 'state': 'executing', 'reason': 'executing'}
    for index, candidate in enumerate(queued):
        if candidate[0] != token:
            continue
        result = {**base, 'state': 'queued', 'queue_position': index + 1}
        if len(active) >= capacity:
            return {**result, 'reason': 'worker_capacity'}
        if active:
            blocker = first_queue_blocker(candidate, active, queued[:index], independent)
            if blocker:
                reason, other = blocker
                return {**result, 'reason': reason, 'blocking_action_id': other}
        ready = next_eligible(active, queued, capacity, independent)
        if ready is not None and ready[0] != token:
            return {**result, 'reason': 'earlier_ready', 'blocking_action_id': ready[0]}
        return {**result, 'reason': 'ready_for_claim'}
    return None
