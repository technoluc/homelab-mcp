"""Private native attachment staging with bounded memory and short admission locks."""
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import time
from contextlib import contextmanager

CHUNK = 1024 * 1024
TOKEN = re.compile(r'[A-Za-z0-9_-]{32}\Z')
DEFAULTS = {'max_bytes': 0, 'max_staged_bytes': 0, 'min_free_bytes': 64 * CHUNK,
            'ingress_timeout': 3600, 'execution_timeout': 3600}


def validate_policy(value):
    if not isinstance(value, dict) or set(value) != set(DEFAULTS):
        raise ValueError('Invalid native upload policy')
    if any(type(n) is not int or n < 0 for n in value.values()):
        raise ValueError('Invalid native upload policy values')
    if not value['ingress_timeout'] or not value['execution_timeout']:
        raise ValueError('Upload timeouts must be positive')
    return dict(value)


def policy():
    return validate_policy({k: int(os.getenv('HOMELAB_NATIVE_UPLOAD_' + k.upper(), str(v)))
                            for k, v in DEFAULTS.items()})


@contextmanager
def workflow_ingress(root, workflow_id, step_key):
    """Deduplicate source acquisition per immutable workflow step, not globally."""
    identity = hashlib.sha256(json.dumps([workflow_id, step_key], ensure_ascii=True).encode()).hexdigest()
    # Never unlink lock files while another caller may hold or wait on the inode.
    fd = os.open(root / ('.workflow-' + identity + '.lock'),
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'rb+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _check_space(root, extra, scope):
    # The lock covers actual writes, not remote network waits. Disk headroom is
    # best effort: unrelated processes can still consume disk space.
    if shutil.disk_usage(root).free - extra < scope['min_free_bytes']:
        raise ValueError('Native upload staging disk reserve would be exceeded')
    cap = scope['max_staged_bytes']
    if cap:
        total = 0
        for path in root.iterdir():
            if TOKEN.fullmatch(path.name):
                try:
                    info = path.lstat()
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    total += info.st_size
        if total + extra > cap:
            raise ValueError('Configured native upload staging budget exceeded')


@contextmanager
def stage(root, token, response, scope):
    """Yield verified evidence while holding the private file lock until ledger commit.

    Never remove a file we did not create. No signed URL is persisted here.
    """
    scope = validate_policy(scope)
    if not TOKEN.fullmatch(token):
        raise ValueError('Invalid staging identity')
    raw_length = response.getheader('Content-Length')
    if raw_length is not None and not re.fullmatch(r'[0-9]+', raw_length):
        raise ValueError('Invalid attachment length')
    length = int(raw_length) if raw_length is not None else None
    cap = scope['max_bytes']
    if cap and length is not None and length > cap:
        raise ValueError('Configured native upload size exceeded')
    path = root / token
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    info = os.fstat(fd)
    success = False
    try:
        with os.fdopen(fd, 'wb', buffering=0) as out, (root / '.ingress.lock').open('a') as lock:
            fcntl.flock(out, fcntl.LOCK_EX)
            digest = hashlib.sha256()
            count = 0
            deadline = time.monotonic() + scope['ingress_timeout']
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError('Native attachment staging timed out')
                chunk = response.read(CHUNK)
                if time.monotonic() >= deadline:
                    raise TimeoutError('Native attachment staging timed out')
                if not chunk:
                    break
                count += len(chunk)
                if (cap and count > cap) or (length is not None and count > length):
                    raise ValueError('Attachment size exceeds declared or configured size')
                fcntl.flock(lock, fcntl.LOCK_EX)
                try:
                    _check_space(root, len(chunk), scope)
                    if out.write(chunk) != len(chunk):
                        raise OSError('Incomplete staging write')
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)
                digest.update(chunk)
            if length is not None and count != length:
                raise ValueError('Incomplete attachment')
            os.fsync(out.fileno())
            yield {'size': count, 'sha256': digest.hexdigest()}
            success = True
    finally:
        if not success:
            try:
                current = path.lstat()
                if (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino):
                    path.unlink()
            except FileNotFoundError:
                pass


def prune(root, state_for, now):
    """Remove old terminal/orphan staging only; never unlink an active writer."""
    for path in root.iterdir():
        if not TOKEN.fullmatch(path.name):
            continue
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            continue
        with os.fdopen(fd, 'rb') as f:
            if now - info.st_mtime <= 1200:
                continue
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            if state_for(path.name) in ('pending', 'queued', 'executing'):
                continue
            try:
                current = path.lstat()
                if (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino):
                    path.unlink()
            except FileNotFoundError:
                pass
