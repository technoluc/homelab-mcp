"""Networkless proof of resumable parts; deliberately not imported by runtime.

One caller-created private fixture directory per immutable transfer. The caller
must supply trusted manifest identity and existing transport part size. This is
not a provider, authorization mechanism, production quota or receipt adapter.
"""
import hashlib
import os
import re
import sqlite3
import stat
import secrets
import tempfile
from contextlib import contextmanager
from pathlib import Path


class Transfer:
    def __init__(self, directory, *, size, sha256, part_bytes, target):
        self.root = Path(directory).resolve(strict=True)
        info = self.root.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
            raise ValueError('Expected private fixture directory')
        if (type(size) is not int or not 0 <= size <= 2**53-1
                or type(part_bytes) is not int or not 0 < part_bytes <= 2**53-1
                or not isinstance(sha256, str) or not re.fullmatch(r'[a-f0-9]{64}', sha256)
                or not isinstance(target, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', target)
                or target.startswith('parts.sqlite3')):
            raise ValueError('Invalid transfer manifest')
        self.size, self.sha256, self.part_bytes, self.target = size, sha256, part_bytes, target
        self.count = (size + part_bytes - 1) // part_bytes
        self.db = self.root / 'parts.sqlite3'
        fd = os.open(self.db, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError('Invalid fixture database')
        finally:
            os.close(fd)
        with self.transaction() as db:
            db.execute('CREATE TABLE IF NOT EXISTS manifest (id INTEGER PRIMARY KEY CHECK(id=1), size INTEGER, sha TEXT, part_bytes INTEGER, target TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS parts (offset INTEGER PRIMARY KEY, sha TEXT NOT NULL, data BLOB NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS receipt (id INTEGER PRIMARY KEY CHECK(id=1), receipt_id TEXT NOT NULL, size INTEGER NOT NULL, sha TEXT NOT NULL, part_bytes INTEGER NOT NULL, target TEXT NOT NULL, dev TEXT NOT NULL, inode TEXT NOT NULL)')
            expected = (size, sha256, part_bytes, target)
            db.execute('INSERT OR IGNORE INTO manifest VALUES (1,?,?,?,?)', expected)
            if db.execute('SELECT size,sha,part_bytes,target FROM manifest WHERE id=1').fetchone() != expected:
                raise ValueError('Transfer manifest changed')

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.db, timeout=30)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def length(self, offset):
        if type(offset) is not int or not 0 <= offset < self.size or offset % self.part_bytes:
            raise ValueError('Invalid part offset')
        return min(self.part_bytes, self.size - offset)

    def check(self, offset, raw, sha):
        if (not isinstance(raw, bytes) or len(raw) != self.length(offset)
                or hashlib.sha256(raw).hexdigest() != sha):
            raise ValueError('Part integrity mismatch')

    def put(self, offset, raw, sha):
        """Commit one part; duplicate exact bytes do not add another part."""
        self.check(offset, raw, sha)
        with self.transaction() as db:
            previous = db.execute('SELECT sha,data FROM parts WHERE offset=?', (offset,)).fetchone()
            if previous is not None:
                if previous != (sha, raw):
                    raise ValueError('Conflicting duplicate part')
                return False
            db.execute('INSERT INTO parts VALUES (?,?,?)', (offset, sha, raw))
            return True

    def status(self):
        """Revalidate persisted parts, returning exact unique byte coverage."""
        with self.transaction() as db:
            missing = []
            expected = 0
            received = 0
            for offset, sha, raw in db.execute('SELECT offset,sha,data FROM parts ORDER BY offset'):
                self.check(offset, raw, sha)
                missing.extend(range(expected, offset, self.part_bytes))
                expected = offset + self.part_bytes
                received += len(raw)
            missing.extend(range(expected, self.size, self.part_bytes))
            return {'received_bytes': received, 'missing_offsets': missing, 'parts_complete': not missing}

    def publish(self):
        """Reassemble once, verify final SHA, atomically create (never replace)."""
        with self.transaction() as db:
            if db.execute('SELECT 1 FROM receipt WHERE id=1').fetchone():
                raise FileExistsError('Transfer already has a publication receipt; confirm instead')
            fd, name = tempfile.mkstemp(prefix='.assemble-', dir=self.root)
            temp = Path(name)
            try:
                digest = hashlib.sha256()
                offset = 0
                with os.fdopen(fd, 'wb') as out:
                    for pos, sha, raw in db.execute('SELECT offset,sha,data FROM parts ORDER BY offset'):
                        if pos != offset:
                            raise ValueError('Transfer incomplete')
                        self.check(pos, raw, sha)
                        if out.write(raw) != len(raw):
                            raise OSError('Incomplete assembly write')
                        digest.update(raw)
                        offset += len(raw)
                    if offset != self.size or digest.hexdigest() != self.sha256:
                        raise ValueError('Final size or SHA256 mismatch')
                    out.flush()
                    os.fsync(out.fileno())
                os.link(temp, self.root / self.target, follow_symlinks=False)
                directory_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                info = temp.stat()
                db.execute('INSERT INTO receipt VALUES (1,?,?,?,?,?,?,?)',
                           (secrets.token_hex(16), offset, digest.hexdigest(), self.part_bytes,
                            self.target, str(info.st_dev), str(info.st_ino)))
                return {'size': offset, 'sha256': digest.hexdigest()}
            finally:
                temp.unlink(missing_ok=True)

    def confirm(self):
        """Read existing publication evidence, never publish or adopt a target.

        Verified means the recorded local publication and current file identity
        and bytes agree. It is not proof of provider or client receipt.
        """
        unknown = {'status': 'unknown', 'receipt': None}
        try:
            with self.transaction() as db:
                expected = (self.size, self.sha256, self.part_bytes, self.target)
                if db.execute('SELECT size,sha,part_bytes,target FROM manifest WHERE id=1').fetchone() != expected:
                    return unknown
                saved = db.execute('SELECT receipt_id,size,sha,part_bytes,target,dev,inode FROM receipt WHERE id=1').fetchone()
                if not saved or saved[1:5] != expected or not re.fullmatch(r'[a-f0-9]{32}', saved[0]):
                    return unknown
                path = self.root / self.target
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as stream:
                    before = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(before.st_mode) or before.st_size != self.size
                            or (str(before.st_dev), str(before.st_ino)) != saved[5:]):
                        return unknown
                    digest = hashlib.sha256()
                    remaining = self.size
                    while remaining:
                        chunk = stream.read(min(remaining, 1024 * 1024))
                        if not chunk:
                            return unknown
                        digest.update(chunk)
                        remaining -= len(chunk)
                    if stream.read(1) or digest.hexdigest() != self.sha256:
                        return unknown
                    def identity(info):
                        return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                                info.st_mtime_ns, info.st_ctime_ns)
                    if identity(before) != identity(os.fstat(stream.fileno())) or identity(before) != identity(path.lstat()):
                        return unknown
                return {'status': 'verified_local_publication', 'receipt': {
                    'id': saved[0], 'target': self.target, 'size': self.size, 'sha256': self.sha256}}
        except (OSError, sqlite3.Error, TypeError, ValueError):
            return unknown
