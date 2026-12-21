"""Secret sinks with synthetic values only: the real writer runs locally against temp dirs."""
import hashlib
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import secret_sinks as ss

VALUE = b'synthetic-sink-value-0123'
DIGEST = hashlib.sha256(VALUE).hexdigest().encode()


def write(directory, name, expect, payload, generation=None):
    return subprocess.run(['sh', '-c', ss.WRITE_SCRIPT, 'sh', str(directory), name, expect] + ([generation] if generation else []),
                          input=payload, capture_output=True, timeout=10)


def gen(path):
    st = os.stat(path)
    return '%d:%d:%d' % (st.st_ino, int(st.st_mtime), st.st_size)


@unittest.skipUnless(os.geteuid() == 0, 'writer checks root ownership')
class WriterScriptTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.d = self.root / 'credstore'

    def ok(self, name='svc.token', expect='new', value=VALUE):
        return write(self.d, name, expect, hashlib.sha256(value).hexdigest().encode() + b'\n' + value)

    def test_new_then_replace_verified_root_0600(self):
        r = self.ok()
        self.assertEqual((r.returncode, r.stdout.strip()), (0, b'STORED_VERIFIED'))
        st = (self.d / 'svc.token').stat()
        self.assertEqual((st.st_uid, stat.S_IMODE(st.st_mode)), (0, 0o600))
        self.assertEqual(stat.S_IMODE(self.d.stat().st_mode), 0o700)
        self.assertEqual((self.d / 'svc.token').read_bytes(), VALUE)
        r = self.ok(expect='replace', value=b'second')
        self.assertEqual(r.stdout.strip(), b'STORED_VERIFIED')
        self.assertEqual((self.d / 'svc.token').read_bytes(), b'second')
        self.assertEqual(sorted(p.name for p in self.d.iterdir()), ['svc.token'])  # no temp or .prev left

    def test_expectation_mismatch_blocks(self):
        self.assertEqual(self.ok(expect='replace').stdout.strip(), b'BLOCKED_SCOPE_CHANGED')
        self.ok()
        r = self.ok(expect='new', value=b'other')
        self.assertEqual((r.returncode, r.stdout.strip()), (4, b'BLOCKED_SCOPE_CHANGED'))
        self.assertEqual((self.d / 'svc.token').read_bytes(), VALUE)

    def test_replace_only_the_generation_the_authorisation_saw(self):
        self.ok()
        seen = gen(self.d / 'svc.token')
        self.ok(expect='replace', value=b'changed-by-someone-else')  # the file changed after the link was made
        r = write(self.d, 'svc.token', 'replace', hashlib.sha256(b'late').hexdigest().encode() + b'\nlate', seen)
        self.assertEqual((r.returncode, r.stdout.strip()), (4, b'BLOCKED_SCOPE_CHANGED'))
        self.assertEqual((self.d / 'svc.token').read_bytes(), b'changed-by-someone-else')
        now = gen(self.d / 'svc.token')
        r = write(self.d, 'svc.token', 'replace', hashlib.sha256(b'fresh').hexdigest().encode() + b'\nfresh', now)
        self.assertEqual(r.stdout.strip(), b'STORED_VERIFIED')

    def test_interrupted_temp_files_are_removed_later(self):
        self.ok()
        stale = self.d / '.mcp-sink.AbC123'
        stale.write_bytes(b'left by a killed writer')
        old = __import__('time').time() - 3600
        os.utime(stale, (old, old))
        fresh = self.d / '.mcp-sink.Fresh1'
        fresh.write_bytes(b'a writer that may still run')
        self.ok(expect='replace', value=b'next')
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())  # never touch a temp file a running writer may own

    def test_hash_mismatch_never_replaces(self):
        self.ok()
        r = write(self.d, 'svc.token', 'replace', DIGEST + b'\ntampered')
        self.assertEqual((r.returncode, r.stdout.strip()), (5, b'INPUT_MISMATCH'))
        self.assertEqual((self.d / 'svc.token').read_bytes(), VALUE)
        self.assertEqual(sorted(p.name for p in self.d.iterdir()), ['svc.token'])

    def test_unsafe_targets_refused(self):
        self.d.mkdir(mode=0o700)
        outside = self.root / 'outside'
        outside.write_bytes(b'keep')
        (self.d / 'link').symlink_to(outside)
        self.assertEqual(self.ok('link', 'replace').stdout.strip(), b'REFUSED_TARGET')
        self.assertEqual(outside.read_bytes(), b'keep')
        os.link(outside, self.d / 'hard')
        self.assertEqual(self.ok('hard', 'replace').stdout.strip(), b'REFUSED_TARGET')
        self.assertEqual(outside.read_bytes(), b'keep')
        (self.d / 'adir').mkdir()
        self.assertEqual(self.ok('adir', 'replace').stdout.strip(), b'REFUSED_TARGET')
        os.chmod(self.d, 0o770)
        self.assertEqual(self.ok('fresh').stdout.strip(), b'REFUSED_TARGET')
        os.chmod(self.d, 0o702)
        self.assertEqual(self.ok('fresh').stdout.strip(), b'REFUSED_TARGET')
        os.chmod(self.d, 0o700)
        moved = self.root / 'real'
        self.d.rename(moved)
        self.d.symlink_to(moved)
        self.assertEqual(self.ok('fresh').stdout.strip(), b'REFUSED_TARGET')
        self.assertFalse((moved / 'fresh').exists())

    def test_bad_input_and_names_refused(self):
        for payload in (b'', b'XYZ\nvalue', DIGEST.upper() + b'\n' + VALUE, DIGEST[:-1] + b'\n' + VALUE):
            with self.subTest(payload=payload[:8]):
                self.assertEqual(write(self.d, 'n', 'new', payload).stdout.strip(), b'REFUSED_INPUT')
        for name in ('', '.hidden', 'a/b'):
            self.assertEqual(write(self.d, name, 'new', DIGEST + b'\n' + VALUE).stdout.strip(), b'REFUSED_INPUT')

    def test_probe_reports_existence_only(self):
        probe = lambda n: subprocess.run(['sh', '-c', ss.PROBE_SCRIPT, 'sh', str(self.d), n], capture_output=True).stdout.strip()
        self.assertEqual(probe('svc.token'), b'ABSENT')
        self.ok()
        self.assertEqual(probe('svc.token'), b'PRESENT ' + gen(self.d / 'svc.token').encode())  # metadata, never content
        (self.d / 'l').symlink_to(self.d / 'svc.token')
        self.assertEqual(probe('l'), b'REFUSED_TARGET')


class PasswordSudoWrapperTests(unittest.TestCase):
    """Phase 7: on password-sudo hosts sudo's stdin only ever holds the password line; the secret reaches the root
    writer through a FIFO. The fake sudo behaves like sudo-rs and classic sudo: -k never caches, -S reads one line
    per attempt and retries on further lines after a wrong password (3 tries); everything it reads is recorded."""

    SECRET = b'synthetic-secret-line'

    def run_wrapper(self, password, mode='password'):
        d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        sudo = d / 'sudo'
        sudo.write_text('#!/bin/sh\nm="$MARK"\n'
                        '[ "$1" = -k ] && [ "$2" = -S ] && [ "$3" = -p ] && [ -z "$4" ] && [ "$5" = -- ] || exit 2\n'
                        'shift 5; echo x >> "$m.calls"; call=$(wc -l < "$m.calls")\n'
                        '[ "$MODE" = nopasswd ] && exec "$@"\n'
                        'n=0\n'
                        'while :; do IFS= read -r pw || exit 1; printf "%s\\n" "$pw" >> "$m.seen"; '
                        '[ "$MODE" = second_fails ] && [ "$call" -ge 2 ] && pw=refused; '
                        '[ "$pw" = right ] && exec "$@"; n=$((n+1)); [ $n -ge 3 ] && exit 1; done\n')
        sudo.chmod(0o700)
        out = d / 'written'
        env = {**os.environ, 'PATH': str(d) + os.pathsep + os.environ['PATH'], 'MARK': str(d / 'mark'), 'MODE': mode,
               'TMPDIR': str(d)}
        writer = 'cat > "$1"; echo STORED_VERIFIED'
        p = subprocess.run(['sh', '-c', ss.PASSWORD_SUDO_WRAPPER, writer, str(out)],
                           input=password + b'\n' + self.SECRET + b'\nsecond-secret-line\n', capture_output=True,
                           timeout=10, env=env)
        seen = (d / 'mark.seen').read_bytes() if (d / 'mark.seen').exists() else b''
        self.assertEqual([x.name for x in d.iterdir() if x.name.startswith('tmp.')], [])  # FIFO dir removed
        return p, out, seen

    def assert_sudo_never_saw_secret_data(self, seen):
        self.assertNotIn(self.SECRET, seen)
        self.assertNotIn(b'second-secret-line', seen)

    def test_secret_reaches_only_the_writer(self):
        p, out, seen = self.run_wrapper(b'right')
        self.assertEqual(p.stdout.decode().split()[-1], 'STORED_VERIFIED')
        self.assertEqual(out.read_bytes(), self.SECRET + b'\nsecond-secret-line\n')
        self.assertEqual(seen, b'right\n' * 2)  # check + writer; each sudo read only the password line

    def test_wrong_password_never_reads_the_secret(self):
        p, out, seen = self.run_wrapper(b'wrong')
        self.assertEqual(p.stdout.decode().split()[-1], 'REFUSED_SUDO')
        self.assertFalse(out.exists())
        self.assertEqual(seen, b'wrong\n')  # retries got EOF: no further line to read
        self.assert_sudo_never_saw_secret_data(seen)

    def test_second_authentication_failing_never_reads_the_secret(self):
        # the check passes, the writer's sudo refuses and retries: it still only ever has the password line
        p, out, seen = self.run_wrapper(b'right', mode='second_fails')
        self.assertNotIn('STORED_VERIFIED', p.stdout.decode())
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(out.exists())
        self.assertEqual(seen, b'right\n' * 2)
        self.assert_sudo_never_saw_secret_data(seen)

    def test_nopasswd_sudo_gets_the_exact_secret_and_no_password(self):
        # NOPASSWD: sudo reads nothing; the password line must not end up in front of the writer's data
        p, out, seen = self.run_wrapper(b'right', mode='nopasswd')
        self.assertEqual(p.stdout.decode().split()[-1], 'STORED_VERIFIED')
        self.assertEqual(out.read_bytes(), self.SECRET + b'\nsecond-secret-line\n')
        self.assertEqual(seen, b'')

    def test_no_cached_sudo_credential_is_needed(self):
        # sudo -k records no timestamp (sudo-rs, Ubuntu 26.04 default): the wrapper must not rely on sudo -n
        self.assertNotIn('sudo -n', ss.PASSWORD_SUDO_WRAPPER)
        self.assertNotIn(' -v', ss.PASSWORD_SUDO_WRAPPER)

    def test_refused_sudo_has_its_own_outcome(self):
        self.assertEqual(ss._WORDS['REFUSED_SUDO'], 'refused_sudo')
        self.assertIn('refused_sudo', ss.OUTCOMES)
        self.assertIn('udo', ss.OUTCOME_TEXT['refused_sudo'])


class PolicyTests(unittest.TestCase):
    def test_disabled_by_default_and_only_builtin_kinds(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(ss.enabled_sinks(), ())
            with self.assertRaisesRegex(ValueError, 'disabled'):
                ss.check_sink('host_credstore')
        with patch.dict(os.environ, {ss.SINKS_ENV: 'host_credstore, /etc/shadow, ../x'}):
            self.assertEqual(ss.enabled_sinks(), ('host_credstore',))
            with self.assertRaisesRegex(ValueError, 'Unknown sink'):
                ss.check_sink('/etc/shadow')

    def test_hosts_and_names(self):
        self.assertEqual(ss.check_host('node-b'), 'node-b')
        for host in ('qnap', 'tools-1', 'node-a', 'paas-1', 'hv-1', 'node-b.example.ts.net', 'nope', None):
            with self.subTest(host=host), self.assertRaises(ValueError):
                ss.check_host(host)
        for name in ('', '.x', 'A', 'a/b', 'a..b', 'x' * 65, '-a', 'a b', 'a\nb'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                ss.check_name(name)
        self.assertEqual(ss.check_name('cloudflared.token'), 'cloudflared.token')


class DeliveryTests(unittest.TestCase):
    """deliver/store against core.run patched to run the writer locally (as the target would)."""

    def setUp(self):
        self.enterContext(patch.dict(os.environ, {ss.SINKS_ENV: 'host_credstore'}))
        self.enterContext(patch.object(core, 'DATA', Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.d = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'credstore'
        self.enterContext(patch.dict(ss.TEMPLATES['host_credstore'], {'dir': str(self.d)}))
        self.calls = []
        def run(host, args, *, elevate=False, timeout=30, input_data=None, **kw):
            self.calls.append({'host': host, 'args': list(args), 'elevate': elevate, 'input': input_data})
            p = subprocess.run(args, input=input_data, capture_output=True, timeout=10)
            return {'exit_code': p.returncode, 'output': p.stdout.decode()}
        self.enterContext(patch.object(core, 'run', side_effect=run))

    @unittest.skipUnless(os.geteuid() == 0, 'writer checks root ownership')
    def test_deliver_stdin_only_elevated_and_verified(self):
        self.assertEqual(ss.probe('host_credstore', 'node-b', 'svc.token'), 'absent')
        self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', VALUE, 'new'), 'stored_verified')
        self.assertEqual(ss.probe('host_credstore', 'node-b', 'svc.token'), 'present')
        self.assertEqual((self.d / 'svc.token').read_bytes(), VALUE)
        for c in self.calls:
            self.assertTrue(c['elevate'])
            self.assertNotIn(VALUE.decode(), ' '.join(c['args']))
        self.assertEqual(self.calls[1]['input'], DIGEST + b'\n' + VALUE)
        self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', b'raced', 'new'), 'blocked_scope_changed')
        self.assertEqual((self.d / 'svc.token').read_bytes(), VALUE)

    @unittest.skipUnless(os.geteuid() == 0, 'writer checks root ownership')
    def test_concurrent_writer_and_stale_generation_are_blocked(self):
        self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', VALUE, 'new'), 'stored_verified')
        seen = ss.probe_state('host_credstore', 'node-b', 'svc.token')
        self.assertEqual(seen['generation'], gen(self.d / 'svc.token'))
        self.assertTrue(ss._lease('node-b', str(self.d), 'svc.token'))  # another writer holds the target
        before = len(self.calls)
        self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', b'second', 'replace', seen['generation']), 'blocked_busy')
        self.assertEqual(len(self.calls), before)  # nothing sent
        ss._unlease('node-b', str(self.d), 'svc.token')
        # A lease left by a stopped process (other boot) blocks until it expires, then frees itself.
        with core.transaction() as db:
            ss._leases(db)
            db.execute('INSERT INTO sink_leases VALUES (?,?,?,?,?)', ('node-b', str(self.d), 'svc.token', 'previous', 1))
        self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', b'second', 'replace', seen['generation']), 'stored_verified')
        self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', b'third', 'replace', seen['generation']),
                         'blocked_scope_changed')  # the authorisation saw an older file
        self.assertEqual((self.d / 'svc.token').read_bytes(), b'second')
        for bad in ('1:2', 'x:1:2', '1:2:3; rm -rf /'):
            self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', b'v', 'replace', bad), 'refused_input')
        self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', b'v', 'new', seen['generation']), 'refused_input')

    def test_writing_slot_left_by_a_restart_becomes_outcome_unknown(self):
        with core.transaction() as db:
            ss.tables(db)
            db.execute("INSERT INTO sink_slots (id,sink,host,name,existed,expires,state) VALUES (?,?,?,?,?,?,?)",
                       ('S' * 32, 'host_credstore', 'node-b', 'svc.token', 0, 1000, 'writing'))
        s = ss.lookup('S' * 32)
        self.assertEqual((s['state'], s['outcome']), ('failed', 'outcome_unknown'))

    def test_password_sudo_host_uses_the_wrapper_not_sudo_s_on_the_data(self):
        calls = []
        def record(host, args, *, elevate=False, timeout=30, input_data=None, **kw):
            calls.append((list(args), elevate, input_data))
            return {'exit_code': 0, 'output': 'STORED_VERIFIED\n'}
        with patch.object(core, 'password_sudo_host', return_value=True), patch.object(core, 'sudo_secret_ok', return_value=True), \
                patch.object(core, 'sudo_password', return_value='synthetic-pw'), patch.object(core, 'run', side_effect=record):
            self.assertEqual(ss.deliver('host_credstore', 'node-b', 'svc.token', VALUE, 'new'), 'stored_verified')
        args, elevate, data = calls[0]
        self.assertFalse(elevate)  # sudo happens inside the wrapper, password on its first stdin line only
        self.assertEqual(args[:4], ['sh', '-c', ss.PASSWORD_SUDO_WRAPPER, ss.WRITE_SCRIPT])
        self.assertEqual(data, b'synthetic-pw\n' + DIGEST + b'\n' + VALUE)
        self.assertNotIn('synthetic-pw', ' '.join(args))

    def test_deliver_refuses_bad_value_without_running(self):
        for value, expect in (('text', 'new'), (b'', 'new'), (b'x' * (ss.MAX_VALUE * 4 + 1), 'new'), (b'v', 'maybe')):
            self.assertEqual(ss.deliver('host_credstore', 'node-b', 'n', value, expect), 'refused_input')
        self.assertEqual(self.calls, [])

    def test_uncertain_transport_is_unknown_and_never_retried(self):
        for result in ({'exit_code': 124, 'output': 'SSH timeout'}, {'exit_code': 125, 'output': 'STORED_VERIFIED'},
                       {'exit_code': 1, 'output': 'STORED_VERIFIED'}, {'exit_code': 0, 'output': 'garbage'}):
            with self.subTest(result=result), patch.object(core, 'run', return_value=result) as run:
                self.assertEqual(ss.deliver('host_credstore', 'node-b', 'n', b'v', 'new'), 'outcome_unknown')
                self.assertEqual(run.call_count, 1)
        with patch.object(core, 'run', side_effect=OSError) as run:
            self.assertEqual(ss.deliver('host_credstore', 'node-b', 'n', b'v', 'new'), 'outcome_unknown')
            self.assertEqual(run.call_count, 1)

if __name__ == '__main__':
    unittest.main()
