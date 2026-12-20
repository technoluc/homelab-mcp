"""A3 (v0.14 candidate): one-card guest onboarding with synthetic pvesh, a real install script
run against a temporary home, and an emulated SSH that enforces the pinned host key."""
import base64
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import onboarding as ob
import proxmox_guest as g
import proxmox_ops as p
from test_proxmox_guest_check import BOOT, SS_SESSION, Guest, SSH_CFG

VMID = 150


def ed25519(seed):
    blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes([seed]) * 32
    return 'ssh-ed25519 ' + base64.b64encode(blob).decode()


HOST_KEY = ed25519(7)
SERVER_KEY = ed25519(9)


class OnboardGuest(Guest):
    """Synthetic guest: network, host key read, and the onboarding scripts run for real."""

    def __init__(self, home, bindir, addresses=('192.168.40.77',), host_key=HOST_KEY, groups='homelab-mcp', **kw):
        super().__init__(guest={'vmid': VMID, 'name': 'fresh-vm', **kw.pop('guest', {})}, **kw)
        self.home, self.bindir, self.addresses, self.host_key = home, bindir, list(addresses), host_key
        self.groups = groups
        self.pending = None

    def run(self, host, args, timeout=30):
        route = args[2]
        if route.endswith('/agent/network-get-interfaces'):
            self.runs.append(args)
            return self.ok({'result': [{'name': 'lo', 'ip-addresses': [{'ip-address': '127.0.0.1', 'ip-address-type': 'ipv4'}]},
                                       {'name': 'eth0', 'ip-addresses': [{'ip-address': a, 'ip-address-type': 'ipv4', 'prefix': 24}
                                                                         for a in self.addresses]}]})
        if args[1] == 'create' and route.endswith('/agent/exec'):
            self.runs.append(args)
            data = args[-3] if args[-4] == '--input-data' else None
            cmd = args[3:-4 if data is not None else -2][1::2]
            if cmd == ['cat', '/etc/ssh/ssh_host_ed25519_key.pub']:
                self.pending = (0, self.host_key + ' root@fresh-vm\n')
            elif cmd == g.CONN_ARGV:
                self.pending = (0, SS_SESSION)
            elif cmd == g.PROC_ARGV:
                self.pending = (1, '')
            elif cmd == g.HOST_KEY_ARGV:
                self.pending = (0, self.host_key + ' root@fresh-vm\n' + self.boot + '\n')
            else:
                env = {'PATH': str(self.bindir) + ':/usr/bin:/bin', 'FAKE_HOME': str(self.home), 'FAKE_GROUPS': self.groups}
                r = subprocess.run(cmd, input=(data or '').encode(), capture_output=True, env=env, timeout=10)
                self.pending = (r.returncode, r.stdout.decode())
            return self.ok({'pid': 77})
        if route.endswith('/agent/exec-status'):
            self.runs.append(args)
            code, out = self.pending
            return self.ok({'exited': 1, 'exitcode': code, 'out-data': out})
        return super().run(host, args, timeout)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(core, 'DATA', tmp / 'ledger'))
        self.enterContext(patch.object(g, 'SESSION_SETTLE', 0))
        self.home = tmp / 'home'
        self.home.mkdir()
        self.bindir = tmp / 'bin'
        self.bindir.mkdir()
        # Fake getent/chown inside the synthetic guest: the user exists, ownership is a no-op.
        # toor is a uid-0 alias; runuser drops "-u USER --" (the synthetic guest has one user).
        (self.bindir / 'getent').write_text('#!/bin/sh\n[ "$2" = toor ] && uid=0 || uid=1000\necho "$2:x:$uid:1000::$FAKE_HOME:/bin/sh"\n')
        (self.bindir / 'runuser').write_text('#!/bin/sh\n[ "$1" = -u ] && [ "$3" = -- ] || exit 99\nshift 3\nexec "$@"\n')
        (self.bindir / 'id').write_text('#!/bin/sh\n[ "$1" = -nG ] || exit 99\necho "$FAKE_GROUPS"\n')
        for f in ('getent', 'runuser', 'id'):
            os.chmod(self.bindir / f, 0o755)
        pub = tmp / 'id_ed25519.pub'
        pub.write_text(SERVER_KEY + ' homelab-mcp\n')
        self.enterContext(patch.object(ob, 'PUBLIC_KEY', str(pub)))
        self.enterContext(patch.object(g, 'POLL_SECONDS', 0))
        g._clear_claims()
        self.env = {**SSH_CFG, 'HOMELAB_ONBOARDING': 'qga'}
        self.ssh_calls = []
        self.unreachable = set()
        self.ssh_host_key = HOST_KEY
        real_run = subprocess.run

        def fake_ssh(argv, **kw):
            if argv[0] != 'ssh':
                return real_run(argv, **kw)
            self.ssh_calls.append(argv)
            opts = {argv[i + 1].split('=')[0]: argv[i + 1].split('=', 1)[1] for i, a in enumerate(argv) if a == '-o'}
            self.assertEqual(opts['StrictHostKeyChecking'], 'yes')
            alias = opts['HostKeyAlias']
            pinned = [l.split(' ', 1)[1].strip() for l in Path(opts['UserKnownHostsFile']).read_text().splitlines()
                      if l.split(' ', 1)[0] == alias]
            if pinned != [self.ssh_host_key]:
                return subprocess.CompletedProcess(argv, 255, b'', b'Host key verification failed.')
            if argv[-2] in self.unreachable:
                return subprocess.CompletedProcess(argv, 255, b'', b'connect timed out')
            command = argv[-1]
            words = shlex.split(command)
            if command == 'true':
                return subprocess.CompletedProcess(argv, 0, b'', b'')
            if words[:3] == ['sh', '-c', g.SESSION_SCRIPT] and len(words) == 4 and words[3].startswith(g.PROOF_TAG):
                return subprocess.CompletedProcess(argv, 0, ('192.0.2.10 50022 192.0.2.50 22\n' + BOOT + '\npid 4711\n').encode(), b'')
            if words[:4] == ['grep', '-c', '-F', '--']:
                r = real_run(['grep', '-c', '-F', '--', words[4], str(self.home / words[5])], capture_output=True)
                return subprocess.CompletedProcess(argv, r.returncode, r.stdout, b'')
            if command == 'hostname; uptime':
                return subprocess.CompletedProcess(argv, 0, b'fresh-vm\n up 1 day\n', b'')
            raise AssertionError(command)
        self.enterContext(patch.object(ob.subprocess, 'run', side_effect=fake_ssh))

    def use(self, guest, **env):
        self.enterContext(patch.dict(p.os.environ, {**self.env, **env}, clear=True))
        self.enterContext(patch('core.run', side_effect=guest.run))
        return guest

    def guest(self, **kw):
        return OnboardGuest(self.home, self.bindir, **kw)

    def run_card(self, action):
        reopened = core.pending_approval(action['id'])
        core.ui_decide(action['id'], core.issue_card(reopened), 'approve')
        self.assertTrue(core.worker_once())
        return core.job_status(action['id'])

    def keys(self):
        f = self.home / '.ssh' / 'authorized_keys'
        return f.read_text().splitlines() if f.exists() else []


class OnboardingTests(Base):
    def test_default_off_and_no_guest_contact(self):
        guest = self.use(self.guest(), HOMELAB_ONBOARDING='')
        with self.assertRaisesRegex(ValueError, 'disabled'):
            ob.prepare('1', VMID, 'fresh-vm')
        self.assertEqual(guest.runs, [])

    def test_prepare_reads_only_and_card_shows_fingerprint(self):
        guest = self.use(self.guest())
        a = ob.prepare('1', VMID, 'fresh-vm')
        self.assertEqual(a['target']['address'], '192.168.40.77')
        self.assertEqual(a['target']['fingerprint'], ob.fingerprint(HOST_KEY.split()[1]))
        self.assertIn(a['target']['fingerprint'], a['script'])
        self.assertEqual(core.risk_for(a), 'security / new MCP SSH access to one guest (managed host like a configured one; sudo with the central password)')
        self.assertEqual(self.keys(), [])
        blob = SERVER_KEY.split()[1]
        self.assertEqual([r[3:-2][1::2] for r in guest.runs if r[1] == 'create'],
                         [['cat', '/etc/ssh/ssh_host_ed25519_key.pub'], ['sh', '-c', p.ONBOARD_PROBE, 'sh', 'homelab-mcp', blob]])
        self.assertIn('geen sudo-, wheel-, admin- of docker-groep', a['script'])
        self.assertEqual(ob.registered(), [])

    def test_card_shows_the_account_rights_of_an_existing_user(self):
        self.use(self.guest(groups='aceventura adm sudo docker'), HOMELAB_ONBOARDING_USER='aceventura')
        a = ob.prepare('1', VMID, 'fresh-vm')
        self.assertIn('Gebruiker aceventura · groepen met rechten: sudo, docker', a['script'])
        self.assertIn('beheerde host zoals elke geconfigureerde host', a['impact'])
        self.assertIn('Rechten van dit account die de server dan gebruikt: sudo, docker', a['impact'])
        self.assertEqual(core.risk_for(a), 'security / new MCP SSH access to one guest (managed host like a configured one; account groups: sudo, docker; sudo with the central password)')
        job = self.run_card(a)
        self.assertEqual(job['result']['outcome'], 'verified', job)
        self.assertNotIn('(geen sudo)', job['result']['output'])

    def test_missing_account_is_refused_at_prepare(self):
        self.use(self.guest())
        (self.bindir / 'getent').write_text('#!/bin/sh\nexit 2\n')
        with self.assertRaisesRegex(ValueError, 'does not exist in the guest'):
            ob.prepare('1', VMID, 'fresh-vm')

    def test_existing_untagged_server_key_is_refused_and_nothing_changes(self):
        guest = self.use(self.guest())
        (self.home / '.ssh').mkdir(mode=0o700)
        (self.home / '.ssh' / 'authorized_keys').write_text(SERVER_KEY + ' mcp-installed-by-hand\n')
        with self.assertRaisesRegex(ValueError, 'already authorised'):
            ob.prepare('1', VMID, 'fresh-vm')
        self.assertEqual(self.keys(), [SERVER_KEY + ' mcp-installed-by-hand'])
        self.assertEqual(ob.registered(), [])
        self.assertEqual(ob.parse_probe('GROUPS a\nKEYS 2 1\n')['untagged_key'], True)
        self.assertEqual(ob.parse_probe('GROUPS a\nKEYS 1 1\n')['untagged_key'], False)
        self.assertIsNone(ob.parse_probe('KEYS x 1\n'))

    def test_account_groups_changing_after_approval_block_the_install(self):
        guest = self.use(self.guest())
        a = ob.prepare('1', VMID, 'fresh-vm')
        guest.groups = 'homelab-mcp docker'
        job = self.run_card(a)
        self.assertEqual(job['result']['outcome'], 'blocked_scope_changed')
        self.assertEqual(self.keys(), [])

    def test_one_card_installs_pins_proves_and_registers(self):
        self.use(self.guest())
        job = self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        self.assertEqual((job['state'], job['result']['outcome']), ('succeeded', 'verified'), job)
        lines = self.keys()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('restrict ' + SERVER_KEY + ' homelab-mcp-onboard:'))
        reg = ob.listing()['hosts']
        self.assertEqual([(h['alias'], h['address'], h['user'], h['sudo'], h['state']) for h in reg],
                         [('fresh-vm', '192.168.40.77', 'homelab-mcp', 'password', 'verified')])
        kh = ob.known_hosts()
        self.assertEqual(oct(kh.stat().st_mode & 0o777), '0o600')
        self.assertEqual(kh.read_text(), 'onboard-fresh-vm ' + HOST_KEY + '\n')
        self.assertEqual(ob.check('fresh-vm')['hostname'], 'fresh-vm')
        self.assertNotIn('fresh-vm', core.HOSTS)  # never merged into the configured set
        argv = self.ssh_calls[-1]
        self.assertIn('-l', argv)
        self.assertEqual(argv[argv.index('-l') + 1], 'homelab-mcp')

    def test_wrong_host_key_at_ssh_means_no_registration(self):
        self.use(self.guest())
        self.ssh_host_key = ed25519(3)  # the machine at that address presents another key
        job = self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        self.assertEqual(job['result']['outcome'], 'identity_unverified')
        self.assertEqual([r['state'] for r in ob.registered()], ['unverified'])  # unusable, but revocable
        self.assertFalse(ob.known_hosts().exists() and ob.known_hosts().read_text())
        with self.assertRaisesRegex(ValueError, 'not verified'):
            ob.check('fresh-vm')
        self.ssh_host_key = HOST_KEY
        job = self.run_card(ob.prepare_revoke('fresh-vm'))
        self.assertEqual(job['result']['outcome'], 'revoked')
        self.assertEqual(self.keys(), [])  # the orphaned key line is gone as well

    def test_changes_between_card_and_execution_block_install(self):
        for change in ('key', 'address', 'flag'):
            with self.subTest(change=change):
                guest = self.use(self.guest())
                a = ob.prepare('1', VMID, 'fresh-vm')
                if change == 'key': guest.host_key = ed25519(5)
                if change == 'address': guest.addresses = ['192.168.40.78']
                if change == 'flag': os.environ['HOMELAB_ONBOARDING'] = ''
                job = self.run_card(a)
                self.assertIn(job['result']['outcome'], ('blocked_scope_changed', 'blocked_preflight'))
                self.assertEqual(self.keys(), [])

    def test_refusals(self):
        self.use(self.guest())
        for alias in ('node-a', 'qnap', 'hv-2', 'X', 'a', 'bad_alias', '-x-'):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                ob.prepare('1', VMID, alias)
        for kw, msg in (({'addresses': ('192.168.40.77', '192.168.40.88')}, 'exactly one'), ({'addresses': ('203.0.113.5',)}, 'exactly one'),
                        ({'addresses': ('192.168.40.12',)}, 'exactly one'), ({'host_key': 'ssh-rsa AAAA'}, 'host key'),
                        ({'guest': {'tags': 'mcp-qga-deny'}}, 'mcp-qga-deny')):
            with self.subTest(kw=kw):
                self.use(self.guest(**kw))
                with self.assertRaisesRegex(ValueError, msg):
                    ob.prepare('1', VMID, 'fresh-vm')
        with patch.dict(os.environ, {'HOMELAB_ONBOARDING_USER': 'root'}), self.assertRaisesRegex(ValueError, 'never root'):
            ob.prepare('1', VMID, 'fresh-vm')
        self.use(self.guest())
        for targets in ('none', 'tag:onboard-ok'):
            with self.subTest(targets=targets), patch.dict(os.environ, {'HOMELAB_QGA_TARGETS': targets}):
                with self.assertRaisesRegex(ValueError, 'target policy'):
                    ob.prepare('1', VMID, 'fresh-vm')
        self.assertEqual(self.keys(), [])

    def test_configured_guest_is_refused(self):
        guest = OnboardGuest(self.home, self.bindir)
        guest.guest = {}  # the fixture's configured guest (vmid 118, node-c)
        self.use(guest)
        with self.assertRaisesRegex(ValueError, 'configured host'):
            ob.prepare('1', 118, 'fresh-vm')

    def test_duplicate_registration_refused_and_revocation_removes_access(self):
        self.use(self.guest())
        self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        (self.home / '.ssh' / 'authorized_keys').write_text('ssh-ed25519 OWNERKEY owner@example.test\n' + '\n'.join(self.keys()) + '\n')
        for alias in ('fresh-vm', 'other-name'):
            with self.subTest(alias=alias), self.assertRaisesRegex(ValueError, 'already registered'):
                ob.prepare('1', VMID, alias)
        r = ob.prepare_revoke('fresh-vm')
        self.assertEqual(core.risk_for(r), 'security / revoke MCP SSH access to one guest')
        job = self.run_card(r)
        self.assertEqual(job['result']['outcome'], 'revoked', job)
        self.assertEqual(self.keys(), ['ssh-ed25519 OWNERKEY owner@example.test'])  # other keys untouched
        self.assertEqual(ob.registered(), [])
        self.assertEqual(ob.known_hosts().read_text(), '')
        with self.assertRaisesRegex(ValueError, 'Unknown onboarded host'):
            ob.check('fresh-vm')

    def test_incomplete_revocation_keeps_the_record_and_can_be_finished_later(self):
        guest = self.use(self.guest())
        self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        r = ob.prepare_revoke('fresh-vm')
        guest.state = 'stopped'
        job = self.run_card(r)
        self.assertEqual(job['result']['outcome'], 'revoke_incomplete')
        [row] = ob.listing()['hosts']
        self.assertEqual((row['state'], row['usable'], row['next']), ('revoking', False, 'prepare_host_offboarding'))
        self.assertEqual(ob.known_hosts().read_text(), '')  # unusable at once
        with self.assertRaisesRegex(ValueError, 'not verified'):
            ob.check('fresh-vm')
        guest.state = 'running'
        job = self.run_card(ob.prepare_revoke('fresh-vm'))  # a new card, never an automatic retry
        self.assertEqual(job['result']['outcome'], 'revoked', job)
        self.assertEqual(ob.registered(), [])
        self.assertFalse([k for k in self.keys() if 'homelab-mcp-onboard' in k])

    def test_pending_row_left_by_a_restart_is_revocable(self):
        self.use(self.guest())
        self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        ob._set_state('fresh-vm', 'pending')
        with core.transaction() as db:
            db.execute('UPDATE onboarded_hosts SET created=created-? WHERE alias=?', (ob.PENDING_GRACE + 1, 'fresh-vm'))
        g._put_claim(('1', VMID), 'running', boot='previous-process')
        self.assertEqual(ob.listing()['hosts'][0]['state'], 'pending')  # interrupted claim still blocks
        self.assertEqual(self.run_card(ob.prepare_revoke('fresh-vm'))['result']['outcome'], 'blocked_busy')
        g._clear_claims()
        self.assertEqual(ob.listing()['hosts'][0]['state'], 'unverified')
        self.assertEqual(self.run_card(ob.prepare_revoke('fresh-vm'))['result']['outcome'], 'revoked')


class ClaimTests(Base):
    def test_onboarding_respects_the_per_guest_in_flight_claim(self):
        guest = self.use(self.guest())
        a = ob.prepare('1', VMID, 'fresh-vm')
        g._put_claim(('1', VMID), 'running')
        job = self.run_card(a)
        self.assertEqual(job['result']['outcome'], 'blocked_preflight')  # observe is refused while busy
        self.assertEqual(self.keys(), [])
        self.assertEqual(ob.registered(), [])
        with self.assertRaisesRegex(ValueError, 'busy'):
            ob.prepare('1', VMID, 'fresh-vm')
        g._clear_claims()

    def test_uncertain_install_keeps_a_revocable_unusable_row_and_blocks_the_guest(self):
        guest = self.use(self.guest())
        a = ob.prepare('1', VMID, 'fresh-vm')
        real = guest.run
        def uncertain(host, args, timeout=30):
            if args[1] == 'create' and args[2].endswith('/agent/exec') and '--input-data' in args:
                return {'exit_code': 124, 'output': 'SSH timeout'}
            return real(host, args, timeout)
        with patch('core.run', side_effect=uncertain):
            job = self.run_card(a)
        self.assertEqual(job['result']['outcome'], 'start_uncertain')
        self.assertEqual([r['state'] for r in ob.registered()], ['unverified'])
        self.assertEqual(g._get_claim(('1', VMID))['state'], 'start_uncertain')


class ConcurrencyTests(Base):
    def test_a_stale_install_never_touches_a_later_registration(self):
        # An old install whose claim lapsed must not verify or delete a new registration of the same alias.
        with core.transaction() as db:
            ob.tables(db)
            db.execute('INSERT INTO onboarded_hosts VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                       ('fresh-vm', '192.0.2.77', 'ops', '1', VMID, 'hv-2', 'fresh-vm', 'ssh-ed25519 AAAA', 'new-tag', 1, 'pending'))
        self.assertFalse(ob._set_state('fresh-vm', 'verified', only_from='pending', tag='old-tag'))
        ob._delete('fresh-vm', 'old-tag')
        self.assertEqual([(x['state'], x['tag']) for x in ob.registered()], [('pending', 'new-tag')])
        self.assertTrue(ob._set_state('fresh-vm', 'verified', only_from='pending', tag='new-tag'))

    def test_a_stale_revoke_card_never_touches_a_later_registration(self):
        # Review M1: two revoke cards for one registration; the second runs after re-registration.
        self.use(self.guest())
        self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        r1, r2 = ob.prepare_revoke('fresh-vm'), ob.prepare_revoke('fresh-vm')
        self.assertEqual(self.run_card(r1)['result']['outcome'], 'revoked')
        self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        new = ob.registered()
        self.assertEqual([x['state'] for x in new], ['verified'])
        new_line = [k for k in self.keys() if 'homelab-mcp-onboard' in k]
        self.assertEqual(len(new_line), 1)
        job = self.run_card(r2)
        self.assertEqual([(x['state'], x['tag']) for x in ob.registered()], [('verified', new[0]['tag'])])
        self.assertEqual([k for k in self.keys() if 'homelab-mcp-onboard' in k], new_line)  # never orphaned
        self.assertIn(job['result']['outcome'], ('stale_no_op', 'stale_old_line_removed', 'revoke_incomplete'))
        self.assertNotEqual(job['result']['outcome'], 'revoked')  # live acceptance: a no-op must not say 'revoked'

    def test_revoke_while_guest_is_busy_keeps_the_row(self):
        self.use(self.guest())
        self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        r = ob.prepare_revoke('fresh-vm')
        g._put_claim(('1', VMID), 'running')
        job = self.run_card(r)
        self.assertEqual(job['result']['outcome'], 'blocked_busy')
        # The approved revocation still removes local use at once; the guest key stays recorded.
        self.assertEqual([x['state'] for x in ob.registered()], ['revoking'])
        self.assertEqual(ob.known_hosts().read_text(), '')
        g._clear_claims()

    def test_install_never_resurrects_a_row_an_approved_revoke_marked(self):
        self.use(self.guest())
        a = ob.prepare('1', VMID, 'fresh-vm')
        real_prove = ob._prove
        def revoke_meanwhile(entry, key, tag):
            ob._set_state('fresh-vm', 'revoking')  # what an approved revoke does first
            return real_prove(entry, key, tag)
        with patch.object(ob, '_prove', side_effect=revoke_meanwhile):
            job = self.run_card(a)
        self.assertEqual(job['result']['outcome'], 'revoked_during_install', job)
        self.assertEqual([r['state'] for r in ob.registered()], ['revoking'])
        self.assertIsNone(core.onboarded_entry('fresh-vm'))
        self.assertEqual(ob.known_hosts().read_text() if ob.known_hosts().exists() else '', '')

    def test_fresh_pending_row_counts_as_install_in_progress(self):
        self.use(self.guest())
        self.run_card(ob.prepare('1', VMID, 'fresh-vm'))
        ob._set_state('fresh-vm', 'pending')
        self.assertEqual(ob.listing()['hosts'][0]['state'], 'pending')  # reserved moments ago, no claim yet
        with core.transaction() as db:
            db.execute('UPDATE onboarded_hosts SET created=created-? WHERE alias=?', (ob.PENDING_GRACE + 1, 'fresh-vm'))
        self.assertEqual(ob.listing()['hosts'][0]['state'], 'unverified')

    def test_revoke_of_pending_row_is_refused_and_late_verify_never_reports_success(self):
        self.use(self.guest())
        a = ob.prepare('1', VMID, 'fresh-vm')
        real_prove = ob._prove
        def revoke_meanwhile(entry, key, tag):
            self.assertEqual(ob.registered()[0]['state'], 'pending')
            r = ob.prepare_revoke('fresh-vm')
            self.assertEqual(ob.execute(r['id'], {**core.pending_approval(r['id']), **__import__('json').loads(core.status(r['id'])['container'])})['outcome'], 'blocked_busy')
            ob._delete('fresh-vm')  # simulate a row removed by any other path
            return real_prove(entry, key, tag)
        with patch.object(ob, '_prove', side_effect=revoke_meanwhile):
            job = self.run_card(a)
        self.assertEqual(job['result']['outcome'], 'revoked_during_install', job)

    def test_old_table_without_state_is_migrated(self):
        with core.transaction() as db:
            db.execute('CREATE TABLE onboarded_hosts (alias TEXT PRIMARY KEY, address TEXT NOT NULL UNIQUE, user TEXT NOT NULL, slot TEXT NOT NULL, '
                       'vmid INTEGER NOT NULL, node TEXT NOT NULL, name TEXT NOT NULL, host_key TEXT NOT NULL, tag TEXT NOT NULL, '
                       'created INTEGER NOT NULL, UNIQUE(slot, vmid))')
            db.execute("INSERT INTO onboarded_hosts VALUES ('old-vm','192.168.40.90','homelab-mcp','1',160,'hv-2','old','" + HOST_KEY + "','homelab-mcp-onboard:x',1)")
        self.assertEqual([(r['alias'], r['state']) for r in ob.registered()], [('old-vm', 'verified')])


class InstallScriptTests(Base):
    def run_script(self, script, data, user='homelab-mcp'):
        env = {'PATH': str(self.bindir) + ':/usr/bin:/bin', 'FAKE_HOME': str(self.home)}
        return subprocess.run(['sh', '-c', script, 'sh', user], input=data.encode(), capture_output=True, env=env).stdout.decode().strip()

    def test_install_is_idempotent_and_refuses_bad_lines_and_symlinks(self):
        line = 'restrict ' + SERVER_KEY + ' homelab-mcp-onboard:' + 'n' * 24 + '\n'
        self.assertEqual(self.run_script(p.ONBOARD_INSTALL, line), 'INSTALLED')
        self.assertEqual(self.run_script(p.ONBOARD_INSTALL, line), 'INSTALLED')
        self.assertEqual(len(self.keys()), 1)
        self.assertEqual(oct((self.home / '.ssh').stat().st_mode & 0o777), '0o700')
        self.assertEqual(self.run_script(p.ONBOARD_INSTALL, 'ssh-rsa AAAA x\n'), 'BAD_KEY')
        self.assertEqual(self.run_script(p.ONBOARD_INSTALL, SERVER_KEY + ' homelab-mcp-onboard:x\n'), 'BAD_KEY')  # restrict required
        self.assertEqual(self.run_script(p.ONBOARD_INSTALL, line, user='toor'), 'NO_USER')  # uid-0 alias
        f = self.home / '.ssh' / 'authorized_keys'
        f.unlink()
        f.symlink_to(self.home / 'elsewhere')
        self.assertEqual(self.run_script(p.ONBOARD_INSTALL, line), 'UNSAFE')
        self.assertFalse((self.home / 'elsewhere').exists())
        f.unlink()
        d = self.home / '.ssh'
        d.rename(self.home / 'real-ssh')
        d.symlink_to(self.home / 'real-ssh')
        self.assertEqual(self.run_script(p.ONBOARD_INSTALL, line), 'UNSAFE')
        self.assertEqual(self.run_script(p.ONBOARD_REVOKE, 'homelab-mcp-onboard:' + 'n' * 24 + '\n'), 'ABSENT')

    def test_scripts_do_file_work_only_through_runuser(self):
        for script in (p.ONBOARD_INSTALL, p.ONBOARD_REVOKE):
            outer, _, inner = script.partition("exec runuser -u \"$u\" -- sh -c '")
            self.assertTrue(inner)
            for op in ('mkdir', 'chmod', 'mktemp', 'mv ', '>>', 'chown'):
                self.assertNotIn(op, outer)
            self.assertNotIn('chown', inner)


if __name__ == '__main__':
    unittest.main()


class ExistingToolsTests(Base):
    """B1: a verified onboarded host is an SSH target of the existing tools, without YAML or redeploy."""

    def onboard(self, **kw):
        guest = self.use(self.guest(**kw))
        self.assertEqual(self.run_card(ob.prepare('1', VMID, 'fresh-vm'))['result']['outcome'], 'verified')
        return guest

    def test_central_sudo_password_for_onboarded_hosts(self):
        # v0.16 host parity: an onboarded host is a password-sudo host by default (opt-out: off);
        # elevation through a free shell still needs a card (prepare_shell).
        self.onboard()
        seen = []
        with self.assertRaisesRegex(ValueError, 'HOMELAB_SUDO_PASSWORD_DEFAULT'):
            core.prepare_shell('fresh-vm', 'id', elevate=True)  # no value yet: refused before any card
        with patch.dict(p.os.environ, {'HOMELAB_SUDO_PASSWORD_DEFAULT': 'central-synthetic-value'}):
            self.assertEqual(core.sudo_secret_source('fresh-vm'), 'default')
            card = core.prepare_shell('fresh-vm', 'id', elevate=True)
            self.assertTrue(card['elevated'])  # a card, never direct execution
            with patch.object(core, 'ssh_command', side_effect=lambda h, a: seen.append(list(a)) or ['sh', '-c', 'cat >/dev/null; echo ok']):
                core._run('fresh-vm', ['id'], elevate=True)
            self.assertEqual(seen[-1][:5], ['sudo', '-k', '-S', '-p', ''])
            self.assertNotIn('central-synthetic-value', ' '.join(seen[-1]))
            self.assertEqual([(h['sudo'], h['server_sudo']) for h in ob.listing()['hosts']], [('password', 'default')])
            self.assertNotIn('central-synthetic-value', core.redact('x central-synthetic-value y'))
        for value in ('off', 'typo'):  # explicit opt-out, and an unknown value fails closed
            with patch.dict(p.os.environ, {'HOMELAB_ONBOARDED_SUDO': value}):
                with self.assertRaisesRegex(ValueError, 'sudo switched off'):
                    core._run('fresh-vm', ['id'], elevate=True)

    def test_transport_uses_the_pinned_registry_key(self):
        self.onboard()
        self.assertTrue(core.known_host('fresh-vm'))
        argv = core.ssh_command('fresh-vm', ['uptime'])
        opts = [argv[i + 1] for i, a in enumerate(argv) if a == '-o']
        self.assertIn('HostKeyAlias=onboard-fresh-vm', opts)
        self.assertIn('StrictHostKeyChecking=yes', opts)
        self.assertIn('UserKnownHostsFile=' + str(ob.known_hosts()), opts)
        self.assertEqual(argv[-3:], ['--', '192.168.40.77', 'uptime'])
        self.assertEqual(argv[argv.index('-l') + 1], 'homelab-mcp')
        # Review L4 (v0.14) + §5f: an expired shell card renews only onto the exact registration it was made for.
        card = core.prepare_shell('fresh-vm', 'echo x')
        with core.transaction() as db:
            db.execute('UPDATE actions SET expires=1 WHERE id=?', (card['id'],))
        renewed = core.renew_shell(card['id'])
        self.assertNotEqual(renewed['id'], card['id'])
        stale = core.prepare_shell('fresh-vm', 'echo y')
        with core.transaction() as db:
            db.execute('UPDATE actions SET expires=1 WHERE id IN (?,?)', (stale['id'], renewed['id']))
            db.execute('UPDATE onboarded_hosts SET created=created+1 WHERE alias=?', ('fresh-vm',))  # re-onboarded
        for token in (stale['id'], renewed['id']):
            with self.assertRaisesRegex(ValueError, 'changed or is no longer verified'):
                core.renew_shell(token)

    def test_host_parity_every_managed_host_gate_accepts_a_verified_registration(self):
        # v0.16 host parity (owner principle): no tool limits a host because of how it was added.
        import container_cleanup
        import diagnostics
        import readonly_exec
        import secret_sinks
        self.onboard()
        self.assertTrue(core.managed_host('fresh-vm'))
        self.assertIn('fresh-vm', core.managed_hosts())
        self.assertIn('fresh-vm', core.ManagedHostSet())
        self.assertEqual(core.ssh_target('fresh-vm'), 'homelab-mcp@192.168.40.77')  # transfers, node diagnostics, workflows
        self.assertEqual(diagnostics.checked_host('fresh-vm'), 'fresh-vm')  # Docker reads and probes from the host
        self.assertEqual(diagnostics.checked_system_host('fresh-vm'), 'fresh-vm')
        self.assertEqual(diagnostics.host_target('fresh-vm'), '192.168.40.77')
        diagnostics.validate_target('fresh-vm', 22)
        # Docker rights are proven against the daemon (owner 2026-12-20), not read from group membership.
        with patch.object(core, '_run', return_value={'exit_code': 0, 'output': '27.3.1\n'}) as probe:
            core._DOCKER_ACCESS.clear()
            self.assertFalse(core.docker_needs_sudo('fresh-vm'))  # daemon reachable as the account: plain docker
            self.assertEqual(probe.call_args.args[1], core.DOCKER_PROBE)
            self.assertNotIn('elevate', probe.call_args.kwargs)
            stages, programs, elevate = readonly_exec.plan('fresh-vm', 'docker ps')
            self.assertEqual((programs, elevate), (['docker'], False))
            readonly_exec.plan('fresh-vm', 'id', container='app')
        for result, needs in (({'exit_code': 1, 'output': 'permission denied while trying to connect to the Docker daemon socket'}, True),
                              ({'exit_code': 127, 'output': ''}, False)):  # not installed: never fall back to sudo
            with patch.object(core, '_run', return_value=result):
                core._DOCKER_ACCESS.clear()
                self.assertIs(core.docker_needs_sudo('fresh-vm'), needs)
        with patch.object(core, '_run', side_effect=OSError('ssh down')):
            core._DOCKER_ACCESS.clear()
            self.assertFalse(core.docker_needs_sudo('fresh-vm'))
            self.assertNotIn('fresh-vm', core._DOCKER_ACCESS)  # no result, no cached claim

        core._DOCKER_ACCESS.clear()
        with patch.object(core, 'run', return_value={'exit_code': 0, 'output': 'a' * 64}):
            self.assertEqual(core.prepare('fresh-vm', 'a' * 64, 'restart')['host'], 'fresh-vm')  # same container card
        # Phase 7 (§5f): password-sudo hosts take secret sinks too, once their sudo password is available.
        with patch.dict(os.environ, {core.SUDO_DEFAULT_ENV: ''}):
            with self.assertRaisesRegex(ValueError, 'needs its sudo password'):
                secret_sinks.check_host('fresh-vm')
        with patch.dict(os.environ, {core.SUDO_DEFAULT_ENV: 'synthetic-central'}):
            self.assertEqual(secret_sinks.check_host('fresh-vm'), 'fresh-vm')
        self.assertIsNotNone(container_cleanup)
        ob._set_state('fresh-vm', 'revoking')  # revocation removes every path at once
        self.assertFalse(core.managed_host('fresh-vm'))
        with self.assertRaisesRegex(ValueError, 'Unknown host'):
            core.ssh_target('fresh-vm')

    def test_docker_probe_is_one_ssh_call_through_the_real_transport(self):
        # 0.16.2 live regression: the probe ran as argv 'docker', _run asked docker_needs_sudo again -> recursion
        # and an SSH storm. Through the real _run, one probe must be exactly one SSH call, then cached.
        self.onboard()
        for remote, needs in (("exit 127", False), ("echo 'permission denied'; exit 1", True), ("echo 27.3.1", False)):
            calls = []
            def fake_ssh(host, args, remote=remote):
                calls.append(list(args))
                return ['sh', '-c', remote]
            core._DOCKER_ACCESS.clear()
            with patch.object(core, 'ssh_command', side_effect=fake_ssh):
                self.assertIs(core.docker_needs_sudo('fresh-vm'), needs, remote)
                self.assertIs(core.docker_needs_sudo('fresh-vm'), needs)  # cached
            self.assertEqual(calls, [core.DOCKER_PROBE], remote)
        core._DOCKER_ACCESS.clear()

    def test_coolify_server_mapping_for_an_onboarded_host_without_configuration(self):
        # §5f + review 2026-12-20: the address must be exactly one Coolify server AND that server must present the
        # registration's pinned host key to the Coolify host; an equal IP on another network proves nothing.
        import batch_ops
        import coolify_ops
        self.onboard()
        uuid = "c" * 24
        pinned = {" ".join(HOST_KEY.split()[:2])}
        other = {"ssh-ed25519 " + "B" * 68}
        hit = {'192.168.40.77': (uuid, 22)}
        with patch.object(coolify_ops, 'onboarded_servers', return_value=hit) as match, \
                patch.object(coolify_ops, 'server_host_keys', return_value=pinned) as scan:
            servers = batch_ops._CoolifyServers({'paas-x': 'd' * 24})
            self.assertEqual(servers['fresh-vm'], uuid)
            self.assertEqual(servers['paas-x'], 'd' * 24)  # configured entries stay
            self.assertEqual(list(match.call_args.args[0]), ['192.168.40.77'])
            self.assertEqual(scan.call_args.args, ('192.168.40.77', 22))
            self.assertEqual(servers.confirm('fresh-vm'), uuid)  # fresh proof before a mutation
            calls = match.call_count
            ob._set_state('fresh-vm', 'revoking')  # offboarding drops the mapping at once, without waiting for the TTL
            self.assertNotIn('fresh-vm', servers)
            with self.assertRaisesRegex(ValueError, 'not confirmed now'):
                servers.confirm('fresh-vm')
            self.assertEqual(match.call_count, calls)  # nothing left to prove: no controller call
        with patch.object(coolify_ops, 'onboarded_servers', return_value=hit), \
                patch.object(coolify_ops, 'server_host_keys', return_value=other):
            ob._set_state('fresh-vm', 'verified')
            # Same IP, different machine (other network segment or re-used address): no mapping.
            self.assertNotIn('fresh-vm', batch_ops._CoolifyServers({'paas-x': 'd' * 24}))
        with patch.object(coolify_ops, 'onboarded_servers', return_value=hit), \
                patch.object(coolify_ops, 'server_host_keys', side_effect=[pinned, other]):
            servers = batch_ops._CoolifyServers({})
            self.assertEqual(servers['fresh-vm'], uuid)
            with self.assertRaisesRegex(ValueError, 'not confirmed now'):
                servers.confirm('fresh-vm')  # the key changed since the cached proof
        with patch.object(coolify_ops, 'onboarded_servers', return_value={'192.168.40.77': ('d' * 24, 22)}), \
                patch.object(coolify_ops, 'server_host_keys', return_value=pinned):
            self.assertNotIn('fresh-vm', batch_ops._CoolifyServers({'paas-x': 'd' * 24}))  # a configured server is never re-bound
        with patch.object(coolify_ops, 'onboarded_servers', side_effect=RuntimeError('controller down')):
            self.assertEqual(dict(batch_ops._CoolifyServers({'paas-x': 'd' * 24}).items()), {'paas-x': 'd' * 24})
        with patch.object(coolify_ops, 'php_json', return_value=[[uuid, '192.168.40.77', 22], ['e' * 24, '192.168.40.77', 22]]):
            self.assertEqual(coolify_ops.onboarded_servers(['192.168.40.77']), {})  # ambiguous: no mapping
        with patch.object(coolify_ops, 'php_json', return_value=[[uuid, '192.0.2.9', 22]]):
            with self.assertRaises(RuntimeError):
                coolify_ops.onboarded_servers(['192.168.40.77'])  # never accept an address that was not asked for
        with patch.object(coolify_ops.core, 'run', return_value={'exit_code': 0, 'output': '# 192.0.2.9:22 SSH-2.0\n192.0.2.9 ' + HOST_KEY.split()[0] + ' ' + HOST_KEY.split()[1] + '\n'}) as run:
            self.assertEqual(coolify_ops.server_host_keys('192.0.2.9', 22), pinned)
            self.assertEqual(run.call_args.args[1], ['ssh-keyscan', '-T', '5', '-p', '22', '192.0.2.9'])
        with self.assertRaises(ValueError):
            coolify_ops.server_host_keys('192.0.2.9; id', 22)

    def test_individual_coolify_update_works_on_an_onboarded_host(self):
        # Review 2026-12-20: prepare_update was configured-only. Same rule as every tool (core.managed_host), same
        # identity check (exact component on the host over the pinned key) and the same card.
        import batch_ops
        import coolify_ops
        self.onboard()
        uuid = "f" * 24
        svc = {'uuid': uuid, 'name': 'Demo', 'server': 'vm', 'server_uuid': 'c' * 24, 'compose_hash': 'a' * 64,
               'applications': ['web'], 'databases': []}
        running = [{'name': '/web-' + uuid, 'id': 'a' * 64, 'image_id': 'sha256:x', 'tag': 'web:1', 'state': 'running', 'health': 'healthy'}]
        with patch.object(coolify_ops, 'service', return_value=svc), patch.object(coolify_ops, 'snapshot', return_value=running), \
                patch.object(batch_ops, 'COOLIFY_SERVERS', batch_ops._CoolifyServers({})), \
                patch.object(coolify_ops, 'onboarded_servers', return_value={'192.168.40.77': ('c' * 24, 22)}), \
                patch.object(coolify_ops, 'server_host_keys', return_value={" ".join(HOST_KEY.split()[:2])}):
            card = coolify_ops.prepare_update('fresh-vm', uuid)
            self.assertEqual((card['host'], core.status(card['id'])['state']), ('fresh-vm', 'pending'))
            with patch.dict(svc, {'server_uuid': 'd' * 24}), self.assertRaisesRegex(ValueError, 'does not match'):
                coolify_ops.prepare_update('fresh-vm', uuid)  # proven mapping points elsewhere: refused
        with self.assertRaisesRegex(ValueError, 'Unknown target host'):
            coolify_ops.prepare_update('not-registered', uuid)

    def test_address_choice_follows_the_central_diagnostic_policy(self):
        # Review L1 (v0.14): onboarding uses the same DIAGNOSTIC_CIDRS policy as every probe.
        with patch.dict(p.os.environ, {'DIAGNOSTIC_CIDRS': '198.51.100.0/24'}):
            with self.assertRaises(ValueError):
                ob._pick_address({'interfaces': [{'addresses': [{'family': 'ipv4', 'address': '192.168.40.77', 'prefix': 24}]}]})

    def test_a_single_tailscale_address_wins_over_the_lan_address(self):
        # 0.15.1: a guest on LAN and Tailscale reports two in-range addresses; one fixed central rule picks.
        def net(*ips):
            return {'interfaces': [{'addresses': [{'family': 'ipv4', 'address': a, 'prefix': 24} for a in ips]}]}
        with patch.dict(p.os.environ, {'DIAGNOSTIC_CIDRS': '198.51.100.0/24,100.64.0.0/10'}):
            self.assertEqual(ob._pick_address(net('198.51.100.77', '100.64.0.7')), '100.64.0.7')
            self.assertEqual(ob._pick_address(net('100.64.0.7', '198.51.100.77', '198.51.100.78')), '100.64.0.7')
            self.assertEqual(ob._pick_address(net('198.51.100.77')), '198.51.100.77')
            for ips in (('100.64.0.7', '100.64.0.8'), ('198.51.100.77', '198.51.100.78')):
                with self.assertRaisesRegex(ValueError, 'nothing is guessed'):
                    ob._pick_address(net(*ips))
        # Tailscale outside the central policy is never used.
        with patch.dict(p.os.environ, {'DIAGNOSTIC_CIDRS': '198.51.100.0/24'}):
            self.assertEqual(ob._pick_address(net('198.51.100.77', '100.64.0.7')), '198.51.100.77')

    def test_only_verified_rows_while_enabled_and_configuration_wins(self):
        self.onboard()
        with patch.dict(p.os.environ, {'HOMELAB_ONBOARDING': ''}):
            self.assertFalse(core.known_host('fresh-vm'))
        ob._set_state('fresh-vm', 'revoking')
        self.assertFalse(core.known_host('fresh-vm'))
        with self.assertRaisesRegex(ValueError, 'Unknown host'):
            core.ssh_command('fresh-vm', ['id'])
        self.assertIsNone(core.onboarded_entry('node-b'))  # a configured name never resolves to the registry

    def test_address_change_is_followed_only_with_identity_and_pinned_key(self):
        guest = self.onboard()
        guest.addresses = ['192.168.40.78']
        self.unreachable.add('192.168.40.77')
        r = ob.check('fresh-vm')
        self.assertEqual(r['address_refresh'], {'status': 'updated', 'previous': '192.168.40.77', 'address': '192.168.40.78'})
        self.assertTrue(r['reachable'])
        self.assertEqual(core.onboarded_entry('fresh-vm')['address'], '192.168.40.78')

    def test_address_change_with_another_host_key_is_not_followed(self):
        guest = self.onboard()
        guest.addresses = ['192.168.40.79']
        self.unreachable.add('192.168.40.77')
        self.ssh_host_key = 'ssh-ed25519 ' + 'C' * 68  # whoever answers there is another machine
        r = ob.check('fresh-vm')
        self.assertEqual(r['address_refresh']['status'], 'not_proven')
        self.assertEqual(core.onboarded_entry('fresh-vm')['address'], '192.168.40.77')

    def test_address_refresh_respects_switch_deny_tag_and_policy(self):
        guest = self.onboard()
        guest.addresses = ['192.168.40.78']
        self.unreachable.add('192.168.40.77')
        before = len(guest.runs)
        guest.guest = {**guest.guest, 'tags': g.DENY_TAG}
        self.assertEqual(ob.check('fresh-vm')['address_refresh'], {'status': 'policy_refused'})
        guest.guest = {k: v for k, v in guest.guest.items() if k != 'tags'}
        with patch.dict(p.os.environ, {'HOMELAB_QGA_TARGETS': 'none'}):
            self.assertEqual(ob.check('fresh-vm')['address_refresh'], {'status': 'policy_refused'})
        self.assertFalse([r for r in guest.runs[before:] if r[1] == 'create'])  # nothing executed in the guest
        with patch.dict(p.os.environ, {'HOMELAB_ONBOARDING': ''}), self.assertRaisesRegex(ValueError, 'disabled'):
            ob.check('fresh-vm')

    def test_alias_with_open_cards_cannot_be_registered_again(self):
        self.onboard()
        card = core.prepare_shell('fresh-vm', 'id')
        self.run_card(ob.prepare_revoke('fresh-vm'))
        with self.assertRaisesRegex(ValueError, 'open approval cards'):
            ob.prepare('1', VMID, 'fresh-vm')
        with core.transaction() as db:
            db.execute("UPDATE actions SET expires=1 WHERE id=?", (card['id'],))
        self.assertEqual(ob.prepare('1', VMID, 'fresh-vm')['action'], ob.KIND)

    def test_revoke_after_migration_still_cleans_up(self):
        guest = self.onboard()
        r = ob.prepare_revoke('fresh-vm')
        guest.guest = {**guest.guest, 'node': 'hv-4'}
        self.assertEqual(self.run_card(r)['result']['outcome'], 'revoked')

    def test_address_refresh_needs_the_bound_instance(self):
        guest = self.onboard()
        guest.addresses = ['192.168.40.78']
        guest.uuid = '99999999-8888-4777-8666-555555555555'  # replaced guest at the same VMID
        guest.host_key = 'ssh-ed25519 ' + 'D' * 68
        self.unreachable.add('192.168.40.77')
        r = ob.check('fresh-vm')
        self.assertEqual(r['address_refresh']['status'], 'identity_not_verified')
        self.assertEqual(core.onboarded_entry('fresh-vm')['address'], '192.168.40.77')
