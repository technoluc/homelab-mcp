"""A6 (v0.14 candidate): card-bound guest service restart via the guest agent. Synthetic pvesh only."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import proxmox_ops as p
import proxmox_guest as g
import proxmox_guest_action as a
from test_proxmox_guest_check import Guest, SSH_CFG, KEY_BLOB, BOOT, CONN, bound


class ActionGuest(Guest):
    """Restart then is-active: scripted per command."""

    def __init__(self, restart_code=0, active='active\n', restart_polls=1, create=None, **kw):
        super().__init__(**kw)
        self.restart_code, self.active, self.restart_polls, self.create_override = restart_code, active, restart_polls, create
        self.current = None

    def run(self, host, args, timeout=30):
        if self.key_read or self.conn_read or self.proc_read or (args[1] == 'create' and args[3:-2][1::2] in (g.HOST_KEY_ARGV, g.CONN_ARGV, g.PROC_ARGV)):
            return super().run(host, args, timeout)  # identity re-verification read
        if args[1] == 'create' and args[2].endswith('/agent/exec'):
            self.runs.append(args)
            self.exec_hosts = getattr(self, 'exec_hosts', []) + [host]
            self.current = args[6]
            if self.create_override is not None and self.current == 'restart':
                return self.create_override
            if self.current == 'restart':
                self.polls = self.restart_polls
            else:
                self.polls = 1
            return self.ok({'pid': 4242 if self.current == 'restart' else 4343})
        if args[2].endswith('/agent/exec-status'):
            self.runs.append(args)
            self.polls -= 1
            if self.polls > 0 or (self.current == 'restart' and self.restart_polls > 50):
                return self.ok({'exited': 0})
            if self.current == 'restart':
                return self.ok({'exited': 1, 'exitcode': self.restart_code, 'out-data': ''})
            return self.ok({'exited': 1, 'exitcode': 0 if self.active.strip() == 'active' else 3, 'out-data': self.active})
        return super().run(host, args, timeout)


class Base(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core, 'DATA', Path(self.enterContext(tempfile.TemporaryDirectory()))))
        g._clear_claims()
        self.addCleanup(g._clear_claims)
        self.env = {**SSH_CFG, 'HOMELAB_QGA_ACTIONS': 'restart'}
        self.enterContext(patch.object(g, 'POLL_SECONDS', 0))
        self.enterContext(patch.object(g, 'configured_host_keys', return_value=[KEY_BLOB]))
        self.enterContext(patch.object(g, 'SESSION_SETTLE', 0))
        self.enterContext(patch.object(g, 'basis_session', return_value={'conn': CONN, 'boot': BOOT, 'pid': 4711}))
        bound()  # identity verified earlier; the identity tests cover verification itself

    def guest_env(self, guest, **env):
        stack = self.enterContext(patch.dict(p.os.environ, {**self.env, **env}, clear=True))
        self.enterContext(patch('core.run', side_effect=guest.run))
        return stack

    def run_card(self, action):
        reopened = core.pending_approval(action['id'])
        self.assertEqual(reopened['action'], a.KIND)
        core.ui_decide(action['id'], core.issue_card(reopened), 'approve')
        self.assertTrue(core.worker_once())
        return core.job_status(action['id'])


class PolicyAndArgvTests(Base):
    def test_default_off_and_unknown_entries_fail_closed(self):
        guest = ActionGuest()
        self.guest_env(guest, HOMELAB_QGA_ACTIONS='')
        with self.assertRaisesRegex(ValueError, 'disabled'):
            a.prepare('1', 118, 'nginx.service')
        os.environ['HOMELAB_QGA_ACTIONS'] = 'restart,stop'
        self.assertEqual(a.enabled_actions(), frozenset())
        self.assertEqual(guest.runs, [])

    def test_actions_are_independent_of_diagnostic_profiles(self):
        guest = ActionGuest()
        self.guest_env(guest, HOMELAB_QGA_PROFILES='failed_units')
        self.assertEqual(a.prepare('1', 118, 'nginx.service')['action'], a.KIND)
        self.assertEqual(g.guest_check('1', 118, 'readiness', unit='nginx.service')['status'], 'policy_disabled')

    def test_units_refused(self):
        guest = ActionGuest()
        self.guest_env(guest)
        for unit in ('qemu-guest-agent.service', 'qemu-ga.service', 'qemu-guest-agent-x.service', 'app.timer', 'app.socket', '-x.service', 'a b.service', '../x.service', 'x'):
            with self.subTest(unit=unit), self.assertRaises(ValueError):
                a.prepare('1', 118, unit)
        self.assertEqual(guest.runs, [])

    def test_transport_separates_read_only_and_action_shapes(self):
        restart = ['systemctl', 'restart', 'nginx.service']
        with self.assertRaises(ValueError):
            p.qga_exec_args('hv-2', 118, restart)  # diagnostics can never restart
        built = p.qga_exec_args('hv-2', 118, restart, action=True)
        self.assertIsInstance(built, p._ActionArgv)
        self.assertTrue(p._allowed_pvesh(built))
        for bad in (['systemctl', 'restart', 'qemu-guest-agent.service'], ['systemctl', 'restart', 'qemu-ga.service'], ['systemctl', 'stop', 'nginx.service'],
                    ['systemctl', 'restart', 'nginx.service', 'sshd.service'], ['systemctl', 'is-active', 'nginx.service'],
                    ['sh', '-c', 'systemctl restart nginx.service']):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                p.qga_exec_args('hv-2', 118, bad, action=True)
        forged = p._Argv(list(built))  # an action argv relabelled as plain read-only exec
        self.assertFalse(p._allowed_pvesh(forged))
        mutated = p._ActionArgv(list(built))
        mutated[8] = 'sshd.service'
        self.assertTrue(p._allowed_pvesh(mutated))  # still a valid restart shape, re-derived...
        mutated[8] = 'qemu-guest-agent.service'
        self.assertFalse(p._allowed_pvesh(mutated))

    def test_target_policy_applies(self):
        guest = ActionGuest()
        self.guest_env(guest, HOMELAB_QGA_TARGETS='none')
        with self.assertRaisesRegex(ValueError, 'target policy'):
            a.prepare('1', 118, 'nginx.service')
        guest = ActionGuest(guest={'tags': 'mcp-qga-deny'})
        self.guest_env(guest, HOMELAB_QGA_TARGETS='all')
        with self.assertRaisesRegex(ValueError, 'target policy'):
            a.prepare('1', 118, 'nginx.service')
        self.assertEqual(guest.execs(), [])


class ExecutionTests(Base):
    def test_prepare_sends_nothing_to_the_guest_and_needs_a_card(self):
        guest = ActionGuest()
        self.guest_env(guest)
        action = a.prepare('1', 118, 'nginx.service')
        self.assertEqual(guest.execs(), [])
        self.assertEqual(core.risk_for(action), 'onderbreking / dienst in Proxmox-gast herstarten')
        self.assertEqual(core.status(action['id'])['state'], 'pending')

    def test_approved_restart_verified_once_without_failover(self):
        guest = ActionGuest()
        self.guest_env(guest)
        job = self.run_card(a.prepare('1', 118, 'nginx.service'))
        self.assertEqual((job['state'], job['result']['outcome']), ('succeeded', 'verified'), job)
        cmds = [r[3:-2][1::2] for r in guest.execs()]
        self.assertEqual(cmds, [['systemctl', 'restart', 'nginx.service'], ['systemctl', 'is-active', 'nginx.service']])
        self.assertEqual(len(set(guest.exec_hosts)), 1)

    def test_failures_are_reported_not_retried(self):
        cases = ((ActionGuest(restart_code=1), 'failed_or_unknown', 'command_failed', 1),
                 (ActionGuest(active='failed\n'), 'failed_or_unknown', 'executed_state_unverified', 2),
                 (ActionGuest(restart_polls=999), 'failed_or_unknown', 'unconfirmed', 1),
                 (ActionGuest(create={'exit_code': 124, 'output': 'SSH timeout'}), 'failed_or_unknown', 'start_uncertain', 1))
        for guest, state, outcome, execs in cases:
            with self.subTest(outcome=outcome):
                g._clear_claims()
                self.guest_env(guest)
                with patch.object(a, 'ACTION_DEADLINE', 0.2):
                    job = self.run_card(a.prepare('1', 118, 'nginx.service'))
                self.assertEqual((job['state'], job['result']['outcome']), (state, outcome), job)
                self.assertEqual(len(guest.execs()), execs)

    def test_timeout_blocks_the_next_command_until_the_old_one_ends(self):
        guest = ActionGuest(restart_polls=999)
        self.guest_env(guest)
        with patch.object(a, 'ACTION_DEADLINE', 0.2):
            self.run_card(a.prepare('1', 118, 'nginx.service'))
        os.environ['HOMELAB_QGA_PROFILES'] = 'readiness'
        before = len(guest.execs())
        r = g.guest_check('1', 118, 'readiness', unit='nginx.service')
        self.assertEqual((r['status'], r.get('reason')), ('busy', 'previous_command_may_still_run'), r)
        self.assertEqual((r['status'], r['reason']), ('busy', 'previous_command_may_still_run'))
        self.assertEqual(len(guest.execs()), before)
        job = self.run_card(a.prepare('1', 118, 'nginx.service'))
        self.assertEqual(job['result']['outcome'], 'blocked_busy')
        self.assertEqual(len(guest.execs()), before)

    def test_approval_binds_the_instance_not_the_node(self):
        guest = ActionGuest()
        self.guest_env(guest)
        action = a.prepare('1', 118, 'nginx.service')
        guest.guest = {'node': 'hv-4'}  # live migration: same instance
        self.assertEqual(self.run_card(action)['result']['outcome'], 'verified')
        restored = ActionGuest()
        self.guest_env(restored)
        action = a.prepare('1', 118, 'nginx.service')
        restored.genid = '11111111-2222-4333-8444-555555555555'  # restore or rollback after approval
        before = len(restored.execs())
        self.assertEqual(self.run_card(action)['result']['outcome'], 'blocked_scope_changed')
        self.assertEqual(len(restored.execs()), before)

    def test_scope_and_policy_changes_after_approval_block(self):
        guest = ActionGuest()
        self.guest_env(guest)
        action = a.prepare('1', 118, 'nginx.service')
        guest.guest = {'name': 'renamed'}
        job = self.run_card(action)
        self.assertIn(job['result']['outcome'], ('blocked_scope_changed', 'blocked_preflight'))
        guest.guest = {}
        action = a.prepare('1', 118, 'nginx.service')
        os.environ['HOMELAB_QGA_ACTIONS'] = ''
        job = self.run_card(action)
        self.assertEqual(job['result']['outcome'], 'blocked_preflight')
        self.assertEqual(guest.execs(), [])


if __name__ == '__main__':
    unittest.main()
