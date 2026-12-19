"""B3 (v0.14 candidate): instance identity binding for guest-agent targets.

A historical VMID/type/name match only nominates a guest. Authorisation under the default
'configured' policy needs the guest's host key (one fixed guest-agent read) to equal a key the
server already trusts, bound to the hypervisor's SMBIOS UUID and VM generation ID.
Synthetic data only.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core
import proxmox_guest as g
import json
import sqlite3

from test_proxmox_guest_check import Guest, KEY_BLOB, OTHER_BLOB, GENID, UUID, BOOT, CONN, bound, check
from test_proxmox_ops import GUEST


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(core, 'DATA', Path(self.enterContext(tempfile.TemporaryDirectory()))))
        g._clear_bindings()

    def stored(self):
        with core.transaction() as db:
            g._bindings_table(db)
            return db.execute('SELECT slot, vmid, basis, uuid, vmgenid, key_fp FROM guest_bindings').fetchall()

    def test_first_use_verifies_once_and_binds(self):
        guest = Guest(out='nginx.service loaded failed failed x\n')
        r = check(guest, 'failed_units', prebind=False)
        self.assertEqual(r['status'], 'ok', r)
        self.assertEqual(r['identity']['state'], 'identity_verified')
        self.assertEqual(r['identity']['basis'], 'configured:node-c')
        self.assertEqual(guest.key_reads, 1)
        self.assertEqual(self.stored(), [('1', 118, 'configured:node-c', UUID, GENID, g._fp(KEY_BLOB))])
        again = Guest(out='')
        self.assertEqual(check(again, 'failed_units', prebind=False)['identity']['state'], 'identity_verified')
        self.assertEqual(getattr(again, 'key_reads', 0), 0)  # bound: no guest contact for identity

    def test_historical_match_with_another_machine_is_refused(self):
        guest = Guest(host_key=OTHER_BLOB)  # reused VMID and name, different machine
        r = check(guest, 'failed_units', prebind=False)
        self.assertEqual((r['status'], r['identity']['state']), ('target_not_authorized', 'identity_mismatch'))
        self.assertEqual(guest.execs(), [])  # the profile never ran
        self.assertEqual(self.stored(), [])

    def test_restore_or_rollback_reverifies_automatically(self):
        bound(genid='11111111-2222-4333-8444-555555555555')  # bound before the restore
        guest = Guest()
        r = check(guest, 'failed_units', prebind=False)
        self.assertEqual((r['status'], r['identity']['state'], r['identity']['reverified']), ('ok', 'identity_verified', True))
        self.assertEqual(guest.key_reads, 1)
        self.assertEqual(self.stored()[0][4], GENID)

    def test_a_copied_public_key_is_not_proof(self):
        # Root in a nominated guest copied the real host's public key; it cannot answer for the real host.
        guest = Guest()
        r = check(guest, 'failed_units', prebind=False, host_boot='7f6e5d4c-3b2a-4190-8f7e-6d5c4b3a2918')
        self.assertEqual((r['status'], r['identity']['state']), ('target_not_authorized', 'identity_mismatch'))
        self.assertEqual(guest.execs(), [])
        self.assertEqual(self.stored(), [])
        r = check(Guest(), 'failed_units', prebind=False, host_boot=None)  # trusted host unreachable: no decision
        self.assertEqual(r['identity']['state'], 'verification_pending')

    def test_binding_of_a_guest_that_no_longer_exists_is_dropped(self):
        g.bind(('1', 205), 'configured:node-c', {'uuid': '99999999-8888-4777-8666-555555555555', 'vmgenid': None}, g._fp(KEY_BLOB))
        r = check(Guest(), 'failed_units', prebind=False)  # VMID 205 is not in the cluster any more
        self.assertEqual(r['identity']['state'], 'identity_verified')
        self.assertEqual([x[1] for x in self.stored()], [118])

    def test_clone_with_the_same_host_key_is_a_conflict(self):
        g.bind(('1', 205), 'configured:node-c', {'uuid': '99999999-8888-4777-8666-555555555555', 'vmgenid': None}, g._fp(KEY_BLOB))
        guest = Guest(guest={})
        extra = {**__import__('test_proxmox_ops').GUEST, 'vmid': 205, 'name': 'node-c-clone'}
        real = guest.run
        def run(host, args, timeout=30):
            if args[1] == 'get' and args[2] == '/cluster/resources':
                return guest.ok([{**__import__('test_proxmox_ops').GUEST, 'status': 'running'}, extra])
            return real(host, args, timeout)
        guest.run = run
        r = check(guest, 'failed_units', prebind=False)
        self.assertEqual((r['status'], r['identity']['state']), ('target_not_authorized', 'identity_conflict'))
        self.assertEqual(r['identity']['conflicts_with'], ['pve:1:205'])
        self.assertEqual(guest.execs(), [])

    def test_new_instance_with_another_key_drops_the_old_binding(self):
        bound(uuid='12345678-1234-4234-8234-123456789abc')
        guest = Guest(host_key=OTHER_BLOB)
        r = check(guest, 'failed_units', prebind=False)
        self.assertEqual(r['identity']['state'], 'identity_mismatch')
        self.assertEqual(self.stored(), [])

    def test_missing_identity_or_trusted_key_sends_nothing(self):
        for kw, trusted in (({'uuid': None}, (KEY_BLOB,)), ({}, ())):
            with self.subTest(kw=kw, trusted=trusted):
                g._clear_bindings()
                guest = Guest(**kw)
                r = check(guest, 'failed_units', prebind=False, trusted=trusted)
                self.assertEqual((r['status'], r['identity']['state']), ('target_not_authorized', 'identity_unavailable'))
                self.assertEqual(guest.execs(), [])
                self.assertEqual(getattr(guest, 'key_reads', 0), 0)

    def test_migration_keeps_the_binding(self):
        bound()
        guest = Guest(guest={'node': 'hv-4'})
        r = check(guest, 'failed_units', prebind=False)
        self.assertEqual((r['status'], r['node'], r['identity']['state']), ('ok', 'hv-4', 'identity_verified'))
        self.assertEqual(getattr(guest, 'key_reads', 0), 0)

    def test_unnominated_guest_is_never_contacted(self):
        guest = Guest(guest={'name': 'stranger'})
        r = check(guest, 'failed_units', prebind=False)
        self.assertEqual((r['status'], r['identity']['state']), ('target_not_authorized', 'unbound'))
        self.assertEqual(getattr(guest, 'key_reads', 0), 0)
        self.assertEqual(guest.execs(), [])

    def test_a_busy_guest_defers_verification(self):
        g._clear_claims()
        self.addCleanup(g._clear_claims)
        g._put_claim(('1', 118), 'timeout', pid=None)
        guest = Guest()
        r = check(guest, 'failed_units', prebind=False, keep=True)
        self.assertEqual((r['status'], r['identity']['state']), ('target_not_authorized', 'verification_pending'))
        self.assertEqual(getattr(guest, 'key_reads', 0), 0)

    def test_instance_identity_comes_from_the_hypervisor_config(self):
        self.assertEqual(g.instance_of({'smbios1': 'manufacturer=x,uuid=' + UUID.upper(), 'vmgenid': GENID}),
                         {'uuid': UUID, 'vmgenid': GENID})
        self.assertEqual(g.instance_of({'smbios1': 'uuid=not-a-uuid'}), None)
        self.assertEqual(g.instance_of({'smbios1': 'uuid=' + UUID, 'vmgenid': '1'}), {'uuid': UUID, 'vmgenid': None})


if __name__ == '__main__':
    unittest.main()


class PartialListingGuest(Guest):
    """The cluster listing has an invalid row (degraded node): status partial."""
    def run(self, host, args, timeout=30):
        if args[1] == "get" and args[2] == "/cluster/resources":
            self.runs.append(args)
            return self.ok([{**GUEST, "status": self.state}, {"vmid": 205, "type": "qemu", "node": "no-such-node", "status": "running"}])
        return super().run(host, args, timeout)


class LiveSessionProofTests(unittest.TestCase):
    """Second re-review: the boot_id is readable and stable, so alone it can be replayed. The proof is
    the trusted host's live SSH session, which the guest must show while it is open."""
    def setUp(self):
        self.enterContext(patch.object(core, 'DATA', Path(self.enterContext(tempfile.TemporaryDirectory()))))
        g._clear_bindings()

    def stored(self):
        with core.transaction() as db:
            g._bindings_table(db)
            return [r[1] for r in db.execute('SELECT slot, vmid FROM guest_bindings').fetchall()]

    def test_replayed_boot_id_without_the_live_session_binds_nothing(self):
        # Root in a nominated guest copied the host key and learned the host's boot_id (journal, support
        # bundle): both match, but it cannot show the server's fresh session to the real host.
        guest = Guest(sessions="0 0 192.0.2.50:22 192.0.2.10:50021\n0 0 192.0.2.99:22 192.0.2.10:50022\n")
        r = check(guest, 'failed_units', prebind=False)
        self.assertEqual((r['status'], r['identity']['state']), ('target_not_authorized', 'verification_pending'))
        self.assertEqual(guest.execs(), [])
        self.assertEqual(self.stored(), [])

    def test_unreadable_session_listing_decides_nothing(self):
        r = check(Guest(sessions=""), 'failed_units', prebind=False)
        self.assertEqual(r['identity']['state'], 'verification_pending')
        self.assertEqual(self.stored(), [])

    def test_partial_listing_drops_no_binding(self):
        # VMID 205 is absent from a partial listing (its node is degraded), not deleted: its binding stays,
        # so a clone holding its key meets identity_conflict instead of taking over.
        g.bind(('1', 205), 'configured:node-c', {'uuid': '99999999-8888-4777-8666-555555555555', 'vmgenid': None}, g._fp(KEY_BLOB))
        r = check(PartialListingGuest(), 'failed_units', prebind=False)
        self.assertEqual(r['identity']['state'], 'identity_conflict')
        self.assertEqual(self.stored(), [205])

    def test_connection_matching(self):
        conn = ("192.0.2.10", 50022, "192.0.2.50", 22)
        self.assertTrue(g.connection_seen("0 0 192.0.2.50:22 192.0.2.10:50022 users:((sshd))\n", conn))
        self.assertTrue(g.connection_seen("0 0 [::ffff:192.0.2.50]:22 [::ffff:192.0.2.10]:50022\n", conn))
        self.assertFalse(g.connection_seen("0 0 192.0.2.10:50022 192.0.2.50:22\n", conn))  # reversed ends
        self.assertFalse(g.connection_seen("0 0 192.0.2.50:22 192.0.2.10:5002\n", conn))
        v6 = ("2001:db8::10", 40000, "2001:db8::50", 22)
        self.assertTrue(g.connection_seen("0 0 [2001:db8::50]:22 [2001:db8::10]:40000\n", v6))
        self.assertFalse(g.connection_seen("garbage\n\n0 0 x y\n", conn))
        # Review M2: a flood of guessed client ports never proves anything.
        flood = "".join("0 0 192.0.2.50:22 192.0.2.10:%d\n" % p for p in range(50000, 50040))
        self.assertFalse(g.connection_seen(flood, conn))
        self.assertFalse(g.connection_seen("0 0 192.0.2.50:22 192.0.2.10:50022\n" * 2, conn))  # duplicated line
        self.assertFalse(g.connection_seen("0 0 192.0.2.50:22 192.0.2.10:50022\n" + "x\n" * 600, conn))
        few = "".join("0 0 192.0.2.50:22 192.0.2.10:%d\n" % p for p in (50020, 50021, 50022))
        self.assertTrue(g.connection_seen(few, conn))  # a few parallel sessions are normal

    def test_host_session_parsing_and_failures(self):
        nonce = "0123456789abcdef0123456789abcdef"
        ok = {"exit_code": 0, "output": "192.0.2.10 50022 192.0.2.50 22\n" + BOOT + "\npid 4711\n"}
        with patch("core.run", return_value=ok) as run:
            self.assertEqual(g.basis_session("configured:node-c", nonce), {"conn": CONN, "boot": BOOT, "pid": 4711})
        self.assertEqual(run.call_args.args, ("node-c", ["sh", "-c", g.SESSION_SCRIPT, "mcp-proof-" + nonce]))
        # An SSH server that reports no connection (Tailscale SSH may not) leaves only the process proof.
        with patch("core.run", return_value={"exit_code": 0, "output": "\n" + BOOT + "\npid 4711\n"}):
            self.assertEqual(g.basis_session("configured:node-c", nonce), {"conn": None, "boot": BOOT, "pid": 4711})
        for bad in ({"exit_code": 1, "output": ok["output"]}, {"exit_code": 0, "output": BOOT + "\n"},
                    {"exit_code": 0, "output": "192.0.2.10 50022 192.0.2.50 22\n" + BOOT + "\n"},
                    {"exit_code": 0, "output": "192.0.2.10 x 192.0.2.50 22\n" + BOOT + "\npid 4711\n"},
                    {"exit_code": 0, "output": "a;b 1 c 2\n" + BOOT + "\npid 4711\n"},
                    {"exit_code": 0, "output": "192.0.2.10 50022 192.0.2.50 22\n" + BOOT + "\npid 0\n"},
                    {"exit_code": 0, "output": "192.0.2.10 50022 192.0.2.50 22\n" + BOOT + "\npid x\n"}):
            with patch("core.run", return_value=bad):
                self.assertIsNone(g.basis_session("configured:node-c", nonce), bad)
        with patch("core.run", side_effect=sqlite3.OperationalError("locked")):
            self.assertIsNone(g.basis_session("configured:node-c", nonce))
        self.assertIsNone(g.basis_session("other:x", nonce))
        with self.assertRaises(ValueError):
            g.session_argv("'; rm -rf /")

    def test_session_script_is_fixed_and_reads_only(self):
        argv = g.session_argv("0123456789abcdef0123456789abcdef")
        self.assertEqual(argv[:3], ["sh", "-c", g.SESSION_SCRIPT])
        self.assertNotIn("sudo", g.SESSION_SCRIPT)
        self.assertIn('"$SSH_CONNECTION"', g.SESSION_SCRIPT)
        self.assertIn('echo "pid $$"', g.SESSION_SCRIPT)
        import proxmox_ops
        self.assertTrue(any(r.fullmatch("\x00".join(g.CONN_ARGV)) for r in proxmox_ops.QGA_EXEC))
        self.assertTrue(any(r.fullmatch("\x00".join(g.PROC_ARGV)) for r in proxmox_ops.QGA_EXEC))
        self.assertFalse(any(r.fullmatch("pgrep\x00-af\x00.") for r in proxmox_ops.QGA_EXEC))  # fixed pattern only

    def test_process_matching(self):
        n = "0123456789abcdef0123456789abcdef"
        line = "4711 sh -c %s mcp-proof-%s\n" % (g.SESSION_SCRIPT, n)
        self.assertTrue(g.process_seen(line, n, 4711))
        self.assertTrue(g.process_seen("4700 sh -c x mcp-proof-ffffffffffffffffffffffffffffffff\n" + line, n, 4711))  # parallel proof
        self.assertFalse(g.process_seen(line, n, 4712))  # nested container: another PID namespace
        self.assertFalse(g.process_seen(line, "f" * 32, 4711))  # stale or guessed nonce
        self.assertFalse(g.process_seen(line * 2, n, 4711))  # duplicated line
        # Tailscale SSH (live acceptance 0.15.2): its launcher carries the whole command with another PID.
        child = "4690 /usr/sbin/tailscaled be-child ssh --uid=1000 --cmd=sh -c x mcp-proof-%s\n" % n
        self.assertTrue(g.process_seen(child + line, n, 4711))
        self.assertFalse(g.process_seen(child, n, 4711))  # only the launcher: not the session's PID
        self.assertFalse(g.process_seen(child * 4 + line, n, 4711))  # too many hits
        self.assertFalse(g.process_seen(line.replace(n, n + "0"), n, 4711))
        self.assertFalse(g.process_seen("x\n" * 70 + line, n, 4711))  # flood
        self.assertFalse(g.process_seen("", n, 4711))

    def test_tailscale_ssh_host_is_proven_by_its_session_process(self):
        # Tailscale SSH serves the session from tailscaled: no kernel socket on :22, so `ss` shows nothing,
        # but the session's own process carries the nonce and the PID the host reports.
        n = "0123456789abcdef0123456789abcdef"
        procs = ("4690 /usr/sbin/tailscaled be-child ssh --uid=1000 --cmd=sh -c x mcp-proof-%s\n" % n
                 + "4711 sh -c %s mcp-proof-%s\n" % (g.SESSION_SCRIPT, n))
        guest = Guest(sessions="", procs=procs)
        with patch("secrets.token_hex", return_value=n):
            r = check(guest, 'failed_units', prebind=False)
        self.assertEqual((r['status'], r['identity']['state']), ('ok', 'identity_verified'), r)
        self.assertEqual(self.stored(), [118])

    def test_a_process_with_another_pid_or_nonce_proves_nothing(self):
        n = "0123456789abcdef0123456789abcdef"
        for procs in ("4712 sh -c x mcp-proof-%s\n" % n, "4711 sh -c x mcp-proof-%s\n" % ("e" * 32)):
            g._clear_bindings()
            with patch("secrets.token_hex", return_value=n):
                r = check(Guest(sessions="", procs=procs), 'failed_units', prebind=False)
            self.assertEqual(r['identity']['state'], 'verification_pending', procs)
            self.assertEqual(self.stored(), [])

    def _late(self, listings, hold=0.3):
        """prove_same_machine against a host session that takes `hold` seconds (slow SSH handshake) and a
        guest whose process listings follow `listings` (the last one repeats)."""
        n = "0123456789abcdef0123456789abcdef"
        calls = []

        def read(argv):
            if argv == g.CONN_ARGV:
                return ""
            calls.append(argv)
            return listings[min(len(calls), len(listings)) - 1] % {"n": n}

        def session(basis, nonce):
            import time
            time.sleep(hold)
            return {"conn": None, "boot": BOOT, "pid": 4711}
        diag = {}
        with patch("secrets.token_hex", return_value=n), patch.object(g, "SESSION_SETTLE", 0), \
             patch.object(g, "PROOF_POLL", 0.05), patch.object(g, "basis_session", side_effect=session):
            result = g.prove_same_machine("configured:node-c", read, BOOT, diag)
        return result, diag, len(calls)

    def test_a_session_that_shows_up_late_is_still_proven(self):
        # 0.15.3 live: the SSH handshake to a Tailscale host outlasted SESSION_SETTLE, so one early read saw nothing.
        session = "4711 sh -c x mcp-proof-%(n)s\n"
        result, diag, reads = self._late(["", "", session])
        self.assertEqual(result, "proven")
        self.assertEqual(reads, 3)
        self.assertTrue(diag["pid_match"])

    def test_the_launcher_alone_does_not_stop_the_reads(self):
        child = "4690 /usr/sbin/tailscaled be-child ssh --uid=1000 --cmd=sh -c x mcp-proof-%(n)s\n"
        session = "4711 sh -c x mcp-proof-%(n)s\n"
        result, diag, reads = self._late([child, child + session])
        self.assertEqual((result, reads, diag["process_hits"]), ("proven", 2, 2))

    def test_a_session_that_never_shows_up_is_undecided_and_explained(self):
        result, diag, reads = self._late(["1 /sbin/init\n"])
        self.assertIsNone(result)
        self.assertGreater(reads, 1)
        self.assertLessEqual(reads, g.MAX_PROOF_READS)
        self.assertEqual({k: diag[k] for k in ("host_session", "boot_match", "pid_match", "socket_match", "process_hits")},
                         {"host_session": True, "boot_match": True, "pid_match": False, "socket_match": False, "process_hits": 0})
        self.assertNotIn("0123456789abcdef", json.dumps(diag))
        # Another PID with the nonce ends the reads but proves nothing.
        result, diag, reads = self._late(["4712 sh -c x mcp-proof-%(n)s\n"])
        self.assertEqual((result, reads, diag["process_hits"], diag["pid_match"]), (None, 1, 1, False))

    def test_pending_result_carries_the_proof_diagnosis(self):
        r = check(Guest(sessions=""), 'failed_units', prebind=False)
        proof = r['identity']['proof']
        self.assertEqual((proof['host_session'], proof['pid_match'], proof['socket_match']), (True, False, False))

    def test_a_process_on_another_boot_still_refutes(self):
        n = "0123456789abcdef0123456789abcdef"
        procs = "4711 sh -c x mcp-proof-%s\n" % n
        with patch("secrets.token_hex", return_value=n):
            r = check(Guest(sessions="", procs=procs), 'failed_units', prebind=False,
                      host_boot='7f6e5d4c-3b2a-4190-8f7e-6d5c4b3a2918')
        self.assertEqual(r['identity']['state'], 'identity_mismatch')
