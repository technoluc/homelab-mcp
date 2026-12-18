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
from test_proxmox_guest_check import Guest, KEY_BLOB, OTHER_BLOB, GENID, UUID, BOOT, bound, check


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
