"""Synthetic read-only projection regressions; no runtime or source refresh."""
import unittest
from native_widget_views import project, read_page

SNAP = 'a' * 64
BASE = {'snapshot_id': SNAP, 'age_seconds': 10, 'stale': False,
        'collection_status': 'ok', 'cup_freshness': {'stale': False, 'age_seconds': 5, 'status': 'ok'}}


def source(rows, metadata=None):
    def page(section, offset, limit, _transform=None):
        selected = _transform(rows) if _transform else rows
        return {**BASE, **(metadata or {}), 'section': section, 'offset': offset,
                'items': selected[offset:offset+limit], 'total': len(selected),
                'has_more': offset+limit < len(selected)}
    return page


class ObservationParityTests(unittest.TestCase):
    def test_generic_topology_has_same_specialist_identity(self):
        guests = [{'id': 'guest-a', 'kind': 'pve_guest', 'name': 'same', 'cluster_slot': '1', 'vmid': 100, 'node': 'pve-a'},
                  {'id': 'guest-b', 'kind': 'pve_guest', 'name': 'same', 'cluster_slot': '2', 'vmid': 100, 'node': 'pve-b'}]
        agents = [{'id': 'agent-a', 'kind': 'arcane_agent', 'name': 'same', 'hostname': 'observed-a', 'connected': True}]
        unrelated = {'id': 'other', 'kind': 'fixture', 'node': 'not-visible-node', 'hostname': 'not-visible-host'}
        rows = guests + agents + [unrelated]
        generic = read_page(source(rows), 'topology_nodes')['rows']
        pve = read_page(source(guests), 'topology_proxmox')['rows']
        arcane = read_page(source(agents), 'topology_arcane')['rows']
        for g, specialist in zip(generic, pve+arcane):
            for k, v in specialist.items():
                self.assertEqual(g.get(k), v)
        self.assertNotEqual(generic[0]['node'], generic[1]['node'])
        self.assertNotIn('node', generic[-1])
        self.assertNotIn('hostname', generic[-1])
        self.assertEqual(read_page(source(rows), 'topology_nodes', query='PVE-B')['rows'][0]['id'], 'guest-b')
        self.assertEqual(read_page(source(rows), 'topology_nodes', query='observed-a')['rows'][0]['id'], 'agent-a')
        self.assertEqual(read_page(source(rows), 'topology_nodes', query='not-visible')['total'], 0)

    def test_specialist_identity_uses_existing_scalar_projection(self):
        rows = [{'id':'fixture-a','kind':'pve_guest','node':'node\u202e'},
                {'id':'fixture-b','kind':'arcane_agent','hostname':['not scalar']}]
        result = read_page(source(rows), 'topology_nodes')['rows']
        self.assertEqual(result[0]['node'], 'node\\u202e')
        self.assertIsNone(result[1]['hostname'])

    def test_cup_failed_or_unknown_source_is_not_current_update(self):
        row = {'image':'fixture:latest','host':'fixture','type':'version','status':'update_available'}
        for status in ('unknown','failed','not_collected',None):
            with self.subTest(status=status):
                page = read_page(source([row], {'cup_freshness':{'age_seconds':5,'stale':False,'status':status}}), 'cup_updates')
                self.assertTrue(page['rows'][0]['historical_only'])
                self.assertEqual(page['rows'][0]['status'], 'unknown')
        for status in ('ok','partial'):
            page = read_page(source([row], {'cup_freshness':{'age_seconds':5,'stale':False,'status':status}}), 'cup_updates')
            self.assertFalse(page['rows'][0]['historical_only'])
            self.assertEqual(page['rows'][0]['status'], 'update_available')

    def test_explicit_historical_marker_and_expiry_are_preserved(self):
        row = {'image':'fixture:latest','type':'digest'}
        for marker in (True, None, 'false'):
            with self.subTest(marker=marker):
                projected = read_page(source([{**row,'historical_only':marker}]), 'cup_updates')['rows'][0]
                self.assertTrue(projected['historical_only'])
                self.assertEqual(projected['status'], 'unknown')
        projected = read_page(source([row], {'cup_freshness':{'age_seconds':5000,'stale':True,'status':'ok'}}), 'cup_updates')['rows'][0]
        self.assertTrue(projected['historical_only'])
        self.assertEqual(projected['status'], 'unknown')
        self.assertNotIn('historical_only', row)


class CupDetailProjectionTests(unittest.TestCase):
    D1, D2 = 'sha256:' + '1' * 64, 'sha256:' + '2' * 64

    def test_existing_digest_and_update_type_evidence_is_projected(self):
        rows = [{'image':'fixture:1','host':'fixture','type':'digest','in_use':True,
                 'local_digests':[self.D2, self.D1, self.D1],'remote_digest':self.D2},
                {'image':'fixture:2','host':'fixture','type':'version','current_version':'1.2.0',
                 'new_version':'1.3.0','version_update_type':'minor'}]
        digest, version = read_page(source(rows), 'cup_updates')['rows']
        self.assertEqual(digest['local_digests'], [self.D1, self.D2])
        self.assertEqual(digest['remote_digest'], self.D2)
        self.assertEqual(version['version_update_type'], 'minor')
        self.assertIsNone(version['local_digests'])
        self.assertIsNone(version['remote_digest'])

    def test_malformed_or_oversized_digest_lists_are_unknown_not_partial(self):
        for local in ([self.D1, 'sha256:short'], [self.D1] * 9, 'sha256:' + '1' * 64, [], [{'d': self.D1}]):
            with self.subTest(local=local):
                row = {'image':'fixture:1','type':'digest','local_digests':local,'remote_digest':'not-a-digest'}
                projected = read_page(source([row]), 'cup_updates')['rows'][0]
                self.assertIsNone(projected['local_digests'])
                self.assertIsNone(projected['remote_digest'])

    def test_stale_cup_keeps_digests_but_marks_row_historical(self):
        row = {'image':'fixture:1','type':'digest','local_digests':[self.D1],'remote_digest':self.D2}
        projected = read_page(source([row], {'cup_freshness':{'age_seconds':9000,'stale':True,'status':'ok'}}), 'cup_updates')['rows'][0]
        self.assertTrue(projected['historical_only'])
        self.assertEqual(projected['status'], 'unknown')
        self.assertEqual(projected['local_digests'], [self.D1])

    def test_no_architecture_or_release_fields_cross_the_boundary(self):
        row = {'image':'fixture:1','type':'version','architecture':'arm64','release_notes':'invented','url':'https://example.invalid'}
        projected = read_page(source([row]), 'cup_updates')['rows'][0]
        for key in ('architecture', 'release_notes', 'url'):
            self.assertNotIn(key, projected)
