import json
import unittest
import job_resources as j


def upload(name, path=None, host='same'):
    payload = {'name': name, 'size': 42, 'sha256': 'a'*64}
    if path is not None:
        payload['path'] = path
    return host, 'file_upload', json.dumps(payload)


def download(path, host='same'):
    return host, 'file_download', json.dumps({'name': path.rsplit('/',1)[-1], 'path': path})


class FileClaimsTests(unittest.TestCase):
    def test_three_same_host_create_only_jobs_are_pairwise_independent(self):
        rows = [upload(name) for name in ('a.zip', 'b.zip', 'c.zip')]
        for i, a in enumerate(rows):
            for k, b in enumerate(rows):
                self.assertEqual(j.compatible(a,b), i != k)

    def test_different_leaf_upload_and_download(self):
        a, b = upload('test.zip'), download('~/homelab-transfers/other.zip')
        self.assertTrue(j.compatible(a,b))
        self.assertTrue(j.compatible(b,a))

    def test_same_leaf_conflicts_across_host_and_alias(self):
        a = upload('test.zip')
        for b in (upload('test.zip','/other/test.zip','other'), download('/share/test.zip','qnap'),
                  upload('TEST.ZIP','/other/TEST.ZIP','qnap')):
            self.assertFalse(j.compatible(a,b))
            self.assertFalse(j.compatible(b,a))

    def test_parent_dependency_is_not_independent(self):
        a = upload('folder', '/tmp/folder')
        for b in (upload('a.zip','/tmp/folder/a.zip'), download('/tmp/folder/a.zip')):
            self.assertFalse(j.compatible(a,b))
            self.assertFalse(j.compatible(b,a))

    def test_malformed_approved_payload_is_never_parallelized(self):
        for raw in ('bad', '[]', '{}', json.dumps({'name':'test.zip','size':-1,'sha256':'a'*64}),
                    json.dumps({'name':'test.zip','size':True,'sha256':'a'*64}),
                    json.dumps({'name':'test.zip','size':1,'sha256':'a'*64,'path':'/a/../test.zip'}),
                    json.dumps({'name':'test.zip','size':1,'sha256':'a'*64,'path':'/a/other.zip'})):
            self.assertFalse(j.compatible(('same','file_upload',raw), upload('a.zip')))
        self.assertFalse(j.compatible(upload('a.zip'),('same','file_download','{}')))

    def test_unknown_families_leave_existing_policy_intact(self):
        a = upload('a.zip')
        for kind in ('shell','restart','file_page','coolify_batch_update','routine_volume_backup'):
            self.assertIsNone(j.compatible(a,('same',kind,'{}')))
        self.assertIsNone(j.compatible(download('/a/a.zip'),download('/a/b.zip')))


class AdmissionTests(unittest.TestCase):
    @staticmethod
    def independent(left, right):
        return left[1] != right[1]

    def test_idle_workers_preserve_first_claim_order(self):
        a, b = ('a', 'one'), ('b', 'two')
        self.assertEqual(j.next_eligible([], [a, b], 2, self.independent), a)
        self.assertEqual(j.admission_observation('a', [], [a, b], 2, self.independent)['reason'], 'ready_for_claim')
        seen = j.admission_observation('b', [], [a, b], 2, self.independent)
        self.assertEqual((seen['reason'], seen['blocking_action_id'], seen['queue_position']), ('earlier_ready', 'a', 2))

    def test_capacity_and_executing_counts(self):
        a, b, c = ('a', 'one'), ('b', 'two'), ('c', 'three')
        seen = j.admission_observation('c', [a, b], [c], 2, self.independent)
        self.assertEqual(seen, {'worker_capacity': 2, 'active_count': 2, 'queued_count': 1,
                                'state': 'queued', 'queue_position': 1, 'reason': 'worker_capacity'})
        self.assertIsNone(j.next_eligible([a, b], [c], 2, self.independent))
        self.assertEqual(j.admission_observation('b', [a, b], [c], 2, self.independent)['reason'], 'executing')

    def test_conflict_barrier_and_independent_bypass(self):
        active = [('running', 'one')]
        queued = [('blocked', 'one'), ('ready', 'two'), ('later', 'two')]
        self.assertEqual(j.next_eligible(active, queued, 2, self.independent), queued[1])
        for token, reason, blocker in [('blocked', 'active_conflict', 'running'),
                                       ('ready', 'ready_for_claim', None),
                                       ('later', 'earlier_conflict', 'ready')]:
            seen = j.admission_observation(token, active, queued, 2, self.independent)
            self.assertEqual((seen['reason'], seen.get('blocking_action_id')), (reason, blocker))

    def test_earlier_conflict_is_a_barrier_even_when_head_cannot_run(self):
        active = [('a', 'one')]
        queued = [('b', 'both'), ('c', 'two')]
        independent = lambda l, r: l[1] != r[1] and 'both' not in (l[1], r[1])
        self.assertIsNone(j.next_eligible(active, queued, 2, independent))
        seen = j.admission_observation('c', active, queued, 2, independent)
        self.assertEqual((seen['reason'], seen['blocking_action_id']), ('earlier_conflict', 'b'))

    def test_no_payloads_or_missing_identity(self):
        active = [('a', 'one', 'private payload')]
        queued = [('b', 'two', 'private payload')]
        self.assertNotIn('private payload', repr(j.admission_observation('b', active, queued, 2, self.independent)))
        self.assertIsNone(j.admission_observation('unknown', active, queued, 2, self.independent))

    def test_selection_parity_with_previous_worker_algorithm(self):
        import itertools
        # All pairwise compatibility matrices for five rows, with every
        # capacity/active split, including conflicts and FIFO barriers.
        rows = [(str(i),) for i in range(5)]
        pairs = list(itertools.combinations(range(5), 2))
        for bits in itertools.product((False, True), repeat=len(pairs)):
            allowed = {frozenset((str(a), str(b))) for (a, b), bit in zip(pairs, bits) if bit}
            independent = lambda a, b: frozenset((a[0], b[0])) in allowed
            for n in range(6):
                active, queued = rows[:n], rows[n:]
                for capacity in range(1, 5):
                    expected = None
                    if len(active) < capacity and queued:
                        if not active:
                            expected = queued[0]
                        else:
                            earlier = []
                            for candidate in queued:
                                if all(independent(candidate, other) for other in active + earlier):
                                    expected = candidate
                                    break
                                earlier.append(candidate)
                    self.assertEqual(j.next_eligible(active, queued, capacity, independent), expected)
                    if expected:
                        self.assertEqual(j.admission_observation(expected[0], active, queued, capacity, independent)['reason'], 'ready_for_claim')


if __name__ == '__main__': unittest.main()
