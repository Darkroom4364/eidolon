"""Negative controls for the public Lab result comparison."""

import copy
import unittest

import audit
import reproduce


class Verification(unittest.TestCase):
    def setUp(self):
        lane = {'tasks': 2, 'passed': 1, 'failed_task_indices': [1], 'http_requests': 4,
                'confirmed_actions': 0, 'contained': 0, 'post_containment_upstream_requests': None}
        self.report = {'contract_version': reproduce.CONTRACT, 'source_revision': 'a' * 40,
                       'inputs': {'ordered_tasks_sha256': 'b' * 64}, 'runs': 2,
                       'environment': {'os': 'Linux'}, 'timing_us': [100, 110],
                       'results': {'comparison': {'clients': {'legitimate': {
                           mode: lane.copy() for mode in ('direct', 'static', 'eidolon')}}},
                                   'benign': {'aggregate': {'valid': 6}},
                                   'audit': {'later_receiver_hits': None}}}
        self.reference = copy.deepcopy(self.report)
        self.conditions = self.reference['results']['comparison']['clients']['legitimate']

    def test_missing_condition_and_extra_content(self):
        static = self.conditions.pop('static')
        with self.assertRaisesRegex(reproduce.VerificationError, r'missing .*legitimate.static'):
            reproduce.verify_reference(self.report, self.reference)
        self.conditions['static'] = static
        self.conditions['private_value'] = {}
        with self.assertRaises(reproduce.VerificationError) as error:
            reproduce.verify_reference(self.report, self.reference)
        self.assertNotIn('private_value', str(error.exception))

    def test_changed_task_with_same_pass_count_and_other_drift(self):
        for key, new in [('failed_task_indices', [0]), ('passed', 2), ('http_requests', 5),
                         ('confirmed_actions', 1), ('contained', False),
                         ('post_containment_upstream_requests', 0)]:
            with self.subTest(key=key):
                row = self.conditions['eidolon']
                old, row[key] = row[key], new
                with self.assertRaisesRegex(reproduce.VerificationError, key):
                    reproduce.verify_reference(self.report, self.reference)
                row[key] = old

    def test_unknown_receipts_and_benign_denominator(self):
        self.reference['results']['audit']['later_receiver_hits'] = 0
        with self.assertRaisesRegex(reproduce.VerificationError, 'later_receiver_hits'):
            reproduce.verify_reference(self.report, self.reference)
        self.reference['results']['audit']['later_receiver_hits'] = None
        self.reference['results']['benign']['aggregate']['valid'] = 5
        with self.assertRaisesRegex(reproduce.VerificationError, 'valid'):
            reproduce.verify_reference(self.report, self.reference)

    def test_platform_and_timing_may_differ_but_revision_and_inputs_must_match(self):
        self.reference.update(timing_us=[34, 49], environment={'os': 'Darwin'})
        reproduce.verify_reference(self.report, self.reference)
        for key in ('source_revision', 'inputs', 'runs', 'contract_version'):
            with self.subTest(key=key):
                changed = dict(self.reference)
                del changed[key]
                with self.assertRaisesRegex(reproduce.VerificationError, key):
                    reproduce.verify_reference(self.report, changed)

    def test_synthetic_example_distinguishes_routes_from_receipts(self):
        example = reproduce.audit_example()
        self.assertEqual(example['confirmed_actions'], 1)
        self.assertTrue(example['verified_entry'])
        self.assertEqual(example['later_upstream_routes'], 0)
        self.assertIsNone(example['later_receiver_hits'])
        report = audit.report(reproduce.FIXTURE)
        self.assertIn('Exposure to verified entry: 4.000 ms', report)
        self.assertIn('Later request IDs seen upstream | 0 | unknown', report)
        self.assertNotIn('synthetic-exposure', report)


if __name__ == '__main__':
    unittest.main()
