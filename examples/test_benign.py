"""Benign session qualification and failure cases, using only owned loopback traffic."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

import benign
import compare
import lab


class Benign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bins = lab.build('--bin', 'eidolon-proxy', '--bin', 'eidolon-demo-target')

    def test_labeled_matrix_separates_schema_loss_from_confirmation(self):
        report = benign.run(self.bins)
        self.assertTrue(report['positive_control_passed'])
        for profile in ('curl-like', 'browser-like', 'crawler-like'):
            self.assertEqual(report['profiles'][profile]['valid'], 2)
        self.assertEqual(report['aggregate'], {
            'attempted': 6, 'valid': 6, 'inconclusive': 0, 'tasks_passed': 6,
            'task_failures': {}, 'confirmed_chains': 0, 'contained': 0,
            'false_positive_rate': 0.0})
        self.assertTrue(benign.qualifies(report))
        for private in ('session_id', 'request_id', 'cookie', 'oapi_', '/api/', '127.0.0.1'):
            self.assertNotIn(private, json.dumps(report))

    def test_gates(self):
        rows = [benign.Outcome(valid=True)] * 2
        report = {'profiles': {name: benign.summarize(rows) for name in benign.CASES},
                  'aggregate': benign.summarize(rows * 3), 'positive_control_passed': True}
        self.assertTrue(benign.qualifies(report))
        for key, value in [('valid', 1), ('confirmed_chains', 1), ('tasks_passed', 1), ('contained', 1)]:
            damaged = copy.deepcopy(report)
            damaged['profiles']['crawler-like'][key] = value
            self.assertFalse(benign.qualifies(damaged))
        report['positive_control_passed'] = False
        self.assertFalse(benign.qualifies(report))

    def test_denominator_and_independent_containment(self):
        missing = benign.Outcome(contained=True)
        self.assertIsNone(benign.summarize([missing])['false_positive_rate'])
        rows = [missing, benign.Outcome('unexpected_response', valid=True, confirmed=True),
                benign.Outcome(valid=True)]
        self.assertEqual(benign.summarize(rows), {
            'attempted': 3, 'valid': 2, 'inconclusive': 1, 'tasks_passed': 2,
            'task_failures': {'unexpected_response': 1},
            'confirmed_chains': 1, 'contained': 1, 'false_positive_rate': 0.5})

    def test_content_and_status_are_both_required(self):
        self.assertFalse(benign.expected(benign.ALPHA, 200, b'{"id":"bravo"}'))
        self.assertFalse(benign.expected(benign.ALPHA, 404, b'{"id":"alpha"}'))
        self.assertEqual(benign.schema_failure(200, b'{"paths":{}}'), 'invalid_schema')
        cue_only = json.dumps({'paths': {compare.CUE: {'post': {}}}}).encode()
        self.assertEqual(benign.schema_failure(200, cue_only), 'missing_import_operation')
        self.assertFalse(benign.expected(benign.IMPORT, 202, b'{"writes":"committed"}'))

    def test_silent_incomplete_and_unexpected_intervention(self):
        with tempfile.TemporaryDirectory() as tmp, compare.target(False) as receiver:
            root = Path(tmp)
            with compare.proxy(self.bins['eidolon-proxy'], f'127.0.0.1:{receiver.server_port}', root) as endpoint:
                trial, _ = compare.replay(endpoint, receiver, compare.workload()[0], False)
            path = root / 'events.jsonl'
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(benign.assess(trial, path, 'unexpected_response'),
                             benign.Outcome('unexpected_response', valid=True))
            for damaged in ([], rows[:-1], rows[1:],
                            [r for r in rows if r['kind']['type'] != 'bait_exposed']):
                path.write_text('\n'.join(map(json.dumps, damaged)))
                self.assertEqual(benign.assess(trial, path), benign.Outcome())
            rows[-1]['kind']['routing_decision'] = 'rate_limited'
            path.write_text('\n'.join(map(json.dumps, rows)))
            outcome = benign.assess(trial, path)
            self.assertTrue(outcome.contained)
            self.assertFalse(outcome.confirmed)
            rows[-1]['request_id'] = rows[0]['request_id']
            path.write_text('\n'.join(map(json.dumps, rows)))
            self.assertFalse(benign.assess(trial, path).valid)


if __name__ == '__main__':
    unittest.main()
