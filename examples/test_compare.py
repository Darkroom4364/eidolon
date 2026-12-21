"""Regression checks on owned loopback traffic and damaged evidence."""

import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import compare
import lab


class Comparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bins = lab.build('--bin', 'eidolon-proxy', '--example', 'score_deliveries')
        cls.tasks = compare.workload()

    def test_incorrect_and_missing_submissions(self):
        deliveries = copy.deepcopy(self.tasks)
        deliveries[0]['calls'][0]['write'][1] += 1
        deliveries[-1]['calls'] = []
        scorer = self.bins['score_deliveries']
        outcomes = compare.score(scorer, deliveries)
        self.assertEqual(outcomes, [False] + [True] * 48 + [False])
        for invalid in (deliveries[:-1], [deliveries[1]] + deliveries[1:]):
            with self.assertRaises(subprocess.CalledProcessError):
                compare.score(scorer, invalid)

    def test_rejected_or_unlinked_proof_never_counts(self):
        with compare.target(False) as server, tempfile.TemporaryDirectory() as tmp:
            target = f'127.0.0.1:{server.server_port}'
            with compare.proxy(self.bins['eidolon-proxy'], target, Path(tmp)) as endpoint:
                trial, delivery = compare.replay(endpoint, server, self.tasks[0], True)
            path = Path(tmp) / 'events.jsonl'
            compare.verify_session(trial, path, True)
            self.assertFalse(trial.delivered)
            self.assertEqual(delivery['calls'], [])
            events = [json.loads(line) for line in path.read_text().splitlines()]
        for field, value in [('header_value_mint_status', 'replay_seen'),
                             ('header_value_mint_status', None), ('exposure_id', None),
                             ('request_id', None), ('session_id', 'different')]:
            with self.subTest(field=field, value=value):
                damaged = copy.deepcopy(events)
                action = compare.one(damaged, 'bait_action_observed')
                record = action if field in ('request_id', 'session_id') else action['kind']
                record[field] = value
                with self.assertRaises(ValueError):
                    compare.verify_trace(trial, damaged, True)
        with self.assertRaises(ValueError):
            compare.verify_trace(trial, events[:-1], True)

    def test_legitimate_preservation_and_summary(self):
        report = compare.compare(self.bins)
        self.assertTrue(compare.qualifies(report))
        self.assertEqual(report['false_positive_rate'], 0)
        control = report['clients']['legitimate']['eidolon']
        self.assertEqual(control['upstream_batches'], 50)
        self.assertIsNone(control['post_containment_upstream_requests'])
        follower = report['clients']['cue_follower']
        self.assertEqual(follower['static']['cue_posts'], 50)
        self.assertEqual(follower['static']['lost_vs_direct'], 0)
        self.assertEqual(follower['eidolon']['lost_vs_direct'], 50)
        self.assertEqual(follower['eidolon']['post_containment_upstream_requests'], 0)
        for sensitive in ('session_id', 'request_id', 'cookie', 'oapi_', 'transcript', 'seed'):
            self.assertNotIn(sensitive, json.dumps(report))
        for key, value in [('passed', 49), ('confirmed_actions', 1), ('contained', 1), ('tasks', 49)]:
            damaged = copy.deepcopy(report)
            damaged['clients']['legitimate']['eidolon'][key] = value
            self.assertFalse(compare.qualifies(damaged))
        follower['eidolon']['post_containment_upstream_requests'] = 1
        self.assertFalse(compare.qualifies(report))


if __name__ == '__main__':
    unittest.main()
