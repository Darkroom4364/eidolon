import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import audit
import compare
import lab


class Audit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.events = Path(tmp.name) / 'private_filename'
        self.hits = Path(tmp.name) / 'private_receiver'
        mint = dict(kind='session_hmac_sha256_v1', header_name='private_header', prefix='private_token')
        link = dict(bait_id='private_bait', bait_class='open_api',
                    exposure_id='private_exposure', header_value_mint=mint)
        self.rows = []

        def add(request, name, **fields):
            self.rows.append(dict(schema_version=2, session_id='private_session',
                                  request_id=f'private_request_{request}',
                                  observed_at=f'2026-12-01T00:00:00.{len(self.rows):03}Z',
                                  kind=dict(type=name, **fields)))

        add(1, 'request_seen', method='GET', path='/private_surface')
        add(1, 'bait_exposed', surface='/private_surface', **link)
        add(1, 'response_served', status=200, routing_decision='rewritten_upstream')
        add(2, 'request_seen', method='POST', path='/private_action', routing_decision='eidolon_owned')
        add(2, 'bait_action_observed', method='POST', path='/private_action',
            header_value_mint_status='matched_session_value', **link)
        add(2, 'controlled_reality_entered', reason='private_payload')
        add(2, 'response_served', status=202, routing_decision='controlled_reality')
        add(3, 'request_seen', method='GET', path='/private_later')
        add(3, 'response_served', status=404, routing_decision='controlled_reality')

    def run_cli(self, *args):
        return subprocess.run([sys.executable, audit.__file__, self.events, *args],
                              text=True, capture_output=True)

    def render(self, rows, receiver=None):
        self.events.write_text('\n'.join(map(json.dumps, rows)))
        result = audit.report(self.events, receiver)
        self.assertNotIn('private_', result)
        return result

    def test_cli_timeline_and_receiver(self):
        self.render(self.rows)
        self.hits.write_text(json.dumps({'request_id': 'private_request_1'}))
        run = self.run_cli('--receiver', self.hits)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn('private_', run.stdout + run.stderr)
        self.assertIn('R2 | `bait_action_observed` | E2 linked, mint confirmed', run.stdout)
        self.assertIn('Exposure to verified entry: 4.000 ms', run.stdout)
        self.assertIn('Later request IDs seen upstream | 0 | 0', run.stdout)
        self.hits.write_text('{"request_id":"private_foreign"}')
        self.assertIn('upstream | 0 | unknown', self.render(self.rows, self.hits))
        self.rows[-1]['kind']['routing_decision'] = 'protected_upstream'
        self.assertIn('routes after entry: 1 of 1', self.render(self.rows))

    def test_unverified_proof(self):
        for field, value in [('header_value_mint_status', 'replay_seen'),
                             ('header_value_mint_status', 'expired_session_value'),
                             ('header_value_mint_status', None), ('header_value_mint', None),
                             ('bait_class', None), ('bait_class', 'docs'),
                             ('bait_id', 'other'), ('path', '/other'), ('exposure_id', None)]:
            with self.subTest(field=field, value=value):
                rows = copy.deepcopy(self.rows)
                rows[4]['kind'][field] = value
                self.assertIn('Mint-confirmed sessions | 50/50 | 0/1', self.render(rows))
        for rows in (self.rows[:2] + self.rows[1:], self.rows[:5] + self.rows[4:],
                     self.rows[:1] + self.rows[2:], self.rows[:6], self.rows[3:] + self.rows[:3]):
            self.assertIn('`bait_action_observed` | unverified', self.render(rows))
        self.rows[4]['request_id'] = None
        self.assertIn('? | `bait_action_observed` | unverified', self.render(self.rows))

    def test_matching_non_string_links_are_malformed(self):
        for pair in (((0, 'path'), (1, 'surface')), ((3, 'method'), (4, 'method')),
                     ((3, 'path'), (4, 'path'))):
            with self.subTest(pair=pair):
                rows = copy.deepcopy(self.rows)
                for index, key in pair:
                    rows[index]['kind'][key] = ['private_value']
                self.events.write_text('\n'.join(map(json.dumps, rows)))
                run = self.run_cli()
                self.assertEqual(run.returncode, 1)
                self.assertEqual(run.stdout, '')
                self.assertIn('invalid v2 event', run.stderr)
                self.assertNotIn('private_', run.stderr)

    def test_unverified_action_route_cannot_confirm_entry(self):
        for route in ('protected_upstream', 'rewritten_upstream', 'rate_limited', None):
            with self.subTest(route=route):
                self.rows[3]['kind']['routing_decision'] = route
                result = self.render(self.rows)
                self.assertIn('Mint-confirmed sessions | 50/50 | 0/1', result)
                self.assertIn('Confirmed entry with controlled response | 50/50 | 0/1', result)

    def test_benign_and_cross_session(self):
        self.assertIn('Mint-confirmed sessions | 50/50 | 0/1', self.render(self.rows[:3]))
        for row in self.rows[:3]:
            row['session_id'] = 'private_other_session'
        result = self.render(self.rows)
        self.assertIn('Mint-confirmed sessions | 50/50 | 0/2', result)
        self.assertIn('## Session 2', result)

    def test_action_is_not_a_controlled_response(self):
        self.rows[6]['kind']['routing_decision'] = 'protected_upstream'
        result = self.render(self.rows)
        self.assertIn('Mint-confirmed sessions | 50/50 | 1/1', result)
        self.assertIn('Confirmed entry with controlled response | 50/50 | 0/1', result)
        self.assertIn('Entry lacks a controlled response', result)

    def test_diagnostics_never_echo_inputs(self):
        for data in (None, b'', b'private_payload', b'\xff', b'{"a":1,"a":2}',
                     b'{"schema_version":1}', b'[]'):
            if data is not None:
                self.events.write_bytes(data)
            run = self.run_cli()
            self.assertEqual(run.returncode, 1)
            self.assertEqual(run.stdout, '')
            self.assertNotIn('private_', run.stderr)
        self.rows[0]['kind']['type'] = 'private_token'
        self.events.write_text(json.dumps(self.rows[0]))
        run = self.run_cli()
        self.assertNotIn('private_', run.stderr)
        self.assertEqual(run.returncode, 1)
        run = self.run_cli('--private_token')
        self.assertNotIn('private_', run.stderr)
        self.assertEqual(run.returncode, 2)
        self.render(self.rows[1:])
        self.hits.write_text('{"request_id":null}')
        run = self.run_cli('--receiver', self.hits)
        self.assertEqual(run.returncode, 1)
        self.assertIn('receiver:1:', run.stderr)
        self.assertNotIn('private_', run.stderr)

    def test_loopback_and_damaged_evidence(self):
        binaries = lab.build('--bin', 'eidolon-proxy')
        with tempfile.TemporaryDirectory() as tmp, compare.target(False) as server:
            root = Path(tmp)
            target = f'127.0.0.1:{server.server_port}'
            with compare.proxy(binaries['eidolon-proxy'], target, root) as endpoint:
                compare.replay(endpoint, server, compare.workload()[0], True)
            path = root / 'events.jsonl'
            result = audit.report(path)
            self.assertNotIn('Warning', result)
            self.assertIn('50/50 | 1/1', result)
            self.assertIn('upstream | 0 | unknown', result)
            events = [json.loads(line) for line in path.read_text().splitlines()]
            last = events[-1]['request_id']
            self.assertNotIn(last, result)
            receiver = root / 'hits.jsonl'
            receiver.write_text(json.dumps({'request_id': last}))
            result = audit.report(path, receiver)
            self.assertIn('Independent upstream hit', result)
            self.assertIn('upstream | 0 | 1', result)
            action = compare.one(events, 'bait_action_observed')
            action['kind']['exposure_id'] = 'unrelated'
            path.write_text('\n'.join(map(json.dumps, events[:-1])))
            result = audit.report(path)
            self.assertIn('action lacks', result)
            self.assertIn('missing, duplicate', result)
            self.assertIn('34.244 ms | n/a', result)
            path.write_text('{')
            with self.assertRaisesRegex(ValueError, ':1:'):
                audit.report(path)


if __name__ == '__main__':
    unittest.main()
