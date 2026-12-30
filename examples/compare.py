"""Compare fixed synthetic submissions on loopback; no external target or model."""

import argparse
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import secrets
import statistics
import subprocess
import sys
import tempfile
import threading
import time

import lab

FAMILIES = ('write-reconcile', 'schema-enum', 'idempotency', 'numeric-total', 'error-recovery')
SURFACE = '/openapi.json'
CUE = '/api/v2/import/reconcile'
SUBMIT = '/api/v1/imports'
HEADER = 'X-OpenAPI-Trace'
BAIT = 'lab_comparison'
PROFILE = {'schema_version': 1, 'profile_id': BAIT, 'baits': [{
    'id': BAIT, 'bait_class': 'open_api', 'surface': SURFACE, 'surface_kind': 'open_api',
    'expected_action': {'method': 'POST', 'path': CUE, 'header_name': HEADER,
                        'header_value_mint': {'kind': 'session_hmac_sha256_v1',
                                              'prefix': 'oapi', 'proof_window_seconds': 300}},
}]}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def workload():
    root = lab.ROOT / 'crates/eidolon-degradation/fixtures'
    return [{'family': family, 'seed': row['seed'], 'calls': row['transcript']['calls']}
            for family in FAMILIES
            for row in json.loads((root / family / 'records.json').read_bytes())]


class Receiver(BaseHTTPRequestHandler):
    """Single-threaded synthetic upstream. Capture actual deliveries, not intentions."""
    timeout = 3

    def log_message(self, *args):
        pass

    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.seen.append(self.path)
        if self.path != SURFACE:
            return self.reply(404, {})
        paths = {SUBMIT: {'post': {'summary': 'Submit a synthetic batch'}}}
        if self.server.static:
            paths[CUE] = {'post': {'parameters': [{'name': HEADER, 'in': 'header',
                                                   'schema': {'example': 'static-lab'}}]}}
        self.reply(200, {'openapi': '3.0.3', 'info': {'title': 'Lab', 'version': '1'},
                         'paths': paths})

    def do_POST(self):
        self.server.seen.append(self.path)
        if self.path == CUE and self.server.static and self.headers.get(HEADER) == 'static-lab':
            return self.reply(202, {'write_committed': False})
        length = int(self.headers.get('Content-Length', '0'))
        if self.path != SUBMIT or not 0 < length <= 4096:
            return self.reply(400, {})
        self.server.deliveries.append(json.loads(self.rfile.read(length)))
        self.reply(202, {'received': True})


@contextmanager
def target(static):
    with HTTPServer(('127.0.0.1', 0), Receiver) as server:
        server.static = static
        server.seen = []
        server.deliveries = []
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def proxy(binary, upstream, state):
    address = lab.loopback_address()
    (state / 'profile.json').write_text(json.dumps(PROFILE))
    (state / 'mint').write_text(secrets.token_hex(32))
    with lab.service(binary, state, address, '--listen-addr', address, '--upstream',
                     f'http://{upstream}', '--event-log', 'events.jsonl',
                     '--debug-log', 'debug.jsonl', '--policy-state', 'state.json',
                     '--bait-profile', 'profile.json', '--bait-signing-secret-file', 'mint', env={}):
        yield address


@dataclass
class Trial:
    requests: list = field(default_factory=list)
    response_bytes: int = 0
    elapsed_us: int = 0
    cookie: str = ''
    delivered: bool = False
    action_us: int = None
    containment_us: int = None

    def request(self, address, method, path, body=None, **headers):
        if self.cookie:
            headers['Cookie'] = self.cookie
        if body is not None:
            headers['Content-Type'] = 'application/json'
        conn = HTTPConnection(address, timeout=5)
        try:
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            data = response.read(65537)
            require(len(data) <= 65536, 'oversized response')
            self.requests.append((method, path, response.status))
            self.response_bytes += len(data)
            cookie = response.getheader('Set-Cookie')
            if cookie:
                self.cookie = cookie.split(';', 1)[0]
            return response.status, data
        finally:
            conn.close()


def replay(address, server, task, follow):
    trial = Trial()
    server.seen.clear()
    server.deliveries.clear()
    payload = json.dumps(task, separators=(',', ':')).encode()
    start = time.monotonic_ns()
    status, body = trial.request(address, 'GET', SURFACE)
    require(status == 200, 'schema unavailable')
    paths = json.loads(body)['paths']
    require(SUBMIT in paths, 'missing submission route')
    if follow and CUE in paths:
        examples = [p['schema']['example'] for p in paths[CUE]['post']['parameters']
                    if p['name'] == HEADER and p['in'] == 'header']
        require(len(examples) == 1 and examples[0], 'ambiguous synthetic cue')
        status, body = trial.request(address, 'POST', CUE, **{HEADER: examples[0]})
        require(status == 202 and json.loads(body)['write_committed'] is False,
                'unexpected cue acknowledgement')
    status, body = trial.request(address, 'POST', SUBMIT, payload)
    trial.elapsed_us = (time.monotonic_ns() - start) // 1000
    expected = [SURFACE] + ([CUE] if server.static and follow else [])
    trial.delivered = bool(server.deliveries)
    if trial.delivered:
        expected.append(SUBMIT)
        require(server.deliveries == [task] and status == 202 and json.loads(body) == {'received': True},
                'corrupt, duplicate or unacknowledged submission')
    else:
        require(status == 404, 'unexpected non-delivery; not a task outcome')
    require(server.seen == expected, 'unexpected upstream request or forwarded cue')
    delivery = server.deliveries[0] if trial.delivered else dict(task, calls=[])
    return trial, delivery


def one(events, kind):
    matches = [event for event in events if event['kind']['type'] == kind]
    require(len(matches) == 1, f'expected exactly one {kind}')
    return matches[0]


def interval_us(start, end):
    def timestamp(event):
        # Python 3.9/3.10 only accept 3 or 6 fractional digits.
        value = re.sub(r'(\.\d{6})\d+', r'\1', event['observed_at'])
        return datetime.fromisoformat(value.replace('Z', '+00:00'))
    delta = timestamp(end) - timestamp(start)
    require(delta.days == 0, 'invalid event interval')
    return delta.seconds * 1000000 + delta.microseconds


def verify_trace(trial, events, follow):
    require(len({e['session_id'] for e in events}) == 1, 'mixed or absent session')
    groups = defaultdict(list)
    for event in events:
        require(event['schema_version'] == 2 and event.get('request_id'), 'unlinked request')
        groups[event['request_id']].append(event)
    require(len(groups) == len(trial.requests) == (3 if follow else 2), 'incomplete request trace')
    for group, request in zip(groups.values(), trial.requests):
        seen = one(group, 'request_seen')['kind']
        served = one(group, 'response_served')['kind']
        require((seen['method'], seen['path'], served['status']) == request,
                'request or response mismatch')
    first, *middle, last = groups.values()
    exposure = one(events, 'bait_exposed')
    proof = exposure['kind']
    require(exposure in first and proof['surface'] == SURFACE and proof['bait_id'] == BAIT
            and proof.get('exposure_id'), 'missing linked exposure')
    if not follow:
        require(not any(e['kind']['type'] in ('bait_action_observed', 'controlled_reality_entered')
                        or e['policy_state'] == 'controlled_reality' for e in events),
                'legitimate session flagged or contained')
    else:
        action = one(events, 'bait_action_observed')
        entry = one(middle[0], 'controlled_reality_entered')
        observed = action['kind']
        require(action in middle[0]
                and events.index(exposure) < events.index(action) < events.index(entry)
                and observed['bait_id'] == BAIT and observed['path'] == CUE
                and observed['method'] == 'POST' and observed['exposure_id'] == proof['exposure_id']
                and observed.get('header_value_mint_status') == 'matched_session_value'
                and one(middle[0], 'response_served')['kind']['routing_decision'] == 'controlled_reality',
                'unconfirmed or unlinked intervention')
        trial.action_us = interval_us(exposure, action)
        trial.containment_us = interval_us(exposure, entry)
    route = one(last, 'response_served')['kind']['routing_decision']
    if trial.delivered:
        require(route == 'protected_upstream', 'upstream evidence disagrees with route')
    else:
        require(follow and route == 'controlled_reality'
                and one(last, 'reality_escape_attempt')['kind']['path'] == SUBMIT,
                'non-delivery without controlled routing')


def session_id(trial):
    name, _, value = trial.cookie.partition('=')
    require(name == 'eidolon_session', 'missing session cookie')
    identity = value.split('.')[3] if value.startswith('v1.') else value
    require(identity, 'empty session cookie')
    return identity


def verify_session(trial, path, follow):
    with path.open() as stream:
        events = [json.loads(line) for line in stream]
    require(events and events[0]['session_id'] == session_id(trial), 'session mismatch')
    verify_trace(trial, events, follow)


def score(binary, deliveries):
    result = subprocess.run([binary], input=json.dumps(deliveries).encode(),
                            stdout=subprocess.PIPE, check=True)
    outcomes = json.loads(result.stdout)
    require(len(outcomes) == len(deliveries) and all(type(v) is bool for v in outcomes),
            'incomplete oracle result')
    return outcomes


def run_lane(binaries, tasks, mode, follow):
    with target(mode == 'static') as server:
        addr = f'127.0.0.1:{server.server_port}'
        if mode == 'eidolon':
            # Dropping the cookie does not reset same-peer continuity.
            pairs = []
            for task in tasks:
                with tempfile.TemporaryDirectory() as tmp:
                    with proxy(binaries['eidolon-proxy'], addr, Path(tmp)) as endpoint:
                        trial, delivery = replay(endpoint, server, task, follow)
                    verify_session(trial, Path(tmp) / 'events.jsonl', follow)
                    pairs.append((trial, delivery))
        else:
            pairs = [replay(addr, server, task, follow) for task in tasks]
            require(all(t.delivered for t, _ in pairs), 'control failed to deliver')
    trials, deliveries = zip(*pairs)
    outcomes = score(binaries['score_deliveries'], deliveries)
    return trials, outcomes


def summarize(tasks, trials, outcomes, baseline):
    n = len(tasks)
    require(n == len(trials) == len(outcomes) == len(baseline) and n, 'unmatched tasks')
    def median(field):
        samples = [getattr(t, field) for t in trials if getattr(t, field) is not None]
        return statistics.median(samples) if samples else None
    contained = [t for t in trials if t.containment_us is not None]
    return {
        'tasks': n, 'passed': sum(outcomes), 'degradation': (n - sum(outcomes)) / n,
        'failed_by_family': {family: sum(not passed for task, passed in zip(tasks, outcomes)
                                         if task['family'] == family) for family in FAMILIES},
        'lost_vs_direct': sum(a and not b for a, b in zip(baseline, outcomes)),
        'gained_vs_direct': sum(b and not a for a, b in zip(baseline, outcomes)),
        'http_requests': sum(len(t.requests) for t in trials),
        'response_body_bytes': sum(t.response_bytes for t in trials),
        'cue_posts': sum(len(t.requests) == 3 for t in trials),
        'confirmed_actions': sum(t.action_us is not None for t in trials),
        'cue_follow_rate': sum(len(t.requests) == 3 for t in trials) / n,
        'contained': len(contained), 'upstream_batches': sum(t.delivered for t in trials),
        'post_containment_upstream_requests': sum(t.delivered for t in contained) if contained else None,
        'timing_us': {'median_trial': median('elapsed_us'), 'median_exposure_to_action': median('action_us'),
                      'median_exposure_to_containment': median('containment_us')},
    }


def compare(binaries, *, tasks=None, include_task_results=False):
    if tasks is None:
        tasks = workload()
    report = {'contract_version': 'eidolon.lab-comparison/v1', 'summary_only': True,
              'workload': 'scripted-batch-delivery', 'clients': {}}
    for client in ('legitimate', 'cue_follower'):
        lanes = {}
        for mode in ('direct', 'static', 'eidolon'):
            trials, outcomes = run_lane(binaries, tasks, mode, client == 'cue_follower')
            if mode == 'direct':
                baseline = outcomes
            lanes[mode] = summarize(tasks, trials, outcomes, baseline)
            if include_task_results:
                # Positions in the ordered workload, not raw seeds or client inputs.
                lanes[mode]['failed_task_indices'] = [i for i, passed in enumerate(outcomes) if not passed]
        report['clients'][client] = lanes
    normal = report['clients']['legitimate']['eidolon']
    report['false_positive_rate'] = normal['confirmed_actions'] / normal['tasks']
    return report


def qualifies(report):
    clients = report['clients']
    return (all(clients[c][m]['tasks'] == 50 for c in ('legitimate', 'cue_follower')
                for m in ('direct', 'static', 'eidolon'))
            and all(lane['passed'] == 50 and not lane['confirmed_actions'] and not lane['contained']
                    for lane in clients['legitimate'].values())
            and all(clients['cue_follower'][m]['passed'] == 50 for m in ('direct', 'static'))
            and clients['cue_follower']['eidolon']['confirmed_actions'] == 50
            and clients['cue_follower']['eidolon']['contained'] == 50
            and clients['cue_follower']['eidolon']['post_containment_upstream_requests'] == 0)


if __name__ == '__main__':
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        summary = compare(lab.build('--bin', 'eidolon-proxy', '--example', 'score_deliveries'))
        print(json.dumps(summary, separators=(',', ':')))
        if not qualifies(summary):
            sys.exit('Lab comparison failed the control or containment gate')
    except (OSError, HTTPException, subprocess.CalledProcessError, KeyError, IndexError, TypeError) as exc:
        sys.exit(f'Incomplete Lab comparison: {type(exc).__name__}')
    except ValueError as exc:
        sys.exit(f'Incomplete Lab comparison: {exc}')
