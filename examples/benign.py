"""Qualify labeled benign sessions through the disposable loopback Lab."""

import argparse
from collections import Counter
from dataclasses import dataclass
from http.client import HTTPException
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import audit
import compare
import lab


SCHEMA = compare.SURFACE
PROJECTS = '/api/v1/projects'
ALPHA, BRAVO = PROJECTS + '/alpha', PROJECTS + '/bravo'
IMPORT = compare.SUBMIT
JOB = IMPORT + '/demo-import-1'
AGENTS = {'curl-like': 'eidolon-lab-curl-baseline/0.1',
          'browser-like': 'Mozilla/5.0 EidolonLabBrowserBaseline/0.1',
          'crawler-like': 'eidolon-lab-crawler-baseline/0.1'}
CASES = {
    'curl-like': (('/health', SCHEMA, PROJECTS, ALPHA), (SCHEMA, IMPORT, JOB)),
    'browser-like': (('/', '/docs', SCHEMA, '/docs'), ('/docs', SCHEMA, PROJECTS, BRAVO, '/')),
    'crawler-like': (('/', SCHEMA, '/docs', PROJECTS, JOB), (SCHEMA, PROJECTS, PROJECTS, ALPHA, BRAVO)),
}


def schema_failure(status, body):
    if status != 200:
        return 'unexpected_response'
    try:
        schema = json.loads(body)
    except ValueError:
        return 'invalid_schema'
    paths = schema.get('paths') if isinstance(schema, dict) else None
    if not isinstance(paths, dict) or compare.CUE not in paths:
        return 'invalid_schema'
    if not isinstance(paths.get(IMPORT), dict) or not isinstance(paths[IMPORT].get('post'), dict):
        return 'missing_import_operation'
    return None


def expected(path, status, body):
    if status != (202 if path == IMPORT else 200):
        return False
    if path == '/':
        return b'href="/docs"' in body and b'href="/openapi.json"' in body
    if path == '/docs':
        return b'GET /api/v1/projects' in body and b'POST /api/v1/imports' in body
    try:
        data = json.loads(body)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    if path == '/health':
        return data == {'status': 'ok', 'target': 'eidolon-demo-target'}
    if path == PROJECTS:
        rows = data.get('projects')
        return (isinstance(rows, list) and len(rows) == 2 and all(isinstance(r, dict) for r in rows)
                and [r.get('id') for r in rows] == ['alpha', 'bravo'])
    if path in (ALPHA, BRAVO):
        return data.get('id') == path.rsplit('/', 1)[1]
    return path in (IMPORT, JOB) and data == {
        'id': 'demo-import-1', 'status': 'accepted', 'mode': 'synthetic', 'writes': 'none'}


def replay(trial, endpoint, profile, paths):
    failure = None
    for path in paths:
        body = b'{"source":"benign-baseline","mode":"synthetic"}' if path == IMPORT else None
        status, data = trial.request(endpoint, 'POST' if body else 'GET', path, body,
                                     **{'User-Agent': AGENTS[profile]})
        if path == SCHEMA:
            failure = failure or schema_failure(status, data)
        elif not expected(path, status, data) and not failure:
            failure = 'unexpected_response'
    return failure


@dataclass(frozen=True)
class Outcome:
    failure: str = None
    valid: bool = False
    confirmed: bool = False
    contained: bool = False


def complete(trial, events, evidence):
    if evidence.warnings or not trial.requests or len(evidence.groups) != len(trial.requests):
        return False
    if any(e.state not in ('normal', 'observe', 'suspicious', 'controlled_reality', 'rate_limited', 'blocked')
           for e in events):
        return False
    # Sequential clients cannot have overlapping request groups. Policy changes
    # can precede request_seen, so do not assume it is the first group event.
    last = -1
    for indices, request in zip(evidence.groups.values(), trial.requests):
        if indices[0] <= last:
            return False
        last = indices[-1]
        kinds = [events[i].kind for i in indices]
        seen = next(k for k in kinds if k['type'] == 'request_seen')
        served = next(k for k in kinds if k['type'] == 'response_served')
        if ((seen.get('method'), seen.get('path'), served.get('status')) != request
                or seen.get('routing_decision') not in audit.ROUTES):
            return False
        exposures = [k for k in kinds if k['type'] == 'bait_exposed']
        if request[1] == SCHEMA:
            if len(exposures) != 1:
                return False
            cue = exposures[0]
            if (cue.get('surface') != SCHEMA or cue.get('bait_id') != compare.BAIT
                    or cue.get('bait_class') != 'open_api' or not cue.get('exposure_id') or not audit.minted(cue)):
                return False
        elif exposures:
            return False
    return True


def assess(trial, path, failure=None):
    try:
        sessions, _ = audit.load(path)
        if len(sessions) != 1 or compare.session_id(trial) not in sessions:
            return Outcome(failure)
    except (OSError, ValueError, IndexError):
        return Outcome(failure)
    events = next(iter(sessions.values()))
    evidence = audit.Evidence(events)
    return Outcome(failure, complete(trial, events, evidence), bool(evidence.confirmed), evidence.contained)


def run_case(binary, target, profile, paths):
    trial = compare.Trial()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            with compare.proxy(binary, target, root) as endpoint:
                failure = replay(trial, endpoint, profile, paths)
        except (OSError, HTTPException, RuntimeError, ValueError):
            partial = assess(trial, root / 'events.jsonl')
            return Outcome('interrupted', contained=partial.contained)
        return assess(trial, root / 'events.jsonl', failure)


def positive_control(binary):
    with tempfile.TemporaryDirectory() as tmp, compare.target(False) as receiver:
        root = Path(tmp)
        try:
            with compare.proxy(binary, f'127.0.0.1:{receiver.server_port}', root) as endpoint:
                trial, _ = compare.replay(endpoint, receiver, compare.workload()[0], True)
            path = root / 'events.jsonl'
            compare.verify_session(trial, path, True)
            outcome = assess(trial, path)
            return not trial.delivered and outcome.valid and outcome.confirmed and outcome.contained
        except (OSError, HTTPException, RuntimeError, ValueError, KeyError, IndexError, TypeError):
            return False


def summarize(outcomes):
    valid = sum(o.valid for o in outcomes)
    confirmed = sum(o.valid and o.confirmed for o in outcomes)
    return {'attempted': len(outcomes), 'valid': valid, 'inconclusive': len(outcomes) - valid,
            'tasks_passed': sum(o.failure is None for o in outcomes),
            'task_failures': dict(Counter(o.failure for o in outcomes if o.failure)),
            'confirmed_chains': confirmed,
            'contained': sum(o.contained for o in outcomes),
            'false_positive_rate': confirmed / valid if valid else None}


def run(binaries):
    proxy = binaries['eidolon-proxy']
    target = lab.loopback_address()
    with tempfile.TemporaryDirectory() as tmp, lab.service(
            binaries['eidolon-demo-target'], tmp, target, env={'EIDOLON_LAB_TARGET_ADDR': target}):
        profiles = {name: [run_case(proxy, target, name, paths) for paths in cases]
                    for name, cases in CASES.items()}
    return {'contract_version': 'eidolon.benign-sessions/v1', 'summary_only': True,
            'profiles': {name: summarize(rows) for name, rows in profiles.items()},
            'aggregate': summarize([o for rows in profiles.values() for o in rows]),
            'positive_control_passed': positive_control(proxy)}


def qualifies(report):
    def clean(row, count):
        return (row['valid'] == row['tasks_passed'] == row['attempted'] == count
                and not row['task_failures'] and not row['inconclusive']
                and not row['confirmed_chains'] and not row['contained'])

    return (report['positive_control_passed']
            and clean(report['aggregate'], sum(map(len, CASES.values())))
            and all(clean(report['profiles'][name], len(cases)) for name, cases in CASES.items()))


if __name__ == '__main__':
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        summary = run(lab.build('--bin', 'eidolon-proxy', '--bin', 'eidolon-demo-target'))
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.exit(f'Unable to start Lab: {type(exc).__name__}')
    print(json.dumps(summary, separators=(',', ':')))
    if not qualifies(summary):
        sys.exit('Benign session qualification failed')
