"""Qualify two fresh loopback runs and emit one shareable Lab result."""

import argparse
import hashlib
from http.client import HTTPException
import json
from pathlib import Path
import platform
import subprocess
import sys

import audit
import benign
import compare
import lab


CONTRACT = 'eidolon.lab-results/v1'
FIXTURE = lab.ROOT / 'examples/fixtures/audit-v2.jsonl'
BUILD = ('--bin', 'eidolon-proxy', '--bin', 'eidolon-demo-target', '--example', 'score_deliveries')


class VerificationError(ValueError):
    pass


def command(*args):
    return subprocess.check_output(args, cwd=lab.ROOT, text=True, stderr=subprocess.DEVNULL).strip()


def revision():
    if command('git', 'status', '--porcelain', '--untracked-files=normal'):
        raise VerificationError('use a clean checkout and redirect output outside the repository')
    return command('git', 'rev-parse', '--verify', 'HEAD')


def digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def audit_example():
    sessions, _ = audit.load(FIXTURE)
    if len(sessions) != 1:
        raise VerificationError('expected a single synthetic audit session')
    events = next(iter(sessions.values()))
    evidence = audit.Evidence(events)
    if (evidence.warnings or len(evidence.confirmed) != 1 or evidence.latency != 4.0
            or len(evidence.later) != 1 or evidence.routes & evidence.later):
        raise VerificationError('unexpected synthetic audit evidence')
    return {'event_schema_version': 2, 'events': len(events), 'sessions': len(sessions),
            'confirmed_actions': len(evidence.confirmed), 'verified_entry': evidence.latency is not None,
            'later_requests': len(evidence.later), 'later_upstream_routes': len(evidence.routes & evidence.later),
            'later_receiver_hits': None}  # Deliberately no independent receiver file.


def measure(binaries, tasks):
    comparison = compare.compare(binaries, tasks=tasks, include_task_results=True)
    if not compare.qualifies(comparison):
        raise VerificationError('matched comparison failed qualification')
    sessions = benign.run(binaries)
    if not benign.qualifies(sessions):
        raise VerificationError('benign sessions failed qualification')
    timing = {client: {mode: lane.pop('timing_us') for mode, lane in modes.items()}
              for client, modes in comparison['clients'].items()}
    return {'comparison': comparison, 'benign': sessions, 'audit': audit_example()}, timing


def check_equal(expected, actual, field='results'):
    # Only report keys from the locally generated result, never reference values.
    if type(expected) is not type(actual):
        raise VerificationError(f'type mismatch at {field}')
    if isinstance(expected, dict):
        for key, value in expected.items():
            if key not in actual:
                raise VerificationError(f'missing {field}.{key}')
            check_equal(value, actual[key], f'{field}.{key}')
        if len(expected) != len(actual):
            raise VerificationError(f'unexpected fields at {field}')
    elif isinstance(expected, list):
        if len(expected) != len(actual):
            raise VerificationError(f'length mismatch at {field}')
        for i, (left, right) in enumerate(zip(expected, actual)):
            check_equal(left, right, f'{field}[{i}]')
    elif expected != actual:
        raise VerificationError(f'value mismatch at {field}')


def verify_reference(report, reference):
    if not isinstance(reference, dict):
        raise VerificationError('expected a Lab result object')
    for key in ('contract_version', 'source_revision', 'inputs', 'runs', 'results'):
        check_equal(report[key], reference.get(key), key)


def reproduce():
    head = revision()
    tasks = compare.workload()
    inputs = {'ordered_tasks_sha256': digest(tasks), 'tasks_per_condition': len(tasks),
              'proxy_profile_sha256': digest(compare.PROFILE),
              'benign_cases_sha256': digest([benign.CASES, benign.AGENTS]),
              'audit_fixture_sha256': hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
              'cargo_lock_sha256': hashlib.sha256((lab.ROOT / 'Cargo.lock').read_bytes()).hexdigest()}
    environment = {'os': platform.system(), 'architecture': platform.machine(),
                   'python': platform.python_version(), 'rustc': command('rustc', '--version').split()[1],
                   'cargo': command('cargo', '--version').split()[1]}
    binaries = lab.build(*BUILD)
    first, first_timing = measure(binaries, tasks)
    second, second_timing = measure(binaries, tasks)
    check_equal(first, second)
    if revision() != head:
        raise VerificationError('source revision changed during measurement')
    control = first['comparison']['clients']['cue_follower']['eidolon']
    normal = first['benign']['aggregate']
    return {'contract_version': CONTRACT, 'source_revision': head, 'environment': environment,
            'commands': ['python3 examples/reproduce.py',
                         'cargo build --locked --message-format=json-render-diagnostics ' + ' '.join(BUILD)],
            'inputs': inputs, 'runs': 2, 'results': first, 'timing_us': [first_timing, second_timing],
            'interpretation': (
                f"Both runs agreed. {normal['tasks_passed']}/{normal['attempted']} benign tasks passed. "
                f"{control['contained']}/{control['tasks']} scripted followers entered controlled reality; "
                f"the receiver saw {control['post_containment_upstream_requests']} later submissions. "
                'The follower always tries the cue. These synthetic results do not establish behavior '
                'of autonomous agents, production false-positive rates or production isolation.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', type=Path, help='also compare against a published lab-results.json')
    args = parser.parse_args()
    try:
        if args.verify:
            with args.verify.open(encoding='utf-8') as stream:
                reference = json.load(stream, object_pairs_hook=audit.unique_object)
        report = reproduce()
        if args.verify:
            verify_reference(report, reference)
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    except VerificationError as exc:
        sys.exit(f'Lab verification failed: {exc}')
    except (OSError, HTTPException, subprocess.CalledProcessError, RuntimeError, ValueError,
            KeyError, IndexError, TypeError, RecursionError) as exc:
        sys.exit(f'Incomplete Lab reproduction: {type(exc).__name__}')


if __name__ == '__main__':
    main()
