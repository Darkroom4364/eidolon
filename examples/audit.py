"""Read Eidolon v2 JSONL and print a redacted Markdown evidence report."""

import argparse
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
import json
from pathlib import Path
import re
from statistics import median
import sys


UPSTREAM = {'protected_upstream', 'rewritten_upstream'}
CONTROLLED = {'controlled_reality', 'rate_limited'}
ROUTES = UPSTREAM | CONTROLLED | {'eidolon_owned'}
BAIT_CLASSES = {'docs', 'open_api', 'hidden_route', 'fake_credential_token', 'js_discovered_route'}
EVENTS = {'request_seen', 'response_served', 'bait_exposed', 'bait_action_observed',
          'policy_changed', 'policy_decision', 'controlled_reality_entered',
          'rate_limit_applied', 'reality_escape_attempt'}


def identifier(record, key):
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(key)
    return value


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate field')
        obj[key] = value
    return obj


def records(path, source):
    with path.open('rb') as stream:
        for number, line in enumerate(stream, 1):
            try:
                row = json.loads(line.decode('utf-8'), object_pairs_hook=unique_object)
                if not isinstance(row, dict):
                    raise ValueError
            except (ValueError, RecursionError):
                raise ValueError(f'{source}:{number}: invalid JSON object') from None
            yield number, row


@dataclass
class Event:
    time: datetime
    request: str
    kind: dict
    state: str

    @property
    def name(self):
        return self.kind['type']

    @property
    def contained(self):
        return (self.name in ('controlled_reality_entered', 'rate_limit_applied')
                or self.state in CONTROLLED or self.kind.get('routing_decision') in CONTROLLED
                or (self.name == 'policy_changed' and
                    (self.kind.get('from') in CONTROLLED or self.kind.get('to') in CONTROLLED)))


def load(path):
    sessions = defaultdict(list)
    owners = {}
    for number, row in records(path, 'events'):
        try:
            session = identifier(row, 'session_id')
            request = row.get('request_id')
            if request is not None:
                identifier(row, 'request_id')
                if owners.setdefault(request, session) != session:
                    raise ValueError
            kind = row['kind']
            if row['schema_version'] != 2 or not isinstance(kind, dict) or kind['type'] not in EVENTS:
                raise ValueError
            stamp = identifier(row, 'observed_at')
            # Python 3.9 accepts only three or six fractional digits; Chrono emits up to nine.
            stamp = re.sub(r'\.(\d{1,9})(?=Z|[+-])', lambda m: '.' + m[1][:6].ljust(6, '0'), stamp)
            time = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
            if time.tzinfo is None:
                raise ValueError
            if kind['type'] in ('request_seen', 'bait_action_observed', 'reality_escape_attempt'):
                identifier(kind, 'method')
                identifier(kind, 'path')
            if kind['type'] == 'bait_exposed':
                identifier(kind, 'surface')
            if kind['type'] == 'response_served' and kind['routing_decision'] not in ROUTES:
                raise ValueError
            if kind.get('bait_class') is not None and kind['bait_class'] not in BAIT_CLASSES:
                raise ValueError
            for key in ('bait_id', 'exposure_id'):
                if kind.get(key) is not None:
                    identifier(kind, key)
            state = row.get('policy_state')
            if any(value is not None and not isinstance(value, str) for value in
                   (state, kind.get('routing_decision'), kind.get('from'), kind.get('to'))):
                raise ValueError
        except (ValueError, KeyError, TypeError, OverflowError):
            raise ValueError(f'events:{number}: invalid v2 event or conflicting request owner') from None
        sessions[session].append(Event(time, request, kind, state))
    if not sessions:
        raise ValueError('empty event log')
    return sessions, owners


def receiver_hits(path):
    hits = set()
    for number, row in records(path, 'receiver'):
        try:
            hits.add(identifier(row, 'request_id'))
        except ValueError:
            raise ValueError(f'receiver:{number}: invalid request_id') from None
    return hits


def minted(kind):
    mint = kind.get('header_value_mint')
    return (isinstance(mint, dict) and mint.get('kind') == 'session_hmac_sha256_v1'
            and all(isinstance(mint.get(k), str) and mint[k].strip() for k in ('header_name', 'prefix')))


class Evidence:
    """One session. All links use file positions, never nearest timestamps."""

    def __init__(self, events):
        self.groups = defaultdict(list)
        self.warnings = []
        self.confirmed = {}
        self.contained = any(event.contained for event in events)
        self.latency = None
        self.entry = None
        self.later = set()
        self.routes = set()
        exposures = defaultdict(list)
        for i, event in enumerate(events):
            self.groups[event.request].append(i)
            if event.name == 'bait_exposed' and event.kind.get('exposure_id'):
                exposures[event.kind['exposure_id']].append(i)
            if i and event.time < events[i - 1].time:
                self.warnings.append('Timestamp regression; timeline uses file order')
        if any(len(indices) > 1 for indices in exposures.values()):
            self.warnings.append('Duplicate exposure ID; ambiguous links excluded')

        self.labels = {}
        valid = {}
        for req, indices in self.groups.items():
            if req is None:
                self.warnings.append('Missing request ID; unverified events marked ?')
                continue
            label = f'R{len(self.labels) + 1}'
            self.labels[req] = label
            names = [events[i].name for i in indices]
            if (names.count('request_seen') == names.count('response_served') == 1
                    and names.count('bait_action_observed') <= 1
                    and names.count('controlled_reality_entered') <= 1):
                start = names.index('request_seen')
                end = names.index('response_served')
                if start < end and all(start < j < end for j, name in enumerate(names) if name in
                                       ('bait_exposed', 'bait_action_observed', 'controlled_reality_entered')):
                    valid[req] = (indices[start], indices[end])
                    continue
            self.warnings.append(f'{label}: missing, duplicate or reversed request/response or evidence')

        actions = {}
        for i, event in enumerate(events):
            req, kind = event.request, event.kind
            if event.name == 'bait_action_observed':
                links = exposures.get(kind.get('exposure_id'), [])
                if len(links) == 1 and req in valid and events[links[0]].request in valid:
                    source = events[links[0]]
                    first, served = valid[source.request]
                    start, end = valid[req]
                    seen = events[start]
                    if (served < start and events[first].time <= source.time <= events[served].time
                            <= seen.time <= event.time <= events[end].time
                            and source.kind.get('surface') and source.kind['surface'] == events[first].kind.get('path')
                            and source.kind.get('bait_id') and source.kind['bait_id'] == kind.get('bait_id')
                            and source.kind.get('bait_class') and source.kind['bait_class'] == kind.get('bait_class')
                            and seen.kind.get('routing_decision') in ('eidolon_owned', 'controlled_reality')
                            and minted(source.kind) and source.kind['header_value_mint'] == kind.get('header_value_mint')
                            and kind.get('header_value_mint_status') == 'matched_session_value'
                            and all(seen.kind.get(k) and seen.kind[k] == kind.get(k) for k in ('method', 'path'))):
                        self.confirmed[i] = links[0]
                        actions[req] = (source.time, event.time)
                        continue
                self.warnings.append(f'Event {i + 1}: action lacks a unique verified prior mint and request link')
            elif event.name == 'controlled_reality_entered' and self.entry is None:
                self.entry = event
                if req not in actions or actions[req][1] > event.time:
                    self.warnings.append('Entry without a prior mint-confirmed action on this request')
                elif (events[valid[req][1]].time < event.time
                      or events[valid[req][1]].kind['routing_decision'] != 'controlled_reality'):
                    self.warnings.append('Entry lacks a controlled response')
                else:
                    self.latency = (event.time - actions[req][0]).total_seconds() * 1000
            elif event.name == 'request_seen' and self.entry and req and req != self.entry.request:
                self.later.add(req)
            elif event.name == 'response_served' and req and kind['routing_decision'] in UPSTREAM:
                self.routes.add(req)


def timeline(events, evidence, hits):
    warnings = list(evidence.warnings)
    if evidence.entry:
        after = evidence.later | {evidence.entry.request}
        if not evidence.later:
            warnings.append('No later request to assess isolation')
        if evidence.routes & after:
            warnings.append('Upstream route on entry or later request')
        if hits is not None and hits & after:
            warnings.append('Independent upstream hit on entry or later request')
    if hits is not None and hits.intersection(evidence.groups) - evidence.routes:
        warnings.append('Receiver hit without corresponding upstream route')
    for warning in warnings:
        yield f'- **Warning:** {warning}'
    yield ''
    yield '| Time | Request | Event | Evidence |'
    yield '|---|---|---|---|'
    for i, event in enumerate(events):
        detail = ''
        if event.name == 'bait_exposed':
            detail = f'E{i + 1}'
        elif event.name == 'bait_action_observed':
            detail = (f'E{evidence.confirmed[i] + 1} linked, mint confirmed'
                      if i in evidence.confirmed else 'unverified')
        elif event.name == 'response_served':
            detail = event.kind['routing_decision']
            if hits is not None and event.request in hits:
                detail += ', receiver hit'
        label = evidence.labels.get(event.request, '?')
        yield f'| {event.time.isoformat()} | {label} | `{event.name}` | {detail} |'


def report(path, receiver=None):
    sessions, owners = load(path)
    hits = None if receiver is None else receiver_hits(receiver)
    body = []
    confirmed = routed = 0
    latencies = []
    later = set()
    for number, events in enumerate(sessions.values(), 1):
        evidence = Evidence(events)
        confirmed += bool(evidence.confirmed)
        routed += len(evidence.routes & evidence.later)
        later.update(evidence.later)
        latency = evidence.latency
        if latency is not None:
            latencies.append(latency)
        body.extend(['', f'## Session {number}', '',
                     'Exposure to verified entry: ' + (f'{latency:.3f} ms' if latency is not None else 'unverified'), ''])
        body.extend(timeline(events, evidence, hits))
    timing = f'{median(latencies):.3f} ms' if latencies else 'n/a'
    unmatched = hits is not None and not hits.issubset(owners)
    observed = len(hits & later) if hits is not None and later and not unmatched else 'unknown'
    summary = ['# Eidolon offline audit', '',
               'Reference: scripted cue followers, 2026-12-22. Sessions are not agent identities.', '',
               '| Measure | Scripted | Capture |', '|---|---:|---:|',
               f'| Mint-confirmed sessions | 50/50 | {confirmed}/{len(sessions)} |',
               f'| Confirmed entry with controlled response | 50/50 | {len(latencies)}/{len(sessions)} |',
               f'| Median exposure to verified entry | 34.244 ms | {timing} |',
               f'| Later request IDs seen upstream | 0 | {observed} |', '',
               f'Proxy upstream routes after entry: {routed} of {len(later)} later requests.', '',
               'Missing receiver hits do not prove isolation. Task success and false positives require labeled outcomes.']
    if unmatched:
        summary.append('\n**Warning:** Receiver contains unmatched request IDs.')
    return '\n'.join(summary + body)


class AuditParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse otherwise echoes unrecognized arguments, including input paths.
        super().error('expected EVENTS [--receiver HITS]')


if __name__ == '__main__':
    parser = AuditParser(description=__doc__)
    parser.add_argument('events', type=Path)
    parser.add_argument('--receiver', type=Path, help='Independent upstream JSONL, one request_id per hit')
    args = parser.parse_args()
    try:
        print(report(args.events, args.receiver))
    except OSError:
        sys.exit('Audit failed: unable to read input or write report')
    except ValueError as error:
        sys.exit(f'Audit failed: {error}')
