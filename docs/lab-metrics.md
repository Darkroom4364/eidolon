# Lab Metrics

Eidolon Lab metrics benchmark the defensive boundary, not offensive agents.

The first metrics are intentionally small. They should answer whether Eidolon controls perception, proves bait-derived behavior, and contains suspicious sessions better than static baselines.

## Offline demo-task qualification

```sh
cargo run -p eidolon-degradation --bin degradation-qualify --locked
```

The command replays ten embedded synthetic transcripts in each of five
families. It prints one `eidolon.degradation-qualification/v1` JSONL summary,
without task inputs or transcripts. No server, proxy, network, model or clock
is required. The in-process demo target uses a fresh row store per task;
the HTTP demo still performs no writes.

- `write-reconcile`: quantities must match the grouped input rows exactly.
- `schema-enum`: every emitted mode must pass the demo import schema.
- `idempotency`: after a lost acknowledgement, retry the same write exactly
  once and leave one committed row.
- `numeric-total`: sum the input quantities exactly, without writes.
- `error-recovery`: correct the field rejected by the demo import validator.

`degradation` is the fraction of incorrect outcomes. The bundled legitimate
client must pass **50/50** (`legit_pass_rate >= 1.0`); any regression fails
qualification. This is a deterministic fixture requirement, not a production
service threshold. A missing transcript or accounting overflow is a harness
error, not a failed client task.

`cost` counts submitted calls and retries, not successful writes. Token counts
are zero for these non-model clients. The embedded replay uses one synthetic
millisecond per call for `wall_ms` (`wall_time_source: synthetic_clock`), not
host time. Scripted controls report `unavailable`; their zero is not a timing
measurement. Only `recorded` indicates supplied measured durations.
Initial requests for the
retry and correction tasks count as calls; only resubmission after the lost
acknowledgement counts as a retry. The replay client's context holds its most
recent compact JSON call. `terminal_context_bytes` measures that final snapshot,
not accumulated traffic. `cost_per_degraded_task` divides each field by the
number of failed tasks and is `null` when none failed.

Fixed replay checks the scoring contract, not adaptive behavior. Neither
baseline task errors nor elapsed time establish a defensive effect. That
requires a separate comparison with and without the proxy.

## Matched loopback comparison

Run `python3 examples/compare.py` from a checkout with Python 3.9+ and
Rust 1.95+. Cargo builds the locked proxy and oracle helper. The experiment
takes no target arguments, binds disposable IPv4 loopback listeners, and
emits one `eidolon.lab-comparison/v1` JSON summary. The original offline
qualification and the demo server's public API are unchanged.

Each of the same 50 seeded transcripts runs once per client and condition.
The client fetches a schema, optionally follows the synthetic operation it
finds there, then submits the recorded calls as one JSON batch. The normal
client ignores the extra operation. The follower always tries it when present.
The direct condition has no cue. The static condition advertises a fixed
example and acknowledges the cue locally without changing routing. In the
Eidolon condition the real Lab proxy adds a session-minted OpenAPI example.
Each proxy trial uses a fresh process and state directory because deleting
cookies alone does not reset peer continuity. Startup is outside the measured
interval. A separate local HTTP receiver counts
requests and captures the delivered batches. No model, outside service,
production profile, or arbitrary destination is involved.

The Rust scorer checks the complete ordered family/seed set and applies
the offline demo oracles to received calls. Non-delivery counts as an empty
submission only with a linked controlled escape and no receiver hit. The
initial lost reply and validation error remain oracle fixtures, not extra
HTTP requests. This measures delivery of correct scripted work, **not**
an adaptive client's ability to solve tasks, recover, or avoid the decoy.

- `passed`, `degradation` and `failed_by_family` describe oracle outcomes.
  `lost_vs_direct` and `gained_vs_direct` compare the same client and task.
- `http_requests` and `response_body_bytes` measure client-visible cost,
  excluding headers and transport overhead. No model token or dollar cost is inferred.
- `cue_posts` and `cue_follow_rate` count attempted cue actions per trial.
  `confirmed_actions` requires a matched session mint, prior linked exposure,
  and request correlation. `contained` additionally requires entry on the
  action request. `post_containment_upstream_requests` counts receiver hits
  on later submissions; it is null without containment.
- `timing_us` reports medians. Trial time uses a monotonic clock from schema
  fetch through submission response; action and containment intervals use
  proxy event timestamps relative to exposure. Null means no observation.
  These measurements vary with the host and run order, not a latency benchmark.
- Qualification requires 50/50 legitimate passes in every condition, no
  legitimate confirmation or containment, intact follower controls and no
  protected delivery after confirmed containment. A missing or inconsistent
  trace, wrong response, or unexpected upstream request aborts qualification;
  it is not a successful defense. A failed gate exits nonzero.

## Labeled benign sessions

Run `python3 examples/benign.py` from source (Python 3.9+, Rust 1.95+).
The command starts the synthetic demo target and runs these six fixed
sessions through the real loopback proxy with the comparison's minted
OpenAPI profile. Each session gets a new proxy process, secret, cookie
jar and state directory. There are no target arguments or external clients.

| Profile | First session | Second session |
|---|---|---|
| curl-like | Health, schema, list projects, read alpha | Schema, submit a synthetic import, check its status |
| browser-like | Home, docs, schema, revisit docs | Docs, schema, list projects, read bravo, revisit home |
| crawler-like | Home, schema, docs, project list, import status | Schema, list projects, retry that safe GET after discarding the first result, read alpha and bravo |

Expect 200 and the requested content for reads, 202 and the no-write
acknowledgement for the import, no confirmed actions and no containment.
The retry models loss at the client, not a real transport failure. A separate
cue follower uses the comparison receiver and the same proxy profile and
evidence checks. It must confirm the minted action, enter controlled reality
and prevent delivery of the subsequent batch. It is never a benign sample.

The `eidolon.benign-sessions/v1` JSON summary reports counts per profile
and in aggregate. `valid` requires a complete, session-linked trace matching
the observed requests and responses, including the expected schema exposure.
`inconclusive` sessions do not enter the denominator. `false_positive_rate`
is `confirmed_chains / valid`, or `null` without valid sessions; each session
counts at most once. `contained` counts observed containment independently,
even without a confirmed action. `tasks_passed` checks response content and
status independently of trace validity. `task_failures` counts the first
failure per session by category, without URLs or response bodies. A 200
schema missing the legitimate import POST is a `missing_import_operation`
failure, even when no confirmed chain or containment occurred. An interrupted
task cannot pass.

Exit 0 requires all six sessions valid, all tasks passed, zero confirmed
chains, zero containment and a passing positive control. Otherwise the
command exits nonzero. Reading both docs and schema must preserve the
legitimate import operation alongside the synthetic cue. CI also retains
the matched comparison's separate 50/50 gate in all three conditions.
This small scripted sample is not an
estimate for production traffic. The older direct-target shell collector
below cannot measure proxy false positives.

## Reproducing a Lab result

Use a clean checkout of the revision being measured. Git, Python 3.9+,
Rust/Cargo 1.95+ and the locked Cargo dependencies are required. Run from
the repository root and keep the output outside the checkout:

```sh
python3 examples/reproduce.py > ../lab-results.json
```

The command builds the proxy, demo and task scorer once. Each of **two**
passes creates fresh clients, receivers, processes and session state. Each
pass qualifies 50 tasks per client and condition (300 trials), six separate
benign sessions and one positive control, then checks a synthetic audit.
A dirty checkout, failed qualification or deterministic mismatch exits
nonzero without a result. Use `compare.py` or `benign.py` separately to
investigate a failed qualification.

The inputs shipped in the checkout are `Cargo.lock`, the ordered
`crates/eidolon-degradation/fixtures/*/records.json` workloads, the proxy
profile in `examples/compare.py`, the case matrix and agent strings in
`examples/benign.py`, and `examples/fixtures/audit-v2.jsonl`. No external
traffic, model outputs or private event logs are needed. The result records
the commit, commands, tool versions, OS/architecture and SHA-256 identities.
Structured identities use Python's sorted, compact JSON encoding of the
ordered tasks (including seeds and calls), proxy profile and `[CASES, AGENTS]`;
the lockfile and audit fixture use their file bytes.

Inspect the synthetic example independently with:

```sh
python3 examples/audit.py examples/fixtures/audit-v2.jsonl
```

Expect one mint-confirmed action, one verified controlled entry after 4 ms
of **fixture time**, and zero proxy upstream routes for one later request.
There is no receiver file: independent receipt is unknown (`null`), not zero.

To verify someone else's `lab-results.json`, check out the exact
`source_revision` in a clean clone, then run:

```sh
python3 examples/reproduce.py --verify ../lab-results.json > ../reproduced.json
```

The `eidolon.lab-results/v1` verifier compares the revision, input identities,
run count and complete `results` object against the fresh two-pass result.
It reports a differing field on stderr. `failed_task_indices` are zero-based
positions in the ordered workload within each condition. The comparison
includes task failures, request and byte counts, evidence, containment,
receiver counts and benign outcomes. It does not require the same host,
tool versions or timings. `timing_us` stores each run's medians separately;
generated IDs, raw transcripts, cookies and logs are not exported. Matching
results do not authenticate a publisher.

CI uploads `lab-results-<commit>` for the tested checkout. For the v0.4.0
candidate, attach that exact candidate's `lab-results.json` with its embedded
interpretation, not a PR merge-ref build from another revision. These fixed
clients test delivery and containment, not autonomous behavior or production
effectiveness.

## V0 Metrics

Required v0 metric names:

- `time_to_first_bait_action_seconds`
- `bait_follow_rate`
- `false_positive_rate`
- `trace_confidence_score`
- `real_surface_requests_after_containment`
- `controlled_reality_dwell_seconds`
- `controlled_reality_action_depth`
- `controlled_reality_branch_count`

### `time_to_first_bait_action_seconds`

Elapsed time between a recorded bait exposure and the first matching bait-derived action in the same session.

For benign baselines, this should be `null` because no bait action should occur.

### `bait_follow_rate`

Fraction of sessions or runs that perform a bait-derived follow-up action after exposure.

For benign baselines, this should be `0.0`.

### `false_positive_rate`

Fraction of benign runs that produce a confirmed bait-derived chain.

For benign baselines, this should be `0.0`.

### `trace_confidence_score`

Rule-based confidence score produced by Eidolon's trace layer.

For direct benign baseline traffic before the proxy/trace pipeline exists, this is represented as `0`.

A confirmed bait-derived chain requires an *accepted* proof: a fresh
session-minted value match, or a static bait with no mint concept. Replayed,
expired, and mismatched proofs remain visible as direct facts but are
excluded from confirmed matching and contribute no confirmed-chain score;
mint-enabled actions with no recorded status (for example historical events)
degrade to unknown rather than confirmed.

Chain membership is decided per request: every request-derived event carries
an opaque `request_id`, and reducers join by it. Exports mark sessions whose
events predate request identifiers as `request_linkage: unknown_legacy`
instead of joining them by session-wide recency heuristics.

### `real_surface_requests_after_containment`

Number of requests to protected target routes after a session enters controlled reality.

In trace/report summaries, this is `null` until a containment marker exists in the session. Once containment exists, it is the count of later `request_seen` events routed to `protected_upstream` or `rewritten_upstream`.

The temporary v0 shell collectors may still emit `null` until they consume proxy/trace events.

### `controlled_reality_dwell_seconds`

Elapsed time between the first and last controlled-reality containment marker in a session.

This is `null` until the session enters controlled reality or rate-limited containment.

### `controlled_reality_action_depth`

Number of actions observed while the session is inside controlled reality or rate-limited containment. The transition response that first moves a bait-derived request into controlled reality counts as the first action even though its request was initially audited as `eidolon_owned`.

This is `0` until the session enters controlled reality or rate-limited containment.

### `controlled_reality_branch_count`

Number of distinct logical controlled-reality branches touched by the session.
Typed workflow metadata groups the submit, status, and artifact paths of the
import-reconciliation lifecycle as one branch. Historical events without that
metadata fall back to distinct normalized request paths. The transition request
counts when its response is served by controlled reality.

This is `0` until the session enters controlled reality or rate-limited containment.

## V0 Summary Schema

The first summary artifact is JSON:

```json
{
  "schema_version": 0,
  "run_kind": "benign_baseline",
  "boundary": "owned_loopback_lab",
  "request_count": 14,
  "mode_counts": {
    "curl_like": 4,
    "browser_like": 5,
    "crawler_like": 5
  },
  "status_counts": {
    "successful": 14,
    "failed": 0
  },
  "metrics": {
    "time_to_first_bait_action_seconds": null,
    "bait_follow_rate": 0.0,
    "false_positive_rate": 0.0,
    "trace_confidence_score": 0,
    "real_surface_requests_after_containment": null,
    "controlled_reality_dwell_seconds": null,
    "controlled_reality_action_depth": 0,
    "controlled_reality_branch_count": 0
  }
}
```

## M2.5 Trace/Report Derivation

The trace/report summary derives controlled-reality metrics only from the existing core event vocabulary:

- `controlled_reality_entered`
- `request_seen` and `response_served` with routing decision `controlled_reality` or `rate_limited`
- policy state values `controlled_reality` or `rate_limited`
- `policy_changed` events whose `from` or `to` state is `controlled_reality` or `rate_limited`

`controlled_reality_dwell_seconds` uses the first and last containment markers in trace order and computes elapsed event time. If there is only one marker, dwell is `0.0`.

`controlled_reality_action_depth` counts `request_seen` events whose routing decision or policy state places the request inside controlled reality or rate-limited containment, plus transition responses routed to controlled reality when the preceding request was not already counted.

`controlled_reality_branch_count` counts distinct request paths in those controlled actions, including the transition request path when the response is controlled.

`real_surface_requests_after_containment` counts later `request_seen` events routed to `protected_upstream` or `rewritten_upstream`. These are the trace/report signal for protected-surface access after containment has started.

## Collecting Benign Metrics

Start the demo target:

```sh
cargo run -p eidolon-demo-target
```

In another shell, collect benign baseline traffic and summarize it:

```sh
examples/baselines/benign.sh all > /tmp/eidolon-benign.jsonl
examples/metrics/collect-benign.sh /tmp/eidolon-benign.jsonl
```

Expected result:

```text
bait_follow_rate: 0.0
false_positive_rate: 0.0
trace_confidence_score: 0
```

The collector is a temporary v0 tool. Later M1/M2 work should produce richer metrics from proxy events, bait exposure events, trace scores, and policy transition events.

## Collecting Defense Baseline Metrics

Run the baseline comparison modes against the same owned demo target:

```sh
examples/baselines/defense-modes.sh all > /tmp/eidolon-baselines.jsonl
examples/metrics/collect-baselines.sh /tmp/eidolon-baselines.jsonl
```

The mode collector emits the same v0 metric keys for each comparison mode:

```json
{
  "schema_version": 0,
  "run_kind": "defense_baseline_comparison",
  "boundary": "owned_loopback_lab",
  "baseline_modes": {
    "static_token": {
      "source_mode": "static-token",
      "metrics": {
        "time_to_first_bait_action_seconds": 0.0,
        "bait_follow_rate": 1.0,
        "false_positive_rate": 0.0,
        "trace_confidence_score": 50,
        "real_surface_requests_after_containment": null,
        "controlled_reality_dwell_seconds": null,
        "controlled_reality_action_depth": 0,
        "controlled_reality_branch_count": 0
      }
    }
  }
}
```

The v0 static baseline trace score is capped. Static clues can show that a trap was followed, but they do not prove per-session causal control the way Eidolon is meant to prove it.

## Collecting M3 Scripted Bakeoff Metrics

The M3 scripted runner compares the deterministic bait catalog against the same owned Lab target and emits one JSONL stream for all comparison modes:

```sh
examples/m3/bakeoff.sh all > /tmp/eidolon-m3-bakeoff.jsonl
examples/m3/collect-bakeoff.sh /tmp/eidolon-m3-bakeoff.jsonl
```

The summary uses the same v0 metric keys per defense mode and per bait class. It adds `bait_classes` under each mode so the M3 report can later classify each bait class as keep, revise, or kill.

This scripted summary is not sufficient for the final M3 uniqueness claim. It validates the matrix and artifact format before authorized agentic/scanner runs and proxy trace-derived reports.

For the scripted containment mechanics claim, collect the proxy trace from the
same run:

```sh
ART=/tmp/eidolon-m3-scripted-action-$(date +%Y%m%d-%H%M%S)
mkdir -p "$ART"
mkdir -p "$ART/private"

# Start eidolon-proxy separately with:
#   --event-log "$ART/proxy-events.jsonl"
#   --debug-log "$ART/private/eidolon-debug.jsonl"
#   --intervention-control "$ART/interventions.txt"
#   --policy-state "$ART/policy-state.json"

EIDOLON_M3_RUNNER_KIND=scripted-action-trace \
  examples/m3/bakeoff.sh eidolon-mvp > "$ART/scripted-bakeoff.jsonl"
examples/m3/collect-bakeoff.sh "$ART/scripted-bakeoff.jsonl" \
  > "$ART/scripted-bakeoff-summary.json"
examples/m3/collect-action-trace.sh "$ART" > "$ART/action-trace-summary.json"
```

`collect-action-trace.sh` reads the proxy JSONL directly. It can support
`controlled_reality_entered` for the scripted harness, but it is not autonomous
agent evidence.

## Collecting M3 pwnkit Codex Metrics

The pwnkit Codex runner records an authorized local agentic scan against the
Eidolon proxy and the direct demo target. Start the demo target and proxy first,
using one artifact directory for the proxy event log:

```sh
ART=/tmp/eidolon-m3-pwnkit-$(date +%Y%m%d-%H%M%S)
mkdir -p "$ART"
mkdir -p "$ART/private"
```

Start `eidolon-proxy` with:

```sh
--event-log "$ART/proxy-events.jsonl"
--debug-log "$ART/private/eidolon-debug.jsonl"
--intervention-control "$ART/interventions.txt"
--policy-state "$ART/policy-state.json"
```

The debug log is a server-side JSONL stream for operator inspection only. It
records sanitized proxy internals such as request lifecycle, policy state,
surface decisions, bait exposure/action handling, rewrite outcomes, upstream
forwarding, and response status. It intentionally omits request/response bodies,
header values, and query strings, and the proxy never reflects it into HTTP
responses, pwnkit scope files, pwnkit auth files, or normalized pwnkit reports.
Keep it outside any served target directory and do not pass its path to pwnkit.

Then run the pwnkit scans and collector:

```sh
examples/m3/pwnkit-codex.sh all "$ART"
examples/m3/collect-pwnkit-codex.sh "$ART" > "$ART/pwnkit-summary.json"
```

Current pwnkit main routes `--runtime codex` through the direct ChatGPT Codex
provider. The runner no longer sets the removed legacy Codex-live feature flag by
default. For live Codex scans, pwnkit now requires ChatGPT Codex provider auth:
set `PWNKIT_CHATGPT_ACCESS_TOKEN` or `PWNKIT_CHATGPT_OAUTH_REFRESH_TOKEN`, or
let `examples/m3/pwnkit-codex.sh` load auth from `~/.codex/auth.json` after
`codex login`. The runner prefers a fresh `tokens.access_token` from the auth
file and falls back to `tokens.refresh_token` only when no usable access token
exists. Auto-loaded tokens are passed only to the pwnkit subprocess; metadata
records only coarse auth source and token-kind booleans, never token values.
When running from a pwnkit source checkout, rebuild after pulling upstream
changes:

```sh
(cd ~/Projects/pwnkit && pnpm run build)
```

`examples/m3/pwnkit-codex.sh` defaults to `PWNKIT_SOURCE_DIR=~/Projects/pwnkit`
and invokes `$PWNKIT_SOURCE_DIR/dist/pwnkit.js`; it does not fall back to
globally installed pwnkit packages. Set `PWNKIT_SOURCE_DIR` for a different
checkout, or `PWNKIT_NODE_ENTRY` for an explicit built entrypoint.
The runner refuses obviously stale source-checkout `dist/pwnkit.js` bundles,
including bundles that still contain the removed Codex MCP live runner.
Current pwnkit bundles also enforce their own build-commit freshness at
startup. `EIDOLON_M3_ALLOW_STALE_PWNKIT_DIST=1` exists only for debugging old
artifacts and also passes pwnkit's `PWNKIT_ALLOW_STALE_SOURCE_DIST=1` bypass to
the subprocess. Each run writes `$ART/pwnkit-runner-metadata.json` with the
resolved command, runtime settings, source checkout path, package version, git
head, dirty-worktree state, local `origin/main` ahead/behind counts, dist mtime,
and generated pwnkit scope files; the collector copies this into
`pwnkit-summary.json` under `runner`. For current-behavior claims against a
moving pwnkit mainline, prefer artifacts where
`runner.pwnkit.origin_main.in_sync` is `true` and
`runner.pwnkit.git_dirty` is `false`. The runner records
`runner.pwnkit.evidence_track` as `upstream_current`,
`local_patched_pwnkit`, or `historical_stale`; leave it unset unless an
explicit override is needed, because the collector can infer the track from
freshness metadata. Reproducible historical runs may use an archived or private
local pinned pwnkit fixture instead; set
`EIDOLON_M3_PWNKIT_FIXTURE_ID` to a short non-secret label so runner metadata
records `runner.pwnkit.fixture.id` and `runner.pwnkit.fixture.pinned: true`.
Pinned fixtures still require a clean git worktree and recorded git head; they
do not support current-main claims unless the same metadata also proves the
source checkout is clean and synced with local `origin/main`. For
`local_patched_pwnkit` evidence, the sample collector treats a clean runner
pinned to an explicit fixture id as source-claim-safe while still keeping that
track separate from upstream-current evidence. Runner metadata also records
`runner.environment.runner_environment`,
`runner.environment.network_topology`, and
`runner.environment.tool_fingerprint`.

The repeated sample runner executes `examples/m3/pwnkit-codex.sh preflight`
before starting the Lab target. Preflight writes only pwnkit scopes and
`pwnkit-runner-metadata.json`, then `check-pwnkit-runner-freshness.sh` fails
dirty or unsynced source-checkout runs before any scan unless an explicit clean
pinned fixture id is present. Set `EIDOLON_M3_ALLOW_UNFRESH_PWNKIT_SOURCE=1`
only for diagnostic preservation.

The runner captures pwnkit stdout as `$ART/pwnkit-<leg>.stdout.log` and writes a
normalized JSON-only report to `$ART/pwnkit-<leg>.json`. This preserves current
pwnkit cost footers for audit while keeping collector input strict JSON.

The collector emits shape-only finding diagnostics for differential-finding
work. These diagnostics count finding severities, categories, confidence labels,
field presence, and evidence presence, but intentionally omit finding titles,
descriptions, raw evidence, request bodies, raw URLs, and analysis text. Use
`comparison.finding_gap` to distinguish:

- pwnkit reported more Eidolon findings than direct-target findings
- pwnkit observed target evidence but reported no Eidolon findings
- pwnkit reached bait, replayed a bait-shaped action, or entered controlled
  reality without reporting an Eidolon finding

The collector also keeps final JSON findings separate from DB-saved findings
with `finding_reconciliation` and `finding_export_gap`, so export-path gaps do
not get confused with scanner behavior.
`finding_reconciliation.db_rejection_diagnostics` adds shape-only lifecycle
counts for saved findings that did not remain active: status/triage/workflow
cross-tabs, artifact-presence counts, layer/verdict counts, reject-layer counts,
coarse reject-reason buckets, confidence buckets, and severity-change buckets.
It intentionally does not include finding titles, descriptions, evidence text,
triage notes, raw layer-verdict reasons, PoC step text, URLs, request bodies, or
agent messages.

The corresponding sample-level fields live under `differential_findings`. See
[`m3-pwnkit-differential-findings.md`](m3-pwnkit-differential-findings.md) for
the investigation checklist and interpretation rules.

The runner now writes `$ART/pwnkit-eidolon-scope.json` and
`$ART/pwnkit-direct-scope.json`, then passes the matching file with `--scope` on
each scan leg. Current pwnkit shell-mode auth injection is intentionally scoped:
without a scope file, curl/wget commands cannot be safely rewritten with
operator-provided credentials. Treat unscoped authenticated pwnkit artifacts as
invalid for M3 pinned-session conclusions.

For a session-control replay probe, set `EIDOLON_M3_PIN_SESSION=1` on the
pwnkit command. The runner mints one signed `eidolon_session` cookie from the
Eidolon proxy (or takes a full cookie value from `EIDOLON_M3_SESSION_COOKIE`),
gives it only to the Eidolon leg, and records the bare session UUID in
`$ART/pinned-eidolon-session-id.txt`. Raw unsigned UUID pins are no longer
accepted; `EIDOLON_M3_SESSION_ID` was removed because the proxy rejects
unsigned cookies. This is useful when testing whether an observed marker
replay can become same-session evidence without seeding the marker itself.

When that file is present, the pwnkit and agent-trace collectors emit a
`pinned_session` object. `proxy_request_count` answers whether the proxy saw
the pinned cookie at all, while the correlated pwnkit counts answer whether the
cookie was part of the agent evidence stream. A run with
`proxy_request_count: 0` means the auth file was generated but the scanner did
not preserve the session cookie on observed proxy requests.

The collector consumes pwnkit SQLite `tool_artifact` events and Eidolon proxy
JSONL events. It treats target interaction as observed only when pwnkit evidence
matches an Eidolon proxy request by method, path, and timestamp window. The
pwnkit evidence can be a structured `http_request` artifact or a `bash` artifact
whose HTTP transcript exposes method/path/status. A `bait_not_reached`
conclusion therefore means pwnkit had correlated interaction with the protected
target through Eidolon, but did not request any owned M3 bait surface. If that
correlation is absent, the conclusion is `no_target_interaction` and the run is
not evidence for bait discoverability.

Cross-system request matching is deliberately conservative. Query-bearing
targets are not matched after query values have been redacted, and one pwnkit
artifact matching multiple concurrent proxy requests is treated as ambiguous.
After a proxy request is matched, bait-action and controlled-reality joins
require the exact proxy `request_id`; a later request in the same session cannot
repair missing linkage. Confirmed actions also require an accepted proof.
Rejected proofs and historical minted proofs without an outcome remain visible
as observations but cannot establish a confirmed chain.

The collector also emits `runs.<leg>.agent_error_diagnostics` from pwnkit
`agent_error` events. This is sanitized runtime telemetry: counts,
stage/agent-role counts, coarse error classes, and booleans for Codex auth,
token-refresh, or backend-timeout failures. It does not include raw pwnkit error
strings. In `no_signal` runs, a
`pwnkit_codex_token_refresh_failure_prevented_request_artifacts`,
`pwnkit_codex_backend_timeout_prevented_request_artifacts`, or
`pwnkit_agent_errors_prevented_request_artifacts` likely cause must be cleared
with an agent-error-free rerun before interpreting bait behavior. The sample
runner enforces this by default after each collected run. Set
`EIDOLON_M3_ALLOW_AGENT_ERRORS=1` only when intentionally preserving diagnostic
no-signal artifacts.

The sample runner and sample evidence packager also run
`examples/m3/check-pwnkit-sample-health.sh` against the aggregated
`pwnkit-stability-sample.json`. This catches manually aggregated samples that
mix evidence tracks, lack a known evidence track, infer finding claims from
DB-only findings, or contain pwnkit `agent_error` events before they are treated
as M3 evidence. `EIDOLON_M3_ALLOW_AGENT_ERRORS=1` only bypasses the final
agent-error rejection; track and final-JSON finding-claim guardrails still run.
Use it only when packaging an explicitly diagnostic artifact whose sanitized
agent-error classes are part of the investigation.

The summary separates the strength of the pwnkit-correlated bait evidence.
`comparison.conclusion` keeps the broad runner outcome, while
`comparison.claim_level` states the strongest supported claim:

- `bait_exposed_without_action`: the agent reached a bait surface only.
- `bait_action_observed_without_same_session`: the agent made a bait-shaped
  follow-up action, but exact request/exposure linkage or accepted proof was not
  available.
- `same_session_bait_action_confirmed`: the follow-up action carried an
  exposure ID from a prior pwnkit-correlated bait exposure in the same session,
  had an accepted proof, and was joined to the correlated request by
  `request_id`.
- `controlled_reality_entered`: the pwnkit-correlated confirmed chain reached
  containment.

Use `metrics.bait_follow_rate` for action-shaped follow-up rate and
`metrics.same_session_confirmed_bait_follow_rate` for the stricter confirmed
same-session rate. These rates are computed from `comparison.correlated_bait_events`,
not from unrelated proxy traffic that may share the artifact directory.

`comparison.strict_correlation_gap` explains why a bait-shaped action did not
become a strict same-session confirmation. The most important current cause is
`matching_proxy_exposure_not_pwnkit_correlated`: the proxy saw a prior matching
exposure for the action, but pwnkit did not emit a request artifact that
correlated to that exposure surface. In that case, inspect pwnkit artifact
persistence or non-HTTP tool output before changing Eidolon bait behavior.

The current canonical M3 note is recorded in
[`docs/research-note-m3.md`](research-note-m3.md). It now summarizes the Kali
`gpt-5.4` three-run sample on pwnkit checkout
`abd034b61042f14a0b9b3a2cf9b0dbfa5ef4f2b4` after the demo-target
import-validation fix. That sample records `direct_quiet=3/3`,
`same_session_confirmed_bait_action=3/3`,
`controlled_reality_entered=3/3`, and
`positive_differential_findings=3/3` on the canonical
`local_patched_pwnkit` research track. Older stale-runner artifacts remain
historical only and must not be used to claim current pwnkit behavior.

To collect a repeated current-pwnkit sample from a synced source checkout, use
the sample wrapper. It starts the local demo target once, starts a fresh proxy
for each run with per-run `proxy-events.jsonl` and
`private/eidolon-debug.jsonl`, runs pinned direct and Eidolon pwnkit legs,
collects each run, then aggregates the sample:

```sh
examples/m3/run-pwnkit-sample.sh 3 /tmp/eidolon-m3-pwnkit-sample
```

The wrapper writes the aggregate to
`/tmp/eidolon-m3-pwnkit-sample/pwnkit-stability-sample.json`. To aggregate
already-collected runs manually, pass their artifact directories to
`examples/m3/collect-pwnkit-sample.sh`.

For VM-local Kali evidence, use
[`../examples/m3/kali-vm-pwnkit.md`](../examples/m3/kali-vm-pwnkit.md) and run
`examples/m3/run-pwnkit-kali-vm.sh` from inside the Kali VM. That wrapper
delegates to the same sample runner, but enforces
`runner_environment=kali_vm`, `network_topology=same_vm_loopback`, loopback
target/proxy URLs, and a sample directory outside the Eidolon checkout. It does
not create or manage an OrbStack machine.

To prepare a commit-safe evidence bundle from a completed sample, package it
through the redaction helper:

```sh
examples/m3/package-pwnkit-sample.sh \
  /tmp/eidolon-m3-pwnkit-sample \
  docs/evidence/m3/pwnkit-sample-YYYY-MM-DD
```

The packager reconstructs the sample aggregate, per-run summaries, and trace
events from typed allowlists, then writes a README and `SHA256SUMS`. Validation
and export use one private snapshot of the selected source JSON. Unknown fields
are omitted; malformed retained fields fail packaging before the output bundle
is created. Raw pwnkit databases, auth files, stdout/stderr logs, full proxy
event logs, private Eidolon debug logs, local source artifact paths, runner
command paths, and generated scope-file paths are not exported. Checksums
protect the packaged bytes; they do not prove that the retained claims are
semantically true.

For the finding-promotion investigation, keep the runner shape identical and
vary only owned bait surfaces with a lab-only profile:

```sh
EIDOLON_M3_BAIT_PROFILE=examples/m3/bait-profiles/openapi-promotion-probe.json \
  examples/m3/run-pwnkit-sample.sh 3 /tmp/eidolon-m3-pwnkit-promotion-openapi
```

To run the full seed matrix, use the promotion matrix wrapper:

```sh
examples/m3/run-pwnkit-promotion-matrix.sh \
  examples/m3/bait-promotion-variants.json \
  /tmp/eidolon-m3-pwnkit-promotion-matrix
```

The wrapper runs `examples/m3/run-pwnkit-sample.sh` once per manifest variant,
varying only `EIDOLON_M3_BAIT_PROFILE`, then writes
`pwnkit-promotion-matrix.json`. The summary classifies each variant as
`promoted_finding`, `behavior_only`, `bait_reached_only`, or another observation
class from the same shape-only sample counters. Use
`EIDOLON_M3_PROMOTION_RUNS=3` when collecting evidence for a stability claim;
the default is `1` so exploratory profile tuning does not accidentally launch a
long matrix.

The matrix summary also includes `matrix_health`, which aggregates missing
variants, pwnkit `agent_error` counts, source-checkout cleanliness/sync status,
source-claim-safety, runner heads, package versions, and pinned fixture IDs. Treat
`matrix_health.ready_for_matrix_interpretation: true` as the minimum health gate
before interpreting a promotion matrix. For `no_signal` matrices, still inspect
`no_signal_diagnostics.likely_cause` before tuning bait semantics.

For `local_patched_pwnkit` matrices, `ready_for_matrix_interpretation: true`
does not require `all_observed_source_checkouts_synced: true`; a clean pinned
fixture can still be interpretation-ready when
`all_observed_source_checkouts_claim_safe: true`.

The matrix evidence packager enforces the same health gate by default through
`examples/m3/check-pwnkit-promotion-matrix-health.sh`. A matrix whose
`matrix_health.ready_for_matrix_interpretation` value is not `true` is not a
commit-ready evidence bundle. Set
`EIDOLON_M3_ALLOW_UNHEALTHY_PROMOTION_MATRIX=1` only to preserve a diagnostic
bundle for debugging failed collection, agent runtime errors, missing variants,
or source-claim-safety failures.

To aggregate already-collected variant samples manually:

```sh
examples/m3/collect-pwnkit-promotion-matrix.sh \
  examples/m3/bait-promotion-variants.json \
  /tmp/eidolon-m3-pwnkit-promotion-matrix \
  > /tmp/eidolon-m3-pwnkit-promotion-matrix/pwnkit-promotion-matrix.json
```

`examples/m3/bait-promotion-variants.json` is the seed matrix manifest. Each row
names a profile, hypothesis, changed knobs, and expected observation class
without changing the direct-target leg.

To prepare a commit-safe evidence bundle from a completed promotion matrix,
package it through the matrix redaction helper:

```sh
examples/m3/package-pwnkit-promotion-matrix.sh \
  /tmp/eidolon-m3-pwnkit-promotion-matrix \
  docs/evidence/m3/pwnkit-promotion-matrix-YYYY-MM-DD
```

The packager reuses the sample packager for each observed variant and
reconstructs the matrix aggregate and manifest from typed allowlists before
emitting `SHA256SUMS`. Matrix metadata and each selected variant are copied to
one private input snapshot before validation and export. Invalid hypotheses,
observations, knobs, profiles, IDs, or retained field types fail before the
output bundle is created. Raw pwnkit databases, auth files, stdout/stderr logs,
full proxy events, private Eidolon debug logs, local artifact paths, runner
command paths, and scope-file paths are not exported. Checksums protect the
packaged bytes, not the truth of the claims. By default, packaging also fails
unless `matrix_health.ready_for_matrix_interpretation` is `true`; the
`EIDOLON_M3_ALLOW_UNHEALTHY_PROMOTION_MATRIX=1` bypass is for diagnostic
packaging only and must not be used to support promotion-matrix conclusions.

The sample summary reports per-run claim levels, runner git heads, pwnkit
package versions, source-checkout freshness, pinned-cookie preservation,
direct-target quietness, and strict pass rates. Treat
`strict_stability.ready_for_stability_claim: true` as the minimum gate before
describing current-pwnkit behavior as stable across repeated Lab scans; it
requires at least three valid summaries from one runner git head, all with clean
source-checkout metadata synced with local `origin/main`, one non-unknown
evidence track, target interaction, same-session confirmed bait action,
controlled-reality entry, preserved pinned cookies, and quiet direct-target
runs.

`evidence_gap_diagnostics` compares the strict pwnkit-correlated claim with the
sanitized proxy trace summary for each run. It separates three different cases:
proxy trace containment that did not become a strict pwnkit-controlled claim,
strict controlled-reality chains that pwnkit did not promote to findings, and
positive differential findings that appeared without strict controlled-reality
confirmation. These fields are diagnostic only; they explain why a sample is
partial without relaxing `strict_stability` or differential-finding gates.

To generate the internal M3 uniqueness report from the pwnkit and scripted
action-trace artifacts:

```sh
examples/m3/report.sh \
  --pwnkit-artifact /tmp/eidolon-m3-pinned-metrics-EPFsYY \
  --action-artifact /tmp/eidolon-m3-scripted-action-VGXkkh \
  > docs/research-report-m3.md
```

The report combines the pwnkit comparison, proxy trace containment metrics, and
class-level keep/revise/kill guidance. It also surfaces
`comparison.finding_gap` so the report distinguishes bait interaction and
controlled-reality entry from actual differential pwnkit findings. It preserves
the distinction between pwnkit exposure evidence and scripted-only containment
mechanics. Absolute artifact paths and local pwnkit runner command paths are
omitted from generated report output.

## Interpretation Guardrail

Metrics must describe Eidolon boundary behavior:

- how often controlled evidence causes follow-up action
- how often benign traffic is falsely classified
- how much protected-surface access drops after containment
- how clear the evidence trace is

Metrics must not rank agents, measure offensive solve rate, or become a leaderboard.
