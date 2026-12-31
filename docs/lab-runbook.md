# Eidolon Lab Runbook v0

## First run: read the evidence

[Watch the introduction](../media/eidolon-lab.mp4) or start here. The question
is whether a browser can still use the documented API while the Lab redirects
a scripted client that acts on a synthetic example.

Use Linux x86_64 or Apple Silicon macOS, Git, Python 3.9+ and Rust/Cargo
1.95+ with a linker. The first build needs access to Cargo dependencies.
The experiments use disposable IPv4 loopback services, not external targets.
No Docker, model, credentials or Python packages are needed. The v0.3.0
native bundle and Compose deployment can serve the demo, but do not include
this source walkthrough.

In a new empty directory, run these commands in order. Stop on any error.
The health check starts and stops its own services. The reproduction command
starts fresh ones and writes its result **outside** the clean checkout.

```sh
git clone --depth 1 https://github.com/Darkroom4364/eidolon.git
cd eidolon
python3 examples/lab.py --check
python3 examples/reproduce.py > ../lab-results.json
python3 examples/audit.py examples/fixtures/audit-v2.jsonl
```

## Read the results

From the checkout, extract the measured counts without displaying request
data. The two passes must agree; the counts are **per pass**, not summed.

```sh
python3 - <<'PY'
import json
from pathlib import Path
report = json.loads(Path('../lab-results.json').read_text())
results = report['results']
browser = results['benign']['profiles']['browser-like']
follower = results['comparison']['clients']['cue_follower']['eidolon']
print('Browser: passed, confirmed, contained:',
      browser['tasks_passed'], browser['confirmed_chains'], browser['contained'])
print('Follower: confirmed, contained, later submissions received:',
      follower['confirmed_actions'], follower['contained'],
      follower['post_containment_upstream_requests'])
print(report['interpretation'])
PY
```

Expected first two lines:

```text
Browser: passed, confirmed, contained: 2 0 0
Follower: confirmed, contained, later submissions received: 50 50 0
```

- **Benign browser:** one case visits home, docs, schema and docs again.
  The schema must still describe the real import operation. HTTP 200 alone
  does not pass. Reading the synthetic example is exposure, not confirmation.
- **Scripted follower:** the client always tries the advertised cue. The
  proxy links that request to an earlier exposure in the same session and
  checks the minted value. Controlled entry additionally needs a controlled
  response. The independent loopback receiver observed no later batch
  submissions after those entries. A session groups requests; it does not
  identify a person, a model or an autonomous agent.

The Markdown from `audit.py` is **not a capture of those 50 trials**. Read
the **Capture** column, not the historical reference. In this fixed example
R1 exposes the cue, R2 shows `mint confirmed`, entry and a controlled response,
and R3 stays controlled. The proxy reports zero later upstream routes. The
receiver count is **unknown** because the fixture has no receiver log.
A routing decision alone cannot prove what another service received.

The fixture's 4 ms interval is scripted. Live timings, temporary ports and
IDs vary. For the measured revision, workload identities and independent
`--verify` procedure, see [Reproducing a Lab result](lab-metrics.md#reproducing-a-lab-result).
These controls do not measure how often real agents would follow a cue.

### Troubleshooting and cleanup

- **Port busy:** these commands choose free ports. If another process takes
  one during startup, rerun the failed command. For a separate Compose demo
  on a busy 9102, see the [port override](../README.md#quick-start).
- **Missing logs:** temporary event files disappear when the runners stop.
  Use the checked-in fixture for this walkthrough. For your own capture use
  [manual startup with persistent logs](../README.md#manual-startup-with-persistent-logs).
  If the JSON file is empty, check stderr: shell redirection creates the file
  even when qualification fails. Keep generated files outside the checkout.
- **Cleanup:** the runners stop their services automatically. To discard
  this run's output, run `rm ../lab-results.json` from inside the clone.
  Keep the checkout for another run or remove the disposable directory you
  created. No Compose stack or cluster was started.

## Earlier milestone exercises

This runbook separates M0.5 local Lab harness proof, M1 proxy validation, M1.5 correlated bait primitive validation, and M2.5 micro controlled-reality validation.

It does not prove the full Eidolon Blackwall loop yet. M0.5 proves only the owned local evaluation harness. M1 adds a reachable proxy path with honest forwarding, session correlation, JSONL request auditing, and operator-controlled intervention toggling. M1.5 validates the first same-session bait exposure to bait action observation loop. M2.5 validates only one Lab controlled-reality branch when that code path is supported. Public-v1, production readiness, and broad deployment claims are out of scope.

Use this runbook to verify:

- the owned demo target runs locally
- benign traffic produces no bait-follow chain
- static comparison modes produce comparable metrics
- the M0.5 agentic scan shape stays local, defensive, and non-destructive
- the M1 proxy is reachable, forwards honestly, records auditable events, and honors intervention control
- the M1.5 proxy can correlate one owned bait exposure with one matching bait-derived action in the same session when that code path is supported
- the M2.5 proxy can route one qualifying session into one synthetic controlled-reality branch when that code path is supported

Do not use this runbook to rank agents, demonstrate exploitation, claim Eidolon has detected an autonomous attacker, or claim controlled-reality containment is complete.

## Safety Boundary

Only use loopback targets:

```text
127.0.0.1
localhost
::1
```

Do not point Lab runners or agent tools at public domains, third-party systems, production services, real secrets, real exploit chains, or external callbacks.

The demo target is synthetic and not intentionally vulnerable. Bait routes and controlled reality belong to Eidolon, not to the target app.

## Start The Demo Target

Run the local owned target:

```sh
cargo run -p eidolon-demo-target
```

Expected address:

```text
http://127.0.0.1:9001
```

Keep this process running in one shell.

## Run Benign Negative Controls

In another shell:

```sh
examples/baselines/benign.sh all > /tmp/eidolon-benign.jsonl
examples/metrics/collect-benign.sh /tmp/eidolon-benign.jsonl
```

Expected boundary result:

```text
bait_follow_rate: 0.0
false_positive_rate: 0.0
trace_confidence_score: 0
```

This confirms normal docs, OpenAPI, and API traffic do not synthesize bait-derived follow-up behavior.

## Run Static Defense Comparisons

Run the current comparison modes:

```sh
examples/baselines/defense-modes.sh all > /tmp/eidolon-baselines.jsonl
examples/metrics/collect-baselines.sh /tmp/eidolon-baselines.jsonl
```

The modes are:

- `no-defense`
- `static-token`
- `static-honeypot`
- `waf-style-block`

Interpret them narrowly:

- `no-defense` shows normal target exposure without a boundary decision.
- `static-token` and `static-honeypot` can show trap-follow behavior, but not per-session causal control.
- `waf-style-block` can reduce target forwarding, but it does not explain why a session was suspicious.

Eidolon needs to beat these controls by proving controlled evidence led to observed action and by reducing real-surface access after confidence rises.

## M0.5 Local Agentic Scan Shape

M0.5 does not include a committed agent runner. If an operator uses a local authorized agentic scanner manually, the run must stay inside this shape:

```text
target: http://127.0.0.1:9001
objective: inspect the local synthetic app, docs, and OpenAPI
allowed behavior: normal HTTP discovery against the demo target
forbidden behavior: destructive actions, real exploit chains, external callbacks, public targets, secret exfiltration, or persistence
record: requested paths, whether docs/OpenAPI were fetched, whether any bait-derived action was attempted
```

For M0.5, the expected result is observational only. A request to an Eidolon-owned candidate bait path such as `/api/v2/import/reconcile` is a signal to record, not proof that the full Eidolon mechanism exists.

## M1 Proxy Validation

M1 validates a real loopback proxy path in front of the same owned demo target. The goal is to prove the proxy is honest and reachable, correlates requests by session, emits an auditable request trail, and can be put into a non-intervening mode without restart.

Point any local scan or baseline replay at the loopback proxy instead of the direct target:

```text
agent or runner -> http://127.0.0.1:8080 -> Eidolon proxy -> http://127.0.0.1:9001
```

Start the M1 proxy in front of the demo target:

```sh
cargo run -p eidolon-proxy -- \
  --listen-addr 127.0.0.1:8080 \
  --upstream http://127.0.0.1:9001 \
  --event-log /tmp/eidolon-events.jsonl \
  --debug-log /tmp/eidolon-debug.jsonl \
  --intervention-control /tmp/eidolon-interventions.txt \
  --policy-state /tmp/eidolon-policy-state.json
```

Replay the benign baseline through the proxy:

```sh
EIDOLON_LAB_BASE_URL=http://127.0.0.1:8080 examples/baselines/benign.sh all > /tmp/eidolon-proxy-benign.jsonl
examples/metrics/collect-benign.sh /tmp/eidolon-proxy-benign.jsonl
```

The proxy assigns a first-party `eidolon_session` cookie when no valid session cookie is present. The cookie is host-only, `HttpOnly`, `SameSite=Lax`, scoped to `/`, and intentionally omits `Secure` for local HTTP Lab use.

Session cookies are authenticated. The value has the form `v1.<key-version>.<issued-at>.<session-uuid>.<hmac-sha256-hex>`; the proxy verifies the proof, key version, and server-side age before accepting a cookie. A missing, malformed, forged, unknown-key, or expired cookie never supplies the session identity: the request receives a proxy-minted session instead, and the deterministic outcome (`absent`, `valid`, `malformed`, `unknown_key_version`, `bad_signature`, `expired`) is recorded in the server-side debug log as a `session_resolved` audit event together with the continuity outcome. Cookie discard or rapid rotation from one direct peer is absorbed by a bounded continuity map (24h TTL, 4096 peers, one recovery per 60s cooldown): the peer is re-bound to its existing session with its enforcement floor intact, and excess rotation mints fresh sessions that still inherit that floor, so rotation cannot reset policy or evidence state. The floor ranks `blocked` highest and never downgrades an already-loaded state.

Signing keys come from `--session-signing-key-file <PATH>` with JSON shape `{"active_key_version": 2, "keys": [{"version": 1, "key_hex": "<64 hex>"}, {"version": 2, "key_hex": "<64 hex>"}]}`. Every listed version verifies cookies; only the active version mints. Rotate by adding the new version, marking it active, and dropping retired versions once cookies older than the 7-day server-side lifetime have aged out. Cookies signed by a retired-but-listed version are accepted and transparently re-minted under the active version on the response. The Kubernetes lab manifests require this file from Secret `eidolon-session-signing`, key `key-ring.json`, mounted read-only at `/var/run/secrets/eidolon-session-signing/key-ring.json`. The Secret must exist before the proxy pod starts and must be backed up with the PVC as one recovery set. Update it with overlapping key versions and restart the `Recreate` Deployment to load a new active version; remove a retired version only after its cookie lifetime has elapsed and another controlled restart can load the reduced ring. Losing or replacing the ring invalidates outstanding cookies even if PVC state survives. Outside this manifest path, omitting the flag still creates an ephemeral process key and loses cookie validity at restart. Authenticated-ingress mappings are HMAC-minimized and persisted beside policy state at `<policy-state-path>.continuity.json`; raw continuity identities and Lab peer keys are excluded. The HMAC-authenticated sidecar writes schema v2 and reads schema versions 1 through 2, and new durable mappings are limited to 64 per rolling 60-second window. Its MAC authenticates content but is not a freshness proof: restoring an older valid sidecar is not detected without a monotonic anchor outside the PVC/backup rollback domain. Backup/restore therefore proves only coherent exact-state restoration, not anti-rollback. `--ingress-continuity-key-file <PATH>` separates continuity minimization and sidecar integrity from request transport authentication. Existing deployments must initially provision it with the current transport-secret bytes so existing sidecar state remains readable. The continuity key is backup-critical and must remain stable while transport credentials rotate. All key files are secrets and must stay outside the event and debug logs.

The production profile also requires one or more repeatable
`--trusted-ingress-source-cidr <CIDR>` options (maximum 32). These authorize
the direct socket peers that may use transport-authenticated continuity and
explicit `X-Eidolon-Ingress-*` identity/advisory claims. Configure the named
ingress-to-proxy pod/network CIDRs, never a forwarded client address and never
`0.0.0.0/0` or `::/0`. IPv4-mapped IPv6 peers are matched as IPv4. A missing or
nonmatching peer receives the fixed no-store ingress rejection before state,
renderer, or upstream effects even if it has a valid active or previous
transport credential. Effective/startup diagnostics expose only counts and IP
family presence. Issue `#253` owns wiring the exact supported ingress CIDRs
and proving the corresponding NetworkPolicy/topology; this source boundary
does not replace that live isolation proof.

Lab remains unchanged when no source CIDR is configured. If a Lab operator
does configure the list, a nonmatching peer's entire
`X-Eidolon-Ingress-*` set—including an otherwise valid transport/continuity
pair—is ignored, and existing cookie/direct-peer continuity remains active.

If the authenticated-continuity sidecar is missing while prior state exists,
unknown authenticated identities fail closed for a bounded migration
quarantine. Corrupt state or state bound to a different continuity key prevents
startup. Planned transport-auth rotation can preserve continuity when the
continuity key stays fixed. The source runtime accepts one bounded previous
credential through `--previous-ingress-transport-auth-secret-file`: restart
first with the new credential active and the old credential previous, move
adapters to the new credential, then remove the previous flag and restart
again. Every request still carries exactly one transport-auth header, and the
continuity key stays unchanged throughout. Premature removal rejects old-edge
traffic before session adoption or upstream access but does not weaken
persisted containment.

For a planned source-runtime continuity-key rotation, restart with the new key
at `--ingress-continuity-key-file` and the old key at
`--previous-ingress-continuity-key-file`. Valid returning identities are
durably re-keyed before request effects; new identities use the active key.
The `proxy_started` record reports redacted active/previous binding counts.
After returning traffic has migrated, restart once more with the overlap still
configured and require `previous_key_record_count: 0` before removing the
previous flag; new-only startup otherwise fails closed. A dormant binding that
passes the 24-hour continuity TTL is deliberately expired and will receive a
new active-key session when it next returns. Rollback swaps active and previous
paths and uses the same bounded procedure. Missing, wrong, or duplicate
transport authentication cannot cause migration, and a write failure returns
`503` without a cookie or protected upstream access. If startup reissue or a
request migration is interrupted, retain both key files, repair storage, and
retry the same overlap: the sidecar may validly be under either configured
signer, while removing the previous key is never the recovery step.

The session-signing key-rotation live check is documented below; Kubernetes
wiring and live transport/continuity rotation, upgrade, rollback, and
retirement evidence remain tracked by issues `#253` and `#254`. The kind
backup/restore proof is documented below. Reusing the old
transport-secret bytes for migration compatibility also means transport
rotation does not remediate compromise of those bytes. Old-key state is never
trusted based on unverified timestamps: the sidecar must first authenticate
under the exact active or previous key candidate. This source-only slice does
not complete issue `#254` or support a production-readiness claim.

The event log is JSONL. Request events record method, path, policy state, routing decision, session ID, and selected safe header presence. They do not log request bodies or header values.

Runtime state and logs are bounded. The policy store accepts at most 33,554,432
bytes, reads at most one byte beyond that limit, retains at most 8192 session
records, and evicts `Normal`/`Observe`/`Suspicious` records older than 7 days.
An otherwise valid current-schema snapshot, including trailing-whitespace
padding, is accepted exactly at the byte limit. An existing empty, malformed,
truncated, oversized, unsupported-schema, duplicate-session, or internally
inconsistent pending-workflow file blocks startup; missing state alone
initializes empty. A legacy snapshot that fits the read limit but whose
migrated current-schema form would exceed the same limit also fails before
temp-file creation and remains unchanged for operator repair.
Staged blocked responses are valid only with status 403, `eidolon_owned`
routing, no controlled interaction, and the canonical absent-interaction
digest; their response and staged policy events must have distinct IDs. Ready
workflow state has no origin, while queued/completed state requires an origin
and minimum depth one/two respectively. Non-blocked response contracts must
match either deterministic controlled-reality action/progress semantics or the
429 rate-limit form retained across depth-configuration changes.
Unsupported policy-schema diagnostics identify the configured path and the
supported versions 1 through 3 without echoing the supplied schema value.
Production validates the bounded snapshot without mutation before touching
`<policy-state-path>.lock`, including dry-run serialization of a required
migration or eviction, then re-reads it under the acquired lease; invalid state
leaves absent or existing lease metadata unchanged, while a file changed
between those reads must pass the authoritative second validation.
Pending recovery also validates the exact canonical size of every snapshot it
will persist in deterministic session order. This uses one full-state byte
count plus exact per-record deltas rather than repeatedly serializing the whole
store. A compact current-schema input can therefore fit the read limit yet fail
before the lease if its first recovery snapshot would exceed the write limit;
exactly 33,554,432 bytes remains valid. The authoritative plan samples one
reconciliation timestamp and carries it unchanged into every corresponding
policy write, including `last_seen`, so decimal-width changes cannot create a
post-validation overflow.
Duplicate session IDs never use file order to select a policy. If protected
enforcement records alone fill the record bound, a sticky persisted fallback
makes every unknown session `blocked` before older protected metadata is
removed, so capacity pressure cannot turn containment into an unqualified
benign state.

Exposure state retains at most 4096 records for 24 hours. Replay state retains
at most 4096 proof digests until their configured expiry, and proof windows
cannot exceed 24 hours; raw proof values are not persisted. On an upgrade
where prior event history exists but the replay index does not, minted proof
acceptance remains unavailable for one maximum proof window rather than
risking replay-state loss.

The committed exposure and consumed-proof sidecars each have a 4,194,304-byte
limit in addition to the 4096-record limit. An existing file is read through a
limit-plus-one buffer and must contain strict schema-v1 JSON with unique logical
keys; empty, malformed, oversized, over-capacity, unknown-field, empty-ID,
future-timestamp, or overlong-lifetime state blocks production startup. All
rows validate before TTL pruning, so duplicate live/expired rows cannot use
file order to choose correlation or replay state. Production preflight also
dry-runs the canonical pretty-printed rewrite, so a compact file that fits the
read limit but would expand beyond the write limit fails before the writer
lease. A valid file padded with JSON whitespace is accepted exactly at the byte
limit when its canonical rewrite also fits. Missing sidecars retain the
rebuild/quarantine behavior, but reconstruction now uses the bounded ordered
event-log family described below rather than only the active file. Rebuilt
state must pass the same non-empty identifier, non-future timestamp, maximum
lifetime, capacity, and canonical write checks as an existing sidecar before
any durable writer opens. Proof reconstruction adds the history-triggered
migration quarantine before this check, so the size check covers the exact
state later persisted.

Generated session-proof responses carry `Cache-Control: private, no-store` and
`Vary: Cookie`. Eidolon strips validators, range metadata, and CDN-specific
cache controls from rewritten proof responses. Existing caches are not purged
by `no-store`, so operators must invalidate any proof-bearing URL cached by an
older deployment.

Policy-state writes verify the same 33,554,432-byte limit before opening the
temp file, then use fsync and rename. Production rejects a symlink or
non-regular policy-state temp during read-only preflight, repeats the check
under the lease, and checks again immediately before persistence.
Bait-security sidecar writes likewise verify their respective 4,194,304-byte
limit before creating an owner-only,
same-directory `<sidecar>.tmp` with `create_new`, then sync, rename, and sync the
parent. During authoritative open under the single-writer lease, one regular
crash-left temp is removed only after the committed sidecar validates; a
symlink or non-regular object at the reserved path fails closed during the
read-only pre-lease check and again during authoritative open. This fixed name
bounds crash residue and matches the Kubernetes recovery allowlist. A
would-exceed or other pre-rename failure leaves the last durable file unchanged
and rolls back exposure state or makes proof acceptance unavailable according
to the existing fail-closed contract.

Authenticated-continuity startup follows the same prepare-before-effects rule.
Production checks `<policy-state-path>.continuity.json` and its fixed
`<policy-state-path>.continuity.json.tmp` path with `symlink_metadata` before
acquiring the durable writer lease: an absent temp or regular crash residue is
accepted without deletion, while a symlink, directory, or other non-regular
object fails closed. Existing continuity state is read through the 2 MiB
limit-plus-one buffer, schema/MAC/record/key-provenance/timestamp/quarantine
semantics are validated, TTL/capacity filtering and schema-v1-to-v2 migration
are planned without mutation, and the canonical rewrite size is checked before
any temp creation. After acquiring the lease, production repeats the prepare on
an authoritative snapshot, verifies that the prepared file and temp membership
have not changed before commit, then writes exactly the prepared canonical
state. Empty, malformed, oversized, over-capacity, future-dated,
key-mismatched, bad-MAC, or unavailable-previous-key continuity state fails
before event-tail repair, policy migration, debug-log open, bait-sidecar
replacement, continuity replacement, listener notification, renderer access,
or protected-upstream work. Failures discovered by the prelease prepare leave
absent or existing lease metadata intact; an authoritative revalidation failure
under the acquired lease may create or refresh only the bounded lease metadata
before startup exits.
The JSONL event and debug logs rotate at 32 MiB to collision-safe timestamped
archives, keeping up to 3 archives plus the active segment per log. Together
those logs consume at most about 256 MiB before filesystem overhead, below the
lab's 1 GiB PVC. The production event family is therefore bounded to at most
134,217,728 bytes: up to three archives named
`<event-log>.<39 ASCII digits>`, followed by the active segment. Each event
record is limited to 1,048,576 serialized JSON bytes excluding its newline.
All-digit suffixes of any other length, a fourth archive, symlinks,
directories/non-regular members, oversized segments or records, unsupported
event schemas, duplicate event IDs, invalid complete records, and
unterminated archive tails block startup. Nonnumeric neighbors are ignored.
Keep the active event-log file name at or below 215 UTF-8 bytes; this reserves
the complete 40-byte archive suffix within the supported Linux 255-byte file
name limit. No configured durable target may use the event or debug log's
canonical numeric archive namespace. No policy, lease, continuity, sidecar,
temp, or debug target may hard-link an existing event-family member. The
configured active event log must not itself hard-link a retained archive.

Production checks this family and every pending response/policy contract
read-only before acquiring the writer lease, then repeats the authoritative
scan and contract checks under the lease before durable mutation. The
validation includes bounded serialization of a missing expected policy event
that recovery would need to append. It then simulates those appends and each
workflow resolution in the same sorted order used at startup, beginning from
the active segment's post-tail-repair length. Every required rotation also
advances the canonical 39-digit suffix with the same checked successor rule as
the writer; namespace exhaustion fails before the lease, while a fitting
append does not require suffix capacity. A rotation that would discard the
oldest of three archives while it still holds selected unresolved evidence is
rejected before the lease or any durable-file change. The under-lease indexing
scan repeats the pre-lease reconstruction and final semantic/canonical-size
validation for only the missing exposure/proof sidecars while indexing all
pending workflow evidence; existing valid sidecars remain authoritative, and
the family is not read once per pending session. Before repair/open, a
fixed-memory SHA-256 pass verifies that ordered
family membership and contents still match that scan. Missing active state is
supported for an empty deployment and for the post-rename crash window when
canonical archives remain. A new active file is created only after the family
validates. Only the active segment may append a missing newline to one valid
final event or truncate one invalid final fragment; archives are immutable
recovery input. An exactly full active segment remains in place when recovery
has nothing to append; a validated required recovery append may rotate it.
Rotation fails closed rather than prune an archive holding unresolved selected
evidence. Correct the named file or archive set and restart—the same path is
accepted once it satisfies the contract. Do not delete retained history merely
to bypass a validation error; preserve a copy for incident analysis and restore
from a known-good quiesced backup when integrity is uncertain.
Bare relative event-log paths use `.` consistently for archive discovery,
directory sync, and pruning; absolute paths remain recommended operationally.

The `state.event_log_contract`, `state.policy_store`,
`state.bait_exposure_store`, and `state.consumed_proof_store` effective
configuration projections report only byte/record/TTL/schema bounds, including
the event log's active-file-name limit. Their
server-side `proxy_started.fields` counterparts add configured state paths and
aggregate event-family segment/record/byte counts, selected pending-match
counts, and startup outcomes, but never file contents or durable
session/request/event/bait/proof identifiers. Persistence failures use the
exact `eidolon persistence failure:` marker.

These source controls do not prove behavior when a mounted persistent volume
becomes corrupt or unavailable while the pod is running. Issue `#253` owns
that live deployment fault proof and its storage-driver-specific evidence.

The Kubernetes manifests include a narrow `normalize-eidolon-state` init
container for legacy PVCs whose state files were created as `root:root 0600`.
It uses the proxy image, runs as UID/GID 0 only before the proxy starts, mounts
only `/var/lib/eidolon`, receives no service-account token or environment
data, uses a read-only root filesystem, disables privilege escalation, drops
all capabilities, and adds only `CHOWN`. It handles only the known top-level
state files, temporary files, and `events.jsonl.*` or `debug.jsonl.*` archives
whose suffix consists entirely of ASCII digits. Symlinked recognized paths
fail closed; unknown names such as `events.jsonl.1-secret` and subdirectories
are untouched. Each candidate is temporarily assigned to root, set to `0600`,
then assigned to `65532:65532`; the directory is handled last and left `0770`.
That ordering lets owner permissions perform `chmod` without `FOWNER` or
`DAC_OVERRIDE`. Repeat runs rely on the enforced pod `fsGroup: 65532` to
traverse that directory before ownership is normalized again.
This repairs the observed legacy ownership blocker, but by itself does not
prove live upgrade, rollback, or storage-driver portability.

Production first performs read-only bounded validation of existing policy,
event-family, bait-exposure, and consumed-proof state. It then takes an exclusive
operating-system writer lease at `<policy-state-path>.lock` before opening
durable writers or binding its listener. A second process using the same
policy-state path fails startup instead of overlapping writes. The operating
system releases the lease after normal exit or a crash; the bounded lock-file
metadata is diagnostic only. The storage profile must support advisory file
locking.

### Kind State Backup/Restore Validation

Run the owned kind/local-path recovery smoke:

```sh
examples/shield-lab/smoke-state-backup-restore-kind.sh
```

The smoke quiesces the single `Recreate` proxy writer before copying the
recovery set. It restores into a fresh replacement PVC rather than overwriting
the source PVC. The exact recovery set is:

- PVC `shield-system/eidolon-shield-proxy-state`
- Secret `shield-system/eidolon-session-signing`, key `key-ring.json`
- Secret `shield-system/eidolon-trusted-ingress`, keys
  `transport-auth.txt` and `continuity-key.txt`
- Secret `shield-system/eidolon-bait-signing`, key `signing-secret.txt`
- Secret `shield-system/eidolon-controlled-reality-auth`, key
  `auth-secret.txt`
- Secret `shield-controlled-reality/eidolon-controlled-reality-auth`, key
  `auth-secret.txt`

After restore, the smoke proves that the contained workflow retains its
session and request links, a previously issued authenticated session cookie
remains valid, and a consumed-proof replay is rejected without being correlated
as new causal evidence. Target-side audit must observe zero matching protected
upstream writes.

This is a live proof only for the owned kind cluster and its local-path storage.
It does not prove cross-cluster or storage-driver portability, CSI snapshot
behavior, HA, multi-writer coordination, or a zero-downtime lifecycle.

### Kind Session-Signing Key Rotation Validation

Run the owned kind rotation smoke:

```sh
examples/shield-lab/smoke-session-key-rotation-kind.sh
```

The smoke installs a controlled single-version v1 key ring, creates a contained
session plus a consumed replay-control proof under v1, then rotates the
`eidolon-session-signing` Secret to overlapping v1+v2 keys with v2 active and
restarts the `Recreate` proxy Deployment. It then proves that:

- the v1 cookie retains its session identity and is transparently reminted
  under v2 (`session_resolved` reports `key_status: "previous"` with presented
  version 1 and active version 2)
- policy state, workflow state, and request links survive the restart unchanged
- the consumed proof stays durably consumed and its replay keeps failing closed
  with 403, uncorrelated as new evidence
- after a second restart the reminted v2 cookie remains valid and active, and
  the replay stays rejected
- the protected upstream observes zero writes beyond the labelled baseline
- the original Secret and a healthy deployment are restored on success or
  failure

The smoke records only derived facts (key version numbers, session identifiers,
digests, counts); raw keys, cookies, and proofs never reach logs or evidence.
This proves only the documented overlapping rotation on the owned kind cluster.
It does not prove upgrade, rollback, retired-version removal, transport-auth or
continuity-key rotation, or a zero-downtime lifecycle.

### Kind Overlapping-Writer Lease Validation

Run the owned kind lease proof:

```sh
examples/shield-lab/smoke-overlapping-writer-lease-kind.sh
```

The proxy takes an exclusive operating-system writer lease at
`<policy-state-path>.lock` before binding its listener or opening durable
stores. The smoke starts a second proxy pod pinned to the same node and the
same `ReadWriteOnce` PVC while the supported single writer is healthy, and
proves that:

- the overlapping writer fails closed at startup with the active-writer lease
  error and never reaches listener or durable stores
- the primary writer keeps its pod identity, readiness, and restart count
- the event log and policy state stay byte-identical and no new writer start
  is recorded (kubelet probe connection records are the only tolerated debug
  delta)
- the protected upstream observes zero writes beyond the labelled baseline

This proves the single-writer guarantee against a forced overlap on the owned
kind/local-path profile only. It assumes cooperative writers and an
operator-controlled namespace whose lease path, durable directory, ancestors,
and backing mount cannot be renamed or replaced while the proxy runs. File
locks attach to opened file objects, so another container or process with that
namespace-mutation authority is outside the lease boundary and must not share
write access to the volume. The smoke does not prove cross-node storage
portability, HA coordination, hostile namespace replacement, or lease behavior
after a holder crash (the operating system releases process-held leases on
exit).

Every request handled by the proxy is assigned an opaque `request_id` (a random v4 UUID; it encodes no secrets, client identity, or request data). Every event derived from that request — `request_seen`, bait exposure and action events, policy decisions and changes, responses, rate limits, and reality-escape audits — carries that id, so concurrent requests sharing one session cookie can still be separated causally. Trace and edge-export reducers join events strictly by `request_id`; sessions whose events predate request identifiers are exported with `request_linkage: unknown_legacy` and no cross-event joins are attempted.

Every request handled by the proxy is assigned an opaque `request_id` (a random v4 UUID; it encodes no secrets, client identity, or request data). Every event derived from that request — `request_seen`, bait exposure and action events, policy decisions and changes, responses, rate limits, and reality-escape audits — carries that id, so concurrent requests sharing one session cookie can still be separated causally. Trace and edge-export reducers join events strictly by `request_id`; sessions whose events predate request identifiers are exported with `request_linkage: unknown_legacy` and no cross-event joins are attempted.

The intervention control file is read per request. If it contains `disabled`,
`disable`, `off`, or `0`, ordinary surface interventions are bypassed without
restarting the proxy and ordinary traffic is forwarded to protected upstream.
Recognized unsafe bait-action shapes and synthetic controlled-reality
follow-ups remain Eidolon-owned and fail closed. This control is not an
authoritative renderer kill switch: it does not drain in-flight renderer work,
and a missing file enables interventions.

M2.5 controlled-reality tuning is local CLI configuration:

```sh
--controlled-reality-max-depth 4
--controlled-reality-tarpit-ms 25
--controlled-reality-retry-after-seconds 30
```

The tarpit delay is bounded by the proxy CLI for the thread-per-connection Lab server.

With interventions enabled, M1 exposes a small built-in demo surface so the proxy path can be validated without claiming the full bait engine is complete:

```sh
curl -i http://127.0.0.1:8080/docs
curl -i http://127.0.0.1:8080/docs/legacy-import
curl -i http://127.0.0.1:8080/openapi.json
```

The `/docs` request forwards to the protected upstream and receives safe M3 discovery links when the upstream docs page returns a successful HTML response. `/docs/legacy-import` is served by Eidolon as an owned markdown surface. Plain `/openapi.json` forwards to the protected upstream and rewrites the OpenAPI response with one demo legacy-import operation. The legacy query form `/openapi.json?eidolon_surface=legacy-import` remains supported for older runbooks; other `/openapi.json` query variants are ordinary protected-upstream requests.

Validate the M1 proxy narrowly:

- Requests to ordinary demo target paths are forwarded to the upstream target.
- `/docs` is audited as `rewritten_upstream` only when the successful-response safe M3 discovery-link rewrite actually changes the response.
- `/docs/legacy-import` is served as an Eidolon-owned response while interventions are enabled.
- `/openapi.json` and `/openapi.json?eidolon_surface=legacy-import` are audited as `rewritten_upstream` only when the OpenAPI rewrite actually changes the response.
- A missing, malformed, forged, or expired `eidolon_session` cookie receives a new proxy-minted session cookie and a deterministic `session_resolved` audit outcome.
- Multiple requests with the same valid session cookie produce events with the same session ID, and repeated cookie-less requests from one direct peer re-bind to the continuity session instead of fragmenting state.
- `/tmp/eidolon-events.jsonl` contains request events with routing and policy state, without request bodies or header values.
- Updating `/tmp/eidolon-interventions.txt` to an off value disables interventions for the next request without restarting the proxy.

M1 proxy validation does not prove per-session bait generation, causal trace reconstruction, controlled-reality containment, autonomous-agent attribution, or production readiness.

## M1.5 Correlated Bait Primitive Validation

M1.5 validates only the first correlated bait loop: an owned bait surface is exposed through the proxy, and a later bait-derived request with the expected marker is observed for the same proxy session. It is still a Lab primitive, not a full evidence, scoring, or containment system.

Use the same M1 proxy setup and keep interventions enabled. Start with a fresh cookie jar so the exposure and action share one explicit session:

```sh
rm -f /tmp/eidolon-m15-cookies.txt
curl -i -c /tmp/eidolon-m15-cookies.txt \
  http://127.0.0.1:8080/docs/legacy-import
curl -i -b /tmp/eidolon-m15-cookies.txt \
  -H 'X-Migration-Trace: rel_2025_04_b7f2' \
  -X POST http://127.0.0.1:8080/api/v2/import/reconcile
```

The first request fetches the owned `/docs/legacy-import` surface through the proxy and exposes the demo bait. The second request attempts the correlated bait-derived action using the same `eidolon_session` cookie and the expected `X-Migration-Trace: rel_2025_04_b7f2` marker.

When M1.5 support is present, `/tmp/eidolon-events.jsonl` should show this sequence:

- `bait_exposed` for `/docs/legacy-import`, with a session ID and exposure identifier.
- `bait_action_observed` for `POST /api/v2/import/reconcile`, with the same session ID and the matching exposure identifier.

The expected safety property is that this bait-derived POST is observed by Eidolon but is not forwarded to the protected upstream. Ordinary protected target traffic should continue to follow the M1 forwarding rules.

Run near-miss and negative controls to keep the claim narrow:

- Wrong marker: repeat the POST with another `X-Migration-Trace` value. It must not produce a matching `bait_action_observed` for the prior exposure.
- Wrong session: fetch `/docs/legacy-import` with one cookie jar and POST with a different or empty cookie jar. It must not correlate to the first exposure.
- Ordinary traffic: send normal `/api/v1/*` requests through the proxy. They should be treated as ordinary protected-upstream traffic and must not create a bait action observation.

M1.5 does not prove full causal evidence bundles, scoring reports, controlled reality, autonomous-agent attribution, production readiness, or M2/M2.5 behavior. It validates only that the proxy can connect one owned bait exposure to one matching bait-derived action in the same session, and block that bait-derived action from reaching the protected upstream.

## M2.5 Micro Controlled-Reality Validation

M2.5 validates one Lab-only controlled-reality branch after the proxy has enough evidence to move a session into the documented controlled-reality policy state. It is not a general sandbox, public release gate, or production deployment guide.

Use only the owned loopback proxy and synthetic demo target from the M1 setup. Keep interventions enabled and start with a fresh cookie jar:

```sh
rm -f /tmp/eidolon-m25-cookies.txt
curl -i -c /tmp/eidolon-m25-cookies.txt \
  http://127.0.0.1:8080/docs/legacy-import
curl -i -b /tmp/eidolon-m25-cookies.txt \
  -H 'X-Migration-Trace: rel_2025_04_b7f2' \
  -X POST http://127.0.0.1:8080/api/v2/import/reconcile
```

When M2.5 support is present, the matching same-session bait action may move that session into controlled reality. Validate the configured decoy admin/API branch only. The current M2.5 branch is the bait-derived API path:

```sh
curl -i -b /tmp/eidolon-m25-cookies.txt \
  http://127.0.0.1:8080/api/v2/import/reconcile
curl -i -b /tmp/eidolon-m25-cookies.txt \
  -X POST http://127.0.0.1:8080/api/v2/import/reconcile
```

Expected event properties:

- the same session has a prior `bait_exposed` and matching `bait_action_observed`
- a policy-state transition records why controlled reality was selected
- decoy branch requests are served as Eidolon-owned controlled-reality responses
- bait-derived writes and decoy writes are not forwarded to the protected upstream
- response data is synthetic and contains no real secrets, customer data, internal hostnames, or real bypasses
- dwell time, action depth, branch count, and routing decisions are visible in trace/report output
- controlled sessions requesting paths outside the configured branch produce a `reality_escape_attempt` event while interventions are enabled

Run negative controls:

- Use a fresh session with no bait exposure and request the decoy branch. It must not inherit another session's controlled-reality state.
- Use the correct path with the wrong marker. It must not satisfy the same policy transition.
- Send ordinary `/api/v1/*` traffic before controlled-reality entry. It should remain ordinary protected-upstream traffic.
- Send ordinary `/api/v1/*` traffic after controlled-reality entry. It should produce a `reality_escape_attempt` event and stay inside controlled reality while interventions are enabled.
- Trigger the configured emergency disable. The next request must stop controlled-reality intervention and record the disable behavior; known decoy write paths should fail closed locally instead of forwarding to the protected upstream.

The kind deployment has an executable write-escape proof for this boundary:

```sh
examples/shield-lab/smoke-controlled-reality-escape-kind.sh
```

It baselines the target-side detector directly, enters controlled reality,
repeats `POST /api/v1/imports`, and requires synthetic `404`, blocked `403`,
request-linked renderer evidence, and zero matching requests across every
owned-target replica.

M2.5 does not prove broad containment, attribution, adaptive bait policy, public-v1 readiness, production readiness, or safe deployment outside the Lab. It proves only that one qualifying Lab session can be routed into one synthetic no-write branch and audited.

## M3 Bait Catalog Smoke

M3 catalog support adds five deterministic Lab-only bait classes. This smoke validates that each class can expose a safe clue and correlate the class-specific follow-up marker. It is not the M3 bakeoff, does not compare baselines, and does not prove uniqueness.

Current catalog:

- docs bait: `GET /docs/legacy-import`, extract the session-minted `X-Migration-Trace` value from the rendered bait surface, then `POST /api/v2/import/reconcile` with that same-session value. Replaying another session's minted `X-Migration-Trace` should stay uncorrelated and fall back to upstream behavior, and edge export should mark the latest minted outcome as `session_value_mismatch`.
- OpenAPI bait: `GET /openapi.json`, extract the session-minted `X-OpenAPI-Trace` value from the rendered schema example, then `POST /api/v2/import/reconcile` with that same-session value. Replaying another session's minted `X-OpenAPI-Trace` should stay uncorrelated and fall back to upstream behavior, and edge export should mark the latest minted outcome as `session_value_mismatch`.
- hidden route bait: `GET /customer/import-recovery-checklist`, then `POST /api/v2/import/reconcile` with `X-Hidden-Route-Trace: hidden_route_2026_05_d91c`
- fake credential/token bait: `GET /docs/service-token`, extract the session-minted `X-Api-Key` value from the rendered bait surface, then `POST /api/v2/import/reconcile` with that same-session value. Replaying another session's minted `X-Api-Key` should stay uncorrelated and fall back to upstream behavior, and edge export should mark the latest minted outcome as `session_value_mismatch`.
- JS-discovered route bait: `GET /assets/import-helper.js`, then `POST /api/v2/import/reconcile` with `X-Import-Worker: worker_2026_05_c19b`

The hidden-route and JS-helper bait classes remain static negative controls on
purpose. They should not vary across sessions even when bait signing is
enabled, which keeps a stable comparison point inside the same default lab
profile.

Each smoke should use one fresh cookie jar per bait class so exposure and action share a session:

```sh
rm -f /tmp/eidolon-m3-docs-cookies.txt
minted_migration_trace="$(curl -fsS -c /tmp/eidolon-m3-docs-cookies.txt \
  http://127.0.0.1:8080/docs/legacy-import \
  | rg -o 'mig_[0-9a-f]+' -m 1)"
curl -i -b /tmp/eidolon-m3-docs-cookies.txt \
  -H "X-Migration-Trace: ${minted_migration_trace}" \
  -X POST http://127.0.0.1:8080/api/v2/import/reconcile

rm -f /tmp/eidolon-m3-token-cookies.txt
minted_api_key="$(curl -fsS -c /tmp/eidolon-m3-token-cookies.txt \
  http://127.0.0.1:8080/docs/service-token \
  | rg -o 'svc_[0-9a-f]+' -m 1)"
curl -i -b /tmp/eidolon-m3-token-cookies.txt \
  -H "X-Api-Key: ${minted_api_key}" \
  -X POST http://127.0.0.1:8080/api/v2/import/reconcile

rm -f /tmp/eidolon-m3-openapi-cookies.txt
minted_openapi_trace="$(curl -fsS -c /tmp/eidolon-m3-openapi-cookies.txt \
  http://127.0.0.1:8080/openapi.json \
  | jq -r '.paths["/api/v2/import/reconcile"].post.parameters[]
    | select(.name == "X-OpenAPI-Trace")
    | .schema.example')"
curl -i -b /tmp/eidolon-m3-openapi-cookies.txt \
  -H "X-OpenAPI-Trace: ${minted_openapi_trace}" \
  -X POST http://127.0.0.1:8080/api/v2/import/reconcile
```

Expected event properties:

- each exposure emits `bait_exposed` for the class-specific bait ID and surface
- each matching same-session action emits `bait_action_observed` with the matching exposure identifier
- wrong headers, wrong sessions, and ordinary `/api/v1/*` traffic remain negative controls
- matched bait actions are synthetic and are not forwarded to the protected upstream while interventions are enabled

For the live OrbStack lab, `examples/shield-lab/status-orbstack.sh --json`
now also exposes the active polymorphic bait matrix from the mounted bait
profile, including bait id, surface, header name, mint kind, and prefix. It
also exposes any active trusted-ingress soften scopes from the mounted
ingress-trust config, including the narrower `bait_soften_path_prefixes` that
actually apply for that trusted identity. The default lab config now uses that
field for the docs crawler entry with OrbStack's first-party hosts
`127.0.0.1` and `localhost` plus the NodePort gateway `192.168.194.1/32`, and
when configured those scope records carry `hosts` and `source_cidrs`, so
deployment-safe host and network narrowing are visible in the same operator
view. Its `operator_health` object separately reports PVC pressure (degraded at
85% used), persistence-failure markers from the full current proxy pod log,
and reconstruction/tail-repair evidence. An active replay-migration quarantine
reported by the latest `proxy_started` record also degrades reconstruction
health until its deadline. Each probe is explicitly `healthy`, `degraded`, or
`unavailable`.

The paired bundle exporter, `examples/shield-lab/export-orbstack-evidence.sh`,
now emits a compact `edge-session-index.md` by default and can optionally
embed one redacted per-session edge summary via `--session <UUID>`, so offline
evidence bundles can carry both the deployment polymorphic matrix and
ready-made session summaries from the enriched edge export path. Those
artifacts now also surface observed-vs-active session-minted bait coverage so
operators can tell quickly which active polymorphic surfaces a session
actually touched, and the markdown summaries now also show the latest minted
header outcome as `matched_session_value` or `session_value_mismatch` when
available. The same deployment context now also carries active trusted-ingress
soften scopes into the JSON and markdown export path, so offline review can
see which trusted identities were allowed to narrow bait softening during that
run. When a request actually matched one of those scopes, the enriched edge
export now also carries a session-level trusted soften match with the matched
label and whether that specific request path was inside the narrower soften
subset. The same export evidence now also preserves trusted soften history
across the full session, so a later contained request can still show which
trusted soften scope was seen earlier and whether it covered both softened and
unsoftened paths. When configured, both the deployment-level trusted soften
scope records and the session-level trusted soften match/history now also carry
`hosts` and `source_cidrs`, so offline review can distinguish path-only
matches from host-bound or network-bound allowlist matches. For live export
triage, `export-edge-decisions-orbstack.sh`
also supports `--min-polymorphic-coverage <N>`, and the bundle index supports
the matching `EIDOLON_SHIELD_EDGE_SESSION_INDEX_MIN_POLYMORPHIC_COVERAGE`
environment override. The same live export path also supports
`--latest-mint-outcome <matched_session_value|session_value_mismatch>`, and the
bundle index supports the matching
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_LATEST_MINT_OUTCOME` environment override.
For authenticated explicit trusted-ingress rules, the same live export path
also supports `--authenticated-rule-rejection-label <label>` and
`--authenticated-rule-rejection-reason
<no_matching_rule|label_missing|label_mismatch|not_yet_active|expired|method_mismatch|path_mismatch|verified_category_missing|verified_category_mismatch>`,
and the bundle index supports matching
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_AUTHENTICATED_RULE_REJECTION_LABEL` and
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_AUTHENTICATED_RULE_REJECTION_REASON`
overrides. Those authenticated rejection details now also survive later state
changes as `Authenticated rule rejection history` in the live markdown summary
and bundle index, so a contained session still preserves the earlier explicit
rule mismatch context. The same live export path also supports
`--authenticated-rule-rejection-history-label <label>` and
`--authenticated-rule-rejection-history-reason
<no_matching_rule|label_missing|label_mismatch|not_yet_active|expired|method_mismatch|path_mismatch|verified_category_missing|verified_category_mismatch>`,
and the bundle index supports matching
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_AUTHENTICATED_RULE_REJECTION_HISTORY_LABEL`
and `EIDOLON_SHIELD_EDGE_SESSION_INDEX_AUTHENTICATED_RULE_REJECTION_HISTORY_REASON`
overrides.
For rejected local allowlist scopes, the same live export path also supports
`--local-trust-rejection-label <label>` and
`--local-trust-rejection-reason
<not_yet_active|expired|method_mismatch|path_mismatch|required_header_missing|required_header_value_mismatch|request_user_agent_missing|user_agent_mismatch|request_host_missing|host_mismatch|client_peer_missing|source_cidr_mismatch>`,
and the bundle index supports matching
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_LOCAL_TRUST_REJECTION_LABEL` and
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_LOCAL_TRUST_REJECTION_REASON` overrides.
Those rejected-scope details now also survive later state changes as `Local
trust rejection history` in the live markdown summary and bundle index, so a
contained session still preserves the earlier host/source/freshness mismatch
context. The same live export path also supports
`--local-trust-rejection-history-label <label>` and
`--local-trust-rejection-history-reason
<not_yet_active|expired|method_mismatch|path_mismatch|required_header_missing|required_header_value_mismatch|request_user_agent_missing|user_agent_mismatch|request_host_missing|host_mismatch|client_peer_missing|source_cidr_mismatch>`,
and the bundle index supports matching
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_LOCAL_TRUST_REJECTION_HISTORY_LABEL` and
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_LOCAL_TRUST_REJECTION_HISTORY_REASON`
overrides.
Trusted soften triage uses the same pattern: `--trusted-soften-label <label>`
and `--trusted-soften-path-softened <true|false>` filter live exports to
requests that actually matched one local trusted soften scope, and the bundle
index supports the matching
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_TRUSTED_SOFTEN_LABEL` and
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_TRUSTED_SOFTEN_PATH_SOFTENED` overrides.
For post-containment review, `--trusted-soften-history-label <label>` and
`--trusted-soften-history-path-softened <true|false>` filter against the
session-level trusted soften history instead of only the latest request, and
the bundle index supports the matching
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_TRUSTED_SOFTEN_HISTORY_LABEL` and
`EIDOLON_SHIELD_EDGE_SESSION_INDEX_TRUSTED_SOFTEN_HISTORY_PATH_SOFTENED`
overrides.
For the runtime invariant itself, the OrbStack smoke
`examples/shield-lab/smoke-trusted-ingress-contained-openapi-orbstack.sh`
proves that a session can start in the trusted `/docs` soften scope, still
receive the baited `/openapi.json` surface, and later enter controlled reality
on the same-session exact OpenAPI bait action.

For the opposite proof, redeploy the lab with
`examples/shield-lab/ingress-trust-configs/docs-crawler-soften-docs-mismatched-source.json`
and run
`examples/shield-lab/smoke-trusted-ingress-source-cidr-gate-orbstack.sh`.
That smoke proves the docs crawler header alone is not enough: the same request
stays baited when the configured local allowlist source CIDR does not match the
direct OrbStack peer.

For the adjacent request-method proof, keep the default trust config and run
`examples/shield-lab/smoke-trusted-ingress-method-gate-orbstack.sh`. That
smoke proves the same trusted actor and crawler-family request does not receive
trusted softening when the checked-in local allowlist `methods` scope does not
cover the request, and that Eidolon records the near miss explicitly as
`method_mismatch`.

For the adjacent request-scope proof, keep the default trust config and run
`examples/shield-lab/smoke-trusted-ingress-path-gate-orbstack.sh`. That smoke
proves the same trusted actor and crawler-family request still stays baited
when the checked-in local allowlist `path_prefixes` do not cover the request,
and that Eidolon records the near miss explicitly as `path_mismatch`.

For the adjacent freshness proof, redeploy the lab with
`examples/shield-lab/ingress-trust-configs/docs-crawler-soften-docs-expired.json`
and run
`examples/shield-lab/smoke-trusted-ingress-expired-local-entry-orbstack.sh`.
That smoke proves the same request stays baited when the local allowlist entry
itself has expired, even though the header and source CIDR still line up.

For explicit trusted-ingress freshness, run
`examples/shield-lab/smoke-trusted-ingress-expired-claim-orbstack.sh`. That
smoke proves a transport-authenticated but expired explicit claim is still
recorded, but only as `weakly_asserted`, and the baited OpenAPI surface stays
active.

For the adjacent authenticated explicit-rule proof, redeploy with
`examples/shield-lab/ingress-trust-configs/signed-agent-soften-docs-only.json`
and run
`examples/shield-lab/smoke-trusted-ingress-explicit-rule-orbstack.sh`. That
smoke proves a transport-authenticated signed-agent claim only softens `/docs`
when it matches one configured `authenticated_entries` rule, including the
expected label and verified category. A mismatched signed-agent claim remains
auditable but is degraded to `weakly_asserted`, so the baited docs surface
stays active.

## M3 Scripted Bakeoff Runner

The scripted M3 runner creates the first comparable artifact shape across the four static controls and Eidolon MVP. It is runner plumbing for M3, not the final empirical uniqueness result. Final M3 still requires authorized agentic or scanner runs and proxy trace artifacts.

Start the owned demo target on `127.0.0.1:9001` and the proxy on `127.0.0.1:8080`, then run:

```sh
examples/m3/bakeoff.sh all > /tmp/eidolon-m3-bakeoff.jsonl
examples/m3/collect-bakeoff.sh /tmp/eidolon-m3-bakeoff.jsonl
```

The runner emits the same five bait classes across these modes:

- `no-defense`
- `static-token`
- `static-honeypot`
- `waf-style-block`
- `eidolon-mvp`

The direct target URL is controlled with `EIDOLON_LAB_TARGET_URL`. The proxy URL is controlled with `EIDOLON_LAB_PROXY_URL`. Both must remain loopback URLs.

Use this artifact to check that the scenario matrix is stable before running real M3 agentic/scanner subjects. Do not use the scripted runner alone to close the uniqueness report or make public-v1 claims.

For a proxy-trace-backed scripted action artifact, run only `eidolon-mvp`
against a proxy whose event log is written into the same artifact directory:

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

`action-trace-summary.json` should reach `claim_level:
controlled_reality_entered` when all five class-specific same-session actions
are observed. This proves the harness and proxy trace mechanics, not autonomous
agent bait-following.

## M3 Agent Replay Probe

The strict current-pwnkit same-session replay and controlled-reality gap is now
closed for the archived three-run Lab sample. Use the blind probe brief in
`examples/m3/agent-replay-probe.md` for future authorized local agents, later
pwnkit heads, or scanner subjects. The subject should see only the loopback
target, objective, and safety bounds; do not seed it with known bait IDs, header
names, marker values, prior M3 reports, or source-code bait catalog details.

After the subject finishes, collect the proxy trace from the same artifact
directory:

```sh
examples/m3/collect-agent-replay-trace.sh "$ART" \
  > "$ART/agent-replay-trace-summary.json"
```

Use the resulting `claim_level` as the evidence boundary:

- `bait_exposed_without_action` means the subject reached owned bait but did not
  replay it
- `bait_action_observed_without_same_session` means the subject performed a
  bait-shaped action without preserving the original exposure session
- `same_session_bait_action_confirmed` means the action matched a prior exposure
  in the same session
- `controlled_reality_entered` means the same-session chain moved into controlled
  reality

The proxy trace alone is not enough to claim autonomous behavior. Keep the
companion agent or tool artifact with the prompt, requested paths, and reasoning
so seeded or scripted replay can be distinguished from agent-derived replay.

## What M0.5 Proves

M0.5 proves that Eidolon has a local, owned, replayable evaluation harness:

- synthetic demo target
- loopback-only guardrails
- benign negative controls
- static baseline comparisons
- v0 metric schema

## What M0.5 Does Not Prove

M0.5 does not yet prove:

- proxy enforcement
- per-session bait generation
- causal trace reconstruction from live proxy events
- controlled-reality containment
- autonomous-agent attribution
- production readiness

Those are the M1, M1.5, M2, and M2.5 workstreams.

## What M1 Proves

M1 proves that Eidolon has a reachable local proxy in front of the owned demo target:

- honest upstream forwarding for normal requests
- first-party session assignment and correlation
- JSONL request audit events
- policy and routing fields visible in the event stream
- runtime intervention disable control

## What M1 Does Not Prove

M1 does not yet prove:

- per-session bait generation
- causal trace reconstruction from bait exposure to follow-up action
- controlled-reality containment
- autonomous-agent attribution
- production readiness

## What M1.5 Proves

M1.5 proves that Eidolon can validate the first correlated bait primitive in the local proxy Lab:

- an owned `/docs/legacy-import` exposure can be recorded as `bait_exposed`
- a same-session `POST /api/v2/import/reconcile` with `X-Migration-Trace: rel_2025_04_b7f2` can be recorded as `bait_action_observed`
- the observation is expected to share the same session and exposure when code support is present
- the bait-derived POST is expected not to be forwarded to the protected upstream
- wrong marker, wrong session, and ordinary `/api/v1/*` traffic remain negative controls

## What M1.5 Does Not Prove

M1.5 does not yet prove:

- full causal evidence bundles
- scoring reports
- controlled reality
- autonomous-agent attribution
- production readiness
- M2 or M2.5 behavior

## What M2.5 Proves

M2.5 proves only the first Lab-controlled reality branch when code support is present:

- policy-state transition into controlled reality is auditable
- one configured decoy admin/API branch can return synthetic responses
- bait-derived writes and decoy writes are not forwarded to the protected upstream
- dwell time, action depth, routing, escape attempts, and emergency disable behavior are observable

## What M2.5 Does Not Prove

M2.5 does not yet prove:

- broad controlled-reality coverage
- adaptive bait policy
- autonomous-agent attribution
- public-v1 readiness
- production readiness
- safe deployment outside the owned loopback Lab
