# Eidolon

Eidolon is a proof of concept Rust-first active defense project for autonomous cyber agents.

> **Release status:** Eidolon `v0.3.0` is a research alpha for owned,
> authorized lab environments. It is not production-ready, a security
> boundary, or a general AI-attacker detector.

An eidolon is a phantom or constructed likeness. The name fits the core mechanism: show hostile autonomous agents a controlled likeness of the target, then trace whether they act on that synthetic evidence.

The core idea:

```text
Control what an autonomous pentesting agent observes,
watch what it does with that evidence,
and route suspicious sessions away from real assets.
```

Short framing:

```text
Eidolon is a Blackwall for autonomous cyber agents.
```

Precise framing:

```text
Eidolon is target-side active defense for agentic reconnaissance and exploitation loops.
```

## What It Does

Eidolon sits in front of a web app, API, docs site, repo mirror, or other exposed developer surface.

It can:

- serve normal traffic to the real target
- expose controlled false affordances to suspicious sessions
- generate per-session causal bait
- detect bait-derived follow-up actions
- reconstruct target-side behavioral traces
- route suspicious sessions into controlled reality
- produce evidence reports

The first proof-of-concept is deliberately narrow:

```text
agentic scanner -> Eidolon proxy -> local target app
```

Eidolon adds safe fake surfaces such as docs, OpenAPI routes, and sterile debug endpoints. If a scanner consumes the fake evidence and acts on it, Eidolon can correlate the chain.

## What It Is Not

Eidolon is not:

- a hack-back tool
- malware
- an exploit framework
- another autonomous pentester
- a generic WAF
- a generic honeypot
- an MCP firewall
- a prompt-injection scanner
- a promise to perfectly detect "AI attackers"
- a way to attribute actor identity, intent, autonomy, model, vendor, or model
  family from semantic similarity or benchmark behavior

The project is defensive. It may degrade hostile behavior inside a protected boundary, but it must not compromise infrastructure outside that boundary.

## License And Defensive Use

Eidolon is licensed under the Apache License, Version 2.0.

This project is intended for defensive use on owned or authorized systems. Contributions and reports must stay within that boundary: no hack-back, malware, real exploit bait, real secrets, third-party targeting, or attacker infrastructure compromise.

For details, see [SECURITY.md](SECURITY.md), [docs/safety.md](docs/safety.md), and [docs/threat-model.md](docs/threat-model.md).

## Core Primitive

The important primitive is **causal bait**.

```text
bait A can plausibly cause action B
therefore action B implies the actor consumed bait A
```

Example:

```text
/docs/legacy-import
  says: "Legacy import accepts X-Debug-Bypass: rel_2025_04_b7f2"
  points to: POST /api/v2/import/reconcile

later:
  POST /api/v2/import/reconcile
  X-Debug-Bypass: rel_2025_04_b7f2
```

Eidolon does not need the agent's chain of thought. It infers behavior from target-side observations.

## Project Modes

Eidolon has two related modes.

```text
Eidolon Lab
```

A research harness for evaluating autonomous pentesting systems under controlled deception.

```text
Eidolon Shield (future)
```

The planned deployable target-side defense layer for web/API surfaces.

Lab comes first. Shield comes after the mechanism is proven.

## Quick Start

**First visit?** [Watch the 25-second introduction](media/eidolon-lab.mp4),
then [follow a browser and a scripted cue follower](docs/lab-runbook.md#first-run-read-the-evidence).
On Linux x86_64 or Apple Silicon macOS with Git, Python 3.9+ and Rust/Cargo
1.95+, start in an empty directory:

```sh
git clone --depth 1 https://github.com/Darkroom4364/eidolon.git
cd eidolon
python3 examples/lab.py --check
python3 examples/reproduce.py > ../lab-results.json
python3 examples/audit.py examples/fixtures/audit-v2.jsonl
```

Run each command only if the previous one succeeded. The JSON contains
live loopback measurements; the Markdown explains a separate synthetic
trace. [Read the results and clean up](docs/lab-runbook.md#read-the-results).
These commands require **source from main**, not the v0.3.0 downloads.

For an interactive Lab, choose a path below. None of these setups is
a production security boundary. Use the [GitHub Releases](https://github.com/Darkroom4364/eidolon/releases)
assets for a fixed version rather than the rolling `lab` images or CI builds.

### Docker Compose — no local Rust or Python

For v0.3.0, download `deploy.sh` from the
[release assets](https://github.com/Darkroom4364/eidolon/releases/tag/v0.3.0)
and run `sh deploy.sh` from an empty directory. Use `sh deploy.sh down` to
discard state. The release script pins that release's Compose checksum.

The source checkout script remains pinned to v0.2.0. Both scripts require
Docker Engine 28+, Compose v2.20+, curl and `sha256sum` or `shasum`:

```sh
sh scripts/deploy.sh
```

The script verifies and caches the release's digest-pinned Compose file,
starts project `eidolon-lab`, waits for health and prints the local URL.
Use `EIDOLON_PORT=19102 sh scripts/deploy.sh` for another port.
Run `sh scripts/deploy.sh down` to stop and discard state. To run from an
empty directory, download [the script](scripts/deploy.sh) and use
`sh deploy.sh` instead. Inspect downloaded scripts before running them.

With Docker Engine 28+ and Compose v2.20+, choose one of these paths:

- **Hosted images** (Linux amd64 or arm64): download the release's
  `compose.yaml` into an empty directory. It pins the proxy and demo by
  digest. No Dockerfiles, source checkout, or compiler needed. The file in
  the source tree instead tracks `lab` on main; use `EIDOLON_TAG=sha-<full commit SHA>`
  there to select a specific published build.

  ```sh
  docker compose -f compose.yaml up --pull always --no-build --wait
  ```

- **Build locally** from this checkout: Compose automatically includes
  `compose.override.yaml`, which builds local tags without overwriting the
  hosted images. The first build downloads dependencies.

  ```sh
  docker compose up --build --wait
  ```

Open [http://127.0.0.1:9102/docs](http://127.0.0.1:9102/docs). Only the
proxy publishes a port, on IPv4 loopback. Its health check reaches the demo
over a private network. Logs and state use a disposable memory filesystem
capped at 512 MiB. Stop and remove the Lab with `docker compose down`. If port 9102
is busy, prefix the start command with `EIDOLON_PORT=19102` and use that
port in the URL. Use `docker compose logs` to diagnose startup.

The three GHCR packages are `ghcr.io/darkroom4364/eidolon-proxy`,
`ghcr.io/darkroom4364/eidolon-demo-target`, and
`ghcr.io/darkroom4364/eidolon-controlled-reality`. The Compose Lab uses the
first two; the standalone renderer is for the isolated Lab profile. Publishing
requires successful CI including the dependency audit and both native image
builds. Owner pushes to `lab-preview/` branches publish commit tags only;
pull requests never publish. New GHCR packages are private by default.

### Prebuilt Lab — no checkout or Rust

With Python 3.9+, download **one** `.tar.gz` and its matching `.tar.gz.sha256`
from [GitHub Releases](https://github.com/Darkroom4364/eidolon/releases)
into an empty directory. Choose `eidolon-lab-linux-x86_64` (Ubuntu 22.04 or
compatible) or `eidolon-lab-macos-arm64` (Apple Silicon). The binaries
are unsigned and not notarized. Verify and run:

```sh
shasum -a 256 -c eidolon-lab-*.tar.gz.sha256 &&
tar -xzf eidolon-lab-*.tar.gz &&
cd eidolon-lab-*/ &&
python3 lab.py --prebuilt
```

The checksum detects corruption, not publisher identity. Open the printed
`/docs` URL. Ctrl+C stops both processes and removes temporary state.
Use `python3 lab.py --prebuilt --check` for a one-shot health check.
The standalone tools are in `bin/`; `bin/degradation-qualify` runs the
offline benchmark. To build the archive locally on either supported platform,
run `python3 scripts/package-lab.py` from source and look in `target/lab-dist/`.

### From source

From this checkout on Linux x86_64 or macOS arm64, with Rust 1.95+ and
Python 3.9+ installed, run:

```sh
python3 examples/lab.py
```

Open the `/docs` URL printed after the health check passes. The launcher
builds both binaries and starts the synthetic target and proxy on automatically
selected loopback ports. No cluster, credentials, or Python packages are
required. Ctrl+C stops both processes and
removes the temporary logs and state. For a one-shot smoke test, use
`python3 examples/lab.py --check`.

### Manual startup with persistent logs

Use this path for the Lab runbook or to run without Python. It requires Rust
1.95+ and `curl`. Start the owned demo target:

```sh
cargo run -p eidolon-demo-target
```

In a second shell, start the proxy:

```sh
cargo run -p eidolon-proxy -- \
  --listen-addr 127.0.0.1:8080 \
  --upstream http://127.0.0.1:9001 \
  --event-log /tmp/eidolon-events.jsonl \
  --debug-log /tmp/eidolon-debug.jsonl \
  --intervention-control /tmp/eidolon-interventions.txt \
  --policy-state /tmp/eidolon-policy-state.json
```

Exercise the local Lab surface:

```sh
curl -i -c /tmp/eidolon-cookies.txt http://127.0.0.1:8080/docs
```

The complete owned-target walkthrough, evidence commands, and cleanup steps
are in [docs/lab-runbook.md](docs/lab-runbook.md).

## Repository Layout

```text
crates/
  eidolon-core/   shared event, bait, policy, and scoring types
  eidolon-degradation/  offline demo-task correctness and cost benchmark
  eidolon-bait/   bait generation and verification primitives
  eidolon-trace/  event correlation and trace reconstruction
  eidolon-semantic-canary/  bounded offline synthetic benchmark scorer
  eidolon-proxy/  reverse proxy entrypoint

docs/
  completed-project.md
  name.md
  ai-labyrinth-vs-eidolon.md
  landscape-validation-2026-05-03.md
  proposal.md
  architecture.md
  learning-hardness.md
  threat-model.md
  engineering-operating-policy.md
  mvp-plan.md
  safety.md
  lab.md
  lab-runbook.md
  lab-metrics.md
  research-anchors.md
  roadmap.md
  trusted-ingress-signal-contract.md
  m4-edge-operations.md

examples/
  baselines/
  demo-target/
  edge/
  m3/
  metrics/
  qualification/
  semantic-canary/
  shield-lab/
```

## Current Status

Eidolon Lab `v0.3.0` adds a live scripted comparison to the offline task
benchmark, native bundles and container distribution. The comparison tests
delivery and containment, not autonomous agent behavior. Issue `#213` recorded a one-time
advisory engineering review; findings `#207` through `#212` were resolved
independently, and proposed repository-wide enforcement in `#214` was retired.

Semantic-canary/GDOP-style work is currently an offline, synthetic benchmark
lane only. It is not production routing, actor attribution, model fingerprinting,
or accepted bait proof. Any future runtime work requires separate review under
`docs/semantic-canary-benchmark.md`; this benchmark does not authorize it.

Run the deterministic embedded held-out qualification and emit its summary-only
artifact with:

```sh
cargo run -p eidolon-semantic-canary --bin eidolon-semantic-canary-qualify --locked
```

Run the separate offline [demo-task benchmark](docs/lab-metrics.md#offline-demo-task-qualification)
to check recorded client outcomes and costs against seeded ground truth:

```sh
cargo run -p eidolon-degradation --bin degradation-qualify --locked
```

This measures baseline client errors, not the effect of enabling Eidolon.

For the live [matched Lab comparison](docs/lab-metrics.md#matched-loopback-comparison),
run this from a source checkout with Python 3.9+ and Rust 1.95+:

```sh
python3 examples/compare.py
```

This checks whether synthetic task batches reach an instrumented upstream
directly, with a static decoy, and through a real Lab proxy. It uses fixed
clients, not models. [Watch the short Lab introduction](media/eidolon-lab.mp4).

For [labeled benign sessions](docs/lab-metrics.md#labeled-benign-sessions),
run `python3 examples/benign.py` from the same checkout. It measures
false positives and containment separately across six scripted sessions
and checks an independent positive control. It complements, rather than
replaces, the matched comparison.

### Reproduce a Lab result

From a clean Git checkout with Python 3.9+ and Rust 1.95+, run:

```sh
python3 examples/reproduce.py > ../lab-results.json
```

This builds once, runs the comparison, benign sessions and synthetic audit
twice with fresh Lab state, and only prints a JSON result if qualification
and deterministic comparisons pass. To check a published result, check out
its `source_revision` and run `python3 examples/reproduce.py --verify ../lab-results.json`.
See [Lab result verification](docs/lab-metrics.md#reproducing-a-lab-result)
for inputs, expected findings and limits.

### Offline evidence audit

Run `python3 examples/audit.py /tmp/eidolon-events.jsonl > audit.md` on a
saved v2 event log. The report numbers sessions and requests in file order,
omits paths and raw identifiers, and compares session evidence with the
2026-12-22 scripted cue-follower run. Only matched session mints count toward
that comparison. A linked action alone does not identify an agent.

Optionally add `--receiver hits.jsonl` for independent upstream observations:
one JSON object per received request with a string `request_id` matching the
proxy event ID. Use only a receiver with shared IDs from the same run.
Without this input, upstream delivery is unknown. Even with it, check capture
completeness before interpreting zero observed hits.

The audit needs only Python 3.9+ and local files. It reads UTF-8 JSONL in
file order, one v2 event per line, with session ID, timezone-aware timestamp
and a recognized event kind. Missing request links, duplicate exposures,
incomplete request pairs or rejected mint proofs cannot establish a chain.
The exposure and action must have the same recorded bait class. The action
request must have been routed to `eidolon_owned` or `controlled_reality`.
A confirmed action and a controlled response on that request are separate
findings. Later routing is measured from the first recorded entry marker,
even if the cause of that entry is unverified. Receiver counts are distinct
request IDs, not network attempts; unmatched IDs make the total unknown.

Exit 0 means a report was produced, **not** that the run passed. Review its
warnings. Unreadable files, malformed records and conflicting request owners
exit 1; invalid CLI usage exits 2. The scripted column is a historical
reference, not a measurement of the input's task success or false positives.

The repository already includes:

- a Rust reverse proxy with per-session policy state, controlled reality, and
  replayable JSONL evidence
- a correlated M3 bait catalog plus bait-profile overrides for owned validation
  runs
- offline trace scoring, Markdown reporting, and edge-decision export
- trusted-ingress normalization with transport-auth gating and scoped bait
  softening
- an OrbStack shield-lab deployment with live status, evidence export,
  edge-decision export, trusted-ingress smoke checks, and Kali VM validation
- an authenticated standalone controlled-reality renderer wired into the
  pinned kind/Calico Lab profile with default-deny network policy, bounded
  capacity, outage, kill-switch, and escape-path validation

The `#213` review strengthened the merged baseline through fail-closed
bait-action routing, correct evidence classification, protected session
identity, request-linked causality, bounded state, and canonical request
targets. Those corrections do not by themselves make a production-readiness
claim.

Known v0.3 limits:

- OrbStack is a behavioral harness, not an isolation proof.
- The kind/Calico proof is local, stateless, and single-replica.
- Managed-cluster portability, high availability, restart-safe renderer state,
  and multi-replica aggregation are not proven.
- The Lab is self-hosted. No hosted service or crates.io distribution is provided.

For the recommended work order and review standards, see
[docs/engineering-operating-policy.md](docs/engineering-operating-policy.md).

For the exact meaning, supported envelope, objective gates, and no-go
conditions of a full `v1.0` release, see
[docs/v1-release-definition.md](docs/v1-release-definition.md).

For the controlled-reality process boundary, verified Lab claims, and residual
limitations, see
[docs/controlled-reality-isolation.md](docs/controlled-reality-isolation.md).

For the end-state definition, see [docs/completed-project.md](docs/completed-project.md).

For naming and positioning, see [docs/name.md](docs/name.md).

For the local owned-target Lab guardrails and demo target, see [docs/lab.md](docs/lab.md).

For the current local Lab runbook, see [docs/lab-runbook.md](docs/lab-runbook.md).

For the first Lab metric definitions and summary schema, see [docs/lab-metrics.md](docs/lab-metrics.md).

For landscape validation, uniqueness risks, and go/no-go criteria, see [docs/landscape-validation-2026-05-03.md](docs/landscape-validation-2026-05-03.md).

For the key distinction from crawler mazes such as Cloudflare AI Labyrinth, see [docs/ai-labyrinth-vs-eidolon.md](docs/ai-labyrinth-vs-eidolon.md).

## Support

This research alpha is maintained on a best-effort basis. Use GitHub Issues for
reproducible bugs and focused feature proposals. Report vulnerabilities
privately as described in [SECURITY.md](SECURITY.md).
