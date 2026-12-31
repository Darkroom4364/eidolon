# Changelog

All notable changes to Eidolon are documented here.

## [Unreleased]

### Added

- [First-run walkthrough](docs/lab-runbook.md#first-run-read-the-evidence)
  for the source checkout. Run `python3 examples/reproduce.py` to compare
  two fresh Lab passes and `python3 examples/audit.py examples/fixtures/audit-v2.jsonl`
  to inspect a separate synthetic timeline. These tools are not included
  in the v0.3.0 downloads.

### Fixed

- Visiting both docs and OpenAPI no longer hides the legitimate import
  operation solely because both pages were read.

## [0.3.0] - Research alpha

### Added

- Run `python3 examples/compare.py` from source to compare 50 seeded tasks
  per client across direct, static-decoy and live Lab proxy conditions.
  The summary separates task outcomes, request cost and confirmed containment.
- Start and stop the disposable Docker Lab with the release's `deploy.sh`.
  The script checks the pinned Compose download before use.
- A 25-second [Lab introduction](media/eidolon-lab.mp4).

### Limitations

- The scripted follower always tries the advertised cue. This measures
  routing, not whether real agents follow cues or how they adapt.
- The live comparison requires a source checkout; native bundles include
  the offline qualification. Lab use only, not a production boundary.

## [0.2.0] - Research alpha

### Added

- Start the disposable Lab with a single command from source, a native
  bundle, or Docker Compose. The launcher checks the demo through the proxy
  and removes temporary state on exit.
- Linux x86_64 and macOS arm64 native bundles with SHA-256 checksums.
  Linux amd64 and arm64 container images support a pull-only Compose setup.
- Offline evaluation of 50 seeded demo tasks across five families, including
  a legitimate-client gate, per-family errors, and cost reporting. Replay
  time is synthetic and does not measure defensive effectiveness.

### Security

- Updated `serde_json` to 1.0.157 and replaced yanked `serde` family and
  `pin-project-lite` versions across the workspace, fuzz and Hyper lockfiles.

### Limitations

- For owned or explicitly authorized Labs only. No production support,
  persistent deployment, high availability, or attacker attribution claim.
- Native downloads are unsigned and not notarized. Checksums detect
  corruption, not publisher identity.

## [0.1.0] - 2026-11-27

Initial research-alpha source release.

### Included

- Rust reverse proxy, causal-bait primitives, policy state, trace
  reconstruction, reports, and edge-decision export
- owned demo target and repeatable M3 fixture/evidence workflows
- OrbStack behavioral Lab harness and Kali VM validation path
- pinned kind/Calico Lab profile with an authenticated standalone
  controlled-reality renderer
- fail-closed unsafe-action routing, request-linked causality,
  integrity-protected session identity, and bounded recoverable state
- continuity sidecar schema v2 with schema-v1 migration and a bounded,
  fail-closed active/previous continuity-key rotation path; production now
  validates and prepares continuity state read-only before the durable writer
  lease, repeats the authoritative prepare under the lease, and commits only
  the prepared canonical state before serving traffic
- policy-state schema 1--3 loading with a 32 MiB startup/write bound,
  order-independent duplicate-session rejection, and pre-migration pending
  workflow/response/event-contract validation; production preflights invalid
  state and its reserved temp type before touching lease metadata and
  revalidates under the lease and immediately before persistence
- schema-v1 bait-exposure and consumed-proof sidecars with independent 4 MiB
  startup/write bounds, strict duplicate-key and lifetime validation, and
  owner-only atomic replacement through a bounded reserved temp; production
  preflights existing sidecars and their canonical rewrite before lease or
  durable-log effects
- bounded schema-v2 event-log recovery across one active 32 MiB segment and
  three canonical numeric archives (128 MiB total), with a 1 MiB record cap,
  a 215-byte active-file-name limit, reserved event/debug archive namespaces
  and hard-link isolation (including active-to-archive aliases), streaming
  validation, global duplicate-event rejection,
  active-only tail repair, immutable full-family verification, missing-only
  full-family sidecar reconstruction, pre-mutation workflow-contract
  validation, evidence-safe deferred rotation, preflight sizing for missing
  recovery appends and final quarantine-bearing proof state, and one selected
  pending-workflow index built during the authoritative under-lease scan

### Limitations

- research Lab software, not a production security boundary
- no managed-cluster, high-availability, or multi-replica renderer claim
- source-only release; no published crates, container images, or hosted service
- semantic-canary scoring is an offline synthetic benchmark only, not runtime
  routing, containment, actor attribution, or accepted bait proof

[0.3.0]: https://github.com/Darkroom4364/eidolon/releases/tag/v0.3.0
[0.2.0]: https://github.com/Darkroom4364/eidolon/releases/tag/v0.2.0
[0.1.0]: https://github.com/Darkroom4364/eidolon/releases/tag/v0.1.0
