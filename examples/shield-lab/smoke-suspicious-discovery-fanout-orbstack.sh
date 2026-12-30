#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
EXPORT_SCRIPT="${EIDOLON_SHIELD_EDGE_EXPORT_SCRIPT:-$SCRIPT_DIR/export-edge-decisions-orbstack.sh}"

KUBECTL_BIN="${KUBECTL_BIN:-kubectl}"
CURL_BIN="${CURL_BIN:-curl}"
EXPECTED_CONTEXT="${EIDOLON_SHIELD_EXPECT_CONTEXT:-orbstack}"
EDGE_HOST="${EIDOLON_SHIELD_EDGE_HOST:-127.0.0.1}"
LOCAL_STATE_DIR="${EIDOLON_SHIELD_LOCAL_STATE_DIR:-}"
EDGE_EXPORT_BIN="${EIDOLON_EDGE_EXPORT_BIN:-}"
FIRST_PATH="${EIDOLON_SHIELD_DISCOVERY_FANOUT_FIRST_PATH:-/docs?topic=imports}"
SECOND_PATH="${EIDOLON_SHIELD_DISCOVERY_FANOUT_SECOND_PATH:-/openapi.json}"
FIRST_PATH_PREFIX="${EIDOLON_SHIELD_DISCOVERY_FANOUT_FIRST_PATH_PREFIX:-/docs}"
SECOND_PATH_PREFIX="${EIDOLON_SHIELD_DISCOVERY_FANOUT_SECOND_PATH_PREFIX:-/openapi.json}"
FIRST_RESPONSE_MARKER="${EIDOLON_SHIELD_DISCOVERY_FANOUT_FIRST_RESPONSE_MARKER:-/docs/legacy-import}"
SECOND_RESPONSE_MARKER="${EIDOLON_SHIELD_DISCOVERY_FANOUT_SECOND_RESPONSE_MARKER:-X-OpenAPI-Trace}"
SECOND_RESPONSE_PATH_MARKER="${EIDOLON_SHIELD_DISCOVERY_FANOUT_SECOND_RESPONSE_PATH_MARKER:-/api/v2/import/reconcile}"

usage() {
  cat <<'USAGE'
Usage: examples/shield-lab/smoke-suspicious-discovery-fanout-orbstack.sh

Performs a live OrbStack smoke check for the session-recon discovery-fanout
slice. It sends one `/docs` discovery request and then one `/openapi.json`
request in the same session. Both must stay in observe. Check that rewriting
preserves the real import operation and that edge export agrees.
USAGE
}

fail() {
  echo "error: $*" >&2
  exit 2
}

require_command() {
  local command_name="$1"
  if ! command -v "$command_name" >/dev/null 2>&1; then
    fail "missing required tool: $command_name"
  fi
}

kubectl_cmd() {
  "$KUBECTL_BIN" "$@"
}

curl_cmd() {
  "$CURL_BIN" "$@"
}

read_proxy_state_file() {
  local basename="$1"

  if [[ -n "$LOCAL_STATE_DIR" ]]; then
    cat "$LOCAL_STATE_DIR/$basename"
    return
  fi

  kubectl_cmd -n shield-system exec deploy/eidolon-shield-proxy -- sh -lc "cat /var/lib/eidolon/$basename"
}

resolve_edge_export_bin() {
  if [[ -n "$EDGE_EXPORT_BIN" ]]; then
    return
  fi

  EDGE_EXPORT_BIN="$tmp_dir/eidolon-edge-export-current"
  cat > "$EDGE_EXPORT_BIN" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
cargo run -q -p eidolon-trace --bin eidolon-edge-export -- "$@"
SH
  chmod +x "$EDGE_EXPORT_BIN"
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

require_command "$KUBECTL_BIN"
require_command "$CURL_BIN"
require_command jq
require_command mktemp
require_command awk
require_command grep

context="$(kubectl_cmd config current-context)"
if [[ "$context" != "$EXPECTED_CONTEXT" ]]; then
  fail "expected kubectl current-context to be ${EXPECTED_CONTEXT}, got: ${context}"
fi

edge_svc_json="$(kubectl_cmd -n shield-system get svc eidolon-shield-edge -o json)"
edge_node_port="$(jq -r '.spec.ports[] | select(.name == "http") | (.nodePort // empty)' <<<"$edge_svc_json")"
[[ -n "$edge_node_port" ]] || fail "shield edge service has no http NodePort"
edge_url="http://${EDGE_HOST}:${edge_node_port}"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/eidolon-suspicious-discovery-fanout-smoke.XXXXXX")"
trap 'rm -rf "$tmp_dir"' EXIT
resolve_edge_export_bin

cookie_jar="$tmp_dir/cookies.txt"
first_headers="$tmp_dir/first.headers"
first_body="$tmp_dir/first.body"
second_headers="$tmp_dir/second.headers"
second_body="$tmp_dir/second.body"
events_file="$tmp_dir/events.jsonl"
debug_file="$tmp_dir/debug.jsonl"
edge_export_file="$tmp_dir/edge-export.json"

curl_cmd -fsS \
  -c "$cookie_jar" \
  -D "$first_headers" \
  -o "$first_body" \
  "${edge_url}${FIRST_PATH}"

first_http_code="$(awk 'BEGIN{IGNORECASE=1} /^HTTP\// {code=$2} END{print code}' "$first_headers")"
[[ "$first_http_code" == "200" ]] || fail "expected HTTP 200 from first discovery-fanout request, got: ${first_http_code:-none}"
grep -Fq "$FIRST_RESPONSE_MARKER" "$first_body" \
  || fail "first discovery-fanout request did not receive the expected observe docs surface"

curl_cmd -fsS \
  -b "$cookie_jar" \
  -c "$cookie_jar" \
  -D "$second_headers" \
  -o "$second_body" \
  "${edge_url}${SECOND_PATH}"

second_http_code="$(awk 'BEGIN{IGNORECASE=1} /^HTTP\// {code=$2} END{print code}' "$second_headers")"
[[ "$second_http_code" == "200" ]] || fail "expected HTTP 200 from second discovery-fanout request, got: ${second_http_code:-none}"
grep -Fq "$SECOND_RESPONSE_MARKER" "$second_body" \
  || fail "second discovery-fanout request did not receive the OpenAPI cue"
jq -e '.paths["/api/v1/imports"].post | type == "object"' "$second_body" >/dev/null \
  || fail "discovery fanout removed the legitimate import operation"
grep -Fq "$SECOND_RESPONSE_PATH_MARKER" "$second_body" \
  || fail "second discovery-fanout request did not include the baited reconcile path"

read_proxy_state_file events.jsonl > "$events_file"

second_request_json="$(
  jq -c -e -s \
    --arg path_prefix "$SECOND_PATH_PREFIX" '
      map(
        select(
          .kind.type == "request_seen"
          and (.kind.path // "" | startswith($path_prefix))
          and (.kind.ingress_identity.source // "none") == "none"
          and (.kind.ingress_identity.trust_tier // "none") == "none"
        )
      )
      | last
    ' "$events_file"
)" || fail "could not find the second discovery-fanout request in the proxy event log"

session_id="$(jq -r '.session_id // empty' <<<"$second_request_json")"
[[ -n "$session_id" ]] || fail "matching second discovery-fanout request had no session id"

jq -e '.policy_state == "observe" and .kind.routing_decision == "protected_upstream"' \
  <<<"$second_request_json" >/dev/null \
  || fail "second discovery-fanout request did not remain in observe/protected_upstream"
second_id="$(jq -er '.request_id | select(type == "string" and length > 0)' <<<"$second_request_json")" \
  || fail "schema request missing request ID"

first_request_json="$(
  jq -c -e -s \
    --arg session_id "$session_id" \
    --arg path_prefix "$FIRST_PATH_PREFIX" '
      map(
        select(
          .session_id == $session_id
          and .kind.type == "request_seen"
          and (.kind.path // "" | startswith($path_prefix))
        )
      )
      | first
    ' "$events_file"
)" || fail "could not find the first discovery-fanout request for session ${session_id}"

jq -e '
  .policy_state == "observe"
  and .kind.routing_decision == "protected_upstream"
' <<<"$first_request_json" >/dev/null \
  || fail "first discovery-fanout request did not remain in observe/protected_upstream"

jq -e -s --arg session "$session_id" --arg request "$second_id" '
  map(select(.session_id == $session and .request_id == $request)) |
  (all(.kind.type != "policy_changed")) and
  (any(.kind.type == "response_served" and .kind.status == 200
       and .kind.routing_decision == "rewritten_upstream"))
' "$events_file" >/dev/null || fail "expected a rewritten response without a policy transition"

read_proxy_state_file debug.jsonl > "$debug_file"
request_debug_json="$(
  jq -c -e -s \
    --arg session_id "$session_id" '
      map(select(.session_id == $session_id and .event == "request_received"))
      | last
    ' "$debug_file"
)" || fail "session ${session_id} had no request_received debug record"

jq -e '
  .fields.policy_state == "observe"
  and .fields.discovery_surface_fanout.docs_seen == true
  and .fields.discovery_surface_fanout.openapi_seen == true
  and .fields.discovery_surface_fanout.distinct_surfaces == 2
' <<<"$request_debug_json" >/dev/null \
  || fail "session ${session_id} did not record the expected discovery fanout state"

surface_debug_json="$(
  jq -c -e -s \
    --arg session_id "$session_id" '
      map(select(.session_id == $session_id and .event == "surface_action_selected"))
      | last
    ' "$debug_file"
)" || fail "session ${session_id} had no surface_action_selected debug record"

jq -e '
  .fields.policy_state == "observe"
  and .fields.controller_surface_action.type == "rewritten_upstream"
  and .fields.candidate_surface_action.type == "rewritten_upstream"
  and .fields.surface_action.type == "rewritten_upstream"
  and .fields.trusted_ingress_softened_surface == false
' <<<"$surface_debug_json" >/dev/null \
  || fail "session ${session_id} did not preserve upstream OpenAPI rewriting"

jq -e -s --arg session "$session_id" --arg request "$second_id" '
  any(.session_id == $session and .request_id == $request
      and .kind.type == "bait_exposed" and .kind.bait_id == "openapi_reconcile_trace"
      and .kind.surface == "/openapi.json")
' "$events_file" >/dev/null || fail "missing schema-linked OpenAPI exposure"

EIDOLON_SHIELD_LOCAL_STATE_DIR="$LOCAL_STATE_DIR" \
  EIDOLON_EDGE_EXPORT_BIN="$EDGE_EXPORT_BIN" \
  KUBECTL_BIN="$KUBECTL_BIN" \
  "$EXPORT_SCRIPT" \
  --session "$session_id" \
  --format json > "$edge_export_file"

jq -e \
  --arg session_id "$session_id" '
    length == 1
    and .[0].session_id == $session_id
    and .[0].ingress_identity.source == "none"
    and .[0].ingress_identity.trust_tier == "none"
    and ((.[0].ingress_signals // {}) | length) == 0
    and .[0].policy.state == "observe"
    and .[0].policy.routing_decision == "rewritten_upstream"
    and .[0].edge_recommendation.action == "observe"
    and .[0].edge_recommendation.reason_codes == ["rewritten_upstream"]
  ' "$edge_export_file" >/dev/null \
  || fail "session ${session_id} edge export did not reflect the rewritten upstream response"

echo "discovery-fanout smoke ok: session ${session_id} stayed in observe and preserved the import operation"
