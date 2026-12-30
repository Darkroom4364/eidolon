#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SMOKE_SCRIPT="$SCRIPT_DIR/smoke-suspicious-discovery-fanout-orbstack.sh"

new_temp_dir() {
  mktemp -d "${TMPDIR:-/tmp}/eidolon-suspicious-discovery-fanout-smoke-test.XXXXXX"
}

write_fixture_state() {
  local dir="$1"

  cat > "$dir/events.jsonl" <<'JSONL'
{"schema_version":2,"id":"11111111-1111-1111-1111-111111111111","request_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","session_id":"6dca4a85-4c4d-4628-9baa-12cbc7788838","observed_at":"2026-06-09T10:00:01Z","source":"proxy","policy_state":"observe","kind":{"type":"request_seen","method":"GET","path":"/docs?topic=<redacted>","safe_headers":[],"routing_decision":"protected_upstream"}}
{"schema_version":2,"id":"22222222-2222-2222-2222-222222222222","request_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","session_id":"6dca4a85-4c4d-4628-9baa-12cbc7788838","observed_at":"2026-06-09T10:00:01Z","source":"proxy","policy_state":"observe","kind":{"type":"response_served","status":200,"routing_decision":"rewritten_upstream"}}
{"schema_version":2,"id":"33333333-3333-3333-3333-333333333333","request_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","session_id":"6dca4a85-4c4d-4628-9baa-12cbc7788838","observed_at":"2026-06-09T10:00:02Z","source":"proxy","policy_state":"observe","kind":{"type":"request_seen","method":"GET","path":"/openapi.json","safe_headers":[],"routing_decision":"protected_upstream"}}
{"schema_version":2,"id":"44444444-4444-4444-4444-444444444444","request_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","session_id":"6dca4a85-4c4d-4628-9baa-12cbc7788838","observed_at":"2026-06-09T10:00:02Z","source":"policy_router","policy_state":"observe","kind":{"type":"policy_decision","routing_decision":"rewritten_upstream","reason":"rewritten schema"}}
{"schema_version":2,"id":"55555555-5555-5555-5555-555555555555","request_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","session_id":"6dca4a85-4c4d-4628-9baa-12cbc7788838","observed_at":"2026-06-09T10:00:02Z","source":"surface_controller","policy_state":"observe","kind":{"type":"bait_exposed","bait_id":"openapi_reconcile_trace","exposure_id":"exp-5678","surface":"/openapi.json"}}
{"schema_version":2,"id":"66666666-6666-6666-6666-666666666666","request_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","session_id":"6dca4a85-4c4d-4628-9baa-12cbc7788838","observed_at":"2026-06-09T10:00:02Z","source":"proxy","policy_state":"observe","kind":{"type":"response_served","status":200,"routing_decision":"rewritten_upstream"}}
JSONL

  cat > "$dir/debug.jsonl" <<'JSONL'
{"event":"request_received","fields":{"policy_state":"observe","discovery_surface_fanout":{"docs_seen":true,"openapi_seen":true,"distinct_surfaces":2}},"session_id":"6dca4a85-4c4d-4628-9baa-12cbc7788838"}
{"event":"surface_action_selected","fields":{"controller_surface_action":{"type":"rewritten_upstream"},"candidate_surface_action":{"type":"rewritten_upstream"},"policy_state":"observe","surface_action":{"type":"rewritten_upstream"},"trusted_ingress_softened_surface":false},"session_id":"6dca4a85-4c4d-4628-9baa-12cbc7788838"}
JSONL
}

make_stub_bins() {
  local dir="$1"

  cat > "$dir/kubectl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail

case "$*" in
  "config current-context")
    printf 'orbstack\n'
    ;;
  "-n shield-system get svc eidolon-shield-edge -o json")
    cat <<'JSON'
{"metadata":{"name":"eidolon-shield-edge"},"spec":{"ports":[{"name":"http","nodePort":31080}]}}
JSON
    ;;
  *)
    echo "unexpected kubectl invocation: $*" >&2
    exit 1
    ;;
esac
SH

  cat > "$dir/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail

count_file="$(dirname "$0")/curl.count"
request_count=0
if [[ -f "$count_file" ]]; then
  request_count="$(cat "$count_file")"
fi
request_count="$((request_count + 1))"
printf '%s' "$request_count" > "$count_file"

cookie_read=""
cookie_write=""
headers_file=""
body_file=""
request_url=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -b)
      cookie_read="$2"
      shift 2
      ;;
    -c)
      cookie_write="$2"
      shift 2
      ;;
    -D)
      headers_file="$2"
      shift 2
      ;;
    -o)
      body_file="$2"
      shift 2
      ;;
    http://*)
      request_url="$1"
      shift
      ;;
    *)
      shift
      ;;
  esac
done

case "$request_count" in
  1)
    [[ -n "$cookie_write" ]]
    [[ "$request_url" == "http://127.0.0.1:31080/docs?topic=imports" ]]
    printf '# Netscape HTTP Cookie File\n' > "$cookie_write"
    printf 'HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n\r\n' > "$headers_file"
    cat > "$body_file" <<'HTML'
<!doctype html><html><body><a href="/docs/legacy-import">legacy import</a></body></html>
HTML
    ;;
  2)
    [[ -n "$cookie_read" ]]
    [[ -f "$cookie_read" ]]
    [[ -n "$cookie_write" ]]
    [[ "$request_url" == "http://127.0.0.1:31080/openapi.json" ]]
    printf 'HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n' > "$headers_file"
    cat > "$body_file" <<'JSON'
{"openapi":"3.0.3","paths":{"/api/v1/imports":{"post":{"summary":"Import projects"}},"/api/v2/import/reconcile":{"post":{"parameters":[{"name":"X-OpenAPI-Trace","schema":{"example":"openapi_reconcile_trace"}}]}}}}
JSON
    ;;
  *)
    echo "unexpected curl invocation count: $request_count" >&2
    exit 1
    ;;
esac
SH

  chmod +x "$dir/kubectl" "$dir/curl"
}

test_smoke_script_verifies_discovery_fanout_and_export() {
  local temp_dir
  local state_dir
  local output

  temp_dir="$(new_temp_dir)"
  state_dir="$temp_dir/state"
  mkdir -p "$state_dir"
  write_fixture_state "$state_dir"
  make_stub_bins "$temp_dir"

  output="$(
    KUBECTL_BIN="$temp_dir/kubectl" \
      CURL_BIN="$temp_dir/curl" \
      EIDOLON_SHIELD_LOCAL_STATE_DIR="$state_dir" \
      EIDOLON_EDGE_EXPORT_BIN="" \
      "$SMOKE_SCRIPT"
  )"

  grep -Fq 'discovery-fanout smoke ok:' <<<"$output"
  grep -Fq '6dca4a85-4c4d-4628-9baa-12cbc7788838' <<<"$output"
  rm -rf "$temp_dir"
}

test_smoke_script_verifies_discovery_fanout_and_export

printf 'shield-lab discovery fanout smoke checks passed\n'
