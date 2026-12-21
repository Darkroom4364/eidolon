#!/bin/sh
# Start the published, disposable Lab. Never load a checkout override or .env.
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
case ${1:-up} in
    up|down) action=${1:-up} ;;
    *) fail 'Usage: sh deploy.sh [up|down]' ;;
esac
[ "$#" -le 1 ] || fail 'Usage: sh deploy.sh [up|down]'
port=${EIDOLON_PORT:-9102}
case $port in 0*|*[!0-9]*|??????*) fail 'EIDOLON_PORT must be 1-65535' ;; esac
[ "$port" -le 65535 ] || fail 'EIDOLON_PORT must be 1-65535'
export EIDOLON_PORT=$port

version=v0.2.0
sha=e0450c709244108889788c4a5ab126a0aa8934b6d7f6be5de33387f511753736
url=https://github.com/Darkroom4364/eidolon/releases/download/$version/compose.yaml
cache=${XDG_CACHE_HOME:-$HOME/.cache}/eidolon-lab/$version
case $cache in /*) ;; *) fail 'Expected an absolute cache directory' ;; esac
mkdir -p "$cache"
cd "$cache"
unset COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROFILES COMPOSE_PROJECT_NAME
export COMPOSE_DISABLE_ENV_FILE=1
docker compose version >/dev/null 2>&1 || fail 'Install Docker Engine 28+ and Docker Compose v2.20+.'

verify() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$sha" "$1" | sha256sum -c - >/dev/null
    else
        printf '%s  %s\n' "$sha" "$1" | shasum -a 256 -c - >/dev/null
    fi || fail 'Unexpected Compose checksum; refusing to run.'
}

if [ ! -f compose.yaml ]; then
    tmp=$(mktemp ./compose.XXXXXXXX)
    trap 'rm -f "$tmp"' EXIT
    curl -qfsSL --proto '=https' --max-time 45 "$url" -o "$tmp"
    verify "$tmp"
    mv "$tmp" compose.yaml
else
    verify compose.yaml
fi

compose() { docker compose --env-file /dev/null -p eidolon-lab -f compose.yaml "$@"; }
if [ "$action" = down ]; then
    compose down
else
    compose up --pull always --no-build --wait --wait-timeout 90
    printf 'Eidolon Lab: http://127.0.0.1:%s/docs\n' "$port"
    printf 'Stop and discard Lab state: sh %s down\n' "$0"
fi
