#!/usr/bin/env bash
# One-call bridge for shell-capable agents. The workload token is read from the
# environment (or a 0600 file) and never printed or placed in the URL.
set -euo pipefail

BROKER_URL="${AGENTIAM_BROKER_URL:-http://127.0.0.1:8443}"
SCOPE=""
METHOD="GET"
UPSTREAM_PATH=""
BODY=""

usage() {
  cat >&2 <<'EOF'
usage: agentiam_call.sh --scope <scope> --path </upstream/path> [--method GET|POST] [--body JSON]

Environment:
  AGENTIAM_BROKER_URL   default http://127.0.0.1:8443
  AGENTIAM_TOKEN        workload token wire value
  AGENTIAM_TOKEN_FILE   file containing the workload token (read if TOKEN is unset)
EOF
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --scope) SCOPE="${2:-}"; shift 2 ;;
    --path) UPSTREAM_PATH="${2:-}"; shift 2 ;;
    --method) METHOD="${2:-}"; shift 2 ;;
    --body) BODY="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[ -n "$SCOPE" ] && [ -n "$UPSTREAM_PATH" ] || usage
case "$UPSTREAM_PATH" in
  /*) ;;
  *) echo "path must begin with /" >&2; exit 2 ;;
esac
case "$METHOD" in
  GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) ;;
  *) echo "unsupported method" >&2; exit 2 ;;
esac

TOKEN="${AGENTIAM_TOKEN:-}"
if [ -z "$TOKEN" ] && [ -n "${AGENTIAM_TOKEN_FILE:-}" ]; then
  TOKEN="$(cat "$AGENTIAM_TOKEN_FILE")"
fi
if [ -z "$TOKEN" ]; then
  echo "AGENTIAM_TOKEN or AGENTIAM_TOKEN_FILE is required" >&2
  exit 2
fi

URL="${BROKER_URL%/}/proxy/${SCOPE}${UPSTREAM_PATH}"
CONFIG="$(mktemp)"
cleanup() { rm -f "$CONFIG"; }
trap cleanup EXIT
chmod 600 "$CONFIG"
printf 'header = "X-AgentIAM-Token: %s"\n' "$TOKEN" > "$CONFIG"

if [ "$METHOD" = "GET" ] || [ "$METHOD" = "HEAD" ]; then
  curl --fail-with-body --silent --show-error --config "$CONFIG" \
    --request "$METHOD" "$URL"
else
  if [ -z "$BODY" ]; then
    echo "a JSON body is required for $METHOD" >&2
    exit 2
  fi
  printf 'header = "Content-Type: application/json"\n' >> "$CONFIG"
  curl --fail-with-body --silent --show-error --config "$CONFIG" \
    --request "$METHOD" --data-binary "$BODY" "$URL"
fi
printf '\n'
