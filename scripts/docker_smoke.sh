#!/usr/bin/env bash
# Build the hardened image and prove that a non-root, read-only container starts,
# reports healthy, resolves its admin secret, and runs doctor without leaking it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-agentiam:smoke}"
NAME="agentiam-smoke-$$"
VOLUME="agentiam-smoke-$$"
PORT="${PORT:-18443}"
ADMIN="smoke_admin_$(openssl rand -hex 16)"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$VOLUME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker build --tag "$IMAGE" "$ROOT"
docker volume create "$VOLUME" >/dev/null

docker run --rm --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --volume "$VOLUME:/var/lib/agentiam" \
  "$IMAGE" keygen --out /var/lib/agentiam/keys >/dev/null

docker run --detach --name "$NAME" --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --publish "127.0.0.1:${PORT}:8443" \
  --env "AGENTIAM_ADMIN_TOKEN=${ADMIN}" \
  --volume "$VOLUME:/var/lib/agentiam" \
  --volume "$ROOT/docker/broker.yaml:/etc/agentiam/broker.yaml:ro" \
  --volume "$ROOT/docker/scopes.yaml:/etc/agentiam/scopes.yaml:ro" \
  "$IMAGE" >/dev/null

healthy=0
for _ in $(seq 1 60); do
  if curl --fail --silent --show-error "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 0.5
done
if [ "$healthy" -ne 1 ]; then
  docker logs "$NAME" >&2 || true
  echo "docker smoke: container did not become healthy" >&2
  exit 1
fi

curl --fail --silent --show-error "http://127.0.0.1:${PORT}/healthz" | grep -q '"status":"ok"'
curl --fail --silent --show-error "http://127.0.0.1:${PORT}/ui" | grep -q '<title>agentiam'
docker exec "$NAME" agentiam doctor --config /etc/agentiam/broker.yaml --allow-public-bind >/tmp/agentiam-doctor.json
grep -q '"status": "ok"' /tmp/agentiam-doctor.json
if grep -q "$ADMIN" /tmp/agentiam-doctor.json; then
  echo "docker smoke: admin secret leaked into doctor output" >&2
  exit 1
fi
test "$(docker inspect --format '{{.Config.User}}' "$IMAGE")" = "10001:10001"
test "$(docker exec "$NAME" id -u)" = "10001"
docker exec "$NAME" agentiam --version >/dev/null
rm -f /tmp/agentiam-doctor.json

echo "docker smoke: PASS (non-root 10001, read-only rootfs, healthz ok, doctor ok)"
