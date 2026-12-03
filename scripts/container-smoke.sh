#!/usr/bin/env bash
# The image contract: the binary refuses to start without LLM_SERVICE_TOKEN, starts with it (also
# with the JVM option Compose files pass), passes its own healthcheck, and answers an anonymous
# Ollama request with the backend's 401 text block, security headers and X-Request-Id. Anonymous
# requests never reach the backend, so no backend runs here; the full behaviour is covered by the
# integration tests and the awesome-localstack e2e suite.
#   scripts/container-smoke.sh llm-service-rs:local
set -euo pipefail

IMAGE="${1:?usage: container-smoke.sh IMAGE}"
NAME="llm-service-smoke-$$"
PORT="${SMOKE_PORT:-14007}"

cleanup() {
  status=$?
  if [[ $status -ne 0 ]]; then
    docker logs "$NAME" >&2 2>&1 | tail -n 40 || true
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  exit $status
}
trap cleanup EXIT

echo "- refuses to start without a service token"
if docker run --rm "$IMAGE" >/dev/null 2>&1; then
  echo "started without LLM_SERVICE_TOKEN" >&2
  exit 1
fi

echo "- refuses bug mode in production"
if out=$(docker run --rm -e LLM_SERVICE_TOKEN=smoke-token -e APP_BUG_MODE=true \
  -e APP_DEPLOYMENT=production "$IMAGE" 2>&1); then
  echo "started with APP_BUG_MODE in production" >&2
  exit 1
fi
grep -q 'APP_BUG_MODE must be off in production' <<<"$out"

echo "- starts and becomes healthy"
docker run -d --name "$NAME" --memory 64m -p "127.0.0.1:$PORT:4007" \
  -e LLM_SERVICE_TOKEN=smoke-token -e SPRING_PROFILES_ACTIVE=docker \
  -e LOGGING_STRUCTURED_FORMAT_CONSOLE=ecs "$IMAGE" -Xmx64m >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$NAME" /llm-service-rs healthcheck 2>/dev/null; then break; fi
  sleep 1
done
docker exec "$NAME" /llm-service-rs healthcheck

echo "- answers an anonymous request like the backend"
headers=$(mktemp); body=$(mktemp)
status=$(curl -s -o "$body" -D "$headers" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' -H 'X-Request-Id: smoke-1' \
  --data '{"model":"m","messages":[{"role":"user","content":"hi"}]}' \
  "http://127.0.0.1:$PORT/api/v1/ollama/chat")
test "$status" = 401
printf '{\n    "message": "Unauthorized"\n}\n' | cmp - "$body"
grep -qi '^x-request-id: smoke-1' "$headers"
grep -qi '^x-frame-options: DENY' "$headers"
grep -qi '^content-type: application/json;charset=UTF-8' "$headers"

echo "- logs are ECS JSON"
# Read the logs first: `docker logs | grep -q` fails under pipefail when grep exits early.
logs=$(docker logs "$NAME" 2>&1)
grep -q '"ecs":{"version"' <<<"$logs"
echo "container smoke passed"
