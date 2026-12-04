#!/usr/bin/env bash
# Image smoke test for the web server and the scheduled jobs worker.
#
#   ./tools/image-smoke-test.sh shellui/identity-service:ci
#
# Starts Redis and the image on a private Docker network, then checks that:
#   1. web mode serves /health/live and starts the Celery worker with beat
#   2. docker stop shuts both processes down cleanly (exit status 0)
#   3. worker mode starts only the worker
#   4. with DEBUG=false and no REDIS_URL the container refuses to start (exit 1, clear error)
#   5. with DEBUG=true and no REDIS_URL the web app still starts and logs a warning
#   6. generate_env runs with zero env and prints a production block
set -euo pipefail

IMAGE="${1:?usage: $0 IMAGE}"
SUFFIX="smoke-$$"
NETWORK="identity-${SUFFIX}"
REDIS="identity-redis-${SUFFIX}"
WEB="identity-web-${SUFFIX}"
WORKER="identity-worker-${SUFFIX}"
NOREDIS="identity-noredis-${SUFFIX}"
NOREDIS_PROD="identity-noredis-prod-${SUFFIX}"
REDIS_IMAGE="${SMOKE_REDIS_IMAGE:-redis:8-alpine}"

log() { printf '==> %s\n' "$*"; }
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  for c in "${WEB}" "${WORKER}" "${NOREDIS_PROD}" "${NOREDIS}"; do
    if docker inspect "${c}" >/dev/null 2>&1; then
      printf '%s\n' "----- logs: ${c}" >&2
      docker logs "${c}" 2>&1 | tail -n 60 >&2 || true
    fi
  done
  exit 1
}

cleanup() {
  docker rm -f "${WEB}" "${WORKER}" "${NOREDIS_PROD}" "${NOREDIS}" "${REDIS}" >/dev/null 2>&1 || true
  docker network rm "${NETWORK}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Wait until the container logs match a regex. Fails if the container stops first.
wait_for_log() {
  local container="$1" pattern="$2" timeout="${3:-60}"
  for _ in $(seq 1 "${timeout}"); do
    if grep -Eq "${pattern}" <<<"$(docker logs "${container}" 2>&1)"; then
      return 0
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' "${container}")" != "true" ]; then
      fail "${container} stopped while waiting for: ${pattern}"
    fi
    sleep 1
  done
  fail "${container}: no log line matching '${pattern}' after ${timeout}s"
}

# Print "<user> <command line>" for each process in the container (slim images have no ps).
procs() {
  docker exec "$1" python -c '
import os, pwd
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode().strip()
        user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
    except (OSError, KeyError):
        continue
    if cmd:
        print(user, cmd)
'
}

REDIS_PASSWORD="smoke-redis-pw-$$"
REDIS_URL_SMOKE="redis://:${REDIS_PASSWORD}@${REDIS}:6379/0"

BASE_ENV=(
  -e SECRET_KEY=smoke-test-only-0123456789abcdefghijklmnopqrstuvwxyz
  -e LOG_LEVEL=INFO
  -e GUNICORN_WORKERS=1
  -e GUNICORN_THREADS=2
)
COMMON_ENV=("${BASE_ENV[@]}" -e DEBUG=true)

docker network create "${NETWORK}" >/dev/null
docker run -d --name "${REDIS}" --network "${NETWORK}" "${REDIS_IMAGE}" \
  redis-server --requirepass "${REDIS_PASSWORD}" >/dev/null

log "1/6 web mode: gunicorn and the scheduler"
docker run -d --name "${WEB}" --network "${NETWORK}" \
  "${COMMON_ENV[@]}" -e REDIS_URL="${REDIS_URL_SMOKE}" \
  "${IMAGE}" >/dev/null
wait_for_log "${WEB}" 'Listening at: http://0.0.0.0:8000' 90
wait_for_log "${WEB}" 'identity-service@.* ready\.' 60
docker exec "${WEB}" python -c '
import urllib.request
with urllib.request.urlopen("http://127.0.0.1:8000/health/live", timeout=5) as r:
    assert r.status == 200, r.status
print("OK: /health/live 200")
'
web_procs="$(procs "${WEB}")"
grep -q '^appuser .*celery -A config --quiet worker' <<<"${web_procs}" || fail 'celery worker is not running as appuser'
grep -q '^appuser .*celery -A config --quiet beat' <<<"${web_procs}" || fail 'celery beat is not running as appuser'
grep -q '^appuser .*gunicorn' <<<"${web_procs}" || fail 'gunicorn is not running as appuser'
if grep -Eq '^root .*(gunicorn|celery)' <<<"${web_procs}"; then
  fail 'gunicorn or celery is running as root'
fi
echo 'OK: gunicorn and celery run as appuser'
docker exec "${WEB}" python manage.py shell -c '
from apps.actions import tasks
from config.celery import app
assert "actions.retry_webhooks" in app.tasks and "actions.purge_expired_data" in app.tasks
print("OK: tasks registered")
' || fail 'tasks are not registered'
if grep -qF "${REDIS_PASSWORD}" <<<"$(docker logs "${WEB}" 2>&1)"; then
  fail 'Redis password printed in the logs'
fi

log "2/6 docker stop: graceful shutdown"
docker stop -t 30 "${WEB}" >/dev/null
status="$(docker inspect -f '{{.State.ExitCode}}' "${WEB}")"
[ "${status}" = "0" ] || fail "web container exited with ${status} on docker stop"
grep -q 'entrypoint: stopped' <<<"$(docker logs "${WEB}" 2>&1)" || fail 'entrypoint did not report a clean stop'
echo 'OK: exit status 0'

log "3/6 worker mode"
docker run -d --name "${WORKER}" --network "${NETWORK}" \
  "${COMMON_ENV[@]}" -e REDIS_URL="${REDIS_URL_SMOKE}" \
  "${IMAGE}" worker >/dev/null
wait_for_log "${WORKER}" 'identity-service@.* ready\.' 60
worker_procs="$(procs "${WORKER}")"
if grep -q gunicorn <<<"${worker_procs}"; then
  fail 'gunicorn runs in worker mode'
fi
grep -q '^appuser .*celery -A config --quiet worker' <<<"${worker_procs}" || fail 'celery worker is not running as appuser'
grep -q '^appuser .*celery -A config --quiet beat' <<<"${worker_procs}" || fail 'celery beat is not running as appuser'
if grep -Eq '^root .*(gunicorn|celery)' <<<"${worker_procs}"; then
  fail 'gunicorn or celery is running as root in worker mode'
fi
echo 'OK: worker celery runs as appuser, no gunicorn'

log "4/6 production (DEBUG=false) without REDIS_URL refuses to start"
# DEBUG=false is the image default; set it explicitly so the step does not depend on it.
docker run -d --name "${NOREDIS_PROD}" "${BASE_ENV[@]}" -e DEBUG=false "${IMAGE}" >/dev/null
status="$(timeout 60 docker wait "${NOREDIS_PROD}")" || fail "${NOREDIS_PROD} did not exit within 60s"
[ "${status}" = "1" ] || fail "expected exit status 1 without REDIS_URL, got ${status}"
noredis_logs="$(docker logs "${NOREDIS_PROD}" 2>&1)"
grep -qF 'REDIS_URL is required when DEBUG is false (example: redis://redis:6379/0)' <<<"${noredis_logs}" \
  || fail 'missing REDIS_URL required error'
if grep -qE 'Listening at:|Running migrations|Starting gunicorn' <<<"${noredis_logs}"; then
  fail 'migrations or gunicorn ran without REDIS_URL'
fi
echo 'OK: exit status 1, error logged, nothing started'

log "5/6 DEBUG=true without REDIS_URL: web only"
docker run -d --name "${NOREDIS}" "${COMMON_ENV[@]}" "${IMAGE}" >/dev/null
wait_for_log "${NOREDIS}" 'Listening at: http://0.0.0.0:8000' 90
grep -q 'WARNING: REDIS_URL is not set' <<<"$(docker logs "${NOREDIS}" 2>&1)" || fail 'missing REDIS_URL warning'
if grep -q 'celery -A config' <<<"$(procs "${NOREDIS}")"; then
  fail 'celery started without REDIS_URL'
fi
echo 'OK: web only, warning logged'

log '6/6 generate_env with zero env'
# Output holds fresh secrets: keep it in memory and print only the names.
genenv="$(docker run --rm "${IMAGE}" python manage.py generate_env --host id.example.com --bits 2048 2>/dev/null)" \
  || fail 'generate_env failed with zero env'
grep -qx 'DEBUG=false' <<<"${genenv}" || fail 'generate_env: no DEBUG=false'
grep -q '^SECRET_KEY=.\{50,\}' <<<"${genenv}" || fail 'generate_env: no SECRET_KEY'
grep -q '^JWT_PRIVATE_KEY="-----BEGIN [A-Z]* *KEY-----' <<<"${genenv}" || fail 'generate_env: no JWT_PRIVATE_KEY'
grep -qx 'JWT_ISSUER=https://id.example.com' <<<"${genenv}" || fail 'generate_env: wrong JWT_ISSUER'
unset genenv
echo 'OK: generate_env works without env, database or Redis'

log 'Image smoke test passed'
