#!/bin/sh
# Runs the conformance tests against a backend in this repository:
#   conformance/run.sh php
# It starts the backend with its bin/serve on an empty data directory, configured for the fake
# Next the tests run, and stops it afterwards. With DOCKER_IMAGE set, it runs that image of
# the backend instead (Linux only: the container shares the host's network).
set -eu
backend="${1:?usage: conformance/run.sh <backend>, e.g. php}"
root="$(cd "$(dirname "$0")/.." && pwd)"
port="${PORT:-8090}"
base="http://127.0.0.1:$port"
next_url="http://127.0.0.1:4900"
data="$(mktemp -d)"

export NEXT_URL="$next_url"
export IDENTITY_PROVIDER_ISSUER="$base/$backend/idp"
export SURVEY_HOST_URL="$base/$backend/survey"
# This repository's backends also get the checks of their own behaviour
export REFERENCE_BEHAVIOUR=on

export PORT="$port" PUBLIC_URL="$base" CLOSED_QUESTIONNAIRES=closed
export NEXT_ENVIRONMENTS="[{\"issuer\":\"$next_url\",\"client_id\":\"next\",\"client_secret\":\"conformance-secret\",\"redirect_uri\":\"$next_url/auth/callback\"}]"

if [ -n "${DOCKER_IMAGE:-}" ]; then
  docker run --rm --name reference-conformance --network host \
    -e PORT -e PUBLIC_URL -e CLOSED_QUESTIONNAIRES -e NEXT_ENVIRONMENTS \
    "$DOCKER_IMAGE" > "$data/server.log" 2>&1 &
  stop='docker stop reference-conformance > /dev/null 2>&1'
else
  if [ -f "$root/backends/$backend/composer.json" ] && [ ! -d "$root/backends/$backend/vendor" ]; then
    echo "Install backends/$backend's libraries first: (cd backends/$backend && composer install)"; exit 1
  fi
  DATA_DIR="$data" "$root/backends/$backend/bin/serve" > "$data/server.log" 2>&1 &
  stop="kill $! 2>/dev/null; wait $! 2>/dev/null"
fi
server=$!
trap "$stop; rm -rf '$data'" EXIT INT TERM

# Ready when it answers, and it is this run's backend: another server on the port fails here
ready=
for _ in $(seq 50); do
  kill -0 "$server" 2>/dev/null || break
  curl -sf "$IDENTITY_PROVIDER_ISSUER/.well-known/openid-configuration" > /dev/null && ready=yes && break
  sleep 0.2
done
if [ -z "$ready" ] || ! kill -0 "$server" 2>/dev/null; then
  echo "the backend didn't start:"; cat "$data/server.log"; exit 1
fi

cd "$root/conformance"
go test -count=1 -v ./... || { echo "--- server log"; cat "$data/server.log"; exit 1; }
