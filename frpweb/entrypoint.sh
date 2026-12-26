#!/bin/sh
# frpweb entrypoint: render the nginx config, start the gate, run nginx.
set -eu

: "${FRPWEB_PORT:?FRPWEB_PORT is not set — see frpweb/.env}"
: "${FRPWEB_KEY:?FRPWEB_KEY is not set — see frpweb/.env}"

export FRPWEB_GATE_HOST="${FRPWEB_GATE_HOST:-127.0.0.1}"
export FRPWEB_GATE_PORT="${FRPWEB_GATE_PORT:-9000}"
export GATE_PORT="$FRPWEB_GATE_PORT"

export UPSTREAM_HOST="${UPSTREAM_HOST:-deeptutor}"
export UPSTREAM_PORT="${UPSTREAM_PORT:-3782}"
export DOCKER_DNS="${FRPWEB_DOCKER_DNS:-127.0.0.11}"

# Leave unset to let nginx derive the scheme from the connection; set to
# "https" when frps terminates TLS for a public HTTPS domain.
if [ -n "${FRPWEB_FORWARDED_PROTO:-}" ]; then
    export FORWARDED_PROTO="$FRPWEB_FORWARDED_PROTO"
else
    export FORWARDED_PROTO='$scheme'
fi

# Only the variables listed here are substituted. nginx's own $host,
# $http_upgrade and $request_uri must reach nginx verbatim, so a bare
# `envsubst` (which would eat every $word) is not an option.
envsubst '${FRPWEB_PORT} ${UPSTREAM_HOST} ${UPSTREAM_PORT} ${GATE_PORT} ${DOCKER_DNS} ${FORWARDED_PROTO}' \
    < /etc/nginx/nginx.conf.template \
    > /etc/nginx/nginx.conf

python3 /opt/gate/server.py &
gate_pid=$!

nginx -g 'daemon off;' &
nginx_pid=$!

shutdown() {
    kill "$gate_pid" "$nginx_pid" 2>/dev/null || true
    exit 0
}
trap shutdown TERM INT

# Fail loud, not just closed. A dead gate already denies every request (nginx
# cannot authenticate anybody), but silently serving 500s is worse than
# exiting and letting `restart: unless-stopped` bring both halves back.
while kill -0 "$gate_pid" 2>/dev/null && kill -0 "$nginx_pid" 2>/dev/null; do
    sleep 1
done

echo "[frpweb] a child process exited; stopping container" >&2
kill "$gate_pid" "$nginx_pid" 2>/dev/null || true
exit 1
