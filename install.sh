#!/usr/bin/env bash
# Build and start the Kraxwire stack on this host (idempotent; ai-pipe's entry point).
#
#   install.sh
#
# What it does:
#   1. seeds .env from .env.example (only the keys it owns, only when missing);
#   2. builds the site image (kraxwire-site:local) with the version, build date and revision
#      from VERSION + git, and brings the stack up (compose project, one `web` service);
#   3. creates the releases volume if absent (published releases and the stack updater's
#      state live there; service.json lists it in persist);
#   4. installs scripts/auto-update.sh into the stack's state area so the ai-pipe cycle
#      can invoke it;
#   5. waits for /healthz and prints the entry URL.
#
# Re-running it redeploys: same project, same persist volume, .env keys preserved.
# Env overrides: PROJECT_NAME (compose project; default dev-kraxwire), SITE_URL (printed).
set -euo pipefail
cd "$(dirname "$0")"
COMPOSE="docker compose"
PROJECT_NAME=${PROJECT_NAME:-${COMPOSE_PROJECT_NAME:-dev-kraxwire}}
export COMPOSE_PROJECT_NAME=$PROJECT_NAME

[ -f VERSION ] || { echo "install.sh: run from the src/ root (no VERSION file)" >&2; exit 1; }
VERSION=$(tr -d '[:space:]' < VERSION)
BUILD_DATE=$(date -u +%F)
GIT_REV=$(git rev-parse --short HEAD 2>/dev/null || echo local)

# --- .env: only the keys this stack owns -------------------------------------------------------
# .env.example is KEY=value lines; missing keys are appended (existing values are never touched).
[ -f .env.example ] || { echo "install.sh: no .env.example next to it" >&2; exit 1; }
if [ ! -f .env ]; then
    cp .env.example .env
    echo "== wrote .env from .env.example"
else
    while IFS='=' read -r key value; do
        case "$key" in ''|\#*) continue ;; esac
        if ! grep -q "^$key=" .env; then
            echo "$key=$value" >> .env
            echo "== .env: added $key"
        fi
    done < .env.example
fi

# --- the releases volume (before the stack, so the mount always exists) -------------------------
VOL="${PROJECT_NAME}_kraxwire-releases"
docker volume inspect "$VOL" >/dev/null 2>&1 || { docker volume create "$VOL" >/dev/null; echo "== created volume $VOL"; }

# --- build the image (via compose, so the args land in the image) --------------------------------
echo "== building kraxwire-site:local (version $VERSION, rev $GIT_REV)"
export KRAXWIRE_VERSION=$VERSION BUILD_DATE=$BUILD_DATE GIT_REV=$GIT_REV

# --- bring the stack up -------------------------------------------------------------------------
echo "== compose up ($PROJECT_NAME)"
$COMPOSE up -d --build web
$COMPOSE ps web

# --- the entry address ----------------------------------------------------------------------------
# Published (ai-pipe deploys): the stack's web service gets a LAN port, reachable at http://dind:<port>.
# Not published (a plain `docker compose up` here): the container's own health check is the probe
# (it runs wget /healthz inside the container, on the daemon we can reach).
PORT=$($COMPOSE port web 8080 2>/dev/null | cut -d: -f2 || true)
if [ -n "$PORT" ] && [ "$PORT" != 0 ]; then
    URL=${SITE_URL:-http://dind:${PORT}}
    HEALTH=probe
else
    HEALTH=compose
    echo "== no published port (ai-pipe deploys it); waiting on the container health check"
fi

# --- install the stack updater (the ai-pipe cycle invokes it) ------------------------------------
# Its state (last-applied tag + timestamp) lives in the releases volume, so it survives redeploys.
if [ -f scripts/auto-update.sh ]; then
    install -m 0755 scripts/auto-update.sh "/var/tmp/kraxwire-auto-update.sh" 2>/dev/null \
        || { echo "== could not install into /var/tmp (no root?); auto-update.sh stays in scripts/"; }
fi

# --- wait for healthy ---------------------------------------------------------------------------
CID=$($COMPOSE ps -q web)
if [ "$HEALTH" = probe ]; then
    echo "== waiting for $URL/healthz ..."
    for i in $(seq 1 60); do
        if curl -fsS -m 5 "${URL}/healthz" 2>/dev/null | grep -q ok; then
            echo "== healthy"
            break
        fi
        sleep 2
    done
    if ! curl -fsS -m 5 "${URL}/healthz" 2>/dev/null | grep -q ok; then
        echo "install.sh: the stack did not become healthy; check: $($COMPOSE logs web | tail -20)" >&2
        exit 1
    fi
else
    echo "== waiting for the container health check ..."
    for i in $(seq 1 60); do
        state=$(docker inspect "$CID" --format '{{.State.Health.Status}}' 2>/dev/null || echo missing)
        if [ "$state" = healthy ]; then
            echo "== healthy"
            break
        fi
        sleep 2
    done
    state=$(docker inspect "$CID" --format '{{.State.Health.Status}}' 2>/dev/null || echo missing)
    if [ "$state" != healthy ]; then
        echo "install.sh: the stack is '$state' after 2 minutes; check: $($COMPOSE logs web | tail -20)" >&2
        exit 1
    fi
fi

if [ "$HEALTH" = probe ]; then
    URL=${SITE_URL:-http://dind:${PORT}}
else
    IP=$(docker inspect "$CID" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
    URL=${SITE_URL:-http://${IP}:8080}
fi
echo
echo "Kraxwire $VERSION is up: $URL"
echo "  healthz:  $URL/healthz"
echo "  version:  $URL/version.json"
echo "  releases: $VOL (scripts/publish-release.sh)"