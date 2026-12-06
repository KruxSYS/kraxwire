#!/usr/bin/env bash
# The stack updater: deploy the newest git tag of this repo into the compose stack (ai-pipe-driven).
#
#   scripts/auto-update.sh [--check-only]
#
# Called by the ai-pipe cycle (no systemd timer, no cron). Flow:
#   1. git fetch --tags (tags are the releases: v1.0.0, v1.0.1, …);
#   2. newest tag on origin > the tag recorded in the stack's state (state/last-applied inside the
#      kraxwire-releases volume, which survives redeploys) → else "nothing to do" (exit 0);
#   3. checkout the tag's commit, re-run install.sh (same compose project, same persist volume;
#      install.sh rewrites only the .env keys it owns);
#   4. install.sh waits for /healthz and exits non-zero on failure → this script prints the
#      previously healthy tag and exits non-zero so ai-pipe rolls back (the rollback target is
#      the tag in state/last-applied, which step 2 read before anything changed);
#   5. record the applied tag + timestamp in the volume (state/last-applied).
#
# --check-only: stop after step 2 (report the newest tag vs the recorded one; no deploy).
#
# The state file is also what install.sh's own volume seeding creates: state/ inside the volume is
# written with docker volume writes (no path access from the worker), through a container.
set -euo pipefail
cd "$(dirname "$0")/.."
COMPOSE="docker compose"
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-dev-kraxwire}
VOL="${COMPOSE_PROJECT_NAME}_kraxwire-releases"
STATE_KEY=state/last-applied
CHECK_ONLY=${1:-}

die() { echo "auto-update: $*" >&2; exit 1; }

# --- the volume's state, read/written through a container (the worker cannot mount the volume) ---
VOL_PY=python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e

state() {  # state <read|write> [value]
    docker run --rm -v "$VOL:/rel" -v "$PWD/scripts:/tools:ro" "$VOL_PY" \
        python3 -I /tools/volstate.py "$1" "$STATE_KEY" "${2:-}" 2>/dev/null || true
}

# --- the newest tag ------------------------------------------------------------------------------
echo "== fetching tags"
# Best-effort: without GitHub credentials (a worker with no network, or no push yet) the local
# tags are still there; the deploy works from the checked-out tag either way.
git fetch --tags --quiet origin 2>/dev/null || git fetch --tags --quiet 2>/dev/null \
    || echo "== git fetch failed (no credentials?); using the local tags"

NEWEST=$(git tag --sort=-v:refname | grep -m1 '^v[0-9]' || true)
[ -n "$NEWEST" ] || die "no v* tags on this repo"
RECORDED=$(state read)

if [ "$CHECK_ONLY" = "--check-only" ]; then
    echo "newest tag: ${NEWEST:-none}"
    echo "recorded:   ${RECORDED:-none}"
    exit 0
fi

if [ -n "$RECORDED" ] && [ "$NEWEST" = "$RECORDED" ]; then
    echo "== $NEWEST is already applied (recorded in $VOL:$STATE_KEY)"
    exit 0
fi

PREVIOUS="$RECORDED"
echo "== $NEWEST > ${PREVIOUS:-nothing}: deploying"

# --- deploy (install.sh re-runs on the checked-out tag) ------------------------------------------
git checkout --quiet "$NEWEST" 2>/dev/null || git checkout --quiet "$NEWEST^{commit}" \
    || die "cannot check out $NEWEST (dirty tree?)"
if ! ./install.sh; then
    echo
    echo "== DEPLOY FAILED: $NEWEST did not come up healthy"
    echo "== Rollback target: ${PREVIOUS:-no recorded tag (the previous healthy deploy)}"
    echo "   git checkout <tag> && scripts/auto-update.sh   (or let ai-pipe roll back)"
    exit 1
fi

# --- record -------------------------------------------------------------------------------
state write "$NEWEST"
echo "== applied $NEWEST (recorded in $VOL:$STATE_KEY; previous: ${PREVIOUS:-none})"