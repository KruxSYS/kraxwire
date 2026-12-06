#!/usr/bin/env bash
# Publish a release into the kraxwire-releases volume (run from the repo root, or via scripts/auto-update.sh).
#
#   scripts/publish-release.sh <version> [--channel stable|beta] [--dist-dir DIR] [--live]
#
# - <version>   must match the CHANGELOG section (## [<version>] - YYYY-MM-DD).
# - --channel   stable (default) or beta.
# - --dist-dir  where the release packages are (default dist/); they are produced by
#               scripts/release.sh as Kraxwire-<version>-setup.zip and -portable.zip.
# - --live      stage into the LIVE stack's volume (live-kraxwire, the deployed project)
#               instead of the compose project's own (dev-kraxwire by default).
#
# The worker has no docker socket access to a volume path, so the staging runs inside a python
# container (same image as the site build stage) that mounts the volume, dist/ and the scripts.
# Re-running for an already published version fails in release_manifest.py stage.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=scripts/release_manifest.py

VERSION=${1:?usage: scripts/publish-release.sh <version> [--channel stable|beta] [--dist-dir DIR] [--live]}
shift
CHANNEL=stable
DIST=dist
LIVE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --channel) CHANNEL=$2; shift 2 ;;
        --dist-dir) DIST=$2; shift 2 ;;
        --live) LIVE=1; shift ;;
        *) echo "publish-release: unknown option: $1" >&2; exit 2 ;;
    esac
done

# Version, date and notes come from CHANGELOG.md; the packages must exist.
python3 -I "$PY" version VERSION >/dev/null
NOTES_DATE=$(python3 -I "$PY" date CHANGELOG.md "$VERSION")
python3 -I "$PY" notes CHANGELOG.md "$VERSION" >/dev/null

SETUP="$DIST/Kraxwire-$VERSION-setup.zip"
PORTABLE="$DIST/Kraxwire-$VERSION-portable.zip"
for f in "$SETUP" "$PORTABLE"; do
    [ -f "$f" ] || { echo "publish-release: missing $f (run scripts/release.sh first)" >&2; exit 1; }
done

# The volume name depends on the compose project: dev-kraxwire (staging) or live-kraxwire (live).
if [ "$LIVE" = 1 ]; then
    VOL=live-kraxwire-kraxwire-releases
else
    VOL="${COMPOSE_PROJECT_NAME:-dev-kraxwire}-kraxwire-releases"
fi

docker volume create "$VOL" >/dev/null
docker run --rm \
    -v "$VOL:/rel" \
    -v "$PWD/$DIST:/dist:ro" \
    -v "$PWD/scripts:/tools:ro" \
    -v "$PWD/CHANGELOG.md:/CHANGELOG.md:ro" \
    -e VERSION -e CHANNEL -e NOTES_DATE \
    python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e \
    python3 -I /tools/release_manifest.py stage /rel "$VERSION" "$CHANNEL" "$NOTES_DATE" \
    /CHANGELOG.md /dist/Kraxwire-"$VERSION"-setup.zip /dist/Kraxwire-"$VERSION"-portable.zip

echo "== published $VERSION ($CHANNEL) into $VOL"
docker run --rm -v "$VOL:/rel" alpine:3.21 sh -c '
ls /rel/downloads 2>/dev/null
cat /rel/updates/stable/x64-setup.json 2>/dev/null'