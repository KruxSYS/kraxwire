#!/usr/bin/env bash
# Publish a release into the kraxwire-releases volume (run from the repo root, or via scripts/auto-update.sh).
#
#   scripts/publish-release.sh <version> [--channel stable|beta] [--dist-dir DIR] [--live | --volume NAME]
#
# - <version>   must match the CHANGELOG section (## [<version>] - YYYY-MM-DD).
# - --channel   stable (default) or beta.
# - --dist-dir  where the release packages are (default dist/); they are produced by
#               scripts/release.sh as Kraxwire-<version>-setup.exe and -portable.zip. (1.0.x
#               releases had Kraxwire-<version>-setup.zip; that is accepted for those versions only,
#               e.g. to backfill 1.0.1 from its tag.)
# - --live      stage into the LIVE stack's volume (live-kraxwire_kraxwire-releases, the deployed
#               project) instead of the compose project's own (dev-kraxwire_kraxwire-releases).
# - --volume    stage into this volume instead (e.g. stage-kraxwire_kraxwire-releases, the
#               service_stage stack's).
#
# The worker has no docker socket access to a volume path, so the staging runs inside a python
# container (same image as the site build stage) that mounts the volume, dist/ and the scripts.
# Re-running for an already published version fails in release_manifest.py stage.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=scripts/release_manifest.py

VERSION=${1:?usage: scripts/publish-release.sh <version> [--channel stable|beta] [--dist-dir DIR] [--live | --volume NAME]}
shift
CHANNEL=stable
DIST=dist
LIVE=0
VOL=
while [ $# -gt 0 ]; do
    case "$1" in
        --channel) CHANNEL=$2; shift 2 ;;
        --dist-dir) DIST=$2; shift 2 ;;
        --live) LIVE=1; shift ;;
        --volume) VOL=$2; shift 2 ;;
        *) echo "publish-release: unknown option: $1" >&2; exit 2 ;;
    esac
done

# Version, date and notes come from CHANGELOG.md; the packages must exist.
python3 -I "$PY" version VERSION >/dev/null
NOTES_DATE=$(python3 -I "$PY" date CHANGELOG.md "$VERSION")
# The version's CHANGELOG section on its own (stage takes a notes file, not the whole changelog).
# It goes under the project tree: the dind daemon mounts /work but not the worker's /tmp.
NOTES="$PWD/scripts/.kraxwire-notes.md"
rm -f "$NOTES"
python3 -I "$PY" notes CHANGELOG.md "$VERSION" > "$NOTES"

# The installer: setup.exe since 1.1.0; a 1.0.x release had a setup.zip.
SETUP="$DIST/Kraxwire-$VERSION-setup.exe"
if [ ! -f "$SETUP" ] && [ -f "$DIST/Kraxwire-$VERSION-setup.zip" ] && [[ "$VERSION" == 1.0.* ]]; then
    SETUP="$DIST/Kraxwire-$VERSION-setup.zip"
    echo "publish-release: $VERSION is a 1.0.x release: publishing its setup.zip" >&2
fi
PORTABLE="$DIST/Kraxwire-$VERSION-portable.zip"
for f in "$SETUP" "$PORTABLE"; do
    [ -f "$f" ] || { echo "publish-release: missing $f (run scripts/release.sh first)" >&2; exit 1; }
done

# The volume name depends on the compose project (COMPOSE_PROJECT_NAME + "_" + the compose volume):
# dev-kraxwire_kraxwire-releases (the compose project) or live-kraxwire_kraxwire-releases (the live
# stack, the deployed project).
if [ -n "$VOL" ] && [ "$LIVE" = 1 ]; then
    echo "publish-release: --live and --volume exclude each other" >&2
    exit 2
elif [ -n "$VOL" ]; then
    :
elif [ "$LIVE" = 1 ]; then
    VOL=live-kraxwire_kraxwire-releases
else
    VOL="${COMPOSE_PROJECT_NAME:-dev-kraxwire}_kraxwire-releases"
fi

docker volume create "$VOL" >/dev/null
docker run --rm \
    -v "$VOL:/rel" \
    -v "$PWD/$DIST:/dist:ro" \
    -v "$PWD/scripts:/tools:ro" \
    -v "$NOTES:/notes.md:ro" \
    -e VERSION -e CHANNEL -e NOTES_DATE \
    python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e \
    python3 -I /tools/release_manifest.py stage /rel "$VERSION" "$CHANNEL" "$NOTES_DATE" \
    /notes.md "/dist/$(basename "$SETUP")" "/dist/$(basename "$PORTABLE")"

echo "== published $VERSION ($CHANNEL) into $VOL"
docker run --rm -v "$VOL:/rel" alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab sh -c '
ls /rel/downloads 2>/dev/null
cat /rel/updates/stable/x64-setup.json 2>/dev/null'