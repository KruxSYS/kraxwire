#!/usr/bin/env bash
# Build the release payload for scripts/publish-release.sh (run it with the repo root as cwd).
#
#   scripts/release.sh                 build if dist/ is stale, then write dist/Kraxwire-<ver>-setup.zip
#                                      and dist/Kraxwire-<ver>-portable.zip (VERSION + CHANGELOG gate first)
#
# The two packages:
#   setup.zip     the whole dist/ folder (exes + install/uninstall scripts + README + TESTING + SHA256SUMS)
#                 as Kraxwire-<ver>/...; installing it is "unzip and run install.cmd".
#   portable.zip  the three exes + README.md only, for running without the service scripts.
# Both are deterministic (release_manifest.py zip: sorted names, fixed timestamps).
set -euo pipefail
cd "$(dirname "$0")/.."
PY=scripts/release_manifest.py

VERSION=$(python3 -I "$PY" version VERSION)
DATE=$(python3 -I "$PY" date CHANGELOG.md "$VERSION")
python3 -I "$PY" notes CHANGELOG.md "$VERSION" >/dev/null  # fails if the section is missing

# The workspace version must match VERSION: the exes stamp CARGO_PKG_VERSION into their about box.
WS_VERSION=$(grep -m1 '^version' Cargo.toml | sed 's/version = "\([^"]*\)"/\1/')
if [ "$WS_VERSION" != "$VERSION" ]; then
    echo "scripts/release.sh: VERSION ($VERSION) and the Cargo workspace version ($WS_VERSION) differ" >&2
    echo "                      (set [workspace.package] version to $VERSION before releasing)" >&2
    exit 1
fi

# Build when dist/ is stale: no dist/, a stale exe (build-dist.sh wipes dist/ each run), or a version
# mismatch with the workspace.
# The version stamp lives in the windres VERSIONINFO resource (build.rs -DKRAX_VER_STR), packed as
# "Version<ver>Build<date>Revision<rev>"; the "Kraxwire <ver>" about box is not a plain string.
ver_of() {
    x86_64-w64-mingw32-strings "dist/$1.exe" 2>/dev/null \
        | grep -m1 -oE 'Version[0-9]+\.[0-9]+\.[0-9]+' | cut -c8- || true
}
STALE=0
if [ ! -d dist ] || [ ! -f dist/kraxwire.exe ]; then
    STALE=1
else
    built=$(ver_of kraxwire) || true
    if [ -n "$built" ] && [ "$built" != "$VERSION" ]; then
        STALE=1
    fi
fi
if [ "$STALE" = 1 ]; then
    echo "== dist/ is stale; building the release"
    scripts/build-dist.sh
fi

mkdir -p dist
rm -f dist/Kraxwire-*-setup.zip dist/Kraxwire-*-portable.zip

# setup.zip: the whole dist folder under Kraxwire-<ver>/. (The release zips themselves are built
# after the copy, but a previous failed run can leave *.tmp files next to them: exclude them.)
STAGE=$(mktemp -d)
mkdir -p "$STAGE/Kraxwire-$VERSION"
for f in dist/*; do
    case "$f" in *.zip|*.zip.tmp) continue ;; esac
    cp "$f" "$STAGE/Kraxwire-$VERSION/"
done
python3 -I "$PY" zip "dist/Kraxwire-$VERSION-setup.zip" "$STAGE/Kraxwire-$VERSION" "Kraxwire-$VERSION" "$DATE"
rm -rf "$STAGE"

# portable.zip: exes + README only.
STAGE=$(mktemp -d)
mkdir -p "$STAGE/Kraxwire-$VERSION"
for b in kraxwire.exe kraxwire-service.exe kraxctl.exe; do
    cp "dist/$b" "$STAGE/Kraxwire-$VERSION/"
done
cp dist/README.md "$STAGE/Kraxwire-$VERSION/" 2>/dev/null || true
python3 -I "$PY" zip "dist/Kraxwire-$VERSION-portable.zip" "$STAGE/Kraxwire-$VERSION" "Kraxwire-$VERSION" "$DATE"
rm -rf "$STAGE"

ls -la dist/Kraxwire-*
echo "== release packages for $VERSION ready (scripts/publish-release.sh stages them)"