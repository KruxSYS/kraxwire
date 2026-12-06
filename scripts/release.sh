#!/usr/bin/env bash
# Build the release payload for scripts/publish-release.sh (run it with the repo root as cwd).
#
#   scripts/release.sh      build if dist/ is stale, then write dist/Kraxwire-<ver>-setup.exe,
#                           dist/Kraxwire-<ver>-portable.zip and dist/SHA256SUMS
#                           (VERSION + workspace version + CHANGELOG gate first)
#
# The two packages:
#   setup.exe     the installer (NSIS, scripts/installer/kraxwire.nsi, built on Linux with the NSIS
#                 pinned in nsis.lock): one file, installs and upgrades in place; also what
#                 kraxwire-update.exe downloads and runs with /S.
#   portable.zip  the three app exes + README.md, for running without installing. Deterministic
#                 (release_manifest.py zip: sorted names, fixed timestamps).
# The setup's payload is touched to SOURCE_DATE_EPOCH (default: the last commit's time) before
# makensis runs, so a rebuild of the same commit gives the same bytes (checked in M4 of the 1.1.0
# plan; see README "Releases" for the result).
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

# Build when dist/ is stale: no dist/, a missing exe (build-dist.sh wipes dist/ each run), or a
# version mismatch with the workspace.
# The version stamp is the ProductVersion of the windres VERSIONINFO resource (build.rs
# -DKRAX_VER_STR, UTF-16 strings); kraxwire.exe and kraxwire-update.exe both carry one.
ver_of() {
    x86_64-w64-mingw32-strings -el "dist/$1.exe" 2>/dev/null \
        | grep -m1 -A1 -x ProductVersion | tail -n1 || true
}
STALE=0
for b in kraxwire kraxwire-service kraxctl kraxwire-update; do
    [ -f "dist/$b.exe" ] || STALE=1
done
if [ "$STALE" = 0 ]; then
    for b in kraxwire kraxwire-update; do
        built=$(ver_of "$b") || true
        if [ -z "$built" ] || [ "$built" != "$VERSION" ]; then
            STALE=1
        fi
    done
fi
if [ "$STALE" = 1 ]; then
    echo "== dist/ is stale; building the release"
    scripts/build-dist.sh
fi
for b in kraxwire kraxwire-update; do
    built=$(ver_of "$b")
    if [ "$built" != "$VERSION" ]; then
        echo "scripts/release.sh: dist/$b.exe is version '$built', not $VERSION" >&2
        exit 1
    fi
done

mkdir -p dist
rm -f dist/Kraxwire-*-setup.exe dist/Kraxwire-*-setup.zip dist/Kraxwire-*-portable.zip dist/SHA256SUMS dist/*.tmp

SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

# setup.exe: the four exes + README.md.
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/setup"
cp dist/kraxwire.exe dist/kraxwire-service.exe dist/kraxctl.exe dist/kraxwire-update.exe dist/README.md "$STAGE/setup/"
# The wizard image is packed with its file time too: stage it so a fresh checkout matches.
mkdir -p "$STAGE/art"
cp scripts/installer/wizard.bmp "$STAGE/art/"
find "$STAGE/setup" "$STAGE/art" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
MAKENSIS=$(scripts/fetch-nsis.sh)
NSISDIR="$(dirname "$(dirname "$MAKENSIS")")/share/nsis"
SETUP="$PWD/dist/Kraxwire-$VERSION-setup.exe"
(cd scripts/installer && NSISDIR="$NSISDIR" "$MAKENSIS" -V2 -WX \
    -DVERSION="$VERSION" -DSRC="$STAGE/setup" -DSIDE_IMAGE="$STAGE/art/wizard.bmp" -DOUT="$SETUP" kraxwire.nsi)
# The setup's own version resource (VIProductVersion/VIAddVersionKey) must say this version.
if ! x86_64-w64-mingw32-strings -el "$SETUP" | grep -qx "$VERSION" \
    || ! x86_64-w64-mingw32-strings -el "$SETUP" | grep -qx "KruxSYS"; then
    echo "scripts/release.sh: $SETUP has no $VERSION / KruxSYS version resource" >&2
    exit 1
fi

# portable.zip: the three app exes + README (no updater: it only updates an installed copy).
mkdir -p "$STAGE/portable/Kraxwire-$VERSION"
for b in kraxwire.exe kraxwire-service.exe kraxctl.exe; do
    cp "dist/$b" "$STAGE/portable/Kraxwire-$VERSION/"
done
cp dist/README.md "$STAGE/portable/Kraxwire-$VERSION/"
python3 -I "$PY" zip "dist/Kraxwire-$VERSION-portable.zip" "$STAGE/portable/Kraxwire-$VERSION" "Kraxwire-$VERSION" "$DATE"

# SHA256SUMS: the two packages and the loose files.
(cd dist && sha256sum -- "Kraxwire-$VERSION-setup.exe" "Kraxwire-$VERSION-portable.zip" \
    kraxwire.exe kraxwire-service.exe kraxctl.exe kraxwire-update.exe README.md TESTING.md > SHA256SUMS)

ls -la dist/
cat dist/SHA256SUMS
echo "== release packages for $VERSION ready (scripts/publish-release.sh stages them)"
