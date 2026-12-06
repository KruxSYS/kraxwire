#!/usr/bin/env bash
# Endpoint battery against a running site (staging or live), for a release in dist/.
#
#   scripts/staging-battery.sh <base-url> <version> [older versions that must be listed...]
#
# Checks /healthz, every page (200, no "{{"), version.json and the footer stamp, the update
# manifests (x64-setup -> setup.exe, x64 -> portable.zip, a bad arch/channel -> 404 JSON),
# /api/v1/releases (the version and the older ones listed), and the downloads (attachment,
# content type, immutable cache, SHA-256 byte-identical to dist/). Prints PASS/FAIL per check,
# exits 1 on any failure.
set -uo pipefail
cd "$(dirname "$0")/.."
BASE=${1:?usage: staging-battery.sh <base-url> <version> [older versions...]}
VER=${2:?version}
shift 2
OLDER=("$@")
BASE=${BASE%/}
fail=0
ok() { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

check "healthz ok" '[ "$(curl -fsS "$BASE/healthz")" = "ok" ]'
for p in / /download /changelog /docs /privacy; do
    code=$(curl -s -o "$TMP/page" -w '%{http_code}' "$BASE$p")
    check "page $p 200" '[ "$code" = 200 ]'
    check "page $p has no {{" '! grep -q "{{" "$TMP/page"'
done
code=$(curl -s -o "$TMP/page" -w '%{http_code}' "$BASE/no-such-page")
check "unknown page 404 with the 404 page" '[ "$code" = 404 ] && grep -q "<html" "$TMP/page"'

curl -fsS "$BASE/version.json" > "$TMP/version.json"
check "version.json version $VER" "python3 -c 'import json,sys; sys.exit(json.load(open(\"$TMP/version.json\"))[\"version\"] != \"$VER\")'"
echo "      version.json: $(tr -d '\n' < "$TMP/version.json")"
curl -fsS "$BASE/" > "$TMP/index.html"
# REV is the git revision (install.sh) or v<version> (a plain compose build, e.g. ai-pipe's deploy).
check "footer BUILD/REV stamped" 'grep -q "data-build>[0-9]" "$TMP/index.html" && grep -qE "data-rev>([0-9a-f]{7}|v$VER)<" "$TMP/index.html"'

manifest() { curl -s -o "$TMP/m.json" -w '%{http_code}' "$BASE/api/v1/version?$1"; }
code=$(manifest "channel=stable&arch=x64-setup")
check "manifest x64-setup 200" '[ "$code" = 200 ]'
check "manifest x64-setup -> $VER setup.exe" "python3 -c 'import json,sys; m=json.load(open(\"$TMP/m.json\")); sys.exit(not (m[\"version\"]==\"$VER\" and m[\"download_url\"]==\"/downloads/$VER/Kraxwire-$VER-setup.exe\"))'"
SETUP_SHA=$(python3 -c "import json; print(json.load(open('$TMP/m.json'))['sha256'])")
SETUP_SIZE=$(python3 -c "import json; print(json.load(open('$TMP/m.json'))['size'])")
code=$(manifest "channel=stable&arch=x64")
check "manifest x64 -> $VER portable.zip" "[ \"$code\" = 200 ] && python3 -c 'import json,sys; m=json.load(open(\"$TMP/m.json\")); sys.exit(m[\"download_url\"]!=\"/downloads/$VER/Kraxwire-$VER-portable.zip\")'"
code=$(manifest "channel=stable")
check "manifest without arch -> x64-setup" "[ \"$code\" = 200 ] && grep -q 'setup.exe' \"$TMP/m.json\""
code=$(manifest "channel=stable&arch=arm64")
check "bad arch -> 404 JSON" "[ \"$code\" = 404 ] && python3 -c 'import json; json.load(open(\"$TMP/m.json\"))[\"error\"]'"
code=$(manifest "channel=nightly&arch=x64-setup")
check "bad channel -> 404 JSON" "[ \"$code\" = 404 ] && python3 -c 'import json; json.load(open(\"$TMP/m.json\"))[\"error\"]'"

curl -fsS "$BASE/api/v1/releases" > "$TMP/releases.json"
for v in "$VER" "${OLDER[@]}"; do
    check "releases lists $v" "python3 -c 'import json,sys; sys.exit(\"$v\" not in {r[\"version\"] for r in json.load(open(\"$TMP/releases.json\"))})'"
done

for f in "Kraxwire-$VER-setup.exe" "Kraxwire-$VER-portable.zip"; do
    curl -s -D "$TMP/h" -o "$TMP/$f" "$BASE/downloads/$VER/$f"
    check "$f 200" 'head -1 "$TMP/h" | grep -q " 200"'
    check "$f attachment" 'grep -qi "^content-disposition: attachment" "$TMP/h"'
    check "$f immutable cache" 'grep -qi "^cache-control: public, max-age=[0-9]*, immutable" "$TMP/h"'
    case "$f" in
        *.exe) check "$f content type" 'grep -qi "^content-type: application/vnd.microsoft.portable-executable" "$TMP/h"' ;;
        *.zip) check "$f content type" 'grep -qi "^content-type: application/zip" "$TMP/h"' ;;
    esac
    served=$(sha256sum "$TMP/$f" | cut -d' ' -f1)
    local_sha=$(sha256sum "dist/$f" | cut -d' ' -f1)
    check "$f SHA-256 byte-identical to dist/ ($served)" '[ "$served" = "$local_sha" ]'
done
check "setup.exe matches the manifest sha256/size" '[ "$(sha256sum "$TMP/Kraxwire-$VER-setup.exe" | cut -d" " -f1)" = "$SETUP_SHA" ] && [ "$(stat -c %s "$TMP/Kraxwire-$VER-setup.exe")" = "$SETUP_SIZE" ]'
check "SHA256SUMS served as text" 'curl -fsS "$BASE/downloads/$VER/SHA256SUMS" | grep -q "Kraxwire-$VER-setup.exe"'

if [ "$fail" = 0 ]; then echo "all checks passed"; else echo "some checks FAILED"; fi
exit $fail
