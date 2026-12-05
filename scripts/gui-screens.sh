#!/usr/bin/env bash
# Screenshot every main view of the demo GUI on the virtual display (Linux).
# Usage: scripts/gui-screens.sh [out-dir] [binary]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-/work/projects/kraxwire/.pipeline/screenshots/m9}
BIN=${2:-target/debug/kraxwire}
mkdir -p "$OUT"
export DISPLAY=${DISPLAY:-:99}
for tab in graph usage firewall alerts; do
  "$BIN" --demo --tab "$tab" --size 1280x800 >/tmp/kraxwire-gui-$tab.log 2>&1 &
  pid=$!
  wid=""
  for _ in $(seq 1 40); do
    wid=$(xdotool search --pid "$pid" --name "Kraxwire" 2>/dev/null | head -1 || true)
    [ -n "$wid" ] && break
    sleep 0.25
  done
  sleep "${SETTLE:-6}"
  if [ -n "$wid" ]; then
    xdotool windowraise "$wid" 2>/dev/null || true
    sleep 0.5
    import -window "$wid" "$OUT/$tab.png"
    echo "$OUT/$tab.png"
  else
    echo "no window for $tab (see /tmp/kraxwire-gui-$tab.log)" >&2
  fi
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
done
