#!/usr/bin/env bash
# Demo screenshots for the restyle before/after set (Linux virtual display).
# Usage: scripts/restyle-shots.sh <out-dir> [binary]
# Takes: popups (Ask prompt + toast, whole screen corner), the firewall empty-search state,
# the alerts detail, the read-only banner, and every tab at the minimum size and at 1600x1000
# ("maximised" on the 1600x1000 virtual display).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:?out dir}
BIN=${2:-target/debug/kraxwire}
mkdir -p "$OUT"
export DISPLAY=${DISPLAY:-:99}

start() { # args...; sets PID and WID
  "$BIN" --demo "$@" >/tmp/kraxwire-shot.log 2>&1 &
  PID=$!
  WID=""
  for _ in $(seq 1 60); do
    WID=$(xdotool search --pid "$PID" --name "^Kraxwire" 2>/dev/null | head -1 || true)
    [ -n "$WID" ] && break
    sleep 0.25
  done
  [ -n "$WID" ] || { echo "no window" >&2; kill "$PID"; return 1; }
  xdotool windowmove "$WID" 0 0 windowraise "$WID" 2>/dev/null || true
}
stop() { kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; }
shot_win() { import -window "$WID" "$OUT/$1.png"; echo "$OUT/$1.png"; }
shot_root() { import -window root "$OUT/$1.png"; echo "$OUT/$1.png"; }
click() { xdotool mousemove --window "$WID" "$1" "$2" click 1; }

# Popups: the demo raises an Ask request at start and a toast after ~3 s, a second Ask at ~6 s.
start --tab graph --size 1100x700
sleep 8
shot_root popups-screen
convert "$OUT/popups-screen.png" -crop 560x620+1040+380 +repage "$OUT/ask-and-toast.png"
echo "$OUT/ask-and-toast.png"
stop

# Minimum size (main.rs MIN_SIZE) and maximised, every tab.
for size in 900x560 1600x1000; do
  for tab in graph usage firewall alerts settings; do
    start --tab "$tab" --size "$size"
    sleep "${SETTLE:-5}"
    shot_win "size-$size-$tab"
    stop
  done
done

# Read-only banner.
start --tab firewall --size 1280x800 --read-only
sleep 5
shot_win read-only-firewall
stop

# Alerts: first row selected (list + detail).
start --tab alerts --size 1280x800
sleep 5
shot_win alerts-detail
stop
