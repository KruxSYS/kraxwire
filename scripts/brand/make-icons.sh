#!/usr/bin/env bash
# Regenerate Kraxwire's icons (PNG exports, embedded RGBA, kraxwire.ico) from the SVG masters
# in crates/kraxwire/assets/brand/. Needs inkscape and python3 with Pillow.
# Afterwards `cargo test -p kraxwire` checks that the .ico and the embedded icons agree.
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 -I scripts/brand/make_icons.py "$(command -v inkscape)"
