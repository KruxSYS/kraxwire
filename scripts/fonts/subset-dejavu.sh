#!/usr/bin/env bash
# Build the symbols-only fallback font (arrows, bullets, shapes, dingbats) from DejaVu Sans.
# Roboto has no ↑ ↓ ● ⚠ ✕ ☰ glyphs. Needs fonttools (pyftsubset).
set -euo pipefail
cd "$(dirname "$0")/../.."
PYFTSUBSET=${PYFTSUBSET:-/work/kraxwire-tools/venv/bin/pyftsubset}
"$PYFTSUBSET" /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf \
  --unicodes="U+2000-206F,U+2190-21FF,U+2200-22FF,U+2300-23FF,U+25A0-25FF,U+2600-26FF,U+2700-27BF" \
  --output-file=crates/kraxwire/assets/fonts/DejaVuSans-Symbols.ttf --no-hinting --desubroutinize
ls -l crates/kraxwire/assets/fonts/DejaVuSans-Symbols.ttf
