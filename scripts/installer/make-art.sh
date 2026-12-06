#!/usr/bin/env bash
# Renders the installer's wizard side image (scripts/installer/wizard.svg -> wizard.bmp, 164x314,
# 24-bit BMP as NSIS MUI wants) with the bundled Inter/Cascadia fonts. Needs inkscape and ImageMagick.
set -euo pipefail
cd "$(dirname "$0")"
fonts=$(cd ../../crates/kraxwire/assets/fonts && pwd)
export FONTCONFIG_FILE
FONTCONFIG_FILE=$(mktemp)
cat > "$FONTCONFIG_FILE" <<XML
<?xml version="1.0"?><!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig><dir>$fonts</dir><include ignore_missing="yes">/etc/fonts/fonts.conf</include></fontconfig>
XML
png=$(mktemp --suffix=.png)
inkscape wizard.svg --export-type=png --export-filename="$png" -w 164 -h 314 >/dev/null 2>&1
convert "$png" -background '#07090c' -alpha remove -alpha off -type TrueColor BMP3:wizard.bmp
rm -f "$png" "$FONTCONFIG_FILE"
identify wizard.bmp
