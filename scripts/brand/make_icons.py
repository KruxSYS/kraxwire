#!/usr/bin/env python3
"""Generate Kraxwire's icons from the SVG masters in crates/kraxwire/assets/brand/.

Usage (from src/, normally via scripts/brand/make-icons.sh):
    python3 -I scripts/brand/make_icons.py <inkscape>

Writes, all under crates/kraxwire/assets/:
  brand/tray-<state>.svg         tray state sources (derived from kraxwire-small.svg)
  brand/png/*.png                PNG exports (mark 16-256, tray states, wordmark)
  brand/rgba/window-64.rgba      window/taskbar icon embedded by icons.rs (raw RGBA)
  brand/rgba/tray-<state>-32.rgba tray icons embedded by icons.rs
  kraxwire.ico                   exe icon resource: small mark at 16/20/24, master at 32-256
"""
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

from PIL import Image

ROOT = pathlib.Path.cwd()
ASSETS = ROOT / "crates/kraxwire/assets"
BRAND = ASSETS / "brand"
FONTS = ASSETS / "fonts"

CYAN = "#22d3ee"
LIGHT = "#e8ecf2"
MUTED = "#8e9bb0"
DANGER = "#ff8a80"
WARN = "#ff9a52"
DARK = "#07090c"

ICO_SMALL = [16, 20, 24]
ICO_LARGE = [32, 40, 48, 64, 256]
TRAY_STATES = ["normal", "unread", "off", "blockall", "paused"]


def tray_svg(state: str) -> str:
    """The small mark recoloured / with an overlay for one tray state."""
    s = (BRAND / "kraxwire-small.svg").read_text()
    body = s[: s.rindex("</svg>")]
    if state == "off":
        # firewall off: the trace, pins and brackets go grey, the stem dims
        body = body.replace(CYAN, MUTED).replace(LIGHT, "#c9d1dd")
    elif state == "blockall":
        # Block All: red trace and brackets on a red-tinted tile
        body = (
            body.replace(CYAN, DANGER)
            .replace('fill="#0c1016"', 'fill="#2a0f12"')
            .replace('stroke="#3a4658"', 'stroke="#6a3238"')
        )
    elif state == "unread":
        # unread important alerts: a red LED top right, with a dark ring
        body += f'  <circle cx="12.5" cy="3.5" r="3" fill="{DANGER}" stroke="{DARK}" stroke-width="1"/>\n'
    elif state == "paused":
        # recording paused: orange pause bars bottom right, on a dark backing
        body += (
            f'  <rect x="9" y="9" width="7" height="7" fill="{DARK}"/>\n'
            f'  <rect x="10" y="10" width="2" height="5.5" fill="{WARN}"/>\n'
            f'  <rect x="13.5" y="10" width="2" height="5.5" fill="{WARN}"/>\n'
        )
    elif state != "normal":
        raise ValueError(state)
    return body + "</svg>\n"


def render(inkscape: str, svg: pathlib.Path, size: int, out: pathlib.Path, env) -> Image.Image:
    subprocess.run(
        [inkscape, str(svg), "-w", str(size), "-h", str(size), "-o", str(out)],
        check=True,
        capture_output=True,
        env=env,
    )
    return Image.open(out).convert("RGBA")


def ico_bytes(frames) -> bytes:
    """A Windows .ico with 32-bit BMP (DIB) frames, the same layout icons.rs reads back."""
    images = []
    for img in frames:
        n = img.width
        px = img.load()
        mask_row = (n + 31) // 32 * 4
        d = bytearray()
        d += struct.pack("<IiiHHIIiiII", 40, n, 2 * n, 1, 32, 0, n * n * 4 + mask_row * n, 0, 0, 0, 0)
        for y in range(n - 1, -1, -1):
            for x in range(n):
                r, g, b, a = px[x, y]
                d += bytes((b, g, r, a))
        for y in range(n - 1, -1, -1):
            row = bytearray(mask_row)
            for x in range(n):
                if px[x, y][3] == 0:
                    row[x // 8] |= 0x80 >> (x % 8)
            d += row
        images.append(bytes(d))
    out = bytearray(struct.pack("<HHH", 0, 1, len(frames)))
    offset = 6 + 16 * len(frames)
    for img, data in zip(frames, images):
        dim = 0 if img.width >= 256 else img.width
        out += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    for data in images:
        out += data
    return bytes(out)


def main():
    inkscape = sys.argv[1] if len(sys.argv) > 1 else "inkscape"
    png = BRAND / "png"
    rgba = BRAND / "rgba"
    png.mkdir(exist_ok=True)
    rgba.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        # Fontconfig sees the bundled Inter/Cascadia for the wordmark.
        conf = pathlib.Path(tmp) / "fonts.conf"
        conf.write_text(
            '<?xml version="1.0"?><!DOCTYPE fontconfig SYSTEM "fonts.dtd"><fontconfig>'
            f"<dir>{FONTS}</dir><include ignore_missing=\"yes\">/etc/fonts/fonts.conf</include>"
            f"<cachedir>{tmp}/cache</cachedir></fontconfig>"
        )
        env = dict(os.environ, FONTCONFIG_FILE=str(conf))
        master = BRAND / "kraxwire.svg"
        small = BRAND / "kraxwire-small.svg"
        frames = []
        for n in ICO_SMALL:
            frames.append(render(inkscape, small, n, png / f"kraxwire-{n}.png", env))
        for n in ICO_LARGE + [128]:
            img = render(inkscape, master, n, png / f"kraxwire-{n}.png", env)
            if n in ICO_LARGE:
                frames.append(img)
        (ASSETS / "kraxwire.ico").write_bytes(ico_bytes(frames))
        (rgba / "window-64.rgba").write_bytes(Image.open(png / "kraxwire-64.png").convert("RGBA").tobytes())
        for st in TRAY_STATES:
            svg = BRAND / f"tray-{st}.svg"
            svg.write_text(tray_svg(st))
            img = render(inkscape, svg, 32, png / f"tray-{st}-32.png", env)
            (rgba / f"tray-{st}-32.rgba").write_bytes(img.tobytes())
            render(inkscape, svg, 16, png / f"tray-{st}-16.png", env)
        subprocess.run(
            [inkscape, str(BRAND / "kraxwire-wordmark.svg"), "-w", "720", "-o", str(png / "kraxwire-wordmark.png")],
            check=True,
            capture_output=True,
            env=env,
        )
    for p in sorted(BRAND.rglob("*")):
        if p.is_file():
            print(f"{p.stat().st_size:8d}  {p.relative_to(ROOT)}")
    print(f"{(ASSETS / 'kraxwire.ico').stat().st_size:8d}  crates/kraxwire/assets/kraxwire.ico")


if __name__ == "__main__":
    main()
