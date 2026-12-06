"""Side-by-side comparison boards: GlassWire (reconstructed from its own resources) vs Kraxwire.

The live GlassWire run (M2) was never possible on the shared VM, so there are no GlassWire
screenshots. The left panel of each board is therefore a *reconstruction*, drawn from what was
extracted from the GlassWire binary and GUI memory dump:
  * the skin palette (`skins/skin_3.json`, the dark grey skin; 760 colour keys),
  * its SVG icons (`svg/*.svg`, `$(key)` placeholders filled from the skin),
  * the UI strings of each page (`analysis/qm/de_de.tsv`, source column),
  * the page structure documented in analysis.md §7 and §11.
It is labelled as such on every board. The right panel is Kraxwire on the Windows 11 VM (release
build, `screenshots/final/` and `screenshots/m12/`), except the mode-switcher board, whose keep-rules
dialog was only captured in the Linux demo (M9).

Usage (needs Pillow and cairosvg, e.g. /work/kraxwire-tools/venv):
  python make_compare.py <analysis dir> <screenshots dir> <fonts dir> <out dir>
"""
import io
import json
import os
import re
import sys

import cairosvg
from PIL import Image, ImageDraw, ImageFont

ANALYSIS, SHOTS, FONTS, OUT = sys.argv[1:5]
UI = os.path.join(ANALYSIS, "glasswire_ui")
SKIN = json.load(open(os.path.join(UI, "skins", "skin_3.json"), encoding="utf-8"))["colors"]
INDEX = {f"{e['i']:03d}": e["file"] for e in json.load(open(os.path.join(UI, "index.json")))}

W, H = 760, 475  # each panel


def rgba(v, default="#888888"):
    v = (v or "").strip() or default
    m = re.match(r"rgba\s+(\d+)\s+(\d+)\s+(\d+)\s*,\s*([\d.]+)", v)
    if m:
        return (int(m[1]), int(m[2]), int(m[3]), int(float(m[4]) * 255))
    v = v.lstrip("#")
    if len(v) == 6:
        return (int(v[0:2], 16), int(v[2:4], 16), int(v[4:6], 16), 255)
    return (136, 136, 136, 255)


def css(v):
    r, g, b, a = rgba(v)
    return f"rgba({r},{g},{b},{a / 255:.2f})"


C = {k: rgba(SKIN.get(k)) for k in SKIN}
BG = rgba(SKIN.get("gw_mainbg"))
TOP = rgba(SKIN.get("topnav_bgd"))
TXT = rgba(SKIN.get("gw_maintxt"))
DIM = (TXT[0], TXT[1], TXT[2], 140)
ON = rgba(SKIN.get("menu_on_fill"))
POP = rgba(SKIN.get("popup_header_fill"))
IN_FILL = rgba(SKIN.get("graph_in_fill_e"))
OUT_FILL = rgba(SKIN.get("graph_out_fill_e"))
IN_LINE = (255, 205, 40, 255)
OUT_LINE = (255, 0, 45, 230)
BTN = rgba(SKIN.get("gw_main_btn_fill.n"))


def font(name, size):
    return ImageFont.truetype(os.path.join(FONTS, name), size)


F = {
    "h": font("Oswald-Variable.ttf", 20),
    "h2": font("Oswald-Variable.ttf", 15),
    "b": font("Roboto-Regular.ttf", 12),
    "s": font("Roboto-Regular.ttf", 10),
    "m": font("Roboto-Medium.ttf", 12),
    "c": font("RobotoCondensed-Bold.ttf", 11),
}


def icon(idx, size):
    t = open(os.path.join(UI, "svg", INDEX[idx]), "rb").read().decode("utf-8", "replace")
    t = re.sub(r"\$\(([^)]+)\)", lambda m: css(SKIN.get(m[1], "#888888")), t)
    png = cairosvg.svg2png(bytestring=t.encode(), output_width=size, output_height=size)
    return Image.open(io.BytesIO(png)).convert("RGBA")


def qm(context):
    rows = []
    for line in open(os.path.join(ANALYSIS, "qm", "de_de.tsv"), encoding="utf-8"):
        p = line.rstrip("\n").split("\t")
        if len(p) > 1 and p[0] == f"Strings::{context}":
            rows.append(p[1])
    return rows


class Panel:
    """GlassWire wireframe in its own skin colours."""

    def __init__(self, title):
        self.im = Image.new("RGBA", (W, H), BG)
        self.d = ImageDraw.Draw(self.im)
        # top navigation: logo + the five sections (MainTopPanel/ico-top-*.svg)
        self.d.rectangle([0, 0, W, 44], fill=TOP)
        self.paste(icon("056", 26), 10, 9)
        self.d.text((42, 11), "GlassWire", font=F["h"], fill=TXT)
        x = 170
        for label, ic in [("GRAPH", "256"), ("FIREWALL", "106"), ("ALERTS", "053"), ("THINGS", "288"), ("HARDWARE", "104")]:
            on = label == title
            if on:
                self.d.rectangle([x - 6, 40, x + 92, 44], fill=ON)
            self.paste(icon(ic, 16), x, 14)
            self.d.text((x + 22, 15), label, font=F["c"], fill=TXT if on else DIM)
            x += 104

    def paste(self, im, x, y):
        self.im.alpha_composite(im, (int(x), int(y)))

    def text(self, xy, s, f="b", fill=None):
        self.d.text(xy, s, font=F[f], fill=fill or TXT)

    def box(self, xy, fill=None, outline=None, r=4):
        self.d.rounded_rectangle(xy, r, fill=fill, outline=outline)

    def segmented(self, x, y, labels, active=0):
        for i, l in enumerate(labels):
            w = self.d.textlength(l, font=F["c"]) + 16
            self.box([x, y, x + w, y + 20], fill=ON if i == active else BTN, r=3)
            self.text((x + 8, y + 4), l, "c", (20, 20, 20, 255) if i == active else TXT)
            x += w + 3
        return x

    def area(self, rect, vals_in, vals_out):
        x0, y0, x1, y1 = rect
        n = len(vals_in)
        def pts(vals):
            return [(x0 + (x1 - x0) * i / (n - 1), y1 - (y1 - y0) * v) for i, v in enumerate(vals)]
        layer = Image.new("RGBA", self.im.size, (0, 0, 0, 0))
        ld = ImageDraw.Draw(layer)
        for vals, fill, line in [(vals_in, IN_FILL, IN_LINE), (vals_out, OUT_FILL, OUT_LINE)]:
            p = pts(vals)
            ld.polygon(p + [(x1, y1), (x0, y1)], fill=fill)
            ld.line(p, fill=line, width=2)
        self.im.alpha_composite(layer)

    def strings(self, label, items, y):
        self.text((12, y), label, "c", DIM)
        line, yy = "", y + 14
        for s in items:
            s = s.replace("%1", "…").replace("%2", "…")
            cand = (line + "  ·  " + s) if line else s
            if self.d.textlength(cand, font=F["s"]) > W - 24:
                self.text((12, yy), line, "s", DIM)
                yy += 13
                line = s
            else:
                line = cand
        if line:
            self.text((12, yy), line, "s", DIM)


def wave(n, seed, peak):
    import math
    return [max(0.02, peak * (0.5 + 0.5 * math.sin(i / 3.0 + seed)) * (0.4 + 0.6 * abs(math.sin(i / 11.0 + seed * 2)))) for i in range(n)]


def board(name, panel, shot, caption, crop=None, fit_width=True):
    right = Image.open(os.path.join(SHOTS, shot)).convert("RGBA")
    if crop:
        right = right.crop(crop)
    scale = min(W / right.width, H / right.height)
    right = right.resize((int(right.width * scale), int(right.height * scale)), Image.LANCZOS)
    out = Image.new("RGBA", (W * 2 + 30, H + 64), (14, 16, 20, 255))
    d = ImageDraw.Draw(out)
    d.text((10, 8), "GlassWire 3.x - reconstructed from its own resources (skin palette, icons, UI strings); not a screenshot", font=F["m"], fill=(230, 180, 60, 255))
    d.text((W + 30, 8), f"Kraxwire - {caption}", font=F["m"], fill=(106, 214, 140, 255))
    out.alpha_composite(panel.im, (10, 34))
    out.alpha_composite(right, (W + 20 + (W - right.width) // 2, 34 + (H - right.height) // 2))
    d.text((10, H + 42), "Sources: analysis/glasswire_ui (skin_3.json, SVGs from the GUI memory dump), analysis/qm/*.tsv, analysis.md section 7/11.", font=F["s"], fill=(150, 150, 150, 255))
    out.convert("RGB").save(os.path.join(OUT, f"{name}.png"))
    print("wrote", name)


os.makedirs(OUT, exist_ok=True)

# ---- graph
p = Panel("GRAPH")
p.text((12, 56), "Graph", "h2")
p.text((70, 60), "Apps   Traffic   Publishers   Countries", "c", DIM)
p.segmented(420, 56, ["5 Minutes", "3 Hours", "24 Hours", "Week"], 0)
p.box([12, 86, W - 12, 330], fill=(0, 0, 0, 60))
p.area((20, 100, W - 70, 320), wave(80, 0.3, 0.8), wave(80, 1.7, 0.35))
p.text((W - 60, 100), "Auto-Scale", "s", DIM)
p.box([330, 140, 470, 215], fill=POP)
p.text((340, 146), "14:52 - 14:53", "s")
p.text((340, 162), "chrome.exe   12 MB", "s")
p.text((340, 176), "steam.exe   4 MB", "s")
p.text((340, 192), " +3 more", "s", DIM)
p.paste(icon("403", 16), 20, 335)
p.text((40, 336), "Incoming", "b")
p.paste(icon("064", 16), 120, 335)
p.text((140, 336), "Outgoing", "b")
p.text((240, 336), "App list with current rates below the graph", "s", DIM)
p.strings("GraphPage strings", qm("GraphPage")[:40], 362)
board("graph", p, "final/graph.png", "Graph, Windows 11 VM (curl 100 MB)", crop=(0, 0, 1280, 745))

# ---- usage
p = Panel("GRAPH")
p.text((12, 56), "Usage", "h2")
p.segmented(80, 56, ["Day", "Week", "Month", "Custom"], 0)
for i, (l, v) in enumerate([("Incoming", "2.3 GB"), ("Outgoing", "264 MB"), ("Total", "2.5 GB")]):
    p.box([12 + i * 180, 86, 182 + i * 180, 136], fill=(0, 0, 0, 60))
    p.text((22 + i * 180, 92), l, "c", DIM)
    p.text((22 + i * 180, 106), v, "h", IN_LINE if i == 0 else (OUT_LINE if i == 1 else TXT))
p.text((12, 148), "Apps   Hosts   Traffic Type   Countries", "c", TXT)
p.text((W - 220, 148), "Incoming & Outgoing   WAN & LAN", "c", DIM)
for i, f in enumerate([1.0, 0.62, 0.4, 0.27, 0.2, 0.12, 0.08]):
    y = 170 + i * 24
    p.box([12, y, 210, y + 18], fill=(0, 0, 0, 40), r=2)
    p.box([220, y + 5, 220 + 300 * f, y + 13], fill=IN_LINE, r=2)
    p.box([220 + 300 * f, y + 5, 220 + 300 * f + 30 * f, y + 13], fill=OUT_LINE, r=2)
p.text((12, 340), "Export as CSV   Data Plan", "c", DIM)
p.strings("UsagePage strings", qm("UsagePage"), 362)
board("usage", p, "final/u2-usage-hosts-named.png", "Usage by host, Windows 11 VM", crop=(0, 0, 1280, 745))

# ---- alerts
p = Panel("ALERTS")
p.text((12, 56), "Alerts", "h2")
p.text((90, 60), "Filter by alert type   Filter by severity   Sort by Date", "c", DIM)
p.text((W - 120, 60), "Mark all as read", "c", DIM)
rows = [("155", "First network activity", "zoom.exe initiated its first network connection to zoom.us"),
        ("267", "Application info changed", "chrome.exe version changed from 130 to 131."),
        ("475", "System file changed", 'System file "hosts" changed.'),
        ("134", "DNS server settings changed", "DNS servers of Ethernet changed."),
        ("137", "While you were away", "While you were away 12 apps accessed the network.")]
p.text((12, 82), "Today", "c", DIM)
for i, (ic, t, b) in enumerate(rows):
    y = 98 + i * 46
    p.box([12, y, W - 12, y + 40], fill=(0, 0, 0, 50))
    p.paste(icon(ic, 28), 20, y + 6)
    p.text((58, y + 5), t, "m")
    p.text((58, y + 22), b, "s", DIM)
p.strings("AlertsPage strings", qm("AlertsPage")[:45], 340)
board("alerts", p, "final/alerts-long-path-vm-fixed.png", "Alerts, Windows 11 VM", crop=(0, 0, 1280, 745))

# ---- firewall
p = Panel("FIREWALL")
p.text((12, 56), "Firewall Mode", "h2")
p.segmented(130, 56, ["Click To Block", "Ask To Connect", "Block All"], 0)
p.paste(icon("180", 24), W - 50, 54)
p.text((12, 88), "Active Apps   Inactive Apps   Uninstalled Apps", "c", TXT)
for i, (n, pub, blocked) in enumerate([("chrome.exe", "Google LLC", False), ("steam.exe", "Valve Corp.", False), ("curl.exe", "Microsoft Corporation", True), ("discord.exe", "Discord Inc.", False), ("setup_tool.exe", "Unsigned", False)]):
    y = 108 + i * 42
    p.box([12, y, W - 12, y + 36], fill=(0, 0, 0, 50))
    p.text((20, y + 4), n, "m")
    p.text((20, y + 20), pub, "s", OUT_LINE if pub == "Unsigned" else DIM)
    p.text((300, y + 10), "in 2.2 GB   out 240 MB" if i == 0 else "in 1.3 GB   out 136 MB", "s", DIM)
    p.paste(icon("074" if blocked else "130", 24), W - 60, y + 6)
p.text((W - 230, 324), "flame = click to block", "s", DIM)
p.strings("FirewallPage strings", [x for x in qm("FirewallPage") if len(x) < 60][:36], 340)
board("firewall", p, "final/firewall-click-to-block-blocked.png", "Firewall, Click to Block, Windows 11 VM", crop=(0, 0, 1280, 745))

# ---- ask to connect prompt
p = Panel("FIREWALL")
p.box([150, 80, 610, 330], fill=POP, r=6)
p.paste(icon("064", 22), 166, 92)
p.text((194, 92), "Outgoing  Connection", "h2")
p.box([166, 130, 206, 170], fill=(200, 200, 80, 255), r=6)
p.text((180, 140), "S", "h", (20, 20, 20, 255))
p.text((218, 132), "setup_tool.exe", "m")
p.text((218, 150), "Unsigned", "s", OUT_LINE)
p.text((166, 184), "objects.githubusercontent.com  185.199.108.133:443", "s", DIM)
p.box([166, 214, 280, 244], fill=(114, 209, 89, 255), r=4)
p.text((200, 222), "Allow", "m", (20, 20, 20, 255))
p.box([290, 214, 404, 244], fill=OUT_LINE, r=4)
p.text((326, 222), "Block", "m")
p.paste(icon("436", 20), 166, 262)
p.text((192, 264), "Block new unknown connections with \"Ask to connect\" mode.", "s", DIM)
p.strings("TrayPopups strings", qm("TrayPopups"), 352)
board("ask-prompt", p, "final/ask-popup-hostname.png", "Ask-to-connect popup (post-M12 layout), Windows 11 VM", crop=(830, 405, 1275, 750))

# ---- mode switcher
p = Panel("FIREWALL")
p.text((12, 56), "Firewall Mode", "h2")
p.paste(icon("180", 24), 140, 54)
p.segmented(180, 56, ["Click To Block", "Ask To Connect", "Block All"], 1)
p.box([150, 110, 610, 290], fill=POP, r=6)
p.text((166, 124), "(dialog shown when the mode changes; texts from FirewallPage)", "s", DIM)
p.box([166, 160, 594, 196], fill=BTN, r=4)
p.text((176, 170), "Restore defaults. All currently blocked apps will be unblocked.", "s")
p.box([166, 206, 594, 242], fill=BTN, r=4)
p.text((176, 216), "Use current firewall rules. All currently blocked apps will stay blocked.", "s")
p.text((166, 256), "Tray: Firewall On / Off, Snooze, Show/Hide GlassWire", "s", DIM)
p.strings("TrayMenu strings", qm("TrayMenu"), 340)
board("mode-switcher", p, "m9/firewall-mode-dialog.png", "Mode switcher + keep-rules dialog (Linux demo, M9)", crop=(0, 0, 1280, 520))


# ---- settings (GlassWire's SettingsDialog: section list on the left, the General page on the right)
p = Panel("SETTINGS")
p.text((12, 56), "Settings", "h2")
p.box([12, 88, 182, 352], fill=(0, 0, 0, 60))
for i, sec in enumerate(["General", "Appearance", "Data Plan", "Network", "Security",
                         "Remote Access", "Network Scanner", "VirusTotal", "Mini Viewer", "Account"]):
    y = 96 + i * 25
    if i == 0:
        p.box([16, y - 3, 178, y + 18], fill=ON, r=3)
    p.text((24, y), sec, "c", (20, 20, 20, 255) if i == 0 else TXT)


def check(x, y, label, on=True):
    p.box([x, y + 2, x + 12, y + 14], fill=ON if on else BTN, r=2)
    p.text((x + 20, y), label, "b")


check(200, 92, "Run on startup")
check(200, 116, "Enable tray notifications")
p.text((200, 142), "Bandwidth Speed Units:", "b")
p.segmented(380, 140, ["Bytes per second", "Bits per second"], 0)
check(200, 168, "Look up DNS names for hosts (nslookup)")
check(200, 192, "Show connected ports on the Firewall tab", on=False)
check(200, 216, "Use system time format")
check(200, 240, "Enable automatic version upgrades")
p.text((200, 268), "Language:", "b")
p.box([290, 266, 420, 284], fill=BTN, r=3)
p.text((298, 268), "English", "c")
p.text((200, 296), "Clear History:", "b")
p.segmented(310, 294, ["Keep last day", "Keep last week"], 0)
p.text((200, 326), "Text size:   Graph Theme:   Use GPU acceleration (experimental)", "c", DIM)
p.strings("SettingsDialog strings", [s for s in qm("SettingsDialog") if not re.match(r"^\d+(st|nd|rd|th)$", s)][:46], 362)
board("settings", p, "m12/settings.png", "Settings, Windows 11 VM", crop=(0, 0, 1280, 745))
