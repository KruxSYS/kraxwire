"""Carve GlassWire's UI resources out of its GUI memory dump (analysis/glasswire_dumps):
plain-text SVGs, zlib-compressed SVGs (Qt rcc) and the skin JSON dictionaries.
Writes <out>/svg/{p,z}_<sha1>.svg and <out>/skins/skin_N.json. Run with python3 -I.

  python3 -I extract_gw_ui.py analysis/glasswire_dumps/gui_noservice/gw_gui_regions.bin analysis/glasswire_ui
"""
import hashlib
import os
import re
import sys
import zlib

dump, out = sys.argv[1], sys.argv[2]
os.makedirs(os.path.join(out, "svg"), exist_ok=True)
os.makedirs(os.path.join(out, "skins"), exist_ok=True)
data = open(dump, "rb").read()
seen, n, skins = set(), 0, 0


def save(blob, kind):
    global n
    # Content-dedupe file names only (not a security use); kept for stable names.
    h = hashlib.sha1(blob, usedforsecurity=False).hexdigest()[:10]  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    if h in seen:
        return
    seen.add(h)
    n += 1
    open(os.path.join(out, "svg", f"{kind}_{h}.svg"), "wb").write(blob)


for m in re.finditer(rb"<svg", data):
    s = m.start()
    st = data.rfind(b"<?xml", max(0, s - 200), s)
    st = s if st < 0 else st
    e = data.find(b"</svg>", s, s + 300000)
    if e > 0:
        save(data[st:e + 6], "p")
for m in re.finditer(rb"\x78[\x9c\xda\x01]", data):
    try:
        d = zlib.decompressobj().decompress(data[m.start():m.start() + 600000])
    except zlib.error:
        continue
    if len(d) < 40:
        continue
    if b"<svg" in d[:400]:
        e = d.find(b"</svg>")
        if e > 0:
            save(d[:e + 6], "z")
    elif d.lstrip()[:1] == b"{" and b"gw_mainbg" in d:
        skins += 1
        open(os.path.join(out, "skins", f"skin_{skins}.json"), "wb").write(d)
print(f"{n} unique SVGs, {skins} skins")
