"""Render the GlassWire SVGs extracted from the GUI memory dump, filling the $(key) skin
placeholders from a skin JSON. Usage: render_gw_svgs.py <glasswire_ui dir> <skin.json> <size> <bg>"""
import glob, io, json, os, re, sys
import cairosvg
root, skin_path, size, bg = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
skin = json.load(open(skin_path, encoding="utf-8"))["colors"]
def css(v):
    v = v.strip()
    m = re.match(r"rgba\s+(\d+)\s+(\d+)\s+(\d+)\s*,\s*([\d.]+)", v)
    if m:
        return f"rgba({m[1]},{m[2]},{m[3]},{m[4]})"
    return v or "none"
os.makedirs(os.path.join(root, "png"), exist_ok=True)
files = sorted(glob.glob(os.path.join(root, "svg", "*.svg")))
index, ok = [], 0
for i, f in enumerate(files):
    t = open(f, "rb").read().decode("utf-8", "replace")
    keys = sorted(set(re.findall(r"\$\(([^)]+)\)", t)))
    t = re.sub(r"\$\(([^)]+)\)", lambda m: css(skin.get(m[1], "#888888")), t)
    out = os.path.join(root, "png", f"{i:03d}.png")
    try:
        cairosvg.svg2png(bytestring=t.encode(), write_to=out, output_width=size, output_height=size, background_color=bg)
        ok += 1
        index.append({"i": i, "file": os.path.basename(f), "keys": keys[:6]})
    except Exception as e:
        index.append({"i": i, "file": os.path.basename(f), "error": str(e)[:80]})
json.dump(index, open(os.path.join(root, "index.json"), "w"), indent=1)
print(ok, "rendered of", len(files))
