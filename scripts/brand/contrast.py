#!/usr/bin/env python3
"""WCAG 2 contrast table for the Kraxwire KruxSYS theme tokens (theme.rs).

Usage: python3 -I scripts/brand/contrast.py [--markdown]

Prints every text/background pair the GUI uses, with the ratio and the AA verdict, plus a
colour-vision check of the incoming/outgoing/accent trio (Machado et al. 2009 matrices,
severity 1.0). Exits 1 if a body-text pair falls below AA (4.5:1).
"""
import sys

# Keep in sync with crates/kraxwire/src/theme.rs.
TOK = {
    "TOPBAR": "#07090c",
    "BG": "#0c1016",
    "PANEL": "#111620",
    "CONTROL": "#1a212c",
    "LINE_2": "#2a3442",
    "SELECTED": "#0e242c",
    "ACCENT_DIM": "#0f2b34",
    "WARN_BG": "#2b1d10",
    "TEXT": "#e8ecf2",
    "TEXT_SOFT": "#c9d1dd",
    "TEXT_DIM": "#8e9bb0",
    "ACCENT": "#22d3ee",
    "ACCENT_HOVER": "#67e8f9",
    "ON_ACCENT": "#031014",
    "INCOMING": "#ffb547",
    "OUTGOING": "#a78bfa",
    "OK": "#6fdc95",
    "DANGER": "#ff8a80",
    "ON_DANGER": "#2a0716",
    "WARN": "#ff9a52",
}

# (foreground, background, role). Body text needs 4.5:1; large/bold labels and UI glyphs 3:1.
PAIRS = [
    *[("TEXT", b, "body") for b in ("TOPBAR", "BG", "PANEL", "CONTROL", "LINE_2", "SELECTED", "WARN_BG")],
    *[("TEXT_SOFT", b, "body") for b in ("BG", "PANEL")],
    *[("TEXT_DIM", b, "body") for b in ("TOPBAR", "BG", "PANEL", "CONTROL", "SELECTED")],
    *[("ACCENT", b, "body") for b in ("TOPBAR", "BG", "PANEL", "CONTROL", "SELECTED", "ACCENT_DIM")],
    *[(f, b, "body") for f in ("INCOMING", "OUTGOING", "OK", "DANGER", "WARN") for b in ("TOPBAR", "BG", "PANEL")],
    ("WARN", "WARN_BG", "body"),
    ("ON_ACCENT", "ACCENT", "body"),
    ("ON_ACCENT", "ACCENT_HOVER", "body"),
    ("ON_DANGER", "DANGER", "body"),
    ("TEXT_DIM", "LINE_2", "never used"),
]


def rgb(h):
    return [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]


def lin(c):
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def lum(h):
    r, g, b = (lin(c) for c in rgb(h))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


CVD = {
    "protanopia": [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
    "deuteranopia": [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]],
    "tritanopia": [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.303900]],
}


def simulate(h, m):
    v = [lin(c) for c in rgb(h)]
    out = [max(0.0, min(1.0, sum(m[i][j] * v[j] for j in range(3)))) for i in range(3)]
    return out


def lab(v):
    # linear sRGB -> CIE Lab (D65)
    x = 0.4124 * v[0] + 0.3576 * v[1] + 0.1805 * v[2]
    y = 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]
    z = 0.0193 * v[0] + 0.1192 * v[1] + 0.9505 * v[2]

    def f(t):
        return t ** (1 / 3) if t > 0.008856 else 7.787 * t + 16 / 116

    fx, fy, fz = f(x / 0.95047), f(y), f(z / 1.08883)
    return (116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz))


def de(a, b):
    return sum((p - q) ** 2 for p, q in zip(a, b)) ** 0.5


def main():
    md = "--markdown" in sys.argv
    fail = False
    if md:
        print("| Foreground | Background | Ratio | Use | AA |")
        print("|---|---|---|---|---|")
    for f, b, role in PAIRS:
        r = ratio(TOK[f], TOK[b])
        ok = r >= 4.5
        if role == "body" and not ok:
            fail = True
        verdict = "pass" if ok else ("not used for text" if role != "body" else "FAIL")
        if md:
            print(f"| `{f}` {TOK[f]} | `{b}` {TOK[b]} | {r:.2f} | {role} | {verdict} |")
        else:
            print(f"{f:>12} on {b:<10} {r:6.2f}  {role:<10} {verdict}")
    print()
    pairs = [("INCOMING", "OUTGOING"), ("INCOMING", "ACCENT"), ("OUTGOING", "ACCENT"),
             ("INCOMING", "WARN"), ("WARN", "DANGER"), ("OK", "ACCENT")]
    names = [f"{a} vs {b}" for a, b in pairs]
    if md:
        print("| Vision | " + " | ".join(names) + " |")
        print("|---|" + "---|" * len(pairs))
    else:
        print("colour-vision distance (CIE76 dE; > 20 = clearly distinct)")
    for name, m in [("normal", None)] + list(CVD.items()):
        labs = {t: lab(simulate(TOK[t], m) if m else [lin(c) for c in rgb(TOK[t])])
                for t in {x for p in pairs for x in p}}
        d = [de(labs[a], labs[b]) for a, b in pairs]
        if md:
            print(f"| {name} | " + " | ".join(f"{v:.0f}" for v in d) + " |")
        else:
            print(f"{name:>13}: " + "  ".join(f"{n} {v:5.1f}" for n, v in zip(names, d)))
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
