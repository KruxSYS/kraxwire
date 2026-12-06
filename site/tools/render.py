#!/usr/bin/env python3
"""Renders the site's pages: site/pages/<name>.html bodies wrapped in site/pages/_layout.html.

    python3 -I site/tools/render.py PAGES_DIR OUT_DIR VERSION

VERSION is the ?v= stamp on asset links; "auto" uses a hash of the static files already in OUT_DIR (so a
changed stylesheet or script gets a new link on every deploy).

Each page starts with comment lines that fill the layout:
    <!-- title: Kraxwire — … -->
    <!-- description: … -->
    <!-- path: /download -->           (canonical path; default /<name>)
    <!-- scripts: download.js -->      (optional, space separated, from /assets/js/)
    <!-- build: 2026-12-06 -->         (footer BUILD line; default: today)
    <!-- rev: 252b7b7 -->              (footer REV line; default: KRAXWIRE_REV, then "v<version>")
Run by the site image build (site/Dockerfile); standard library only.
"""
import hashlib
import html
import json
import os
import re
import sys
import time

META = re.compile(r"^\s*<!--\s*(title|description|path|scripts|build|rev):\s*(.*?)\s*-->\s*$")


def content_hash(out):
    h = hashlib.sha256()
    for base, dirs, files in sorted(os.walk(out)):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(base, name)
            h.update(os.path.relpath(path, out).encode())
            with open(path, "rb") as f:
                h.update(f.read())
    return h.hexdigest()[:10]


def stamp_assets(out, version):
    """Substitute {{version}} in the css/js assets (the html is rendered with it too, but the
    stylesheet is served as-is and holds the @font-face urls)."""
    for base, _dirs, files in os.walk(out):
        for name in sorted(files):
            if not name.endswith((".css", ".js")):
                continue
            path = os.path.join(base, name)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if "{{version}}" not in text:
                continue
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(text.replace("{{version}}", html.escape(version)))
            os.replace(tmp, path)


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def release_info(release_dir):
    """(version, date) of the release the site is built from: the repo's VERSION file and that
    version's CHANGELOG date ("## [x.y.z] - YYYY-MM-DD"). Without a release dir (a bare local
    render) it is ("0.0.0", today)."""
    today = time.strftime("%Y-%m-%d", time.gmtime())
    if not release_dir:
        return "0.0.0", today
    version = open(os.path.join(release_dir, "VERSION"), encoding="utf-8").read().strip()
    if not re.match(r"^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$", version):
        raise SystemExit(f"render.py: VERSION is not a semantic version: {version!r}")
    date = today
    changelog = os.path.join(release_dir, "CHANGELOG.md")
    if os.path.exists(changelog):
        m = re.search(r"^## \[" + re.escape(version) + r"\] - (\d{4}-\d{2}-\d{2})\s*$",
                      open(changelog, encoding="utf-8").read(), re.M)
        if m:
            date = m.group(1)
    return version, date


def render(pages, out, version):
    if version == "auto":
        version = content_hash(out)
    stamp_assets(out, version)
    release_version, build = release_info(os.environ.get("KRAXWIRE_RELEASE_DIR", ""))
    # An empty build arg is a set-but-empty value, not a missing one: ARGs without a default pass ""
    # (a build with no args), so `or` — not `.get(k, default)` — is what falls back.
    rev = os.environ.get("KRAXWIRE_REV") or f"v{release_version}"
    # version.json: the version, build line and revision the image was stamped with.
    write_json(os.path.join(out, "version.json"), {
        "name": "kraxwire",
        "version": release_version,
        "build": build,
        "rev": rev,
        "asset_stamp": version,
    })
    layout = open(os.path.join(pages, "_layout.html"), encoding="utf-8").read()
    os.makedirs(out, exist_ok=True)
    count = 0
    for name in sorted(os.listdir(pages)):
        if not name.endswith(".html") or name.startswith("_"):
            continue
        meta, body = {}, []
        for line in open(os.path.join(pages, name), encoding="utf-8").read().splitlines():
            m = META.match(line)
            if m and not body:
                meta[m.group(1)] = m.group(2)
            else:
                body.append(line)
        for key in ("title", "description"):
            if key not in meta:
                sys.exit(f"render: {name} has no '<!-- {key}: … -->' line")
        stem = name[:-5]
        path = meta.get("path") or ("/" if stem == "index" else f"/{stem}")
        scripts = "".join(
            f'  <script src="/assets/js/{html.escape(s)}?v={version}" defer></script>\n'
            for s in meta.get("scripts", "").split()
        )
        page = (
            layout.replace("{{title}}", html.escape(meta["title"]))
            .replace("{{description}}", html.escape(meta["description"]))
            .replace("{{path}}", html.escape(path))
            .replace("{{scripts}}", scripts)
            .replace("{{version}}", html.escape(version))
            .replace("{{build}}", html.escape(meta.get("build") or build))
            .replace("{{rev}}", html.escape(meta.get("rev") or rev))
            .replace("{{body}}", "\n".join(body).strip("\n"))
        )
        if "{{" in page:
            sys.exit(f"render: {name} left a {{{{placeholder}}}} unfilled")
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            f.write(page)
        count += 1
    print(f"rendered {count} pages into {out}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    render(*sys.argv[1:])