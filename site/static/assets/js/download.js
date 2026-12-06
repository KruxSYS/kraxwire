// Download page: the latest release from the update manifests (/api/v1/version, the same answer the
// updater script gets), all releases from /api/v1/releases. Shows a clear empty state while nothing is
// published. One card per package: the installer (one setup.exe) and the portable zip.
"use strict";

(() => {
  const { el, formatBytes, formatDate, getJson, copyButton, compareVersions } = Kraxwire;

  const ARCHES = ["x64-setup", "x64"];
  const PACKAGES = {
    "x64-setup": {
      title: "Installer",
      short: "Setup",
      target: "Windows 10/11 x64",
      points: [
        "One file: double-click, confirm UAC, done",
        "Service, app, Start menu, Apps & features, logon task, daily updater",
        "A newer setup upgrades in place; rules, history and settings are kept",
      ],
      shell: "PowerShell",
      verify: (name, sha) => `(Get-FileHash .\\${name} -Algorithm SHA256).Hash.ToLower() -eq "${sha}"`,
      ok: "Prints True when the file matches. kraxwire-update.exe checks the same size and hash before it runs a new setup.",
    },
    "x64": {
      title: "Portable zip",
      short: "Portable",
      target: "Windows 10/11 x64",
      points: [
        "The three binaries and the README, nothing else",
        "Run kraxwire.exe for the GUI; kraxwire-service install for the service",
        "No installer: no Start menu, no logon task, no automatic updates",
      ],
      shell: "PowerShell",
      verify: (name, sha) => `(Get-FileHash .\\${name} -Algorithm SHA256).Hash.ToLower() -eq "${sha}"`,
      ok: "Prints True when the file matches.",
    },
  };

  function fileName(info) {
    return info.file_name || decodeURIComponent(String(info.download_url).split("/").pop());
  }

  function packageCard(info) {
    const pkg = PACKAGES[info.arch];
    const name = fileName(info);
    return el("article", { class: "card release-card" },
      el("div", {},
        el("h3", {}, pkg.title, info.arch === "x64-setup" ? el("span", { class: "badge", text: "Recommended" }) : null),
        el("ul", { class: "checklist" }, pkg.points.map((p) => el("li", { text: p }))),
        el("dl", { class: "facts" },
          el("dt", { text: "File" }), el("dd", {}, el("code", { text: name })),
          el("dt", { text: "Size" }), el("dd", { text: formatBytes(info.size) + " · " + pkg.target }),
          el("dt", { text: "SHA-256" }), el("dd", {}, el("div", { class: "hash" }, el("code", { text: info.sha256 }), copyButton(info.sha256))),
        ),
        el("details", {},
          el("summary", { text: "Verify the download (" + pkg.shell + ")" }),
          el("pre", {}, el("code", { text: pkg.verify(name, info.sha256) })),
          el("p", { class: "small muted", text: pkg.ok }),
        ),
      ),
      el("div", { class: "actions-row" },
        el("a", { class: "btn " + (info.arch === "x64-setup" ? "btn-primary" : "btn-secondary"), href: info.download_url, download: "" }, "Download " + pkg.short),
      ),
    );
  }

  function emptyState() {
    return el("div", { class: "empty" },
      el("h2", { text: "No release published yet" }),
      el("p", { text: "No version of Kraxwire has been published on this site yet. This page shows the downloads as soon as the first release is out." }),
      el("p", {}, "Meanwhile, see the ", el("a", { href: "/changelog", text: "changelog" }), " or the ",
        el("a", { href: "https://kruxsys.com/", text: "project family" }), "."),
    );
  }

  function errorState() {
    return el("p", { class: "notice error", text: "The release information could not be loaded. Please try again in a moment." });
  }

  async function latest() {
    const host = document.getElementById("latest");
    try {
      // Stable first; a beta-only history shows the beta.
      const fetchAll = (ch) => Promise.all(ARCHES.map((a) => getJson("/api/v1/version?channel=" + ch + "&arch=" + a)));
      let channel = "stable";
      let found = await fetchAll(channel);
      if (!found.some(Boolean)) {
        channel = "beta";
        found = await fetchAll(channel);
      }
      let infos = found.filter(Boolean);
      if (infos.length === 0) {
        host.replaceChildren(emptyState());
        return;
      }
      const head = infos.reduce((a, b) => (compareVersions(a.version, b.version) >= 0 ? a : b));
      // Only the newest version's packages.
      infos = infos.filter((i) => i.version === head.version);
      const badge = el("span", { class: "badge " + (head.channel === "beta" ? "badge-beta" : "badge-stable"), text: head.channel || channel });
      host.replaceChildren(
        el("div", { class: "release-head" },
          el("h2", { class: "version" }, "Kraxwire " + head.version + " ", badge),
          el("p", { class: "muted" },
            "Released ", el("time", { datetime: head.released_at, text: formatDate(head.released_at) }),
            " · ", el("a", { href: "/changelog#v" + head.version, text: "Release notes" }),
            " · ", el("a", { href: "#all", text: "Older releases" })),
        ),
        el("div", { class: "grid grid-2" }, infos.map(packageCard)),
      );
    } catch (e) {
      host.replaceChildren(errorState());
    }
  }

  async function all() {
    const host = document.getElementById("all-releases");
    try {
      const releases = (await getJson("/api/v1/releases")) || [];
      if (releases.length === 0) {
        host.replaceChildren(el("p", { class: "muted", text: "No releases yet." }));
        return;
      }
      const byVersion = new Map();
      for (const r of releases) {
        if (!byVersion.has(r.version)) byVersion.set(r.version, []);
        byVersion.get(r.version).push(r);
      }
      const versions = [...byVersion.keys()].sort((a, b) => compareVersions(b, a));
      const rows = versions.map((v) => {
        const rank = (a) => { const i = ARCHES.indexOf(a); return i < 0 ? 99 : i; };
        const files = byVersion.get(v).sort((a, b) => rank(a.arch) - rank(b.arch));
        const first = files[0];
        return el("tr", {},
          el("td", {}, el("a", { href: "/changelog#v" + v, text: v })),
          el("td", {}, el("span", { class: "badge " + (first.channel === "beta" ? "badge-beta" : "badge-stable"), text: first.channel })),
          el("td", {}, el("time", { datetime: first.released_at, text: formatDate(first.released_at) })),
          el("td", {}, files.flatMap((f, i) => [i ? " · " : "", el("a", { href: f.download_url, download: "", text: PACKAGES[f.arch] ? PACKAGES[f.arch].short : f.arch }), " ", el("span", { class: "small muted", text: "(" + formatBytes(f.size) + ")" })])),
          el("td", {}, el("a", { href: "/downloads/" + encodeURIComponent(v) + "/SHA256SUMS", text: "SHA256SUMS" })),
        );
      });
      host.replaceChildren(el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, ["Version", "Channel", "Released", "Files", "Checksums"].map((h) => el("th", { scope: "col", text: h })))),
        el("tbody", {}, rows),
      )));
    } catch (e) {
      host.replaceChildren(errorState());
    }
  }

  document.addEventListener("DOMContentLoaded", () => { latest(); all(); });
})();