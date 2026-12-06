# Kraxwire website, downloads and update manifests: nginx (unprivileged, uid 101) with the static site baked in.
# Release files come from the kraxwire-releases volume (/srv/releases, read-only), written by
# scripts/publish-release.sh. Build context: site/ (see .dockerignore: only pages/, static/, tools/render.py
# and nginx/ are sent).
#
#   docker compose build web                                       (what ai-pipe and install.sh do)
#   docker build --build-context release=. -t kraxwire-site:local site   (from the repo root)
# The version and build date come from the repo itself: the named build context "release" is the
# repo root (its .dockerignore sends only VERSION and CHANGELOG.md), so version.json and the footer
# always match the committed release. Nothing version-related is read from .env: a kept .env (ai-pipe
# keeps it across deploys) once pinned the 1.1.0 site to "1.0.1". The optional KRAXWIRE_REV build arg
# is the footer REV (install.sh passes the git revision); without it the REV line reads v<version>.

# Stage 1: render the pages into the layout, stamp asset links with a content hash, precompress for gzip_static.
FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS site
WORKDIR /build
ARG KRAXWIRE_REV
# "release" is a named build context (compose.yaml additional_contexts: the repo root), not an
# earlier stage, which hadolint cannot know.
# hadolint ignore=DL3022
COPY --from=release VERSION CHANGELOG.md /release/
COPY tools/render.py tools/
COPY pages/ pages/
COPY static/ /out/
RUN KRAXWIRE_RELEASE_DIR=/release KRAXWIRE_REV="$KRAXWIRE_REV" \
    python3 -I tools/render.py pages /out auto \
    && find /out -type f \( -name '*.html' -o -name '*.css' -o -name '*.js' -o -name '*.svg' -o -name '*.json' \) \
       -exec gzip -9 -k -n {} +

# Stage 2: the server.
FROM nginxinc/nginx-unprivileged:1.30.6-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03
# Re-declared for the LABEL block below (ARGs do not cross stages).
ARG KRAXWIRE_REV

# Only ${KRAXWIRE_*} variables are substituted in templates; defaults for the .env settings.
ENV NGINX_ENVSUBST_FILTER=^KRAXWIRE_ \
    MANIFEST_CACHE_CONTROL=no-cache \
    DOWNLOAD_MAX_AGE=31536000

COPY --chmod=0755 nginx/05-kraxwire-env.envsh /docker-entrypoint.d/05-kraxwire-env.envsh
COPY nginx/snippets/ /etc/nginx/snippets/
COPY nginx/templates/ /etc/nginx/templates/
COPY --from=site /out/ /usr/share/nginx/html/

USER 101
EXPOSE 8080

# The version is in /version.json (from VERSION); a label cannot read a file, so only the optional
# revision is a label here. image.version is blanked: it would otherwise inherit the nginx base
# image's "1.30.6-alpine".
LABEL org.opencontainers.image.title="kraxwire-site" \
      org.opencontainers.image.description="Kraxwire website, downloads and update manifests" \
      org.opencontainers.image.version="" \
      org.opencontainers.image.revision="${KRAXWIRE_REV}"

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]