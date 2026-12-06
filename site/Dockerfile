# Kraxwire website, downloads and update manifests: nginx (unprivileged, uid 101) with the static site baked in.
# Release files come from the kraxwire-releases volume (/srv/releases, read-only), written by
# scripts/publish-release.sh. Build context: site/ (see .dockerignore: only pages/, static/, tools/render.py
# and nginx/ are sent).
#
#   docker build -t kraxwire-site:local site
#   BUILD_DATE=2026-12-06 GIT_REV=abc1234 docker build -t kraxwire-site:local site
# (BUILD_DATE/GIT_REV are read by tools/render.py for the footer BUILD/REV lines; they default to
# today and "local" — render.py falls back on an empty value, not only a missing one.)

# Stage 1: render the pages into the layout, stamp asset links with a content hash, precompress for gzip_static.
# ARGs feed render.py: BUILD_DATE/GIT_REV are the footer BUILD/REV lines, KRAXWIRE_VERSION is written
# into version.json (the VERSION file at the repo root).
FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS site
WORKDIR /build
ARG BUILD_DATE
ARG GIT_REV
ARG KRAXWIRE_VERSION
ENV KRAXWIRE_VERSION=$KRAXWIRE_VERSION
COPY tools/render.py tools/
COPY pages/ pages/
COPY static/ /out/
RUN BUILD_DATE="$BUILD_DATE" GIT_REV="$GIT_REV" KRAXWIRE_VERSION="$KRAXWIRE_VERSION" \
    python3 -I tools/render.py pages /out auto \
    && find /out -type f \( -name '*.html' -o -name '*.css' -o -name '*.js' -o -name '*.svg' -o -name '*.json' \) \
       -exec gzip -9 -k -n {} +

# Stage 2: the server.
FROM nginxinc/nginx-unprivileged:1.30.6-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03
# Re-declared for the LABEL block below (ARGs do not cross stages).
ARG BUILD_DATE
ARG GIT_REV
ARG KRAXWIRE_VERSION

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

# Stamped at build time: the version, build date and revision behind the page's BUILD/REV footer.
LABEL org.opencontainers.image.title="kraxwire-site" \
      org.opencontainers.image.description="Kraxwire website, downloads and update manifests" \
      org.opencontainers.image.version="${KRAXWIRE_VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${GIT_REV}"

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]