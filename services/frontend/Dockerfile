# syntax=docker/dockerfile:1
# Hardened image (docs/findings.md F-04): the official nginx image, stable branch,
# digest-pinned and run unprivileged. The master and workers run as uid 101
# (nginx) and listen on 8080. The pid and temp files live in /tmp, and the
# config and content are owned by root so the server cannot modify them.
#
# Not nginxinc/nginx-unprivileged: its tags stopped at 1.30.6 / 1.31.7, which
# nginx.org lists as vulnerable (see docs/findings.md, "scanner blind spots").
FROM nginx:1.30.9-alpine-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682
# Apply Alpine security fixes published after the base image was built: the
# Trivy gate fails on any fixable HIGH/CRITICAL, and Dependabot bumps the digest.
RUN apk upgrade --no-cache
COPY --chown=root:root --chmod=0644 nginx/nginx.conf /etc/nginx/nginx.conf
COPY --chown=root:root --chmod=0644 nginx/default.conf /etc/nginx/conf.d/default.conf
COPY --chown=root:root public/ /usr/share/nginx/html/
USER 101:101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["wget", "-q", "--spider", "http://127.0.0.1:8080/healthz"]
# Start nginx directly: the image's entrypoint scripts rewrite files under
# /etc/nginx, which fails (by design) on a read-only root filesystem.
ENTRYPOINT ["nginx", "-g", "daemon off;"]
