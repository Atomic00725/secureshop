# DELIBERATE FLAWS for the pipeline demo -- see docs/findings.md:
#   * mutable ":latest" tag (non-reproducible builds, silent base changes)
#   * stock nginx image runs its master process as root
FROM nginx:latest

COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY public/ /usr/share/nginx/html/

EXPOSE 8080
