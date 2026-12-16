FROM nginx:1.27-alpine
ARG GIT_SHA=dev
LABEL org.opencontainers.image.revision=$GIT_SHA
# Rendered by the image entrypoint (envsubst, only for defined variables).
ENV TRUSTED_PROXY_CIDR=127.0.0.1/32
# Signaling origin added to CSP connect-src (prod: wss://share.example.com, set by compose).
ENV PUBLIC_WS_ORIGIN=ws://localhost:8600
COPY default.conf.template /etc/nginx/templates/default.conf.template
# The web root holds exactly web/public: the base image's index.html and 50x.html are not
# ours and would be listed in hashes.json (oneSafe6_common/share-protocol/SPEC.md §18.9).
RUN rm -rf /usr/share/nginx/html/*
COPY public/ /usr/share/nginx/html/
# "Version en cours" manifest (/hashes.json, §18.9): sha256 of every served *.js and *.html,
# sorted bytewise, plus the aggregate of that listing. Reproducible on a checkout of the same
# commit with:
#   cd web/public && find . -type f \( -name '*.js' -o -name '*.html' \) | sed 's|^\./||' \
#     | LC_ALL=C sort | xargs sha256sum | sha256sum
# `build` is GIT_SHA sanitized exactly as backend/src/config.ts gitSha (same value as
# /api/health.sha for the same build arg). A path outside the allowed charset, or with a
# "." / ".." segment, fails the build (busybox grep has no lookahead: two checks).
RUN cd /usr/share/nginx/html \
 && sha=$(printf '%s' "$GIT_SHA" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-64) && sha=${sha:-dev} \
 && find . -type f \( -name '*.js' -o -name '*.html' \) | sed 's|^\./||' | LC_ALL=C sort > /tmp/web.lst \
 && ! grep -vE '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*\.(js|html)$' /tmp/web.lst \
 && ! grep -E '(^|/)\.{1,2}(/|$)' /tmp/web.lst \
 && xargs sha256sum < /tmp/web.lst > /tmp/web.sum \
 && agg=$(sha256sum < /tmp/web.sum | cut -d' ' -f1) \
 && { printf '{"v":1,"algorithm":"sha256","build":"%s","aggregate":"%s","files":[' "$sha" "$agg"; \
      awk 'NR>1{printf ","} {printf "{\"path\":\"%s\",\"sha256\":\"%s\"}", $2, $1}' /tmp/web.sum; \
      printf ']}\n'; } > hashes.json \
 && rm /tmp/web.lst /tmp/web.sum
