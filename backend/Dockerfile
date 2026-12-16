FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
# dist/dev holds the e2e harness and test tools: only devDkim.js (fake .test zone, inert in production) is imported
# by the server, so everything else stays out of the image.
RUN npm run build && npm prune --omit=dev \
 && find dist/dev -type f ! -name 'devDkim.js' -delete

FROM node:22-alpine
# Build revision, reported by /api/health and /api/config (`oss deploy` passes the git SHA).
ARG GIT_SHA=dev
ENV NODE_ENV=production GIT_SHA=$GIT_SHA
LABEL org.opencontainers.image.revision=$GIT_SHA
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
USER node
EXPOSE 3000 2525
CMD ["node", "dist/server.js"]
