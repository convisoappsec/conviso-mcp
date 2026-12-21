FROM node:22.23.4-alpine3.23

WORKDIR /app

# The lockfile pins every transitive dependency, so two builds of the same tag ship the
# same code.
COPY package.json package-lock.json ./

RUN npm ci --omit=dev --no-audit --no-fund

COPY src ./src

ENV NODE_ENV=production

RUN addgroup -S app && adduser -S app -G app
USER app

ENTRYPOINT ["node", "src/conviso_mcp/server.js"]
