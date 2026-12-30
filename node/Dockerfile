FROM node:22.24.0-alpine3.25

WORKDIR /app

# The lockfile pins every transitive dependency, so two builds of the same tag ship the
# same code.
COPY package.json package-lock.json ./

# The server only needs node. The package managers go away after the install, and with them
# the vulnerabilities of what they bundle.
RUN npm ci --omit=dev --no-audit --no-fund \
  && rm -rf /root/.npm /opt/yarn-v* \
    /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    /usr/local/bin/yarn /usr/local/bin/yarnpkg

COPY src ./src

# The fixes Alpine released after the base image was built. It comes after the code so that
# a build with a layer cache runs it again whenever the code changes.
RUN apk upgrade --no-cache

ENV NODE_ENV=production

RUN addgroup -S app && adduser -S app -G app
USER app

ENTRYPOINT ["node", "src/conviso_mcp/server.js"]
