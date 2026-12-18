# Build stage
# Node 22 on Debian (glibc): the Askar wallet used by the VERA agent ships native binaries for glibc,
# which do not load on Alpine (musl).
FROM node:25-bookworm-slim AS build

# Native dependencies need node-gyp during installation
RUN apt-get update && apt-get install -y --no-install-recommends \
  ca-certificates \
  git \
  python3 \
  make \
  g++ \
  && rm -rf /var/lib/apt/lists/*

# Some dependencies of the bundled packages are referenced as ssh://git@github.com URLs: fetch them over https.
RUN git config --global url."https://github.com/".insteadOf ssh://git@github.com/

# Set current working directory
WORKDIR /community-server

# Copy the dockerfile's context's community server files
COPY . .

# Install and build the Solid community server (prepare script cannot run in wd).
# `npm install` rather than `npm ci`: the VERA fork of Credo (core, didcomm) is bundled as local tarballs.
RUN npm install --unsafe-perm --no-audit --no-fund && npm run build



# Runtime stage
FROM node:25-bookworm-slim

# Add contact informations for questions about the container
LABEL maintainer="Solid Community Server Docker Image Maintainer <thomas.dupont@ugent.be>"

# Container config & data dir for volume sharing
# Defaults to filestorage with /data directory (passed through CMD below)
RUN mkdir /config /data

# Set current directory
WORKDIR /community-server

# Copy runtime files from build stage
COPY --from=build /community-server/package.json .
COPY --from=build /community-server/bin ./bin
COPY --from=build /community-server/config ./config
COPY --from=build /community-server/dist ./dist
COPY --from=build /community-server/node_modules ./node_modules
COPY --from=build /community-server/templates ./templates

# The demo pod (resources and their ACRs) is served from /data.
COPY --from=build /community-server/.data /data

# Informs Docker that the container listens on the specified network port at runtime
EXPOSE 3002

# Set command run by the container
ENTRYPOINT [ "node", "bin/server.js" ]

# VERA server: ACP, the VC/DIDComm handlers and the non-repudiable read and write.
CMD [ "-c", "config/file-vc.json", "-f", "/data", "-p", "3002" ]
