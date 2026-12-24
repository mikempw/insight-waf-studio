FROM rust:1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
WORKDIR /replay
COPY replay/Cargo.toml replay/Cargo.lock ./
COPY replay/src ./src
COPY replay/examples ./examples
COPY replay/web ./web
COPY replay/irules ./irules
RUN cargo build --locked --release

FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6
WORKDIR /app
RUN mkdir -p /data && chown 1000:1000 /data
COPY --from=build /replay/target/release/insight-replay /app/replay/bin/insight-replay-linux-x86_64
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY lab-client.mjs lab-mcp.mjs trusted.mjs revisions.mjs inactive.mjs compatibility.mjs vulnerabilities.mjs initialize.mjs access.mjs audit.mjs server.mjs fleet.mjs lab.mjs connections.mjs sandbox.mjs ./
COPY lib/ ./lib/
COPY scripts/journal-recovery.mjs scripts/rc88-local-recovery.mjs ./scripts/
COPY public/ ./public/
COPY replay/examples/live.config.json ./replay/examples/live.config.json
ENV BIND=0.0.0.0 STUDIO_DATA=/data
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["node","-e","fetch('http://127.0.0.1:8080/healthz').then(r=>process.exit(r.ok?0:1))"]
CMD ["node","server.mjs"]
