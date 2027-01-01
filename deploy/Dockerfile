FROM node:22-bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-21-jre-headless \
      curl \
      rlwrap \
      ca-certificates \
      python3 \
      make \
      g++ \
    && curl -fsSL https://download.clojure.org/install/linux-install-1.11.1.1435.sh -o /tmp/clojure-install.sh \
    && chmod +x /tmp/clojure-install.sh \
    && /tmp/clojure-install.sh \
    && rm -f /tmp/clojure-install.sh \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY package.json package-lock.json deps.edn shadow-cljs.edn ./
COPY vendor ./vendor
COPY test-vendor ./test-vendor
COPY src ./src
COPY resources ./resources
COPY dev ./dev

RUN npm ci && npx shadow-cljs release server && npm prune --omit=dev

FROM node:22-bookworm-slim AS runtime

RUN groupadd --system --gid 10001 ap2p \
    && useradd --system --uid 10001 --gid ap2p --home-dir /var/lib/ap2p --no-create-home ap2p \
    && mkdir -p /etc/ap2p /var/lib/ap2p/data \
    && chown -R ap2p:ap2p /var/lib/ap2p \
    && chmod 0700 /var/lib/ap2p/data

WORKDIR /app

COPY --from=builder /build/package.json ./package.json
COPY --from=builder /build/node_modules ./node_modules
COPY --from=builder /build/target/ap2p-server.js ./target/ap2p-server.js

USER 10001:10001

EXPOSE 9020

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:9020/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "target/ap2p-server.js"]
CMD ["-listen", "0.0.0.0:9020", "-config", "/etc/ap2p/ap2p.json", "-data", "/var/lib/ap2p/data"]
