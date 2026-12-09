# The runtime image (JDK) can be chosen: RUNTIME_IMAGE (compose: PINVAULT_RUNTIME_IMAGE).
# Empty = eclipse-temurin:17-jre-jammy. JDK 27 turns on the post-quantum hybrid key
# exchange X25519MLKEM768 in TLS 1.3 by default (JEP 527); the server is built for
# JDK 17 and runs unchanged on a newer JRE.
ARG RUNTIME_IMAGE=

# ── Build stage ──────────────────────────────────────────
FROM gradle:8.7-jdk17 AS build
WORKDIR /build
COPY build.gradle.kts settings.gradle.kts ./
COPY src/ src/
RUN gradle installDist --no-daemon

# ── Runtime stage ────────────────────────────────────────
# jammy, not alpine: the alpine JRE tag has no arm64 image (Apple Silicon hosts)
FROM ${RUNTIME_IMAGE:-eclipse-temurin:17-jre-jammy}
# Security updates of the base image's packages (the tag can lag behind them).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# The server never needs root: it listens on high ports and writes only under
# /data. A fixed uid/gid so a bind-mounted ./data can be given to it
# (`chown -R 10001:10001 data`), or `user:` in compose can name another one.
RUN groupadd --system --gid 10001 pinvault \
    && useradd --system --uid 10001 --gid pinvault --home-dir /data --shell /usr/sbin/nologin pinvault

WORKDIR /data
COPY --from=build /build/build/install/pinvault-demo-server/ /app/
COPY --chmod=755 docker-entrypoint.sh /app/docker-entrypoint.sh

# Persistent data directories, writable by the server's user
RUN mkdir -p /data/db /data/certs /data/keys && chown -R pinvault:pinvault /data

# Heap bound to the container's memory limit (the JVM default of a quarter of
# it leaves vault downloads, each held whole in memory, little room).
ENV JAVA_OPTS="-XX:MaxRAMPercentage=60"
ENV PORT=8080
ENV HTTPS_PORT=8081
ENV DB_PATH=/data/db/pinvault.db
ENV CERTS_DIR=/data/certs
ENV SIGNING_KEY_PATH=/data/keys/signing-key.pem
ENV ENROLLMENT_MODE=token

EXPOSE 8080 8081

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -f http://localhost:8080/health || exit 1

USER pinvault:pinvault
ENTRYPOINT ["/app/docker-entrypoint.sh"]
