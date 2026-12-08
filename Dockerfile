# syntax=docker/dockerfile:1
ARG TARGETARCH

FROM node:24.23.0-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS node-base

FROM node-base AS prometheus-amd64
ADD --checksum=sha256:19b5624e7a7af7459131b8187264e2bc9a00babc5400b556c73134307985e7af https://github.com/prometheus/prometheus/releases/download/v3.13.6/prometheus-3.13.6.linux-amd64.tar.gz /tmp/prometheus.tar.gz

FROM node-base AS prometheus-arm64
ADD --checksum=sha256:a7e2f34954168058fc467c2312a5cf4a740152a0728ad845b2eaaa53decb3c7a https://github.com/prometheus/prometheus/releases/download/v3.13.6/prometheus-3.13.6.linux-arm64.tar.gz /tmp/prometheus.tar.gz

FROM prometheus-${TARGETARCH} AS prometheus-release
RUN mkdir -p /collector /metrics && \
    tar -xzf /tmp/prometheus.tar.gz -C /collector --strip-components=1 && \
    touch /metrics/.aegis-volume

FROM scratch AS monitor
COPY --from=prometheus-release /collector/prometheus /collector/promtool /bin/
COPY --from=prometheus-release /collector/LICENSE /collector/NOTICE /usr/share/licenses/prometheus/
COPY --from=prometheus-release --chown=65534:65534 /metrics/ /prometheus/
COPY deploy/prometheus.yml /etc/prometheus/prometheus.yml
USER 65534:65534
ENTRYPOINT ["/bin/prometheus"]
CMD ["--config.file=/etc/prometheus/prometheus.yml", "--storage.tsdb.path=/prometheus"]

FROM node-base AS app
WORKDIR /app
ENV NODE_ENV=production

COPY LICENSE package.json server.mjs ./
COPY ledger/ ledger/
COPY ops/ ops/
COPY public/ public/
COPY scripts/ scripts/
COPY deploy/ deploy/

# Named volumes inherit the pre-created ownership and permissions on first use.
RUN for role in issuer coordinator validator-1 validator-2 validator-3 validator-4 trust; do \
      install -d -m 0700 -o node -g node "/state/$role" && \
      install -m 0600 -o node -g node /dev/null "/state/$role/.aegis-volume" || exit; \
    done

USER node
CMD ["node", "server.mjs"]
