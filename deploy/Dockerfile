# BuildKit: build from the repository root (deploy/Dockerfile).
ARG GO_IMAGE=golang:1.26-alpine
FROM --platform=$BUILDPLATFORM node:22-alpine AS panel
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/*.ts web/*.tsx web/*.css web/index.html web/tsconfig.json ./
RUN npm run build

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod ./
COPY pkg/agentproto/ ./pkg/agentproto/
COPY cmd/agent/ ./cmd/agent/
COPY internal/relay/ ./internal/relay/
# Bundle both Linux agent architectures regardless of the server target.
RUN mkdir -p /out/agents \
    && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        go build -trimpath -buildvcs=false -o /out/agents/misakay-agent-linux-amd64 ./cmd/agent \
    && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
        go build -trimpath -buildvcs=false -o /out/agents/misakay-agent-linux-arm64 ./cmd/agent

ARG TARGETOS
ARG TARGETARCH
COPY cmd/server/ ./cmd/server/
COPY internal/control/ ./internal/control/
COPY internal/topology/ ./internal/topology/
COPY web/embed.go ./web/
COPY --from=panel /src/web/dist/ ./web/dist/
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -tags webui -trimpath -buildvcs=false -o /out/misakay-server ./cmd/server \
    && mkdir -p /rootfs/var/lib/misakay \
    && chmod 0700 /rootfs/var/lib/misakay

FROM scratch
COPY --from=build /out/misakay-server /usr/local/bin/misakay-server
COPY --from=build /out/agents/ /usr/local/share/misakay/agents/
COPY --from=build --chown=65532:65532 /rootfs/var/lib/ /var/lib/
USER 65532:65532
# Web HTTP: publish only on host loopback and use a TLS reverse proxy for remote access.
EXPOSE 8080/tcp
# Agent HTTPS/mTLS: publish separately and preserve TLS end to end.
EXPOSE 8443/tcp
ENTRYPOINT ["/usr/local/bin/misakay-server"]
CMD ["-listen=0.0.0.0:8080", "-agent-listen=0.0.0.0:8443", "-state", "/var/lib/misakay/misakay-state.json", "-agent-tls-cert=/etc/misakay/tls/server.crt", "-agent-tls-key=/etc/misakay/tls/server.key", "-node-ca=/etc/misakay/tls/node-ca.crt"]
