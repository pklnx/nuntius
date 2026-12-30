# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Nuntius: ghcr.io/pklnx/nuntius, one Go image with modes (architecture
# section 1): control's `serve`, `./nuntius`, the gates, the agent and the edge
# service (`edge`, nuntius-edge).

# The Go stage runs on the build platform and cross-compiles (CGO off), so
# both platforms build without emulation. Keep the golang tag equal to the
# `toolchain` line in go.mod: the image sets GOTOOLCHAIN=local, and
# scripts/check-go-toolchain.sh fails the build on a mismatch.
FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
COPY scripts/check-go-toolchain.sh ./scripts/
# The optional "ca" secret is a CA bundle for local builds behind a
# TLS-inspecting proxy (make images with NUNTIUS_BUILD_CA); CI passes none.
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then export SSL_CERT_FILE=/run/secrets/ca; fi \
 && sh scripts/check-go-toolchain.sh go.mod \
 && go mod download \
 && go mod verify
COPY cmd ./cmd
COPY internal ./internal
# The build reads only the modules downloaded above: no network (#66).
# The empty kek, control-gate and gate mount points acquire uid 65532
# and mode 0700 in the final COPY for fresh named volumes.
RUN --network=none CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/nuntius ./cmd/nuntius \
 && mkdir -p /out/lib/kek /out/lib/control-gate /out/lib/gate /out/lib/gate-status \
      /out/lib/agent-identity /out/lib/agent-journal /out/lib/agent-staging \
      /out/lib/agent-token /out/lib/agent-proof /out/lib/edge-replica \
      /out/lib/store-gate /out/lib/edge-gate /out/lib/postfix \
      /out/lib/store-gate-status /out/lib/edge-gate-status \
      /out/lib/filter-gate /out/lib/filter-gate-status \
      /out/lib/edge-acme \
      /out/dovecot/store-dovecot /out/dovecot/edge-dovecot \
      /out/filter/filter-data \
 && mkdir -p /out/edge-replica /out/edge-auth /out/edge-maps /out/edge-status /out/acme-status

# distroless static, nonroot (65532): no shell, no package manager.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/nuntius /usr/local/bin/nuntius
# Preserve the copied SHA-crypt core's complete BSD notice in distributed images.
COPY internal/password/internal/LICENSE internal/password/internal/README.md /usr/share/licenses/nuntius/go-crypt/
# Nuntius's own licence and the notices of what it contains (#16): world-readable
# and root-owned, like every file COPY adds without --chown.
COPY --chmod=u=rwX,go=rX LICENSE NOTICE /usr/share/doc/nuntius/
# The key-encryption key's directory (#96, CD1) and the control gate's
# material directory (#96, CD34): owned by 65532 with mode 0700. Docker
# copies a mount point's owner and mode into a new, empty named volume, so
# nuntius-kek and control-gate-pki start that way and serve can create the
# KEK and the gate bundle there at its first start.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/lib /var/lib/nuntius
COPY --from=build --chown=65532:61143 --chmod=0750 /out/dovecot /var/lib/nuntius
# 11333 is rspamd's group in its image: it will read the DKIM keys there.
COPY --from=build --chown=65532:11333 --chmod=0750 /out/filter /var/lib/nuntius
# nuntius-edge's mount points (edge-service.md, "Compose service"): a fresh
# named volume takes these owners and modes, which the edge service checks
# before it binds. The replica 65532 0700 (the agent writes it); the auth
# socket's parent 65532:2526 0750 (in edge Dovecot only the auth workers
# have group 2526, pklnx/nuntius#49); the
# map socket's parent 65532:2525 0750 (Postfix's group); the status
# socket's parent 65532 0700 (the agent reads it as 65532).
COPY --from=build --chown=65532:65532 --chmod=0700 /out/edge-replica /var/lib/nuntius-edge
COPY --from=build --chown=65532:2526 --chmod=0750 /out/edge-auth /run/nuntius-edge-auth
COPY --from=build --chown=65532:2525 --chmod=0750 /out/edge-maps /run/nuntius-edge-maps
COPY --from=build --chown=65532:65532 --chmod=0700 /out/edge-status /run/nuntius-edge-status
# The ACME responder's status socket (public-tls.md): 65532 0700, like the
# challenge's volume /var/lib/nuntius/edge-acme above.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/acme-status /run/nuntius-acme-status
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/nuntius"]
CMD ["serve"]
# `nuntius healthcheck` exits 0 only when /healthz answers 200, which
# serve gives after `SELECT 1` (#6); the image has no curl.
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s --start-interval=1s --retries=2 \
  CMD ["/usr/local/bin/nuntius", "healthcheck"]
