# syntax=docker/dockerfile:1
#
# Built on Chainguard's Wolfi images. The runtime stage is "glibc-dynamic":
# no shell, no package manager, a single unprivileged user. It carries
# glibc only because Trivy is dynamically linked against it.
# Bases are pinned by digest; bump the digests (and the tag comments)
# together when updating.

# cgr.dev/chainguard/node:latest (Node 26) — Wolfi, runs as node (65532)
ARG NODE_IMAGE=cgr.dev/chainguard/node@sha256:6cb70d6b2a324e491263949ea9f58938ed19031ef478e0bdb0b1810f96f8b400
# cgr.dev/chainguard/go:latest (Go 1.27) — Wolfi
ARG GO_IMAGE=cgr.dev/chainguard/go@sha256:0d2076bcb78a90d3ceb8a56469f1562a1b81f42e3a184767db75556e0cfbea7f
# cgr.dev/chainguard/glibc-dynamic:latest — Wolfi, glibc + ca-certificates + tzdata, nonroot (65532)
ARG RUNTIME_IMAGE=cgr.dev/chainguard/glibc-dynamic@sha256:cb7aa4681bef604e99ad3fb6fb365330a3ca24fcee56df0b60b27ac4983409eb
# cgr.dev/chainguard/wolfi-base:latest — only used to install the scanners
ARG WOLFI_IMAGE=cgr.dev/chainguard/wolfi-base@sha256:05d24163df148be377275af8374c16523a1dc7e19bf4f1c689784791553c5e45

# ---- vulnerability scanners ---------------------------------------------------
# Grype from Wolfi's packages; Trivy from the upstream release, because
# Wolfi's package lags far behind and carries known-vulnerable dependencies
# that fail the image scan. Both are copied into the runtime image on their
# own (Grype is static, Trivy needs only glibc). Their databases are
# downloaded at run time into the data volume (about 6 GB).
# Bump TRIVY_VERSION and both checksums together (from the release's
# trivy_<version>_checksums.txt).
FROM ${WOLFI_IMAGE} AS scanners
ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
RUN apk add --no-cache grype curl \
    && case "${TARGETARCH:-amd64}" in \
         amd64) arch=64bit; sum="${TRIVY_SHA256_AMD64}" ;; \
         arm64) arch=ARM64; sum="${TRIVY_SHA256_ARM64}" ;; \
         *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && tarball="trivy_${TRIVY_VERSION}_Linux-${arch}.tar.gz" \
    && curl -fsSL -o "/tmp/${tarball}" "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${tarball}" \
    && echo "${sum}  /tmp/${tarball}" | sha256sum -c - \
    && tar -xzf "/tmp/${tarball}" -C /usr/bin trivy \
    && rm "/tmp/${tarball}" \
    && trivy --version && grype version

# ---- web UI -----------------------------------------------------------------
FROM ${NODE_IMAGE} AS ui
WORKDIR /ui
COPY --chown=node:node frontend/package.json frontend/package-lock.json ./
# Reproducible install from the lockfile; lifecycle scripts never run.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY --chown=node:node frontend/ ./
# Empty VITE_API_BASE_URL makes the UI call the server that serves it.
ARG VITE_API_BASE_URL=""
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
RUN npm run build

# ---- server -----------------------------------------------------------------
FROM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 \
    GOFLAGS=-mod=readonly \
    GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
ARG VERSION=dev
RUN go build -trimpath -buildvcs=false \
      -ldflags="-s -w -extldflags '-static' -X ladon/pkg/version.Version=${VERSION}" \
      -o /out/ladon ./cmd/ladon \
    && /out/ladon version
# The data directory must already exist, owned by nonroot, so a fresh
# volume (docker) inherits the right ownership.
RUN mkdir -p /out/data && chown 65532:65532 /out/data

# ---- runtime ----------------------------------------------------------------
FROM ${RUNTIME_IMAGE}
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build /out/ladon /app/ladon
COPY --from=ui /ui/dist /app/static
COPY --from=scanners /usr/bin/trivy /usr/bin/grype /usr/local/bin/
USER 65532:65532
WORKDIR /app
ENV HF_STORAGE_DIR=/data \
    HF_STATIC_DIR=/app/static \
    HF_HOST=0.0.0.0 \
    HF_PORT=8080 \
    HF_TRIVY_PATH=/usr/local/bin/trivy \
    HF_GRYPE_PATH=/usr/local/bin/grype
EXPOSE 8080
VOLUME ["/data"]
# The scanners must run in this image as it is (fails the build if not).
RUN ["/usr/local/bin/trivy", "--version"]
RUN ["/usr/local/bin/grype", "version"]
# No shell or HTTP client in the image: the binary probes itself.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/app/ladon", "healthcheck"]
ENTRYPOINT ["/app/ladon"]
