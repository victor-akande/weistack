# syntax=docker/dockerfile:1

# Base images are pinned by digest, so a build uses exactly the images
# reviewed; Dependabot proposes new digests.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath \
      -ldflags "-s -w \
        -X github.com/victor-akande/weistack/internal/version.Version=$VERSION \
        -X github.com/victor-akande/weistack/internal/version.Commit=$COMMIT \
        -X github.com/victor-akande/weistack/internal/version.Date=$DATE" \
      -o /out/weistack ./cmd/weistack \
    # The runtime user (65532) must own the data directory.
    && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="WeiStack" \
      org.opencontainers.image.description="Local emulator of core Huawei Cloud services" \
      org.opencontainers.image.source="https://github.com/victor-akande/weistack" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/weistack /weistack
COPY --from=build /src/LICENSE /src/THIRD_PARTY_NOTICES /licenses/
COPY --from=build --chown=65532:65532 /out/data /data

# Inside a container the emulator must listen on all interfaces to be
# reachable through a published port; outside it defaults to loopback,
# and refuses other addresses unless WEISTACK_IN_CONTAINER says it runs
# in one. Publish the port on loopback (-p 127.0.0.1:8780:8780) unless
# other machines need it.
ENV WEISTACK_HOST=0.0.0.0 \
    WEISTACK_IN_CONTAINER=1 \
    WEISTACK_TLS_DIR=/data/tls \
    WEISTACK_DATA_DIR=/data

EXPOSE 8780
VOLUME ["/data"]
USER 65532:65532

HEALTHCHECK --interval=30s --timeout=3s --start-period=2s --retries=3 \
    CMD ["/weistack", "healthcheck"]

ENTRYPOINT ["/weistack"]
