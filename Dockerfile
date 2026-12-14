# syntax=docker/dockerfile:1

# Override to use a registry mirror, e.g.
#   --build-arg GO_IMAGE=public.ecr.aws/docker/library/golang:1.27-alpine
ARG GO_IMAGE=golang:1.27-alpine

# ---- build ----
# The builder runs on the build host's platform and cross-compiles for the
# target, so multi-arch images need no emulation.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
ARG TARGETOS
ARG TARGETARCH
RUN GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -ldflags="-s -w \
      -X github.com/rtlbd/routelookup/internal/version.Version=${VERSION} \
      -X github.com/rtlbd/routelookup/internal/version.Commit=${COMMIT} \
      -X github.com/rtlbd/routelookup/internal/version.Date=${DATE}" \
    -o /out/routelookup .

# ---- runtime ----
# distroless/static: no shell, CA certificates included, runs as nonroot (65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/routelookup /routelookup
USER nonroot:nonroot
# Inside the container the server must listen on all interfaces; publish the
# port on 127.0.0.1 (see docker-compose.yml) or set ROUTELOOKUP_API_KEY.
ENV ROUTELOOKUP_HOST=0.0.0.0 \
    ROUTELOOKUP_PORT=8080 \
    ROUTELOOKUP_LOG_FORMAT=json
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/routelookup", "healthcheck"]
ENTRYPOINT ["/routelookup"]
CMD ["serve"]
