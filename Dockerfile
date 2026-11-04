# syntax=docker/dockerfile:1
# Ar-Net Control Panel — obraz serwera (multi-stage: Go build -> distroless/static, nonroot).
#
# BUILD_MODE=source   (domyślnie) kompilacja ze źródeł src/ (vendored, bez pobierania modułów)
# BUILD_MODE=prebuilt użycie zweryfikowanej (sha256) binarki bin/arnet-server z paczki ZIP
ARG BUILD_MODE=source
ARG GO_IMAGE=golang:1.26
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

FROM ${GO_IMAGE} AS build-source
WORKDIR /src
COPY src/server/ ./
ARG VERSION=dev
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=vendor GOTOOLCHAIN=local
RUN go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.commit=docker-source" -o /out/arnet-server ./cmd/arnet-server \
 && /out/arnet-server version

FROM scratch AS build-prebuilt
COPY bin/arnet-server /out/arnet-server

FROM build-${BUILD_MODE} AS artifact

FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="arnet-server" \
      org.opencontainers.image.vendor=" / Ar-Net" \
      org.opencontainers.image.description="Ar-Net Control Panel backend (F2: agent API + mTLS)"
COPY --from=artifact /out/arnet-server /arnet-server
USER 65532:65532
EXPOSE 8080 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["/arnet-server", "healthcheck"]
ENTRYPOINT ["/arnet-server"]
CMD ["serve"]
