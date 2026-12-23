# The pie binary needs the glibc loader, which distroless/base-debian13 has.
FROM golang:1.27-trixie AS build
WORKDIR /src
COPY . .
ARG BUILD_VERSION
RUN CGO_ENABLED=0 go build -trimpath -buildmode=pie -ldflags "-s -w -X main.version=${BUILD_VERSION:-dev}" \
    -o /out/kanebitsu-webhook ./webhook/cmd/kanebitsu-webhook

FROM gcr.io/distroless/base-debian13
COPY --from=build /out/kanebitsu-webhook /usr/local/bin/kanebitsu-webhook
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/kanebitsu-webhook"]

ARG BUILD_VERSION
ARG BUILD_DATE
ARG BUILD_REF
LABEL Description="Tang server with TPM attestation and signed approvals for kanebitsu etcd encryption" \
  org.label-schema.schema-version="1.0" \
  org.label-schema.build-date="${BUILD_DATE}" \
  org.label-schema.name="kanebitsu-webhook" \
  org.label-schema.description="Tang server with TPM attestation and signed approvals for kanebitsu etcd encryption" \
  org.label-schema.url="https://github.com/patrickdk77/kanebitsu" \
  org.label-schema.usage="https://github.com/patrickdk77/kanebitsu/tree/main/README.md" \
  org.label-schema.vcs-url="https://github.com/patrickdk77/kanebitsu" \
  org.label-schema.vcs-ref="${BUILD_REF}" \
  org.label-schema.version="${BUILD_VERSION}" \
  org.opencontainers.image.url="https://github.com/patrickdk77/kanebitsu" \
  org.opencontainers.image.documentation="https://github.com/patrickdk77/kanebitsu/tree/main/README.md" \
  org.opencontainers.image.source="https://github.com/patrickdk77/kanebitsu" \
  org.opencontainers.image.revision="${BUILD_REF}" \
  org.opencontainers.image.created="${BUILD_DATE}" \
  org.opencontainers.image.title="kanebitsu-webhook" \
  org.opencontainers.image.description="Tang server with TPM attestation and signed approvals for kanebitsu etcd encryption" \
  org.opencontainers.image.version="${BUILD_VERSION}" \
  org.opencontainers.image.licenses="MIT" \
  org.opencontainers.image.ref.name="kanebitsu-webhook" \
  version="${BUILD_VERSION}"
