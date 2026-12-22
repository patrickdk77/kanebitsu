# The pie binary needs the glibc loader, which distroless/base-debian13 has.
FROM golang:1.27-trixie AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildmode=pie -ldflags "-s -w" \
    -o /out/kanebitsu-webhook ./webhook/cmd/kanebitsu-webhook

FROM gcr.io/distroless/base-debian13
COPY --from=build /out/kanebitsu-webhook /usr/local/bin/kanebitsu-webhook
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/kanebitsu-webhook"]
