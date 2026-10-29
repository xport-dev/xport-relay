# xPort Relay — production image (distroless, non-root).
# GoReleaser copies the compiled static binary (CGO_ENABLED=0) into the
# build context as xport-relay. Configuration comes from environment variables (XPORT_RELAY_*) or a
# YAML file mounted at /etc/xport/relay.yaml.
FROM gcr.io/distroless/static-debian12:nonroot
COPY xport-relay /usr/local/bin/xport-relay
ENTRYPOINT ["/usr/local/bin/xport-relay"]
