# SPDX-License-Identifier: AGPL-3.0-only

FROM rust:1.100.1-slim-bookworm@sha256:7f55bdacb9854ccd96333fc949abd7a6d8b8eff9e0e50463b4980dd2b30eba57 AS build
WORKDIR /build
COPY rust/Cargo.toml rust/Cargo.lock rust/rust-toolchain.toml rust/
COPY rust/mcp/Cargo.toml rust/mcp/Cargo.toml
COPY rust/mcp/src/ rust/mcp/src/
# Use the image's toolchain so rustup does not fetch workspace development components.
RUN version=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust/rust-toolchain.toml) \
    && test "$(dpkg --print-architecture)" = amd64 \
    && test -n "$version" \
    && test "$(rustc --version | cut -d' ' -f2)" = "$version" \
    && test -s /etc/ssl/certs/ca-certificates.crt \
    && openssl crl2pkcs7 -nocrl -certfile /etc/ssl/certs/ca-certificates.crt -out /dev/null \
    && cargo fetch --locked --manifest-path rust/Cargo.toml
RUN --network=none cargo build --frozen --release --manifest-path rust/Cargo.toml \
    -p ponsonby-mcp --bin ponsonby-stage --bin probe-http --bin socket-proxy

FROM debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b AS runtime
RUN --network=none test "$(dpkg --print-architecture)" = amd64
USER 62070:62070
STOPSIGNAL SIGTERM
ENTRYPOINT ["/opt/ponsonby/ponsonby-stage"]

FROM runtime AS installed
# COPY may apply the file mode to missing parents. Make them traversable first.
USER 0:0
RUN --network=none install -d -m 0755 /etc/ssl /etc/ssl/certs /usr/share/licenses/ponsonby
COPY --chmod=0444 LICENSE LICENSES/MIT.txt /usr/share/licenses/ponsonby/
USER 62070:62070
COPY --from=build --chmod=0555 /build/rust/target/release/ponsonby-stage \
    /build/rust/target/release/probe-http /build/rust/target/release/socket-proxy /opt/ponsonby/
COPY --from=build --chmod=0444 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN --network=none test -r /etc/ssl/certs/ca-certificates.crt
WORKDIR /opt/ponsonby
CMD ["serve-installed", "/var/lib/ponsonby", "/etc/ssl/certs/ca-certificates.crt", "/run/ponsonby-ingress/mcp.sock", "/run/ponsonby-sign-in/oauth.sock", "/run/ponsonby-mail-link"]
