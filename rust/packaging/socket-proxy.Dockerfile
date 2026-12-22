# SPDX-License-Identifier: AGPL-3.0-only

# Use a disposable build context containing only the Linux AMD64 executable.
FROM debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b AS proxy
RUN test "$(dpkg --print-architecture)" = amd64
COPY --chmod=0555 socket-proxy /opt/ponsonby/socket-proxy
ENTRYPOINT ["/opt/ponsonby/socket-proxy"]

FROM proxy AS mcp
USER 62074:62071
CMD ["/run/ponsonby-ingress/mcp.sock"]

FROM proxy AS sign-in
USER 62072:62072
CMD ["/run/ponsonby-sign-in/oauth.sock"]

# These optional targets add local health probes to the staged assembly.
FROM mcp AS mcp-checked
COPY --chmod=0555 probe-http /opt/ponsonby/probe-http
HEALTHCHECK --interval=5s --timeout=3s --retries=5 CMD ["/opt/ponsonby/probe-http", "mcp", "--proxy"]

FROM sign-in AS sign-in-checked
COPY --chmod=0555 probe-http /opt/ponsonby/probe-http
HEALTHCHECK --interval=5s --timeout=3s --retries=5 CMD ["/opt/ponsonby/probe-http", "sign-in", "--proxy"]

# Keep the standalone default target usable with only the proxy executable.
FROM sign-in
