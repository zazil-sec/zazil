# Opengrep for Zazil Mobile Sec.
#
# Opengrep publishes release binaries but no official Docker image, so Zazil builds
# this one the first time it needs Opengrep and Docker is the way to run it
# (`ZAZIL_TOOLS=docker`, or no opengrep binary on PATH). It only downloads the
# official binary from github.com/opengrep/opengrep/releases.
#
#   docker build -t zazil/opengrep:2.1.0 src/zazil/docker/opengrep
#   docker build --build-arg OPENGREP_VERSION=v2.1.0 -t zazil/opengrep:2.1.0 src/zazil/docker/opengrep
FROM debian:bookworm-slim

ARG OPENGREP_VERSION=v2.1.0

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*; \
    case "$(uname -m)" in \
      x86_64|amd64) dist=opengrep_linux_x86 ;; \
      aarch64|arm64) dist=opengrep_linux_aarch64 ;; \
      *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/opengrep \
      "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/${dist}"; \
    chmod +x /usr/local/bin/opengrep; \
    opengrep --version; \
    useradd --create-home --uid 10001 scanner

USER scanner
WORKDIR /src
ENTRYPOINT ["opengrep"]
