#!/usr/bin/env bash
# Install Zazil's source engines as local binaries, for CI runners (Linux, x86_64 or arm64).
#
#   bash install-engines.sh [DIR]          # default DIR: $HOME/.zazil/engines
#   ZAZIL_ENGINES=opengrep,gitleaks bash install-engines.sh
#
# Puts opengrep, gitleaks, osv-scanner and mobsfscan in DIR/bin and prints that folder
# (add it to PATH). Downloads only official release binaries from GitHub and mobsfscan
# from PyPI (in its own virtualenv: its semgrep dependency conflicts with Zazil's).
# Versions: OPENGREP_VERSION (pinned, matches zazil/opengrep), GITLEAKS_VERSION and
# OSV_SCANNER_VERSION (default: latest release), MOBSFSCAN_VERSION (default: latest).
set -euo pipefail

DIR="${1:-${HOME}/.zazil/engines}"
ENGINES="${ZAZIL_ENGINES:-opengrep,gitleaks,osv-scanner,mobsfscan}"
OPENGREP_VERSION="${OPENGREP_VERSION:-v2.1.0}"
BIN="${DIR}/bin"
mkdir -p "${BIN}"

case "$(uname -m)" in
  x86_64|amd64) OG_ARCH=x86; GL_ARCH=x64; OSV_ARCH=amd64 ;;
  aarch64|arm64) OG_ARCH=aarch64; GL_ARCH=arm64; OSV_ARCH=arm64 ;;
  *) echo "install-engines: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

has() { [[ ",${ENGINES}," == *",$1,"* ]]; }
fetch() { curl -fsSL --retry 3 --retry-delay 2 -o "$2" "$1"; }
latest_tag() {  # GitHub redirects /releases/latest to /releases/tag/<tag>
  curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" | sed 's#.*/tag/##'
}

if has opengrep; then
  fetch "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/opengrep_linux_${OG_ARCH}" "${BIN}/opengrep"
  chmod +x "${BIN}/opengrep"
  echo "install-engines: opengrep $("${BIN}/opengrep" --version 2>/dev/null | tail -n1)" >&2
fi

if has gitleaks; then
  tag="${GITLEAKS_VERSION:-$(latest_tag gitleaks/gitleaks)}"
  tmp="$(mktemp -d)"
  fetch "https://github.com/gitleaks/gitleaks/releases/download/${tag}/gitleaks_${tag#v}_linux_${GL_ARCH}.tar.gz" "${tmp}/gitleaks.tgz"
  tar -xzf "${tmp}/gitleaks.tgz" -C "${tmp}" gitleaks
  mv "${tmp}/gitleaks" "${BIN}/gitleaks"
  rm -rf "${tmp}"
  echo "install-engines: gitleaks ${tag}" >&2
fi

if has osv-scanner; then
  tag="${OSV_SCANNER_VERSION:-$(latest_tag google/osv-scanner)}"
  fetch "https://github.com/google/osv-scanner/releases/download/${tag}/osv-scanner_linux_${OSV_ARCH}" "${BIN}/osv-scanner"
  chmod +x "${BIN}/osv-scanner"
  echo "install-engines: osv-scanner ${tag}" >&2
fi

if has mobsfscan; then
  python3 -m venv "${DIR}/mobsfscan-venv"
  "${DIR}/mobsfscan-venv/bin/pip" install --quiet --disable-pip-version-check "mobsfscan${MOBSFSCAN_VERSION:+==${MOBSFSCAN_VERSION}}"
  ln -sf "${DIR}/mobsfscan-venv/bin/mobsfscan" "${BIN}/mobsfscan"
  echo "install-engines: mobsfscan $("${BIN}/mobsfscan" --version 2>&1 | tail -n1)" >&2
fi

echo "${BIN}"
