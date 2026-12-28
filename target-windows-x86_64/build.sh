#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Windows 11 x86-64 (`x86_64-pc-windows-msvc`) standalone CLI archive builder (ADR 0015).
# Targets the Windows 11 x86-64 hardware baseline (`+aes,+pclmulqdq,+sse4.2`, matching
# `totaldrop-core/targets/x86_64.toml`; not intended for pre-AES-NI Windows 10 CPUs) and
# links the MSVC C runtime statically (`+crt-static`) so `totaldrop.exe` runs on clean
# Windows 11 machines without requiring `vcruntime140.dll`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET="x86_64-pc-windows-msvc"
SEMVER_PRE_ID='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
SEMVER_RE="^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-${SEMVER_PRE_ID}(\.${SEMVER_PRE_ID})*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$"
if [ -n "${TOTALDROP_VERSION:-}" ] && [[ ! "${TOTALDROP_VERSION}" =~ ${SEMVER_RE} ]]; then
  echo "error: invalid TOTALDROP_VERSION '${TOTALDROP_VERSION}' (expected SemVer 2.0)" >&2
  exit 1
fi
DEFAULT_VERSION="$(awk '
  { gsub(/\r$/, "") }
  /^\[workspace\.package\]/ { in_section = 1; next }
  /^\[/ { in_section = 0 }
  in_section && /^version[[:space:]]*=[[:space:]]*"/ {
    sub(/^[^"]*"/, "")
    sub(/".*$/, "")
    print
    exit
  }
' "${ROOT_DIR}/Cargo.toml")"
if [ -z "${DEFAULT_VERSION}" ]; then
  echo "error: failed to read workspace.package.version from ${ROOT_DIR}/Cargo.toml" >&2
  exit 1
fi
if [[ ! "${DEFAULT_VERSION}" =~ ${SEMVER_RE} ]]; then
  echo "error: invalid Cargo.toml workspace.package.version '${DEFAULT_VERSION}' (expected SemVer 2.0)" >&2
  exit 1
fi
if [ -n "${TOTALDROP_VERSION:-}" ] && [ "${TOTALDROP_VERSION}" != "${DEFAULT_VERSION}" ]; then
  echo "error: TOTALDROP_VERSION '${TOTALDROP_VERSION}' does not match Cargo.toml workspace.package.version '${DEFAULT_VERSION}'" >&2
  exit 1
fi
VERSION="${DEFAULT_VERSION}"
ARCHIVE_STEM="totaldrop-cli-${VERSION}-${TARGET}"
OUT_DIR="${ROOT_DIR}/dist/${TARGET}"

export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static -C control-flow-guard=yes -C link-arg=/GUARD:CF -C link-arg=/DEPENDENTLOADFLAG:0x800 -C link-arg=/CETCOMPAT -C link-arg=/DYNAMICBASE -C link-arg=/HIGHENTROPYVA -C link-arg=/NXCOMPAT"

echo "==> Building static-CRT CLI for ${TARGET}"
rustup target add "${TARGET}"
cargo build \
  --manifest-path "${ROOT_DIR}/Cargo.toml" \
  --package totaldrop-cli \
  --target "${TARGET}" \
  --release \
  --locked

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/${ARCHIVE_STEM}/LICENSES"
cp "${ROOT_DIR}/target/${TARGET}/release/totaldrop.exe" "${OUT_DIR}/${ARCHIVE_STEM}/totaldrop.exe"
cp "${ROOT_DIR}/README.md" "${OUT_DIR}/${ARCHIVE_STEM}/README.md"
cp "${ROOT_DIR}/LICENSES/GPL-3.0-or-later.txt" "${ROOT_DIR}/LICENSES/MIT.txt" "${ROOT_DIR}/LICENSES/Apache-2.0.txt" "${OUT_DIR}/${ARCHIVE_STEM}/LICENSES/"

(
  cd "${OUT_DIR}"
  if command -v zip >/dev/null 2>&1; then
    zip -r "${ARCHIVE_STEM}.zip" -- "${ARCHIVE_STEM}"
  else
    ARCHIVE_STEM="${ARCHIVE_STEM}" powershell.exe -NoProfile -NonInteractive -Command '$ErrorActionPreference = "Stop"; Compress-Archive -LiteralPath $env:ARCHIVE_STEM -DestinationPath ($env:ARCHIVE_STEM + ".zip") -Force -ErrorAction Stop'
  fi
  sha256sum "${ARCHIVE_STEM}.zip" > SHA256SUMS
)
echo "==> Created ${OUT_DIR}/${ARCHIVE_STEM}.zip"
