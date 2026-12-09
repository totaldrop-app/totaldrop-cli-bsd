#!/bin/sh
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Isolated sub-platform artifact & provenance verifier for `cli-freebsd-pkg-riscv64` (ADR 0020).

set -eu

UNIT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$UNIT_DIR/../../.." && pwd)
RECIPE="$UNIT_DIR/RECIPE.toml"
WORKFLOW="$REPO_ROOT/.github/workflows/pkg-freebsd-pkg-riscv64.yml"

if [ "${1:-}" = "--check-recipe" ]; then
  [ -f "$RECIPE" ] || { echo "missing $RECIPE" >&2; exit 1; }
  [ -f "$WORKFLOW" ] || { echo "missing workflow $WORKFLOW" >&2; exit 1; }
  sh -n "$UNIT_DIR/build.sh"
  sh -n "$UNIT_DIR/verify.sh"
  grep -q 'cli-freebsd-pkg-riscv64-v\*' "$WORKFLOW"
  echo "verify check ok: cli-freebsd-pkg-riscv64"
  exit 0
fi

ART_DIR="${1:?usage: verify.sh [--check-recipe | <artifact-dir>]}"
[ -f "$ART_DIR/totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg" ] || { echo "missing artifact $ART_DIR/totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg" >&2; exit 1; }
[ -s "$ART_DIR/totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg" ] || { echo "empty artifact $ART_DIR/totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg" >&2; exit 1; }
[ -f "$ART_DIR/SHA256SUMS" ] || { echo "missing $ART_DIR/SHA256SUMS" >&2; exit 1; }
(cd "$ART_DIR" && sha256sum -c SHA256SUMS)

members=$(tar -tzf "$ART_DIR/totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg")
printf '%s\n' "$members" | while IFS= read -r entry; do
  case "$entry" in
    /*|..|../*|*/..|*/../*)
      echo "unsafe path in totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg: $entry" >&2
      exit 1
      ;;
  esac
done
listing=$(tar -tvzf "$ART_DIR/totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg")
printf '%s\n' "$listing" | while IFS= read -r line; do
  case "$line" in
    l*|h*)
      echo "unsafe link entry in totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg: $line" >&2
      exit 1
      ;;
  esac
done
echo "artifact verified: $ART_DIR/totaldrop-freebsd-0.3.0-beta.6-riscv64.pkg"
