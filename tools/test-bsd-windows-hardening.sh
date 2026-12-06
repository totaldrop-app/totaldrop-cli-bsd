#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Regression tests for FreeBSD rc.d service hardening and Windows CLI build
# script SemVer/PowerShell injection defenses.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

pass() {
  echo "PASS: $1"
}

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

# 1. Test both FreeBSD rc.d scripts (x86_64 and arm64)
MOCK_RC_SUBR="$TMP_DIR/rc.subr"
cat >"$MOCK_RC_SUBR" <<'EOF'
err() {
  rc=$1
  shift
  echo "rc.subr err: $*" >&2
  exit "$rc"
}
load_rc_config() { :; }
install() {
  printf '%s\n' "install $*" >>"$MOCK_INSTALL_LOG"
}
run_rc_command() {
  case "${1:-}" in
    inspect)
      printf 'user=%s\ngroup=%s\nflags=%s\npidfile=%s\npiddir=%s\n' \
        "$totaldrop_user" "$totaldrop_group" "$totaldrop_flags" "$pidfile" "$piddir"
      ;;
    start)
      command="$MOCK_DAEMON"
      procname="$MOCK_TOTALDROP"
      "$start_precmd"
      "$start_cmd"
      ;;
  esac
}
EOF

MOCK_TOTALDROP="$TMP_DIR/mock-totaldrop"
cat >"$MOCK_TOTALDROP" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >"$MOCK_ARGV_LOG"
cat >"$MOCK_STDIN_LOG"
EOF
chmod +x "$MOCK_TOTALDROP"

MOCK_DAEMON="$TMP_DIR/mock-daemon"
cat >"$MOCK_DAEMON" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >"$MOCK_DAEMON_LOG"
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--" ]; then
    shift
    break
  fi
  shift
done
exec "$@"
EOF
chmod +x "$MOCK_DAEMON"

code_600="$TMP_DIR/code600"
printf '7-harbor-rocket\n' >"$code_600"
chmod 0600 "$code_600"

code_400="$TMP_DIR/code400"
printf '7-harbor-rocket\n' >"$code_400"
chmod 0400 "$code_400"

code_644="$TMP_DIR/code644"
printf '7-harbor-rocket\n' >"$code_644"
chmod 0644 "$code_644"

code_640="$TMP_DIR/code640"
printf '7-harbor-rocket\n' >"$code_640"
chmod 0640 "$code_640"

code_empty="$TMP_DIR/code_empty"
: >"$code_empty"
chmod 0600 "$code_empty"

code_link="$TMP_DIR/code_link"
ln -sf "$code_600" "$code_link"

for rc_rel in target-freebsd-x86_64/rc.d/totaldrop target-freebsd-arm64/rc.d/totaldrop; do
  rc_path="$REPO_ROOT/$rc_rel"
  sh -n "$rc_path"
  if command -v dash >/dev/null 2>&1; then
    dash -n "$rc_path"
  fi

  patched="$TMP_DIR/patched-$(echo "$rc_rel" | tr '/' '_')"
  sed "s|\\. /etc/rc\\.subr|. \"$MOCK_RC_SUBR\"|" "$rc_path" >"$patched"
  chmod +x "$patched"

  # Check secure defaults
  defaults="$(sh "$patched" inspect)"
  printf '%s\n' "$defaults" | grep -qx 'user=_totaldrop' || fail "$rc_rel default user must be _totaldrop"
  printf '%s\n' "$defaults" | grep -qx 'group=_totaldrop' || fail "$rc_rel default group must be _totaldrop"
  printf '%s\n' "$defaults" | grep -qx 'flags=' || fail "$rc_rel default flags must be empty (no --yes)"
  printf '%s\n' "$defaults" | grep -qx 'pidfile=/var/run/totaldrop/totaldrop.pid' || fail "$rc_rel pidfile must live under /var/run/totaldrop"

  export MOCK_INSTALL_LOG="$TMP_DIR/install.log"
  export MOCK_DAEMON_LOG="$TMP_DIR/daemon.log"
  export MOCK_ARGV_LOG="$TMP_DIR/argv.log"
  export MOCK_STDIN_LOG="$TMP_DIR/stdin.log"
  export MOCK_DAEMON MOCK_TOTALDROP

  # Negative cases must all fail closed
  if totaldrop_code="7-harbor-rocket" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted totaldrop_code in rc.conf"
  fi
  if totaldrop_user="nobody" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted totaldrop_user=nobody"
  fi
  if totaldrop_group="nogroup" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted totaldrop_group=nogroup"
  fi
  if totaldrop_code_file="" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted empty totaldrop_code_file"
  fi
  if totaldrop_code_file="$code_link" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted symlink totaldrop_code_file"
  fi
  if totaldrop_code_file="$code_644" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted mode 0644 totaldrop_code_file"
  fi
  if totaldrop_code_file="$code_640" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted mode 0640 totaldrop_code_file"
  fi
  if totaldrop_code_file="$code_empty" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted empty totaldrop_code_file"
  fi

  # Positive cases: 0600 and 0400 files succeed without exposing code on argv
  for valid_code in "$code_600" "$code_400"; do
    : >"$MOCK_INSTALL_LOG"
    : >"$MOCK_DAEMON_LOG"
    : >"$MOCK_ARGV_LOG"
    : >"$MOCK_STDIN_LOG"
    totaldrop_code_file="$valid_code" sh "$patched" start

    grep -q -- '-d -o _totaldrop -g _totaldrop -m 0750 /var/run/totaldrop' "$MOCK_INSTALL_LOG" \
      || fail "$rc_rel did not create /var/run/totaldrop with _totaldrop:_totaldrop 0750"
    grep -q -- '-d -o _totaldrop -g _totaldrop -m 0750 /var/db/totaldrop' "$MOCK_INSTALL_LOG" \
      || fail "$rc_rel did not create /var/db/totaldrop with _totaldrop:_totaldrop 0750"
    if grep -q '7-harbor-rocket' "$MOCK_DAEMON_LOG" || grep -q '7-harbor-rocket' "$MOCK_ARGV_LOG"; then
      fail "$rc_rel leaked PAKE code in argv"
    fi
    if grep -q -- '--yes' "$MOCK_ARGV_LOG"; then
      fail "$rc_rel passed --yes by default"
    fi
    grep -qx 'receive --out /var/db/totaldrop -- -' "$MOCK_ARGV_LOG" \
      || fail "$rc_rel unexpected CLI argv: $(cat "$MOCK_ARGV_LOG")"
    grep -qx '7-harbor-rocket' "$MOCK_STDIN_LOG" \
      || fail "$rc_rel did not pipe code over stdin"
  done

  pass "$rc_rel hardened"
done

# 2. Test both Windows CLI build scripts (x86_64 and arm64)
for win_rel in target-windows-x86_64/build.sh target-windows-arm64/build.sh; do
  win_path="$REPO_ROOT/$win_rel"
  bash -n "$win_path"

  grep -Fq "ARCHIVE_STEM=\"\${ARCHIVE_STEM}\" powershell.exe -NoProfile -Command 'Compress-Archive -LiteralPath \$env:ARCHIVE_STEM -DestinationPath (\$env:ARCHIVE_STEM + \".zip\") -Force'" "$win_path" \
    || fail "$win_rel must pass ARCHIVE_STEM via \$env:ARCHIVE_STEM inside single-quoted -Command using -LiteralPath"
  if grep -Eq 'powershell\.exe.*-Command "' "$win_path"; then
    fail "$win_rel still uses double-quoted PowerShell -Command"
  fi

  for bad_ver in "0.2.0'; calc.exe; '" '0.2.0$(id)' '../evil' '0.2.0/evil' 'not-a-semver'; do
    if TOTALDROP_VERSION="$bad_ver" bash "$win_path" >/dev/null 2>&1; then
      fail "$win_rel accepted malicious TOTALDROP_VERSION=$bad_ver"
    fi
  done

  pass "$win_rel hardened"
done

echo "All FreeBSD rc.d and Windows build script hardening tests passed."
