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
      printf 'user=%s\ngroup=%s\naccept=%s\nflags=%s\npidfile=%s\npiddir=%s\n' \
        "$totaldrop_user" "$totaldrop_group" "$totaldrop_accept_offers" "$totaldrop_flags" "$pidfile" "$piddir"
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

# Simulate totaldrop receive: read line 1 (transfer code) from stdin, then
# either auto-accept when --yes/-y is passed or prompt on stdin (declining on EOF).
MOCK_TOTALDROP="$TMP_DIR/mock-totaldrop"
cat >"$MOCK_TOTALDROP" <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$*" >"$MOCK_ARGV_LOG"
has_yes=0
for arg in "$@"; do
  case "$arg" in
    --yes|-y) has_yes=1 ;;
  esac
done
IFS= read -r code || exit 2
printf '%s\n' "$code" >"$MOCK_STDIN_LOG"
if [ "$has_yes" -eq 0 ]; then
  if ! IFS= read -r answer; then
    echo "offer declined (EOF on stdin)" >&2
    exit 3
  fi
  case "$answer" in
    [Yy]|[Yy][Ee][Ss]) ;;
    *)
      echo "offer declined ($answer)" >&2
      exit 3
      ;;
  esac
fi
printf 'accepted\n' >"$MOCK_OFFER_LOG"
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

TEST_OWNER="$(id -un)"
TEST_GROUP="$(id -gn)"
if [ "$TEST_OWNER" = "_totaldrop" ]; then
  fail "test runner user unexpectedly equals _totaldrop"
fi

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
  printf '%s\n' "$defaults" | grep -qx 'accept=NO' || fail "$rc_rel default totaldrop_accept_offers must be NO"
  printf '%s\n' "$defaults" | grep -qx 'flags=' || fail "$rc_rel default flags must be empty"
  printf '%s\n' "$defaults" | grep -qx 'pidfile=/var/run/totaldrop/totaldrop.pid' || fail "$rc_rel pidfile must live under /var/run/totaldrop"

  export MOCK_INSTALL_LOG="$TMP_DIR/install.log"
  export MOCK_DAEMON_LOG="$TMP_DIR/daemon.log"
  export MOCK_ARGV_LOG="$TMP_DIR/argv.log"
  export MOCK_STDIN_LOG="$TMP_DIR/stdin.log"
  export MOCK_OFFER_LOG="$TMP_DIR/offer.log"
  export MOCK_DAEMON MOCK_TOTALDROP

  # Negative cases must all fail closed
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code="7-harbor-rocket" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted totaldrop_code in rc.conf"
  fi
  if totaldrop_user="nobody" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted totaldrop_user=nobody"
  fi
  if totaldrop_user="$TEST_OWNER" totaldrop_group="nogroup" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted totaldrop_group=nogroup"
  fi
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted empty totaldrop_code_file"
  fi
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_link" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted symlink totaldrop_code_file"
  fi
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_644" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted mode 0644 totaldrop_code_file"
  fi
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_640" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted mode 0640 totaldrop_code_file"
  fi
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_empty" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted empty totaldrop_code_file"
  fi
  # Owner mismatch (e.g. root-owned 0600 file when daemon runs as _totaldrop) must fail closed
  if totaldrop_user="_totaldrop" totaldrop_group="_totaldrop" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted code file not owned by totaldrop_user"
  fi
  # Default non-interactive policy (totaldrop_accept_offers=NO without --yes) must fail closed
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel started without explicit non-interactive accept policy"
  fi
  # Invalid totaldrop_accept_offers value must fail closed
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="maybe" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted invalid totaldrop_accept_offers value"
  fi
  # Verify our mock CLI itself declines when invoked without --yes on a single-line code file
  if "$MOCK_TOTALDROP" receive --out /var/db/totaldrop -- - <"$code_600" 2>/dev/null; then
    fail "mock totaldrop failed to decline offer on stdin EOF without --yes"
  fi

  # Positive cases: matching owner + 0600/0400 + explicit totaldrop_accept_offers=YES
  for valid_code in "$code_600" "$code_400"; do
    : >"$MOCK_INSTALL_LOG"
    : >"$MOCK_DAEMON_LOG"
    : >"$MOCK_ARGV_LOG"
    : >"$MOCK_STDIN_LOG"
    : >"$MOCK_OFFER_LOG"
    totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$valid_code" sh "$patched" start

    grep -q -- "-d -o $TEST_OWNER -g $TEST_GROUP -m 0750 /var/run/totaldrop" "$MOCK_INSTALL_LOG" \
      || fail "$rc_rel did not create /var/run/totaldrop with owner:group 0750"
    grep -q -- "-d -o $TEST_OWNER -g $TEST_GROUP -m 0750 /var/db/totaldrop" "$MOCK_INSTALL_LOG" \
      || fail "$rc_rel did not create /var/db/totaldrop with owner:group 0750"
    if grep -q '7-harbor-rocket' "$MOCK_DAEMON_LOG" || grep -q '7-harbor-rocket' "$MOCK_ARGV_LOG"; then
      fail "$rc_rel leaked PAKE code in argv"
    fi
    grep -qx 'receive --yes --out /var/db/totaldrop -- -' "$MOCK_ARGV_LOG" \
      || fail "$rc_rel unexpected CLI argv: $(cat "$MOCK_ARGV_LOG")"
    grep -qx '7-harbor-rocket' "$MOCK_STDIN_LOG" \
      || fail "$rc_rel did not pipe code over stdin"
    grep -qx 'accepted' "$MOCK_OFFER_LOG" \
      || fail "$rc_rel offer was not accepted by mock CLI"
  done

  # Explicit --yes in totaldrop_flags also works without duplicating --yes when combined with YES
  : >"$MOCK_ARGV_LOG"
  : >"$MOCK_OFFER_LOG"
  totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_flags="--yes" totaldrop_code_file="$code_600" sh "$patched" start
  grep -qx 'receive --yes --out /var/db/totaldrop -- -' "$MOCK_ARGV_LOG" \
    || fail "$rc_rel duplicated --yes flag: $(cat "$MOCK_ARGV_LOG")"
  grep -qx 'accepted' "$MOCK_OFFER_LOG" \
    || fail "$rc_rel offer was not accepted with totaldrop_flags=--yes"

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
