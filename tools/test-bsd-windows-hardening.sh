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

code_setgid="$TMP_DIR/code_setgid"
printf '7-harbor-rocket\n' >"$code_setgid"
chmod 2600 "$code_setgid"

TEST_OWNER="$(id -un)"
TEST_GROUP="$(id -gn)"
if [ "$TEST_OWNER" = "_totaldrop" ]; then
  fail "test runner user unexpectedly equals _totaldrop"
fi

# Create a decoy directory with a file literally named '%Lp' and a glob decoy
# to prove stat() does not confuse format specifiers with filenames and
# totaldrop_flags does not expand globs.
DECOY_CWD="$TMP_DIR/decoy-cwd"
mkdir -p "$DECOY_CWD"
: >"$DECOY_CWD/%Lp"
: >"$DECOY_CWD/glob_expanded.txt"

SYMLINK_DIR="$TMP_DIR/symlink-target"
mkdir -p "$SYMLINK_DIR"
SYMLINK_PIDDIR="$TMP_DIR/piddir-link"
ln -s "$SYMLINK_DIR" "$SYMLINK_PIDDIR"
REAL_PIDDIR="$TMP_DIR/real-piddir"
mkdir -p "$REAL_PIDDIR"
ln -s "$TMP_DIR/victim" "$REAL_PIDDIR/totaldrop.pid"
SYMLINK_INBOX="$TMP_DIR/inbox-link"
ln -s "$SYMLINK_DIR" "$SYMLINK_INBOX"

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
  for bad_user in "nobody" "root" "0"; do
    if totaldrop_user="$bad_user" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
      fail "$rc_rel accepted totaldrop_user=$bad_user"
    fi
  done
  for bad_group in "nobody" "nogroup" "root" "wheel" "0"; do
    if totaldrop_user="$TEST_OWNER" totaldrop_group="$bad_group" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
      fail "$rc_rel accepted totaldrop_group=$bad_group"
    fi
  done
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
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_setgid" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted mode 2600 (setgid) totaldrop_code_file"
  fi
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_empty" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted empty totaldrop_code_file"
  fi
  # Owner mismatch (e.g. root-owned 0600 file when daemon runs as _totaldrop) must fail closed
  if totaldrop_user="_totaldrop" totaldrop_group="_totaldrop" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted code file not owned by totaldrop_user"
  fi
  # Symlink piddir, pidfile, and totaldrop_inbox must fail closed
  patched_piddir_link="$TMP_DIR/patched-piddir-link-$(echo "$rc_rel" | tr '/' '_')"
  sed "s|piddir=\"/var/run/\${name}\"|piddir=\"$SYMLINK_PIDDIR\"|" "$patched" >"$patched_piddir_link"
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched_piddir_link" start 2>/dev/null; then
    fail "$rc_rel accepted symlink piddir"
  fi
  patched_pidfile_link="$TMP_DIR/patched-pidfile-link-$(echo "$rc_rel" | tr '/' '_')"
  sed "s|piddir=\"/var/run/\${name}\"|piddir=\"$REAL_PIDDIR\"|" "$patched" >"$patched_pidfile_link"
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched_pidfile_link" start 2>/dev/null; then
    fail "$rc_rel accepted symlink pidfile"
  fi
  if totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_inbox="$SYMLINK_INBOX" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted symlink totaldrop_inbox"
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
  # Run inside DECOY_CWD containing '%Lp' to verify GNU stat does not misread '%Lp'.
  for valid_code in "$code_600" "$code_400"; do
    : >"$MOCK_INSTALL_LOG"
    : >"$MOCK_DAEMON_LOG"
    : >"$MOCK_ARGV_LOG"
    : >"$MOCK_STDIN_LOG"
    : >"$MOCK_OFFER_LOG"
    (cd "$DECOY_CWD" && totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$valid_code" sh "$patched" start)

    grep -q -- "-d -o root -g wheel -m 0755 /var/run/totaldrop" "$MOCK_INSTALL_LOG" \
      || fail "$rc_rel must create /var/run/totaldrop owned by root:wheel 0755"
    grep -q -- "-d -o $TEST_OWNER -g $TEST_GROUP -m 0750 /var/db/totaldrop" "$MOCK_INSTALL_LOG" \
      || fail "$rc_rel did not create /var/db/totaldrop with owner:group 0750"
    if grep -q '7-harbor-rocket' "$MOCK_DAEMON_LOG" || grep -q '7-harbor-rocket' "$MOCK_ARGV_LOG"; then
      fail "$rc_rel leaked PAKE code in argv"
    fi
    # daemon(8) must discard output with -f and never forward stderr to syslog
    # (otherwise connecting_line leaks the PAKE transfer code to /var/log/messages).
    grep -Eq '(^|[[:space:]])-f([[:space:]]|$)' "$MOCK_DAEMON_LOG" \
      || fail "$rc_rel must pass -f to daemon(8) to suppress output: $(cat "$MOCK_DAEMON_LOG")"
    if grep -Eq '(^|[[:space:]])(-S|--syslog|-T|--syslog-tag|-l|--syslog-facility|-s|--syslog-priority|-o|--output-file)([[:space:]]|$)' "$MOCK_DAEMON_LOG"; then
      fail "$rc_rel must not pass syslog/log-file options to daemon(8): $(cat "$MOCK_DAEMON_LOG")"
    fi
    grep -qx 'receive --yes --out /var/db/totaldrop -- -' "$MOCK_ARGV_LOG" \
      || fail "$rc_rel unexpected CLI argv: $(cat "$MOCK_ARGV_LOG")"
    grep -qx '7-harbor-rocket' "$MOCK_STDIN_LOG" \
      || fail "$rc_rel did not pipe code over stdin"
    grep -qx 'accepted' "$MOCK_OFFER_LOG" \
      || fail "$rc_rel offer was not accepted by mock CLI"
  done

  # Explicit --yes in totaldrop_flags also works without duplicating --yes when combined with YES,
  # and wildcards in totaldrop_flags must not expand against files in CWD.
  : >"$MOCK_ARGV_LOG"
  : >"$MOCK_OFFER_LOG"
  (cd "$DECOY_CWD" && totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_flags="--yes --stun *" totaldrop_code_file="$code_600" sh "$patched" start)
  grep -qx 'receive --yes --stun \* --out /var/db/totaldrop -- -' "$MOCK_ARGV_LOG" \
    || fail "$rc_rel duplicated --yes or expanded glob in totaldrop_flags: $(cat "$MOCK_ARGV_LOG")"
  grep -qx 'accepted' "$MOCK_OFFER_LOG" \
    || fail "$rc_rel offer was not accepted with totaldrop_flags=--yes"

  # Exercise the FreeBSD uname/stat branch explicitly using a mocked FreeBSD
  # uname and a mocked BSD stat implementing exact FreeBSD usr.bin/stat/stat.c
  # semantics for -f '%OMp%03OLp' and -f '%Su'.
  FREEBSD_BIN="$TMP_DIR/freebsd-bin"
  mkdir -p "$FREEBSD_BIN"
  cat >"$FREEBSD_BIN/uname" <<'EOF'
#!/bin/sh
echo "FreeBSD"
EOF
  chmod +x "$FREEBSD_BIN/uname"
  REAL_GNU_STAT="$(command -v stat)"
  cat >"$FREEBSD_BIN/stat" <<EOF
#!/bin/sh
set -eu
if [ "\${1:-}" != "-f" ]; then
  echo "mock BSD stat: expected -f, got \${1:-}" >&2
  exit 2
fi
fmt=\$2
shift 2
if [ "\${1:-}" = "--" ]; then
  shift
fi
target=\$1
case "\$fmt" in
  '%OMp%03OLp')
    oct=\$("$REAL_GNU_STAT" -c '%a' -- "\$target")
    printf '%04d\n' "\$oct"
    ;;
  '%Su')
    "$REAL_GNU_STAT" -c '%U' -- "\$target"
    ;;
  *)
    echo "mock BSD stat: unexpected format '\$fmt'" >&2
    exit 2
    ;;
esac
EOF
  chmod +x "$FREEBSD_BIN/stat"

  for valid_code in "$code_600" "$code_400"; do
    : >"$MOCK_ARGV_LOG"
    : >"$MOCK_OFFER_LOG"
    PATH="$FREEBSD_BIN:$PATH" totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$valid_code" sh "$patched" start \
      || fail "$rc_rel failed on mocked FreeBSD stat/uname branch for $valid_code"
    grep -qx 'accepted' "$MOCK_OFFER_LOG" \
      || fail "$rc_rel did not accept offer on mocked FreeBSD branch"
  done
  for bad_code in "$code_644" "$code_640" "$code_setgid"; do
    if PATH="$FREEBSD_BIN:$PATH" totaldrop_user="$TEST_OWNER" totaldrop_group="$TEST_GROUP" totaldrop_accept_offers="YES" totaldrop_code_file="$bad_code" sh "$patched" start 2>/dev/null; then
      fail "$rc_rel accepted insecure mode on mocked FreeBSD branch: $bad_code"
    fi
  done
  if PATH="$FREEBSD_BIN:$PATH" totaldrop_user="_totaldrop" totaldrop_group="_totaldrop" totaldrop_accept_offers="YES" totaldrop_code_file="$code_600" sh "$patched" start 2>/dev/null; then
    fail "$rc_rel accepted owner mismatch on mocked FreeBSD branch"
  fi

  pass "$rc_rel hardened"
done

# 2. Test both Windows CLI build scripts (x86_64 and arm64)
WIN_MOCK_BIN="$TMP_DIR/win-mock-bin"
mkdir -p "$WIN_MOCK_BIN"
cat >"$WIN_MOCK_BIN/rustup" <<'EOF'
#!/bin/sh
exit 0
EOF
cat >"$WIN_MOCK_BIN/cargo" <<'EOF'
#!/bin/sh
set -eu
manifest=""
target=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --manifest-path) manifest=$2; shift 2 ;;
    --target) target=$2; shift 2 ;;
    *) shift ;;
  esac
done
root="$(dirname "$manifest")"
mkdir -p "$root/target/$target/release"
printf 'mock-exe\n' >"$root/target/$target/release/totaldrop.exe"
EOF
chmod +x "$WIN_MOCK_BIN/rustup" "$WIN_MOCK_BIN/cargo"

for win_rel in target-windows-x86_64/build.sh target-windows-arm64/build.sh; do
  win_path="$REPO_ROOT/$win_rel"
  bash -n "$win_path"

  grep -Fq "ARCHIVE_STEM=\"\${ARCHIVE_STEM}\" powershell.exe -NoProfile -NonInteractive -Command '\$ErrorActionPreference = \"Stop\"; Compress-Archive -LiteralPath \$env:ARCHIVE_STEM -DestinationPath (\$env:ARCHIVE_STEM + \".zip\") -Force -ErrorAction Stop'" "$win_path" \
    || fail "$win_rel must invoke PowerShell with -NonInteractive, \$ErrorActionPreference = \"Stop\", -LiteralPath \$env:ARCHIVE_STEM, and -ErrorAction Stop"
  if grep -Eq 'powershell\.exe.*-Command "' "$win_path"; then
    fail "$win_rel still uses double-quoted PowerShell -Command"
  fi
  if grep -Fq 'RUSTUP_TOOLCHAIN:-stable' "$win_path"; then
    fail "$win_rel must not override rust-toolchain.toml with RUSTUP_TOOLCHAIN=stable"
  fi
  grep -Fq 'zip -r "${ARCHIVE_STEM}.zip" -- "${ARCHIVE_STEM}"' "$win_path" \
    || fail "$win_rel must place -- after the zip archive name for Info-ZIP 3.0 compatibility"

  for bad_ver in "0.2.0'; calc.exe; '" '0.2.0$(id)' '../evil' '0.2.0/evil' 'not-a-semver' '01.02.03' '1.2.3-01' '1.2.3-alpha.01' '1.2.3-00'; do
    if TOTALDROP_VERSION="$bad_ver" bash "$win_path" >/dev/null 2>&1; then
      fail "$win_rel accepted malicious or non-SemVer TOTALDROP_VERSION=$bad_ver"
    fi
  done

  # Exercise valid SemVer 2.0 versions (including -0, -alpha.1, -0a, and +01)
  # in an isolated staging repo so real Info-ZIP packaging and SHA256SUMS run end-to-end.
  win_stage="$TMP_DIR/stage-$(echo "$win_rel" | tr '/' '_')"
  win_dir="$(dirname "$win_rel")"
  mkdir -p "$win_stage/$win_dir" "$win_stage/LICENSES"
  cp "$win_path" "$win_stage/$win_rel"
  printf '# mock readme\n' >"$win_stage/README.md"
  printf 'GPL-3.0-or-later\n' >"$win_stage/LICENSES/GPL-3.0-or-later.txt"
  printf 'MIT\n' >"$win_stage/LICENSES/MIT.txt"
  printf 'Apache-2.0\n' >"$win_stage/LICENSES/Apache-2.0.txt"
  printf 'AGPL-3.0-or-later\n' >"$win_stage/LICENSES/AGPL-3.0-or-later.txt"
  : >"$win_stage/Cargo.toml"

  for good_ver in '1.2.3-0' '1.2.3-alpha.1' '1.2.3-0a' '1.2.3+01'; do
    printf '[workspace.package]\nversion = "%s"\n' "$good_ver" >"$win_stage/Cargo.toml"
    PATH="$WIN_MOCK_BIN:$PATH" TOTALDROP_VERSION="$good_ver" bash "$win_stage/$win_rel" >/dev/null \
      || fail "$win_rel rejected valid SemVer 2.0 or failed zip packaging for TOTALDROP_VERSION=$good_ver"
    (
      cd "$win_stage/dist/"*
      sha256sum -c SHA256SUMS >/dev/null
    ) || fail "$win_rel produced invalid SHA256SUMS for TOTALDROP_VERSION=$good_ver"
    if zip_list="$(python3 -c 'import sys, zipfile; print("\n".join(zipfile.ZipFile(sys.argv[1]).namelist()))' "$win_stage/dist/"*/*.zip)" && printf '%s\n' "$zip_list" | grep -q 'AGPL-3.0-or-later\.txt'; then
      fail "$win_rel bundled AGPL-3.0-or-later.txt for TOTALDROP_VERSION=$good_ver"
    fi
  done
  if PATH="$WIN_MOCK_BIN:$PATH" TOTALDROP_VERSION="9.9.9" bash "$win_stage/$win_rel" >/dev/null 2>&1; then
    fail "$win_rel accepted TOTALDROP_VERSION differing from Cargo.toml workspace.package.version"
  fi

  pass "$win_rel hardened"
done

echo "All FreeBSD rc.d and Windows build script hardening tests passed."
