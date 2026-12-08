#!/usr/bin/env bash
# Fresh ET Open rules for a honeypot without internet, run from a machine that has it (cron-friendly).
#
#   tools/push-suricata-rules.sh HOST [options]
#
#   -p PORT      the honeypot's admin SSH port (default 22)
#   -u USER      SSH user (default root; another user needs sudo without a password)
#   -i KEY       SSH key file (default: your ssh config / agent)
#   -d DIR       the RavenTrap folder on the honeypot (default RavenTrap, relative to the user's home)
#   --notify URL POST a short message here if it fails (an ntfy topic URL, for example)
#   --check      only ask the honeypot for its Suricata version and download + check the rules; load nothing
#
# What it does: asks the honeypot which Suricata it runs (suricata -V), downloads the matching ET Open archive here,
# checks it against ET's md5, copies it over SSH and runs ./update-honeypot.sh --suricata-rules on the honeypot, which
# checks the archive again, tests the rules and keeps the old ones if Suricata does not start. The copy is removed after.
#
# Everything goes from this machine to the honeypot. The honeypot itself still reaches nothing, and RavenTrap's own
# read-only key is not used. Exit code 0 = rules loaded (or --check passed).
set -euo pipefail

ET_BASE="https://rules.emergingthreats.net/open"
PORT=22
USER_=root
KEY=""
DIR=RavenTrap
NOTIFY=""
CHECK=0
HOST=""

usage() { sed -n 2,13p "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    -p) PORT="${2:?}"; shift ;;
    -u) USER_="${2:?}"; shift ;;
    -i) KEY="${2:?}"; shift ;;
    -d) DIR="${2:?}"; shift ;;
    --notify) NOTIFY="${2:?}"; shift ;;
    --check) CHECK=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) [ -z "$HOST" ] || { echo "Only one host." >&2; exit 2; }; HOST="$1" ;;
  esac
  shift
done
[ -n "$HOST" ] || { usage >&2; exit 2; }
case "$PORT" in ''|*[!0-9]*) echo "Port must be a number." >&2; exit 2 ;; esac

log() { printf '%s %s\n' "$(date '+%F %T')" "$*"; }
fail() {
  log "FAILED: $*"
  if [ -n "$NOTIFY" ]; then
    curl -fsS -m 15 -H "Title: Suricata rules not updated" -H "Tags: warning" \
      --data-binary "Honeypot $HOST: $*" "$NOTIFY" >/dev/null 2>&1 || log "could not send the notice either"
  fi
  exit 1
}

for c in ssh scp curl md5sum gzip tar; do command -v "$c" >/dev/null || fail "$c is missing on this machine"; done

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=4)
[ -z "$KEY" ] || SSH_OPTS+=(-i "$KEY")
SUDO=""
[ "$USER_" = root ] || SUDO="sudo -n "

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 1. Which Suricata the honeypot runs: ET Open is built per version.
ver_line="$(ssh "${SSH_OPTS[@]}" -p "$PORT" "$USER_@$HOST" 'suricata -V' 2>&1)" \
  || fail "SSH to the honeypot or suricata -V did not work: $(printf '%s' "$ver_line" | tail -1)"
VER="$(printf '%s' "$ver_line" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
[ -n "$VER" ] || fail "could not read the Suricata version from: $ver_line"
log "honeypot $HOST runs Suricata $VER"

# 2. Download and check here.
URL="$ET_BASE/suricata-$VER/emerging.rules.tar.gz"
curl -fsSL -m 300 --retry 2 -o "$WORK/emerging.rules.tar.gz" "$URL" || fail "download failed: $URL"
curl -fsSL -m 60 --retry 2 -o "$WORK/md5" "$URL.md5" || fail "download failed: $URL.md5"
want="$(grep -oE '^[0-9a-f]{32}' "$WORK/md5" | head -1 || true)"
have="$(md5sum "$WORK/emerging.rules.tar.gz" | cut -d' ' -f1)"
[ -n "$want" ] && [ "$want" = "$have" ] || fail "the archive does not match ET's md5 (broken or partial download)"
gzip -t "$WORK/emerging.rules.tar.gz" 2>/dev/null || fail "the archive is not valid gzip"
n="$(tar -tzf "$WORK/emerging.rules.tar.gz" | grep -c '\.rules$' || true)"
[ "${n:-0}" -ge 10 ] || fail "the archive holds only ${n:-0} rule files; not ET Open"
log "downloaded ET Open for $VER ($n rule files, md5 ok)"

if [ "$CHECK" = 1 ]; then log "--check: nothing loaded"; exit 0; fi

# 3. Copy over and load. update-honeypot.sh checks the archive again and keeps the old rules if the new ones fail.
REMOTE_FILE="raventrap-rules-$$.tar.gz"
scp -q "${SSH_OPTS[@]}" -P "$PORT" "$WORK/emerging.rules.tar.gz" "$USER_@$HOST:$REMOTE_FILE" || fail "could not copy the archive"
qdir="$(printf '%q' "$DIR")"
out="$(ssh "${SSH_OPTS[@]}" -p "$PORT" "$USER_@$HOST" \
  "f=\"\$HOME/$REMOTE_FILE\"; cd $qdir && ${SUDO}./update-honeypot.sh --suricata-rules \"\$f\"; rc=\$?; rm -f \"\$f\"; exit \$rc" 2>&1)" \
  && rc=0 || rc=$?
printf '%s\n' "$out" | sed 's/\x1b\[[0-9;]*m//g'
[ "$rc" = 0 ] || fail "update-honeypot.sh --suricata-rules ended with $rc (the old rules are still in use)"
log "rules loaded on $HOST"
