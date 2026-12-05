#!/bin/sh
# Runs cloudflared with the token the relay's admin panel writes to
# /data/tunnel.env (TUNNEL_ENV_PATH on the relay side), and with the release the
# panel installs into the shared connector volume. Both are re-read while the
# container runs, so a save in the panel applies within a few seconds instead of
# waiting for `docker compose restart cloudflared`.
#
# The binary bundled in the image (/usr/local/bin/cloudflared, pinned in the
# Dockerfile) is the fallback. A release installed by the panel runs only while
# it is newer than that bundled binary, so an image bump never downgrades the
# connector; the panel removes the version file to roll back explicitly.
#
# The container environment (TUNNEL_TOKEN from .env) is the first-boot token
# fallback, before a token has been saved in the panel. A token line in the file
# always wins, including an empty one, because the panel writes that when the
# token is cleared.
#
# The connector also reports into the shared volume, because the relay cannot
# see this container's process table: tunnel-status says which version is
# running, when it was last seen, and what cloudflared last logged as an error.
# cloudflared's own readiness endpoint (compose passes --metrics) is what proves
# the tunnel is connected, so a saved token alone never counts as healthy.

ENV_FILE=${TUNNEL_ENV_PATH:-/data/tunnel.env}
CLOUDFLARED_BIN=${CLOUDFLARED_BIN:-/usr/local/bin/cloudflared}
CONNECTOR_DIR=${CONNECTOR_DIR:-/connector}
POLL_SECONDS=${TUNNEL_POLL_SECONDS:-2}
STATUS_FILE=$CONNECTOR_DIR/tunnel-status
STATUS_TMP=$CONNECTOR_DIR/tunnel-status.tmp
LAST_ERROR_FILE=$CONNECTOR_DIR/last-error
LOG_FIFO=${TMPDIR:-/tmp}/cloudflared-entrypoint.$$
started_at=0

child=
token=
BASE_VERSION=
RUN_BIN=$CLOUDFLARED_BIN
RUN_VERSION=
RUNNING_BIN=$RUN_BIN
RUNNING_VERSION=

# The cloudflared release assets are named cloudflared-linux-<arch>.
ARCH=$(uname -m 2>/dev/null)
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l|armv6l|arm) ARCH=arm ;;
  i386|i686) ARCH=386 ;;
  *) ARCH= ;;
esac

token_from_file() {
  # Sets FILE_TOKEN and FILE_HAS_TOKEN; the token itself may be empty.
  FILE_TOKEN=
  FILE_HAS_TOKEN=0
  [ -f "$ENV_FILE" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      TUNNEL_TOKEN=*) FILE_TOKEN=${line#TUNNEL_TOKEN=}; FILE_HAS_TOKEN=1; break ;;
    esac
  done < "$ENV_FILE"
}

current_token() {
  token_from_file
  if [ "$FILE_HAS_TOKEN" = 1 ]; then
    printf '%s' "$FILE_TOKEN"
  else
    printf '%s' "${TUNNEL_TOKEN:-}"
  fi
}

base_version() {
  [ -n "$BASE_VERSION" ] && return 0
  BASE_VERSION=$("$CLOUDFLARED_BIN" --version 2>/dev/null | awk 'NR==1 {print $3}')
}

# Succeeds when release $1 is newer than release $2 (tags are YYYY.M.D).
version_gt() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    na = split(a, x, "."); nb = split(b, y, ".");
    n = na > nb ? na : nb;
    for (i = 1; i <= n; i++) {
      av = i <= na ? x[i] + 0 : 0;
      bv = i <= nb ? y[i] + 0 : 0;
      if (av > bv) exit 0;
      if (av < bv) exit 1;
    }
    exit 1;
  }'
}

select_connector() {
  RUN_BIN=$CLOUDFLARED_BIN
  RUN_VERSION=
  base_version
  managed=""
  if [ -n "$ARCH" ]; then managed="$CONNECTOR_DIR/cloudflared-linux-$ARCH"; fi
  if [ -n "$managed" ] && [ -x "$managed" ] && [ -s "$CONNECTOR_DIR/version" ]; then
    managed_version=$(head -n 1 "$CONNECTOR_DIR/version" 2>/dev/null)
    case "$managed_version" in
      [0-9][0-9][0-9][0-9].*) ;;
      *) managed_version="" ;;
    esac
    # An image bump can leave an older release installed in the volume. The
    # bundled binary wins unless the installed release is strictly newer, so a
    # newer image never silently downgrades cloudflared. If the bundled version
    # cannot be read, fall back to the release the panel installed.
    if [ -n "$managed_version" ] &&
      { [ -z "$BASE_VERSION" ] || version_gt "$managed_version" "$BASE_VERSION"; }; then
      RUN_BIN=$managed
      RUN_VERSION=$managed_version
    fi
  fi
  [ -n "$RUN_VERSION" ] || RUN_VERSION=$BASE_VERSION
}

# Tell the panel which version is actually running. The directory is created
# (and made writable for this uid) by the relay, so retry until it exists.
report_version() {
  [ -n "$1" ] || return 0
  [ -d "$CONNECTOR_DIR" ] || return 0
  [ "$(cat "$CONNECTOR_DIR/running" 2>/dev/null)" = "$1" ] && return 0
  printf '%s\n' "$1" > "$CONNECTOR_DIR/running" 2>/dev/null || true
}

# Copy cloudflared's stderr to the container log while remembering the last
# error line for the panel. A FIFO keeps cloudflared an ordinary child instead
# of the far end of a pipeline, so the supervisor still sees its exit status;
# this loop runs in the background and exits when the child closes the FIFO.
tail_log() {
  while IFS= read -r line; do
    printf '%s\n' "$line"
    case "$line" in
      *ERR*|*error*|*Error*|*failed*)
        printf '%s\t%s\n' "$(date +%s)" "$line" > "$LAST_ERROR_FILE.tmp" 2>/dev/null &&
          mv "$LAST_ERROR_FILE.tmp" "$LAST_ERROR_FILE" 2>/dev/null
        ;;
    esac
  done < "$LOG_FIFO"
}

# Written every poll and replaced atomically, so the relay never reads a
# half-written report. error_at is 0 when the connector has not logged one.
write_status() {
  [ -n "$child" ] || return 0
  [ -d "$CONNECTOR_DIR" ] || return 0
  now=$(date +%s)
  err_at=0
  err=
  if [ -f "$LAST_ERROR_FILE" ]; then
    IFS="$(printf '\t')" read -r err_at err < "$LAST_ERROR_FILE" 2>/dev/null || true
  fi
  {
    printf 'version=%s\n' "$RUNNING_VERSION"
    printf 'pid=%s\n' "$child"
    printf 'started=%s\n' "$started_at"
    printf 'updated=%s\n' "$now"
    printf 'error_at=%s\n' "${err_at:-0}"
    printf 'error=%s\n' "${err:-}"
  } > "$STATUS_TMP" 2>/dev/null && mv "$STATUS_TMP" "$STATUS_FILE" 2>/dev/null
}

start() {
  started_at=$(date +%s)
  if [ -d "$CONNECTOR_DIR" ]; then
    rm -f "$LOG_FIFO" 2>/dev/null
    if mkfifo "$LOG_FIFO" 2>/dev/null; then
      tail_log &
    else
      LOG_FIFO=
    fi
  else
    LOG_FIFO=
  fi
  if [ -n "$LOG_FIFO" ]; then
    TUNNEL_TOKEN=$token "$RUN_BIN" --no-autoupdate "$@" 2>"$LOG_FIFO" &
  else
    TUNNEL_TOKEN=$token "$RUN_BIN" --no-autoupdate "$@" &
  fi
  child=$!
}

stop() {
  [ -n "$child" ] || return 0
  kill -TERM "$child" 2>/dev/null
  wait "$child" 2>/dev/null
  child=
}

shutdown() {
  stop
  rm -f "$LOG_FIFO" "$STATUS_FILE" 2>/dev/null
  exit 0
}

trap shutdown TERM INT

token=$(current_token)
select_connector
RUNNING_BIN=$RUN_BIN
RUNNING_VERSION=$RUN_VERSION
echo "[entrypoint] starting cloudflared ${RUNNING_VERSION:-unknown}"
start "$@"
report_version "$RUNNING_VERSION"
write_status

while [ -n "$child" ]; do
  sleep "$POLL_SECONDS"
  next_token=$(current_token)
  select_connector
  if [ "$next_token" != "$token" ] || [ "$RUN_BIN" != "$RUNNING_BIN" ] || [ "$RUN_VERSION" != "$RUNNING_VERSION" ]; then
    echo "[entrypoint] connector configuration changed, restarting cloudflared ${RUN_VERSION:-unknown}"
    token=$next_token
    RUNNING_BIN=$RUN_BIN
    RUNNING_VERSION=$RUN_VERSION
    stop
    start "$@"
    report_version "$RUNNING_VERSION"
    write_status
    continue
  fi
  report_version "$RUNNING_VERSION"
  write_status
  # The connector exited on its own (bad token, no token, network failure):
  # keep the previous behaviour and let the container restart policy handle it.
  if ! kill -0 "$child" 2>/dev/null; then
    wait "$child"
    exit $?
  fi
done
