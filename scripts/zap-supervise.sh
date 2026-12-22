#!/bin/bash
# Runs ZAP and ends the container when ZAP needs a restart; compose's `restart: unless-stopped`
# then brings up a fresh one. Arguments are passed to zap.sh.
#
# Why: ZAP drives Firefox for its DOM XSS rule and leaks browser processes. On prod they filled the
# container's pids limit in about two weeks, after which every active scan failed. Docker marks such
# a container unhealthy but never restarts it, so the decision has to be made in here.
#
# Restarts ZAP when:
#   - it is ZAP_RESTART_HOUR_UTC (daily; pick an hour with no scheduled scans)
#   - pids stay above ZAP_MAX_PIDS_PERCENT of the limit for ZAP_STRIKES checks in a row
#   - its HTTP port gives no answer for ZAP_STRIKES checks in a row
# A scan in flight loses that attempt; the job queue retries it.
#
# The loop sticks to bash builtins (except curl) because it has to work when nothing can fork.
set -u

RESTART_HOUR=${ZAP_RESTART_HOUR_UTC:-12}
MAX_PIDS_PERCENT=${ZAP_MAX_PIDS_PERCENT:-85}
INTERVAL=${ZAP_CHECK_INTERVAL_SECONDS:-30}
STRIKES=${ZAP_STRIKES:-10}
# Must exceed an hour, or the daily restart would repeat within its hour.
MIN_UPTIME=${ZAP_MIN_UPTIME_SECONDS:-7200}
CGROUP=${ZAP_CGROUP_DIR:-/sys/fs/cgroup}
ZAP=${ZAP_SCRIPT:-/zap/zap.sh}
PORT=${ZAP_PORT:-8080}

log() { echo "zap-supervise: $*"; }

"$ZAP" "$@" &
child=$!

stop_child() {
    kill -TERM "$child" 2>/dev/null
    for ((i = 0; i < 20; i++)); do
        kill -0 "$child" 2>/dev/null || return
        read -r -t 1 -u "$timer"
    done
    kill -KILL "$child" 2>/dev/null
}

restart() {
    log "restarting ZAP: $1"
    stop_child
    exit 1
}

# A descriptor that never has data: `read -t` on it is a sleep that does not fork.
exec {timer}<> <(:)
# `wait`, not stop_child: bash does not reap inside a trap, so polling would never see ZAP exit.
# Docker's own stop timeout is the backstop for a ZAP that ignores the signal.
trap 'log "stopping"; kill -TERM "$child" 2>/dev/null; wait "$child"; exit 0' TERM INT

pid_strikes=0
http_strikes=0
while kill -0 "$child" 2>/dev/null; do
    read -r -t "$INTERVAL" -u "$timer"

    TZ=UTC0 printf -v hour '%(%-H)T' -1
    if ((SECONDS >= MIN_UPTIME && hour == RESTART_HOUR)); then
        restart "daily restart"
    fi

    current=0 max=max
    read -r current 2>/dev/null <"$CGROUP/pids.current"
    read -r max 2>/dev/null <"$CGROUP/pids.max"
    if [[ $max != max ]] && ((current * 100 >= max * MAX_PIDS_PERCENT)); then
        ((++pid_strikes >= STRIKES)) && restart "$current of $max pids in use"
    else
        pid_strikes=0
    fi

    if curl --silent --output /dev/null --max-time 10 "http://localhost:$PORT/"; then
        http_strikes=0
    else
        ((++http_strikes >= STRIKES)) && restart "no answer on port $PORT"
    fi
done

wait "$child"
code=$?
log "ZAP exited with status $code"
exit "$code"
