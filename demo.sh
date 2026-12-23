#!/bin/bash
# One-command, no-network demo using the already-loaded cwaudit:local image.
# Only the HOST talks to Docker; no Docker socket or broad host mounts are passed in.
set -Eeuo pipefail
umask 077
export LC_ALL=C
DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd -- "$DIR"

# A rootful local Linux engine with normal UID mapping is the default supported
# demo environment. A rootless/remapped daemon may need adjusted bind ownership.
if (( EUID == 0 )) || [[ $(id -g) == 0 ]]; then
    echo 'Run demo.sh as a non-root user with authorized local Docker access.' >&2
    exit 2
fi
SOCKET=${CWAUDIT_DOCKER_SOCKET:-/var/run/docker.sock}
if [[ "$SOCKET" != /* || ! -S "$SOCKET" ]]; then
    echo 'An explicit local Docker Unix socket is required.' >&2
    exit 2
fi
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
DOCKER=(docker --host "unix://$SOCKET")
"${DOCKER[@]}" compose version >/dev/null
# Never pull or build implicitly. Optionally import a previously prepared archive.
if ! "${DOCKER[@]}" image inspect cwaudit:local >/dev/null 2>&1; then
    if [[ -f "$DIR/cwaudit-image.tar" && ! -L "$DIR/cwaudit-image.tar" ]]; then
        "${DOCKER[@]}" image load --input "$DIR/cwaudit-image.tar"
    fi
    if ! "${DOCKER[@]}" image inspect cwaudit:local >/dev/null 2>&1; then
        echo 'Missing local cwaudit:local image. Load a trusted offline archive first.' >&2
        exit 2
    fi
fi

# A fresh, narrowly scoped private host directory for this invocation only.
BASE=${CWAUDIT_DEMO_ROOT:-$DIR}
[[ -d "$BASE" ]] || { echo 'CWAUDIT_DEMO_ROOT must be an existing directory.' >&2; exit 2; }
BASE=$(cd -- "$BASE" && pwd -P)
RUN=$(mktemp -d -- "$BASE/cwaudit-demo.XXXXXXXX")
mkdir -m 700 "$RUN/input" "$RUN/output"
export CWAUDIT_UID=$(id -u) CWAUDIT_GID=$(id -g)
export CWAUDIT_DEMO_INPUT="$RUN/input" CWAUDIT_DEMO_OUTPUT="$RUN/output"
project="cwaudit-$(basename "$RUN" | tr '[:upper:].' '[:lower:]-')"
COMPOSE=("${DOCKER[@]}" compose --env-file /dev/null -f "$DIR/compose.yaml" -p "$project")
printf 'DEMO_DIR=%s\n' "$RUN"
cleanup() {
    local rc=$?
    trap - EXIT
    # Unique project name means only this invocation's containers are stopped.
    if ! "${COMPOSE[@]}" down --timeout 5 >&2; then
        echo 'Demo cleanup failed; inspect the unique Compose project.' >&2
        (( rc != 0 )) || rc=2
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${COMPOSE[@]}" create --no-build --pull never
"${COMPOSE[@]}" start target
target=$("${COMPOSE[@]}" ps -aq target)
auditor=$("${COMPOSE[@]}" ps -aq auditor)
[[ "$target" =~ ^[0-9a-f]{12,64}$ && "$auditor" =~ ^[0-9a-f]{12,64}$ ]] || {
    echo 'Unable to identify both demo containers uniquely.' >&2; exit 2;
}
# Inspect actual target and pre-start auditor configuration; snapshot proves
# configuration, not runtime enforcement. Sanitize before giving it to auditor.
python3 -B "$DIR/docker_audit.py" collect --socket "$SOCKET" \
    --container "$target" --container "$auditor" --output "$RUN/input/live.json"
"${COMPOSE[@]}" start auditor
status=$(timeout -k 5s 300s "${DOCKER[@]}" wait "$auditor")
"${DOCKER[@]}" logs "$auditor"
[[ "$status" =~ ^[0-9]+$ && "$status" -le 255 ]] || {
    echo 'Invalid Docker wait exit status.' >&2; exit 2;
}
if (( status != 0 )); then
    echo "Auditor exited $status; see retained output/diagnostics." >&2
fi
exit "$status"
