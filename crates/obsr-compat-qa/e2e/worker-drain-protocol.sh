# shellcheck shell=bash
# Sourced only by worker-drain.sh after its disposable kind ownership check.

drain_protocol_dispatchers() {
    kubectl -n obsr get pods -l app.kubernetes.io/component=dispatcher -o json |
        jq -er '[.items[] | select(.metadata.deletionTimestamp == null and
            any(.status.conditions[]?; .type == "Ready" and .status == "True"))
            | .metadata.name] | sort | select(length == 2)[]'
}

drain_protocol_worker_id() {
    [[ $1 =~ ^qa-drain-[a-z0-9-]+$ ]]
}

drain_protocol_valkey() {
    kubectl -n obsr-deps exec -i deployment/obsr-valkey -c valkey -- sh -ec '
        export VALKEYCLI_AUTH="$VALKEY_PASSWORD"
        exec valkey-cli --raw -e -t 3 "$@"
    ' sh "$@"
}

# Resolve exactly this dispatcher container through the owned kind node, not
# through the service. Signaling from the node PID namespace also works for a
# container whose dispatcher runs as PID 1.
drain_protocol_process() {
    local pod=$1 row node container pid uid
    local -a runner
    [[ $pod =~ ^obsr-dispatcher-[a-z0-9-]+$ ]] || return 2
    row=$(kubectl -n obsr get pod "$pod" -o json | jq -er '
        select(.metadata.labels["app.kubernetes.io/component"] == "dispatcher")
        | [.spec.nodeName, .metadata.uid,
            (.status.containerStatuses[] | select(.name == "dispatcher" and .state.running)
             | .containerID | sub("^containerd://"; ""))] | @tsv')
    IFS=$'\t' read -r node uid container <<<"$row"
    [[ $node =~ ^obsr-dev-(control-plane|worker)[0-9]*$ &&
        $container =~ ^[a-f0-9]{64}$ && $uid =~ ^[a-f0-9-]{36}$ ]] || return 2
    runner=("${KIND_EXPERIMENTAL_PROVIDER:-docker}" exec "$node")
    pid=$("${runner[@]}" crictl inspect "$container" |
        jq -er --arg uid "$uid" '
            select(.status.labels["io.kubernetes.pod.uid"] == $uid and .status.state == "CONTAINER_RUNNING")
            | .info.pid | select(type == "number" and . > 1)')

    if [[ $2 == crash ]]; then
        "${runner[@]}" kill -KILL "$pid"
    else
        # Hold only while Rust keeps the stdin pipe open. Restore the same
        # process on EOF even when the test fails before the intended release.
        trap '"${runner[@]}" kill -CONT "$pid" >/dev/null 2>&1 || true' EXIT
        "${runner[@]}" kill -STOP "$pid"
        "${runner[@]}" grep -Eq '^State:[[:space:]]+T' "/proc/$pid/status"
        printf 'held\n'
        read -r _ || :
        "${runner[@]}" kill -CONT "$pid"
        trap - EXIT
    fi
}

drain_protocol() {
    set +x
    set -Eeuo pipefail
    case ${1:-} in
        token)
            [[ $# -le 2 && -p /dev/stdout ]] || exit 2
            exec bash "$OBSR_DRAIN_HOOK" lifecycle worker-token "${2:-long}"
            ;;
        dispatchers) drain_protocol_dispatchers ;;
        recovery)
            kubectl -n obsr wait --for=condition=Ready pod \
                -l app.kubernetes.io/component=dispatcher --timeout=12s
            ;;
        forward)
            [[ $2 =~ ^obsr-dispatcher-[a-z0-9-]+$ ]] || exit 2
            exec kubectl -n obsr port-forward --address 127.0.0.1 "pod/$2" :9090
            ;;
        state)
            drain_protocol_worker_id "$2" && [[ $3 =~ ^[1-9][0-9]*$ ]] || exit 2
            drain_protocol_valkey MGET \
                "obsr:worker:$2:hb" "obsr:cache:worker-availability:v1:$2:$3"
            ;;
        replay-observed-heartbeat)
            drain_protocol_worker_id "$2" || exit 2
            # The only write in this probe replays the old real worker's captured
            # heartbeat on its test-owned key, not the readiness or XML oracle.
            local heartbeat
            heartbeat=$(jq -ce 'select(.accepting == true and (.generation | type == "number")
                and .assignments == {})' <<<"$3")
            drain_protocol_valkey SETEX "obsr:worker:$2:hb" 9 "$heartbeat"
            ;;
        hold|crash) drain_protocol_process "$2" "$1" ;;
        *) printf 'Unknown worker drain protocol action.\n' >&2; exit 2 ;;
    esac
}
