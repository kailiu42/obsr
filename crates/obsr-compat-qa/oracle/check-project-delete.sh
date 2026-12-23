#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

db() {
    timeout 40 "${compose[@]}" exec -T db sh -ec '
        if command -v mariadb >/dev/null; then client=mariadb; else client=mysql; fi
        export MYSQL_PWD=opensuse
        exec "$client" --protocol=TCP --host=db --user=root --batch \
            --skip-column-names --skip-reconnect --unbuffered api_development "$@"
    ' sh "$@"
}

api() {
    local output=$1
    shift
    curl --disable --silent --show-error --noproxy '*' --max-time 35 --user alice:opensuse \
        --output "$output" --write-out '%{http_code}' "$@"
}

fail() {
    printf '%s: %s\n' "$project_name" "$*" >&2
    exit 1
}

check_window() (
    local table=$1
    local tag="compat_delete_${BASHPID}_${RANDOM}"
    local project_name="home:alice:$tag"
    local url="http://127.0.0.1:3000/source/$project_name"
    local trigger="${tag}_pause" gate="${tag}_gate" entered="${tag}_entered"
    local work id gate_pid= gate_read= gate_write= delete_pid= insert_pid=
    umask 077
    work=$(mktemp -d)

    release_gate() {
        if [[ -n $gate_pid ]]; then
            printf "SELECT RELEASE_LOCK('%s');\nquit\n" "$gate" >&"$gate_write" || return
            local released
            read -r -t 5 released <&"$gate_read" && [[ $released == 1 ]] || return 1
            wait "$gate_pid"
            gate_pid=
        fi
    }

    cleanup() {
        local status=$?
        set +e
        release_gate
        if [[ -n $delete_pid ]]; then wait "$delete_pid"; fi
        if [[ -n $insert_pid ]]; then wait "$insert_pid"; fi
        db --execute="DROP TRIGGER IF EXISTS $trigger" || status=1
        if [[ $(api /dev/null --request DELETE "$url?force=1") != @(200|404) ]]; then
            printf '%s: failed to clean up the temporary project\n' "$project_name" >&2
            status=1
        fi
        rm -rf -- "$work"
        exit "$status"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    [[ $(api /dev/null --request PUT --header 'Content-Type: application/xml' \
        --data "<project name=\"$project_name\"><title>Oracle deletion check</title><description/><person userid=\"alice\" role=\"maintainer\"/></project>" \
        "$url/_meta") == 200 ]] || fail 'could not create the project'
    id=$(db --execute="SELECT id FROM projects WHERE name='$project_name'")
    [[ $id =~ ^[0-9]+$ ]] || fail 'no project ID'
    # Pause the real DELETE transaction exactly at the association callback.
    # The second named lock lets the driver observe arrival before inserting.
    db <<SQL
INSERT INTO project_log_entries (project_id) VALUES ($id);
INSERT INTO label_templates (project_id, name, color, created_at, updated_at)
VALUES ($id, 'oracle', '#000000', NOW(), NOW());
DELIMITER //
CREATE TRIGGER $trigger BEFORE DELETE ON $table FOR EACH ROW
BEGIN
    IF OLD.project_id = $id THEN
        IF COALESCE(GET_LOCK('$entered', 0), 0) <> 1
            OR COALESCE(GET_LOCK('$gate', 30), 0) <> 1 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'oracle delete check gate failed';
        END IF;
        DO RELEASE_LOCK('$gate');
        DO RELEASE_LOCK('$entered');
    END IF;
END//
SQL

    coproc GATE { db; }
    gate_pid=$GATE_PID gate_read=${GATE[0]} gate_write=${GATE[1]}
    printf "SELECT GET_LOCK('%s', 0);\n" "$gate" >&"$gate_write"
    local acquired
    read -r -t 5 acquired <&"$gate_read" && [[ $acquired == 1 ]] ||
        fail 'could not hold the delete gate'

    api "$work/body" --request DELETE "$url?force=1" > "$work/delete-status" &
    delete_pid=$!
    local deadline=$((SECONDS + 10))
    until [[ $(db --execute="SELECT IS_USED_LOCK('$entered') IS NOT NULL") == 1 ]]; do
        (( SECONDS < deadline )) || fail "DELETE did not reach $table"
        sleep 0.1
    done

    local insert="INSERT INTO project_log_entries (project_id) VALUES ($id)"
    (rc=0; db --execute="SET SESSION innodb_lock_wait_timeout=25; $insert" \
        > /dev/null 2>"$work/insert-error" || rc=$?
        printf '%s\n' "$rc" > "$work/insert-status") &
    insert_pid=$!

    local blocked=0
    deadline=$((SECONDS + 10))
    while [[ ! -s $work/insert-status ]]; do
        if [[ $(db --execute="
            SELECT COUNT(*) FROM information_schema.INNODB_LOCK_WAITS AS waits
            JOIN information_schema.INNODB_TRX AS trx ON trx.trx_id = waits.requesting_trx_id
            JOIN information_schema.INNODB_LOCKS AS locks ON locks.lock_id = waits.requested_lock_id
            WHERE trx.trx_query = '$insert'
              AND locks.lock_table = '\`api_development\`.\`projects\`'") == 1 ]]; then
            blocked=1
            break
        fi
        (( SECONDS < deadline )) || fail 'INSERT did not reach the project row lock'
        sleep 0.1
    done

    release_gate || fail 'could not release the delete gate'
    wait "$delete_pid"
    delete_pid=
    wait "$insert_pid"
    insert_pid=
    local status exception
    status=$(<"$work/delete-status")
    if [[ $status != 200 ]]; then
        # Never log the Rails debug page or SQL. Extract fixed exception names only.
        exception=$(grep -Eom1 'ActiveRecord::(InvalidForeignKey|Deadlocked|LockWaitTimeout)' \
            "$work/body" | head -n1 || :)
        fail "$table: DELETE returned HTTP $status${exception:+ ($exception)}; INSERT exit $(<"$work/insert-status")"
    fi
    [[ $blocked == 1 ]] || fail "$table: INSERT did not wait for the project lock"
    [[ $(<"$work/insert-status") == 1 ]] && grep -q '^ERROR 1452 ' "$work/insert-error" ||
        fail "$table: INSERT did not fail with a foreign key error"
    [[ $(api /dev/null "$url/_meta") == 404 ]] || fail "$table: project still exists after DELETE"
    [[ $(db --execute="SELECT COUNT(*) FROM project_log_entries WHERE project_id=$id") == 0 ]] ||
        fail "$table: orphaned project log entries"
    printf '%s: DELETE 200, project 404, concurrent INSERT rejected by foreign key\n' "$table"
)

check_window label_templates # After project_log_entries cleanup.
check_window relationships   # Before project_log_entries cleanup.
