# shellcheck shell=bash
# Sourced only after worker-drain.sh verifies cluster ownership.

drain_db() {
    local name=${1:-} sql pg options='-c default_transaction_read_only=on -c statement_timeout=5000'
    local -a vars=()
    shift
    case $name in
        job|history)
            [[ $# == 2 && $1 =~ ^obsr-e2e:[a-z][a-z0-9-]*$ && $2 =~ ^[a-z][a-z0-9-]*$ ]] ||
                die 'invalid drain job lookup'
            vars=(-v "project=$1" -v "package=$2")
            ;;
        runnable)
            [[ $# == 1 && $1 =~ ^obsr-e2e:[a-z][a-z0-9-]*$ ]] || die 'invalid drain project lookup'
            vars=(-v "project=$1")
            ;;
        wire-clean)
            [[ $# == 0 ]] || die 'unexpected wire cleanup arguments'
            ;;
        fixture-policy)
            [[ $# == 3 && $1 =~ ^obsr-e2e:(qa-drain-|drain-)[a-z0-9-]+$ ]] ||
                die 'invalid drain policy project'
            case $2/$3 in
                vm/qa-drain-protocol|kvm/qa-drain-build|any/qa-drain-build) ;;
                *) die 'invalid drain fixture policy' ;;
            esac
            vars=(-v "project=$1" -v "isolation=$2" -v "pool=$3")
            options='-c statement_timeout=5000'
            ;;
        generation|availability)
            [[ $# == 1 && $1 =~ ^[a-z0-9][a-z0-9.-]*$ ]] || die 'invalid drain worker lookup'
            vars=(-v "worker=$1")
            ;;
        *) die 'unknown drain fixture observation' ;;
    esac

    case $name in
        job) sql="
            SELECT COALESCE(json_agg(row_to_json(jobs) ORDER BY id DESC), '[]')
            FROM (
                SELECT j.id, j.attempt, j.state, j.worker_id, j.session_id, j.lease_id,
                       (extract(epoch FROM j.lease_expires_at) * 1000000)::bigint AS lease_deadline_us,
                       j.committed_lease_id, j.result, j.srcmd5
                FROM public.build_jobs j
                JOIN public.repositories r ON r.id = j.repository_id
                JOIN public.projects p ON p.id = r.project_id
                WHERE p.name = :'project' AND p.deleted_at IS NULL AND r.name = 'standard'
                  AND j.arch = 'x86_64' AND j.package_name = :'package'
            ) jobs;" ;;
        history) sql="
            SELECT COALESCE(json_agg(json_build_array(job_id, attempt, code, worker_id, srcmd5)
                                     ORDER BY job_id, attempt), '[]')
            FROM public.build_job_history
            WHERE project_name = :'project' AND package_name = :'package'
              AND repository_name = 'standard' AND arch = 'x86_64';" ;;
        runnable) sql="
            SELECT to_json(EXISTS (
                SELECT 1 FROM public.build_jobs j
                JOIN public.repositories r ON r.id = j.repository_id
                JOIN public.projects p ON p.id = r.project_id
                WHERE p.name = :'project' AND p.deleted_at IS NULL
                  AND j.state IN ('scheduled', 'dispatched', 'building')
            ));" ;;
        wire-clean) sql="
            SELECT to_json(NOT EXISTS (
                SELECT 1 FROM public.projects p
                WHERE p.name LIKE 'obsr-e2e:qa-drain-%' AND p.deleted_at IS NULL
            ) AND NOT EXISTS (
                SELECT 1 FROM public.build_jobs j
                JOIN public.repositories r ON r.id = j.repository_id
                JOIN public.projects p ON p.id = r.project_id
                WHERE (p.name LIKE 'obsr-e2e:qa-drain-%' OR j.worker_id LIKE 'qa-drain-%')
                  AND j.state IN ('dispatched', 'building') AND j.lease_id IS NOT NULL
            ));" ;;
        fixture-policy) sql="
            INSERT INTO public.resource_policies (project_id, isolation_policy, worker_pool, updated_by)
            SELECT p.id, :'isolation', :'pool', u.id
            FROM public.projects p CROSS JOIN public.users u
            WHERE p.name = :'project' AND p.deleted_at IS NULL AND u.login = 'admin'
            RETURNING to_json(worker_pool);" ;;
        generation) sql="
            SELECT COALESCE((SELECT to_json(component_registration) FROM public.workers
                             WHERE worker_id = :'worker'), 'null');" ;;
        availability) sql="
            SELECT COALESCE((SELECT json_build_object('disabled', disabled_at IS NOT NULL,
                                                       'reason', disabled_reason)
                             FROM public.workers WHERE worker_id = :'worker'), 'null');" ;;
    esac

    pg=$(<"$OBSR_E2E_WORK/private/postgres-pod")
    [[ $pg =~ ^obsr-pg-[0-9]+$ ]] || die 'invalid owned PostgreSQL pod'
    # Use the primary's Unix socket and peer authentication. Only the owned
    # fixture policy setup may write; all lifecycle observations are read-only.
    printf '%s\n' "$sql" | kubectl -n obsr-deps exec -i "$pg" -c postgres -- env \
        PGOPTIONS="$options" \
        psql -XqAtw -v ON_ERROR_STOP=1 -h /controller/run -U postgres -d obsr "${vars[@]}"
}
