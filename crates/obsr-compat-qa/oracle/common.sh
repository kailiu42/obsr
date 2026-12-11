# Sourced by up.sh and down.sh.
oracle_scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "$oracle_scripts/../../.." && pwd -P)
oracle_dir="$repo_root/target/compat-oracle"
checkout="$oracle_dir/open-build-service"
override="$oracle_dir/compose.override.yml"

# A separate project per checkout so down.sh cannot remove a neighboring one's database.
project_id=$(printf '%s' "$repo_root" | cksum)
project="obsr-compat-oracle-${project_id%% *}"
read -r -a compose_command <<< "${OBSR_COMPAT_COMPOSE:-docker compose}"
engine="${OBSR_COMPAT_ENGINE:-${compose_command[0]}}"
compose=("${compose_command[@]}" --project-name "$project"
    -f "$checkout/docker-compose.yml" -f "$override")
