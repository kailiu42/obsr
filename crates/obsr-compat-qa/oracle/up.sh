#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

upstream_url=https://github.com/kailiu42/open-build-service.git
pin=$(<"$oracle_scripts/../upstream/UPSTREAM_REF")
uid=$(id -u)
if [[ "$uid" == 0 ]]; then
    echo "Run as a non-root user with access to the container engine." >&2
    exit 2
fi

mkdir -p -- "$checkout"
rm -f -- "$oracle_dir/images.json"
if [[ ! -d "$checkout/.git" ]]; then
    git -C "$checkout" init --quiet
fi
if [[ "$(git -C "$checkout" rev-parse --verify HEAD 2>/dev/null)" != "$pin" ]]; then
    git -C "$checkout" fetch --depth 1 "$upstream_url" "$pin"
    git -C "$checkout" checkout --detach "$pin"
fi
git -C "$checkout" submodule update --init --recursive --depth 1
if ! git -C "$checkout" diff --quiet HEAD --; then
    echo "The oracle checkout has tracked changes: $checkout" >&2
    exit 1
fi

# Use the development signer's public key for the global _keyinfo fallback.
# start_development_backend uses this same file for gpg_standard_key.
sed 's|^#our \$keyfile = .*|our $keyfile = "/etc/ourkeyfile.asc";|' \
    "$checkout/src/backend/BSConfig.pm.template" > "$oracle_dir/BSConfig.pm"
# A previous backend run may have replaced the file as root.
mv -f "$oracle_dir/BSConfig.pm" "$checkout/src/backend/BSConfig.pm"

# The floating frontend image can move past Ruby 3.4, but the pinned
# Procfile's binstubs use distro-specific Ruby 3.4 shebangs. Start the same
# processes through Bundler and the image's Ruby without editing the checkout.
sed -E 's/^((web|clock|search): )(bin\/)/\1bundle exec ruby \3/;
    s/^(delayed: bundle exec )(script\/)/\1ruby \2/' \
    "$checkout/src/api/Procfile" > "$oracle_dir/Procfile.oracle"

# The development stack uses /obs/src/backend/build from the checkout.
if [[ ${OBSR_COMPAT_ALPINE:-0} == 1 ]]; then
    # The OBS gitlink predates APK support. Use unmodified upstream obs-build
    # from the existing recipe/worker reference instead, only for Alpine.
    read -r _ obs_build_ref < "$repo_root/crates/obsr-buildrecipe/oracle/OBS_BUILD_REF"
    obs_build="$oracle_dir/obs-build-alpine"
    if [[ ! -d "$obs_build/.git" ]]; then
        git init --quiet "$obs_build"
    fi
    if [[ "$(git -C "$obs_build" rev-parse --verify HEAD 2>/dev/null)" != "$obs_build_ref" ]]; then
        git -C "$obs_build" fetch --quiet --depth 1 https://github.com/openSUSE/obs-build.git "$obs_build_ref"
        git -C "$obs_build" checkout --quiet --detach FETCH_HEAD
    fi
    if [[ "$(git -C "$obs_build" rev-parse HEAD)" != "$obs_build_ref" ||
        -n "$(git -C "$obs_build" status --porcelain --ignored)" ]]; then
        echo "The Alpine obs-build checkout must match its pin without local overlays." >&2
        exit 1
    fi
    build_overlay="$obs_build:/obs/src/backend/build:ro"
    build_provenance=(--arg obs_build_alpine_ref "$obs_build_ref")
else
    # Backport obs-build b78c4169042a4a9bf398ec3df63ae9dca8077794 for the
    # Arch chroot's local pacman -U bootstrap, before the alpm user exists.
    arch_build="$checkout/src/backend/build/build-pkg-arch"
    sed 's|sed -i "s/\^CheckSpace/#CheckSpace/g" pacman.conf|sed -i -e "s/^CheckSpace/#CheckSpace/g" -e "s/^DownloadUser/#DownloadUser/" pacman.conf|' \
        "$arch_build" > "$oracle_dir/build-pkg-arch"
    if cmp -s "$arch_build" "$oracle_dir/build-pkg-arch"; then
        echo "Arch bootstrap backport no longer matches the pinned obs-build." >&2
        exit 1
    fi
    build_overlay="$oracle_dir/build-pkg-arch:/obs/src/backend/build/build-pkg-arch:ro"
    arch_build_sha=$(sha256sum "$oracle_dir/build-pkg-arch")
    build_provenance=(--arg obs_build_arch_sha256 "${arch_build_sha%% *}")
fi

cat > "$override" <<EOF
services:
  frontend:
    image: ${OBSR_COMPAT_FRONTEND_IMAGE:-$project-frontend}
    logging: { driver: "none" }
    tmpfs:
      - /obs/src/api/log:uid=$uid,mode=0700
    command: ["foreman", "start", "-p", "3000", "-f", "/obs/src/api/Procfile.oracle"]
    volumes:
      - type: bind
        source: "$oracle_scripts/configuration.rb"
        target: /obs/src/api/config/initializers/compat_configuration.rb
        read_only: true
      - type: bind
        source: "$oracle_dir/Procfile.oracle"
        target: /obs/src/api/Procfile.oracle
        read_only: true
    build:
      args:
        CONTAINER_USERID: "$uid"
    ports: !override ["127.0.0.1:3000:3000"]
  db:
    logging: { driver: "none" }
    tmpfs:
      - /run/oracle-db:mode=0700
    # Keep the image's pre-seeded users, but never persist operation tokens.
    command:
      - sh
      - -ec
      - |
        cp -a /var/lib/mysql /run/oracle-db/data
        chown mysql /run/oracle-db
        exec /usr/sbin/mariadbd --user=mysql --datadir=/run/oracle-db/data
    ports: !reset []
  cache:
    logging: { driver: "none" }
    ports: !reset []
  backend:
    logging: { driver: "none" }
    volumes:
      - "$build_overlay"
  worker:
    logging: { driver: "none" }
    volumes:
      - "$build_overlay"
EOF

# Reject providers that parse the override but leave upstream's public ports in place.
if ! "${compose[@]}" config --format json | jq -e '
    .services as $services
    | ($services.frontend.ports | length == 1 and (.[0]
        | .host_ip == "127.0.0.1" and (.published | tostring) == "3000"
          and .target == 3000 and .protocol == "tcp"))
      and all($services | to_entries[] | select(.key != "frontend"); .value.ports | length == 0)
' >/dev/null; then
    echo "Compose must support !override and !reset and publish only 127.0.0.1:3000." >&2
    exit 1
fi

if [[ -z ${OBSR_COMPAT_FRONTEND_IMAGE:-} ]]; then
    "${compose[@]}" build --pull frontend
    "${compose[@]}" pull --policy always db cache backend
fi
"${compose[@]}" up -d --pull never db

wait_for() {
    local label=$1 deadline=$((SECONDS + $2))
    shift 2
    until "$@"; do
        if (( SECONDS >= deadline )); then
            printf 'Timed out waiting for %s. Run %s/down.sh to shut down.\n' \
                "$label" "$oracle_scripts" >&2
            return 1
        fi
        sleep 2
    done
}

# A running container is not enough: bootstrap needs a usable TCP connection to MariaDB.
db_ready() {
    timeout 5s "${compose[@]}" exec -T db sh -ec '
        if command -v mariadb >/dev/null; then client=mariadb; else client=mysql; fi
        export MYSQL_PWD=opensuse
        exec "$client" --protocol=TCP --host=db --connect-timeout=2 --user=root --execute="SELECT 1"
    ' > "$oracle_dir/db-readiness.log" 2>&1
}
wait_for 'MariaDB' 120 db_ready
# Project teardown deletes log entries concurrently populated by delayed_job.
# Let each DELETE see newly committed entries rather than a stale snapshot.
"${compose[@]}" exec -T db sh -ec '
    if command -v mariadb >/dev/null; then client=mariadb; else client=mysql; fi
    export MYSQL_PWD=opensuse
    exec "$client" --protocol=TCP --host=db --user=root \
        --execute="SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED"
'
"${compose[@]}" run --no-deps --rm -T --pull never frontend \
    bundle exec rake dev:bootstrap RAILS_ENV=development 2>&1 | tee "$oracle_dir/bootstrap.log"
"${compose[@]}" up -d --pull never
if [[ ${OBSR_COMPAT_P2_SOURCE:-0} == 1 ]]; then
    source "$oracle_scripts/services.sh"
fi

http_ok() {
    local path=$1 status
    shift
    status=$(curl --disable --silent --noproxy '*' --max-time 5 --output /dev/null \
        --write-out '%{http_code}' "$@" "http://127.0.0.1:3000$path") || return 1
    [[ "$status" == 200 ]]
}
wait_for 'anonymous GET /about' 180 http_ok /about
wait_for 'Admin GET /source' 120 http_ok /source --user Admin:opensuse
# /source itself only queries the Rails database at this pin; deleted projects use the backend.
wait_for 'Admin GET /source?deleted=1' 120 http_ok '/source?deleted=1' --user Admin:opensuse

# Confirming a user can create a home project through the backend.
"${compose[@]}" exec -T frontend bundle exec ruby bin/rails runner - <<'RUBY'
# dev:bootstrap ran before the backend started. Sync the instance name
# used by _buildconfig before the first request, not just after a key test.
Configuration.first.write_to_backend
%w[alice bob].each do |login|
  user = User.find_or_initialize_by(login: login)
  user.update!(email: "#{login}@example.test", realname: "#{login.capitalize} Developer",
               state: :confirmed, password: "opensuse", password_confirmation: "opensuse")
end
RUBY
for login in alice bob; do
    http_ok "/person/$login" --user "$login:opensuse"
done

# The development worker delays registration until after the API is ready.
workers_ready() {
    local status
    status=$(curl --disable --silent --fail --noproxy '*' --max-time 5 \
        --user Admin:opensuse http://127.0.0.1:3000/status/workerstatus) || return 1
    [[ $(grep -c '<idle ' <<< "$status") == 2 ]]
}
wait_for 'both development workers' 180 workers_ready

# Restoring enforce_project_keys=on after P2 also activates it on the
# source server. Give Alice's subprojects an ancestor key so repo setup
# does not add an "autocreate key" revision to P1 metadata histories.
if ! http_ok /source/home:alice/_pubkey --user Admin:opensuse; then
    curl --disable --silent --show-error --fail --noproxy '*' --max-time 120 \
        --user Admin:opensuse --request POST --output /dev/null \
        'http://127.0.0.1:3000/source/home:alice?cmd=createkey'
    http_ok /source/home:alice/_pubkey --user Admin:opensuse
fi

# Inspect the exact images used by the containers, not the mutable tags.
image_args=()
for service in db cache backend worker frontend; do
    container=$("${compose[@]}" ps -a -q "$service")
    image_id=$("$engine" container inspect --format '{{.Image}}' "$container")
    digest=$("$engine" image inspect "$image_id" | jq -er '
        .[0] | (.RepoDigests[0] // .Id) | split("@")[-1]
        | if test("^[0-9a-f]{64}$") then "sha256:" + . else . end
        | select(test("^sha256:[0-9a-f]{64}$"))
    ')
    image_args+=(--arg "$service" "$digest")
done
image_args+=("${build_provenance[@]}")
if [[ ${OBSR_COMPAT_P2_SOURCE:-0} == 1 ]]; then
    packages=$("${compose[@]}" exec -T backend rpm -q \
        obs-service-{download_files,verify_file,recompress,set_version,extract_file})
    image_args+=(--argjson service_packages "$(jq -Rn '[inputs]' <<< "$packages")")
fi
jq -n "${image_args[@]}" '$ARGS.named' > "$oracle_dir/images.json"
printf 'Oracle ready at http://127.0.0.1:3000 (images: %s/images.json)\n' "$oracle_dir"
