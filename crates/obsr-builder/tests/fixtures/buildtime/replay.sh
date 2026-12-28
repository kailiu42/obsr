#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Offline upstream reference: runservices, then isolated rpmbuild.
# First prepare the fixture and pull the image below. Requires Docker, bwrap,
# GNU tar/cpio, gzip, xz, zstd, and the RPM CLI on the host.
set -euo pipefail

fixture_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cache=$(cd -- "${1:?expected prepared buildtime fixture cache}" && pwd -P)
image=registry.opensuse.org/obs/server/unstable/containers/containers/openbuildservice/backend@sha256:5402041cd9d6d9c086de29dacc2736302d75bbb837263bce93988cfbc073c7b7
replay=$(mktemp -d)
trap 'rm -rf -- "$replay"' EXIT
mkdir "$replay/rpms"
while read -r digest name _epoch version release arch; do
    case "$name" in
        obs-service-*)
            rpm=$name-$version-$release.$arch.rpm
            cp -- "$cache/$rpm" "$replay/rpms"
            printf '%s  %s\n' "$digest" "$replay/rpms/$rpm" | sha256sum -c -
            ;;
    esac
done < "$fixture_dir/rpms.lock"
for fmt in zst xz gz; do
    for run in 1 2; do
        attempt="$replay/$fmt-$run"
        mkdir -p "$attempt/SOURCES" "$attempt/home"
        cp -- "$cache/$fmt/"{_service,fixture.obsinfo,fixture-1.2.obscpio,fixture.spec} "$attempt/SOURCES"
    done
done

docker run --rm -i --pull=never --network none \
    --cpuset-cpus "$(awk '/^Cpus_allowed_list:/{split($2, a, /[-,]/); print a[1]}' /proc/self/status)" \
    --env "RUN_UID=$(id -u)" --env "RUN_GID=$(id -g)" \
    --entrypoint /bin/bash --volume "$replay:/replay:rw,Z" "$image" -es <<'CONTAINER'
rpmkeys --checksig /replay/rpms/*.rpm
rpm -e obs-service-obs_scm obs-service-tar_scm obs-service-obs_scm-common
rpm -U /replay/rpms/*.rpm
rpm -q build cpio obs-service-tar obs-service-obs_scm-common obs-service-recompress gzip xz zstd python313-base python313-PyYAML python313-python-dateutil
cd /tmp
mkdir no-match
cd no-match
printf '%s\n' '<services><service name="recompress" mode="buildtime"><param name="file">*.tar</param><param name="compression">gz</param></service></services>' > _service
if /usr/lib/build/runservices --buildroot / > /tmp/no-match.log 2>&1; then
    echo 'expected no-match failure' >&2
    exit 1
fi
awk '/Unknown file \*/{print; found=1} END{exit !found}' /tmp/no-match.log
exec setpriv --reuid "$RUN_UID" --regid "$RUN_GID" --clear-groups /bin/bash -es <<'SERVICES'
for sources in /replay/*/SOURCES; do
    cd "$sources"
    cpio --quiet --extract --preserve-modification-time --make-directories < fixture-1.2.obscpio
    rm -- fixture-1.2.obscpio
    /usr/lib/build/runservices --buildroot /
done
SERVICES
CONTAINER

for fmt in zst xz gz; do
    for run in 1 2; do
        attempt="$replay/$fmt-$run"
        if ! bwrap --unshare-all --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
            --symlink usr/lib64 /lib64 --dev /dev --tmpfs /tmp --tmpfs /var/tmp --dir /etc --proc /proc \
            --bind "$attempt" /work --setenv HOME /work/home --setenv LC_ALL C \
            /usr/bin/rpmbuild -ba --define '_topdir /work' /work/SOURCES/fixture.spec > "$attempt/rpmbuild.log" 2>&1; then
            cat "$attempt/rpmbuild.log" >&2
            exit 1
        fi
        bash "$fixture_dir/verify.sh" "$fmt" \
            "$attempt/RPMS/noarch/obsr-buildtime-fixture-1.2-1.noarch.rpm" \
            "$attempt/SRPMS/obsr-buildtime-fixture-1.2-1.src.rpm" > "$attempt/source"
        printf 'verified %s attempt %s: binary RPM payload and SRPM\n' "$fmt" "$run"
    done
    cmp -- "$replay/$fmt-1/source" "$replay/$fmt-2/source"
    sha256sum -- "$replay/$fmt-1/source"
done
