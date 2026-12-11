#!/bin/sh
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1700000000
for version in 1 2; do
    rpmbuild -bb \
        --define "_topdir $work" \
        --define '_buildhost localhost' \
        --define 'use_source_date_epoch_as_buildtime 1' \
        --define 'clamp_mtime_to_source_date_epoch 1' \
        --define "fixture_version $version" \
        fixture.spec
    cp "$work/RPMS/noarch/obsr-repostore-fixture-$version-1.noarch.rpm" "./fixture-$version.rpm"
done
