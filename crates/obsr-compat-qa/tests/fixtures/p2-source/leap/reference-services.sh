#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Runs only inside the pinned upstream OBS backend container without networking.
set -euo pipefail
rpmkeys --checksig /replay/rpms/*.rpm
rpm -e obs-service-obs_scm obs-service-tar_scm obs-service-obs_scm-common
rpm -U /replay/rpms/*.rpm
rpm -q build cpio obs-service-tar obs-service-obs_scm-common obs-service-recompress gzip xz zstd python313-base python313-PyYAML python313-python-dateutil
exec setpriv --reuid "$RUN_UID" --regid "$RUN_GID" --clear-groups /bin/bash -es <<'SERVICES'
cd /replay/attempt/SOURCES
cpio --quiet --extract --preserve-modification-time --make-directories < dracut-059+suse.732.g39fc900f5.obscpio
rm -- dracut-059+suse.732.g39fc900f5.obscpio
/usr/lib/build/runservices --buildroot /
SERVICES
