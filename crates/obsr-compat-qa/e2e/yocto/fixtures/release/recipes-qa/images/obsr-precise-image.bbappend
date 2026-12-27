# SPDX-License-Identifier: MIT
# Overlay on fixtures/precise/base. Keep the leaf package in the old image and
# retain the package manager database for the upgrade test.
IMAGE_FEATURES:append = " package-management ssh-server-dropbear"
IMAGE_INSTALL:append = " kernel-image obsr-release-trust"
IMAGE_FSTYPES:append = " ext4"

inherit create-spdx
