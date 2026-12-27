# SPDX-License-Identifier: MIT
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI:append = " file://release-marker.c"
INHIBIT_DEFAULT_DEPS = "0"

do_compile() {
    ${CC} ${CFLAGS} ${LDFLAGS} '-DLEAF_MARKER="${OBSR_PRECISE_LEAF_MARKER}"' \
        "${WORKDIR}/release-marker.c" -o obsr-release-marker
}

do_install:append() {
    install -d "${D}${bindir}"
    install -m 0755 obsr-release-marker "${D}${bindir}/obsr-release-marker"
}
