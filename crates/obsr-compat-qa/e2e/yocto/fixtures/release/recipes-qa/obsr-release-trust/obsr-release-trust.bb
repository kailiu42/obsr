# SPDX-License-Identifier: MIT
SUMMARY = "Public feed trust anchor for the OBSR release acceptance image"
LICENSE = "CLOSED"
SRC_URI = "file://feed-key.asc"
S = "${WORKDIR}"

inherit allarch

do_install() {
    install -d "${D}${sysconfdir}/obsr-release"
    install -m 0644 "${WORKDIR}/feed-key.asc" "${D}${sysconfdir}/obsr-release/feed-key.asc"
}
