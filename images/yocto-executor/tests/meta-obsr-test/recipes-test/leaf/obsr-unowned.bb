# SPDX-License-Identifier: MIT
SUMMARY = "Invalid deployment outside the sstate manifest"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

do_obsr_report() {
    install -d "${DEPLOY_DIR}"
    printf '%s\n' "unowned" > "${DEPLOY_DIR}/not-in-a-manifest.txt"
}
addtask obsr_report
