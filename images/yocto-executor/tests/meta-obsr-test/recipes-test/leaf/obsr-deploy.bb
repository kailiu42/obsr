# SPDX-License-Identifier: MIT
SUMMARY = "Deployment recorded in an sstate manifest"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"
inherit deploy

do_deploy() {
    install -d "${DEPLOYDIR}"
    printf '%s\n' "deploy payload" > "${DEPLOYDIR}/obsr-contract.txt"
}
addtask deploy
