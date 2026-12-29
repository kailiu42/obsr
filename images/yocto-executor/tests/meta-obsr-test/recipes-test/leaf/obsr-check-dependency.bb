# SPDX-License-Identifier: MIT
SUMMARY = "A cached dependency with an independent test"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"
inherit deploy

do_check() {
    bbfatal "dependency test must not execute"
}
addtask check

do_deploy() {
    install -d "${DEPLOYDIR}"
    echo dependency > "${DEPLOYDIR}/obsr-check-dependency.txt"
}
addtask deploy after do_check
