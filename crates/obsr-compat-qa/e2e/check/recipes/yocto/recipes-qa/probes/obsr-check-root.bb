# SPDX-License-Identifier: MIT
SUMMARY = "Common closure root for inverse recipe check policies"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

inherit deploy

do_deploy() {
    install -d "${DEPLOYDIR}"
    printf '%s\n' 'obsr-check-root deployment' >"${DEPLOYDIR}/obsr-check-root.txt"
}
addtask deploy

do_obsr_report[depends] = "virtual/obsr-policy-a:do_obsr_report obsr-check-a-native:do_obsr_report obsr-check-b:do_obsr_report"
do_obsr_report() {
    :
}
addtask obsr_report after do_deploy
