# SPDX-License-Identifier: MIT
SUMMARY = "A build-time check whose output is consumed by deployment"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

inherit deploy

do_check[cleandirs] = "${D}/obsr-check-output"
do_check() {
    printf '%s\n' "check-generated deployment" > "${D}/obsr-check-output/result.txt"
}
addtask check

# The deployment succeeds even without this optional file. Skipping the
# producer would silently remove an artifact from an otherwise successful build.
do_deploy() {
    if [ -f "${D}/obsr-check-output/result.txt" ]; then
        install -Dm644 "${D}/obsr-check-output/result.txt" "${DEPLOYDIR}/obsr-check-artifact.txt"
    fi
}
addtask deploy after do_check
