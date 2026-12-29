# SPDX-License-Identifier: MIT
SUMMARY = "Other side of the inverse check-policy test"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

inherit deploy

OBSR_PROBE_FAIL_B ?= "0"
OBSR_PROBE_NATIVE_SKIP_B ?= "0"

do_test() {
    printf 'OBSR_YOCTO_ENTER %s\n' "${PN}"
    if [ "${OBSR_PROBE_FAIL_B}" = 1 ]; then
        printf 'OBSR_YOCTO_FAIL %s\n' "${PN}"
        exit 87
    fi
}
addtask test

python () {
    if d.getVar("OBSR_PROBE_NATIVE_SKIP_B") == "1":
        d.setVarFlag("do_test", "noexec", "1")
}

do_deploy() {
    install -d "${DEPLOYDIR}"
    printf '%s\n' "${PN} deployment" >"${DEPLOYDIR}/${PN}.txt"
}
addtask deploy

do_obsr_report() {
    :
}
addtask obsr_report after do_test do_deploy
