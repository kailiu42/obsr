# SPDX-License-Identifier: MIT
SUMMARY = "Independent build-time check with target and native variants"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

inherit deploy ptest

PROVIDES:append:class-target = " virtual/obsr-check"
PTEST_ENABLED:class-target = "1"
BBCLASSEXTEND = "native"

obsr_check_pre() {
    touch "${TOPDIR}/${PN}.check-pre"
}

do_check() {
    touch "${TOPDIR}/${PN}.check-body"
}

obsr_check_post() {
    touch "${TOPDIR}/${PN}.check-post"
}
obsr_check_post:append:class-target() {
    bbfatal "target check failed in its post-function"
}

do_check[prefuncs] += "obsr_check_pre"
do_check[postfuncs] += "obsr_check_post"
addtask check

do_compile_ptest() {
    touch "${TOPDIR}/${PN}.ptest-compiled"
}

# The ptest callback needs no compiled program or toolchain.
deltask do_compile

# Run OE's real package QA task without a toolchain or built packages.
# The recipe-level QA callback provides evidence that its body ran.
deltask do_package
deltask do_packagedata
do_package_qa[depends] = ""
do_package_qa[rdeptask] = ""
QADEPENDS = ""
FAKEROOT_QA = ""
WARN_QA:append = " obsr-contract-probe"
QARECIPETEST[obsr-contract-probe] = "obsr_contract_qa_probe"
def obsr_contract_qa_probe(pn, d, messages):
    from pathlib import Path
    Path(d.getVar("TOPDIR"), pn + ".package-qa").touch()

do_deploy() {
    install -d "${DEPLOYDIR}"
    printf '%s\n' "${PN} deployment" > "${DEPLOYDIR}/${PN}.txt"
}
addtask deploy

do_obsr_report() {
    :
}
addtask obsr_report after do_check do_deploy
