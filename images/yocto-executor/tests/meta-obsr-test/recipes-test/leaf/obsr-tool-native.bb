# SPDX-License-Identifier: MIT
SUMMARY = "Tiny native executable with a workspace-relative input and absolute runpath"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"
inherit deploy native

do_deploy() {
    install -d "${DEPLOYDIR}" "${B}"
    printf '%s\n' 'int main(void) { return 0; }' > "${B}/probe.c"
    ${BUILD_CC} -Wl,--enable-new-dtags,-rpath,"${B}" \
        -o "${DEPLOYDIR}/obsr-native-probe" "${B}/probe.c"
}
addtask deploy
