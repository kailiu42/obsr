# SPDX-License-Identifier: GPL-2.0-or-later
%global debug_package %{nil}
%global _buildhost obsr-native-pod.invalid
%global source_date_epoch_from_changelog 0
%global use_source_date_epoch_as_buildtime 1
%global clamp_mtime_to_source_date_epoch 1
%global build_mtime_policy clamp_to_source_date_epoch
%global _binary_payload w9.gzdio

Name:           obsr-native-pod-caps
Version:        1
Release:        1
Summary:        Read-only file capability conformance fixture
License:        GPL-2.0-or-later
ExclusiveArch:  x86_64
BuildRequires:  gcc
BuildRequires:  glibc-devel-static

%description
Two identical programs that print selected fields from their own proc status.
One carries a file capability, and the other is the uncapped control.

%build
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1704067200
cat > status.c <<'EOF'
#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char *const fields[] = {
        "Uid:", "Gid:", "Groups:", "NoNewPrivs:", "Seccomp:",
        "CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"
    };
    char line[4096];
    FILE *status = fopen("/proc/self/status", "r");
    if (!status)
        return 1;
    while (fgets(line, sizeof line, status)) {
        for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
            if (strncmp(line, fields[i], strlen(fields[i])) == 0 && fputs(line, stdout) == EOF) {
                fclose(status);
                return 1;
            }
        }
    }
    int error = ferror(status);
    return fclose(status) != 0 || error || fflush(stdout) != 0;
}
EOF
gcc -std=c11 -O2 -Wall -Wextra -Werror -static -fno-ident -no-pie \
    -Wl,--build-id=none -o status status.c

%install
install -D -m 0755 status %{buildroot}%{_bindir}/obsr-native-pod-capped
install -D -m 0755 status %{buildroot}%{_bindir}/obsr-native-pod-control
touch -d '@1704067200' %{buildroot}%{_bindir}/obsr-native-pod-capped \
    %{buildroot}%{_bindir}/obsr-native-pod-control

%files
%attr(0755,root,root) %caps(cap_chown=ep) %{_bindir}/obsr-native-pod-capped
%attr(0755,root,root) %{_bindir}/obsr-native-pod-control

%changelog
* Mon Jan 01 2024 OBSR Compatibility QA
- Initial fixed offline fixture.
