# SPDX-License-Identifier: GPL-2.0-or-later
# The Worker scans the original recipe. RPM must not parse an Obs: line as a tag.
%if 0
@DIRECTIVE@
%endif
Name:           obsr-e2e-project-cert
Version:        1
Release:        1
Summary:        OBSR project certificate contract fixture
License:        GPL-2.0-or-later
BuildArch:      noarch

%description
Checks the project certificate in the RPM source directory.

%prep

%build
certificate='%{_sourcedir}/_projectcert.crt'
expectation='@EXPECTATION@'
case "$expectation" in
    present|conflict)
        test -f "$certificate" && test ! -L "$certificate" || exit 1
        checksum=$(sha256sum < "$certificate") || exit 1
        digest=${checksum%%%% *}
        if [ "$expectation" = present ]; then
            printf 'OBSR_PROJECT_CERT_SHA256=%%s\n' "$digest"
        else
            tracked_checksum=$(printf 'tracked source file' | sha256sum) || exit 1
            test "$checksum" = "$tracked_checksum" || exit 1
            printf 'OBSR_PROJECT_CERT_CONFLICT=%%s\n' "$digest"
        fi
        ;;
    absent)
        test ! -e "$certificate" && test ! -L "$certificate" || exit 1
        printf 'OBSR_PROJECT_CERT_ABSENT\n'
        ;;
    *)
        printf 'Unknown project certificate expectation: %%s\n' "$expectation" >&2
        exit 1
        ;;
esac

%install
install -d '%{buildroot}%{_datadir}/%{name}'
printf 'OBSR project certificate fixture\n' > '%{buildroot}%{_datadir}/%{name}/marker.txt'

%files
%{_datadir}/%{name}
