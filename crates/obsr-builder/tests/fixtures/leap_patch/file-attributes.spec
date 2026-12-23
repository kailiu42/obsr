# SPDX-License-Identifier: GPL-2.0-or-later
Name:           obsr-file-attributes
Version:        1
Release:        1
Summary:        OBSR RPM file-attribute fixture
License:        GPL-2.0-or-later
BuildRequires:  gcc

%description
A marker file and a subpackage with a program that exits immediately.

%package helper
Summary:        OBSR RPM capability fixture

%description helper
A no-op program used to test RPM capability metadata without using the capability.

%build
printf '%s\n' 'int main(void) { return 0; }' | gcc -x c - -o fixture-helper

%install
install -D -m 0644 /dev/null %{buildroot}%{_datadir}/obsr-file-attributes-note
install -D -m 0755 fixture-helper %{buildroot}%{_bindir}/obsr-file-attributes-helper

%files
%attr(0640,root,root) %{_datadir}/obsr-file-attributes-note

%files helper
%attr(0751,root,root) %caps(cap_net_bind_service=ep) %{_bindir}/obsr-file-attributes-helper
