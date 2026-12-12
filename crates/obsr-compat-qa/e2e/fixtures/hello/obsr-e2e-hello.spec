Name:           obsr-e2e-hello
Version:        1.0
Release:        0
Summary:        OBSR end-to-end test package
License:        GPL-2.0-or-later
BuildArch:      noarch
Source0:        hello.sh

%description
A small package for the OBSR end-to-end test.

%prep

%build

%install
install -D -m 0755 %{SOURCE0} %{buildroot}%{_bindir}/obsr-e2e-hello
sed -i 's/@VERSION@/%{version}/g' %{buildroot}%{_bindir}/obsr-e2e-hello

%files
%{_bindir}/obsr-e2e-hello
