Name: compat-rpm-tools
Version: 1
Release: 1
Summary: Synthetic RPM tools for OBS compatibility tests
License: MIT
BuildArch: noarch
AutoReqProv: no

%description
Synthetic support dependency with no system files.

%install
install -d %{buildroot}/usr/share/%{name}
echo '%{name}' > %{buildroot}/usr/share/%{name}/fixture

%files
/usr/share/%{name}/fixture
