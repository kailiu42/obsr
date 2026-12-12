Name: compat-shell
Version: 1
Release: 1
Summary: Synthetic shell for OBS compatibility tests
License: MIT
BuildArch: noarch
AutoReqProv: no

%description
Synthetic required dependency with no system files.

%install
install -d %{buildroot}/usr/share/%{name}
echo '%{name}' > %{buildroot}/usr/share/%{name}/fixture

%files
/usr/share/%{name}/fixture
