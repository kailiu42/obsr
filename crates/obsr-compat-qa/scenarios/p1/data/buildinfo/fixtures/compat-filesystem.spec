Name: compat-filesystem
Version: 1
Release: 1
Summary: Synthetic filesystem for OBS compatibility tests
License: MIT
BuildArch: noarch
AutoReqProv: no

%description
Synthetic preinstall dependency with no system files.

%install
install -d %{buildroot}/usr/share/%{name}
echo '%{name}' > %{buildroot}/usr/share/%{name}/fixture

%files
/usr/share/%{name}/fixture
