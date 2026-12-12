Name: compat-devel
Version: 1
Release: 1
Summary: Synthetic development headers for OBS compatibility tests
License: MIT
BuildArch: noarch
AutoReqProv: no
Requires: compat-ignored

%description
Synthetic dependency with a deliberately unsatisfied requirement.

%install
install -d %{buildroot}/usr/share/%{name}
echo '%{name}' > %{buildroot}/usr/share/%{name}/fixture

%files
/usr/share/%{name}/fixture
