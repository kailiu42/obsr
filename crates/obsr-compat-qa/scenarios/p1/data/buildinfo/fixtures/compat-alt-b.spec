Name: compat-alt-b
Version: 1
Release: 1
Summary: Preferred provider for OBS compatibility tests
License: MIT
BuildArch: noarch
AutoReqProv: no
Provides: compat-choice

%description
The preferred provider of the synthetic compat-choice capability.

%install
install -d %{buildroot}/usr/share/%{name}
echo '%{name}' > %{buildroot}/usr/share/%{name}/fixture

%files
/usr/share/%{name}/fixture
