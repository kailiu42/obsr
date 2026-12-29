%bcond_without tests
Name:           obsr-check-probe
Version:        1.0
Release:        1
Summary:        OBSR recipe check acceptance probe
License:        MIT
BuildArch:      noarch
Source0:        obsr-check-probe
Source1:        run-check
%if %{with tests}
BuildRequires:  obsr-check-testdep
%endif

%description
A check-policy probe with an executable payload.

%prep

%build
%if %{with tests}
obsr-check-testdep
%else
echo 'OBSR_CHECK_POLICY_RPM_DEP_OMITTED'
%endif

%install
install -Dm755 %{SOURCE0} %{buildroot}%{_bindir}/obsr-check-probe

# BEGIN CHECK
%check
sh %{SOURCE1} %{SOURCE0}
# END CHECK

%files
%{_bindir}/obsr-check-probe
