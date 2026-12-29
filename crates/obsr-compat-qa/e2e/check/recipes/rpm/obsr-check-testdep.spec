Name:           obsr-check-testdep
Version:        1.0
Release:        1
Summary:        OBSR check probe build dependency
License:        MIT
BuildArch:      noarch

%description
A build dependency selected by the check probe's default RPM conditional.

%install
mkdir -p %{buildroot}%{_bindir}
cat > %{buildroot}%{_bindir}/obsr-check-testdep <<'EOF'
#!/bin/sh
echo 'OBSR_CHECK_POLICY_RPM_DEP_USED'
EOF
chmod 755 %{buildroot}%{_bindir}/obsr-check-testdep

%files
%{_bindir}/obsr-check-testdep
