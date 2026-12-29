Name:           obsr-check-bad-postcheck
Version:        1.0
Release:        1
Summary:        Deliberately failing OBSR RPM post-build check
License:        MIT
BuildArch:      noarch

%description
A fatal post-build check to install only in the acceptance build root.

%install
mkdir -p %{buildroot}/usr/lib/build/post-build-checks
cat > %{buildroot}/usr/lib/build/post-build-checks/99-obsr-check-policy <<'EOF'
#!/bin/sh
echo 'OBSR_CHECK_POLICY_POSTCHECK_FAIL'
exit 89
EOF
chmod 755 %{buildroot}/usr/lib/build/post-build-checks/99-obsr-check-policy

%files
/usr/lib/build/post-build-checks/99-obsr-check-policy
