Name: @NAME@
Version: 1
Release: 1
Summary: Native KVM acceptance probe
License: MIT
BuildArch: noarch
@TRACKED@

%description
Records the release of the kernel that actually executed the RPM recipe.

%install
release=$(uname -r)
printf 'qa-native-kvm: package=%s release=%s\n' '%{name}' "$release"
# Only the rotation A recipe is held open, so the operator can publish B.
# The driver still waits for this marker and checks A's live state.
sleep @HOLD@
if [ @HOLD@ -gt 0 ]; then
    printf 'qa-native-kvm-held: package=%s release=%s\n' '%{name}' "$(uname -r)"
    sleep 15
fi
install -d "%{buildroot}%{_datadir}/%{name}"
printf '%s\n' "$release" >"%{buildroot}%{_datadir}/%{name}/kernel-release"

%files
%{_datadir}/%{name}
