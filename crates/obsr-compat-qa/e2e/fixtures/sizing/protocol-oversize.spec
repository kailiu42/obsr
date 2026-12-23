Name: obsr-protocol-oversize
Version: 1.0
Release: 0
Summary: Worker disk capacity probe
License: MIT
BuildArch: noarch

%description
Hold an allocated file in the RPM build tree long enough to measure peak usage.

%build
payload=$(mktemp "%{_builddir}/obsr-oversize.XXXXXXXX")
trap 'rm -f -- "$payload"' EXIT
dd if=/dev/zero of="$payload" bs=1M count=1280 conv=fsync status=none
blocks=$(stat -c '%%b' -- "$payload")
test "$((blocks * 512))" -ge 1342177280
echo 'OBSR protocol allocated 1280 MiB'
# The worker samples allocated disk blocks every 30 seconds.
sleep 45

%install
install -d %{buildroot}%{_datadir}/%{name}
echo protocol >%{buildroot}%{_datadir}/%{name}/marker

%files
%{_datadir}/%{name}/marker
