Name:           @PACKAGE@
Version:        1
Release:        0
Summary:        Disposable per-build Pod lifecycle fixture
License:        MIT
Source0:        probe.c
BuildRequires:  gcc

%description
A short package build with a bounded resource or lifetime probe.

%prep
%setup -q -c -T

%build
case '@CASE@' in
    oom|disk)
        cc -O2 -Wall -Wextra -Werror -o probe %{SOURCE0}
        case '@CASE@' in
            oom) ./probe memory ;;
            disk) ./probe disk ;;
        esac
        ;;
    hold)
        echo 'obsr-pod-worker: holding live build'
        sleep 150
        ;;
    *) exit 2 ;;
esac

%install
mkdir -p %{buildroot}%{_datadir}/%{name}
printf 'pod-worker fixture 1\n' > %{buildroot}%{_datadir}/%{name}/built

%files
%{_datadir}/%{name}
