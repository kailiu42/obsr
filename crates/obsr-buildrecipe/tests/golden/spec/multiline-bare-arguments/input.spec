Name: macro-subpackages
Version: 1
Release: 1

%define emit(l:) %package -n %{-l*}runtime
%define bare_list \
%emit -l omitted- \
%emit -l ignored-
%define braced_list \
%{emit -l first-} \
%{emit -l second-}
%define emit_positional() %{nil}\
%package -n positional-%{3}
%define captured \
text 10% ready %emit_positional ignored \
discarded

%{bare_list}
%{braced_list}
%emit -l single-
%{captured}
