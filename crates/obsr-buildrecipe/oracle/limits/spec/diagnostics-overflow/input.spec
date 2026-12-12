Name: diagnostics-overflow
%define one %(ignored)
%define eight %{one}%{one}%{one}%{one}%{one}%{one}%{one}%{one}
%define sixtyfour %{eight}%{eight}%{eight}%{eight}%{eight}%{eight}%{eight}%{eight}
%define many %{sixtyfour}%{sixtyfour}%{sixtyfour}%{sixtyfour}
%many
%many
%many
%many
%many
%many
%many
%many
%many
%many
%many
%many
%many
%many
%many
%many
%many
BuildRequires: kept
