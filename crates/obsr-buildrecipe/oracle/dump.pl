#!/usr/bin/perl
use strict;
use warnings;
use Build;
use Build::Rpm;
use Build::Deb;
use Build::Apk;
use Encode qw(encode_utf8);
use JSON::PP;
use MIME::Base64 qw(decode_base64);

my $json = JSON::PP->new->utf8->canonical;

sub bytes {
  return [unpack('C*', $_[0])];
}

sub bytes_list {
  return [map { bytes($_) } @{$_[0]}];
}

sub entries {
  my ($map, $encode) = @_;
  return [map { [bytes($_), $encode->($map->{$_})] } sort keys %$map];
}

sub read_config {
  my ($arch, $config) = @_;
  my @warnings;
  my $conf;
  {
    local $SIG{__WARN__} = sub {
      my ($warning) = @_;
      if ($warning =~ /\Aunknown keyword in config: (.*)\n\z/s) {
        push @warnings, bytes("unknown keyword in config: $1");
      } else {
        print STDERR $warning;
      }
    };
    my @lines = split("\n", $config, -1);
    pop @lines if @lines && $config =~ /\n\z/;
    $conf = Build::read_config(encode_utf8($arch), \@lines);
  }
  return ($conf, \@warnings);
}

sub canonical_config {
  my ($conf, $warnings) = @_;
  my %out = (warnings => $warnings);
  for my $field (qw(arch type binarytype rawmacros release buildengine cicntstart
      releaseprg releasesuffix target hostarch singleexport parse_error)) {
    $out{$field} = bytes($conf->{$field}) if defined $conf->{$field};
  }
  for my $field (qw(macros preinstall vminstall required support keep prefer ignore
      conflict runscripts ignorerebuild alsonative onlynative repotype patterntype
      constraint expandflags buildflags publishflags repourl registryurl assetsurl
      publishfilter release@ modules)) {
    $out{$field} = bytes_list($conf->{$field}) if defined $conf->{$field};
  }
  for my $field (qw(substitute fileprovides exportfilter conflicth)) {
    $out{$field} = entries($conf->{$field}, \&bytes_list);
  }
  for my $field (qw(preferh ignoreh order)) {
    $out{$field} = entries($conf->{$field}, sub { 1 });
  }
  $out{optflags} = entries($conf->{optflags}, \&bytes);
  $out{substitute_vers} = entries($conf->{substitute_vers}, sub {
    my @tokens = @{$_[0]};
    my @pairs;
    while (@tokens) {
      my ($name, $keep_version) = splice(@tokens, 0, 2);
      push @pairs, [bytes($name), $keep_version ? JSON::PP::true : JSON::PP::false];
    }
    return \@pairs;
  });
  for my $class (qw(expand build publish)) {
    my %flags;
    for my $flag (@{$conf->{"${class}flags"}}) {
      if ($flag =~ /\A([^:]+):(.*)\z/s) {
        $flags{$1} = bytes($2);
      } else {
        $flags{$flag} = 1;
      }
    }
    $out{"${class}flag_values"} = entries(\%flags, sub { $_[0] });
  }
  return \%out;
}

sub expand_line {
  my ($line, $macros, $args) = @_;
  my $conf = {parsing_config => 1};
  my $output = Build::Rpm::expandmacros($conf, $line, $macros, $args);
  return defined $conf->{parse_error} ? {error => bytes($conf->{parse_error})}
    : {output => bytes($output)};
}

sub lines {
  my ($text) = @_;
  my @lines = split("\n", $text, -1);
  pop @lines if @lines && $lines[-1] eq '';
  return @lines;
}

sub sign {
  my ($order) = @_;
  return $order <=> 0;
}

sub compare_versions {
  my ($line) = @_;
  my ($left, $right) = split(/\t/, $line, 2);
  die "version line without a tab\n" unless defined $right;
  return {
    rpm => sign(Build::Rpm::verscmp($left, $right)),
    rpm_dependency => sign(Build::Rpm::verscmp($left, $right, 1)),
    deb => sign(Build::Deb::verscmp($left, $right)),
    apk => sign(Build::Apk::verscmp($left, $right)),
  };
}

my @rich_ops = (undef, 'and', 'or', 'if', 'unless', 'else', 'with', 'without');

sub rich_tree {
  my ($node) = @_;
  return {atom => bytes($node->[1])} unless $node->[0];
  my $op = $rich_ops[$node->[0]];
  die "unexpected rich operator $node->[0]\n" unless defined $op && $op ne 'else';
  return {op => $op, args => [map { rich_tree($_) } @$node[1 .. $#$node]]};
}

sub rich_dep {
  my ($line) = @_;
  my $tree = Build::Rpm::parse_rich_dep($line);
  return {
    tree => $tree ? rich_tree($tree) : undef,
    testcase => bytes(Build::Rpm::testcaseformat($line)),
  };
}

sub evaluate {
  my ($kind, $case) = @_;
  my $input = decode_base64($case->{input});
  my @layers = map { decode_base64($_) } @{$case->{configs} || []};
  my %result;
  die "at least one architecture is required\n" unless @{$case->{arches} || []};
  for my $arch (@{$case->{arches}}) {
    die "duplicate architecture $arch\n" if exists $result{$arch};
    if ($kind eq 'prjconf') {
      my $input_config = @layers ? Build::combine_configs(@layers, $input) : $input;
      my ($config, $warnings) = read_config($arch, $input_config);
      my $value = {config => canonical_config($config, $warnings)};
      if ($case->{probe_macros}) {
        my (%macros, %args);
        Build::Rpm::initmacros($config, \%macros, \%args);
        for my $name (sort keys %macros) {
          next if exists $args{$name};
          my (%probe_macros, %probe_args);
          %probe_macros = %macros;
          %probe_args = %args;
          $value->{probes}->{$name} = expand_line('%{' . $name . '}', \%probe_macros, \%probe_args);
        }
      }
      $result{$arch} = $value;
    } elsif ($kind eq 'macros') {
      my ($config) = read_config($arch, '');
      my (%macros, %args);
      Build::Rpm::initmacros($config, \%macros, \%args);
      my @lines = split("\n", $input, -1);
      pop @lines if @lines && $lines[-1] eq '';
      $result{$arch} = {lines => [map { expand_line($_, \%macros, \%args) } @lines]};
    } elsif ($kind eq 'expand') {
      my ($config) = read_config($arch, Build::combine_configs(@layers));
      open my $repo, '<', \$input or die "open in-memory repository: $!";
      Build::readdeps($config, undef, $repo);
      my @responses;
      for my $request (@{$case->{requests}}) {
        my @native;
        my @prefix = $case->{extract_native} ? ('--extractnative--', \@native) : ();
        my ($ok, @result) = Build::expand($config, @prefix, map { encode_utf8($_) } @$request);
        push @responses, $ok
          ? {packages => bytes_list(\@result), native => bytes_list(\@native)}
          : {diagnostics => bytes_list(\@result)};
      }
      $result{$arch} = {requests => \@responses};
    } elsif ($kind eq 'version') {
      $result{$arch} = {comparisons => [map { compare_versions($_) } lines($input)]};
    } elsif ($kind eq 'rich') {
      $result{$arch} = {deps => [map { rich_dep($_) } lines($input)]};
    } else {
      die "unknown recipe kind: $kind\n";
    }
  }
  return \%result;
}

if (($ARGV[0] // '') eq '--batch') {
  # One request per line; each answer is one line on a private copy of
  # STDOUT, so upstream prints cannot corrupt the protocol stream.
  open(my $protocol, '>&', \*STDOUT) or die "dup stdout: $!";
  open(STDOUT, '>&', \*STDERR) or die "redirect stdout: $!";
  $protocol->autoflush(1);
  $SIG{TERM} = sub { exit 143 };
  print $protocol $json->encode({ready => 1, protocol => 1}), "\n";
  while (my $line = <STDIN>) {
    my $request = eval { $json->decode($line) };
    my $answer;
    if (!$request) {
      $answer = {id => undef, failure => bytes("bad request: $@")};
    } else {
      my $result = eval {
        local $SIG{ALRM} = sub { die "oracle case timed out\n" };
        alarm 5;
        my $value = evaluate($request->{kind}, $request);
        alarm 0;
        $value;
      };
      alarm 0;
      $answer = defined $result ? {id => $request->{id}, result => $result}
        : {id => $request->{id}, failure => bytes($@ || 'unknown failure')};
    }
    print $protocol $json->encode($answer), "\n";
  }
  exit 0;
}

my ($kind) = @ARGV;
my $case = $json->decode(do { local $/; <STDIN> });
print $json->encode(evaluate($kind, $case)), "\n";
