#!/usr/bin/perl
use strict;
use warnings;
use B qw(SVf_IOK SVf_POK svref_2object);
use Build;
use Build::Rpm;
use Build::Deb;
use Build::Apk;
use Encode qw(encode_utf8);
use JSON::PP;
use MIME::Base64 qw(decode_base64 encode_base64);
use POSIX qw(SIGALRM);

my $json = JSON::PP->new->utf8->canonical;
my %spec_profiles = (
  default => [0, 0, 0],
  backend => [1, 1, 0],
  full => [1, 1, 1],
  description => [0, 0, 1],
  conflicts => [0, 1, 0],
  'unfiltered-prereqs' => [1, 0, 0],
);
my $spec_case_seconds = 5;
my $spec_cache_configs = 16;
my $spec_max_include_bytes = 100_000;
my $recipe_case_seconds = 10;
my $batch_case_timeout = "oracle case timed out\n";
my %spec_configs;
my %registered_configs;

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

sub spec_error {
  my ($error) = @_;
  chomp $error;
  return $error;
}

sub json_text {
  return defined($_[0]) && !ref($_[0]) && (svref_2object(\$_[0])->FLAGS & SVf_POK);
}

sub spec_bytes {
  my ($encoded) = @_;
  die "invalid spec case request\n" unless json_text($encoded) && utf8::downgrade($encoded, 1);
  my $decoded = decode_base64($encoded);
  die "invalid spec case request\n" unless encode_base64($decoded, '') eq $encoded;
  return $decoded;
}

sub package_filename {
  my ($name) = @_;
  return $name !~ m{[/\x00]} && $name ne '' && $name ne '.' && $name ne '..';
}

sub new_spec_config {
  my ($configs) = @_;
  die "invalid spec case request\n" unless ref($configs) eq 'ARRAY';
  my @layers = map { spec_bytes($_) } @$configs;
  return {input => Build::combine_configs(@layers), arches => {}};
}

sub register_spec_config {
  my ($case) = @_;
  my $name = $case->{config_set};
  die "invalid spec config set declaration\n" unless keys(%$case) == 2 && json_text($name) &&
     keys(%registered_configs) < $spec_cache_configs && !exists($registered_configs{$name});
  $registered_configs{$name} = new_spec_config($case->{configs});
}

sub prepare_spec {
  my ($case) = @_;
  my $timeout = $spec_case_seconds;
  if (exists $case->{timeout_seconds}) {
    $timeout = $case->{timeout_seconds};
    die "invalid spec case request\n" unless defined($timeout) && !ref($timeout) &&
      (svref_2object(\$timeout)->FLAGS & SVf_IOK) && $timeout >= 1 && $timeout <= 600;
  }
  die "invalid spec case request\n" unless ref($case->{arches}) eq 'ARRAY' &&
    @{$case->{arches}};
  my %arches;
  for my $arch (@{$case->{arches}}) {
    die "invalid spec case request\n" unless json_text($arch);
    die "duplicate arch $arch\n" if $arches{$arch}++;
  }
  my $profiles = $case->{profiles} // ['default'];
  die "invalid spec case request\n" unless ref($profiles) eq 'ARRAY' && @$profiles;
  my %profiles;
  for my $profile (@$profiles) {
    die "invalid spec case request\n" unless json_text($profile) && exists($spec_profiles{$profile});
    die "duplicate profile $profile\n" if $profiles{$profile}++;
  }
  my $input = spec_bytes($case->{input});
  my $includes = $case->{includes} // {};
  die "invalid spec case request\n" unless ref($includes) eq 'HASH';
  my %includes;
  for my $name (keys %$includes) {
    die "invalid spec case request\n" unless package_filename($name);
    $includes{encode_utf8($name)} = spec_bytes($includes->{$name});
  }
  my $sizes;
  if (defined(my $manifest = $case->{include_sizes})) {
    die "invalid spec case request\n" unless ref($manifest) eq 'HASH';
    $sizes = {};
    for my $name (keys %$manifest) {
      my $size = $manifest->{$name};
      die "invalid spec case request\n" unless package_filename($name) &&
        defined($size) && !ref($size) && (svref_2object(\$size)->FLAGS & SVf_IOK) && $size >= 0;
      $sizes->{encode_utf8($name)} = $size;
    }
  }
  my %metadata;
  for my $key (qw(recipe_name obspackage buildflavor)) {
    next unless defined $case->{$key};
    die "invalid spec case request\n" unless json_text($case->{$key});
    $metadata{$key} = encode_utf8($case->{$key});
  }

  # Compile identical project config inputs once in the parent, even when they
  # are used for several profiles. Spec parsing never mutates the parent's copy.
  local $SIG{ALRM} = sub { die "spec case timed out\n" };
  alarm($spec_case_seconds);
  my $configs = eval {
    my $cached;
    if (defined(my $set = $case->{config_set})) {
      die "invalid spec case request\n" if !json_text($set) || defined($case->{configs}) ||
        !exists($registered_configs{$set});
      $cached = $registered_configs{$set};
    } else {
      die "invalid spec case request\n" unless ref($case->{configs}) eq 'ARRAY';
      my $key = $json->encode($case->{configs});
      if (!exists $spec_configs{$key}) {
        %spec_configs = () if keys(%spec_configs) >= $spec_cache_configs;
        $spec_configs{$key} = new_spec_config($case->{configs});
      }
      $cached = $spec_configs{$key};
    }
    for my $arch (@{$case->{arches}}) {
      next if exists $cached->{arches}{$arch};
      ($cached->{arches}{$arch}) = read_config($arch, $cached->{input});
    }
    $cached->{arches};
  };
  my $error = $@;
  alarm(0);
  die $error unless $configs;
  return ({
    arches => $case->{arches}, profiles => $profiles,
    timeout_seconds => $timeout,
    input => $input, includes => \%includes, include_sizes => $sizes, %metadata,
  }, $configs);
}

sub canonical_spec_value {
  my ($value) = @_;
  return undef unless defined($value);
  return [map { canonical_spec_value($_) } @$value] if ref($value) eq 'ARRAY';
  return {map { $_ => canonical_spec_value($value->{$_}) } keys %$value} if ref($value) eq 'HASH';
  die "unexpected spec value type: " . ref($value) . "\n" if ref($value);
  return bytes($value);
}

sub canonical_spec {
  my ($spec) = @_;
  my %result;
  # Preserve every upstream key so new data cannot disappear from comparisons.
  for my $field (keys %$spec) {
    my $value = $spec->{$field};
    if ($field =~ /\A(?:configdependent|multiversion|nativebuild|nouseforbuild)\z/) {
      $result{$field} = 1 if $value;
    } elsif ($field eq 'remoteassets') {
      $result{$field} = [map {
        my $asset = $_;
        +{map { $_ => canonical_spec_value($asset->{$_}) }
          grep { defined($asset->{$_}) || !/\A(?:url|digest|file|finalfile)\z/ } keys %$asset}
      } @$value];
    } else {
      $result{$field} = canonical_spec_value($value);
    }
  }
  return \%result;
}

sub package_include_callback {
  my ($includes, $sizes) = @_;
  my $manifest = $sizes // $includes;
  my %aliases;
  if (exists $manifest->{_service}) {
    for my $name (sort keys %$manifest) {
      $aliases{$1} = $name if $name =~ /\A_service:.*:([^:]*)\z/s;
    }
  }
  return sub {
    my ($name) = @_;
    return undef unless defined $name;
    $name =~ s{.*/}{}s;
    if ($name ne '_service') {
      if (exists $aliases{$name}) {
        $name = $aliases{$name};
      } elsif (%aliases && $name =~ /\A_service:.*:/s) {
        return undef;
      }
    }
    return undef if $name eq '' || $name eq '0';
    return undef if $sizes && (!exists($sizes->{$name}) || $sizes->{$name} > $spec_max_include_bytes);
    my $data = $includes->{$name};
    return defined($data) && length($data) <= $spec_max_include_bytes ? $data : undef;
  };
}

sub dump_spec {
  my ($case, $configs) = @_;
  my %result;
  # Resolve against the package manifest, never against the host filesystem.
  local $Build::Rpm::includecallback =
    package_include_callback($case->{includes}, $case->{include_sizes});
  for my $arch (@{$case->{arches}}) {
    my $conf = $configs->{$arch};
    local $conf->{obspackage} = $case->{obspackage};
    local $conf->{buildflavor} = $case->{buildflavor};
    local $conf->{warnings} = 1;
    for my $profile (@{$case->{profiles}}) {
      my $description;
      (local $Build::Rpm::unfilteredprereqs, local $Build::Rpm::conflictdeps, $description) =
        @{$spec_profiles{$profile}};
      my @warnings;
      local $SIG{__WARN__} = sub {
        my ($warning) = @_;
        if ($warning =~ /\A(warning: .*)\n\z/s) {
          $warning = $1;
          $warning =~ s/\A(warning: spec file parser(?: line [0-9]+)?: gsub macro: ).*\z/${1}invalid pattern/s;
          push @warnings, bytes($warning);
        } else {
          print STDERR $warning;
        }
      };
      open my $spec, '<', \$case->{input} or die "open in-memory spec: $!\n";
      my $parsed = Build::Rpm::parse($conf, $spec,
        recipename => $case->{recipe_name}, withdescription => $description);
      $result{$arch}{$profile} = {result => canonical_spec($parsed), warnings => \@warnings};
    }
  }
  return \%result;
}

sub fork_spec {
  my ($case, $configs) = @_;
  my $pid = open(my $child, '-|');
  die "fork spec case: $!\n" unless defined $pid;
  if ($pid == 0) {
    # Default signal handling interrupts a hung regex or an include loop even
    # when Perl would not deliver a deferred exception to an alarm handler.
    local $SIG{ALRM} = 'DEFAULT';
    alarm($case->{timeout_seconds});
    my $result = eval { dump_spec($case, $configs) };
    print $json->encode($result ? {result => $result} : {error => spec_error($@)});
    exit;
  }
  my $output = do { local $/; <$child> };
  if (!close $child) {
    return {error => 'spec case timed out'} if ($? & 127) == SIGALRM;
    return {error => 'spec case subprocess failed'};
  }
  return $json->decode($output);
}

sub canonical_recipe_value {
  my ($value) = @_;
  return undef unless defined($value);
  return [map { canonical_recipe_value($_) } @$value] if ref($value) eq 'ARRAY';
  return {map { $_ => canonical_recipe_value($value->{$_}) }
    grep { defined($value->{$_}) } keys %$value} if ref($value) eq 'HASH';
  die "unexpected recipe value type: " . ref($value) . "\n" if ref($value);
  return bytes($value);
}

sub parse_recipe {
  my ($config, $path, $input, $batch) = @_;
  my $buildtype = Build::recipe2buildtype($path);
  my $value = {buildtype => $buildtype};
  # In --batch the existing alarm bounds the whole request, not each recipe.
  my $timeout = $batch ? $batch_case_timeout : "recipe case timed out\n";
  my $parsed = eval {
    local $SIG{__WARN__} = sub {};
    local $SIG{ALRM} = sub { die $timeout };
    alarm($recipe_case_seconds) unless $batch;
    my $copy = $input;
    my $parsed = Build::parse_typed($config, \$copy, $buildtype);
    alarm(0) unless $batch;
    $parsed;
  };
  alarm(0) unless $batch;
  if ($@) {
    # Match timeout(1) for directory cases. Batch callers own their alarm.
    exit 124 if !$batch && $@ eq $timeout;
    die $@ if $@ eq $timeout;
    $value->{died} = JSON::PP::true;
  } else {
    $value->{result} = canonical_recipe($parsed);
  }
  return $value;
}

# Undefined top-level values and asset fields are omitted; array elements keep
# their position as null. Every other upstream key is preserved.
sub canonical_recipe {
  my ($parsed) = @_;
  return undef unless defined($parsed);
  return {map { $_ => canonical_recipe_value($parsed->{$_}) }
    grep { defined($parsed->{$_}) } keys %$parsed};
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

sub compare_binary_versions {
  my ($line) = @_;
  my ($binarytype, $left, $right) = split(/\t/, $line, 3);
  die "invalid version line: $line\n" unless defined $right;
  # Match Build.pm's dispatch for dependency comparisons.
  return sign(
    $binarytype eq 'deb' ? Build::Deb::verscmp($left, $right, 1)
    : $binarytype eq 'apk' ? Build::Apk::verscmp($left, $right, 1)
    : Build::Rpm::verscmp($left, $right, 1)
  );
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
  my ($kind, $case, $batch) = @_;
  if ($kind eq 'spec') {
    my ($prepared, $configs) = prepare_spec($case);
    my $response = fork_spec($prepared, $configs);
    die "$response->{error}\n" if exists $response->{error};
    return $response->{result};
  }
  my $input = defined($case->{input}) ? decode_base64($case->{input}) : undef;
  my @layers = map { decode_base64($_) } @{$case->{configs} || []};
  my $recipe_paths = $kind eq 'recipe' ? $case->{recipe_paths} : undef;
  my @recipe_inputs = $recipe_paths ? map { decode_base64($_) } @{$case->{inputs}} : ();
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
    } elsif ($kind eq 'recipe') {
      my ($config) = read_config($arch, Build::combine_configs(@layers));
      $result{$arch} = $recipe_paths
        ? {recipes => [map { parse_recipe($config, $recipe_paths->[$_], $recipe_inputs[$_], $batch) }
            0 .. $#$recipe_paths]}
        : parse_recipe($config, $case->{recipe_path}, $input, $batch);
    } elsif ($kind eq 'version') {
      $result{$arch} = $case->{binary_versions}
        ? {results => [map { compare_binary_versions($_) } lines($input)]}
        : {comparisons => [map { compare_versions($_) } lines($input)]};
    } elsif ($kind eq 'rich') {
      $result{$arch} = {deps => [map { rich_dep($_) } lines($input)]};
    } else {
      die "unknown recipe kind: $kind\n";
    }
  }
  return \%result;
}

my $kind = $ARGV[0] // '';
if ($kind eq '--batch') {
  # One request per line; each answer is one line on a private copy of
  # STDOUT, so upstream prints cannot corrupt the protocol stream.
  open(my $protocol, '>&', \*STDOUT) or die "dup stdout: $!";
  open(STDOUT, '>&', \*STDERR) or die "redirect stdout: $!";
  $protocol->autoflush(1);
  $SIG{TERM} = sub { exit 143 };
  print $protocol $json->encode({ready => 1, protocol => 2}), "\n";
  while (my $line = <STDIN>) {
    my $request = eval { $json->decode($line) };
    my $answer;
    if (!$request) {
      $answer = {id => undef, failure => bytes("bad request: $@")};
    } else {
      my $result = eval {
        local $SIG{ALRM} = sub { die $batch_case_timeout };
        alarm 5;
        my $value = evaluate($request->{kind}, $request, 1);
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

if ($kind eq '--spec-batch') {
  $| = 1;
  while (defined(my $line = <STDIN>)) {
    my $case = eval { $json->decode($line) };
    if (ref($case) eq 'HASH' && !exists($case->{id}) && exists($case->{config_set})) {
      register_spec_config($case);
      next;
    }
    my $id = ref($case) eq 'HASH' ? $case->{id} : undef;
    $id = undef unless json_text($id);
    my $response = eval {
      die "invalid spec case request\n" unless defined $id;
      my ($prepared, $configs) = prepare_spec($case);
      fork_spec($prepared, $configs);
    };
    $response = {error => spec_error($@)} unless $response;
    print $json->encode({id => $id, %$response}), "\n";
  }
  exit;
}

my $case = $json->decode(do { local $/; <STDIN> });
print $json->encode(evaluate($kind, $case)), "\n";
