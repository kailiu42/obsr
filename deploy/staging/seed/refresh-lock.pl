use strict;
use warnings;
use Build::Rpm;
use Build::Rpmmd;
use Digest::SHA;
use File::Path qw(make_path);
use File::Temp qw(tempdir);

my ($config, $out) = @ARGV;
my $cdn = 'https://downloadcontentcdn.opensuse.org';
my $obs = 'https://api.opensuse.org';
my $slfo = 'public/build/SUSE:SLFO:1.2/standard/x86_64/_repository';
my $binary = 'distribution/leap/16.0/repo/oss';
my $binary_metadata = "$binary/x86_64";
my $source = "source/$binary";
my $work = tempdir(TMPDIR => 1, CLEANUP => 1);
my $build = '/usr/lib/build';
$ENV{LC_ALL} = 'C';

sub run {
    system(@_) == 0 or die "Command failed ($?): @_\n";
}

sub capture {
    open(my $pipe, '-|', @_) or die "Cannot start @_: $!\n";
    my @lines = <$pipe>;
    close($pipe) or die "Command failed ($?): @_\n";
    chomp @lines;
    return @lines;
}

sub download {
    my ($origin, @paths) = @_;
    open(my $curl, '|-', qw(curl --disable --silent --show-error --fail --fail-early
                            --proto =https --globoff
                            --parallel --parallel-max 8 --retry 3 --config -))
        or die "Cannot start curl: $!\n";
    for my $path (@paths) {
        ($origin eq $obs ? $path =~ m{\A\Q$slfo\E/[a-zA-Z0-9_.+-]+\.rpm\z}
                         : $path =~ m{\A(?:[a-zA-Z0-9_.+~-]+/)*[a-zA-Z0-9_.+~-]+\z})
            && !grep(/\A\.\.?\z/, split m{/}, $path)
            or die "Unexpected CDN path: $path\n";
        $path =~ m{\A(.+)/};
        make_path("$work/$1");
        print {$curl} "url = \"$origin/$path\"\noutput = \"$work/$path\"\n";
    }
    close($curl) or die "Downloading from $origin failed ($?)\n";
}

sub hashes {
    my ($path, $expected, $lock_hash) = @_;
    my ($algorithm, $digest) = $expected =~ /\A(sha256|sha512):([0-9a-f]+)\z/
        or die "Unsupported checksum for $path: $expected\n";
    my $official = Digest::SHA->new(substr($algorithm, 3));
    my $sha256 = $algorithm eq 'sha512' && $lock_hash ? Digest::SHA->new(256) : undef;
    open(my $file, '<:raw', "$work/$path") or die "$path: $!\n";
    while (1) {
        my $n = read($file, my $block, 64 * 1024);
        defined $n or die "$path: $!\n";
        last unless $n;
        $official->add($block);
        $sha256->add($block) if $sha256;
    }
    close($file) or die "$path: $!\n";
    $official->hexdigest eq $digest or die "Digest mismatch: $path\n";
    return $sha256 ? $sha256->hexdigest : $digest;
}

sub primary {
    my ($repo) = @_;
    my $repomd = "$work/$repo/repodata/repomd.xml";
    run('gpgv', '--homedir', "$work/gpg", '--keyring', 'verify.gpg',
        "$repomd.asc", $repomd);
    my ($entry) = grep { $_->{type} eq 'primary' } @{Build::Rpmmd::parse_repomd($repomd)};
    my $path = "$repo/$entry->{location}";
    download($cdn, $path);
    hashes($path, $entry->{checksum}, 0);
    return "$work/$path";
}

sub read_primary {
    my ($path, $visit) = @_;
    my @unpack = $path =~ /\.zst\z/ ? ('zstd', '-dc') : ('gzip', '-dc');
    open(my $pipe, '-|', @unpack, $path) or die "Cannot open $path: $!\n";
    Build::Rpmmd::parse($pipe, $visit, withchecksum => 1);
    close($pipe) or die "Cannot decompress $path\n";
}

sub version {
    my ($p) = @_;
    return ($p->{epoch} || 0) . ":$p->{version}-$p->{release}";
}

sub trusted_rpm_identity {
    my ($path) = @_;
    my $file = "$work/$path";
    my @sigs = capture('rpmkeys', '--dbpath', "$work/rpmdb", '--checksig', '--verbose', $file);
    grep(/\bSignature,? .*: OK\z/, @sigs) or die "RPM has no trusted signature: $path\n";
    my ($identity) = capture('rpm', '-qp', '--qf',
        '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH} %{SOURCEPACKAGE} %{PAYLOADCOMPRESSOR}', $file);
    return $identity;
}

sub verified_rpm {
    my ($repo, $p, $src) = @_;
    my $path = "$repo/$p->{location}";
    my $identity = trusted_rpm_identity($path);
    my ($name, $evr, $arch, $source_package, $compressor) = split ' ', $identity;
    $name eq $p->{name} && $evr eq version($p)
        && ($src ? ($source_package eq '1' && $compressor eq 'gzip')
                 : ($source_package eq '(none)' && $arch eq $p->{arch}))
        or die "Unexpected RPM metadata in $path: $identity\n";
    my $sha = hashes($path, $p->{checksum}, 1);
    return ($path, $sha, -s "$work/$path");
}

make_path("$work/gpg", {mode => 0700});
my @keys = glob '/keys/*.asc';
run('gpg', '--batch', '--homedir', "$work/gpg", '--import', @keys);
# Export a binary keyring for gpgv, rather than using the GnuPG keybox.
run('gpg', '--batch', '--homedir', "$work/gpg",
    '--output', "$work/gpg/verify.gpg", '--export');
run('rpmkeys', '--dbpath', "$work/rpmdb", '--import', @keys);
download($cdn, map { ("$_/repodata/repomd.xml", "$_/repodata/repomd.xml.asc") } ($source, $binary_metadata));
my $source_index = primary($source);

my %recipes = (gawk => 'gawk.spec', glibc => 'glibc.spec', hello => 'hello.spec',
               kernel => 'kernel-default.spec', zlib => 'zlib.spec');
my %wanted = map { $_ => $_ } grep { $_ ne 'kernel' } keys %recipes;
$wanted{$_} = 'kernel' for qw(kernel-source kernel-default);
my (%srpm, %kernel_sources);
read_primary($source_index, sub {
    my ($p) = @_;
    my $name = $p->{name};
    return unless exists $wanted{$name};
    # Leap indexes .nosrc.rpm as src as well; distinguish by the path.
    my $kind = $name eq 'kernel-default' ? 'nosrc' : 'src';
    return unless $p->{arch} eq 'src' && $p->{location} =~ /\.\Q$kind\E\.rpm\z/;
    $kernel_sources{version($p)} = $p if $name eq 'kernel-source';
    $srpm{$name} = $p if !exists($srpm{$name})
        || Build::Rpm::verscmp(version($srpm{$name}), version($p), 0) < 0;
});
for my $name (sort keys %wanted) {
    exists $srpm{$name} or die "No Leap source RPM for $name\n";
}
$srpm{'kernel-source'} = $kernel_sources{version($srpm{'kernel-default'})}
    or die "No matching kernel-source RPM for the newest kernel-default\n";

my @sources = sort { $a->{location} cmp $b->{location} }
    values %srpm;
download($cdn, map { "$source/$_->{location}" } @sources);
my ($source_bytes, @source_lines) = (0);
for my $p (@sources) {
    my ($path, $sha, $size) = verified_rpm($source, $p, 1);
    my $package = $wanted{$p->{name}};
    my $keep = $p->{name} eq 'kernel-source' ? '-' : $recipes{$package};
    push @source_lines, "$package $path $sha $keep\n";
    $source_bytes += $size;
    make_path("$work/specs/$package");
    # The kernel spec needs its sibling kernel-spec-macros (in kernel-source).
    run('bash', '-e', '-o', 'pipefail', '-c',
        'cd "$1"; rpm2cpio "$2" | cpio --quiet --no-absolute-filenames -idm',
        'extract-rpm', "$work/specs/$package", "$work/$path");
}

my $binary_index = primary($binary_metadata);
my $solver_prefix = "$work/$binary_metadata/../";
# Leap ships the customer-facing compiler wrappers; the real build config
# excludes them and selects the equivalent capabilities from these SLFO RPMs.
my @toolchain = qw(cpp-build gcc-build gcc-build-PIE gcc-build-c++ libstdc++-build-devel);
download($obs, map { "$slfo/$_.rpm" } @toolchain);
my %obs_rows;
for my $name (@toolchain) {
    my $path = "$slfo/$name.rpm";
    my $identity = trusted_rpm_identity($path);
    my ($actual, undef, $arch, $source_package) = split ' ', $identity;
    $actual eq $name && $arch eq 'x86_64' && $source_package eq '(none)'
        or die "Unexpected SLFO RPM metadata in $path: $identity\n";
    open(my $rpm, '<:raw', "$work/$path") or die "$path: $!\n";
    my $sha = Digest::SHA->new(256)->addfile($rpm)->hexdigest;
    close($rpm) or die "$path: $!\n";
    $obs_rows{$path} = "$name $path $sha\n";
}

sub write_deps {
    my ($filename, @commands) = @_;
    open(my $deps, '>', $filename) or die "$filename: $!\n";
    for my $cmd (@commands) {
        open(my $pipe, '-|', @$cmd) or die "Cannot start @$cmd: $!\n";
        print {$deps} $_ while <$pipe>;
        close($pipe) or die "Command failed ($?): @$cmd\n";
    }
    close($deps) or die "$filename: $!\n";
}

write_deps("$work/deps",
    ["$build/createrepomddeps", '--nosrc', "$work/$binary_metadata"],
    ["$build/createdirdeps", "$work/$slfo"]);

sub solve {
    my ($depsfile, $package, $prefix) = @_;
    my %selected;
    my $spec = "$work/specs/$package/$recipes{$package}";
    -s $spec or die "Missing spec: $spec\n";
    for my $line (capture("$build/expanddeps", '--vm', '--dist', $config,
                        '--archpath', 'x86_64', '--depfile', $depsfile,
                        '--obspackage', $package, $spec)) {
        if ($line =~ m{\A(\S+) \Q$prefix\E(\S+\.rpm)\z}) {
            $selected{$1} = "$binary/$2";
        } elsif ($line =~ m{\A(\S+) \Q$work/\E(\Q$slfo\E/\S+\.rpm)\z}) {
            $selected{$1} = $2;
        } elsif ($line =~ m{\A\S+ /\S+\.rpm\z}) {
            die "Unexpected dependency path for $package: $line\n";
        }
    }
    %selected or die "No build dependency result for $package\n";
    return \%selected;
}

my (%expected, %base);
for my $package (sort keys %recipes) {
    my $result = $expected{$package} = solve("$work/deps", $package, $solver_prefix);
    for my $name (keys %$result) {
        if (exists $base{$name} && $base{$name} ne $result->{$name}) {
            die "Different versions of $name selected for $package and another recipe\n";
        }
        $base{$name} = $result->{$name};
    }
    printf STDERR "%s: %d build packages (including VM and preinstall)\n",
        $package, scalar keys %$result;
    print STDERR "  toolchain: ", join(', ', map { (split m{/}, $result->{$_})[-1] }
        sort grep { /\A(?:cpp|gcc)(?:-build.*|(?:13|15)(?:-PIE|-c\+\+)?)?\z/ } keys %$result), "\n";
}

my %selected = reverse %base;
my %records;
read_primary($binary_index, sub {
    my ($p) = @_;
    return unless $p->{location} =~ s{\A\.\./}{};
    my $path = "$binary/$p->{location}";
    $records{$path} = $p if exists $selected{$path};
});

my @paths = sort grep { m{\A\Q$binary\E/} } keys %selected;
download($cdn, @paths);
my ($base_bytes, @base_lines) = (0);
for my $name (sort keys %base) {
    my $selected_path = $base{$name};
    if (my $row = $obs_rows{$selected_path}) {
        push @base_lines, $row;
        $base_bytes += -s "$work/$selected_path";
        next;
    }
    my $p = $records{$selected_path};
    $p && $p->{name} eq $name && $p->{arch} =~ /\A(?:x86_64|noarch)\z/
        or die "Unexpected binary RPM selection: $name $base{$name}\n";
    my ($path, $sha, $size) = verified_rpm($binary, $p, 0);
    push @base_lines, "$name $path $sha\n";
    $base_bytes += $size;
}

# Verify the build closure with the actual binary headers and no upstream pool.
unlink("$work/$_") == 1 or die "Cannot remove unselected RPM $_: $!\n"
    for grep { !exists $selected{$_} } keys %obs_rows;
write_deps("$work/locked-deps", ["$build/createdirdeps", "$work/$binary", "$work/$slfo"]);
for my $package (sort keys %recipes) {
    my $only = solve("$work/locked-deps", $package, "$work/$binary/");
    my $all = $expected{$package};
    keys(%$only) == keys(%$all) && !grep { ($only->{$_} // '') ne $all->{$_} } keys %$all
        or die "Build dependency result for $package differs against the locked repository\n";
    print STDERR "$package: verified locked closure\n";
}

sub write_lock {
    my ($name, $header, @rows) = @_;
    open(my $lock, '>', "$out/$name") or die "$name: $!\n";
    print {$lock} "# Generated by deploy/staging/seed/refresh-lock.sh; do not edit.\n";
    print {$lock} "# $header\n", @rows;
    close($lock) or die "$name: $!\n";
}

write_lock('sources.lock', 'package relative-CDN-path sha256 kept-spec-or--', sort @source_lines);
write_lock('base.lock', 'rpm-name relative-upstream-path sha256', @base_lines);
printf STDERR "Verified %d source RPMs (%d bytes) and %d binary RPMs (%d bytes)\n",
    scalar @sources, $source_bytes, scalar @base_lines, $base_bytes;
