use strict;
use warnings;
use Build;
use Build::Rpm;
use Build::Rpmmd;
use Digest::SHA;
use File::Path qw(make_path);
use File::Temp qw(tempdir);
use JSON::PP qw(decode_json);

my ($config, $out) = @ARGV;
my $cdn = 'https://downloadcontentcdn.opensuse.org';
my $obs = 'https://api.opensuse.org';
my @projects = ('openSUSE:Backports:SLE-16.0', 'SUSE:SLFO:1.2');
my %repo = map { $_ => "public/build/$_/standard/x86_64/_repository" } @projects;
my $source = 'source/distribution/leap/16.0/repo/oss';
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
        ($origin eq $obs ? grep($path =~ m{\A\Q$_\E(?:\?view=solv|/[a-zA-Z0-9_.+-]+\.rpm)\z}, values %repo)
                         : $path =~ m{\A(?:[a-zA-Z0-9_.+~-]+/)*[a-zA-Z0-9_.+~-]+\z})
            && !grep(/\A\.\.?\z/, split m{/}, $path)
            or die "Unexpected upstream path: $path\n";
        my $file = local_path($path);
        $file =~ m{\A(.+)/};
        make_path($1);
        print {$curl} "url = \"$origin/$path\"\noutput = \"$file\"\n";
    }
    close($curl) or die "Downloading from $origin failed ($?)\n";
}

sub local_path {
    my ($path) = @_;
    $path =~ s/\?view=solv\z/.solv/;
    return "$work/$path";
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

sub verified_srpm {
    my ($repo, $p) = @_;
    my $path = "$repo/$p->{location}";
    my $identity = trusted_rpm_identity($path);
    my ($name, $evr, undef, $source_package, $compressor) = split ' ', $identity;
    $name eq $p->{name} && $evr eq version($p)
        && $source_package eq '1' && $compressor eq 'gzip'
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
download($cdn, "$source/repodata/repomd.xml", "$source/repodata/repomd.xml.asc");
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
    my ($path, $sha, $size) = verified_srpm($source, $p);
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

sub obs_packages {
    my ($project, $deps, $packages) = @_;
    my $path = local_path("$repo{$project}?view=solv");
    open(my $dump, '-|', 'dumpsolv', '-j', $path) or die "Cannot start dumpsolv: $!\n";
    my $json = do { local $/; <$dump> };
    close($dump) or die "dumpsolv failed for $project ($?)\n";
    my ($repository) = @{decode_json($json)->{repositories}};
    # Backports precedes SLFO in Leap's path, so keep the first owner of a name.
    for my $p (@{$repository->{solvables}}) {
        my ($name, $arch, $evr, $file) = @{$p}{map { "solvable:$_" } qw(name arch evr mediafile)};
        next unless defined $arch && $arch =~ /\A(?:x86_64|noarch)\z/;
        defined $name && $name =~ /\A[a-zA-Z0-9_.+-]+\z/
            && defined $file && $file eq "$name.rpm"
            && $evr =~ /\A(?:(\d+):)?([^\s-]+)-([^\s-]+)\z/
            or die "Unexpected package in $project: $name $arch $evr\n";
        my ($epoch, $version, $release) = ($1 || 0, $2, $3);
        next if exists $packages->{$name};
        my $location = "$repo{$project}/$file";
        my %pkg = (name => $name, arch => $arch, epoch => $epoch, version => $version,
            release => $release, location => local_path($location));
        for my $field (qw(provides requires conflicts obsoletes recommends supplements)) {
            next unless $p->{"solvable:$field"};
            $pkg{$field} = [grep { $_ ne 'solvable:prereqmarker' } @{$p->{"solvable:$field"}}];
        }
        Build::writedeps($deps, \%pkg);
        $packages->{$name} = [$project, $location, "$epoch:$version-$release", $arch];
    }
}

download($obs, map { "$repo{$_}?view=solv" } @projects);
my %packages;
open(my $deps, '>:encoding(UTF-8)', "$work/deps") or die "deps: $!\n";
obs_packages($_, $deps, \%packages) for @projects;
close($deps) or die "deps: $!\n";

sub solve {
    my ($depsfile, $case, @args) = @_;
    my %selected;
    for my $line (capture("$build/expanddeps", '--vm', '--dist', $config,
                        '--archpath', 'x86_64', '--depfile', $depsfile, @args)) {
        if ($line =~ m{\A(\S+) \Q$work/\E(\S+\.rpm)\z}) {
            my ($name, $path) = ($1, $2);
            $packages{$name} && $packages{$name}[1] eq $path
                or die "Unexpected dependency path for $case: $line\n";
            $selected{$name} = $path;
        } elsif ($line =~ m{\A\S+ /\S+\.rpm\z}) {
            die "Unexpected dependency path for $case: $line\n";
        }
    }
    %selected or die "No build dependency result for $case\n";
    return \%selected;
}

my %cases = ('C++ toolchain' => ['gcc-c++']);
for my $package (keys %recipes) {
    my $spec = "$work/specs/$package/$recipes{$package}";
    -s $spec or die "Missing spec: $spec\n";
    $cases{$package} = ['--obspackage', $package, $spec];
}

my (%expected, %base);
for my $case (sort keys %cases) {
    my $result = $expected{$case} = solve("$work/deps", $case, @{$cases{$case}});
    for my $name (keys %$result) {
        if (exists $base{$name} && $base{$name} ne $result->{$name}) {
            die "Different versions of $name selected for $case and another build root\n";
        }
        $base{$name} = $result->{$name};
    }
    printf STDERR "%s: %d build packages (including VM and preinstall)\n",
        $case, scalar keys %$result;
    print STDERR "  toolchain: ", join(', ', map { "$_ $packages{$_}[2]" }
        sort grep { /\A(?:cpp|gcc)(?:-build.*|(?:13|15)(?:-PIE|-c\+\+)?)?\z/ } keys %$result), "\n";
}

# None of the five build roots currently needs a Backports-only binary.
# Its upstream hello provides a prebuilt example while Leap builds the SRPM.
my ($backports_project, $hello) = @{$packages{hello} // []};
$backports_project && $backports_project eq $projects[0]
    or die "Missing prebuilt Backports hello\n";
$base{hello} = $hello;

download($obs, sort values %base);
my ($base_bytes, @base_lines) = (0);
for my $name (sort keys %base) {
    my ($project, $path, $expected_evr, $expected_arch) = @{$packages{$name}};
    my $identity = trusted_rpm_identity($path);
    my ($actual, $evr, $arch, $source_package) = split ' ', $identity;
    $actual eq $name && $evr eq $expected_evr && $arch eq $expected_arch && $source_package eq '(none)'
        or die "RPM changed since reading $project metadata: $path ($identity)\n";
    open(my $rpm, '<:raw', "$work/$path") or die "$path: $!\n";
    my $sha = Digest::SHA->new(256)->addfile($rpm)->hexdigest;
    close($rpm) or die "$path: $!\n";
    push @base_lines, "$project $name $path $sha\n";
    $base_bytes += -s "$work/$path";
}

# Verify the build closure with the actual binary headers and no upstream pool.
my @dirs = map { "$work/$repo{$_}" } @projects;
make_path(@dirs);
open(my $locked, '>', "$work/locked-deps") or die "locked-deps: $!\n";
open(my $scan, '-|', "$build/createdirdeps", @dirs)
    or die "Cannot start createdirdeps: $!\n";
print {$locked} $_ while <$scan>;
close($scan) or die "createdirdeps failed ($?)\n";
close($locked) or die "locked-deps: $!\n";
for my $case (sort keys %cases) {
    my $only = solve("$work/locked-deps", $case, @{$cases{$case}});
    my $all = $expected{$case};
    keys(%$only) == keys(%$all) && !grep { ($only->{$_} // '') ne $all->{$_} } keys %$all
        or die "Build dependency result for $case differs against the locked repository\n";
    print STDERR "$case: verified locked closure\n";
}

sub write_lock {
    my ($name, $header, @rows) = @_;
    open(my $lock, '>', "$out/$name") or die "$name: $!\n";
    print {$lock} "# Generated by deploy/staging/seed/refresh-lock.sh; do not edit.\n";
    print {$lock} "# $header\n", @rows;
    close($lock) or die "$name: $!\n";
}

write_lock('sources.lock', 'package relative-CDN-path sha256 kept-spec-or--', sort @source_lines);
write_lock('base.lock', 'owning-project rpm-name relative-OBS-path sha256', sort @base_lines);
printf STDERR "Verified %d source RPMs (%d bytes) and %d binary RPMs (%d bytes)\n",
    scalar @sources, $source_bytes, scalar @base_lines, $base_bytes;
