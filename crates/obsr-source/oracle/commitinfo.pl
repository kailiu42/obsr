#!/usr/bin/env perl
use strict;
use warnings;

use Build;
use BSFileDB;
use BSVerify;
use BSXML;
use Digest::MD5 qw(md5_hex);
use File::Temp qw(tempdir);
use JSON::PP;
use XML::Parser ();

@ARGV == 3 or die "Usage: $0 OBS_BACKEND FIXTURES CASE\n";
my ($backend, $fixtures, $case) = @ARGV;
$case =~ /\A[a-z0-9-]+\z/ or die "Invalid fixture case '$case'\n";
my $case_dir = "$fixtures/$case";
my $projectsdir = tempdir(CLEANUP => 1);
my $project = 'Oracle';
my $json = JSON::PP->new->utf8->canonical->pretty;

sub read_bytes {
  my ($path) = @_;
  open my $fh, '<:raw', $path or die "$path: $!\n";
  return do { local $/; <$fh> } // '';
}

sub fixture_path {
  my ($file) = @_;
  defined($file) && $file =~ /\A[\w.-]+\z/a && $file ne '.' && $file ne '..'
    or die "$case: invalid fixture filename\n";
  return "$case_dir/$file";
}

sub extract {
  my ($source, $pattern, $anchor) = @_;
  my @matches = $source =~ /$pattern/g;
  @matches == 1 or die "Expected exactly one upstream anchor: $anchor\n";
  return $matches[0];
}

sub extract_sub {
  my ($source, $name) = @_;
  return extract($source, qr/^(sub \Q$name\E \{.*?^\})$/ms, "sub $name");
}

my $srcserver = read_bytes("$backend/bs_srcserver");
my $findfile = extract_sub($srcserver, 'findfile');
my $getcommitinfo = extract_sub($srcserver, 'getcommitinfo');
my $transition = extract($srcserver,
  qr/^  \# help a little with link<->nolink and singleversion<->multiversion changes\n(.*?)(?=^  \# add to revision database$)/ms,
  'help a little with link<->nolink');
my $layout = extract(read_bytes("$backend/BSRevision.pm"),
  qr/^my \$srcrevlay = (\[qw\{.*?\}\]);$/m, 'BSRevision source revision layout');
my $revision_fields = eval $layout or die "Cannot load BSRevision layout: $@\n";
eval <<"PERL" or die "Cannot load bs_srcserver functions: $@\n";
$findfile
$getcommitinfo
sub seed_transition {
  my (\$rev, \$rev_old, \$files, \$vrev_old_expanded) = \@_;
  my \$cgi = {};
$transition
}
1;
PERL

# Execute the upstream link traversal and simple (unpatched) tree overlay
# against a fixture-backed source store, so the expanded vrev isn't an input
# to the oracle. Patching and unrelated source-server operations aren't used.
require "$backend/worker/Structured.pm";
my $link_source = read_bytes("$backend/BSSrcServer/Link.pm");
my $handlelinks = extract_sub($link_source, 'handlelinks');
my $applylink = extract($link_source,
  qr/^(sub applylink \{.*?)(?=^  \# sanity checking\.\.\.$)/ms, 'applylink simple overlay');
eval <<"PERL" or die "Cannot load link functions: $@\n";
package BSSrcServer::Link;
our (\$getrev, \$lsrev_linktarget);
$applylink
  die "Oracle only supports simple source links\\n";
}
$handlelinks
1;
PERL

my (%blobs, %trees);
sub revfile {
  my ($package) = @_;
  BSVerify::verify_packid($package);
  return "$projectsdir/$package.rev";
}

sub BSRevision::revfilename {
  my ($rev, $name, $md5) = @_;
  return $blobs{$md5}{$name} // die "Missing fixture blob $name ($md5)\n";
}

sub BSRevision::lsrev {
  my ($rev) = @_;
  my $files = $trees{$rev->{package}}{$rev->{srcmd5}} // die "Missing fixture tree\n";
  return { %$files };
}

sub BSRevision::revreadxml {
  my ($rev, $name, $md5, $schema) = @_;
  return XML::Structured::XMLin($schema, read_bytes(BSRevision::revfilename($rev, $name, $md5)));
}

sub BSSrcrep::existstree_nocompat {
  my (undef, $package, $srcmd5) = @_;
  return exists $trees{$package}{$srcmd5};
}

sub BSSrcrep::getlinkerror { return undef } # No cached errors in the fixture store.
sub BSSrcrep::copyfiles {}                 # The fixtures share one blob store.

sub BSSrcrep::addmeta_link {
  my (undef, $package, $files, $srcmd5) = @_;
  $trees{$package}{$srcmd5} = $files;
}

sub fixture_revision {
  my ($projid, $package, $rev) = @_;
  $projid eq $project or die "Fixture link outside project: $projid\n";
  my $path = revfile($package);
  my $row = defined($rev)
    ? BSFileDB::fdb_getmatch($path, $revision_fields, 'rev', $rev)
    : BSFileDB::fdb_getlast($path, $revision_fields);
  return $row && { %$row, project => $projid, package => $package };
}

{
  package BSSrcServer::Link;
  our $getrev = \&main::fixture_revision;
  our $lsrev_linktarget = \&BSRevision::lsrev;
}

sub expand_vrev {
  my ($rev, $files) = @_;
  my %expanded = %$rev;
  my $result = BSSrcServer::Link::handlelinks(\%expanded, $files);
  ref($result) eq 'HASH' or die "$case: upstream link expansion failed: $result\n";
  return $expanded{vrev};
}

sub replay_package {
  my ($package, $commits) = @_;
  my $path = revfile($package);
  die "$case: repeated package $package\n" if -e $path;
  my $old_rev = {};
  my $old_files = {};
  for my $step (@$commits) {
    my %files;
    for my $name (keys %{$step->{files}}) {
      my $fixture = fixture_path($step->{files}{$name});
      my $md5 = md5_hex(read_bytes($fixture));
      $blobs{$md5}{$name} = $fixture;
      $files{$name} = $md5;
    }
    my $srcmd5 = md5_hex(join('', map { "$files{$_}  $_\n" } sort keys %files));
    $trees{$package}{$srcmd5} = \%files;
    my $rev = { project => $project, package => $package, srcmd5 => $srcmd5 };
    if ($package ne '_project' && $package ne '_pattern') {
      @{$rev}{qw(version vrev)} = getcommitinfo($project, $package, $srcmd5, \%files);
      my $expanded = $old_files->{_link} && !$files{_link} ? expand_vrev($old_rev, $old_files) : undef;
      seed_transition($rev, $old_rev, \%files, $expanded);
      BSFileDB::fdb_add_i2($path, $revision_fields, $rev, 'vrev', 'version', $rev->{version});
    } else {
      BSFileDB::fdb_add_i($path, $revision_fields, $rev);
    }
    if (defined(my $expected = $step->{expanded_vrev})) {
      $files{_link} or die "$case: expanded_vrev requires a _link\n";
      my $actual = expand_vrev($rev, \%files);
      $actual eq $expected or die "$case: expanded vrev $actual != $expected\n";
      print STDERR "$case: upstream expanded vrev = $actual\n";
    }
    ($old_rev, $old_files) = ($rev, \%files);
  }
  my @history = BSFileDB::fdb_getall($path, $revision_fields);
  return [map {
    my $row = $_;
    +{ map { $_ => length($row->{$_} // '') ? "$row->{$_}" : undef } qw(version vrev) }
  } @history];
}

my $input = $json->decode(read_bytes("$case_dir/input.json"));
if (defined $input->{prjconf}) {
  my $config = read_bytes(fixture_path($input->{prjconf}));
  open my $fh, '>:raw', "$projectsdir/$project.conf" or die "$projectsdir: $!\n";
  print {$fh} $config or die "Writing fixture project config: $!\n";
  close $fh or die "Closing fixture project config: $!\n";
}
for my $setup (@{$input->{setup} // []}) {
  replay_package($setup->{package}, $setup->{commits});
}
print $json->encode(replay_package($input->{package}, $input->{commits}));
