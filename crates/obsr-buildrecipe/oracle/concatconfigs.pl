#!/usr/bin/perl
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2006, 2007 Michael Schroeder, Novell Inc.
# Copyright (c) 2008 Adrian Schroeter, Novell Inc.

use strict;
use warnings;

our $projectsdir = shift @ARGV or die "Usage: $0 CASE_DIR\n";

{
  package BSConfig;
  our ($obsname, $repodownload, $extraconfig, $extramacros);
}
{
  package BSStdServer;
  our $isajax;
}

sub readstr {
  my ($filename) = @_;
  open(my $file, '<:raw', $filename) or die "$filename: $!\n";
  local $/;
  return readline($file) // '';
}

# The fixtures contain only local projects, including those without a config.
sub BSSrcServer::Remote::remoteprojid { return undef }

# Verbatim from open-build-service/src/backend/bs_srcserver at
# d0db5019b21101973cd2024a11ad0dc3c11525c8.
sub concatconfigs {
  my ($projid, $repoid, $remotemap, @path) = @_;

  my $config = "%define _project $projid\n";
  my $macros = '';

  #$macros .= "%vendor Open Build Service\n";

  # find the sign project, this is what we use as vendor
  my $vprojid = $projid;
  while ($vprojid ne '') {
    last if -s "$projectsdir/$vprojid.pkg/_signkey";
    $vprojid =~ s/[^:]*$//;
    $vprojid =~ s/:$//;
  }
  $vprojid = $projid if $vprojid eq '';
  my $obsname = $BSConfig::obsname || 'build.opensuse.org';
  $macros .= "%vendor obs://$obsname/$vprojid\n";
  $macros .= "%_download_url $BSConfig::repodownload\n" if $BSConfig::repodownload;

  $macros .= "%_project $projid\n";
  my $lastr = '';

  my $distinfo = $repoid eq 'standard' ? $projid : "$projid / $repoid";

  my ($old_is_this_project, $old_is_in_project) = (-1, -1);
  my ($config_init, $macros_init) = ($config, $macros);
  for my $prp (reverse @path) {
    $macros .= "\n%distribution $distinfo\n%_project $projid\n" if $prp eq "$projid/$repoid";
    my ($p, $r) = split('/', $prp, 2);
    my $c;
    if (-s "$projectsdir/$p.conf") {
      $c = readstr("$projectsdir/$p.conf");
    } elsif (!-e "$projectsdir/$p.xml") {
      my $proj = BSSrcServer::Remote::remoteprojid($p);
      if ($proj && $proj->{'remoteurl'}) {
	$c = BSSrcServer::Remote::fetchremoteconfig($proj, $p, $remotemap);
	return undef if $BSStdServer::isajax && !defined($c);
      }
    }
    if ($remotemap && $remotemap->{':partitions'}) {
      BSSrcServer::Partition::checkpartition($remotemap, $p) if !$remotemap->{':partitions'}->{$p};
      $remotemap->{$p}->{'config'} = defined($c) ? $c : '' if ($remotemap->{$p} || {})->{'partition'};
    }
    next unless defined $c;

    if ("\n$c" =~ /^(.*?)\nFromScratch:/si && $1 !~ /\n[ \t]*[^\s#]/) {
      ($config, $macros) = ($config_init, $macros_init);
      ($old_is_this_project, $old_is_in_project) = (-1, -1);
      $macros .= "\n%distribution $distinfo\n%_project $projid\n" if $prp eq "$projid/$repoid";
    }

    $config .= "\n### from $p\n";
    $config .= "%define _repository $r\n";
    my $new_is_this_project = $p eq $projid ? 1 : 0;
    my $new_is_in_project = $new_is_this_project || substr($projid, 0, length($p) + 1) eq "$p:" ? 1 : 0;
    $config .= "%define _is_this_project $new_is_this_project\n" if $new_is_this_project ne $old_is_this_project;
    $config .= "%define _is_in_project $new_is_in_project\n" if $new_is_in_project ne $old_is_in_project;
    ($old_is_this_project, $old_is_in_project) = ($new_is_this_project, $new_is_in_project);
    $config .= "#!!line $p:0\n";

    if ($c =~ /^\s*:macros\s*$/im) {
      # probably some multiple macro sections with %if statements
      # flush out macros
      $macros .= "\n### from $p\n";
      $macros .= "\n%_repository $r\n";
      $config .= "\nMacros:\n$macros:Macros\n\n";
      $macros = '';
      $lastr = $r;
      my $s1 = '\A(.*^\s*:macros\s*$)(.*?)\z';	# should always match
      if ($c =~ /$s1/msi) {
        $config .= $1;
	$c = $2;
      } else {
        $config .= $c;
	$c = '';
      }
    }
    if ($c =~ /^(.*\n)?\s*macros:[^\n]*\n(.*)/si) {
      # has single macro section at end. cumulate
      $c = defined($1) ? $1 : '';
      $macros .= "\n### from $p\n";
      $macros .= "%_repository $r\n";
      $macros .= $2;
      $lastr = $r;
    }
    $config .= $c;
  }
  if ($lastr ne $repoid) {
    $macros .= "\n### from $projid\n";
    $macros .= "%_repository $repoid\n";
  }
  if (!@path || $path[0] ne "$projid/$repoid") {
    $macros .= "\n%distribution $distinfo\n";
    $macros .= "%_project $projid\n";
  }
  if ($BSConfig::extramacros) {
    for (sort keys %{$BSConfig::extramacros}) {
      $macros .= $BSConfig::extramacros->{$_} if $projid =~ /$_/;
    }
  }
  if ($BSConfig::extraconfig) {
    my $extraconfig = '';
    for (sort keys %{$BSConfig::extraconfig}) {
      $extraconfig .= $BSConfig::extraconfig->{$_} if $projid =~ /$_/;
    }
    $config .= "\n$extraconfig" if $extraconfig;
  }
  $config .= "\nMacros:\n$macros" if $macros ne '';
  return $config;
}

# The case file gives the requested PRP, instance name, download URL, then the
# explicit path (one PRP per line). A nonempty *.pkg/_signkey marks a vendor.
my ($target, $name, $url, @path) = split(/\n/, readstr("$projectsdir/case"), -1);
pop @path if @path && $path[-1] eq '';
my ($project, $repository) = split('/', $target, 2);
($BSConfig::obsname, $BSConfig::repodownload) = ($name, $url);
binmode(STDOUT, ':raw');
print concatconfigs($project, $repository, undef, @path);
