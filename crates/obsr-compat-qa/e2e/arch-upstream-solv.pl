#!/usr/bin/perl
use strict;
use warnings;
use BSSolv;
use JSON::PP;

@ARGV == 1 or die "usage: $0 <copied :full.solv>\n";
my ($path) = @ARGV;

my $pool = BSSolv::pool->new;
$pool->settype('arch');
my $repo = $pool->repofromfile('snapshot', $path)
    or die "decoding $path: cannot read repository\n";

my @packages = map {
    my $id = $_;
    my $data = $pool->pkg2data($id);
    my $package = {
        name => $pool->pkg2name($id),
        evr => $pool->pkg2evr($id),
        arch => $pool->pkg2arch($id),
        requires => $data->{requires} // [],
    };
    # BSSolv returns byte strings; let the JSON encoder handle UTF-8 once.
    for my $text ($package->{name}, $package->{evr}, $package->{arch}, @{$package->{requires}}) {
        utf8::decode($text) or die "decoding $path: package metadata is not UTF-8\n";
    }
    $package;
} $repo->allpackages;

print JSON::PP->new->utf8->canonical->encode(\@packages), "\n";
