#!/usr/bin/perl
use strict;
use warnings;
use BSSolv;
use Digest::MD5 qw(md5_hex);
use JSON::PP;

my $json = JSON::PP->new->utf8->canonical;
my @flags = qw(ignoreconflicts dorecommends dosupplements keepfilerequires);
my %sort_modes = (cycles => 0, sccs => 1, both => 2);
my %meta_modes = (legacy => 0, cycle_aware => 1);
my %tools = (rpm => 'rpms2solv', deb => 'deb2solv',
             arch => 'archpkgs2solv', apk => 'apk2solv');

sub read_json {
    local $/;
    return $json->decode(<STDIN>);
}

sub load_pool {
    my ($input) = @_;
    my $pool = BSSolv::pool->new;
    $pool->settype($input->{dist} // 'rpm');
    my @repos;
    for my $repo (@{$input->{repositories}}) {
        if (exists $repo->{solv}) {
            push @repos, $pool->repofromfile($repo->{name}, $repo->{solv});
        } else {
            push @repos, $pool->repofromdata($repo->{name}, $repo->{packages});
        }
    }
    $pool->createwhatprovides($input->{unordered} // 0);
    return ($pool, \@repos);
}

sub identity {
    my ($pool, $p) = @_;
    my $data = $pool->pkg2data($p);
    return [ $pool->pkg2reponame($p), @{$data}{qw(name arch epoch version release)} ];
}

sub expand {
    my ($pool, $case) = @_;
    my $config = $case->{config} // {};
    my %conf = %$config;
    for my $flag (@flags) {
        $conf{"expandflags:$flag"} = $conf{$flag};
    }
    for my $ignore (@{$conf{ignore} // []}) {
        if ($ignore =~ /:/) {
            my ($package, @targets) = split /[:,]/, $ignore;
            $conf{ignoreh}{"$package:$_"} = 1 for @targets;
        } else {
            $conf{ignoreh}{$ignore} = 1;
        }
    }
    my @answers;
    for my $request (@{$case->{requests}}) {
        # Run each request from the same provider state. Creating the expander
        # can add file providers; do not accumulate them across requests.
        $pool->createwhatprovides($case->{pool}{unordered} // 0);
        my $xp = BSSolv::expander->new($pool, \%conf);
        my ($ok, @items) = $xp->expand(@$request);
        push @answers, $ok ? { packages => [sort @items] } : { errors => \@items };
    }
    return \@answers;
}

sub evaluate {
    my ($case) = @_;
    my $kind = $case->{kind};
    if ($kind eq 'load_solv') {
        my $pool = BSSolv::pool->new;
        my $repo = eval { $pool->repofromstr('damaged', $case->{bytes}) };
        return $repo ? JSON::PP::true : JSON::PP::false;
    }
    if ($kind eq 'depsort' || $kind eq 'depsort2') {
        my @cycles;
        my @args = ($case->{dependencies}, $case->{map});
        push @args, $case->{sources} if $kind eq 'depsort2';
        push @args, \@cycles, @{$case->{packages}};
        BSSolv::setdepsortsccs($sort_modes{$case->{mode} // 'cycles'});
        my @order = $kind eq 'depsort' ? BSSolv::depsort(@args) : BSSolv::depsort2(@args);
        return { order => \@order, cycles => \@cycles };
    }
    if ($kind eq 'gen_meta') {
        BSSolv::setgenmetaalgo($meta_modes{$case->{algo} // 'legacy'});
        return [BSSolv::gen_meta($case->{subpackages}, @{$case->{lines}})];
    }
    if ($kind eq 'add_meta') {
        my @lines = @{$case->{base}};
        my @args = (\@lines, $case->{input}, $case->{bin});
        push @args, $case->{packid} if defined $case->{packid};
        BSSolv::add_meta(@args);
        return \@lines;
    }
    if ($kind eq 'diffdepth') {
        return BSSolv::diffdepth_meta($case->{left}, $case->{right});
    }
    my ($pool, $repos) = load_pool($case->{pool});
    return expand($pool, $case) if $kind eq 'expand';
    if ($kind eq 'whatprovides') {
        my @results;
        for my $query (@{$case->{queries}}) {
            my @entries = map { identity($pool, $_) } grep { $_ > 1 } $pool->whatprovides($query);
            push @results, [sort { $json->encode($a) cmp $json->encode($b) } @entries];
        }
        return \@results;
    }
    if ($kind eq 'prepare_hashes') {
        my %notready = map {
            $_ => { map { $_ => 1 } @{$case->{notready}{$_}} }
        } sort keys %{$case->{notready} // {}};
        my ($pkg, $src, $local, $blocked, $subpacks) =
            $pool->preparehashes($case->{local}, \%notready);
        my %packages = map { $_ => identity($pool, $pkg->{$_}) } sort keys %$pkg;
        my %subs = map { $_ => [sort @{$subpacks->{$_}}] } sort keys %$subpacks;
        return { dep2pkg => \%packages, dep2src => $src, depislocal => [sort keys %$local],
                 notready => [sort keys %$blocked], subpacks => \%subs };
    }
    if ($kind eq 'pkg2data') {
        if (exists $case->{oracle_write}) {
            $repos->[0]->tofile($case->{oracle_write});
        }
        return [map { $pool->pkg2data($_) } $pool->allpackages];
    }
    die "unknown case kind: $kind\n";
}

sub read_config {
    my ($spec) = @_;
    require Build;
    my $dir = "$ENV{OBS_BUILD}/configs";
    my $config = Build::read_config_dist($spec->{prjconf}, $spec->{arch}, $dir);
    die "$spec->{prjconf}: expected $spec->{dist}, read $config->{binarytype}\n"
        unless $config->{binarytype} eq $spec->{dist};
    my %result = map { $_ => $config->{$_} } qw(prefer ignore conflict);
    $result{fileprovides} = $config->{fileprovides} // {};
    for my $flag (@flags) {
        $result{$flag} = $config->{"expandflags:$flag"} ? JSON::PP::true : JSON::PP::false;
    }
    return \%result;
}

sub prepare {
    my ($specs) = @_;
    my @cases;
    for my $spec (@$specs) {
        my ($name, $dist) = @{$spec}{qw(name dist)};
        my $tool = $tools{$dist} // die "unknown package format: $dist\n";
        my $solv = "$name.solv";
        my @packages = map { $_->{file} } @{$spec->{packages}};
        if ($spec->{convert}) {
            my @opts = $dist eq 'rpm' ? ('-i') : ();
            open my $input, '-|', "/opt/bssolv/libsolv/build/tools/$tool", @opts, '--', @packages
                or die "start $tool: $!";
            open my $out, '>:raw', $solv or die "$solv: $!";
            while (read($input, my $bytes, 65536)) {
                print {$out} $bytes;
            }
            close $input or die "$tool failed: $?\n";
            close $out or die "$solv: $!";
        }

        my $pool_input = { dist => $dist, repositories => [{ name => $name, solv => $solv }] };
        my ($pool) = load_pool($pool_input);
        my @all = $pool->allpackages;
        die "$name: expected " . @packages . ' packages, read ' . @all . "\n"
            unless @all == @packages;
        my @data = map { $pool->pkg2data($_) } @all;
        if ($spec->{rich_deps}) {
            die "$name: snapshot no longer exercises rich RPM dependencies\n"
                unless grep { / <IF> | <UNLESS> | & | \| / } map { @{$_->{requires} // []} } @data;
        }
        my @names = map { $_->{name} } @data;
        my @queries = (@names, @{$spec->{queries}});
        my @requests = map { [$_] } @names;
        push @requests, map { ['--directdepsend--', $_] } @{$spec->{expand_queries} // []};
        my %graph = map {
            my $pkg = $_;
            my %seen;
            $pkg->{name} => [
                grep { $_ ne $pkg->{name} && !$seen{$_}++ }
                map { $pool->pkg2name($_) }
                grep { $_ > 1 }
                map { $pool->whatprovides($_) } @{$pkg->{requires} // []}
            ];
        } @data;
        my %sources = map { $_->{name} => $_->{source} // $_->{name} } @data;
        my %source_graph;
        for my $package (@names) {
            push @{$source_graph{$sources{$package}}}, map { $sources{$_} } @{$graph{$package}};
        }
        my %md5 = map { $_->{name} => md5_hex($json->encode($_)) } @data;
        my @base_meta = map { "$md5{$_}  $_" } @names;
        my @edge_meta = map {
            my $dependent = $_;
            map { "$md5{$_}  $dependent/$_" } @{$graph{$dependent}}
        } @names;
        push @cases,
            { name => "$name/expand", kind => 'expand', pool => $pool_input,
              config => read_config($spec), requests => \@requests },
            { name => "$name/whatprovides", kind => 'whatprovides', pool => $pool_input,
              queries => \@queries },
            { name => "$name/prepare_hashes", kind => 'prepare_hashes', pool => $pool_input,
              local => $name },
            { name => "$name/depsort", kind => 'depsort', dependencies => \%graph,
              packages => \@names, mode => 'cycles' },
            { name => "$name/depsort2", kind => 'depsort2', dependencies => \%source_graph,
              packages => \@names, sources => \%sources, mode => 'sccs' },
            { name => "$name/gen_meta", kind => 'gen_meta', subpackages => [], algo => 'cycle_aware',
              lines => [@base_meta, @edge_meta] },
            { name => "$name/diffdepth", kind => 'diffdepth', left => \@base_meta,
              right => join("\n", @base_meta, @edge_meta, '') },
            { name => "$name/pkg2data", kind => 'pkg2data', pool => $pool_input,
              oracle_write => "$name.oracle.solv" };
    }
    return \@cases;
}

my $mode = shift @ARGV // 'run';
my $input = read_json();
my $output;
if ($mode eq 'prepare') {
    $output = prepare($input);
} elsif ($mode eq 'run') {
    my %answers;
    for my $case (@$input) {
        my $name = $case->{name};
        die "duplicate case: $name\n" if exists $answers{$name};
        $answers{$name} = eval { evaluate($case) };
        die "$name: $@" if $@;
    }
    $output = \%answers;
} else {
    die "usage: bssolv-oracle.pl [run|prepare] < input.json\n";
}
print $json->pretty->encode($output);
