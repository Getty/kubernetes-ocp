#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use JSON::MaybeXS ();
use Path::Tiny qw( path );
use YAML::XS ();

use lib 'lib';
use OCP;
use OCP::Config;

#
# k490: kubernetes.etcd, whether the cluster runs on etcd. The maintainer's
# decision (2026-12-09): RKE2 always runs on etcd; with K3s it is a choice,
# false by default -- SQLite, what a K3s cluster gets today, so no ocp.yaml
# changes meaning.
#
# The claims:
#   1. it is a switch, true or false in the words of the others: a string
#      that spells a boolean gets the hint, a list or mapping is refused;
#   2. under k3s true and false pass; under rke2 -- dist: rke2 or no dist --
#      true passes and false is refused with a line naming both keys and the
#      two fixes; beside a dist that is none, only the dist's line;
#   3. etcd reads it: 1 under rke2 always, under k3s the switch, 0 absent;
#   4. etcd refuses in validate()'s words; kubernetes, distribution and
#      version read on -- the line is etcd's alone;
#   5. the line is at the path kubernetes.
#

local @ARGV = ();
my $ocp    = OCP->new;
my $tmpdir = tempdir(CLEANUP => 1);
my $local  = { provider => 'local' };

# Through a file, as ocp reads it.
sub config_for {
    my ($k8s) = @_;
    my $f = path($tmpdir)->child('c' . int(rand(1_000_000)) . '.yaml');
    {
        local $YAML::XS::Boolean = 'JSON::PP';
        $f->spew_utf8(YAML::XS::Dump({ name => 'k490', control_planes => $local,
                                       defined $k8s ? ( kubernetes => $k8s ) : () }));
    }
    return OCP::Config->new(file => $f->stringify, ocp => $ocp);
}

sub config_from_text {
    my ($text) = @_;
    my $f = path($tmpdir)->child('t' . int(rand(1_000_000)) . '.yaml');
    $f->spew_utf8("name: k490\ncontrol_planes:\n  provider: local\nkubernetes:\n$text");
    return OCP::Config->new(file => $f->stringify, ocp => $ocp);
}

sub errors_for {
    my @e = eval { config_for(@_)->validate };
    return $@ ? ("validate() died: $@") : @e;
}

my $RKE2_DEFAULT = "kubernetes.etcd: false, but kubernetes.dist is rke2 (not set, the default), which always "
    . 'runs on etcd; remove kubernetes.etcd, or set kubernetes.dist to k3s to run on SQLite';
my $RKE2_SET = "kubernetes.etcd: false, but kubernetes.dist is rke2, which always "
    . 'runs on etcd; remove kubernetes.etcd, or set kubernetes.dist to k3s to run on SQLite';

# --- 1. a switch ---------------------------------------------------------------------------------

subtest 'kubernetes.etcd is true or false' => sub {
    my $is = 'kubernetes.etcd: must be true or false, not ';
    for my $dist ('k3s', 'rke2') {
        for my $case ([ 'no', 'false' ], [ 'off', 'false' ], [ '"false"', 'false' ],
                      [ 'yes', 'true' ], [ 'on', 'true' ], [ '"true"', 'true' ]) {
            my ($typed, $meant) = @$case;
            (my $word = $typed) =~ tr/"//d;
            is_deeply [ config_from_text("  dist: $dist\n  etcd: $typed\n")->validate ],
                [ "$is'$word'; write etcd: $meant" ], "dist: $dist, etcd: $typed -- the $meant it spells";
        }
        for my $case ([ 'sqlite', "'sqlite'" ], [ 'etcd', "'etcd'" ], [ '2', "'2'" ], [ "''", "''" ],
                      [ '[ a ]', 'a list' ], [ '{ a: 1 }', 'a mapping' ]) {
            my ($typed, $shown) = @$case;
            is_deeply [ config_from_text("  dist: $dist\n  etcd: $typed\n")->validate ], [ "$is$shown" ],
                "dist: $dist, etcd: $typed -- refused, no hint";
        }
    }
};

# --- 2. what passes, per distribution -----------------------------------------------------------

subtest 'k3s: true and false; rke2: true only' => sub {
    for my $typed ('true', 'false', '1', '0', '~') {
        is_deeply [ config_from_text("  dist: k3s\n  etcd: $typed\n")->validate ], [], "dist: k3s, etcd: $typed passes";
    }
    is_deeply [ config_from_text("  dist: k3s\n")->validate ], [], 'dist: k3s, no etcd passes';

    for my $typed ('true', '1', '~') {
        is_deeply [ config_from_text("  dist: rke2\n  etcd: $typed\n")->validate ], [], "dist: rke2, etcd: $typed passes";
        is_deeply [ config_from_text("  version: ''\n  etcd: $typed\n")->validate ], [], "no dist, etcd: $typed passes";
    }

    is_deeply [ config_from_text("  dist: rke2\n  etcd: false\n")->validate ], [ $RKE2_SET ],
        'dist: rke2, etcd: false -- refused, RKE2 has no such choice';
    is_deeply [ config_from_text("  version: ''\n  etcd: false\n")->validate ], [ $RKE2_DEFAULT ],
        'no dist, etcd: false -- refused, the dist said to be rke2 because it is not set';
    (my $zero = $RKE2_SET) =~ s/etcd: false/etcd: '0'/;
    is_deeply [ config_from_text("  dist: rke2\n  etcd: 0\n")->validate ], [ $zero ], 'dist: rke2, etcd: 0 -- the same';

    for my $case ([ 'rke3', "'rke3'" ], [ [ 'rke2' ], 'a list' ], [ JSON::MaybeXS::true, 'true' ]) {
        my ($dist, $shown) = @$case;
        is_deeply [ errors_for({ dist => $dist, etcd => JSON::MaybeXS::false }) ],
            [ "kubernetes.dist: invalid value $shown (must be rke2 or k3s)" ],
            "dist: $shown, etcd: false -- the dist's line alone";
    }
};

# --- 3. the accessor -----------------------------------------------------------------------------

subtest 'etcd: 1 under rke2, the switch under k3s, 0 by default' => sub {
    my @cases = (
        [ undef,                                     1, 'no kubernetes:' ],
        [ {},                                        1, 'kubernetes: {}' ],
        [ { dist => 'rke2' },                        1, 'dist: rke2' ],
        [ { dist => 'rke2', etcd => JSON::MaybeXS::true }, 1, 'dist: rke2, etcd: true' ],
        [ { etcd => JSON::MaybeXS::true },                1, 'no dist, etcd: true' ],
        [ { dist => 'k3s' },                         0, 'dist: k3s -- SQLite, as before' ],
        [ { dist => 'k3s', etcd => undef },          0, 'dist: k3s, etcd: null' ],
        [ { dist => 'k3s', etcd => JSON::MaybeXS::false }, 0, 'dist: k3s, etcd: false' ],
        [ { dist => 'k3s', etcd => 0 },              0, 'dist: k3s, etcd: 0' ],
        [ { dist => 'k3s', etcd => JSON::MaybeXS::true },  1, 'dist: k3s, etcd: true' ],
        [ { dist => 'k3s', etcd => 1 },              1, 'dist: k3s, etcd: 1' ],
    );
    for my $case (@cases) {
        my ($k8s, $want, $name) = @$case;
        my $c = config_for($k8s);
        is_deeply [ $c->validate ], [], "$name: passes";
        my $got = eval { $c->etcd };
        is $@, '', "$name: etcd reads";
        is $got, $want, "$name: etcd is $want";
        ok defined $got && !ref $got, "$name: a plain 0 or 1, no boolean object";
    }
};

# --- 4. the accessor refuses in validate()'s words ----------------------------------------------

subtest 'etcd refuses what validate() refuses, and only etcd does' => sub {
    for my $k8s ({ dist => 'rke2', etcd => JSON::MaybeXS::false }, { etcd => JSON::MaybeXS::false },
                 { dist => 'k3s', etcd => 'no' }, { dist => 'rke2', etcd => [ 'a' ] },
                 { dist => 'rke3', etcd => JSON::MaybeXS::true }, { dist => 'rke3', etcd => 'yes' }) {
        my $c     = config_for($k8s);
        my @lines = $c->validate;
        my $name  = join ', ', map { "$_: " . (ref $k8s->{$_} eq 'ARRAY' ? 'a list' : "$k8s->{$_}") } sort keys %$k8s;
        ok scalar(@lines), "$name: validate() has a line" or next;
        ok !defined eval { $c->etcd }, "$name: etcd refuses";
        is $@, join('; ', @lines) . "\n", "$name: in validate()'s words";
        my $dist_ok = !defined $k8s->{dist} || $k8s->{dist} ne 'rke3';
        for my $m (qw( kubernetes version ), $dist_ok ? qw( distribution supervisor_port ) : ()) {
            eval { $c->$m };
            is $@, '', "$name: $m reads on";
        }
    }
};

# --- 5. at the path kubernetes ------------------------------------------------------------------

subtest 'spec_errors finds the line at kubernetes' => sub {
    my $c = config_for({ dist => 'rke2', etcd => JSON::MaybeXS::false });
    is_deeply [ $c->spec_errors('kubernetes') ], [ $RKE2_SET ], 'at kubernetes';
    is_deeply [ $c->spec_errors('name', 'control_planes') ], [], 'and nowhere else';
};

done_testing;
