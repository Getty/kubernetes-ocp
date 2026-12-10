#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use Path::Tiny qw( path );

use lib 'lib';
use OCP;
use OCP::Config;

#
# k482 (wave B, state): robocop runs only where ocp.yaml says.
#
# The claims here:
#   1. no robocop: block is off -- with a hetzner control plane, a hetzner
#      worker pool, or neither. ADR 0001's auto-on is reversed.
#   2. robocop_run: cluster for robocop: true, robocop: 1, { enabled: true },
#      a mapping without enabled or run, and run: cluster; external for
#      run: external (with or without enabled: true); undef for false, 0,
#      { enabled: false } -- whatever run says.
#   3. robocop_in_cluster and robocop_external are 1 for exactly their run,
#      robocop_enabled for either; all three 0 when off.
#   4. every accessor refuses what validate() lists at robocop and
#      robocop.run, in validate()'s words -- also with enabled: false, so no
#      reader takes the one ocp.yaml another way than validate() does.
#   5. robocop_arch_warning (amd64 image on all-ARM control planes) speaks
#      only for a robocop in the cluster.
#

local @ARGV = ();
my $ocp    = OCP->new;
my $tmpdir = tempdir(CLEANUP => 1);

my $HETZNER_CP   = "control_planes:\n  provider: hetzner\n  location: fsn1\n  server_type: cx32\n";
my $LOCAL_CP     = "control_planes:\n  provider: local\n";
my $HETZNER_POOL = "workers:\n  - name: w\n    provider: hetzner\n    server_type: cx32\n    location: fsn1\n    nodes: 1\n";

# ocp.yaml as typed: YAML booleans come back as JSON::PP::Boolean.
sub config_from_text {
    my ($text, $cp) = @_;
    my $f = path($tmpdir)->child('t' . int(rand(1_000_000)) . '.yaml');
    $f->spew_utf8("name: k482\n" . ($cp // $LOCAL_CP) . $text);
    return OCP::Config->new(file => $f->stringify, ocp => $ocp);
}

sub reads {
    my ($c) = @_;
    return [ $c->robocop_run, $c->robocop_in_cluster, $c->robocop_external, $c->robocop_enabled ];
}

subtest 'no robocop: block is off, a hetzner provider turns nothing on' => sub {
    for my $case ([ 'hetzner control plane', '', $HETZNER_CP ],
                  [ 'hetzner worker pool',   $HETZNER_POOL, $LOCAL_CP ],
                  [ 'both',                  $HETZNER_POOL, $HETZNER_CP ],
                  [ 'neither',               '', $LOCAL_CP ],
                  [ 'robocop: ~',            "robocop: ~\n", $HETZNER_CP ]) {
        my ($what, $text, $cp) = @$case;
        my $c = config_from_text($text, $cp);
        is_deeply [ $c->validate ], [], "$what: validates";
        is_deeply reads($c), [ undef, 0, 0, 0 ], "$what: robocop_run undef, in_cluster/external/enabled 0";
    }
};

subtest 'cluster: robocop: true and every mapping that does not say otherwise' => sub {
    for my $text ("robocop: true\n", "robocop: 1\n", "robocop:\n  enabled: true\n",
                  "robocop:\n  security_level: secret_approved\n", "robocop:\n  image: raudssus/ocp:1.2.3\n",
                  "robocop:\n  run: cluster\n", "robocop:\n  enabled: true\n  run: cluster\n  security_level: inject\n") {
        (my $shown = $text) =~ s/\n(?=.)/, /g; chomp $shown;
        my $c = config_from_text($text, $HETZNER_CP);
        is_deeply [ $c->validate ], [], "$shown: validates";
        is_deeply reads($c), [ 'cluster', 1, 0, 1 ], "$shown: cluster";
    }
};

subtest 'external: run: external' => sub {
    for my $text ("robocop:\n  run: external\n", "robocop:\n  enabled: true\n  run: external\n",
                  "robocop:\n  run: external\n  security_level: secret_approved\n") {
        (my $shown = $text) =~ s/\n(?=.)/, /g; chomp $shown;
        my $c = config_from_text($text, $HETZNER_CP);
        is_deeply [ $c->validate ], [], "$shown: validates";
        is_deeply reads($c), [ 'external', 0, 1, 1 ], "$shown: external";
    }
};

subtest 'off: false, 0, enabled: false -- whatever run says' => sub {
    for my $text ("robocop: false\n", "robocop: 0\n", "robocop:\n  enabled: false\n",
                  "robocop:\n  enabled: false\n  run: external\n", "robocop:\n  enabled: false\n  run: cluster\n") {
        (my $shown = $text) =~ s/\n(?=.)/, /g; chomp $shown;
        my $c = config_from_text($text, $HETZNER_CP);
        is_deeply [ $c->validate ], [], "$shown: validates";
        is_deeply reads($c), [ undef, 0, 0, 0 ], "$shown: off";
    }
};

subtest 'every accessor refuses what validate() lists, in its words' => sub {
    for my $text ("robocop: external\n", "robocop: no\n", "robocop:\n  enable: true\n",
                  "robocop:\n  enabled: yes\n", "robocop:\n  run: elsewhere\n",
                  "robocop:\n  run: external\n  security_level: inject\n",
                  "robocop:\n  enabled: false\n  run: elsewhere\n",
                  "robocop:\n  enabled: false\n  run: external\n  security_level: inject\n") {
        (my $shown = $text) =~ s/\n(?=.)/, /g; chomp $shown;
        my $c = config_from_text($text, $HETZNER_CP);
        my @lines = $c->validate;
        ok scalar(@lines), "$shown: validate() lists it";
        my $want = join('; ', @lines) . "\n";
        for my $m (qw( robocop_run robocop_in_cluster robocop_external robocop_enabled )) {
            ok !eval { $c->$m; 1 }, "$shown: $m refuses";
            is $@, $want, "$shown: $m in validate()'s words";
        }
    }
};

subtest 'robocop_arch_warning: only for a robocop in the cluster' => sub {
    my $arm = "control_planes:\n  provider: hetzner\n  location: fsn1\n  server_type: cax21\n";
    is config_from_text('', $arm)->robocop_arch_warning, undef, 'ARM control plane, no robocop: block: no warning';
    like config_from_text("robocop: true\n", $arm)->robocop_arch_warning, qr/^\[WARN\] robocop image is amd64 only/,
        'robocop: true: the warning';
    is config_from_text("robocop:\n  run: external\n", $arm)->robocop_arch_warning, undef,
        'run: external: no warning -- its host is not a control plane';
};

done_testing;
