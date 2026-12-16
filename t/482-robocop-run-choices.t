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
use OCP::Choices;
use OCP::Config;

#
# k482 (wave A, choices): robocop.run says where robocop runs -- cluster
# (ocp apply installs the Deployment) or external (the operator starts the
# image elsewhere). A key of the robocop: mapping, validated like
# security_level is.
#
# The claims here:
#   1. run: cluster and run: external pass, alone and next to the other keys;
#      absent and null pass (the default is the accessor's, wave B).
#   2. any other value is one line at robocop.run that names both choices and
#      quotes the value as YAML wrote it -- a string, a boolean, a list, a
#      mapping; never a Perl value.
#   3. run: external with security_level: inject is one line at robocop.run:
#      inject hands the key to a pod, and an external robocop has none. With
#      run: cluster, inject passes as it always did.
#   4. robocop: true, false and { enabled: true } still pass and read as they
#      did; robocop_enabled does not change with run (default behaviour is
#      wave B's).
#   5. robocop: external and robocop: cluster as a plain string stay refused
#      (k315: robocop: is true, false or a mapping), with a hint naming the
#      mapping key that was meant.
#   6. spec_errors('robocop.run') is exactly validate()'s lines about it, and
#      spec_errors('robocop') does not carry them.
#

local @ARGV = ();
my $ocp    = OCP->new;
my $tmpdir = tempdir(CLEANUP => 1);
my $local  = { provider => 'local' };

my $RUN_IS = 'robocop.run: must be ' . OCP::Choices::or_list(@OCP::Config::ROBOCOP_RUNS) . ', not ';
my $INJECT = 'robocop.run: external takes no security_level: inject -- inject hands the key to a robocop pod '
           . 'in the cluster, and an external robocop has none; write security_level: secret or secret_approved, '
           . 'or run: cluster';

# Through a file, as ocp reads it: YAML booleans come back as JSON::PP::Boolean.
sub config_for {
    my ($spec) = @_;
    my $f = path($tmpdir)->child('c' . int(rand(1_000_000)) . '.yaml');
    {
        local $YAML::XS::Boolean = 'JSON::PP';
        $f->spew_utf8(YAML::XS::Dump({ name => 'k482', control_planes => $local, %$spec }));
    }
    return OCP::Config->new(file => $f->stringify, ocp => $ocp);
}

# ocp.yaml as typed: YAML::XS reads only a bare true/false as a boolean.
sub config_from_text {
    my ($text) = @_;
    my $f = path($tmpdir)->child('t' . int(rand(1_000_000)) . '.yaml');
    $f->spew_utf8("name: k482\ncontrol_planes:\n  provider: local\n$text");
    return OCP::Config->new(file => $f->stringify, ocp => $ocp);
}

sub errors_for {
    my @e = eval { config_for(@_)->validate };
    return $@ ? ("validate() died: $@") : @e;
}

is_deeply \@OCP::Config::ROBOCOP_RUNS, [qw( cluster external )], 'the two places robocop runs';
ok scalar(grep { $_ eq 'run' } @OCP::Config::ROBOCOP_KEYS), 'run is a key of the robocop: mapping';

subtest 'run: cluster and run: external pass' => sub {
    for my $run (@OCP::Config::ROBOCOP_RUNS) {
        is_deeply [ errors_for({ robocop => { run => $run } }) ], [], "run: $run";
        is_deeply [ errors_for({ robocop => { enabled => JSON::MaybeXS::true, run => $run, image => 'raudssus/ocp:1.2.3' } }) ],
            [], "run: $run with enabled and image";
        is_deeply [ errors_for({ robocop => { run => $run, security_level => 'secret_approved' } }) ], [],
            "run: $run with security_level: secret_approved";
    }
    is_deeply [ config_from_text("robocop:\n  run: external\n")->validate ], [], 'as typed: run: external';
    is_deeply [ config_from_text("robocop:\n  run: ~\n")->validate ], [], 'run: null -- the default';
    is_deeply [ errors_for({ robocop => { enabled => JSON::MaybeXS::true } }) ], [], 'absent -- the default';
};

subtest 'any other run is one line naming both choices' => sub {
    for my $case ([ 'elsewhere', "'elsewhere'" ], [ 'Cluster', "'Cluster'" ], [ 'in-cluster', "'in-cluster'" ],
                  [ '', "''" ], [ JSON::MaybeXS::true, 'true' ], [ JSON::MaybeXS::false, 'false' ],
                  [ [ 'external' ], 'a list' ], [ { external => 1 }, 'a mapping' ]) {
        my ($run, $shown) = @$case;
        my @lines = errors_for({ robocop => { run => $run } });
        is_deeply \@lines, [ $RUN_IS . $shown ], "run: $shown";
        is_deeply [ grep { /\b(?:ARRAY|HASH)\(0x|json::pp/i } @lines ], [], "run: $shown -- no Perl value";
    }
    like $RUN_IS, qr/\bcluster or external\b/, 'the line lists cluster or external';
};

subtest 'run: external with security_level: inject is refused' => sub {
    is_deeply [ errors_for({ robocop => { run => 'external', security_level => 'inject' } }) ], [ $INJECT ],
        'external + inject: one line';
    is_deeply [ config_from_text("robocop:\n  enabled: true\n  run: external\n  security_level: inject\n")->validate ],
        [ $INJECT ], 'as typed, with enabled: true';
    is_deeply [ errors_for({ robocop => { run => 'cluster', security_level => 'inject' } }) ], [],
        'cluster + inject: passes, as inject always did';
    is_deeply [ errors_for({ robocop => { security_level => 'inject' } }) ], [],
        'inject with no run: passes, as it always did';
    is_deeply [ errors_for({ robocop => { run => 'elsewhere', security_level => 'inject' } }) ],
        [ "${RUN_IS}'elsewhere'" ], 'an unknown run: its own line, no conflict claimed';
};

subtest 'robocop: true, false and { enabled: true } are unchanged' => sub {
    for my $case ([ 'robocop: true', 1 ], [ 'robocop: false', 0 ], [ "robocop:\n  enabled: true", 1 ],
                  [ "robocop:\n  enabled: false", 0 ], [ "robocop:\n  enabled: false\n  run: external", 0 ],
                  [ "robocop:\n  run: external", 1 ], [ "robocop:\n  run: cluster", 1 ]) {
        my ($text, $on) = @$case;
        my $c = config_from_text("$text\n");
        is_deeply [ $c->validate ], [], "$text: passes";
        is $c->robocop_enabled, $on, "$text: robocop_enabled reads $on";
    }
};

subtest 'robocop: external as a plain string stays refused (k315)' => sub {
    my $is = 'robocop: must be true, false or a mapping (' . join(', ', @OCP::Config::ROBOCOP_KEYS) . '), not ';
    for my $run (@OCP::Config::ROBOCOP_RUNS) {
        my $c = config_from_text("robocop: $run\n");
        my $want = $is . "'$run'; write robocop: { run: $run }";
        is_deeply [ $c->validate ], [ $want ], "robocop: $run -- refused, with the key that was meant";
        ok !eval { $c->robocop_enabled; 1 }, "robocop: $run -- robocop_enabled refuses it too";
        is $@, "$want\n", "robocop: $run -- in validate()'s words";
    }
    is_deeply [ config_from_text("robocop: no\n")->validate ], [ $is . "'no'; write robocop: false" ],
        'robocop: no -- still refused, its hint unchanged';
};

subtest 'spec_errors: robocop.run is a path of its own' => sub {
    my $c = config_for({ robocop => { enable => 1, run => 'external', security_level => 'inject' } });
    is_deeply [ $c->spec_errors('robocop.run') ], [ $INJECT ], 'robocop.run: its line';
    is_deeply [ $c->spec_errors('robocop') ],
        [ 'robocop.enable: unknown key (must be ' . OCP::Choices::or_list(@OCP::Config::ROBOCOP_KEYS) . ')' ],
        'robocop: not the line under run';
    is_deeply [ $c->spec_errors('robocop', 'robocop.run') ], [ $c->validate ], 'both: validate() in its order';
};

done_testing;
