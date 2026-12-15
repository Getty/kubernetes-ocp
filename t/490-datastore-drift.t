#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use Cwd ();
use File::Temp qw( tempdir );
use Path::Tiny qw( path );

use lib 'lib';
use OCP;
use OCP::Config;
use OCP::Drift;

# Before anything here loads OCP::Rex: OCP::Drift reads the datastore answer
# without Rex, so ocp status stays Rex-free (t/391, t/395).
my $rex_after_drift = exists $INC{'Rex.pm'} ? 1 : 0;

#
# k490: OCP::Drift tells when the first K3s server's datastore and ocp.yaml's
# kubernetes.etcd disagree. Plan step 3 and the maintainer's decision of
# 2026-12-15: ocp update converts false -> true after a confirmation; true ->
# false does not exist; apply never converts.
#
# The claims:
#   1. etcd: true, the first server on SQLite: one rex_probe entry on that
#      host, expected etcd, actual sqlite, no remedy, a manual_step that sends
#      to ocp update and says it asks, the API outage and no way back; report
#      only for apply and status (apply_closes);
#   2. etcd: false or not set, the first server on etcd: one entry whose step
#      is to set kubernetes.etcd: true, as there is no way back to SQLite;
#   3. agreeing datastores, no server yet (none) and a host the prober skipped
#      are no entry;
#   4. RKE2 -- dist: rke2 or no dist -- is never probed and never an entry,
#      whatever the host would answer;
#   5. a probe that throws or an answer without the OCP-DATASTORE line is one
#      error entry, drift unknown, the cause carped -- never "no drift"; a
#      kubernetes.etcd OCP::Config refuses likewise, without a probe;
#   6. the probe asks the first control plane only, at the address the other
#      host probes use (private_ip under address: private), with
#      distribution => 'k3s';
#   7. detect() carries the entry when it has a rex_prober;
#   8. OCP::Drift parses the line as OCP::Rex does, and loads no Rex for it.
#

local @ARGV = ();
my $ocp    = OCP->new;
my $tmpdir = tempdir(CLEANUP => 1);
my $n      = 0;

sub config_for {
    my ($yaml) = @_;
    my $f = path($tmpdir)->child('c' . ++$n . '.yaml');
    $f->spew_utf8($yaml);
    return OCP::Config->new(file => "$f");
}

sub k3s {
    my ($etcd_line) = @_;
    return config_for(<<"YAML");
name: k490
kubernetes:
  dist: k3s
$etcd_line
control_planes:
  provider: ssh
  public_ip: 10.0.0.1
  host: cp.k490.test
YAML
}

# A prober that answers detect_server_datastore with $answer (a datastore,
# raw stdout via { stdout => ... }, a coderef, or undef for skipped) and every
# other task with clean output, recording each call.
sub prober {
    my ($answer, $calls) = @_;
    return sub {
        my ($host, $task, $params) = @_;
        push @$calls, { host => $host, task => $task, params => $params };
        return { stdout => '', exit => 0 } unless $task eq 'detect_server_datastore';
        return $answer->(@_) if ref $answer eq 'CODE';
        return $answer if ref $answer eq 'HASH' || !defined $answer;
        return { stdout => "some rex noise\nOCP-DATASTORE $answer\n", exit => 0 };
    };
}

sub datastore_drift {
    my ($config, $answer, $calls) = @_;
    $calls //= [];
    return OCP::Drift->new(config => $config, rex_prober => prober($answer, $calls))->datastore_drift;
}

sub ds_calls { grep { $_->{task} eq 'detect_server_datastore' } @{ $_[0] } }

#### 1: etcd true, the first server on SQLite

{
    my @calls;
    my @drift = datastore_drift(k3s('  etcd: true'), 'sqlite', \@calls);
    is scalar @drift, 1, 'etcd: true on SQLite: one entry';
    my $e = $drift[0] // {};
    is $e->{kind},      'rex_probe',     'a host-side finding';
    is $e->{component}, 'k3s_datastore', 'component k3s_datastore';
    is $e->{host},      '10.0.0.1',      'on the first server';
    is $e->{expected},  'etcd',          'expected etcd';
    is $e->{actual},    'sqlite',        'actual sqlite';
    ok !$e->{remedy}, 'no remedy: apply never converts';
    is(OCP::Drift->apply_closes($e), 0, 'report only: apply does not close it');
    like $e->{message}, qr/\AK3s datastore on 10\.0\.0\.1: kubernetes\.etcd is true, but the first server runs on SQLite\z/,
        'message: the host, the key and what runs';
    like $e->{manual_step}, qr/\ARun 'ocp update'/, 'step: ocp update';
    like $e->{manual_step}, qr/asks first/,           'step: it asks first';
    like $e->{manual_step}, qr/API is down/,          'step: the API outage';
    like $e->{manual_step}, qr/cannot be undone/,     'step: no way back';
    is_deeply [ OCP::Drift->format_lines(\@drift) ],
        [ '  [drift] '.$e->{message}, '          '.$e->{manual_step} ],
        'format_lines prints the step under it';
}

#### 2: etcd false or not set, the first server on etcd

for my $case ([ 'etcd: false', '  etcd: false' ], [ 'etcd not set', '' ]) {
    my ($what, $line) = @$case;
    my @drift = datastore_drift(k3s($line), 'etcd');
    is scalar @drift, 1, "$what on etcd: one entry";
    my $e = $drift[0] // {};
    is $e->{kind},     'rex_probe', "$what: a host-side finding";
    is $e->{expected}, 'sqlite',    "$what: expected sqlite";
    is $e->{actual},   'etcd',      "$what: actual etcd";
    ok !$e->{remedy}, "$what: no remedy";
    like $e->{message}, qr/kubernetes\.etcd is false or not set, but the first server runs on embedded etcd\z/,
        "$what: message";
    like $e->{manual_step}, qr/\ASet kubernetes\.etcd: true in ocp\.yaml/, "$what: step is to set the key";
    like $e->{manual_step}, qr/cannot go back to SQLite/, "$what: no way back";
    unlike $e->{manual_step}, qr/ocp update/, "$what: not sent to ocp update";
}

#### 3: agreement, no server, skipped

{
    is_deeply [ datastore_drift(k3s('  etcd: true'),  'etcd') ],   [], 'etcd: true on etcd: no entry';
    is_deeply [ datastore_drift(k3s('  etcd: false'), 'sqlite') ], [], 'etcd: false on SQLite: no entry';
    is_deeply [ datastore_drift(k3s(''),              'sqlite') ], [], 'etcd not set on SQLite: no entry';
    is_deeply [ datastore_drift(k3s('  etcd: true'),  'none') ],   [], 'no server set up yet: no entry';

    my @calls;
    is_deeply [ datastore_drift(k3s('  etcd: true'), undef, \@calls) ], [], 'a host the prober skipped: no entry';
    is scalar(ds_calls(\@calls)), 1, 'it was asked';
}

#### 4: RKE2 is never probed

for my $case ([ 'dist: rke2', "kubernetes:\n  dist: rke2\n" ], [ 'no dist', '' ],
              [ 'dist: rke2, etcd: true', "kubernetes:\n  dist: rke2\n  etcd: true\n" ]) {
    my ($what, $k8s) = @$case;
    my $config = config_for("name: k490\n${k8s}control_planes:\n  provider: ssh\n  public_ip: 10.0.0.1\n");
    my @calls;
    is_deeply [ datastore_drift($config, 'sqlite', \@calls) ], [], "$what: no entry, though the host says sqlite";
    is scalar(ds_calls(\@calls)), 0, "$what: detect_server_datastore never ran";
}

#### 5: could not check

{
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, $_[0] };

    my @drift = datastore_drift(k3s('  etcd: true'),
        sub { die "ssh: connect to host 10.0.0.1 port 22: Connection timed out\nsecond line\n" });
    is scalar @drift, 1, 'a probe that throws: one entry';
    my $e = $drift[0] // {};
    is $e->{kind}, 'error', 'kind error, drift unknown';
    is $e->{component}, 'k3s_datastore', 'component k3s_datastore';
    is $e->{host}, '10.0.0.1', 'names the host';
    is $e->{message}, 'K3s datastore: could not probe 10.0.0.1, drift unknown: '
        . 'ssh: connect to host 10.0.0.1 port 22: Connection timed out', 'message: the first line of the cause';
    ok !$e->{remedy}, 'no remedy';
    is(OCP::Drift->apply_closes($e), 0, 'not closed by apply');
    is scalar @warn, 1, 'carped once';
    like $warn[0] // '', qr/detect_server_datastore' on 10\.0\.0\.1 failed: ssh: connect.*\nsecond line/s,
        'the carp has the whole cause';

    @warn = ();
    @drift = datastore_drift(k3s(''), { stdout => "Rex::Rancher said something else\n", exit => 0 });
    is scalar @drift, 1, 'no OCP-DATASTORE line: one entry';
    is $drift[0]{kind}, 'error', 'kind error, not "no drift"';
    like $drift[0]{message}, qr/\AK3s datastore: could not probe 10\.0\.0\.1, drift unknown: detect_server_datastore printed no OCP-DATASTORE line/,
        'message says the answer was missing';
    is scalar @warn, 1, 'carped once';

    @warn = ();
    my @calls;
    @drift = datastore_drift(k3s('  etcd: maybe'), 'sqlite', \@calls);
    is scalar @drift, 1, 'a refused kubernetes.etcd: one entry';
    is $drift[0]{kind}, 'error', 'kind error';
    is $drift[0]{message}, "K3s datastore: ocp.yaml does not say which datastore to expect, drift unknown: "
        . "kubernetes.etcd: must be true or false, not 'maybe'", "message: validate()'s line";
    is scalar(ds_calls(\@calls)), 0, 'nothing was probed';
    is scalar @warn, 1, 'carped once';
}

#### 6: the first control plane, at the probe address

{
    my @calls;
    datastore_drift(config_for(<<'YAML'), 'etcd', \@calls);
name: k490
kubernetes:
  dist: k3s
  etcd: true
control_planes:
  - provider: ssh
    address: private
    public_ip: 10.0.0.1
    private_ip: 10.1.0.1
    host: cp1.k490.test
  - provider: ssh
    public_ip: 10.0.0.2
YAML
    my @ds = ds_calls(\@calls);
    is scalar @ds, 1, 'one probe, of the first control plane only';
    is $ds[0]{host}, '10.1.0.1', 'at its private_ip under address: private';
    is_deeply $ds[0]{params}, { distribution => 'k3s' }, 'with distribution => k3s';

    @calls = ();
    datastore_drift(config_for(<<'YAML'), 'etcd', \@calls);
name: k490
kubernetes:
  dist: k3s
control_planes:
  provider: ssh
  host: cp.k490.test
YAML
    is +(ds_calls(\@calls))[0]{host}, 'cp.k490.test', 'at its host when no address is pinned';
}

#### 7: detect carries it

{
    my @calls;
    my $drift = OCP::Drift->new(config => k3s('  etcd: true'), rex_prober => prober('sqlite', \@calls))->detect;
    is_deeply [ map { $_->{component} } grep { $_->{component} eq 'k3s_datastore' } @$drift ], ['k3s_datastore'],
        'detect: the datastore entry is in';
    is_deeply [ OCP::Drift->new(config => k3s('  etcd: true'))->datastore_drift ], [],
        'without a rex_prober nothing is probed';
}

#### 8: one parse, no Rex

{
    is $rex_after_drift, 0, 'loading OCP::Drift loaded no Rex';
    ok !exists $INC{'Rex.pm'}, 'nor did probing the datastore';

    require OCP::Rex;
    for my $out ("OCP-DATASTORE etcd\n", "x\nOCP-DATASTORE sqlite\ny\n", "  OCP-DATASTORE none  \n",
                 "OCP-DATASTORE mysql\n", "", "OCP-DATASTORE\n", "say OCP-DATASTORE etcd\n") {
        my $drift = eval { OCP::Drift->datastore_from_output($out) } // ($@ ? 'DIES' : 'undef');
        my $rex   = eval { OCP::Rex->datastore_from_output($out) }   // ($@ ? 'DIES' : 'undef');
        (my $show = $out) =~ s/\n/\\n/g;
        is $drift, $rex, "OCP::Drift parses '$show' as OCP::Rex does ($rex)";
    }
    is $OCP::Drift::DATASTORE_MARKER, do { no warnings 'once'; $OCP::Rex::DATASTORE_MARKER }, 'the same marker';
}

like $INC{'OCP/Drift.pm'}, qr{\Alib/}, 'OCP::Drift came from ./lib';
diag 'OCP::Drift from ' . Cwd::abs_path($INC{'OCP/Drift.pm'});

done_testing;
