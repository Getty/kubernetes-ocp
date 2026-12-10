#!/usr/bin/env perl
# k482 wave C: what an external robocop (ROBOCOP_BUNDLE) does before and
# while it reconciles.
#
#   1. the cluster object decides whether it starts (Q7 on k482): the same
#      release starts, an older or newer one is refused naming both releases
#      and the image to run, a stamp that is no release is refused, an
#      unstamped object starts with a line on STDERR, no object at all is
#      refused (nothing to read the distribution from)
#   2. distribution and pod CIDR come from the object's spec, checked as the
#      environment's are; a spec without them is refused
#   3. the liveness Lease ocp-system/robocop-external is renewed by GET + PUT
#      (the external Role grants get/update on it, no create, no patch):
#      holderIdentity = the reconciler id, leaseDurationSeconds, a MicroTime
#      renewTime OCP::Node can read; a new holder bumps leaseTransitions
#   4. while it is not renewed (absent, failing, stale) no OCPNode reconcile
#      starts; the first renewal starts what queued up; a failure is said once
#      per cause on STDERR
#
# The in-cluster robocop does none of this: t/33, t/186 and friends.

use strict;
use warnings;
use Test::More;

use Future;
use IO::Async::Loop;
use IO::K8s;
use Kubernetes::REST::APIError;

use lib 'lib';

use OCP;
use OCP::Node;
use OCP::Robocop::Controller;

my $MINE = '' . OCP->VERSION;

package FakeClusterObject {
    our ($RECORDED, $CLUSTER, $DIE);
    sub new              { bless {}, shift }
    sub recorded_release { die $DIE if $DIE; $RECORDED }
    sub read             { die $DIE if $DIE; $CLUSTER }
}

package TestController {
    use parent -norequire, 'OCP::Robocop::Controller';
    our $NOW = 1_000_000;
    our @SPAWNED;
    sub _cluster_object_class { 'FakeClusterObject' }
    sub _now { $NOW }
    sub _spawn {
        my ($self, $cr) = @_;
        push @SPAWNED, $cr->{metadata}{name};
        return $self->loop->new_future;   # still running
    }
}

package FakeAsyncKube {
    my $K8S = IO::K8s->new;
    sub new { my ($c, %a) = @_; bless { updates => [], %a }, $c }
    sub get {
        my ($self, $kind, $name, %a) = @_;
        push @{ $self->{gets} }, [ $kind, $name, $a{namespace} ];
        return $self->{get_result}->() if $self->{get_result};
        return Future->done($K8S->new_object('Lease', $self->{lease}));
    }
    sub new_object { my ($self, $kind, $h) = @_; $K8S->new_object($kind, $h) }
    sub update {
        my ($self, $obj) = @_;
        push @{ $self->{updates} }, $obj->TO_JSON;
        return $self->{update_result} ? $self->{update_result}->() : Future->done($obj);
    }
}

package main;

sub ctrl {
    my (%a) = @_;
    return TestController->new(
        external   => 1,
        kubeconfig => "apiVersion: v1\nkind: Config\n",
        ssh_key    => 'K',
        server_url => 'https://police1:9345',
        join_token => 'T',
        kube       => 'unused: FakeClusterObject reads nothing',
        loop       => IO::Async::Loop->new,
        %a,
    );
}

# (exception, STDERR, STDOUT) of $code.
sub stderr_of (&) {
    my ($code) = @_;
    my ($err, $out) = ('', '');
    open my $efh, '>', \$err or die $!;
    open my $ofh, '>', \$out or die $!;
    local *STDERR = $efh;
    local *STDOUT = $ofh;
    my $ok = eval { $code->(); 1 };
    return ($ok ? undef : $@, $err, $out);
}

sub cluster {
    my (%spec) = @_;
    return { metadata => { name => 'cluster' },
             spec => { clusterName => 'test', distribution => 'k3s', podCidr => '10.44.0.0/16', %spec } };
}

# ---------------------------------------------------------------------------
# 1. release
# ---------------------------------------------------------------------------

subtest 'same release: starts, settings from the cluster object' => sub {
    local $FakeClusterObject::RECORDED = { state => 'recorded', version => $MINE };
    local $FakeClusterObject::CLUSTER  = cluster();
    my $c = ctrl();
    my ($err, $stderr) = stderr_of { $c->_prepare_external };
    is $err, undef, 'no refusal' or diag $err;
    is $c->distribution, 'k3s',          'distribution from spec.distribution';
    is $c->pod_cidr,     '10.44.0.0/16', 'pod CIDR from spec.podCidr';
    is $stderr, '', 'nothing on STDERR';
};

subtest 'another release is refused, naming both and the image to run' => sub {
    for my $case (
        [ '0.0001', qr/records OCP 0\.0001, this robocop is OCP \Q$MINE\E.*Run raudssus\/ocp:0\.0001, or move the cluster to \Q$MINE\E with 'ocp update'/ ],
        [ '9.999',  qr/records OCP 9\.999, newer than this robocop \(OCP \Q$MINE\E\).*Run raudssus\/ocp:9\.999/ ],
        [ 'v1.2',   qr/records 'v1\.2' as its OCP release.*does not start/ ],
    ) {
        my ($theirs, $want) = @$case;
        local $FakeClusterObject::RECORDED = { state => 'recorded', version => $theirs };
        local $FakeClusterObject::CLUSTER  = cluster();
        my $c = ctrl();
        my ($err, $stderr) = stderr_of { $c->_prepare_external };
        like $err, qr/^robocop controller: .*/, "$theirs: refused";
        like $err, $want, "$theirs: says why";
        like $stderr, qr/FATAL: /, "$theirs: the FATAL line on STDERR";
        ok !defined $c->distribution, "$theirs: nothing taken from the object";
    }
};

subtest 'an unstamped object starts with a line on STDERR' => sub {
    local $FakeClusterObject::RECORDED = { state => 'unstamped', version => undef };
    local $FakeClusterObject::CLUSTER  = cluster();
    my $c = ctrl();
    my ($err, $stderr) = stderr_of { $c->_prepare_external };
    is $err, undef, 'starts' or diag $err;
    like $stderr, qr/records no OCP release yet.*starting without the release check/, 'and says so';
    is $c->distribution, 'k3s', 'settings still from the spec';
};

subtest 'no cluster object: refused, nothing to read the distribution from' => sub {
    local $FakeClusterObject::RECORDED = { state => 'absent', version => undef };
    local $FakeClusterObject::CLUSTER  = undef;
    my ($err) = stderr_of { ctrl()->_prepare_external };
    like $err, qr/has no cluster object \(OCPCluster ocp-system\/cluster\).*does not guess.*ocp apply/,
        'refused, naming the object and the fix';
};

subtest 'a cluster object that cannot be read: refused with the cause' => sub {
    local $FakeClusterObject::DIE = "could not read OCPCluster ocp-system/cluster: 403 Forbidden\n";
    my ($err) = stderr_of { ctrl()->_prepare_external };
    like $err, qr/could not read the cluster object: .*403 Forbidden/, 'the cause named';
};

# ---------------------------------------------------------------------------
# 2. distribution / pod CIDR
# ---------------------------------------------------------------------------

subtest 'a spec without distribution or podCidr is refused, naming them' => sub {
    local $FakeClusterObject::RECORDED = { state => 'recorded', version => $MINE };
    for my $case (
        [ { distribution => undef }, qr/no spec\.distribution -- .*before k482/ ],
        [ { podCidr => '' },         qr/no spec\.podCidr -- / ],
        [ { distribution => undef, podCidr => undef }, qr/no spec\.distribution and no spec\.podCidr/ ],
    ) {
        my ($over, $want) = @$case;
        my $cl = cluster();
        for (keys %$over) { defined $over->{$_} ? ($cl->{spec}{$_} = $over->{$_}) : delete $cl->{spec}{$_} }
        local $FakeClusterObject::CLUSTER = $cl;
        my ($err) = stderr_of { ctrl()->_prepare_external };
        like $err, $want, 'refused: ' . join(',', sort keys %$over);
    }
};

subtest 'values the environment would be refused for are refused from the object' => sub {
    local $FakeClusterObject::RECORDED = { state => 'recorded', version => $MINE };
    local $FakeClusterObject::CLUSTER  = cluster(distribution => 'rke3');
    my ($err) = stderr_of { ctrl()->_prepare_external };
    like $err, qr/unknown distribution 'rke3' \(OCPCluster spec\.distribution\)/, 'unknown distribution';
    unlike $err, qr/robocop controller: robocop controller:/, 'said once';

    local $FakeClusterObject::CLUSTER = cluster(podCidr => 'ten-dot-42');
    ($err) = stderr_of { ctrl()->_prepare_external };
    like $err, qr/'ten-dot-42' \(OCPCluster spec\.podCidr\) is no IPv4 CIDR/, 'no CIDR';
};

# ---------------------------------------------------------------------------
# 3. the liveness Lease
# ---------------------------------------------------------------------------

sub lease {
    my (%spec) = @_;
    return { metadata => { name => 'robocop-external', namespace => 'ocp-system', resourceVersion => '7' },
             spec => { %spec } };
}

sub http_fail {
    my ($code) = @_;
    return sub {
        Future->fail(Kubernetes::REST::APIError->new(code => $code, context => 'get Lease',
            body => '{"kind":"Status","code":' . $code . '}'), 'http');
    };
}

subtest 'renewal: GET then PUT of ocp-system/robocop-external' => sub {
    my $kube = FakeAsyncKube->new(lease => lease());
    my $c = ctrl(async_kube => $kube);
    my ($err) = stderr_of { $c->_renew_liveness_tick };

    is_deeply $kube->{gets}, [ [ 'Lease', $OCP::Node::EXTERNAL_LIVENESS_LEASE, $OCP::Node::EXTERNAL_LIVENESS_NAMESPACE ] ],
        'one GET of the Lease OCP::Node reads';
    is scalar @{ $kube->{updates} }, 1, 'one PUT';
    my $put = $kube->{updates}[0];
    is $put->{metadata}{resourceVersion}, '7', 'at the resourceVersion read (409 on a race)';
    is $put->{spec}{holderIdentity}, $c->reconciler_id, 'holderIdentity: the reconciler id';
    like $c->reconciler_id, qr/^robocop-external\@/, '  which is robocop-external@<host>';
    is $put->{spec}{leaseDurationSeconds}, 60, 'leaseDurationSeconds 60';
    like $put->{spec}{renewTime}, qr/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z\z/, 'renewTime: a MicroTime';
    is $put->{spec}{acquireTime}, $put->{spec}{renewTime}, 'first holder: acquired now';
    ok !exists $put->{spec}{leaseTransitions}, 'no transition from nobody';

    my $epoch = OCP::Node::_microtime_epoch($put->{spec}{renewTime});
    ok defined $epoch && abs($epoch - time) < 5, 'OCP::Node reads that renewTime as now';
    ok $c->live, 'live after the renewal';
};

subtest 'renewal keeps acquireTime for the same holder, bumps transitions for a new one' => sub {
    my $c = ctrl();
    my $id = $c->reconciler_id;

    my $same = FakeAsyncKube->new(lease => lease(holderIdentity => $id,
        acquireTime => '2026-12-10T01:00:00.000000Z', leaseTransitions => 3));
    $c = ctrl(async_kube => $same);
    stderr_of { $c->_renew_liveness_tick };
    my $put = $same->{updates}[0];
    is $put->{spec}{acquireTime}, '2026-12-10T01:00:00.000000Z', 'same holder: acquireTime kept';
    is $put->{spec}{leaseTransitions}, 3, 'same holder: no transition';

    my $other = FakeAsyncKube->new(lease => lease(holderIdentity => 'robocop-external@elsewhere',
        acquireTime => '2026-12-10T01:00:00.000000Z', leaseTransitions => 3));
    $c = ctrl(async_kube => $other);
    stderr_of { $c->_renew_liveness_tick };
    $put = $other->{updates}[0];
    is $put->{spec}{holderIdentity}, $id, 'another holder: taken over';
    is $put->{spec}{leaseTransitions}, 4, 'another holder: one transition more';
    isnt $put->{spec}{acquireTime}, '2026-12-10T01:00:00.000000Z', 'another holder: acquired now';
};

# ---------------------------------------------------------------------------
# 4. no reconcile while not live
# ---------------------------------------------------------------------------

sub node { { metadata => { name => $_[0], namespace => 'ocp-system' }, status => { phase => 'Pending' } } }

subtest 'nothing starts before the first renewal; the renewal starts the queue' => sub {
    local @TestController::SPAWNED;
    local $TestController::NOW = 1_000_000;
    my $kube = FakeAsyncKube->new(lease => lease());
    my $c = ctrl(async_kube => $kube);

    ok !$c->live, 'not live before any renewal';
    $c->enqueue(node('w1'));
    is_deeply \@TestController::SPAWNED, [], 'w1 queued, not started';

    my (undef, $stderr) = stderr_of { $c->_renew_liveness_tick };
    is_deeply \@TestController::SPAWNED, [ 'w1' ], 'the renewal starts it';
};

subtest 'stale: renewed more than half the duration ago holds new reconciles' => sub {
    local @TestController::SPAWNED;
    local $TestController::NOW = 1_000_000;
    my $kube = FakeAsyncKube->new(lease => lease());
    my $c = ctrl(async_kube => $kube, max_reconciles => 5);
    stderr_of { $c->_renew_liveness_tick };

    $TestController::NOW += 29;
    ok $c->live, 'live 29s after the renewal (duration 60, one renewal may fail)';
    stderr_of { $c->enqueue(node('w1')) };
    is_deeply \@TestController::SPAWNED, [ 'w1' ], 'w1 starts';

    $TestController::NOW += 2;
    ok !$c->live, 'not live 31s after it';
    $c->enqueue(node('w2'));
    is_deeply \@TestController::SPAWNED, [ 'w1' ], 'w2 held';

    stderr_of { $c->_renew_liveness_tick };
    is_deeply \@TestController::SPAWNED, [ 'w1', 'w2' ], 'the next renewal starts w2';
};

subtest 'an absent Lease: said once on STDERR, nothing starts, keeps trying' => sub {
    local @TestController::SPAWNED;
    my $kube = FakeAsyncKube->new(get_result => http_fail(404));
    my $c = ctrl(async_kube => $kube);
    $c->enqueue(node('w1'));

    my (undef, $first) = stderr_of { $c->_renew_liveness_tick };
    like $first, qr/ERROR: liveness Lease ocp-system\/robocop-external not renewed: it does not exist -- 'ocp robocop bundle' creates it; no OCPNode reconcile starts until it is, retried every 15s/,
        'the 404 named, with who creates it';
    my (undef, $second) = stderr_of { $c->_renew_liveness_tick };
    is $second, '', 'the same cause is not repeated every 15s';
    is scalar @{ $kube->{gets} }, 2, 'but it keeps trying';
    is_deeply \@TestController::SPAWNED, [], 'nothing started';
    is scalar @{ $kube->{updates} }, 0, 'and nothing created: no PUT without a Lease';

    $kube->{get_result} = http_fail(403);
    my (undef, $third) = stderr_of { $c->_renew_liveness_tick };
    like $third, qr/not renewed: .*403/, 'a new cause is said';

    delete $kube->{get_result};
    $kube->{lease} = lease();
    my (undef, undef, $stdout) = stderr_of { $c->_renew_liveness_tick };
    like $stdout, qr/liveness Lease ocp-system\/robocop-external: held as robocop-external\@/,
        'the first renewal on STDOUT';
    is_deeply \@TestController::SPAWNED, [ 'w1' ], 'and the queue starts';

    $kube->{get_result} = http_fail(503);
    stderr_of { $c->_renew_liveness_tick };
    delete $kube->{get_result};
    (undef, undef, $stdout) = stderr_of { $c->_renew_liveness_tick };
    like $stdout, qr/liveness Lease ocp-system\/robocop-external renewed again: held as/,
        'a recovery after a failure on STDOUT';
};

subtest 'a failed PUT (409) is a failed renewal' => sub {
    local @TestController::SPAWNED;
    my $kube = FakeAsyncKube->new(lease => lease(), update_result => http_fail(409));
    my $c = ctrl(async_kube => $kube);
    my (undef, $stderr) = stderr_of { $c->_renew_liveness_tick };
    like $stderr, qr/not renewed: .*409/, 'said';
    ok !$c->live, 'not live';
};

subtest 'in-cluster: no liveness gate' => sub {
    local @TestController::SPAWNED;
    my $c = TestController->new(ssh_key => 'K', server_url => 'U', join_token => 'T',
        distribution => 'rke2', pod_cidr => '10.42.0.0/16', loop => IO::Async::Loop->new);
    $c->enqueue(node('w1'));
    is_deeply \@TestController::SPAWNED, [ 'w1' ], 'starts at once, as before';
};

done_testing;
