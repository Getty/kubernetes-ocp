#!/usr/bin/env perl
# karr k495 -- ocp deploy-image takes the cluster lock (k481,
# OCP::Role::Cmd::ClusterLock) and refuses a cluster a newer OCP release
# stamped (k487, OCP::Cmd::Apply::CR::refuse_newer_release).
#
# The claims:
#
#   1. deploy-image consumes the role, with the real lock class
#   2. a cluster stamped newer than this ocp, or with a stamp that is no
#      release: refused with the words ocp apply uses, naming the image of
#      the cluster's release -- the Deployment read, then nothing patched
#   3. an older stamp, this release, an object with no stamp, no object
#      (404): it goes on, the patches under the lock, --wait included
#   4. a read of the object that fails: stopped with the cause, nothing
#      patched
#   5. as bin/ocp runs it: newer -> exit 1, the refusal on STDERR; the lock
#      held by another run -> exit 1, the lock's line naming the holder,
#      only reads
#   6. a missing Deployment is still said first: no lock, no release read
#
# Network-free: a fake api that records every call.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use Time::Piece ();

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::ClusterLock;
use OCP::Cmd::DeployImage;
use OCP::ErrorLine;
use OCP::Robocop::Manifest ();
use OCP::Versions;
use OCPTest::Cli qw( run_ocp );
use OCPTest::FakeClusterLock;

OCP::ErrorLine::set_cluster_endpoint(undef);

delete local $ENV{OCP_CLUSTER};
delete local $ENV{OCP_IMAGE_REPO};
delete local $ENV{KUBECONFIG};

# A release of this ocp with one on either side of it, whatever lib/OCP.pm says.
{ no warnings 'once'; $OCP::VERSION = '0.005' }
my $REPO   = $OCP::Robocop::Manifest::IMAGE_REPO;
my $HOLDER = 'bob@desk run 1234abcd';

#### fakes

# The robocop Deployment (none with no_deployment), the OCPCluster with
# {stamp} (no status.release without one), a 404 with absent, or get_fail;
# a Lease ocp-run held by $HOLDER with held. Every call is recorded, in a
# file too when log => is given (a run in a child); every write also goes
# into the lock's events, with whether the lock is held then.
package FakeApi {
    sub new { my ($c, %a) = @_; bless { calls => [], %a }, $c }
    sub k8s { bless {}, 'FakeApi::IO' }
    sub note {
        my ($s, @w) = @_;
        push @{ $s->{calls} }, join ' ', @w;
        Path::Tiny::path($s->{log})->append(join(' ', @w)."\n") if $s->{log};
    }
    sub get {
        my ($s, $kind, @r) = @_;
        $s->note('get', $kind);
        return main::held_lease() if $kind eq 'Lease' && $s->{held};
        return main::deployment() if $kind eq 'Deployment' && !$s->{no_deployment};
        if ($kind eq 'OCPCluster') {
            die $s->{get_fail} if $s->{get_fail};
            die "Kubernetes API error (get $kind): 404 NotFound\n" if $s->{absent};
            return { apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
                     metadata => { name => 'cluster', namespace => 'ocp-system' },
                     status => { defined $s->{stamp} ? (release => { ocpVersion => $s->{stamp} }) : () } };
        }
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    for my $m (qw( ensure create update patch patch_status delete _request )) {
        no strict 'refs';
        *{$m} = sub {
            my ($s) = @_;
            $s->note("write $m");
            push @OCPTest::FakeClusterLock::EVENTS,
                [ $m => ($s->{cmd} && $s->{cmd}{_cluster_lock} ? 'held' : 'free') ];
            die "FakeApi: refused $m\n" if $s->{held};
            return main::deployment();
        };
    }
}
package FakeApi::IO { sub object_to_struct { $_[1] } }

package FakeOCP {
    sub new     { my ($c, %a) = @_; bless { %a }, $c }
    sub config  { $_[0]{config} }
    sub verbose { 0 }
}

package main;

sub micro { Time::Piece::gmtime(int $_[0])->strftime('%Y-%m-%dT%H:%M:%S').'.000000Z' }

sub held_lease {
    return {
        apiVersion => 'coordination.k8s.io/v1', kind => 'Lease',
        metadata   => { name => 'ocp-run', namespace => 'ocp-system', resourceVersion => '7',
                        annotations => { 'ocp.internal/command' => 'apply' } },
        spec       => { holderIdentity => $HOLDER, leaseDurationSeconds => 120,
                        acquireTime => micro(time - 192), renewTime => micro(time) },
    };
}

# A rolled-out robocop Deployment: what the --wait poll is through with.
sub deployment {
    return {
        apiVersion => 'apps/v1', kind => 'Deployment',
        metadata   => { name => 'robocop', namespace => 'ocp-system', generation => 1 },
        spec       => { replicas => 1, template => { spec => { containers => [
                          { name => 'controller', image => "$REPO:0.005" } ] } } },
        status     => { observedGeneration => 1, replicas => 1, updatedReplicas => 1,
                        readyReplicas => 1, availableReplicas => 1 },
    };
}

sub project {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8("name: k495\n");
    return $dir;
}

sub events { [ map { join ' ', @$_ } @OCPTest::FakeClusterLock::EVENTS ] }

# `ocp deploy-image --tag 0.005 [--wait]` from execute, on $api.
sub deploy {
    my ($api, %o) = @_;
    my $dir = project();
    my $cmd = OCP::Cmd::DeployImage->new(
        tag            => '0.005',
        _poll_interval => 0,
        ($o{wait} ? (wait => 1) : ()),
        command_chain  => [ FakeOCP->new(config => $dir->child('ocp.yaml')->stringify) ],
    );
    $api->{cmd} = $cmd;
    no warnings 'redefine';
    local *OCP::Cmd::DeployImage::_build_api = sub { $api->note('api handle'); $api };
    my ($out, $err) = ('', '');
    my ($rv, $died);
    {
        local *STDOUT;
        local *STDERR;
        open STDOUT, '>', \$out or die $!;
        open STDERR, '>', \$err or die $!;
        $rv = eval { $cmd->execute([], []) };
        $died = $@;
    }
    return { rv => $rv, died => $died, out => $out, err => $err, cmd => $cmd };
}

#### 1. the role

subtest 'deploy-image consumes the role, with the real lock' => sub {
    ok(OCP::Cmd::DeployImage->does('OCP::Role::Cmd::ClusterLock'), 'does the role');
    is(OCP::Role::Cmd::ClusterLock->can('_cluster_lock_class')->('OCP::Cmd::DeployImage'),
        'OCP::ClusterLock', 'OCP::ClusterLock by default');
};

#### 2. refused

for my $case (
    [ 'newer',                   '0.006', OCP::Versions->newer_cluster_refusal('0.006'),   qr/Use \Q$REPO:0.006\E\./ ],
    [ 'stamped with no release', '0.2.0', OCP::Versions->invalid_release_refusal('0.2.0'), qr/'0\.2\.0'/ ],
) {
    my ($what, $stamp, $refusal, $names) = @$case;
    subtest "cluster $what ($stamp): refused, nothing patched" => sub {
        local @OCPTest::FakeClusterLock::EVENTS;
        my $api = FakeApi->new(stamp => $stamp);
        my $r = deploy($api);
        is $r->{died}, $refusal, 'the refusal ocp apply gives';
        like $r->{died}, $names, 'naming what to use';
        is_deeply $api->{calls}, [ 'api handle', 'get Deployment', 'get OCPCluster' ],
            'the Deployment read, the object read; nothing after it';
        is_deeply events(), [ 'acquire deploy-image', 'release deploy-image' ],
            'read under the lock, released on the way out; no patch' or diag explain events();
        unlike $r->{out}, qr/rolled|restart/i, 'no rollout said';
        ok !$r->{cmd}{_cluster_lock}, 'nothing left on the command';
    };
}

#### 3. goes on

for my $case (
    [ 'an older release (0.004)'      => stamp  => '0.004' ],
    [ 'this release'                  => stamp  => '0.005' ],
    [ 'an object with no stamp'       => stamp  => undef ],
    [ 'no cluster object (404)'       => absent => 1 ],
) {
    my ($what, %api) = @$case;
    subtest "$what: patched, under the lock" => sub {
        local @OCPTest::FakeClusterLock::EVENTS;
        my $api = FakeApi->new(%api);
        my $r = deploy($api);
        is $r->{died}, '', 'ran' or diag $r->{died};
        is $r->{rv}, 0, 'exit 0';
        is_deeply events(),
            [ 'acquire deploy-image', 'patch held', 'patch held', 'release deploy-image' ],
            'the image and the restart patch under the lock, released at the end'
            or diag explain events();
    };
}

subtest '--wait: the wait is under the lock too' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $api = FakeApi->new(stamp => '0.004');
    my $r = deploy($api, wait => 1);
    is $r->{died}, '', 'ran' or diag $r->{died};
    is $r->{rv}, 0, 'exit 0';
    is_deeply [ grep { /^(?:get|write)/ } @{ $api->{calls} } ],
        [ 'get Deployment', 'get OCPCluster', 'write patch', 'write patch', 'get Deployment' ],
        'the poll after the patches' or diag explain $api->{calls};
    is events()->[-1], 'release deploy-image', 'released after the wait';
};

#### 4. a read that fails

subtest 'the object cannot be read: stopped with the cause, nothing patched' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $api = FakeApi->new(get_fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n");
    my $r = deploy($api);
    like $r->{died}, qr/\ACould not read the OCP release this cluster records: [^\n]*403 Forbidden[^\n]*\nNothing was changed\.\n\z/,
        'what it could not read, with the cause' or diag $r->{died};
    is_deeply events(), [ 'acquire deploy-image', 'release deploy-image' ], 'no patch'
        or diag explain events();
};

#### 5. as bin/ocp runs it

sub calls { my ($log) = @_; return -e $log ? [ path($log)->lines_utf8({ chomp => 1 }) ] : [] }

subtest 'ocp deploy-image on a newer cluster: exit 1, the refusal on STDERR' => sub {
    my $dir = project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, sub {
        no warnings 'redefine';
        my $api = FakeApi->new(log => $log, stamp => '0.006');
        *OCP::Cmd::DeployImage::_build_api = sub { $api };
    }, 'deploy-image', '--tag', '0.005');
    is $r->{exit}, 1, 'exit 1';
    is $r->{err}, 'Error: '.OCP::Versions->newer_cluster_refusal('0.006'), 'STDERR: the refusal'
        or diag $r->{err};
    is_deeply calls($log), [ 'get Deployment', 'get OCPCluster' ], 'reads only'
        or diag explain calls($log);
};

my $REFUSAL = qr/the cluster is locked by \Q$HOLDER\E \(ocp apply\), held for 3m1[2-4]s; the lock expires in (?:1m5\d|2m00)s unless its holder renews it\n\z/;

subtest 'ocp deploy-image while another run holds the lock: refused, nothing patched' => sub {
    my $dir = project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, sub {
        no warnings 'redefine';
        my $api = FakeApi->new(log => $log, held => 1, stamp => '0.005');
        *OCP::Cmd::DeployImage::_cluster_lock_class = sub { 'OCP::ClusterLock' };
        *OCP::Cmd::DeployImage::_build_api = sub { $api };
    }, 'deploy-image', '--tag', '0.005');
    is $r->{signal}, 0, 'no signal';
    is $r->{exit}, 1, 'exit 1';
    like $r->{err}, qr/\AError: $REFUSAL/, 'STDERR: the lock\'s line, naming the holder and its command'
        or diag $r->{err};
    is_deeply calls($log), [ 'get Deployment', 'get Lease' ],
        'the Deployment read, the Lease read; no release read, no patch'
        or diag explain calls($log);
};

subtest 'a refusing lock from execute: nothing after the acquire' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    local $OCPTest::FakeClusterLock::REFUSE = "k495 refused\n";
    my $api = FakeApi->new(stamp => '0.005');
    my $r = deploy($api);
    is $r->{died}, "k495 refused\n", 'dies with the lock\'s line';
    is_deeply events(), [ 'acquire deploy-image' ], 'no patch' or diag explain events();
    is_deeply $api->{calls}, [ 'api handle', 'get Deployment' ], 'no object read';
};

#### 6. a missing Deployment first

subtest 'no robocop Deployment: said as before, no lock, no release read' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $api = FakeApi->new(stamp => '0.006', no_deployment => 1);
    my $r = deploy($api);
    like $r->{died}, qr/\Arobocop Deployment not found in namespace 'ocp-system'/, 'the old line';
    is_deeply events(), [], 'no lock';
    is_deeply $api->{calls}, [ 'api handle', 'get Deployment' ], 'no object read';
};

done_testing;
