#!/usr/bin/env perl
# karr k495 -- ocp node rm refuses a cluster a newer OCP release stamped
# (k487, OCP::Cmd::Apply::CR::refuse_newer_release). Its cluster lock is
# k494's, t/494-node-lock.t.
#
# The claims:
#
#   1. a cluster stamped newer than this ocp, or with a stamp that is no
#      release: refused with the words ocp apply uses, naming the image of
#      the cluster's release -- under the lock, before the provider (key,
#      PIN2) and the teardown; --keep-machine too
#   2. an older stamp, this release, an object with no stamp, no object
#      (404): the node is torn down, as before
#   3. a read of the object that fails: stopped with the cause, nothing torn
#      down
#   4. as bin/ocp runs it: newer -> exit 1, the refusal on STDERR, STDOUT
#      empty, only reads
#
# Network-free: a fake api; the provider and OCP::Node's teardown are stubs
# that record themselves.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::Cmd::Node::Rm;
use OCP::ErrorLine;
use OCP::Node;
use OCP::Robocop::Manifest ();
use OCP::Versions;
use OCPTest::Cli qw( run_ocp );
use OCPTest::FakeClusterLock;

OCP::ErrorLine::set_cluster_endpoint(undef);

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{KUBECONFIG};
delete local $ENV{HETZNER_API_TOKEN};

# A release of this ocp with one on either side of it, whatever lib/OCP.pm says.
{ no warnings 'once'; $OCP::VERSION = '0.005' }
my $REPO = $OCP::Robocop::Manifest::IMAGE_REPO;

#### fakes

# The OCPNode worker-9, the OCPCluster with {stamp} (no status.release
# without one), a 404 with absent, or get_fail. Every call is recorded, in
# a file too when log => is given (a run in a child); every write is
# refused.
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
        my %a = @r % 2 ? (name => @r) : @r;
        $s->note('get', $kind);
        return main::ocpnode() if $kind eq 'OCPNode' && $a{name} eq 'worker-9';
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
        *{$m} = sub { $_[0]->note("write $m"); die "FakeApi: unexpected $m\n" };
    }
}
package FakeApi::IO { sub object_to_struct { $_[1] } }

package main;

sub ocpnode {
    return { apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
             metadata   => { name => 'worker-9', namespace => 'ocp-system' },
             spec       => { role => 'worker', providerRef => 'ssh-default', host => '10.0.0.9' },
             status     => { phase => 'Ready' } };
}

sub events { [ map { join ' ', @$_ } @OCPTest::FakeClusterLock::EVENTS ] }

# `ocp node rm worker-9 [--keep-machine]` on $api: the provider and the
# teardown are stubs that put themselves into the events.
sub node_rm {
    my ($api, %o) = @_;
    my $rm = OCP::Cmd::Node::Rm->new(k8s => $api, ($o{keep_machine} ? (keep_machine => 1) : ()));
    no warnings 'redefine';
    local *OCP::Cmd::Node::Rm::_provider = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ 'provider' ];
        return;
    };
    local *OCP::Cmd::Node::Rm::_machine_left = sub { "nothing\n" };
    local *OCP::Node::teardown = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ 'teardown' ];
        return 1;
    };
    my ($out, $err) = ('', '');
    my ($rv, $died);
    {
        local *STDOUT;
        local *STDERR;
        open STDOUT, '>', \$out or die $!;
        open STDERR, '>', \$err or die $!;
        $rv = eval { $rm->execute([ 'worker-9' ], []) };
        $died = $@;
    }
    return { rv => $rv, died => $died, out => $out, err => $err };
}

#### 1. refused

for my $case (
    [ 'newer',                   '0.006', OCP::Versions->newer_cluster_refusal('0.006'),   qr/Use \Q$REPO:0.006\E\./ ],
    [ 'stamped with no release', '0.2.0', OCP::Versions->invalid_release_refusal('0.2.0'), qr/'0\.2\.0'/ ],
) {
    my ($what, $stamp, $refusal, $names) = @$case;
    for my $keep (0, 1) {
        my $how = $keep ? ', --keep-machine' : '';
        subtest "cluster $what ($stamp)$how: refused, nothing torn down" => sub {
            local @OCPTest::FakeClusterLock::EVENTS;
            my $api = FakeApi->new(stamp => $stamp);
            my $r = node_rm($api, keep_machine => $keep);
            is $r->{died}, $refusal, 'the refusal ocp apply gives';
            like $r->{died}, $names, 'naming what to use';
            is_deeply $api->{calls}, [ 'get OCPNode', 'get OCPCluster' ],
                'the OCPNode read, the object read; nothing after it';
            is_deeply events(), [ 'acquire node rm', 'release node rm' ],
                'read under the lock; no provider (key, PIN2), no teardown'
                or diag explain events();
            is $r->{out}, '', 'nothing on STDOUT';
        };
    }
}

#### 2. goes on

for my $case (
    [ 'an older release (0.004)'      => stamp  => '0.004' ],
    [ 'this release'                  => stamp  => '0.005' ],
    [ 'an object with no stamp'       => stamp  => undef ],
    [ 'no cluster object (404)'       => absent => 1 ],
) {
    my ($what, %api) = @$case;
    subtest "$what: torn down, as before" => sub {
        local @OCPTest::FakeClusterLock::EVENTS;
        my $r = node_rm(FakeApi->new(%api));
        is $r->{died}, '', 'ran' or diag $r->{died};
        is $r->{rv}, 0, 'exit 0';
        is_deeply events(), [ 'acquire node rm', 'provider', 'teardown', 'release node rm' ],
            'provider and teardown under the lock' or diag explain events();
        is $r->{out}, "Node 'worker-9' removed.\n", 'the line it always said';
    };
}

subtest 'an older release, --keep-machine: removed as before' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_rm(FakeApi->new(stamp => '0.004'), keep_machine => 1);
    is $r->{rv}, 0, 'exit 0' or diag $r->{died};
    is_deeply events(), [ 'acquire node rm', 'teardown', 'release node rm' ], 'teardown, no provider'
        or diag explain events();
};

#### 3. a read that fails

subtest 'the object cannot be read: stopped with the cause, nothing torn down' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_rm(FakeApi->new(get_fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n"));
    like $r->{died}, qr/\ACould not read the OCP release this cluster records: [^\n]*403 Forbidden[^\n]*\nNothing was changed\.\n\z/,
        'what it could not read, with the cause' or diag $r->{died};
    is_deeply events(), [ 'acquire node rm', 'release node rm' ], 'no provider, no teardown'
        or diag explain events();
};

#### 4. as bin/ocp runs it

sub calls { my ($log) = @_; return -e $log ? [ path($log)->lines_utf8({ chomp => 1 }) ] : [] }

subtest 'ocp node rm on a newer cluster: exit 1, the refusal on STDERR, STDOUT empty' => sub {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(
        "name: k495\nkubernetes:\n  dist: k3s\ncontrol_planes:\n  provider: ssh\n  host: cp.k495.test\n");
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, sub {
        no warnings 'redefine';
        my $api = FakeApi->new(log => $log, stamp => '0.006');
        *OCP::Cmd::Node::Rm::_k8s     = sub { $api };
        *OCP::Cmd::Node::Rm::_provider = sub { $api->note('provider'); return };
        *OCP::Node::teardown           = sub { $api->note('teardown'); 1 };
    }, 'node', 'rm', 'worker-9');
    is $r->{exit}, 1, 'exit 1';
    is $r->{err}, 'Error: '.OCP::Versions->newer_cluster_refusal('0.006'), 'STDERR: the refusal'
        or diag $r->{err};
    is $r->{out}, '', 'STDOUT empty';
    is_deeply calls($log), [ 'get OCPNode', 'get OCPCluster' ], 'reads only: no provider, no teardown'
        or diag explain calls($log);
};

done_testing;
