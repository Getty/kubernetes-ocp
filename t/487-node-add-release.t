#!/usr/bin/env perl
# karr k487 step 6 -- ocp node add and the release the cluster object records.
#
# The claims:
#
#   1. right after the API handle, before anything else it asks or writes,
#      node add reads the release the cluster object records
#   2. a cluster of another release is refused both ways -- node add moves no
#      cluster between releases: older names ocp update, newer the image of its
#      release, a stamp that is no release its value -- with apply's words,
#      nothing written
#   3. no object (404), no stamp, or this release: it goes on
#   4. a read that fails stops it with the cause, nothing written
#   5. as bin/ocp runs it: exit 1, the refusal on STDERR, STDOUT empty
#
# Network-free: a fake api; every step after the check is a marker that stops
# the run, so "went on" means it got past the check and nothing more.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::Cmd::Node::Add;
use OCP::ErrorLine;
use OCP::Robocop::Manifest ();
use OCP::Versions;
use OCPTest::Cli qw( run_ocp );

OCP::ErrorLine::set_cluster_endpoint(undef);

my $CURRENT = $OCP::VERSION;
my $REPO    = $OCP::Robocop::Manifest::IMAGE_REPO;

package FakeK8s { sub new { bless {}, shift } sub object_to_struct { $_[1] } }

# The OCPCluster with {stamp} (none: no status.release), or a 404 with
# absent, or get_fail. Every write is logged and refused.
package FakeApi {
    sub new { my ($c, %a) = @_; bless { calls => [], %a }, $c }
    sub k8s { FakeK8s->new }
    sub get {
        my ($self, $kind) = @_;
        push @{ $self->{calls} }, "get $kind";
        die $self->{get_fail} if $self->{get_fail};
        die "Kubernetes API error (get $kind): 404 NotFound\n" if $self->{absent} || $kind ne 'OCPCluster';
        return { apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
                 metadata => { name => 'cluster', namespace => 'ocp-system' },
                 status => { defined $self->{stamp} ? (release => { ocpVersion => $self->{stamp} }) : () } };
    }
    for my $m (qw( ensure create update patch patch_status delete _request )) {
        no strict 'refs';
        *{$m} = sub { push @{ $_[0]{calls} }, "write $m"; die "FakeApi: unexpected $m\n" };
    }
}

package main;

# `ocp node add worker-9 --nowait` up to the release check: the first step
# after it (the Failed-OCPNode check) dies PAST.
sub add_execute {
    my ($api, %o) = @_;
    no warnings 'redefine';
    local *OCP::Cmd::Node::Add::_k8s = sub { push @{ $api->{calls} }, 'api handle'; $api };
    local *OCP::Cmd::Node::Add::_say_failed_is_terminal = sub { die "PAST\n" };
    my $add = OCP::Cmd::Node::Add->new(name => 'worker-9', nowait => 1, role => $o{role} // 'worker');
    my ($out, $err) = ('', '');
    my $died;
    {
        local *STDOUT;
        local *STDERR;
        open STDOUT, '>', \$out or die $!;
        open STDERR, '>', \$err or die $!;
        eval { $add->execute([], []) };
        $died = $@;
    }
    return { died => $died, out => $out, err => $err };
}

sub writes { grep { /^write / } @{ $_[0]{calls} } }

#### 1, 2: refused both ways, with apply's words, nothing written

for my $case (
    [ 'older',         '0.000', OCP::Versions->older_cluster_refusal('0.000'),   qr/Run 'ocp update' first/ ],
    [ 'newer',         '0.002', OCP::Versions->newer_cluster_refusal('0.002'),   qr/Use \Q$REPO:0.002\E\./ ],
    [ 'stamped with no release', '0.2.0', OCP::Versions->invalid_release_refusal('0.2.0'), qr/'0\.2\.0'/ ],
) {
    my ($what, $stamp, $refusal, $names) = @$case;
    for my $role (qw( worker control-plane )) {
        subtest "cluster $what ($stamp), $role: refused, nothing written" => sub {
            my $api = FakeApi->new(stamp => $stamp);
            my $r = add_execute($api, role => $role);
            is $r->{died}, $refusal, 'the refusal ocp apply gives';
            like $r->{died}, $names, 'naming what to do';
            is_deeply $api->{calls}, [ 'api handle', 'get OCPCluster' ],
                'the object read right after the API handle, nothing after it';
            is_deeply [ writes($api) ], [], 'nothing written';
            is $r->{out}, '', 'nothing on STDOUT';
        };
    }
}

#### 3: goes on

for my $case (
    [ 'no cluster object (404)' => absent => 1 ],
    [ 'an object with no stamp' => stamp  => undef ],
    [ 'this release'            => stamp  => $CURRENT ],
    [ 'this release, written longer' => stamp => $CURRENT.'0' ],
) {
    my ($what, %api) = @$case;
    subtest "$what: goes on" => sub {
        my $api = FakeApi->new(%api);
        my $r = add_execute($api);
        is $r->{died}, "PAST\n", 'past the check';
        is_deeply $api->{calls}, [ 'api handle', 'get OCPCluster' ], 'one read';
    };
}

#### 4: a read that fails

subtest 'the object cannot be read: stopped with the cause, nothing written' => sub {
    my $api = FakeApi->new(get_fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n");
    my $r = add_execute($api);
    like $r->{died}, qr/\ACould not read the OCP release this cluster records: [^\n]*403 Forbidden[^\n]*\nNothing was changed\.\n\z/,
        'what it could not read, with the cause' or diag $r->{died};
    is_deeply [ writes($api) ], [], 'nothing written';
};

#### 5: as bin/ocp runs it

subtest 'ocp node add on an older cluster: exit 1, the refusal on STDERR, STDOUT empty' => sub {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8("name: k487\n");
    my $r = run_ocp($dir, sub {
        no warnings 'redefine';
        my $api = FakeApi->new(stamp => '0.000');
        *OCP::Cmd::Node::Add::_k8s = sub { $api };
    }, 'node', 'add', 'worker-9', '--nowait');
    is $r->{exit}, 1, 'exit 1';
    is $r->{err}, 'Error: '.OCP::Versions->older_cluster_refusal('0.000'), 'STDERR: the refusal';
    is $r->{out}, '', 'STDOUT empty: no node name';
};

done_testing;
