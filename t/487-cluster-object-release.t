#!/usr/bin/env perl
# karr k487 step 1 -- OCP::ClusterObject->recorded_release: the one copy of
# "which release does this cluster record", four answers never merged:
#
#   recorded   the stamp, as a string, as written (invalid ones too: deciding
#              that is OCP::Versions->release_relation's call)
#   absent     a 404: no object, or no CRD
#   unstamped  an object whose status.release.ocpVersion is missing, empty
#              or no scalar
#   (dies)     any other failed read, with its cause
#
# Network-free: an inline fake api answering the one GET.

use strict;
use warnings;
use Test::More;

use lib 'lib';

use OCP;
use OCP::ClusterObject;
use OCP::ErrorLine;
OCP::ErrorLine::set_cluster_endpoint(undef);

use lib 't/lib';
use OCPTest::FakeClusterObject;

package FakeK8s {
    sub new              { bless {}, shift }
    sub object_to_struct { $_[1]{struct} }
}

package FakeApi {
    # answer: a struct (the object), or an error to die with.
    sub new { my ($c, %a) = @_; bless { %a, gets => [] }, $c }
    sub k8s { FakeK8s->new }
    sub get {
        my ($self, @args) = @_;
        push @{ $self->{gets} }, \@args;
        die $self->{dies} if defined $self->{dies};
        return { struct => $self->{object} };
    }
}

package main;

sub release_of {
    my (%api) = @_;
    my $api = FakeApi->new(%api);
    my $r = OCP::ClusterObject->new(api => $api)->recorded_release;
    return ($r, $api);
}

sub object_with { +{ metadata => { name => 'cluster' }, status => { @_ } } }

subtest 'recorded: the stamp as a string' => sub {
    my ($r, $api) = release_of(object => object_with(release => { ocpVersion => '0.001' }));
    is_deeply $r, { state => 'recorded', version => '0.001' }, 'recorded 0.001';
    is_deeply $api->{gets}, [ [ 'OCPCluster', 'cluster', namespace => 'ocp-system' ] ],
        'one GET of OCPCluster ocp-system/cluster';

    ($r) = release_of(object => object_with(release => { ocpVersion => '0.2.0' }));
    is_deeply $r, { state => 'recorded', version => '0.2.0' },
        'a stamp that is no release is still what is recorded';

    ($r) = release_of(object => object_with(release => { ocpVersion => 0.01 }));
    is $r->{version}, '0.01', 'a number comes back as its string';
    ok !ref $r->{version}, 'a plain string';
};

subtest 'absent: a 404' => sub {
    my ($r) = release_of(dies => "404 Not Found: ocpclusters.ocp.internal \"cluster\" not found\n");
    is_deeply $r, { state => 'absent', version => undef }, 'no object';
};

subtest 'unstamped: an object without a usable stamp' => sub {
    for my $case (
        [ 'no status',           { metadata => { name => 'cluster' } } ],
        [ 'no release',          object_with(hashes => { registry => 'x' }) ],
        [ 'release no mapping',  object_with(release => 'oops') ],
        [ 'no ocpVersion',       object_with(release => { components => { cilium => '1.20.0' } }) ],
        [ 'empty ocpVersion',    object_with(release => { ocpVersion => '' }) ],
        [ 'undef ocpVersion',    object_with(release => { ocpVersion => undef }) ],
        [ 'ocpVersion a list',   object_with(release => { ocpVersion => [ '0.001' ] }) ],
    ) {
        my ($name, $object) = @$case;
        my ($r) = release_of(object => $object);
        is_deeply $r, { state => 'unstamped', version => undef }, $name;
    }
};

subtest 'a failed read dies with its cause, and blames no stamp' => sub {
    my $ok = eval { release_of(dies => "500 Internal Server Error: etcd timeout\n"); 1 };
    ok !$ok, 'dies';
    like $@, qr/^could not read OCPCluster ocp-system\/cluster: .*etcd timeout/,
        'names the object and the cause';
    unlike $@, qr/no OCP version|not stamped|unstamped/, 'no word about a stamp';

    $ok = eval { release_of(dies => "Connection refused\n"); 1 };
    ok !$ok, 'an API that does not answer dies too';
    like $@, qr/Connection refused/, 'with its cause';
};

# The fake the command tests hand in for the object (steps 2-5 switch the
# commands to recorded_release): the same answers for the same states.
subtest 'OCPTest::FakeClusterObject->recorded_release answers as the real one' => sub {
    my $F = 'OCPTest::FakeClusterObject';

    my $fake = $F->new(release => '0.001');
    is_deeply $fake->recorded_release, { state => 'recorded', version => '0.001' }, 'recorded';
    is_deeply [ map { $_->[0] } @{ $fake->calls } ], [ 'recorded_release', 'read' ],
        'logged, with the read it makes';

    is_deeply $F->new(release => '0.2.0')->recorded_release,
        { state => 'recorded', version => '0.2.0' }, 'an invalid stamp is still recorded';
    is_deeply $F->new(absent => 1, release => '0.001')->recorded_release,
        { state => 'absent', version => undef }, 'absent';
    is_deeply $F->new->recorded_release,
        { state => 'unstamped', version => undef }, 'unstamped: no release';
    is_deeply $F->new(release => '')->recorded_release,
        { state => 'unstamped', version => undef }, 'unstamped: an empty release';
    is_deeply $F->new(release => [ '0.001' ])->recorded_release,
        { state => 'unstamped', version => undef }, 'unstamped: a release that is no scalar';

    my $ok = eval { $F->new(release => '0.001', read_dies => "could not read OCPCluster ocp-system/cluster: boom\n")->recorded_release; 1 };
    ok !$ok, 'read_dies: dies';
    like $@, qr/^could not read OCPCluster ocp-system\/cluster: boom$/, 'with the configured error';

    my $real = OCP::ClusterObject->new(api => FakeApi->new(object => object_with(release => { ocpVersion => '0.001' })));
    is_deeply $F->new(release => '0.001')->recorded_release, $real->recorded_release,
        'the same answer as the real object for the same stamp';
};

done_testing;
