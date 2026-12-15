package OCPTest::FakeClusterLock;
# The cluster lock (OCP::ClusterLock, k481) as a test of ocp apply or ocp
# update (and ocp node add / node rm, k494; ocp deploy-robocop /
# deploy-image, k495; ocp node rebuild, k486) sees it: no Lease, no API, no
# forked renewer. Loading this module makes OCP::Cmd::Apply, OCP::Cmd::Update,
# OCP::Cmd::Node::Add, OCP::Cmd::Node::Rm, OCP::Cmd::Node::Rebuild,
# OCP::Cmd::DeployRobocop and OCP::Cmd::DeployImage take this class instead
# (their _cluster_lock_class, from OCP::Role::Cmd::ClusterLock), for the
# whole test file:
#
#   use lib 't/lib';
#   use OCPTest::FakeClusterLock;
#
#   @OCPTest::FakeClusterLock::EVENTS   [ acquire|release => command ], in order
#   $OCPTest::FakeClusterLock::REFUSE   a line acquire dies with, when set
#
# The real class and its Lease are t/481-cluster-lock.t's subject.

use strict;
use warnings;

use OCP::Cmd::Apply ();
use OCP::Cmd::Update ();
use OCP::Cmd::Node::Add ();
use OCP::Cmd::Node::Rm ();
use OCP::Cmd::Node::Rebuild ();
use OCP::Cmd::DeployRobocop ();
use OCP::Cmd::DeployImage ();

our @EVENTS;
our $REFUSE;

sub import {
    no strict 'refs';
    no warnings 'redefine';
    *{$_.'::_cluster_lock_class'} = sub { __PACKAGE__ } for qw(
        OCP::Cmd::Apply OCP::Cmd::Update OCP::Cmd::Node::Add OCP::Cmd::Node::Rm OCP::Cmd::Node::Rebuild
        OCP::Cmd::DeployRobocop OCP::Cmd::DeployImage
    );
    return;
}

sub new {
    my ($class, %arg) = @_;
    return bless { %arg }, $class;
}

sub acquire {
    my ($self) = @_;
    push @EVENTS, [ acquire => $self->{command} ];
    die $REFUSE if defined $REFUSE;
    $self->{held} = 1;
    return $self;
}

sub release {
    my ($self) = @_;
    return 0 unless delete $self->{held};
    push @EVENTS, [ release => $self->{command} ];
    return 1;
}

# As OCP::ClusterLock's DEMOLISH: the guard releases when it goes.
sub DESTROY {
    my ($self) = @_;
    local ($@, $!, $?);
    return if ${^GLOBAL_PHASE} eq 'DESTRUCT';
    $self->release;
    return;
}

1;
