#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Path::Tiny qw(path);

use OCP;
use OCP::Config;
use OCP::Cmd::Apply;
use OCP::Cmd::Update;

use lib 't/lib';
use OCPTest::FakeClusterObject;

#
# `ocp update` gates on status.ocpVersion and `ocp version` reports it. The
# only writer was update itself, at the end of a run it refused to start —
# so on a cluster this CLI had just bootstrapped, `ocp update` answered
# "Cluster not yet deployed. Run 'ocp apply' first." while `ocp status` on
# the same project listed a Ready node.
#

local @ARGV = ();
my $ocp = OCP->new;
my $tmpdir = tempdir(CLEANUP => 1);

sub project {
    my ($name, %opts) = @_;
    my $dir = path($tmpdir)->child($name);
    $dir->mkpath;
    my $file = $dir->child('ocp.yaml');
    $ocp->dump_file($file->stringify, {
        name           => $name,
        control_planes => [{ provider => 'ssh', host => '127.0.0.1' }],
    });
    $dir->child('kubeconfig.yaml')->spew("encrypted-placeholder\n")
        if $opts{deployed};
    return $file;
}

package Local::FakeOCP {
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub config  { $_[0]{config} }
    sub verbose { 0 }
}

# Since k480 the stamp goes to the cluster object (status.release.ocpVersion),
# not to .ocp/status.yaml: a second operator with the keys has no copy of
# that file. t/480 covers the write over a fake API; here, that apply's stamp
# reaches the object and leaves the status file alone.
subtest 'apply stamps the OCP version into the cluster object' => sub {
    my $file   = project('stamped');
    my $config = OCP::Config->new(file => $file->stringify, ocp => $ocp);
    my $object = OCPTest::FakeClusterObject->new;
    my $apply  = OCP::Cmd::Apply->new(command_chain => [ Local::FakeOCP->new(config => "$file") ]);

    no warnings 'redefine';
    local *OCP::Cmd::Apply::_cluster_object = sub { $object };
    $apply->_stamp_ocp_version($config);

    is $object->release, $OCP::VERSION, 'the running OCP version is recorded in the object';
    ok !-e $file->parent->child('.ocp', 'status.yaml'), 'no .ocp/status.yaml written';
};

# The stamp update reads is the object's too (k480 step 4); the three answers
# of that read are t/480-update-cluster-object.t's. Here: no cluster at all is
# still told apart from a cluster that records no version.
subtest 'update tells the two situations apart' => sub {
    my $undeployed = OCP::Cmd::Update->new(
        command_chain => [Local::FakeOCP->new(
            config => project('undeployed')->stringify)],
    );
    eval { $undeployed->execute([], []) };
    like $@, qr/not yet deployed/,
        'no cluster at all: says so';

    my $object = OCPTest::FakeClusterObject->new;
    no warnings 'redefine';
    local *OCP::Cmd::Update::_cluster_object = sub { $object };
    my $unstamped = OCP::Cmd::Update->new(
        command_chain => [Local::FakeOCP->new(
            config => project('unstamped', deployed => 1)->stringify)],
    );
    eval { $unstamped->execute([], []) };
    like $@, qr/records no OCP version/,
        'a deployed cluster without a stamp is not called undeployed';
    unlike $@, qr/not yet deployed/,
        'and is not sent to `ocp apply first` as if nothing existed';
};

done_testing;
