#!/usr/bin/env perl
# karr k510 -- under address: private (k453) the key commands (`ocp keys
# secure --drop-bootstrap`, `ocp keys operator add|rm`) reach a control plane
# at its private_ip, as OCP::Config::cluster_status does: its public address
# is closed to OCP. OCP::Role::Cmd::Machines::_machines took host, else
# public_ip, for every control plane of ocp.yaml, whatever its address said.
#
# The claims:
#
#   * a control plane of ocp.yaml on address: private is at its private_ip,
#     never at its public_ip -- not even when it has no private_ip
#   * on address: public, or with no address, at its host, else its public_ip,
#     as before
#   * each control plane by its own address: a second one on private, the
#     first on public
#   * an OCPNode-backed worker on address: private is at its status.publicIP,
#     the address OCP::Node resolved in the Hetzner network and connects to
#   * one machine still: the control plane's OCPNode at the same private
#     address, the kubeconfig's API server at the public one (cluster_status
#     reads private_ip first), and an OCPNode at another address (by name)
#
# Network-free and cluster-free: the API is a fake, nothing logs in anywhere.

use strict;
use warnings;
use Test::More;

use Path::Tiny ();

use lib 'lib';

use OCP;
use OCP::Cmd::Keys::Operator::Rm;
use OCP::Config;

local @ARGV = ();
my $ocp = OCP->new;

# --- Fakes ------------------------------------------------------------------

package FakeList {
    sub new   { bless { items => $_[1] }, $_[0] }
    sub items { $_[0]{items} }
}

package FakeServer {
    sub new      { bless { endpoint => $_[1] }, $_[0] }
    sub endpoint { $_[0]{endpoint} }
}

# The OCPNodes it is given; the API server URL it was built for -- the
# public address, where a kubeconfig from before address: private points.
package FakeApi {
    sub new {
        my ($c, %a) = @_;
        bless { nodes => [], endpoint => 'https://203.0.113.5:6443', %a }, $c;
    }
    sub list {
        my ($self, $kind) = @_;
        die "unexpected list $kind\n" unless $kind eq 'OCPNode';
        FakeList->new($self->{nodes});
    }
    sub server           { FakeServer->new($_[0]{endpoint}) }
    sub k8s              { $_[0] }
    sub object_to_struct { $_[1] }
}

package main;

# --- Fixtures ---------------------------------------------------------------

my @DIRS;
sub project {
    my (%arg) = @_;
    my $dir = Path::Tiny->tempdir;
    push @DIRS, $dir;
    $ocp->dump_file($dir->child('ocp.yaml')->stringify,
        { name => 'k510', control_planes => $arg{control_planes} });
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

sub ocpnode {
    my ($name, $role, $ip, %spec) = @_;
    return { metadata => { name => $name, namespace => 'ocp-system' },
             spec     => { role => $role, %spec },
             status   => { publicIP => $ip } };
}

# _machines as the three commands call it: the handle they hold, or undef.
sub machines {
    my ($config, $api) = @_;
    my $cmd = OCP::Cmd::Keys::Operator::Rm->new(command_chain => [ $ocp ], ($api ? (k8s => $api) : ()));
    my ($machines) = $cmd->_machines($config, $api);
    return [ map { "$_->{name} $_->{address} $_->{role}" } @$machines ];
}

# A Hetzner control plane with both addresses pinned, in a network.
my %CP = (provider => 'hetzner', location => 'fsn1', server_type => 'cx32', network => 'k510-net',
          public_ip => '203.0.113.5', private_ip => '10.0.0.2');

# --- Claims -----------------------------------------------------------------

subtest 'a control plane of ocp.yaml: the address its address: names' => sub {
    is_deeply machines(project(control_planes => { %CP, address => 'private' }), undef),
        [ 'police1 10.0.0.2 control-plane' ], 'address: private: its private_ip';
    is_deeply machines(project(control_planes => { %CP, address => 'public' }), undef),
        [ 'police1 203.0.113.5 control-plane' ], 'address: public: its public_ip';
    is_deeply machines(project(control_planes => {%CP}), undef),
        [ 'police1 203.0.113.5 control-plane' ], 'no address: its public_ip';

    my %no_private = %CP;
    delete $no_private{private_ip};
    is_deeply machines(project(control_planes => { %no_private, address => 'private' }), undef), [],
        'address: private and no private_ip: not at its public_ip, as cluster_status has none';
};

subtest 'each control plane by its own address' => sub {
    my $config = project(control_planes => [
        { %CP, name => 'police1' },
        { %CP, name => 'police2', public_ip => '203.0.113.6', private_ip => '10.0.0.3', address => 'private' },
    ]);
    is_deeply machines($config, undef), [
        'police1 203.0.113.5 control-plane',
        'police2 10.0.0.3 control-plane',
    ], 'the public one at its public_ip, the private one at its private_ip'
      or diag explain machines($config, undef);
};

subtest 'with the cluster: one machine each, at the private address' => sub {
    my $config = project(control_planes => { %CP, address => 'private' });
    my $api = FakeApi->new(nodes => [
        ocpnode(police1 => 'control-plane', '10.0.0.2'),
        ocpnode(worker1 => 'worker', '10.0.0.21', address => 'private', network => 'k510-net'),
    ]);
    is_deeply machines($config, $api), [
        'police1 10.0.0.2 control-plane',
        'worker1 10.0.0.21 worker',
    ], 'the OCPNodes at their status.publicIP; the ocp.yaml control plane is police1, once'
      or diag explain machines($config, $api);
};

subtest 'no OCPNode, a kubeconfig at the public address: still one machine, private' => sub {
    my $config = project(control_planes => { %CP, address => 'private' });
    is_deeply machines($config, FakeApi->new), [ 'police1 10.0.0.2 control-plane' ],
        'cluster_status reads private_ip before the API server host: the same address'
      or diag explain machines($config, FakeApi->new);
};

subtest 'the OCPNode said it at another address: still one machine, the OCPNode\'s' => sub {
    my $config = project(control_planes => { %CP, address => 'private' });
    my $api = FakeApi->new(nodes => [ ocpnode(police1 => 'control-plane', '10.0.0.9') ]);
    is_deeply machines($config, $api), [ 'police1 10.0.0.9 control-plane' ],
        'the OCPNodes go first; the private_ip is the same machine by name';
};

done_testing;
