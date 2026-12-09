#!/usr/bin/env perl
# karr k480, step 5c -- the machines `ocp keys secure` and `ocp keys operator
# add|rm` walk (OCP::Role::Cmd::Machines::_machines) come from the cluster and
# ocp.yaml, never from .ocp/status.yaml: that file is gitignored, so a second
# operator with the keys and a fresh checkout has none, and its nodes: list
# has had no control-plane writer since February 2026.
#
# The claims:
#
#   * no status.yaml: the control planes are the control-plane OCPNodes, at
#     their status.publicIP, and the ocp.yaml ones the OCPNodes do not cover
#   * a Hetzner control plane with no public_ip in ocp.yaml and no OCPNode to
#     say it is found at the host of the kubeconfig's API server -- the handle
#     the command holds goes into cluster_status (it was found nowhere)
#   * under the name apply gives that control plane's OCPNode (police1), so an
#     OCPNode that says it at another address keeps it one machine
#   * no cluster handle (never deployed): the ocp.yaml control planes with an
#     address, nothing else
#   * a leftover status.yaml naming a control plane adds no machine, and the
#     walk does not read it (Config's nodes_status and status die if asked)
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

# The OCPNodes it is given; the API server URL it was built for.
package FakeApi {
    sub new {
        my ($c, %a) = @_;
        bless { nodes => [], endpoint => 'https://198.51.100.7:6443', %a }, $c;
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

# Each project's directory lives as long as the test does: OCP::Config reads
# ocp.yaml when first asked, not when built.
my @DIRS;
sub project {
    my (%arg) = @_;
    my $dir = Path::Tiny->tempdir;
    push @DIRS, $dir;
    $ocp->dump_file($dir->child('ocp.yaml')->stringify,
        { name => 'k480', control_planes => $arg{control_planes} });
    if (defined $arg{status}) {
        $dir->child('.ocp')->mkpath;
        $dir->child('.ocp', 'status.yaml')->spew_utf8($arg{status});
    }
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

sub ocpnode {
    my ($name, $role, $ip) = @_;
    return { metadata => { name => $name, namespace => 'ocp-system' },
             spec     => { role => $role },
             status   => { publicIP => $ip } };
}

# _machines as the three commands call it: the handle they hold, or undef.
sub machines {
    my ($config, $api) = @_;
    my $cmd = OCP::Cmd::Keys::Operator::Rm->new(command_chain => [ $ocp ], ($api ? (k8s => $api) : ()));
    my ($machines, $pending) = $cmd->_machines($config, $api);
    return [ map { "$_->{name} $_->{address} $_->{role}" } @$machines ];
}

my $HETZNER = { provider => 'hetzner', location => 'fsn1', server_type => 'cx32' };

# A status.yaml as a checkout from before February 2026 may still carry.
my $LEFTOVER = "nodes:\n  - name: police9\n    role: control-plane\n    public_ip: 203.0.113.99\n";

# --- Claims -----------------------------------------------------------------

subtest 'no status.yaml: the control planes are the OCPNodes' => sub {
    my $config = project(control_planes => { %$HETZNER, nodes => 2 });
    my $api = FakeApi->new(nodes => [
        ocpnode(police1 => 'control-plane', '203.0.113.1'),
        ocpnode(police2 => 'control-plane', '203.0.113.2'),
        ocpnode(worker1 => 'worker',        '203.0.113.21'),
    ]);
    is_deeply machines($config, $api), [
        'police1 203.0.113.1 control-plane',
        'police2 203.0.113.2 control-plane',
        'worker1 203.0.113.21 worker',
    ], 'each OCPNode once, at its status.publicIP; nothing more'
      or diag explain machines($config, $api);
};

subtest 'no status.yaml, no address in ocp.yaml, no OCPNode: the kubeconfig API server' => sub {
    my $config = project(control_planes => {%$HETZNER});
    is_deeply machines($config, FakeApi->new), [ 'police1 198.51.100.7 control-plane' ],
        'the first control plane at the API server host, under its OCPNode name';
    is_deeply machines($config, FakeApi->new(endpoint => 'https://[2001:db8::7]:6443')),
        [ 'police1 2001:db8::7 control-plane' ], 'an IPv6 API server';

};

subtest 'no status.yaml, no cluster: what ocp.yaml names' => sub {
    is_deeply machines(project(control_planes => { provider => 'ssh', host => 'cp1.k480.test' }), undef),
        [ 'cp1 cp1.k480.test control-plane' ], 'an ssh control plane at its host';
    is_deeply machines(project(control_planes => { %$HETZNER, public_ip => '203.0.113.5' }), undef),
        [ 'police1 203.0.113.5 control-plane' ], 'a Hetzner one at its pinned public_ip';
    is_deeply machines(project(control_planes => {%$HETZNER}), undef), [],
        'a Hetzner one with no address and no cluster: none';
};

subtest 'the OCPNode said it at another address: still one machine' => sub {
    my $config = project(control_planes => {%$HETZNER});
    my $api = FakeApi->new(nodes => [ ocpnode(police1 => 'control-plane', '203.0.113.1') ]);
    is_deeply machines($config, $api), [ 'police1 203.0.113.1 control-plane' ],
        'the OCPNode address; the API server host (198.51.100.7) is the same machine by name';
};

subtest 'a leftover status.yaml adds no machine and is not read' => sub {
    my $config = project(control_planes => {%$HETZNER}, status => $LEFTOVER);
    my $api = FakeApi->new(nodes => [ ocpnode(police1 => 'control-plane', '203.0.113.1') ]);

    no warnings 'redefine';
    local *OCP::Config::nodes_status = sub { die "nodes_status read\n" };
    local *OCP::Config::status       = sub { die "status read\n" };

    my $got = eval { machines($config, $api) };
    is $@, '', 'status.yaml not read';
    is_deeply $got, [ 'police1 203.0.113.1 control-plane' ],
        'the OCPNode; police9 at 203.0.113.99 not listed'
      or diag explain $got;
};

done_testing;
