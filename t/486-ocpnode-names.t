#!/usr/bin/env perl
# karr k486 -- the names apply gives the OCPNodes it creates from ocp.yaml
# have one home, OCP::Config (control_plane_node_names, pool_workers), which
# loads no Rex, so `ocp status` can ask it (t/391, t/395). Apply's writers
# take their names from the same place.
#
# The claims:
#   1. control_plane_node_names gives exactly the control planes the first
#      deploy writes, in order: the first under cp_identity's name, police2+
#      as ensure_control_plane_ocpnodes ensures them (RKE2 only);
#   2. pool_workers gives exactly the workers apply writes: those
#      ensure_worker_ocpnodes ensures on the first deploy, and those
#      missing_worker_ocpnodes creates on a cluster that exists when none of
#      them has an OCPNode -- the reconcile path, which builds no control
#      plane. ocp status promises the next apply only these (pool_workers).
#      An earlier k486 build had ocpnode_names, control planes and workers in
#      one list, and status promised all of them to the next apply: false for
#      every control plane, so that method is gone;
#   1 and 2 hold for every shape of control_planes and workers the naming
#   rules tell apart, and give the names ocp.yaml's rules give, written out;
#   3. an ssh host's node name is OCP::Cmd::Apply::Bootstrap::host_name_parts'
#      short name, which OCP::Config keeps a copy of (_host_node_name);
#   4. ocp status offers `ocp node rebuild` (_rebuild_offered) exactly where
#      OCP::Node->rebuild_refusal takes the node, every phase and the
#      observational annotation, never for the first control plane.
#
# Network-free: a fake api that records what is ensured.

use strict;
use warnings;
use Test::More;

use lib 'lib';

# Rex before anything that puts lib/ in @INC on its own (OCP::Node loads it).
use Rex ();
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Status;
use OCP::Config;
use OCP::Node;

package Local::Api {
    sub new    { bless { ensured => [] }, shift }
    sub ensure { push @{ $_[0]{ensured} }, $_[1]{metadata}{name}; $_[1] }
    sub list   { bless {}, 'Local::List' }     # no OCPNode yet
    sub k8s    { $_[0] }
}
package Local::List { sub items { [] } }

package main;

sub config {
    my (%spec) = @_;
    return OCP::Config->new(file => '/nonexistent/ocp.yaml', spec => { name => 'demo', %spec });
}

# The names apply's own writers give the OCPNodes they create, in their
# order: the first deploy's control planes, its workers, and the workers the
# reconcile path of an apply on a cluster that exists creates.
sub applied_names {
    my ($config) = @_;
    my ($cp, $worker) = (Local::Api->new, Local::Api->new);
    my $out = '';
    open my $fh, '>', \$out or die;
    {
        local *STDOUT = $fh;
        OCP::Cmd::Apply::CR::ensure_control_plane_ocpnodes(undef, $cp, $config);
        OCP::Cmd::Apply::CR::ensure_worker_ocpnodes(undef, $worker, $config);
    }
    return (
        [ OCP::Cmd::Apply::Bootstrap::cp_identity($config)->{name}, @{ $cp->{ensured} } ],
        $worker->{ensured},
        [ map { $_->{metadata}{name} } OCP::Cmd::Apply::CR::missing_worker_ocpnodes(undef, Local::Api->new, $config) ],
    );
}

my @CASES = (
    [ 'one hetzner control plane, no workers',
      { control_planes => { provider => 'hetzner' } },
      [ 'police1' ] ],
    [ 'three control planes on RKE2',
      { control_planes => { provider => 'hetzner', nodes => 3 } },
      [ qw( police1 police2 police3 ) ] ],
    [ 'three control planes on k3s: police1 only (k8)',
      { kubernetes => { dist => 'k3s' }, control_planes => { provider => 'hetzner', nodes => 3 } },
      [ 'police1' ] ],
    [ 'an ssh first control plane by FQDN, a list of control planes',
      { control_planes => [ { provider => 'ssh', host => 'cp1.lab.example' },
                            { provider => 'ssh', host => 'cp2.lab.example' } ] },
      [ qw( cp1 police2 ) ] ],
    [ 'an ssh first control plane by IPv4 and IPv6',
      { control_planes => [ { provider => 'ssh', host => '10.5.10.20' } ],
        workers        => [ { name => 'v6', provider => 'ssh', host => '2a01:4f8::20' } ] },
      [ qw( 10-5-10-20 2a01-4f8--20 ) ] ],
    [ 'hetzner pools: named, unnamed, counted',
      { control_planes => { provider => 'hetzner' },
        workers        => [ { name => 'gpu', provider => 'hetzner', nodes => 2 },
                            { provider => 'hetzner' },
                            { provider => 'local', nodes => 1 } ] },
      [ qw( police1 gpu-1 gpu-2 pool1-1 pool2-1 ) ] ],
    [ 'ssh pools: a nodes list of hosts and mappings, a host',
      { control_planes => { provider => 'hetzner' },
        workers        => [ { name => 'lab', provider => 'ssh',
                              nodes => [ 'otho.ai.example', { host => '10.230.30.52' } ] },
                            { name => 'one', provider => 'ssh', host => 'crag' } ] },
      [ qw( police1 otho 10-230-30-52 crag ) ] ],
    [ 'a nodes: apply does not take as a count stands for one worker (k361, k425)',
      { control_planes => { provider => 'hetzner' },
        workers        => [ { name => 'big', provider => 'hetzner', nodes => 1_000_000 },
                            { name => 'odd', provider => 'nope',    nodes => 3 } ] },
      [ qw( police1 big-1 odd-1 ) ] ],
);

for my $case (@CASES) {
    my ($what, $spec, $want) = @$case;
    subtest $what => sub {
        my $config = config(%$spec);
        my @cps     = $config->control_plane_node_names;
        my @workers = map { $_->{name} } $config->pool_workers;
        my ($deploy_cps, $deploy_workers, $reconcile_workers) = applied_names($config);
        is_deeply \@cps, $deploy_cps, 'control_plane_node_names: the control planes the first deploy writes';
        is_deeply \@workers, $deploy_workers, 'pool_workers: the workers the first deploy writes';
        is_deeply \@workers, $reconcile_workers,
            'pool_workers: the workers an apply on a cluster that exists creates when they have no OCPNode';
        is_deeply [ @cps, @workers ], $want, 'the names ocp.yaml\'s rules give';
    };
}

subtest 'an ssh host\'s node name is host_name_parts\' short name' => sub {
    for my $host (qw( cp1.lab.example crag 10.5.10.20 2A01:4F8::20 ::1 .lead trail. )) {
        my ($short) = OCP::Cmd::Apply::Bootstrap::host_name_parts($host);
        is OCP::Config::_host_node_name($host), $short, $host;
    }
};

subtest 'ocp status offers rebuild exactly where OCP::Node->rebuild_refusal takes the node' => sub {
    for my $phase (qw( Pending Provisioning Installing Joining Ready Failed Terminating ), undef) {
        for my $synthetic (0, 1) {
            my $node = {
                metadata => { name => 'w-1',
                              ($synthetic ? (annotations => { 'ocp.internal/synthetic' => 'true' }) : ()) },
                spec     => { role => 'worker' },
                status   => { (defined $phase ? (phase => $phase) : ()) },
            };
            my $label = ($phase // 'no phase') . ($synthetic ? ', observational' : '');
            is !!OCP::Cmd::Status->_rebuild_offered($node, 'police1'),
               !defined OCP::Node->rebuild_refusal($node), $label;
        }
    }
    my $first = { metadata => { name => 'police1' }, spec => { role => 'control-plane' },
                  status => { phase => 'Ready' } };
    ok !defined OCP::Node->rebuild_refusal($first), 'rebuild_refusal itself takes a Ready police1';
    ok !OCP::Cmd::Status->_rebuild_offered($first, 'police1'),
        'status offers no rebuild for the first control plane: the command refuses it (k511)';
};

done_testing;
