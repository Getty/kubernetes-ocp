#!/usr/bin/env perl
# karr k502 -- one reading of the liveness Lease ocp-system/robocop-external.
# OCP::Node judges an external robocop's node lease by it (k482, the lease
# takeover) and `ocp node add` asks it whether an external robocop drives the
# node. Node/Add.pm kept a copy of the renewTime + leaseDurationSeconds parse;
# two copies can drift, and then the two disagree on whether it is alive.
#
# The claims:
#   1. OCP::Node->liveness_lease_fresh: 1 while renewTime (acquireTime when it
#      has none) plus leaseDurationSeconds is not past -- the second it ends
#      included --, 0 once it is, undef when the times cannot be read.
#   2. both callers follow it on every case: node add's
#      _external_robocop_fresh is its truth, OCP::Node's
#      _external_robocop_gone is "read and not fresh".
#   3. node add has no parse of its own left.
#
# Network-free: the clock is fixed, the API a hash of objects.

use strict;
use warnings;
use Test::More;

# A fixed clock, before the modules that ask it are compiled.
our $NOW;
BEGIN { $NOW = 1_800_000_000; *CORE::GLOBAL::time = sub () { $main::NOW } }

use Path::Tiny ();
use POSIX qw( strftime );

use lib 'lib';

use OCP::Cmd::Node::Add;
use OCP::Node;

package FakeApi {
    sub new { my ($c, %a) = @_; bless { %a }, $c }
    sub k8s { $_[0] }
    sub object_to_struct { $_[1] }
    sub get {
        my ($s, $kind, @r) = @_;
        my %a = @r % 2 ? (name => @r) : @r;
        return $s->{lease} if $kind eq 'Lease' && $a{name} eq 'robocop-external' && $s->{lease};
        die bless { code => 404 }, 'FakeApi::NotFound';
    }
}
package FakeApi::NotFound { sub code { $_[0]{code} } }

package FakeConfig { sub new { bless {}, shift } sub robocop_external { 1 } }

package main;

sub iso   { strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($_[0])) }
sub micro { strftime('%Y-%m-%dT%H:%M:%S', gmtime($_[0])) . '.250000Z' }

# label => [ spec, what liveness_lease_fresh answers ]
my %CASE = (
    'renewed 5 s ago for 30 s'            => [ { renewTime => iso($NOW - 5),  leaseDurationSeconds => 30 }, 1 ],
    'renewed 30 s ago for 30 s: last second' => [ { renewTime => iso($NOW - 30), leaseDurationSeconds => 30 }, 1 ],
    'renewed 31 s ago for 30 s'           => [ { renewTime => iso($NOW - 31), leaseDurationSeconds => 30 }, 0 ],
    'renewed 120 s ago for 30 s'          => [ { renewTime => iso($NOW - 120), leaseDurationSeconds => 30 }, 0 ],
    'MicroTime renewed 10 s ago for 15 s' => [ { renewTime => micro($NOW - 10), leaseDurationSeconds => 15 }, 1 ],
    'MicroTime renewed 20 s ago for 15 s' => [ { renewTime => micro($NOW - 20), leaseDurationSeconds => 15 }, 0 ],
    'no renewTime: acquireTime, fresh'    => [ { acquireTime => iso($NOW - 5), leaseDurationSeconds => 30 }, 1 ],
    'no renewTime: acquireTime, stale'    => [ { acquireTime => iso($NOW - 60), leaseDurationSeconds => 30 }, 0 ],
    'renewTime wins over acquireTime'     => [ { renewTime => iso($NOW - 60), acquireTime => iso($NOW - 1),
                                                 leaseDurationSeconds => 30 }, 0 ],
    'no leaseDurationSeconds'             => [ { renewTime => iso($NOW - 5) }, undef ],
    'no time at all'                      => [ { leaseDurationSeconds => 30 }, undef ],
    'a duration that is no number'        => [ { renewTime => iso($NOW - 5), leaseDurationSeconds => '30s' }, undef ],
    'a duration that is a reference'      => [ { renewTime => iso($NOW - 5), leaseDurationSeconds => [30] }, undef ],
    'a time that is no Kubernetes time'   => [ { renewTime => 'yesterday', leaseDurationSeconds => 30 }, undef ],
    'a time without its Z'                => [ { renewTime => '2027-01-15T08:00:00', leaseDurationSeconds => 30 }, undef ],
);

#### 1. the helper

subtest 'liveness_lease_fresh' => sub {
    for my $label (sort keys %CASE) {
        my ($spec, $want) = @{ $CASE{$label} };
        is(OCP::Node->liveness_lease_fresh($spec), $want, $label);
    }
    is(OCP::Node->liveness_lease_fresh(undef), undef, 'no spec');
    is(OCP::Node->liveness_lease_fresh('spec'), undef, 'a spec that is no hash');
};

#### 2. both callers

sub add_fresh {
    my ($api) = @_;
    my $add = OCP::Cmd::Node::Add->new(k8s => $api, name => 'w1');
    no warnings 'redefine';
    local *OCP::Cmd::Node::Add::_config = sub { FakeConfig->new };
    return $add->_robocop_ready($api);
}

sub node_gone {
    my ($api) = @_;
    my $node = OCP::Node->new(k8s => $api,
        cr => { metadata => { name => 'w1', namespace => 'ocp-system' }, spec => { role => 'worker' } });
    return $node->_external_robocop_gone;
}

subtest 'node add and the lease takeover read the Lease alike' => sub {
    for my $label (sort keys %CASE) {
        my ($spec, $want) = @{ $CASE{$label} };
        my $api = FakeApi->new(lease => { spec => $spec });
        is add_fresh($api), ($want ? 1 : 0), "$label: node add says " . ($want ? 'fresh' : 'not fresh');
        is node_gone($api), (defined $want && !$want ? 1 : 0),
            "$label: the takeover says " . (defined $want && !$want ? 'gone' : 'not gone');
    }
    my $api = FakeApi->new;
    is add_fresh($api), 0, 'no Lease: node add says not fresh';
    is node_gone($api), 1, 'no Lease (404): the takeover says gone';
};

#### 3. no copy left

subtest 'node add keeps no parse of its own' => sub {
    ok !OCP::Cmd::Node::Add->can('_lease_epoch'), 'no _lease_epoch';
    my $src = Path::Tiny::path($INC{'OCP/Cmd/Node/Add.pm'})->slurp_utf8;
    unlike $src, qr/leaseDurationSeconds\}/, 'Node/Add.pm reads no leaseDurationSeconds itself';
};

done_testing;
