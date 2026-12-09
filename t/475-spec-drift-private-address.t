#!/usr/bin/env perl
# karr k475, rewritten for k480: OCP::Drift::spec_drift on a control plane on
# address: private (k453).
#
# spec_drift used to hold control_planes[].public_ip against the nodes: list
# of .ocp/status.yaml, which had no control-plane writer since February 2026.
# Since k480 it reads the cluster: the control plane's OCPNode
# (status.publicIP, status.nodeIP) and its Node (status.addresses). Under
# address: private the OCPNode's publicIP is the private address (k453), so
# the pin held against it is private_ip, the address OCP reaches it at.
#
# The claims:
#   1. address: private, the OCPNode reporting the pinned private_ip: no
#      drift, whether or not a public_ip is pinned too;
#   2. address: private, a private_ip the cluster does not know: drift, the
#      entry naming private_ip;
#   3. the public-address case: public_ip held against the same addresses.
#
# Network-free: OCP::Config on temp files, an inline fake api.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use YAML::XS ();

use lib 'lib';

use OCP;
use OCP::Config;
use OCP::Drift;

package FakeApi {
  sub new { my ( $c, %a ) = @_; bless {%a}, $c }
  sub k8s { die "plain hashes only\n" }
  sub list {
    my ( $self, $kind ) = @_;
    return { items => $self->{$kind} // [] };
  }
}

sub config_for {
  my ($cp) = @_;
  my $dir = path( tempdir( CLEANUP => 1 ) );
  $dir->child('ocp.yaml')->spew_utf8( YAML::XS::Dump( { name => 'hz', control_planes => $cp } ) );
  return OCP::Config->new( file => $dir->child('ocp.yaml')->stringify );
}

sub api_reporting {
  my ( $public_ip, @node_addresses ) = @_;
  return FakeApi->new(
    OCPNode => [ { metadata => { name => 'police1' }, spec => { role => 'control-plane' }, status => { publicIP => $public_ip } } ],
    Node    => [ { metadata => { name => 'police1' }, status => { addresses => [ map { { type => 'InternalIP', address => $_ } } @node_addresses ] } } ],
  );
}

sub spec_drift { my ( $config, $api ) = @_; [ OCP::Drift->new( config => $config, api => $api )->spec_drift ] }

my %PRIVATE = (
  provider    => 'hetzner',
  server_type => 'cpx22',
  location    => 'fsn1',
  network     => 'cai-live',
  address     => 'private',
);

# ---------------------------------------------------------------- 1

subtest 'address: private -- the OCPNode reports the pinned private_ip: no drift' => sub {
  my $both = config_for( { %PRIVATE, public_ip => '203.0.113.7', private_ip => '10.200.0.2' } );
  ok( OCP::Config->uses_private_address( $both->control_planes->[0] ), 'fixture is on address: private' );
  is_deeply( spec_drift( $both, api_reporting('10.200.0.2') ), [], 'both addresses pinned: no drift' );

  my $only_private = config_for( { %PRIVATE, private_ip => '10.200.0.2' } );
  is_deeply( spec_drift( $only_private, api_reporting('10.200.0.2') ), [], 'only private_ip pinned: no drift' );
};

# ---------------------------------------------------------------- 2

subtest 'address: private -- a private_ip the cluster does not know is drift' => sub {
  my $moved = spec_drift( config_for( { %PRIVATE, public_ip => '203.0.113.7', private_ip => '10.200.0.2' } ),
    api_reporting( '10.200.0.9', '10.200.0.9' ) );
  is( scalar @$moved,        1,            'one entry' );
  is( $moved->[0]{expected}, '10.200.0.2', 'expected is the pinned private_ip' );
  is( $moved->[0]{actual},   '10.200.0.9', 'actual is the OCPNode status.publicIP' );
  like( $moved->[0]{message}, qr/pins private_ip 10\.200\.0\.2/, 'the message names private_ip' );
};

# ---------------------------------------------------------------- 3

subtest 'public address: public_ip held against what the cluster reports' => sub {
  my %public = ( provider => 'hetzner', server_type => 'cpx22', location => 'fsn1' );
  my $config = config_for( { %public, public_ip => '203.0.113.7' } );
  is_deeply( spec_drift( $config, api_reporting('203.0.113.7') ), [], 'matching address is no drift' );
  is_deeply( spec_drift( $config, api_reporting( '10.0.0.2', '10.0.0.2', '203.0.113.7' ) ), [],
    'an address only the Node reports is no drift' );
  my $moved = spec_drift( $config, api_reporting( '198.51.100.9', '198.51.100.9' ) );
  is( scalar @$moved,        1,              'a moved address is drift' );
  is( $moved->[0]{expected}, '203.0.113.7',  'expected is the pinned public_ip' );
  is( $moved->[0]{actual},   '198.51.100.9', 'actual is the reported address' );
};

done_testing;
