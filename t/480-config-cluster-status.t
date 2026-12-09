#!/usr/bin/env perl
# karr k480 step 5a -- OCP::Config::cluster_status without .ocp/status.yaml,
# and the one rule for a control plane's OCPNode name.
#
# The claims:
#
#   1. cluster_status reads no .ocp/status.yaml: a nodes: list there (the
#      shape checkouts from before February 2026 have) is not the answer;
#      ocp.yaml's pinned address is, as before
#   2. with nothing in ocp.yaml, api => $handle gives the host of the API
#      server URL the handle talks to (IPv4, a name, IPv6 in brackets); without
#      a handle, or with one that has no server URL, there is no address
#   3. ocp.yaml wins over the handle
#   4. control_plane_node_name: index 0 is cp_identity's name (an ssh host's
#      short name, an IP address in full with dashes, else police1), index i
#      is police(i+1) -- the names apply gives the OCPNodes
#
# Network-free: OCP::Config on temp files, a fake handle.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use YAML::XS ();

use lib 'lib';

use OCP;
use OCP::Config;
use OCP::Cmd::Apply::Bootstrap;

package FakeServer { sub new { bless { endpoint => $_[1] }, $_[0] } sub endpoint { $_[0]{endpoint} } }
package FakeApi {
  sub new    { bless { endpoint => $_[1] }, $_[0] }
  sub server { defined $_[0]{endpoint} ? FakeServer->new( $_[0]{endpoint} ) : undef }
}
package NoServerApi { sub new { bless {}, shift } }

package main;

sub config_for {
  my ( $cps, $status ) = @_;
  my $dir = path( tempdir( CLEANUP => 1 ) );
  $dir->child('ocp.yaml')->spew_utf8( YAML::XS::Dump( { name => 'k480', control_planes => $cps } ) );
  if ($status) {
    $dir->child('.ocp')->mkpath;
    $dir->child( '.ocp', 'status.yaml' )->spew_utf8( YAML::XS::Dump($status) );
  }
  return OCP::Config->new( file => $dir->child('ocp.yaml')->stringify );
}

my %HETZNER = ( provider => 'hetzner', location => 'fsn1', server_type => 'cx32' );
my $LEGACY  = { nodes => [ { name => 'police1', role => 'control-plane', providerId => '4711', public_ip => '198.51.100.1' } ] };

subtest 'no .ocp/status.yaml read' => sub {
  is_deeply( config_for( {%HETZNER}, $LEGACY )->cluster_status, {}, 'a legacy nodes: list is no address' );
  is( config_for( { %HETZNER, public_ip => '203.0.113.7' }, $LEGACY )->cluster_status->{public_ip},
    '203.0.113.7', 'the pinned public_ip, not the recorded one' );
};

subtest 'nothing in ocp.yaml: the API server host' => sub {
  my $config = config_for( {%HETZNER} );
  is( $config->cluster_status( api => FakeApi->new('https://203.0.113.7:6443') )->{public_ip},
    '203.0.113.7', 'an IPv4 server URL' );
  is( $config->cluster_status( api => FakeApi->new('https://cp.k480.invalid:6443/') )->{public_ip},
    'cp.k480.invalid', 'a name' );
  is( $config->cluster_status( api => FakeApi->new('https://[2001:db8::7]:6443') )->{public_ip},
    '2001:db8::7', 'IPv6 in brackets' );
  is( $config->cluster_status( api => FakeApi->new('https://203.0.113.7:6443') )->{name}, 'cp-1',
    'the name as before' );

  is_deeply( $config->cluster_status, {}, 'no handle: no address' );
  is_deeply( $config->cluster_status( api => FakeApi->new(undef) ), {}, 'a handle without a server: none' );
  is_deeply( $config->cluster_status( api => NoServerApi->new ), {}, 'a handle that has no server method: none' );
  is_deeply( $config->cluster_status( api => FakeApi->new('not a url') ), {}, 'no URL: none' );
};

subtest 'ocp.yaml wins over the handle' => sub {
  my $api = FakeApi->new('https://203.0.113.7:6443');
  is( config_for( { %HETZNER, public_ip => '198.51.100.9' } )->cluster_status( api => $api )->{public_ip},
    '198.51.100.9', 'the pinned public_ip' );
  is( config_for( { provider => 'ssh', host => 'cp.k480.invalid' } )->cluster_status( api => $api )->{public_ip},
    'cp.k480.invalid', 'an ssh host' );
};

subtest 'control_plane_node_name: the names apply gives' => sub {
  my @cases = (
    [ 'hetzner'          => [ {%HETZNER}, {%HETZNER}, {%HETZNER} ] ],
    [ 'ssh, a FQDN'      => [ { provider => 'ssh', host => 'cp1.lab.example' }, { provider => 'ssh', host => 'cp2.lab.example' } ] ],
    [ 'ssh, a bare name' => [ { provider => 'ssh', host => 'cortex' } ] ],
    [ 'ssh, an IPv4'     => [ { provider => 'ssh', host => '10.5.10.20' } ] ],
    [ 'ssh, an IPv6'     => [ { provider => 'ssh', host => '2a01:4f8::20' } ] ],
    [ 'local'            => [ { provider => 'local' } ] ],
  );
  for my $case (@cases) {
    my ( $what, $cps ) = @$case;
    my $config = config_for($cps);
    is( $config->control_plane_node_name(0), OCP::Cmd::Apply::Bootstrap::cp_identity($config)->{name},
      "$what: index 0 is cp_identity's name" );
    is( $config->control_plane_node_name($_), 'police' . ( $_ + 1 ), "$what: index $_" ) for 1 .. $#$cps;
  }
  is( config_for( [ { provider => 'ssh', host => '10.5.10.20' } ] )->control_plane_node_name(0), '10-5-10-20',
    'an IP address in full, with dashes' );
  is( config_for( [ {%HETZNER} ] )->control_plane_node_name(0), 'police1', 'hetzner: police1' );
};

done_testing;
