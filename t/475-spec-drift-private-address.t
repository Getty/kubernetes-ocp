#!/usr/bin/env perl
# karr k475: does OCP::Drift::spec_drift report false public_ip drift, or miss
# a changed private_ip, for a control plane on address: private (k453)?
#
# spec_drift holds control_planes[].public_ip against the public_ip of the
# matching entry in .ocp/status.yaml's nodes: list. The suspicion was that
# under address: private that entry records the private address. It does not:
# no code in lib/ or bin/ writes status nodes: at all since the CR-first
# apply (8f2ce44, D1) -- Config->save_node_status lost its last caller there,
# and before it the only caller recorded workers, under publicIp. The private
# address k453 reports lands in the OCPNode CR's status.publicIP, which
# spec_drift does not read. So there is no recorded control-plane address to
# compare private_ip against, and nothing that could hold a private address
# under public_ip.
#
# This test guards that finding:
#   1. what OCP records for a control plane on address: private gives no
#      spec drift, whichever addresses are pinned;
#   2. a recorded public_ip is still held against the pinned public_ip, as
#      before, also under address: private (it is the public address there
#      too) -- and the public-address case is unchanged;
#   3. nothing in lib/ or bin/ writes status nodes:. The day something does,
#      this fails, and spec_drift has to learn which address it records under
#      address: private (Config->uses_private_address) before it compares.
#
# Network-free: OCP::Config and OCP::Drift on temp files.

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

sub config_for {
  my ( $cp, $status ) = @_;
  my $dir = path( tempdir( CLEANUP => 1 ) );
  $dir->child('ocp.yaml')->spew_utf8( YAML::XS::Dump( { name => 'hz', control_planes => $cp } ) );
  if ($status) {
    $dir->child('.ocp')->mkpath;
    $dir->child( '.ocp', 'status.yaml' )->spew_utf8( YAML::XS::Dump($status) );
  }
  return OCP::Config->new( file => $dir->child('ocp.yaml')->stringify );
}

sub spec_drift { [ OCP::Drift->new( config => shift )->spec_drift ] }

my %PRIVATE = (
  provider    => 'hetzner',
  server_type => 'cpx22',
  location    => 'fsn1',
  network     => 'cai-live',
  address     => 'private',
);

# ---------------------------------------------------------------- 1

subtest 'address: private -- what OCP records gives no spec drift' => sub {
  # The status OCP writes today: no nodes: list (phase, ocpVersion, ...).
  my $status = { phase => 'Running', ocpVersion => $OCP::VERSION };

  my $both = config_for( { %PRIVATE, public_ip => '203.0.113.7', private_ip => '10.200.0.2' }, $status );
  ok( OCP::Config->uses_private_address( $both->control_planes->[0] ), 'fixture is on address: private' );
  is_deeply( spec_drift($both), [], 'both addresses pinned: no drift' );

  my $only_private = config_for( { %PRIVATE, private_ip => '10.200.0.2' }, $status );
  is_deeply( spec_drift($only_private), [], 'only private_ip pinned: no drift' );

  my $no_status = config_for( { %PRIVATE, public_ip => '203.0.113.7', private_ip => '10.200.0.2' } );
  is_deeply( spec_drift($no_status), [], 'no status.yaml at all: no drift' );
};

# ---------------------------------------------------------------- 2

subtest 'a recorded public_ip is held against the pinned public_ip' => sub {
  my $recorded = sub { { nodes => [ { name => 'police1', role => 'control-plane', public_ip => shift } ] } };

  # Public address: unchanged.
  my %public = ( provider => 'hetzner', server_type => 'cpx22', location => 'fsn1' );
  is_deeply( spec_drift( config_for( { %public, public_ip => '203.0.113.7' }, $recorded->('203.0.113.7') ) ),
    [], 'public: matching address is no drift' );
  my $moved = spec_drift( config_for( { %public, public_ip => '203.0.113.7' }, $recorded->('198.51.100.9') ) );
  is( scalar @$moved,        1,              'public: a moved address is drift' );
  is( $moved->[0]{expected}, '203.0.113.7',  'expected is the pinned public_ip' );
  is( $moved->[0]{actual},   '198.51.100.9', 'actual is the recorded public_ip' );

  # address: private, a recorded public address: still the public address.
  is_deeply(
    spec_drift( config_for( { %PRIVATE, public_ip => '203.0.113.7', private_ip => '10.200.0.2' }, $recorded->('203.0.113.7') ) ),
    [], 'private: the recorded public address matches the pinned public_ip, the private_ip is not held against it',
  );
  is_deeply(
    spec_drift( config_for( { %PRIVATE, private_ip => '10.200.0.2' }, $recorded->('203.0.113.7') ) ),
    [], 'private: only private_ip pinned, a recorded public address is no drift',
  );
};

# ---------------------------------------------------------------- 3

subtest 'nothing in lib/ or bin/ records status nodes:' => sub {
  my $root = path(__FILE__)->parent->parent;
  my @writes;
  my @files = ( ( grep { $_->is_file } $root->child('bin')->children ),
    ( grep { /\.pm$/ } map { path($_) } sort keys %{ $root->child('lib')->visit( sub { $_[1]->{$_[0]} = 1 if $_[0]->is_file }, { recurse => 1 } ) } ) );
  for my $file (@files) {
    my $n = 0;
    for my $line ( $file->lines_utf8 ) {
      $n++;
      next if $line =~ /^\s*#/;
      next if $line =~ /^\s*sub save_node_status\b/;
      push @writes, $file->relative($root) . ":$n"
        if $line =~ /->save_node_status\b/
        || $line =~ /set_status\(\s*['"]?nodes\b/
        || $line =~ /->status->\{nodes\}\s*(?:=[^=~]|\/\/=)/ && $file->basename ne 'Config.pm';
    }
  }
  is_deeply( \@writes, [], 'no writer: spec_drift compares against no address OCP records itself' )
    or diag 'A writer of status nodes: appeared. Make spec_drift compare the address '
    . 'Config->uses_private_address picks before shipping it (k475).';
};

done_testing;
