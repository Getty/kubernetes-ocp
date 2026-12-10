#!/usr/bin/env perl
#
# The live test of the six-VM lab (k479, docs/test-lab.md): every setup OCP can
# run against the lab, one subtest each. Live -- so xt/, never t/, never part of
# `make test`; run it with `make test-lab`.
#
# It is driven entirely by OCP_LAB_* environment variables (the contract is in
# docs/test-lab.md and in OCPLab::parse_env). Without OCP_LAB=1 the file skips
# whole and touches nothing. With it, a missing or malformed variable fails the
# run: a CI job that opted in must not go green by running nothing.
#
# What it does NOT do: create or delete machines (OCP never does, on the ssh
# provider) and know Proxmox. Putting the VMs back to the clean snapshot, and
# stopping or starting one, are hooks the environment supplies
# (OCP_LAB_RESET_CMD, OCP_LAB_STOP_CMD, OCP_LAB_START_CMD).
#
# Each scenario starts from a reset, builds a fresh project directory (`ocp
# init`, then the ocp.yaml the scenario needs, ssh provider), runs ocp, and
# checks outcomes through OCP's own commands -- `ocp status --json`, `ocp node
# ls --json`, `ocp version`, `ocp kubeconfig` -- plus ssh for what only a
# machine can say (a unit's state). No kubectl, here or anywhere.
#
# A scenario whose feature is not built yet is a subtest that skips, naming its
# card: this file is the one list of everything the lab must prove.
#
use strict;
use warnings;
use FindBin ();
use lib "$FindBin::Bin/lib", "$FindBin::Bin/../lib";
use Test::More;
use File::Temp qw( tempdir );
use JSON::MaybeXS ();
use Path::Tiny qw( path );
use YAML::XS ();

use OCPLab qw(
  scenarios parse_env decide vm_names lab_spec redact units
  node_rows pool_progress status_counts
  ocp_run hook_run ssh_run wait_ssh key_copy wait_until api_cert_names
);

my $cfg = parse_env( \%ENV );
plan skip_all => $cfg->{skip_reason} unless $cfg->{enabled};
BAIL_OUT( 'OCP_LAB is set but the lab environment is incomplete: '.join( '; ', @{ $cfg->{errors} } ) )
  if @{ $cfg->{errors} };

my $json = JSON::MaybeXS->new( canonical => 1 );
my $base = path( tempdir( 'ocp-lab-XXXXXX', TMPDIR => 1, CLEANUP => 0 ) );
my $keys = path( tempdir( 'ocp-lab-key-XXXXXX', TMPDIR => 1, CLEANUP => 1 ) );
my $keyfile = key_copy( $cfg, $keys );

note 'lab: control planes '.join( ',', @{ $cfg->{cp_hosts} } )
  .'; workers '.join( ',', @{ $cfg->{wk_hosts} } ).'; API name '.$cfg->{api_name};
note 'lab: project dirs under '.$base;

#### Helpers

sub tail { my ( $text, $n ) = @_; my @l = split /\n/, $text // ''; @l = @l[ -$n .. -1 ] if @l > $n; join "\n", @l }

sub dump_result {
  my ( $r ) = @_;
  diag 'exit '.$r->{rc}.( $r->{timed_out} ? ' (TIMED OUT)' : '' );
  diag "STDOUT (tail):\n".tail( $r->{out}, 25 ) if length $r->{out};
  diag "STDERR (tail):\n".tail( $r->{err}, 25 ) if length $r->{err};
}

# ocp in the scenario's project directory. pins => 1 adds --pins-stdin and
# feeds the scenario's PIN for every prompt (PIN1 and PIN2 are one value, so
# the order the prompts come in does not matter); the PIN never reaches a log.
sub ocp {
  my ( $L, $args, %o ) = @_;
  my @args  = @$args;
  my $stdin = $o{stdin} // '';
  if ( $o{pins} ) {
    push @args, '--pins-stdin';
    $stdin = ( $L->{pin}."\n" ) x 12 . $stdin;
  }
  my $r = ocp_run( $o{dir} // $L->{dir}, \@args, timeout => $o{timeout} // 300, stdin => $stdin );
  $r->{$_} = redact( $r->{$_}, $L->{pin} ) for qw( out err );
  return $r;
}

# A step the rest of the scenario depends on: red, and the scenario stops.
sub ocp_must {
  my ( $L, $name, $args, %o ) = @_;
  my $r = ocp( $L, $args, %o, pins => $L->{secure} );
  my $ok = $r->{rc} == 0 && !$r->{timed_out};
  ok( $ok, $name ) or dump_result( $r );
  die "scenario stopped: $name\n" unless $ok;
  return $r;
}

sub status_json {
  my ( $L, %o ) = @_;
  my $r = ocp( $L, [ qw( status --json ) ], pins => $L->{secure}, %o );
  my $doc = eval { $json->decode( $r->{out} ) };
  return ( $r, $doc );
}

# Apply, then wait until Kubernetes and OCP agree the cluster is whole: every
# worker OCPNode Ready (a Failed one is a failure at once), every node Ready
# in `ocp status --json`.
sub wait_cluster {
  my ( $L ) = @_;
  my @wk = @{ $L->{workers} };
  my $want = @{ $L->{cps} } + @wk;

  if ( @wk ) {
    my $last = {};
    my $done = wait_until( $cfg->{timeout}, 10, sub {
      my $r = ocp( $L, [ qw( node ls --json ) ], pins => $L->{secure} );
      my $rows = eval { node_rows( $r->{out} ) } or return 0;
      my $p = $last = pool_progress( $rows, @wk );
      die 'worker(s) Failed: '.join( ', ', @{ $p->{failed} } )."\n" if @{ $p->{failed} };
      return @{ $p->{ready} } == @wk;
    } );
    ok( $done, 'every worker OCPNode is Ready' )
      or diag 'still waiting: '.join( ', ', map { $_.' '.$last->{waiting}{$_} } sort keys %{ $last->{waiting} // {} } );
    die "scenario stopped: workers not Ready\n" unless $done;
  }

  my $counts;
  my $whole = wait_until( 600, 10, sub {
    my ( undef, $doc ) = status_json( $L );
    return 0 unless ref $doc eq 'HASH';
    $counts = status_counts( $doc );
    return $counts->{total} == $want && $counts->{ready} == $want;
  } );
  ok( $whole, 'ocp status --json: all '.$want.' nodes Ready' )
    or diag 'nodes: '.( $counts ? $counts->{ready}.'/'.$counts->{total}.' Ready, not Ready: '.join( ',', @{ $counts->{not_ready} } ) : 'no readable status' );
  die "scenario stopped: cluster not whole\n" unless $whole;
}

# What the cluster says about itself, asked through OCP only.
sub assert_cluster {
  my ( $L ) = @_;
  my $want_cp = @{ $L->{cps} };
  my $want    = $want_cp + @{ $L->{workers} };

  my ( $sr, $doc ) = status_json( $L );
  is( $sr->{rc}, 0, 'ocp status --json exits 0' ) or dump_result( $sr );
  ok( ref $doc eq 'HASH', 'ocp status --json prints one JSON document' ) or return;
  ok( $doc->{deployed}, 'status: deployed' );
  is( $doc->{cluster}, $L->{name}, 'status: the cluster is '.$L->{name} );
  is( $doc->{spec}{distribution}, $L->{dist}, 'status: distribution '.$L->{dist} );
  is( $doc->{spec}{control_planes}{count}, $want_cp, 'status: spec says '.$want_cp.' control plane(s)' );

  my $c = status_counts( $doc );
  is( $c->{cp_ready}, $want_cp, 'status: '.$want_cp.' control plane node(s) Ready' );
  is( $c->{ready}, $want, 'status: '.$want.' node(s) Ready in all' );
  is_deeply( $c->{no_ip}, [], 'status: every node reports an internal IP' );
  is_deeply( $c->{drift_errs}, [], 'status: no drift check failed to run' );

  my $kc = ocp( $L, [ 'kubeconfig' ], pins => $L->{secure} );
  is( $kc->{rc}, 0, 'ocp kubeconfig exits 0' ) or dump_result( $kc );
  my $kube = eval { YAML::XS::Load( $kc->{out} ) };
  like( $kube->{clusters}[0]{cluster}{server} // '', qr{\Ahttps://[^/]+:6443\z},
    'ocp kubeconfig: STDOUT is a kubeconfig that points at the apiserver' );

  my $vr = ocp( $L, [ 'version' ], pins => $L->{secure} );
  is( $vr->{rc}, 0, 'ocp version exits 0' ) or dump_result( $vr );
  like( $vr->{out}, qr/^Deployed OCP Version: \S+/m, 'ocp version: the cluster records the release it runs' );

  # tls_san: the API server's certificate carries the stable name, on every
  # control plane (the first one's list is what a join hands the others)
  for my $host ( @{ $L->{cps} } ) {
    my @names = eval { api_cert_names( $host ) };
    ok( scalar( grep { $_ eq $cfg->{api_name} } @names ), $host.': API certificate carries '.$cfg->{api_name} )
      or diag $@ || 'certificate names: '.join( ', ', @names );
  }
}

# The machines of a scenario: back to the clean snapshot, then reachable.
sub reset_machines {
  my ( $L ) = @_;
  my $r = hook_run( $cfg->{reset_cmd}, @{ $L->{vms}{all} } );
  ok( $r->{rc} == 0 && !$r->{timed_out}, 'OCP_LAB_RESET_CMD put '.join( ' ', @{ $L->{vms}{all} } ).' back clean' )
    or dump_result( $r );
  die "scenario stopped: reset failed\n" unless $r->{rc} == 0 && !$r->{timed_out};
  my @down = wait_ssh( $L->{keyfile}, 300, @{ $L->{cps} }, @{ $L->{workers} } );
  ok( !@down, 'every machine answers ssh as root after the reset' ) or diag 'no ssh: '.join( ', ', @down );
  die "scenario stopped: machines unreachable\n" if @down;
}

# init + the scenario's ocp.yaml. Dev mode (--nopassword, the lab key as the
# bootstrap key) unless the scenario is about the secure files.
sub init_project {
  my ( $L ) = @_;
  my @init = ( 'init', '--provider=ssh', '--host='.$L->{cps}[0], '--name='.$L->{name},
               '--dist='.$L->{dist}, '--nogit' );
  push @init, $L->{secure} ? () : ( '--nopassword', '--ssh-key='.$cfg->{ssh_key} );
  ocp_must( $L, 'ocp init'.( $L->{secure} ? ' (secure: PIN1 + PIN2)' : ' --nopassword' ), \@init );

  my $file = $L->{dir}->child( 'ocp.yaml' );
  my $spec = lab_spec( YAML::XS::LoadFile( $file ),
    dist => $L->{dist}, cps => $L->{cps}, workers => $L->{workers}, api_name => $cfg->{api_name},
    api_endpoint => $L->{api_endpoint} );
  YAML::XS::DumpFile( $file, $spec );
  ok( 1, 'ocp.yaml: '.@{ $L->{cps} }.' control plane(s), '.@{ $L->{workers} }.' worker(s), '
    .( $L->{api_endpoint} ? 'api_endpoint ' : 'tls_san ' ).$cfg->{api_name} );
}

# Secure mode: nothing writes authorized_keys on the ssh provider, so the keys
# `ocp keys authorized-keys` prints go onto the machines the way the README says.
sub push_keys {
  my ( $L ) = @_;
  my %purpose = ( ( map { $_ => [ '--purpose', 'admin' ] } @{ $L->{cps} } ),
                  ( map { $_ => [] } @{ $L->{workers} } ) );
  for my $host ( @{ $L->{cps} }, @{ $L->{workers} } ) {
    my $k = ocp_must( $L, 'keys for '.$host, [ 'keys', 'authorized-keys', @{ $purpose{$host} } ] );
    my $r = ssh_run( $L->{keyfile}, $host, 'mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys', stdin => $k->{out} );
    ok( $r->{rc} == 0, 'authorized_keys on '.$host ) or dump_result( $r );
    die "scenario stopped: keys not on $host\n" unless $r->{rc} == 0;
  }
}

sub apply_cluster {
  my ( $L ) = @_;
  my $before = $L->{dir}->child( 'ocp.yaml' )->slurp_raw;
  my $r = ocp_must( $L, 'ocp apply', [ 'apply' ], timeout => $cfg->{timeout} );
  like( $r->{out}.$r->{err}, qr/DEPLOYED SUCCESSFULLY/, 'apply reports success' );
  # spec is input, never written back (ocp-core: spec vs status)
  ok( $L->{dir}->child( 'ocp.yaml' )->slurp_raw eq $before, 'apply left ocp.yaml as it was: pins and defaults are not written back into the spec' );
  wait_cluster( $L );
}

# reset -> init -> (keys) -> apply -> whole cluster
sub bring_up {
  my ( $L ) = @_;
  reset_machines( $L );
  init_project( $L );
  push_keys( $L ) if $L->{secure};
  apply_cluster( $L );
}

# systemd's own account of a unit: pid and when it last went active. Same pair
# before and after = it was not restarted.
sub unit_state {
  my ( $L, $host, $unit ) = @_;
  my $r = ssh_run( $L->{keyfile}, $host, 'systemctl show -p MainPID -p ActiveEnterTimestampMonotonic '.$unit );
  return $r->{rc} == 0 ? $r->{out} : 'unreadable: '.$r->{err};
}

sub unit_active {
  my ( $L, $host, $unit ) = @_;
  return ssh_run( $L->{keyfile}, $host, 'systemctl is-active --quiet '.$unit )->{rc} == 0;
}

#### The scenarios

# Each is the body of a subtest; $L is its context: the project dir, the
# machines it uses, the distribution. A die ends the scenario, red.
my %RUN;

$RUN{'rke2-1cp-3w'} = $RUN{'k3s-1cp-3w'} = $RUN{'rke2-3cp-3w'} = sub {
  my ( $L ) = @_;
  bring_up( $L );
  assert_cluster( $L );
};

$RUN{'rke2-reapply'} = sub {
  my ( $L ) = @_;
  bring_up( $L );
  my ( $cp_unit, $wk_unit ) = units( $L->{dist} );
  my @probe = ( [ $L->{cps}[0], $cp_unit ], [ $L->{workers}[0], $wk_unit ] );

  my ( undef, $first ) = status_json( $L );
  my %units = map { $_->[0].' '.$_->[1] => unit_state( $L, @$_ ) } @probe;
  my $spec  = $L->{dir}->child( 'ocp.yaml' )->slurp_raw;

  ocp_must( $L, 'second ocp apply', [ 'apply' ], timeout => $cfg->{timeout} );
  wait_cluster( $L );

  my ( undef, $second ) = status_json( $L );
  is( $json->encode( $second ), $json->encode( $first ), 'ocp status --json: the same document after the second apply' );
  ok( $L->{dir}->child( 'ocp.yaml' )->slurp_raw eq $spec, 'ocp.yaml unchanged by the second apply' );
  for my $p ( @probe ) {
    is( unit_state( $L, @$p ), $units{ $p->[0].' '.$p->[1] }, $p->[1].' on '.$p->[0].' was not restarted' );
  }
};

# k480: the cluster's own record of its release is what a checkout with only the
# committed files reads -- no .ocp/, no status.yaml, only the encrypted files.
$RUN{'rke2-fresh-checkout'} = sub {
  my ( $L ) = @_;
  bring_up( $L );

  my @committed = grep { !/\A\./ || $_ eq '.gitignore' } map { $_->basename } $L->{dir}->children;
  for my $need ( qw( ocp.yaml keys.yaml age.key.enc kubeconfig.yaml ) ) {
    ok( scalar( grep { $_ eq $need } @committed ), $need.' is among the files a project commits' );
  }
  note 'committed set: '.join( ', ', sort @committed );

  my $fresh = $base->child( $L->{id}.'-checkout' );
  $fresh->mkpath;
  $L->{dir}->child( $_ )->copy( $fresh->child( $_ ) ) for @committed;
  ok( !-e $fresh->child( '.ocp' ), 'the fresh checkout has no .ocp/' );

  my $v = ocp_must( $L, 'ocp version in the fresh checkout', [ 'version' ], dir => $fresh );
  like( $v->{out}, qr/^Deployed OCP Version: \S+/m, 'ocp version: reads the release the cluster records' );
  like( $v->{out}, qr/^Cluster: \Q$L->{name}\E$/m, 'ocp version: names the cluster' );
  unlike( $v->{out}, qr/no record of the OCP release|not yet deployed|records no OCP release/,
    'ocp version: no "not deployed" / "no record" fallback' );

  my $dry = ocp_must( $L, 'ocp update --dry-run in the fresh checkout', [ qw( update --dry-run ) ], dir => $fresh, timeout => $cfg->{timeout} );
  like( $dry->{out}, qr/^Current OCP Version: \S+/m, 'update --dry-run: knows which release the cluster runs' );
  unlike( $dry->{out}.$dry->{err}, qr/not yet deployed/, 'update --dry-run: does not call the cluster undeployed' );

  my $up = ocp_must( $L, 'ocp update in the fresh checkout', [ 'update' ], dir => $fresh, timeout => $cfg->{timeout} );
  like( $up->{out}, qr/^Current OCP Version: \S+/m, 'update: knows which release the cluster runs' );
};

$RUN{'rke2-destroy-reapply'} = sub {
  my ( $L ) = @_;
  bring_up( $L );
  my ( $cp_unit, $wk_unit ) = units( $L->{dist} );

  ocp_must( $L, 'ocp destroy --force', [ qw( destroy --force ) ], timeout => $cfg->{timeout} );
  ok( !unit_active( $L, $L->{cps}[0], $cp_unit ), 'no active '.$cp_unit.' on '.$L->{cps}[0].' after destroy' );
  ok( !unit_active( $L, $_, $wk_unit ), 'no active '.$wk_unit.' on '.$_.' after destroy' ) for @{ $L->{workers} };
  my ( undef, $gone ) = status_json( $L );
  ok( ref $gone eq 'HASH' && !$gone->{deployed}, 'ocp status --json: not deployed after destroy' )
    or diag $json->encode( $gone // {} );

  apply_cluster( $L );
  assert_cluster( $L );
};

#### Run them

for my $scn ( scenarios() ) {
  subtest $scn->{id}.': '.$scn->{title} => sub {
    if ( my $why = decide( $cfg, $scn ) ) {
      plan skip_all => $why;
      return;
    }

    my $vms = vm_names( $cfg, $scn );
    my $L = {
      id      => $scn->{id},
      name    => 'lab-'.$scn->{id},
      dist    => $scn->{dist},
      api_endpoint => $scn->{api_endpoint} ? 1 : 0,
      secure  => $scn->{id} eq 'rke2-fresh-checkout' ? 1 : 0,
      cps     => [ @{ $cfg->{cp_hosts} }[ 0 .. $scn->{cps} - 1 ] ],
      workers => [ $scn->{workers} ? @{ $cfg->{wk_hosts} }[ 0 .. $scn->{workers} - 1 ] : () ],
      vms     => $vms,
      keyfile => $keyfile,
      # a throwaway PIN for the throwaway project, one value for PIN1 and PIN2
      pin     => join( '', map { ( 'a' .. 'z', 'A' .. 'Z', 0 .. 9 )[ rand 62 ] } 1 .. 24 ),
      dir     => $base->child( $scn->{id} ),
    };
    $L->{dir}->mkpath;

    my $code = $RUN{ $scn->{id} } or die 'no code for scenario '.$scn->{id};
    eval { $code->( $L ); 1 } or fail( $@ =~ s/\s+\z//r );

    if ( !Test::More->builder->is_passing && $cfg->{keep} ) {
      diag 'OCP_LAB_KEEP: project dir kept at '.$L->{dir};
    } else {
      $L->{dir}->remove_tree;
      $base->child( $scn->{id}.'-checkout' )->remove_tree;
    }
  };
}

done_testing;
