#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use JSON::MaybeXS ();
use Path::Tiny qw( path );
use YAML::XS ();

use lib 'lib', 'xt/lib';
use OCP::Config;
use OCP::Cmd::Apply::CR;
use OCPLab qw(
  scenarios scenario parse_env decide vm_names hook_argv lab_spec redact
  units node_rows pool_progress status_counts run_cmd
);

#
# k479: xt/test-lab.t is the one live test of the six-VM lab, driven only by
# OCP_LAB_* variables. It cannot run here -- that is the point of xt/ -- but
# what it decides before it touches anything is plain data, and that is what
# keeps it from touching a machine by accident or from going green by running
# nothing. Pinned here: the environment contract, which scenario runs, the
# ocp.yaml a scenario writes (accepted by OCP::Config and by the apply that
# turns the pool into OCPNodes), and the reading of status / node ls documents.
#

my $dir = path( tempdir( CLEANUP => 1 ) );
my $key = $dir->child( 'lab_key' );
$key->spew( "not a real key\n" );

my %LAB = (
  OCP_LAB              => '1',
  OCP_LAB_CP_HOSTS     => '10.90.0.11,10.90.0.12,10.90.0.13',
  OCP_LAB_WORKER_HOSTS => '10.90.0.21, 10.90.0.22 10.90.0.23',
  OCP_LAB_API_NAME     => 'api.lab.example',
  OCP_LAB_SSH_KEY      => "$key",
  OCP_LAB_RESET_CMD    => 'ssh pve /root/lab-reset.sh',
);

sub env { parse_env( { %LAB, @_ } ) }

sub first_error { my @e = @{ env(@_)->{errors} }; return $e[0] // "" }

# --- no opt-in: skip, one line, nothing else -----------------------------

{
  my $c = parse_env( {} );
  ok !$c->{enabled}, 'without OCP_LAB the lab test is off';
  like $c->{skip_reason}, qr/\AOCP_LAB is not set to 1\b/, 'and the skip line names the variable that is missing';
  unlike $c->{skip_reason}, qr/\n/, 'on one line';
  is_deeply $c->{errors}, [], 'no error: a CI job without a lab is not red';

  # the addresses alone do not opt in
  my %no = %LAB; delete $no{OCP_LAB};
  ok !parse_env( \%no )->{enabled}, 'the other variables without OCP_LAB do not switch it on';
  ok !parse_env( { %LAB, OCP_LAB => '0' } )->{enabled}, 'OCP_LAB=0 is off';
  ok !parse_env( { %LAB, OCP_LAB => '' } )->{enabled}, 'OCP_LAB empty is off';
}

# --- the file itself, as prove runs it, with the lab variables absent ----

{
  # run_cmd inherits the environment; blank every OCP_LAB_* explicitly
  my $r = run_cmd( [ $^X, '-Ilib', 'xt/test-lab.t' ],
    env => { map { $_ => '' } qw( OCP_LAB OCP_LAB_CP_HOSTS OCP_LAB_WORKER_HOSTS OCP_LAB_API_NAME
                                 OCP_LAB_SSH_KEY OCP_LAB_RESET_CMD ) },
    timeout => 60 );
  is $r->{rc}, 0, 'xt/test-lab.t without OCP_LAB exits 0';
  like $r->{out}, qr/\A1\.\.0 # SKIP OCP_LAB is not set to 1\b/, 'and skips whole, naming the variable';
}

# --- opted in: malformed is an error, never a skip -----------------------

{
  my $c = env();
  ok $c->{enabled}, 'OCP_LAB=1 switches it on';
  is_deeply $c->{errors}, [], 'a complete environment has no error';
  is_deeply $c->{cp_hosts}, [ qw( 10.90.0.11 10.90.0.12 10.90.0.13 ) ], 'control planes: comma list';
  is_deeply $c->{wk_hosts}, [ qw( 10.90.0.21 10.90.0.22 10.90.0.23 ) ], 'workers: commas and blanks both separate';
  is $c->{api_name}, 'api.lab.example', 'API name';
  is $c->{prefix}, 'lab', 'VM prefix defaults to lab';
  is $c->{timeout}, 1800, 'command timeout defaults to 1800 s';
  is $c->{keep}, 0, 'keep is off by default';
  is $c->{reset_cmd}, 'ssh pve /root/lab-reset.sh', 'the reset hook is kept as written';

  for my $var ( qw( OCP_LAB_CP_HOSTS OCP_LAB_WORKER_HOSTS OCP_LAB_API_NAME OCP_LAB_SSH_KEY OCP_LAB_RESET_CMD ) ) {
    my %e = %LAB; delete $e{$var};
    my $x = parse_env( \%e );
    ok $x->{enabled}, $var.' missing: still opted in ...';
    is scalar( grep { /\A\Q$var\E is not set\z/ } @{ $x->{errors} } ), 1, '... and an error names '.$var;
  }

  like( first_error( OCP_LAB_SSH_KEY => "$dir/none" ), qr/not a readable file/, 'a key file that is not there is an error' );
  like( first_error( OCP_LAB_CP_HOSTS => '10.90.0.11 bad;host' ), qr/not a host name or address/, 'a host with shell characters is an error' );
  like( first_error( OCP_LAB_WORKER_HOSTS => '10.90.0.11' ), qr/10\.90\.0\.11 is listed twice/, 'one machine in both lists is an error' );
  like( first_error( OCP_LAB_ONLY => 'rke2-1cp-3w,nope' ), qr/unknown scenario nope \(known: rke2-1cp-3w, /, 'a mistyped OCP_LAB_ONLY is an error that lists the scenarios (it would otherwise skip everything, green)' );
  like( first_error( OCP_LAB_DIST => 'rke3' ), qr/unknown distribution rke3/, 'a mistyped OCP_LAB_DIST is an error' );
  like( first_error( OCP_LAB_TIMEOUT => '0' ), qr/not a number of seconds/, 'timeout must be a positive number' );
  like( first_error( OCP_LAB_VM_PREFIX => 'a b' ), qr/not a VM name prefix/, 'prefix is a name' );
  is env( OCP_LAB_KEEP => '1' )->{keep}, 1, 'OCP_LAB_KEEP=1 keeps failed project dirs';
  is_deeply env( OCP_LAB_ONLY => 'rke2-reapply, k3s-1cp-3w' )->{only}, [ qw( rke2-reapply k3s-1cp-3w ) ], 'OCP_LAB_ONLY is a list';
}

# --- which scenario runs -------------------------------------------------

{
  my @all = scenarios();
  my %id  = map { $_->{id} => $_ } @all;
  is scalar( keys %id ), scalar @all, 'scenario ids are unique';
  like $_->{id}, qr/\A[a-z0-9-]+\z/, $_->{id}.': an id usable in a cluster name' for @all;

  # the live set the maintainer asked for
  my @live = grep { !$_->{card} } @all;
  is_deeply [ sort map { $_->{id} } @live ],
    [ sort qw( rke2-1cp-3w rke2-3cp-3w k3s-1cp-3w rke2-reapply rke2-fresh-checkout rke2-destroy-reapply ) ],
    'the built scenarios: single and multi control plane, k3s, re-apply, fresh checkout, destroy + re-apply';
  # and the ones whose feature is not built: one skip each, naming its card
  is_deeply { map { $_->{card} => $_->{id} } grep { $_->{card} } @all },
    { k137 => 'rke2-stable-endpoint', k483 => 'rke2-snapshot', k484 => 'rke2-restore',
      k485 => 'rke2-upgrade', k486 => 'rke2-node-rebuild', k488 => 'k3s-3cp-3w' },
    'every feature the lab is waiting for is a skipped scenario naming its card';

  my $c = env();
  is decide( $c, $id{'rke2-3cp-3w'} ), undef, 'a complete lab runs the 3+3 scenario';
  like decide( $c, $id{'rke2-upgrade'} ), qr/\Anot built yet, tracked in k485: /, 'an unbuilt feature skips, naming its card';
  like decide( env( OCP_LAB_STOP_CMD => 'x' ), $id{'rke2-stable-endpoint'} ), qr/tracked in k137/, 'the card wins over a hook that is there';

  like decide( env( OCP_LAB_ONLY => 'rke2-reapply' ), $id{'rke2-1cp-3w'} ), qr/\Anot in OCP_LAB_ONLY \(rke2-reapply\)\z/, 'OCP_LAB_ONLY leaves the others out';
  is decide( env( OCP_LAB_ONLY => 'rke2-reapply' ), $id{'rke2-reapply'} ), undef, 'and keeps the one named';
  like decide( env( OCP_LAB_DIST => 'k3s' ), $id{'rke2-1cp-3w'} ), qr/\AOCP_LAB_DIST \(k3s\) leaves out rke2\z/, 'OCP_LAB_DIST k3s leaves rke2 out';
  is decide( env( OCP_LAB_DIST => 'k3s' ), $id{'k3s-1cp-3w'} ), undef, 'and keeps k3s';
  is decide( env( OCP_LAB_DIST => 'rke2,k3s' ), $id{'k3s-1cp-3w'} ), undef, 'a list of both keeps both';

  like decide( env( OCP_LAB_CP_HOSTS => '10.90.0.11' ), $id{'rke2-3cp-3w'} ),
    qr/\Aneeds 3 control plane machine\(s\), OCP_LAB_CP_HOSTS lists 1\z/, 'too few control planes: skip, saying how many';
  like decide( env( OCP_LAB_WORKER_HOSTS => '10.90.0.21' ), $id{'rke2-1cp-3w'} ),
    qr/\Aneeds 3 worker machine\(s\), OCP_LAB_WORKER_HOSTS lists 1\z/, 'too few workers: skip, saying how many';
  is decide( env( OCP_LAB_WORKER_HOSTS => '10.90.0.21' ), $id{'rke2-reapply'} ), undef, 'a scenario that needs one worker runs with one';

  # a hook the scenario needs but the environment did not set: a skip with the reason
  my $needs_stop = { id => 'x', dist => 'rke2', cps => 1, workers => 0, hooks => [ 'stop', 'start' ], title => 't' };
  like decide( $c, $needs_stop ), qr/\Aneeds OCP_LAB_STOP_CMD, which is not set\z/, 'a missing stop hook skips with the variable';
  is decide( env( OCP_LAB_STOP_CMD => 's', OCP_LAB_START_CMD => 'g' ), $needs_stop ), undef, 'with both hooks it runs';

  my $names = vm_names( $c, $id{'rke2-3cp-3w'} );
  is_deeply $names->{cps},     [ qw( lab-cp1 lab-cp2 lab-cp3 ) ], 'the VM names of the control planes follow the doc';
  is_deeply $names->{workers}, [ qw( lab-w1 lab-w2 lab-w3 ) ],    'and of the workers';
  is_deeply vm_names( env( OCP_LAB_VM_PREFIX => 'ocp' ), $id{'rke2-reapply'} )->{all}, [ qw( ocp-cp1 ocp-w1 ) ],
    'only the machines a scenario uses, with the prefix the environment sets';
}

# --- hooks ---------------------------------------------------------------

{
  is_deeply [ hook_argv( 'ssh pve /root/reset.sh', 'lab-cp1', 'lab-w1' ) ],
    [ 'sh', '-c', 'ssh pve /root/reset.sh "$@"', 'ocp-lab-hook', 'lab-cp1', 'lab-w1' ],
    'a hook is its command with the VM names appended as separate arguments';
  my $r = run_cmd( [ hook_argv( 'printf "<%s>"', 'lab-cp1', 'a b' ) ] );
  is $r->{out}, '<lab-cp1><a b>', 'and the names arrive as arguments, unsplit';
  is run_cmd( [ hook_argv( 'sh -c "exit 3" --', 'x' ) ] )->{rc}, 3, 'its exit code is the hook\'s';
  my $t = run_cmd( [ 'sh', '-c', 'sleep 30' ], timeout => 1 );
  ok $t->{timed_out}, 'a command that outlives its timeout is reported as timed out, not left running';
  eval { hook_argv( '' ) };
  like $@, qr/no command/, 'an empty hook command is refused';
}

# --- the ocp.yaml a scenario writes --------------------------------------

{
  my $init = { name => 'lab-x', kubernetes => { dist => 'rke2' },
               control_planes => { provider => 'ssh', host => '10.90.0.11' },
               ssh => { private_key => '.ocp/id_ed25519', public_key => '.ocp/id_ed25519.pub' },
               system => { timezone => 'Etc/UTC' } };
  my $c    = env();
  my $spec = lab_spec( $init, dist => 'rke2', cps => $c->{cp_hosts}, workers => $c->{wk_hosts}, api_name => $c->{api_name} );

  is_deeply [ map { $_->{host} } @{ $spec->{control_planes} } ], $c->{cp_hosts}, 'every control plane is a list entry';
  ok !( grep { $_->{provider} ne 'ssh' } @{ $spec->{control_planes} } ), 'all on the ssh provider';
  is_deeply $spec->{control_planes}[0]{tls_san}, [ 'api.lab.example' ], 'tls_san on the first control plane';
  ok !exists $spec->{control_planes}[1]{tls_san}, 'and only there: the join hands it on';
  is_deeply $spec->{workers}, [ { name => 'lab-workers', provider => 'ssh', nodes => $c->{wk_hosts} } ], 'one ssh pool, the hosts listed';
  is $spec->{ssh}{private_key}, '.ocp/id_ed25519', 'what init wrote besides is kept';
  is ref $init->{control_planes}, 'HASH', 'the input is not changed';

  my $file = $dir->child( 'ocp.yaml' );
  YAML::XS::DumpFile( "$file", $spec );
  my $config = OCP::Config->new( file => "$file" );
  is_deeply [ $config->validate ], [], 'OCP::Config validates it';
  is scalar @{ $config->control_planes }, 3, 'three control planes';
  is $config->distribution, 'rke2', 'distribution as asked';
  my @crs = OCP::Cmd::Apply::CR::worker_ocpnodes( $config );
  is_deeply [ map { $_->{spec}{host} } @crs ], $c->{wk_hosts}, 'apply turns the pool into one worker OCPNode per host (spec.host is what node ls shows)';

  my $k3s = lab_spec( $init, dist => 'k3s', cps => [ '10.90.0.11' ], workers => [], api_name => '' );
  is $k3s->{kubernetes}{dist}, 'k3s', 'the distribution is set';
  ok !exists $k3s->{workers}, 'no workers: no pool';
  ok !exists $k3s->{control_planes}[0]{tls_san}, 'no API name: no tls_san';
  my $f2 = $dir->child( 'k3s.yaml' );
  YAML::XS::DumpFile( "$f2", $k3s );
  is_deeply [ OCP::Config->new( file => "$f2" )->validate ], [], 'and that validates too';

  # k137: rke2-stable-endpoint takes the API name as api_endpoint
  ok scenario( 'rke2-stable-endpoint' )->{api_endpoint}, 'rke2-stable-endpoint asks for api_endpoint';
  my $ep = lab_spec( $init, dist => 'rke2', cps => $c->{cp_hosts}, workers => $c->{wk_hosts},
    api_name => $c->{api_name}, api_endpoint => 1 );
  is $ep->{api_endpoint}, 'api.lab.example', 'api_endpoint: the API name';
  ok !( grep { exists $_->{tls_san} } @{ $ep->{control_planes} } ), 'and no tls_san beside it';
  my $f3 = $dir->child( 'endpoint.yaml' );
  YAML::XS::DumpFile( "$f3", $ep );
  my $epc = OCP::Config->new( file => "$f3" );
  is_deeply [ $epc->validate ], [], 'that validates';
  is $epc->api_endpoint, 'api.lab.example', 'and OCP::Config reads it';

  eval { lab_spec( $init, dist => 'rke2', cps => [] ) };
  like $@, qr/control planes needed/, 'no control plane is refused';
}

# --- units, redaction ----------------------------------------------------

{
  is_deeply [ units( 'rke2' ) ], [ 'rke2-server', 'rke2-agent' ], 'rke2 units';
  is_deeply [ units( 'k3s' ) ],  [ 'k3s', 'k3s-agent' ], 'k3s units';
  eval { units( 'k8s' ) };
  like $@, qr/unknown distribution k8s/, 'another distribution is refused';

  is redact( "Enter PIN1: s3cr3t\nagain s3cr3t", 's3cr3t' ), "Enter PIN1: [redacted]\nagain [redacted]", 'a PIN never reaches a log';
  is redact( 'a.b', 'a.b', undef, '' ), '[redacted]', 'an empty or undef secret is skipped, not matched everywhere';
  is redact( 'a+b', 'a+b' ), '[redacted]', 'and a secret is not a pattern';
}

# --- reading what ocp prints ---------------------------------------------

{
  my $enc = JSON::MaybeXS->new( canonical => 1 );
  my @rows = (
    { name => 'police1',      role => 'control-plane', phase => 'Ready',      host => '10.90.0.11', pool => undef },
    { name => '10-90-0-21',   role => 'worker',        phase => 'Ready',      host => '10.90.0.21', pool => 'lab-workers' },
    { name => '10-90-0-22',   role => 'worker',        phase => 'Installing', host => '10.90.0.22', pool => 'lab-workers' },
    { name => '10-90-0-23',   role => 'worker',        phase => 'Failed',     host => '10.90.0.23', pool => 'lab-workers' },
  );
  my $rows = node_rows( $enc->encode( \@rows ) );
  is scalar @$rows, 4, 'node ls --json: the array';
  my $p = pool_progress( $rows, qw( 10.90.0.21 10.90.0.22 10.90.0.23 10.90.0.24 ) );
  is_deeply $p->{ready},  [ '10.90.0.21' ], 'Ready workers';
  is_deeply $p->{failed}, [ '10.90.0.23' ], 'Failed workers: the wait stops at once';
  is_deeply $p->{waiting}, { '10.90.0.22' => 'Installing', '10.90.0.24' => 'absent' }, 'the rest is waiting, with the phase (absent: no OCPNode yet)';
  is_deeply pool_progress( $rows, '10.90.0.11' )->{waiting}, { '10.90.0.11' => 'absent' }, 'a control plane row is no worker';

  eval { node_rows( '{"error":"The cluster API could not be reached"}' ) };
  like $@, qr/could not ask the API: The cluster API could not be reached/, 'an API error is no "no nodes"';
  eval { node_rows( '' ) };
  like $@, qr/did not print JSON: \(nothing\)/, 'nothing printed is refused';
  eval { node_rows( '{"nodes":[]}' ) };
  like $@, qr/an object, not the node array/, 'an object without error is refused';

  my $counts = status_counts( {
    nodes => [
      { name => 'police1', ready => JSON::MaybeXS::true,  roles => 'control-plane,etcd', internal_ip => '10.90.0.11' },
      { name => 'police2', ready => JSON::MaybeXS::true,  roles => 'control-plane,master', internal_ip => '10.90.0.12' },
      { name => 'w1',      ready => JSON::MaybeXS::true,  roles => '<none>', internal_ip => '10.90.0.21' },
      { name => 'w2',      ready => JSON::MaybeXS::false, roles => '<none>', internal_ip => '' },
    ],
    drift => [ { kind => 'version', component => 'cilium', message => 'm' },
               { kind => 'error', component => 'cert_manager', message => 'could not ask' } ],
  } );
  is $counts->{total}, 4, 'status: four nodes';
  is $counts->{ready}, 3, 'three Ready';
  is $counts->{cp_total}, 2, 'two control planes (control-plane or master role)';
  is $counts->{cp_ready}, 2, 'both Ready';
  is_deeply $counts->{not_ready}, [ 'w2' ], 'w2 is not Ready';
  is_deeply $counts->{no_ip}, [ 'w2' ], 'and has no IP';
  is_deeply $counts->{drift_errs}, [ 'could not ask' ], 'a drift check that could not run is told apart from drift';
  is status_counts( {} )->{total}, 0, 'no nodes key: zero, not a crash';
}

done_testing;
