package OCPLab;
# ABSTRACT: helpers of xt/test-lab.t -- the lab's ENV contract, ocp.yaml and processes

use strict;
use warnings;
use Carp qw( croak );
use Cwd ();
use Exporter 'import';
use File::Basename ();
use File::Temp qw( tempdir );
use IPC::Run ();
use JSON::MaybeXS ();
use Path::Tiny qw( path );
use Time::HiRes ();
use YAML::XS ();

our @EXPORT_OK = qw(
  scenarios scenario parse_env decide vm_names hook_argv lab_spec redact
  units node_rows pool_progress status_counts

  run_cmd ocp_run hook_run ssh_run wait_ssh key_copy wait_until api_cert_names
);

# xt/test-lab.t is the one live test of the six-VM lab (docs/test-lab.md, k479).
# What can be decided without a machine -- reading the environment, which
# scenario runs, the ocp.yaml a scenario writes, what a status or node ls
# document says -- lives here as plain functions so t/483-test-lab-env.t can
# pin it in `make test`. What starts a process or opens a connection sits below
# the "live" banner and is never reached from t/.
#
# Plain functions on purpose: this is a utility module imported by a test
# script, not a class (nothing to override or mock; t/ calls the pure half
# directly).

#### The scenarios

# The one list of everything the lab must prove. `card` marks a scenario whose
# feature is not built: xt/test-lab.t carries it as a skipped subtest naming the
# card, so the file stays the list the lab is held to.
#
#   id       subtest name, OCP_LAB_ONLY value, part of the cluster name
#   dist     rke2 | k3s -- what OCP_LAB_DIST filters on
#   cps      control-plane machines it uses (the first N of OCP_LAB_CP_HOSTS)
#   workers  worker machines it uses (the first N of OCP_LAB_WORKER_HOSTS)
#   hooks    environment hooks beyond reset it needs: stop, start
#   card     set: not built yet -- the skip names this card
#   api_endpoint  set: OCP_LAB_API_NAME is ocp.yaml's api_endpoint (k137),
#                 not a tls_san entry of the first control plane
my @SCENARIOS = (
  { id => 'rke2-1cp-3w', dist => 'rke2', cps => 1, workers => 3,
    title => 'rke2, 1 control plane + 3 workers' },
  { id => 'rke2-3cp-3w', dist => 'rke2', cps => 3, workers => 3,
    title => 'rke2, 3 control planes + 3 workers (multi-CP join, tls-san)' },
  { id => 'k3s-1cp-3w', dist => 'k3s', cps => 1, workers => 3,
    title => 'k3s, 1 control plane + 3 workers' },
  { id => 'rke2-reapply', dist => 'rke2', cps => 1, workers => 1,
    title => 'a second ocp apply changes nothing' },
  { id => 'rke2-fresh-checkout', dist => 'rke2', cps => 1, workers => 1,
    title => 'a fresh checkout of the committed files runs ocp version and ocp update (k480)' },
  { id => 'rke2-destroy-reapply', dist => 'rke2', cps => 1, workers => 1,
    title => 'ocp destroy, then a clean ocp apply' },

  { id => 'rke2-stable-endpoint', dist => 'rke2', cps => 3, workers => 1,
    hooks => [ 'stop', 'start' ], card => 'k137', api_endpoint => 1,
    title => 'a stable API endpoint while one control plane is stopped' },
  { id => 'rke2-snapshot', dist => 'rke2', cps => 3, workers => 1, card => 'k483',
    title => 'ocp snapshot takes an etcd snapshot and brings it home encrypted' },
  { id => 'rke2-restore', dist => 'rke2', cps => 3, workers => 1, card => 'k484',
    title => 'ocp restore: in place, and onto fresh machines' },
  { id => 'rke2-upgrade', dist => 'rke2', cps => 3, workers => 3, card => 'k485',
    title => 'ocp update upgrades RKE2 node by node, control planes first' },
  { id => 'rke2-node-rebuild', dist => 'rke2', cps => 1, workers => 3,
    hooks => [ 'stop' ], card => 'k486',
    title => 'ocp node rebuild: a worker whose machine is gone' },
  { id => 'k3s-3cp-3w', dist => 'k3s', cps => 3, workers => 3, card => 'k488',
    title => 'k3s, 3 control planes + 3 workers' },
);

sub scenarios { return map { +{ %$_ } } @SCENARIOS }

sub scenario {
  my ( $id ) = @_;
  my ( $found ) = grep { $_->{id} eq $id } @SCENARIOS;
  return $found ? +{ %$found } : undef;
}

#### The environment

# The whole contract, in one place. Pure: takes the environment as a hashref.
#
# Opt-in is OCP_LAB=1. Without it the result is { enabled => 0, skip_reason }
# and the test file does skip_all -- nothing real is touched by accident.
# With it, a missing or malformed variable is an ERROR in { errors }, never a
# skip: a CI job that opted in and still runs nothing must go red, not green.
my @REQUIRED = qw( OCP_LAB_CP_HOSTS OCP_LAB_WORKER_HOSTS OCP_LAB_API_NAME
                   OCP_LAB_SSH_KEY OCP_LAB_RESET_CMD );

sub _list {
  my ( $value ) = @_;
  return grep { length } map { s/\A\s+|\s+\z//gr } split /[,\s]+/, $value // '';
}

sub parse_env {
  my ( $env ) = @_;
  $env //= \%ENV;

  my $on = $env->{OCP_LAB} // '';
  return {
    enabled     => 0,
    skip_reason => 'OCP_LAB is not set to 1: the lab test runs only against a prepared lab (docs/test-lab.md), set OCP_LAB=1 and the OCP_LAB_* variables to run it',
    errors      => [],
  } unless $on =~ /\A(?:1|true|yes)\z/i;

  my @errors;
  for my $name ( @REQUIRED ) {
    push @errors, $name.' is not set' unless length( $env->{$name} // '' );
  }

  my @cp = _list( $env->{OCP_LAB_CP_HOSTS} );
  my @wk = _list( $env->{OCP_LAB_WORKER_HOSTS} );
  for my $h ( @cp, @wk ) {
    push @errors, 'host '.$h.' is not a host name or address (OCP_LAB_CP_HOSTS / OCP_LAB_WORKER_HOSTS)'
      unless $h =~ /\A[A-Za-z0-9][A-Za-z0-9._:-]*\z/;
  }
  my %seen;
  for my $h ( @cp, @wk ) {
    push @errors, 'host '.$h.' is listed twice (OCP_LAB_CP_HOSTS / OCP_LAB_WORKER_HOSTS): one machine cannot be two nodes'
      if $seen{$h}++ == 1;
  }

  my $api = $env->{OCP_LAB_API_NAME} // '';
  push @errors, 'OCP_LAB_API_NAME '.$api.' is not a host name'
    if length $api && $api !~ /\A[A-Za-z0-9][A-Za-z0-9.-]*\z/;

  my $key = $env->{OCP_LAB_SSH_KEY} // '';
  push @errors, 'OCP_LAB_SSH_KEY '.$key.' is not a readable file'
    if length $key && !-r $key;

  my %known = map { $_->{id} => 1 } @SCENARIOS;
  my @only = _list( $env->{OCP_LAB_ONLY} );
  for my $id ( @only ) {
    push @errors, 'OCP_LAB_ONLY names unknown scenario '.$id.' (known: '.join( ', ', map { $_->{id} } @SCENARIOS ).')'
      unless $known{$id};
  }

  my @dist = _list( $env->{OCP_LAB_DIST} );
  for my $d ( @dist ) {
    push @errors, 'OCP_LAB_DIST names unknown distribution '.$d.' (rke2 or k3s)'
      unless $d eq 'rke2' || $d eq 'k3s';
  }

  my $prefix = $env->{OCP_LAB_VM_PREFIX} // 'lab';
  push @errors, 'OCP_LAB_VM_PREFIX '.$prefix.' is not a VM name prefix'
    unless $prefix =~ /\A[A-Za-z0-9][A-Za-z0-9-]*\z/;

  my $timeout = $env->{OCP_LAB_TIMEOUT} // 1800;
  push @errors, 'OCP_LAB_TIMEOUT '.$timeout.' is not a number of seconds'
    unless $timeout =~ /\A[1-9][0-9]*\z/;

  return {
    enabled   => 1,
    errors    => \@errors,
    cp_hosts  => \@cp,
    wk_hosts  => \@wk,
    api_name  => $api,
    ssh_key   => $key,
    only      => \@only,
    dist      => \@dist,
    prefix    => $prefix,
    timeout   => $timeout,
    keep      => ( ( $env->{OCP_LAB_KEEP} // '' ) =~ /\A(?:1|true|yes)\z/i ? 1 : 0 ),
    reset_cmd => $env->{OCP_LAB_RESET_CMD} // '',
    stop_cmd  => $env->{OCP_LAB_STOP_CMD}  // '',
    start_cmd => $env->{OCP_LAB_START_CMD} // '',
  };
}

# Why a scenario does not run in this environment, or undef when it does.
# Order matters for the line a reader sees: a feature that is not built says so
# whatever else is missing; then the filters; then what the lab lacks.
sub decide {
  my ( $cfg, $scn ) = @_;

  return 'not built yet, tracked in '.$scn->{card}.': '.$scn->{title} if $scn->{card};

  return 'not in OCP_LAB_ONLY ('.join( ',', @{ $cfg->{only} } ).')'
    if @{ $cfg->{only} } && !grep { $_ eq $scn->{id} } @{ $cfg->{only} };
  return 'OCP_LAB_DIST ('.join( ',', @{ $cfg->{dist} } ).') leaves out '.$scn->{dist}
    if @{ $cfg->{dist} } && !grep { $_ eq $scn->{dist} } @{ $cfg->{dist} };

  return 'needs '.$scn->{cps}.' control plane machine(s), OCP_LAB_CP_HOSTS lists '.scalar @{ $cfg->{cp_hosts} }
    if @{ $cfg->{cp_hosts} } < $scn->{cps};
  return 'needs '.$scn->{workers}.' worker machine(s), OCP_LAB_WORKER_HOSTS lists '.scalar @{ $cfg->{wk_hosts} }
    if @{ $cfg->{wk_hosts} } < $scn->{workers};

  for my $hook ( @{ $scn->{hooks} // [] } ) {
    return 'needs OCP_LAB_'.uc( $hook ).'_CMD, which is not set' unless length $cfg->{ $hook.'_cmd' };
  }
  return;
}

# The machines a scenario uses, by position: the first N entries of
# OCP_LAB_CP_HOSTS are <prefix>-cp1 .. cpN, the first M of OCP_LAB_WORKER_HOSTS
# <prefix>-w1 .. wM -- the names docs/test-lab.md gives the VMs.
sub vm_names {
  my ( $cfg, $scn ) = @_;
  my @cp = map { $cfg->{prefix}.'-cp'.$_ } 1 .. $scn->{cps};
  my @wk = map { $cfg->{prefix}.'-w'.$_ } 1 .. $scn->{workers};
  return { cps => \@cp, workers => \@wk, all => [ @cp, @wk ] };
}

# What a hook runs as: `sh -c '<cmd> "$@"' ocp-lab-hook NAME...`. The command
# is whatever the environment put in the variable -- a script, an ssh to the
# Proxmox host -- and the VM names are appended as separate arguments.
sub hook_argv {
  my ( $cmd, @names ) = @_;
  croak 'hook_argv: no command' unless length( $cmd // '' );
  return ( 'sh', '-c', $cmd.' "$@"', 'ocp-lab-hook', @names );
}

#### ocp.yaml

# What `ocp init --provider=ssh --nopassword` (or secure) wrote, turned into the
# scenario's cluster: the machines as ssh control planes (a list, so several
# join), the workers as one ssh pool. The API name goes on the first control
# plane as tls_san, which the join hands the others -- or, with api_endpoint
# set, into api_endpoint (k137), which every control plane's tls-san and
# kubeconfig.yaml's server take. Returns a new hash; the input stays.
sub lab_spec {
  my ( $spec, %o ) = @_;
  croak 'lab_spec: control planes needed' unless ref $o{cps} eq 'ARRAY' && @{ $o{cps} };
  my %out = %{ $spec };
  $out{kubernetes} = { %{ $spec->{kubernetes} // {} }, ( $o{dist} ? ( dist => $o{dist} ) : () ) };

  my @cps = map { +{ provider => 'ssh', host => $_ } } @{ $o{cps} };
  if ( length( $o{api_name} // '' ) ) {
    $o{api_endpoint} ? ( $out{api_endpoint} = $o{api_name} ) : ( $cps[0]{tls_san} = [ $o{api_name} ] );
  }
  $out{control_planes} = \@cps;

  my @wk = @{ $o{workers} // [] };
  delete $out{workers};
  $out{workers} = [ { name => 'lab-workers', provider => 'ssh', nodes => \@wk } ] if @wk;
  return \%out;
}

# Secrets never reach a log: whatever a command printed is passed through here
# before a diag.
sub redact {
  my ( $text, @secrets ) = @_;
  $text //= '';
  for my $s ( grep { defined && length } @secrets ) {
    $text =~ s/\Q$s\E/[redacted]/g;
  }
  return $text;
}

# systemd units of a distribution: control plane first, worker second.
sub units {
  my ( $dist ) = @_;
  return $dist eq 'rke2' ? ( 'rke2-server', 'rke2-agent' )
       : $dist eq 'k3s'  ? ( 'k3s', 'k3s-agent' )
       : croak 'units: unknown distribution '.( $dist // 'undef' );
}

#### Reading what ocp printed

# `ocp node ls --json`: the node array. The error object (the API could not be
# asked) and anything that is not JSON die: neither means "no nodes".
sub node_rows {
  my ( $json ) = @_;
  my $rows = eval { JSON::MaybeXS->new->decode( $json // '' ) };
  croak 'node ls --json did not print JSON: '.( length( $json // '' ) ? $json : '(nothing)' )
    unless defined $rows;
  if ( ref $rows eq 'HASH' ) {
    croak 'node ls --json could not ask the API: '.$rows->{error} if defined $rows->{error};
    croak 'node ls --json printed an object, not the node array';
  }
  croak 'node ls --json printed neither an array nor an error object' unless ref $rows eq 'ARRAY';
  return $rows;
}

# How far the workers at $hosts are: { ready => [...], failed => [...],
# waiting => { host => phase|'absent' } }, from the node ls rows (by `host`).
sub pool_progress {
  my ( $rows, @hosts ) = @_;
  my %by = map { ( $_->{host} // '' ) => $_ } grep { ( $_->{role} // '' ) eq 'worker' } @$rows;
  my ( @ready, @failed, %waiting );
  for my $h ( @hosts ) {
    my $phase = $by{$h} ? ( $by{$h}{phase} // 'absent' ) : 'absent';
    if    ( $phase eq 'Ready'  ) { push @ready, $h }
    elsif ( $phase eq 'Failed' ) { push @failed, $h }
    else                         { $waiting{$h} = $phase }
  }
  return { ready => \@ready, failed => \@failed, waiting => \%waiting };
}

# `ocp status --json`: the control planes and the Ready nodes Kubernetes lists.
sub status_counts {
  my ( $status ) = @_;
  my @nodes = @{ $status->{nodes} // [] };
  my $is_cp = sub { ( $_[0]{roles} // '' ) =~ /control-plane|master/ };
  return {
    total      => scalar @nodes,
    ready      => scalar( grep { $_->{ready} } @nodes ),
    cp_total   => scalar( grep { $is_cp->($_) } @nodes ),
    cp_ready   => scalar( grep { $is_cp->($_) && $_->{ready} } @nodes ),
    not_ready  => [ map { $_->{name} } grep { !$_->{ready} } @nodes ],
    no_ip      => [ map { $_->{name} } grep { !length( $_->{internal_ip} // '' ) } @nodes ],
    drift_errs => [ map { $_->{message} // $_->{component} // '?' }
                    grep { ( $_->{kind} // '' ) eq 'error' } @{ $status->{drift} // [] } ],
  };
}

#### live -- everything below starts a process or opens a connection.
#### Never called from t/.

sub root { return Cwd::abs_path( File::Basename::dirname( __FILE__ ).'/../..' ) }

# Run argv, capture both channels. Dies nowhere: a timeout is a result.
#   dir      working directory   stdin   text fed to the child
#   timeout  seconds             env     { NAME => value } added to the child's
sub run_cmd {
  my ( $argv, %o ) = @_;
  my ( $in, $out, $err ) = ( $o{stdin} // '', '', '' );
  my $timed_out = 0;
  my $rc;

  local @ENV{ keys %{ $o{env} // {} } } = values %{ $o{env} // {} };
  my $h;
  my $ok = eval {
    $h = IPC::Run::start( $argv, \$in, \$out, \$err,
      ( defined $o{dir} ? ( init => sub { chdir $o{dir} or die "chdir $o{dir}: $!\n" } ) : () ),
      IPC::Run::timeout( $o{timeout} // 300 ),
    );
    $h->finish;
    1;
  };
  my $died = $@;
  if ( $ok ) {
    $rc = 0 + ( $h->result || 0 );   # IPC::Run reports an exit 0 as an empty string
  } else {
    $timed_out = $died =~ /timeout/i ? 1 : 0;
    eval { $h->kill_kill } if $h;
    $err .= "\n[run_cmd] ".$died unless $timed_out;
    $rc = -1;
  }
  return { rc => $rc, out => $out, err => $err, timed_out => $timed_out };
}

# ocp as the working tree runs it -- the image supplies the dependencies, this
# checkout supplies lib/, bin/ and share/, exactly as xt/smoke.sh does.
sub ocp_run {
  my ( $dir, $args, %o ) = @_;
  my $root = root();
  return run_cmd(
    [ $^X, '-I'.$root.'/lib', $root.'/bin/ocp', @$args ],
    dir => $dir,
    env => { OCP_SHARE_DIR => $root.'/share' },
    %o,
  );
}

sub hook_run {
  my ( $cmd, @names ) = @_;
  return run_cmd( [ hook_argv( $cmd, @names ) ], timeout => 1800 );
}

# The lab key as ssh will take it: a 0600 copy in a directory of its own (the
# mounted file keeps its owner's mode, and ssh refuses a key it considers open).
sub key_copy {
  my ( $cfg, $dir ) = @_;
  my $copy = path( $dir )->child( 'lab_key' );
  $copy->spew_raw( path( $cfg->{ssh_key} )->slurp_raw );
  chmod 0600, $copy;
  return "$copy";
}

sub ssh_run {
  my ( $keyfile, $host, $command, %o ) = @_;
  return run_cmd(
    [ 'ssh', '-i', $keyfile, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
      '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
      '-o', 'LogLevel=ERROR', 'root@'.$host, $command ],
    timeout => 120, %o,
  );
}

# Poll a coderef (true = done) every $interval seconds for $timeout seconds.
sub wait_until {
  my ( $timeout, $interval, $code ) = @_;
  my $deadline = time + $timeout;
  while ( 1 ) {
    my $r = $code->();
    return $r if $r;
    return if time >= $deadline;
    Time::HiRes::sleep( $interval );
  }
}

# Every machine answers ssh as root with the lab key (the reset hook promised it).
sub wait_ssh {
  my ( $keyfile, $timeout, @hosts ) = @_;
  my @down;
  for my $h ( @hosts ) {
    my $up = wait_until( $timeout, 5, sub { ssh_run( $keyfile, $h, 'true' )->{rc} == 0 } );
    push @down, $h unless $up;
  }
  return @down;
}

# The names the API server certificate of $host:6443 carries (subjectAltName),
# read off the handshake -- what tls_san is for. IO::Socket::SSL ships with
# the image (IO::Async::SSL, LWP::Protocol::https).
sub api_cert_names {
  my ( $host ) = @_;
  require IO::Socket::SSL;
  my $sock = IO::Socket::SSL->new(
    PeerHost => $host, PeerPort => 6443, SSL_verify_mode => 0, Timeout => 15,
  ) or croak 'no TLS to '.$host.':6443: '.( IO::Socket::SSL::errstr() || $! );
  my @alt = $sock->peer_certificate( 'subjectAltNames' );
  $sock->close( SSL_ctx_free => 1 );
  my @names;
  while ( my ( $type, $value ) = splice @alt, 0, 2 ) {
    # GEN_DNS 2, GEN_IPADD 7 (packed): the DNS names are what an API name is
    push @names, $value if $type == 2;
    push @names, join( '.', unpack( 'C4', $value ) ) if $type == 7 && length( $value ) == 4;
  }
  return @names;
}

1;
