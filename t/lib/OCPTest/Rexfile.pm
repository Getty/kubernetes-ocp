package OCPTest::Rexfile;
# ABSTRACT: Load share/Rexfile against recording stubs, for the t/ suite

use strict;
use warnings;
use Carp qw( croak );
use Digest::SHA ();
use Path::Tiny qw( path );

# share/Rexfile is a Rex script, not a module: it only runs under `rex`, over
# a real connection. Since k155 its tasks are thin wrappers around Rex::Rancher
# and Rex::GPU, so what OCP owns is the parameters it hands those libraries,
# the order of the steps, and the few pieces it still does itself. This loads
# the real Rexfile -- the real `task`/`desc` machinery of Rex, so task names
# and bodies are exactly what `rex -f` would see -- into a sandbox package in
# which every Rex command that would touch a host, and every library entry
# point, is replaced by a recorder. Nothing leaves the process.
#
#   OCPTest::Rexfile->load;
#   OCPTest::Rexfile->reset;
#   local $OCPTest::Rexfile::RUN = sub { my ($cmd) = @_; return ($out, $exit) };
#   local $OCPTest::Rexfile::LIB_CODE{'Rex::Rancher::K8s::wait_for_api'} = sub { 0 };
#   my $out = OCPTest::Rexfile->run_task('install_k3s_server', { token => 't' });
#   my ($call) = OCPTest::Rexfile->calls('Rex::Rancher::Server::install_server');
#   my $fetch = OCPTest::Rexfile->lib_opts('Rex::Rancher::Server::fetch_kubeconfig');
#   my %opts = @{ $call->{args} };
#   my $code = OCPTest::Rexfile->helper('_cilium_opts');
#   my @detect = OCPTest::Rexfile->task_calls('detect_gpu');   # called as a function

our $SANDBOX = 'OCPTest::Rexfile::Sandbox';

# Every recorded call, in order: { name => 'run' | 'file' | 'Rex::...::fn', args => [...] }
our @CALLS;

# run: ($cmd, %opt) -> ($output, $exit). Default: every command gives empty
# output, exit 0. The node's admin kubeconfig is no longer read here: the
# Rexfile has Rex::Rancher::Server::fetch_kubeconfig fetch it (recorded below).
our $RUN = sub { return ('', 0) };

# Library calls that die: 'Rex::Rancher::Agent::install_agent' => "message\n"
our %LIB_DIE;

# Library calls answered by code instead of returning 1 (or %LIB_DEFAULT):
# 'Rex::Rancher::K8s::wait_for_api' => sub { my (%opts) = @_; return 0 }
our %LIB_CODE;

# Host facts the stubs answer from.
our %IS_FILE;
our %CAT;
our %CAN_RUN;
our $OS     = 'Debian';
our $SERVER = '203.0.113.7';

# What the host's running server says its cluster-cidr is (Rex::Rancher::
# Distribution::established_cluster_cidr); undef = no server set up here yet.
our $ESTABLISHED_CIDR;

# What Rex::Rancher::Server::server_datastore answers for the host (k490):
# 'etcd', 'sqlite', or undef for no server set up here. A code ref is called
# with the options instead, for an answer that changes between two reads.
# Every ask lands in @DATASTORE_ASKED (its options, as a hashref), not in
# @CALLS, like the cluster-cidr read above.
our $DATASTORE;
our @DATASTORE_ASKED;

# Tasks do_task -- or a call of the task as a function -- runs for real
# instead of only recording (by name).
our %FOLLOW;

our @LIBRARY = qw(
  Rex::Rancher::Node::prepare_node
  Rex::Rancher::Server::preflight_server
  Rex::Rancher::Server::install_server
  Rex::Rancher::Server::fetch_kubeconfig
  Rex::Rancher::Agent::preflight_agent
  Rex::Rancher::Agent::install_agent
  Rex::Rancher::Cilium::install_cilium
  Rex::Rancher::Cilium::upgrade_cilium
  Rex::Rancher::Cilium::ensure_gateway_api_crds
  Rex::Rancher::K8s::wait_for_api
  Rex::Rancher::Distribution::remove_bare_containerd_template
  Rex::Rancher::Distribution::heal_bare_containerd_template
  Rex::Rancher::Uninstall::check_cilium_residue
  Rex::Rancher::Etcd::save_etcd_snapshot
  Rex::Rancher::Etcd::fetch_etcd_snapshot
  Rex::Rancher::Etcd::delete_etcd_snapshot
  Rex::GPU::Detect::Sysfs::detect
  Rex::GPU::NVIDIA::install_driver
  Rex::GPU::NVIDIA::install_container_toolkit
  Rex::GPU::NVIDIA::generate_cdi_specs
  Rex::GPU::NVIDIA::verify_nvidia
  Rex::GPU::AMD::install_driver
  Rex::GPU::AMD::verify_amd
);

# What the fetch recorder delivers, and in pieces of how many bytes.
our $SNAPSHOT       = 'etcd snapshot bytes, every Secret in plaintext';
our $SNAPSHOT_CHUNK = 7;

# What a recorder returns without %LIB_CODE: 1, except where the Rexfile uses
# the answer. A host without a GPU, by default.
our %LIB_DEFAULT = (
  'Rex::GPU::Detect::Sysfs::detect' => sub { +{ nvidia => [], amd => [], nvswitch => [] } },
  # A node without the bare template: nothing removed, nothing restarted.
  'Rex::Rancher::Distribution::heal_bare_containerd_template' => sub { +{ removed => 0, restarted => 0 } },
  # Rex::GPU::AMD (rex-gpu k1): a driver already there, verified, no GPU
  # reported. Whether install_amd gets that far is Rex::GPU->can('amd_class'),
  # which a test switches with `local *Rex::GPU::amd_class`.
  'Rex::GPU::AMD::install_driver' => sub { 'present' },
  'Rex::GPU::AMD::verify_amd'     => sub { +{ ok => 1, gpus => [] } },
  # etcd snapshots (k483): a save writes NAME-NODE-UNIXTS into the default
  # snapshot directory; a fetch hands $SNAPSHOT to `to` in pieces of
  # $SNAPSHOT_CHUNK bytes (or chunk_size) and returns what the library does.
  'Rex::Rancher::Etcd::save_etcd_snapshot' => sub {
    my ( %o ) = @_;
    return '/var/lib/rancher/'.( $o{distribution} // 'rke2' ).'/server/db/snapshots/'
      . $o{name}.'-police1-1765756800';
  },
  'Rex::Rancher::Etcd::fetch_etcd_snapshot' => sub {
    my ( %o ) = @_;
    my $chunk = $o{chunk_size} || $SNAPSHOT_CHUNK;
    for ( my $at = 0; $at < length $SNAPSHOT; $at += $chunk ) {
      $o{to}->( substr $SNAPSHOT, $at, $chunk );
    }
    return { path => $o{path}, size => length $SNAPSHOT, sha256 => Digest::SHA::sha256_hex($SNAPSHOT) };
  },
);

my $loaded;

sub rexfile { path(__FILE__)->parent->parent->parent->parent->child('share', 'Rexfile') }

sub load {
  my ( $class ) = @_;
  return 1 if $loaded;

  # The two libraries OCP's own lib/ loads as well -- OCP::Rex patches the
  # kubeconfig with Rex::Rancher::Server, OCP::Role::Provider::ExistingHost
  # uninstalls with Rex::Rancher::Uninstall -- are the real modules, so a
  # class loaded after this still finds their pure functions; so is
  # Rex::Rancher::Distribution, whose objects the containerd template tasks
  # ask (its is_bare_template_output is pure). Only the entry points in
  # @LIBRARY are recorded over -- remove_bare_containerd_template among them,
  # a method: its first argument is the Distribution object. So is
  # check_cilium_residue, a class method (first argument the class), which
  # the install tasks call themselves since k406: the real one runs its probe,
  # and with clean => 1 its cleanup, through Rex::Commands::Run::run -- on
  # this machine, which the sandbox's own run stub does not cover.
  # OCPTest::CiliumRefusal keeps the real one for its text.
  require Rex::Rancher::Server;
  require Rex::Rancher::Uninstall;
  require Rex::Rancher::Distribution;

  # The libraries: recorders standing in for the real modules, so the suite
  # asserts what OCP hands them without needing a host. %INC first, so the
  # Rexfile's `use Rex::Rancher::Agent ();` finds them loaded.
  for my $fq (@LIBRARY) {
    my ( $pkg, $fn ) = $fq =~ /^(.+)::([^:]+)$/;
    ( my $file = $pkg ) =~ s{::}{/}g;
    $INC{$file.'.pm'} ||= __FILE__;
    no strict 'refs';
    no warnings 'redefine';
    *{$fq} = sub {
      push @CALLS, { name => $fq, args => [@_] };
      die $LIB_DIE{$fq} if defined $LIB_DIE{$fq};
      return $LIB_CODE{$fq}->(@_) if $LIB_CODE{$fq};
      return $LIB_DEFAULT{$fq}->(@_) if $LIB_DEFAULT{$fq};
      return 1;
    };
  }

  # Not recorded (they are reads): answered from $ESTABLISHED_CIDR and
  # $DATASTORE, so the real library does not reach for a host through the
  # stubbed run().
  {
    no strict 'refs';
    no warnings 'redefine';
    *Rex::Rancher::Distribution::established_cluster_cidr = sub { $ESTABLISHED_CIDR };
    *Rex::Rancher::Server::server_datastore = sub {
      push @DATASTORE_ASKED, { @_ };
      return ref $DATASTORE eq 'CODE' ? $DATASTORE->(@_) : $DATASTORE;
    };
  }

  # Raw bytes, as rex reads it: the Rexfile has no `use utf8`.
  my $src = $class->rexfile->slurp_raw;
  my $ok = eval "package $SANDBOX;\n#line 1 share/Rexfile\n$src\n;1";
  croak 'share/Rexfile does not load: '.$@ unless $ok;

  my %stub = (
    run => sub {
      my ( $cmd, @opt ) = @_;
      my %o = @opt % 2 ? () : @opt;
      push @CALLS, { name => 'run', args => [ $cmd, \%o ] };
      my ( $out, $exit ) = $RUN->( $cmd, %o );
      $? = $exit // 0;
      return $out // '';
    },
    file => sub {
      my ( $path, %o ) = @_;
      push @CALLS, { name => 'file', args => [ $path, \%o ] };
      return 1;
    },
    is_file => sub { push @CALLS, { name => 'is_file', args => [@_] }; $IS_FILE{ $_[0] } ? 1 : 0 },
    cat     => sub {
      push @CALLS, { name => 'cat', args => [@_] };
      die "cat: $_[0]: no such file\n" unless defined $CAT{ $_[0] };
      return $CAT{ $_[0] };
    },
    can_run => sub { $CAN_RUN{ $_[0] } ? '/usr/bin/'.$_[0] : undef },
    pkg     => sub { push @CALLS, { name => 'pkg', args => [@_] }; 1 },
    update_package_db     => sub { push @CALLS, { name => 'update_package_db', args => [] }; 1 },
    host_entry            => sub { push @CALLS, { name => 'host_entry', args => [@_] }; 1 },
    delete_lines_matching => sub { push @CALLS, { name => 'delete_lines_matching', args => [@_] }; 1 },
    append_if_no_such_line => sub { push @CALLS, { name => 'append_if_no_such_line', args => [@_] }; 1 },
    unlink  => sub { push @CALLS, { name => 'unlink', args => [@_] }; 1 },
    operating_system         => sub { $OS },
    operating_system_version => sub { '13' },
    connection => sub { bless {}, 'OCPTest::Rexfile::Connection' },
    do_task    => sub {
      my ( $task, $params ) = @_;
      push @CALLS, { name => 'do_task', args => [ $task, $params ] };
      return $class->task($task)->($params) if $FOLLOW{$task};
      return 1;
    },
  );
  for my $name (keys %stub) {
    no strict 'refs';
    no warnings qw( redefine prototype );
    *{$SANDBOX.'::'.$name} = $stub{$name};
  }

  # A task called as a function (`detect_gpu({...})`): Rex runs it in this
  # process, on the current connection, and hands back its value -- which
  # needs a connection the sandbox does not have. Recorded like do_task, as
  # { name => 'task_call', args => [ $task, $params ] }, and run for real only
  # when %FOLLOW names it; otherwise it returns nothing.
  ( my $prefix = $SANDBOX ) =~ s/::/:/g;
  for my $task ( map { s/^\Q$prefix\E://r } grep { /^\Q$prefix\E:/ } Rex::TaskList->create->get_tasks ) {
    next unless $SANDBOX->can($task);
    no strict 'refs';
    no warnings 'redefine';
    *{$SANDBOX.'::'.$task} = sub {
      my ( $params ) = @_;
      push @CALLS, { name => 'task_call', args => [ $task, $params ] };
      return $class->task($task)->($params) if $FOLLOW{$task};
      return;
    };
  }

  return $loaded = 1;
}

sub reset {
  @CALLS = ();
  %LIB_DIE = ();
  %LIB_CODE = ();
  %IS_FILE = ();
  %CAT = ();
  %CAN_RUN = ();
  %FOLLOW = ();
  @DATASTORE_ASKED = ();
  return;
}

# All task names the Rexfile declares, without the sandbox prefix.
sub task_names {
  my ( $class ) = @_;
  $class->load;
  ( my $prefix = $SANDBOX ) =~ s/::/:/g;
  return sort map { s/^\Q$prefix\E://r } grep { /^\Q$prefix\E:/ } Rex::TaskList->create->get_tasks;
}

# A task's code, called as Rex would: with the parameter hashref.
sub task {
  my ( $class, $name ) = @_;
  $class->load;
  ( my $prefix = $SANDBOX ) =~ s/::/:/g;
  my $task = Rex::TaskList->create->get_task($prefix.':'.$name)
    or croak "share/Rexfile has no task $name";
  return $task->code;
}

# Runs a task with STDOUT captured; returns what it printed. Dies as the task dies.
sub run_task {
  my ( $class, $name, $params ) = @_;
  my $code = $class->task($name);
  my $out = '';
  {
    local *STDOUT;
    open STDOUT, '>', \$out or croak "cannot capture STDOUT: $!";
    $code->( $params // {} );
  }
  return $out;
}

sub helper {
  my ( $class, $name ) = @_;
  $class->load;
  my $code = $SANDBOX->can($name) or croak "share/Rexfile has no sub $name";
  return $code;
}

# Recorded calls by name, in order.
sub calls {
  my ( $class, $name ) = @_;
  return grep { $_->{name} eq $name } @CALLS;
}

# The calls of a task as a function (see load), by task name, in order.
sub task_calls {
  my ( $class, $task ) = @_;
  return grep { $_->{args}[0] eq $task } $class->calls('task_call');
}

# The options of the one call to a library function, as a hash; undef if none.
sub lib_opts {
  my ( $class, $fq ) = @_;
  my @c = $class->calls($fq);
  croak "$fq was called ".scalar(@c).' times' if @c > 1;
  return @c ? { @{ $c[0]{args} } } : undef;
}

# Every `run` command, in order.
sub commands { map { $_->{args}[0] } $_[0]->calls('run') }

# Index of the first call matching $pred in @CALLS, or -1.
sub index_of {
  my ( $class, $pred ) = @_;
  for my $i (0 .. $#CALLS) {
    local $_ = $CALLS[$i];
    return $i if $pred->($_);
  }
  return -1;
}

package OCPTest::Rexfile::Connection;
sub server { $OCPTest::Rexfile::SERVER }

1;
