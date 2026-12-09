package OCP::Robocop::Controller;
# ABSTRACT: Kubernetes controller for OCP nodes

use Moo;
use Carp qw(croak);
use File::Temp ();
use Future;
use IO::Async::Loop;
use IO::Async::Timer::Periodic;
use IO::Handle ();
use Path::Tiny ();
use IO::K8s;
use Net::Async::Kubernetes;
use Scalar::Util qw(weaken);
use Time::Piece ();
use Try::Tiny;

use OCP ();
use OCP::ClusterObject;
use OCP::Config ();
use OCP::ErrorLine ();
use OCP::K8s;
use OCP::Kubernetes;
use OCP::Node;
use OCP::Provider;
use OCP::Robocop::KeyInjection;
use OCP::Robocop::Manifest;
use OCP::TempKeyPair;

#
# Configuration
#

has namespace => (
    is      => 'ro',
    default => 'ocp-system',
);

has kubeconfig => (
    is  => 'ro',
    doc => 'Kubeconfig content or file path (for out-of-cluster testing)',
);

# The robo key. From the environment in the secret levels; in `inject` (k2)
# it starts empty and is set at runtime by accept_key, which is why this is
# the one attribute with a writer -- a private one.
has ssh_key => (
    is  => 'rwp',
    doc => 'SSH private key content (robo-key), held in memory only',
);

# robocop.security_level as the Deployment hands it over (ROBOCOP_SECURITY_LEVEL).
# Only `inject` changes anything here: no key at start, a key-injection
# listener, and OCPNodes held until the key arrives.
has security_level => (
    is      => 'ro',
    default => 'secret',
);

# The robo key's public half, for checking an injected key (inject only).
has expected_public_key => (
    is => 'ro',
);

# What the Deployment's readinessProbe checks in inject mode: present exactly
# while a key is held. It carries no key material. On the Memory-backed /tmp
# emptyDir it survives a container restart, so a restart removes it first.
has ready_file => (
    is      => 'ro',
    default => OCP::Robocop::Manifest::READY_FILE,
);

has key_injection => (
    is      => 'lazy',
    builder => '_build_key_injection',
);

has server_url => (
    is       => 'ro',
    required => 1,
    doc      => 'RKE2 server URL, e.g. https://192.168.122.1:9345',
);

has join_token => (
    is       => 'ro',
    required => 1,
    doc      => 'RKE2 node join token',
);

# The cluster's distribution and pod CIDR (k186, k184). No default: a guessed
# rke2 joined RKE2 agents to a k3s cluster, a guessed pod CIDR makes a
# control-plane join fail RKE2's critical-config check. The Deployment carries
# both from ocp.yaml (OCP::Robocop::Manifest->for_config); BUILD checks them.
has distribution => (
    is       => 'ro',
    required => 1,
);

has pod_cidr => (
    is       => 'ro',
    required => 1,
);

has watch_timeout => (
    is      => 'ro',
    default => 300,   # seconds: server-side watch cycle, then reconnect
);

has verbose => (
    is      => 'ro',
    default => 0,
);

# The watch client's API check (k170): how long one may take, and how many
# failed checks in a row end the process. Net::Async::Kubernetes::Watcher
# reports every failed watch attempt to on_error, which run() logs, and retries
# it with a backoff from 1s up to 30s, forever: robocop sets no max_retries. So
# a broken watch transport shows in the log, but only these checks end the
# process over it.
has api_check_timeout => (
    is      => 'ro',
    default => 30,
);

has max_api_check_failures => (
    is      => 'ro',
    default => 3,
);

# How many OCPNodes may be reconciled at the same time (k159). Each one is a
# forked process that may run a Rex install for minutes, inside the pod's
# memory limit, so the default stays small.
has max_reconciles => (
    is      => 'ro',
    default => 2,
);

# Seconds between two resync passes (k159): every OCPNode still on its way to
# Ready that is not being reconciled right now is enqueued again, because
# nothing else would look at it before the next write to its CR.
has resync_interval => (
    is      => 'ro',
    default => 60,
);

# Who this robocop is in the OCPNode leases and in status.reconciler (k232):
# robocop@<pod name>. Every pod has to be someone of its own -- with one shared
# 'robocop' a successor takes its predecessor's lease for its own and carries on
# the install the predecessor was cut off in, and under RollingUpdate or
# replicas > 1 the lease would keep robocops from each other not at all. The
# Deployment hands the pod name in (POD_NAME, Downward API); the hostname is
# the pod name too, should the variable be missing.
has reconciler_id => ( is => 'lazy' );

sub _build_reconciler_id {
    my $pod = $ENV{POD_NAME};
    unless (defined $pod && length $pod) {
        require Sys::Hostname;
        $pod = Sys::Hostname::hostname();
    }
    return "robocop\@$pod";
}

# Scheduler state (k159). _inflight: node key => Future of the running child.
# _pending: node key => the latest CR copy of a node waiting for its turn --
# queued, or due for one rerun once its running reconcile ends. _queue: the
# keys waiting for a free slot, oldest first.
has _inflight => ( is => 'ro', default => sub { {} } );
has _pending  => ( is => 'ro', default => sub { {} } );
has _queue    => ( is => 'ro', default => sub { [] } );

sub BUILD {
    my ($self) = @_;
    croak "robocop controller: ssh_key is required unless security_level is 'inject'"
        unless $self->is_inject || (defined $self->ssh_key && length $self->ssh_key);

    # What robocop can install: what ocp.yaml's kubernetes.dist takes (k355).
    my $dist = $self->distribution // '';
    croak "robocop controller: unknown distribution '" . $dist
        . "' (OCP_DISTRIBUTION) -- robocop installs " . join(' or ', sort @OCP::Config::DISTRIBUTIONS)
        unless grep { $_ eq $dist } @OCP::Config::DISTRIBUTIONS;

    my $cidr = $self->pod_cidr // '';
    croak "robocop controller: '" . $cidr . "' (OCP_POD_CIDR) is no IPv4 CIDR "
        . "like 10.42.0.0/16"
        unless $cidr =~ m{\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2}\z};
}

sub is_inject { ($_[0]->security_level // '') eq 'inject' }

#
# Construction from the environment (how bin/robocop builds the controller)
#
# The required values have no default and no other source inside the pod,
# so a missing one is fatal here -- croaked, which reaches STDERR -- rather than
# surfacing as an obscure failure deep in the first reconcile. namespace mirrors
# the deployment's NAMESPACE fieldRef. distribution and pod_cidr are required
# too (k186, k184): the silent rke2 default this used to have joined RKE2
# agents to a k3s cluster. Secret wiring in the Deployment is a separate lane
# (k33 / k101).
#
sub from_env {
    my ($class, %overrides) = @_;

    # inject (k2): the private key must NOT come from the environment -- it is
    # handed over at runtime -- and the public half it is checked against must.
    my $inject = ($ENV{ROBOCOP_SECURITY_LEVEL} // '') eq 'inject';

    croak "robocop controller: ROBO_SSH_KEY is set, but ROBOCOP_SECURITY_LEVEL "
        . "is inject -- in inject mode the key is never put in the environment"
        if $inject && defined $ENV{ROBO_SSH_KEY} && length $ENV{ROBO_SSH_KEY};

    my %env_of = (
        server_url => 'RKE2_SERVER_URL',
        join_token => 'RKE2_TOKEN',
        ($inject ? (expected_public_key => 'ROBO_SSH_PUBLIC_KEY')
                 : (ssh_key             => 'ROBO_SSH_KEY')),
    );

    my %args;
    for my $attr (keys %env_of) {
        my $val = $ENV{ $env_of{$attr} };
        $args{$attr} = $val if defined $val && length $val;
    }

    my @missing = sort map { $env_of{$_} }
        grep { !defined $args{$_} || !length $args{$_} }
        keys %env_of;
    croak "robocop controller: missing required environment variable(s): "
        . join(', ', @missing)
        if @missing;

    # The cluster settings come from the Deployment itself, not the Secret
    # (k186, k184). Missing means a Deployment no `ocp apply` / `ocp
    # deploy-robocop` of this version wrote -- typically an image updated
    # under an older Deployment -- and the fix is to roll it out again.
    my %cluster_env = (
        distribution => 'OCP_DISTRIBUTION',
        pod_cidr     => 'OCP_POD_CIDR',
    );
    my @unset;
    for my $attr (sort keys %cluster_env) {
        my $val = $ENV{ $cluster_env{$attr} };
        if (defined $val && length $val) { $args{$attr} = $val }
        else                             { push @unset, $cluster_env{$attr} }
    }
    croak "robocop controller: missing required environment variable(s): "
        . join(', ', @unset) . " -- robocop does not guess the cluster's "
        . "distribution or pod CIDR. The Deployment was not written by this "
        . "version of OCP: run 'ocp apply' or 'ocp deploy-robocop'"
        if @unset;

    $args{security_level} = 'inject' if $inject;
    $args{namespace} = $ENV{NAMESPACE}
        if defined $ENV{NAMESPACE} && length $ENV{NAMESPACE};

    my %count_of = (
        resync_interval => 'ROBOCOP_RESYNC_INTERVAL',
        max_reconciles  => 'ROBOCOP_MAX_RECONCILES',
    );
    for my $attr (sort keys %count_of) {
        my $val = $ENV{ $count_of{$attr} };
        next unless defined $val && length $val;
        croak "robocop controller: " . $count_of{$attr}
            . " must be a positive whole number, got '" . $val . "'"
            unless $val =~ /\A[0-9]+\z/ && $val > 0;
        $args{$attr} = $val;
    }

    return $class->new(%args, %overrides);
}

#
# Lazy-built Kubernetes client
#

has kube => (
    is      => 'lazy',
    builder => '_build_kube',
);

# The watch stream runs on Net::Async::Kubernetes; the reconcile side keeps the
# synchronous `kube` above that OCP::Node, list_ocp_nodes and _mark_failed use.
# Two clients, one decision about where to authenticate (_kube_source).
has loop => (
    is      => 'lazy',
    builder => sub { IO::Async::Loop->new },
);

has async_kube => (
    is      => 'lazy',
    builder => '_build_async_kube',
);

# Both branches of this builder used to die.
#
#     Kubernetes::REST->new(kubeconfig => $yaml)  # and ->new() bare
#
# Kubernetes::REST 1.106 has no `kubeconfig` argument and no in-cluster
# automatism at all: `server` and `credentials` are required, so either call
# dies with "Missing required arguments: credentials, server" before a single
# request is built. The comment claiming the client picks up in-cluster config
# by itself described a feature it never had. `kube` is the first thing run()
# touches (list_ocp_nodes), so the controller could not survive its own first
# iteration.
#
# Client construction belongs to OCP::Kubernetes, which is how the CLI already
# reaches a cluster: Kubernetes::REST::Kubeconfig->new(...)->api. Its api
# comes with OCPNode and OCPNodeProvider registered (OCP::K8s->register, k283),
# so the controller adds nothing to it (k295).
sub _build_kube {
    my ($self) = @_;

    return OCP::Kubernetes->new($self->_kube_source)->api;
}

# Where the credentials come from, as a plain decision with no I/O of its own.
#
# `kubeconfig` is the out-of-cluster testing hatch and takes either a file path
# or the kubeconfig itself; unset means "we are the pod, use the service
# account". The file test is guarded by the newline check because -f on a whole
# kubeconfig document warns ("Unsuccessful stat on filename containing
# newline") before answering false.
sub _kube_source {
    my ($self) = @_;

    my $kc = $self->kubeconfig;
    return (in_cluster => 1) unless defined $kc && $kc =~ /\S/;
    return (kubeconfig_path => $kc) if $kc !~ /\n/ && -f $kc;
    return (kubeconfig => $kc);
}

# The async client for the watch stream, built from the same credential
# decision as the sync client so both authenticate identically.
sub _build_async_kube {
    my ($self) = @_;

    my %source = $self->_kube_source;
    my %args = (resource_map => $self->_async_resource_map);

    if (my $path = $source{kubeconfig_path}) {
        $args{kubeconfig} = $path;
    } elsif (defined(my $content = $source{kubeconfig})) {
        # Net::Async::Kubernetes takes a kubeconfig path, not a document, so a
        # kubeconfig handed in as content (the out-of-cluster testing hatch) is
        # materialized to a temp file kept alive on $self.
        my $fh = File::Temp->new(SUFFIX => '.yaml', UNLINK => 1);
        print {$fh} $content;
        close $fh;
        $self->{_async_kubeconfig_tmp} = $fh;
        $args{kubeconfig} = $fh->filename;
    }
    # in_cluster: no kubeconfig/server args -- Net::Async::Kubernetes
    # auto-detects the pod's service account token.

    return Net::Async::Kubernetes->new(%args);
}

# OCPNode and OCPNodeProvider are CRDs, so the async client needs them in its
# resource map the way OCP::K8s->register adds them to the sync client.
sub _async_resource_map {
    return {
        %{ IO::K8s->default_resource_map },
        OCPNode         => '+OCP::K8s::OCPNode',
        OCPNodeProvider => '+OCP::K8s::OCPNodeProvider',
    };
}

#
# Main loop: watch OCPNode and reconcile on every event
#
# This replaces the former while(1)+sleep poll (k1, the k33 follow-up). A
# fresh watch with no resourceVersion replays a synthetic ADDED for every
# existing OCPNode before it streams changes, so nodes already in the cluster
# are reconciled at startup exactly as the initial poll pass used to do.
#
# The loop itself never reconciles (k159). A watch event, the resync timer and
# an injected key only enqueue the node; the reconcile -- lease check and the
# whole OCP::Node state machine, synchronous as ever -- runs in a forked child
# (see "Scheduler" below). So a Rex install that takes minutes no longer holds
# up other watch events or the inject listener.
#
sub run {
    my ($self) = @_;

    # In the pod STDOUT is a pipe, so it is block-buffered: the startup lines
    # sat in the buffer of a process that never wrote enough to flush it, and
    # the pod log stayed empty (k170).
    STDOUT->autoflush(1);
    STDERR->autoflush(1);

    $self->log("robocop " . ($OCP::VERSION // 'unknown') . " starting: "
        . "security_level=" . ($self->security_level // 'secret')
        . " namespace=" . $self->namespace
        . " distribution=" . $self->distribution
        . " pod_cidr=" . $self->pod_cidr);
    $self->log("Server URL:   " . $self->server_url);
    $self->log("Watching OCPNode via Net::Async::Kubernetes");
    $self->log("Reconciling at most " . $self->max_reconciles . " node(s) at once, "
        . "resync every " . $self->resync_interval . "s");

    my $loop = $self->loop;
    my $kube = $self->async_kube;
    $loop->add($kube);

    # The watch client has to reach the API before anything else starts. The
    # watcher alone would log a failing request and retry it forever, and
    # robocop would run on without reconciling anything. Before
    # Net::Async::Kubernetes 0.009 it did not even report the failure: a
    # missing IO::Async::SSL left robocop silent in every cluster (k170).
    my $check = $self->_check_api;
    $loop->await($check);
    my $err = $check->failure;
    $self->_fatal("the Kubernetes API is not reachable over the watch client: "
        . $err) if defined $err;

    # Built once here so every forked reconcile inherits the client instead of
    # rebuilding it. It keeps no connection open (LWP without keep-alive), so
    # parent and children never share a socket.
    $self->kube;

    $self->_start_key_injection if $self->is_inject;
    $self->_start_resync;
    $self->_start_api_checks;

    weaken(my $wself = $self);

    $self->{_watcher} = $kube->watcher('OCPNode',
        namespace   => $self->namespace,
        timeout     => $self->watch_timeout,
        on_added    => sub { $wself && $wself->_handle_watch_object($_[0]) },
        on_modified => sub { $wself && $wself->_handle_watch_object($_[0]) },
        # Both kinds of report the watcher makes: a failed watch attempt (a
        # Status with reason WatchFailed, its message naming the next delay)
        # and an ERROR event on the stream (the API server's raw Status).
        on_error    => sub {
            my ($status) = @_;
            return unless $wself;
            my $msg = ref $status eq 'HASH' ? ($status->{message} // 'unknown')
                    : (defined $status ? $status : 'unknown');
            $wself->log_error("watch ERROR: " . $msg);
        },
    );

    $self->_watch_signals;

    $loop->run;

    if ($self->{_stopping}) {
        $self->log("stopped");
        return;
    }

    # Nothing else stops the loop except a fatal API check (_check_api_tick).
    $self->_fatal($self->{_fatal} // 'the event loop stopped unexpectedly');
}

# One list call over the watch client -- the same client, TLS stack and
# credentials the watch uses -- bounded by api_check_timeout. The Future fails
# with the reason, and is done otherwise; a client that dies instead of
# returning a failed Future (no server configured) counts as a failure too.
sub _check_api {
    my ($self) = @_;
    my $loop = $self->loop;
    return Future->wait_any(
        Future->call(sub {
            $self->async_kube->list('OCPNode', namespace => $self->namespace);
        }),
        $loop->delay_future(after => $self->api_check_timeout)
            ->then_fail('no answer within ' . $self->api_check_timeout . 's'),
    );
}

# While running, the API check repeats every resync_interval. Each failure is
# logged; max_api_check_failures in a row stop the loop, and run() dies -- a
# pod that exits is restarted and shows up as CrashLoopBackOff, a pod that
# silently retries shows up as nothing.
sub _start_api_checks {
    my ($self) = @_;
    weaken(my $wself = $self);
    my $timer = IO::Async::Timer::Periodic->new(
        interval => $self->resync_interval,
        on_tick  => sub { $wself->_check_api_tick if $wself },
    );
    $self->loop->add($timer);
    $timer->start;
    $self->{_api_check_timer} = $timer;
    return;
}

sub _check_api_tick {
    my ($self) = @_;
    return if $self->{_api_check};   # the previous check is still running
    weaken(my $wself = $self);
    # Held before on_ready is attached: an answer that is already there runs
    # the callback at once, and its delete must find the check to clear.
    my $check = $self->{_api_check} = $self->_check_api;
    $check->on_ready(sub {
        my ($f) = @_;
        return unless $wself;
        delete $wself->{_api_check};
        my $err = $f->failure;
        unless (defined $err) {
            $wself->{_api_check_failures} = 0;
            return;
        }
        my $n = ++$wself->{_api_check_failures};
        chomp $err;
        $wself->log_error("ERROR: API check over the watch client failed ("
            . $n . "/" . $wself->max_api_check_failures . "): " . $err);
        return if $n < $wself->max_api_check_failures;
        $wself->{_fatal} = "the Kubernetes API is not reachable over the "
            . "watch client (" . $n . " checks in a row): " . $err;
        $wself->loop->stop;
    });
    return;
}

# SIGTERM / SIGINT (k232). robocop is PID 1 of its container, and PID 1 has no
# default action for a signal it installed no handler for: the kubelet's SIGTERM
# was ignored and every restart ran out the whole grace period before SIGKILL.
#
# The first signal makes robocop stop taking work: no reconcile starts any more
# (queued nodes are looked at again by the successor's initial watch replay),
# the resync stops, and the reconciles already running are left to finish --
# a Rex install killed half way leaves a machine the successor cannot tell
# from a healthy one -- each releasing its lease on its own way out. When the
# last one has ended the loop stops and run() returns, exit 0. A reconcile that
# outlives terminationGracePeriodSeconds is SIGKILLed by the kubelet like
# before; its lease then expires, or is taken over once this pod is gone
# (OCP::Node::_lease_holder_gone).
sub _watch_signals {
    my ($self) = @_;
    weaken(my $wself = $self);
    for my $sig (qw( TERM INT )) {
        $self->loop->watch_signal($sig => sub { $wself && $wself->shutdown($sig) });
    }
    return;
}

sub shutdown {
    my ($self, $why) = @_;
    return if $self->{_stopping}++;
    my $running = keys %{ $self->_inflight };
    $self->log("received SIG" . ($why // 'TERM') . ": no new reconciles; "
        . ($running ? "waiting for $running running reconcile(s) to finish" : "exiting"));
    $self->{_resync_timer}->stop if $self->{_resync_timer};
    $self->_stop_when_idle;
    return;
}

sub stopping { $_[0]->{_stopping} ? 1 : 0 }

sub _stop_when_idle {
    my ($self) = @_;
    $self->loop->stop if $self->{_stopping} && !%{ $self->_inflight };
    return;
}

sub _fatal {
    my ($self, $msg) = @_;
    chomp $msg;
    $self->log_error("FATAL: " . $msg);
    croak "robocop controller: " . $msg;
}

#
# Scheduler (k159)
#
# One forked child per reconcile. Why a process and not a Future-based
# reconcile: OCP::Node, OCP::SSH and OCP::Rex are synchronous through and
# through (Rex keeps per-process global state, so two installs could not even
# share one interpreter), and OCP::Node is shared with the CLI. A fork keeps
# every line of that unchanged and inherits the robo key from memory --
# nothing is written for it beyond the TempKeyPair OCP::Node already makes.
# IO::Async's fork leaves the child through POSIX::_exit, so the child never
# runs the destructors that would shut down the parent's watch and listener
# sockets.
#
# Two rules the scheduler keeps:
#
#   * Never two reconciles of the same OCPNode at once. OCP::Node's lease does
#     not cover this: every robocop reconcile holds it as 'robocop', so a
#     second robocop child would find the lease "mine" and provision again.
#     Events for a node that is running are collapsed into its pending copy
#     and give exactly one rerun when it ends.
#   * At most max_reconciles children at once; the rest wait in order.
#
# The child re-reads the CR before reconciling (_reconcile_child): the copy an
# event carried can be older than what the previous child wrote, and a stale
# Pending handed to OCP::Node would provision a second server.
#

sub _node_key {
    my ($self, $cr) = @_;
    return ($cr->{metadata}{namespace} // $self->namespace) . '/'
         . ($cr->{metadata}{name} // '?');
}

sub reconciling {
    my ($self, $cr) = @_;
    return exists $self->_inflight->{ $self->_node_key($cr) } ? 1 : 0;
}

sub enqueue {
    my ($self, $cr) = @_;
    my $key = $self->_node_key($cr);

    my $running = exists $self->_inflight->{$key};
    my $queued  = !$running && exists $self->_pending->{$key};

    $self->_pending->{$key} = $cr;
    push @{ $self->_queue }, $key unless $running || $queued;
    $self->_start_next;
    return;
}

sub _start_next {
    my ($self) = @_;
    my $queue = $self->_queue;
    # Told to stop (SIGTERM): what is running ends, nothing new starts (k232).
    return if $self->{_stopping};
    while (@$queue && keys %{ $self->_inflight } < $self->max_reconciles) {
        my $key = shift @$queue;
        $self->_launch($key, delete $self->_pending->{$key});
    }
    return;
}

sub _launch {
    my ($self, $key, $cr) = @_;
    weaken(my $wself = $self);
    my $f = $self->_spawn($cr);
    $self->_inflight->{$key} = $f;
    $f->on_ready(sub { $wself->_finished($key, $_[0]) if $wself });
    return;
}

sub _finished {
    my ($self, $key, $f) = @_;
    delete $self->_inflight->{$key};

    my $status = $f->is_done ? ($f->result // 0) : -1;
    $self->log("reconcile of $key ended abnormally (exit code " . ($status >> 8)
        . ", wait status $status); the next event or resync retries it")
        if $status;

    push @{ $self->_queue }, $key if exists $self->_pending->{$key};
    $self->_start_next;
    $self->_stop_when_idle;
    return;
}

# The process boundary: resolves to the child's wait status once it exits.
sub _spawn {
    my ($self, $cr) = @_;
    my $f = $self->loop->new_future;
    $self->loop->fork(
        code => sub {
            # Unbuffered from the first line: whatever the child prints before
            # a crash must be in the pod log, not in a buffer _exit throws away.
            STDOUT->autoflush(1);
            STDERR->autoflush(1);
            $self->_reconcile_child($cr);
            # _exit skips the stdio flush; the log lines must not be lost.
            STDOUT->flush;
            STDERR->flush;
            return 0;
        },
        on_exit => sub { $f->done($_[1]) },
    );
    return $f;
}

# Runs in the child: the CR as stored now, through the same guarded path the
# event handler always used. A CR deleted meanwhile is simply done; a read that
# fails otherwise is left for the next event or resync rather than reconciled
# from a copy that may be stale.
sub _reconcile_child {
    my ($self, $cr) = @_;
    my $name = $cr->{metadata}{name} // '?';
    my $ns   = $cr->{metadata}{namespace} // $self->namespace;

    my $obj = eval { $self->kube->get('OCPNode', name => $name, namespace => $ns) };
    if (my $err = $@) {
        chomp $err;
        $err =~ /\b404\b/
            ? $self->log("$name: gone, nothing to reconcile")
            : $self->log_error("ERROR re-reading $name before reconcile, retried later: $err");
        return;
    }
    return unless $obj;

    $self->_reconcile_cr($self->kube->k8s->object_to_struct($obj));
    return;
}

#
# Periodic resync (k159)
#
# A watch only reports changes. A node waiting on something outside the
# cluster (an SSH port, the provider) or a Joining node waiting for its kubelet
# writes nothing and so gets no event. Every resync_interval the nodes still on
# their way to Ready are enqueued again. Ready (steady state), Failed
# (terminal, by OCP::Node's decision) and Terminating are left alone -- except
# on an OCPNode that was deleted: its teardown is retried on every pass until
# it succeeds (k179).
#

my %RESYNC = map { $_ => 1 } qw( Pending Provisioning Installing Joining );

sub _start_resync {
    my ($self) = @_;
    weaken(my $wself = $self);
    my $timer = IO::Async::Timer::Periodic->new(
        interval => $self->resync_interval,
        on_tick  => sub { $wself->_resync if $wself },
    );
    $self->loop->add($timer);
    $timer->start;
    $self->{_resync_timer} = $timer;
    return;
}

sub _resync {
    my ($self) = @_;
    my $crs = eval { $self->list_ocp_nodes };
    unless ($crs) {
        $self->log("ERROR listing OCPNodes for resync: $@");
        return;
    }
    for my $cr (@$crs) {
        next unless $RESYNC{ $cr->{status}{phase} // 'Pending' }
            || $cr->{metadata}{deletionTimestamp};
        next if $self->reconciling($cr);
        $self->enqueue($cr);
    }
    return;
}

#
# Key injection (security_level inject, k2)
#
# No checkpoint, no restore: a robocop that starts in inject mode holds no key
# until `ocp inject-key` delivers one, and says so -- in the log, in the
# readiness probe (no ready file) and on every OCPNode that is waiting for it.
#

sub _build_key_injection {
    my ($self) = @_;
    weaken(my $wself = $self);
    return OCP::Robocop::KeyInjection->new(
        expected_public_key => $self->expected_public_key,
        on_key    => sub {
            die "robocop is shutting down\n" unless $wself;   # never ack an unheld key
            $wself->accept_key(@_);
        },
        on_reject => sub { $wself->log("key injection refused: $_[0]") if $wself },
    );
}

sub _start_key_injection {
    my ($self) = @_;

    # A ready file from before a container restart would claim a key this
    # process does not have.
    unlink $self->ready_file if -e $self->ready_file;

    $self->key_injection->start($self->loop)->get;
    $self->log("security_level inject: holding NO SSH key. Waiting for "
        . "'ocp inject-key' (port-forward to 127.0.0.1:"
        . OCP::Robocop::KeyInjection::PORT . "); OCPNodes that need SSH are held");
}

# The key is in (already validated by OCP::Robocop::KeyInjection). Hold it,
# mark the pod ready, and go over every OCPNode again -- the held ones got no
# further event. The pass is scheduled rather than run here: the injector is
# still waiting for its answer on the connection this is called from, and the
# pass lists the nodes over the API before it enqueues them.
sub accept_key {
    my ($self, $material, $fingerprint) = @_;

    $self->_set_ssh_key($material);
    Path::Tiny::path($self->ready_file)->spew("key held\n");
    $self->log("SSH key injected (" . ($fingerprint // '?') . "), held in memory");

    weaken(my $wself = $self);
    $self->loop->later(sub { $wself->_reconcile_all if $wself });
    return;
}

sub _reconcile_all {
    my ($self) = @_;
    my $crs = eval { $self->list_ocp_nodes };
    unless ($crs) {
        $self->log("ERROR listing OCPNodes after key injection: $@");
        return;
    }
    $self->enqueue($_) for @$crs;
}

# The phases whose next step needs SSH to the machine (OCP::Node::reconcile:
# Pending provisions, Provisioning/Installing install over Rex). Joining, Ready,
# Failed and Terminating do not touch the key and run as usual.
my %NEEDS_KEY = map { $_ => 1 } qw( Pending Provisioning Installing );

sub _needs_key {
    my ($self, $cr) = @_;
    return $NEEDS_KEY{ $cr->{status}{phase} // 'Pending' } ? 1 : 0;
}

# Write SSHKeyAvailable onto an OCPNode -- only when it changes, because every
# status write comes back as a watch event and an unconditional write would
# loop. The phase is left alone: the node is neither failed nor progressing,
# it is waiting, and the condition says on what.
sub _set_key_condition {
    my ($self, $cr, $available) = @_;

    my @conds = @{ $cr->{status}{conditions} // [] };
    my ($cur) = grep { ($_->{type} // '') eq 'SSHKeyAvailable' } @conds;
    my $want = $available ? 'True' : 'False';

    return if $cur && ($cur->{status} // '') eq $want;
    return if !$cur && $available;   # never held, nothing to clear

    my $now = Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ');
    my $msg = $available
        ? 'robocop holds the injected SSH key'
        : "robocop holds no SSH key (robocop.security_level inject; a pod "
        . "restart loses it). Run 'ocp inject-key' to continue.";

    my %status = (
        conditions => [
            (grep { ($_->{type} // '') ne 'SSHKeyAvailable' } @conds),
            {
                type               => 'SSHKeyAvailable',
                status             => $want,
                reason             => $available ? 'KeyInjected' : 'KeyInjectionRequired',
                message            => $msg,
                lastTransitionTime => $now,
            },
        ],
        lastReconcileTime => $now,
        reconciler        => $self->reconciler_id,
        ($available ? () : (message => "Waiting for SSH key: run 'ocp inject-key'")),
    );

    my $name = $cr->{metadata}{name} // '?';
    $self->log($available ? "$name: SSH key available again"
                          : "$name: held, waiting for 'ocp inject-key'");

    eval {
        OCP::K8s->patch_status(
            $self->kube,
            kind      => 'OCPNode',
            name      => $name,
            namespace => $cr->{metadata}{namespace} // $self->namespace,
            status    => \%status,
        );
        1;
    } or $self->log("ERROR patching key condition for $name: $@");
    return;
}

# The watcher hands its callbacks an inflated IO::K8s object; the rest of the
# controller (and OCP::Node) speaks the plain struct _on_node_event expects, so
# convert once here at the boundary and hand it to the scheduler.
sub _handle_watch_object {
    my ($self, $obj) = @_;
    return unless $obj;
    $self->enqueue($self->kube->k8s->object_to_struct($obj));
}

# One CR through the state machine, with the same guard the poll loop had.
# Runs in the reconcile child (_reconcile_child).
sub _reconcile_cr {
    my ($self, $cr) = @_;
    my $name  = $cr->{metadata}{name} // '?';
    my $phase = ($cr->{status} // {})->{phase} // 'Pending';

    # A deleted OCPNode is torn down whatever its phase -- a Failed install
    # still has a machine behind it (k179).
    if ($cr->{metadata}{deletionTimestamp}) {
        try {
            $self->_on_node_deleted($cr);
        } catch {
            $self->log_error("ERROR tearing down $name: $_");
        };
        return;
    }

    $self->_ensure_finalizer($cr);

    # Failed is terminal: OCP::Node::reconcile would return without a step,
    # and the resync leaves it alone. Said once per event, without the hint --
    # the hint went out with the failure and sits in status.message.
    if ($phase eq 'Failed') {
        $self->log("$name: phase Failed is terminal, not reconciled");
        return;
    }
    $self->log("$name: reconciling (phase $phase)");

    try {
        $self->_on_node_event($cr);
    } catch {
        $self->log_error("ERROR reconciling $name: $_");
        # Defense in depth: _on_node_event already patches status on every
        # failure it knows about, but a crash past those paths (a transport
        # exception in the middle of a status patch, a croak from a test stub)
        # used to leave the CR with whatever phase it had -- usually Pending --
        # and the operator with only robocop's pod logs to read. Mark the CR
        # Failed so the failure is visible without the logs.
        $self->_mark_failed($cr, $self->_error_line($_));
    };
}

#
# Teardown (k179)
#
# A worker OCPNode carries OCP::Node::TEARDOWN_FINALIZER, so deleting it only
# sets deletionTimestamp. robocop answers that with OCP::Node::teardown --
# cordon, drain, provider delete, and the finalizer off as the last step -- in
# the same forked child and under the same per-node rule as every reconcile.
#
# `ocp node rm` runs the same teardown itself and never deletes first: it
# takes the finalizer off before its delete, so robocop is not involved. The
# two are kept apart by OCP::Node's lease: whichever tears down holds it, and
# the other one does not start.
#
# CRs created before k179 have no finalizer; robocop adds it the first time it
# reconciles one. Not to a Terminating one -- that is `ocp node rm` at work,
# about to take it off again.
#

sub _ensure_finalizer {
    my ($self, $cr) = @_;
    return unless OCP::Node->wants_finalizer($cr);
    return if OCP::Node->has_finalizer($cr);
    return if (($cr->{status} // {})->{phase} // '') eq 'Terminating';

    my $name = $cr->{metadata}{name} // '?';
    my @finalizers = (@{ $cr->{metadata}{finalizers} // [] },
                      OCP::Node::TEARDOWN_FINALIZER);
    eval {
        # Merge patch with the resourceVersion read in this child: a CR that
        # changed meanwhile answers 409 instead of losing someone else's
        # finalizer to this list. The next event tries again.
        $self->kube->patch('OCPNode', $name,
            namespace => $cr->{metadata}{namespace} // $self->namespace,
            type      => 'merge',
            patch     => { metadata => {
                finalizers => \@finalizers,
                (defined $cr->{metadata}{resourceVersion}
                    ? (resourceVersion => $cr->{metadata}{resourceVersion}) : ()),
            } },
        );
        1;
    } or do {
        my $err = $@;
        chomp $err;
        $self->log_error("ERROR adding the teardown finalizer to $name, retried "
            . "on its next event: $err");
        return;
    };
    $cr->{metadata}{finalizers} = \@finalizers;
    $self->log("$name: teardown finalizer added");
    return;
}

sub _on_node_deleted {
    my ($self, $cr) = @_;
    my $name  = $cr->{metadata}{name} // '?';
    my $ns    = $cr->{metadata}{namespace} // $self->namespace;
    my $phase = ($cr->{status} // {})->{phase} // 'Pending';

    unless (OCP::Node->has_finalizer($cr)) {
        $self->log("$name: deleted, no teardown finalizer -- nothing to tear down");
        return;
    }
    unless (OCP::Node->wants_finalizer($cr)) {
        $self->log_error("$name: deleted and carries " . OCP::Node::TEARDOWN_FINALIZER
            . ", but robocop only tears down workers OCP brought up. Remove the "
            . "finalizer by hand once the machine is dealt with.");
        return;
    }

    # A teardown that failed is retried by the resync, not by the status
    # write it failed with -- that write comes back as an event at once.
    if ($phase eq 'Failed' && $self->_failed_just_now($cr->{status}{lastReconcileTime})) {
        $self->log("$name: deleted, last teardown failed; retried on the next resync");
        return;
    }

    my $provider_name = $cr->{spec}{providerRef};
    my $provider_cr = eval {
        die "spec.providerRef is missing\n" unless $provider_name;
        $self->kube->k8s->object_to_struct($self->kube->get('OCPNodeProvider',
            name => $provider_name, namespace => $ns))
            // die "not found\n";
    };
    unless ($provider_cr) {
        $self->_teardown_blocked($cr, 'cannot load OCPNodeProvider/'
            . ($provider_name // '(none)') . ': ' . $self->_provider_load_error($@, $ns));
        return;
    }

    # A Hetzner server is deleted through the API; every other provider
    # uninstalls over SSH and needs the robo key -- which an inject robocop
    # may not hold. Then it waits, and says so, as a Pending node does.
    my $needs_key = ($provider_cr->{spec}{type} // 'hetzner') ne 'hetzner';
    my $has_key   = defined $self->ssh_key && length $self->ssh_key;
    if ($self->is_inject && $needs_key) {
        $self->_set_key_condition($cr, $has_key);
        return unless $has_key;
    }

    # The provider takes the key as a file. Written here, in the child, and
    # removed when this sub returns -- before the child exits.
    my $keypair = $needs_key && $has_key
        ? OCP::TempKeyPair->for_private_key($self->ssh_key) : undef;

    my $provider = eval {
        OCP::Provider->from_cr($provider_cr, k8s => $self->kube,
            ($keypair ? (ssh_key_path => $keypair->path) : ()));
    };
    unless ($provider) {
        $self->_teardown_blocked($cr,
            "cannot build provider from OCPNodeProvider/$provider_name: "
          . $self->_error_line($@));
        return;
    }

    my $node = OCP::Node->from_cr($cr,
        k8s           => $self->kube,
        provider      => $provider,
        ssh_key       => $self->ssh_key,
        ssh_key_label => 'the robo key',
        ssh_key_purpose => 'automation',   # a refusal names the robo key (k209)
        distribution  => $self->distribution,
        verbose       => $self->verbose,
        reconciler_id => $self->reconciler_id,
        logger        => $self->_node_logger,
    );

    $self->log("$name: deleted, tearing down (phase $phase)");
    if (eval { $node->teardown; 1 }) {
        $self->log("$name: torn down, finalizer removed");
        return;
    }
    my $err = $@;
    chomp $err;
    if ($err =~ /not started, nothing was touched: lease held/) {
        $self->log("$name: teardown left to the reconciler holding the lease, "
            . "looked at again on the next resync: $err");
        return;
    }
    # OCP::Node has already written phase Failed and the reason.
    $self->log_error("$name: teardown failed, retried every "
        . $self->resync_interval . "s: $err");
    return;
}

# Something robocop needs before it can start a teardown is missing. Recorded
# like a failed teardown -- phase Failed with the reason -- so the resync
# retries it and `ocp node ls` shows why the OCPNode stays.
sub _teardown_blocked {
    my ($self, $cr, $message) = @_;
    my $name = $cr->{metadata}{name} // '?';
    $message = OCP::ErrorLine::one_line($message);   # no source location (k443)
    $message = "Teardown not started: $message -- robocop retries every "
        . $self->resync_interval . 's';
    $self->log_error("$name: $message");
    eval {
        OCP::K8s->patch_status(
            $self->kube,
            kind      => 'OCPNode',
            name      => $name,
            namespace => $cr->{metadata}{namespace} // $self->namespace,
            status    => {
                phase             => 'Failed',
                message           => $message,
                lastReconcileTime => Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ'),
                reconciler        => $self->reconciler_id,
            },
        );
        1;
    } or $self->log_error("ERROR patching status for $name: $@");
    return;
}

# Written less than half a resync interval ago: the event of that very write,
# not a resync -- which comes a full interval after the last one.
sub _failed_just_now {
    my ($self, $ts) = @_;
    return 0 unless defined $ts && length $ts;
    my $t = eval { Time::Piece->strptime($ts, '%Y-%m-%dT%H:%M:%SZ')->epoch };
    return 0 unless defined $t;
    return (time - $t) < $self->resync_interval / 2 ? 1 : 0;
}

#
# Event dispatcher → OCP::Node
#
# Every path that fails before OCP::Node takes over MUST patch the OCPNode's
# status to Failed with the reason: an OCPNode that the controller saw but
# could not start reconciling used to stay Pending forever, with no message
# and no diagnostic outside robocop's pod logs (k123). The status write
# goes to /status because the CRD enables that subresource, and it goes
# through OCP::K8s->patch_status because that is the only place in OCP that
# writes it correctly. Anything that can fail before OCP::Node owns the CR
# routes through _mark_failed below.
#

sub _on_node_event {
    my ($self, $cr) = @_;

    # inject mode: nothing that needs SSH runs without the key.
    if ($self->is_inject && $self->_needs_key($cr)) {
        my $has_key = defined $self->ssh_key && length $self->ssh_key;
        $self->_set_key_condition($cr, $has_key);
        return unless $has_key;
    }

    # A control plane in Joining or Ready only has its Node read --
    # OCP::Node's _wait_ready and _verify never ask the provider. police1's
    # OCPNode is written by `ocp apply`, Joining while its Node is not Ready
    # (k417), with a providerRef nothing may have written: local-default is
    # not. Loading it failed such a police1 for good (k468), so it is not
    # loaded: robocop only mirrors that Node's Ready into the phase.
    my %provider_args;
    unless ($self->_node_only($cr)) {
        my $loaded = $self->_load_provider($cr) or return;
        my $sans   = $self->_cluster_tls_san($cr) or return;
        %provider_args = (%$loaded, %$sans);
    }

    my $node = eval {
        OCP::Node->from_cr(
            $cr,
            k8s           => $self->kube,
            ssh_key       => $self->ssh_key,
            ssh_key_label => 'the robo key',
            ssh_key_purpose => 'automation',   # a refusal names the robo key (k209)
            server_url    => $self->server_url,
            join_token    => $self->join_token,
            distribution  => $self->distribution,
            pod_cidr      => $self->pod_cidr,
            # The pod's own service account as a kubeconfig, so a worker join
            # gets Rex::Rancher's version-skew check too (k205).
            kubeconfig    => OCP::Kubernetes->in_cluster_kubeconfig,
            verbose       => $self->verbose,
            reconciler_id => $self->reconciler_id,
            logger        => $self->_node_logger,
            %provider_args,
        );
    };
    if ($@) {
        $self->_mark_failed($cr, 'Failed to construct OCPNode: '.$self->_error_line($@));
        return;
    }

    my $before = $node->phase;
    $node->reconcile;
    $self->_report_result($node, $before);
}

# Joining or Ready, role control-plane: see _on_node_event (k468).
my %NODE_ONLY = map { $_ => 1 } qw( Joining Ready );

sub _node_only {
    my ($self, $cr) = @_;
    return 0 unless ($cr->{spec}{role} // '') eq 'control-plane';
    return $NODE_ONLY{ ($cr->{status} // {})->{phase} // 'Pending' } ? 1 : 0;
}

# The provider spec.providerRef names, and the cluster settings its CR
# carries, as OCP::Node->from_cr arguments. Undef once the OCPNode is marked
# Failed with the reason it could not be had.
sub _load_provider {
    my ($self, $cr) = @_;

    my $provider_name = $cr->{spec}{providerRef};
    unless ($provider_name) {
        $self->_mark_failed($cr,
            "spec.providerRef is missing on this OCPNode; "
          . "robocop will not provision it until the field is set");
        return;
    }

    my $ns = $cr->{metadata}{namespace} // $self->namespace;

    my $provider_cr_obj = eval {
        $self->kube->get('OCPNodeProvider', name => $provider_name, namespace => $ns);
    };
    if ($@ || !$provider_cr_obj) {
        $self->_mark_failed($cr,
            "Failed to load OCPNodeProvider/$provider_name: "
          . $self->_provider_load_error($@, $ns));
        return;
    }
    my $provider_cr = $self->kube->k8s->object_to_struct($provider_cr_obj);

    my $provider = eval { OCP::Provider->from_cr($provider_cr, k8s => $self->kube) };
    if ($@) {
        $self->_mark_failed($cr,
            "Failed to build provider from OCPNodeProvider/$provider_name: "
          . $self->_error_line($@));
        return;
    }

    # The cluster-wide gpu.enabled / gpu.driver from ocp.yaml live nowhere
    # robocop can see them except the provider CR -- `ocp apply` copies them
    # there, and this is the whole reason they can reach a worker robocop joins
    # (k31). Read them off the same CR from_cr just consumed and hand them
    # to OCP::Node; absent from a CR that predates the field means OCP::Node
    # keeps OCP::Rex's default.
    my %gpu_flags = OCP::Provider->gpu_flags_from_cr($provider_cr);
    # ocp.yaml's system: block (timezone, locale, ntp), same channel (k217).
    my %system_flags = OCP::Provider->system_flags_from_cr($provider_cr);

    return { provider => $provider, %gpu_flags, %system_flags };
}

# The one reader of the cluster object (k480): robocop reads it, never writes it.
sub _cluster_object_class { 'OCP::ClusterObject' }

# The cluster's tls-san list for a control-plane join, as OCP::Node->from_cr
# arguments (k478). robocop has no ocp.yaml; the cluster object's
# status.apiServer.tlsSans, which ocp apply writes, is its one source. The
# reconcile runs in the forked child, synchronous, so the object's own reader
# fits as it is. Three answers, never merged:
#
#   * a list: the join carries it (OCP::Node folds the node's address in)
#   * no object (404) or no list in it yet: the join runs as before k478 --
#     no list, so the certificate names the node's own address only -- and
#     says why, once per reconcile, on STDERR
#   * the read failed: no join without knowing. The cause goes to STDERR and
#     nothing is written: a transient API error must not make the node
#     terminal (Failed needs `ocp node rm` + `ocp node add`), and the CLI may
#     hold the node's lease. A status write would come back as a watch event
#     and loop; the phase (Pending/Provisioning/Installing) is one the resync
#     enqueues again.
#
# A worker joins as an agent and takes no list: nothing is read for it.
# Undef when the read failed and this reconcile stops.
sub _cluster_tls_san {
    my ($self, $cr) = @_;
    return {} unless ($cr->{spec}{role} // '') eq 'control-plane';
    my $name = $cr->{metadata}{name} // '?';

    my $cluster = eval { $self->_cluster_object_class->new(api => $self->kube)->read };
    if (my $err = $@) {
        $self->log_error($name . ': not joined this time, the tls-san list a control-plane '
            . 'join carries could not be read: ' . $self->_error_line($err)
            . '; the next resync tries again');
        return;
    }

    my $api_server = (($cluster // {})->{status} // {})->{apiServer};
    my $listed = ref $api_server eq 'HASH' ? $api_server->{tlsSans} : undef;
    my @sans = grep { defined && !ref && length } @{ ref $listed eq 'ARRAY' ? $listed : [] };
    return { tls_san => \@sans } if @sans;

    $self->log_error($name . ': '
        . ($cluster ? 'the cluster object records no tls-san list yet'
                    : 'the cluster has no cluster object yet')
        . ' (ocp apply writes it); this control plane joins without the '
        . "cluster's tls-san list, its certificate names its own address only");
    return {};
}

# The result of one reconcile, in the pod log (k176). OCP::Node records most
# failures into status (phase Failed + message) and returns normally, so the
# reason reached status.message and nothing else -- the log had no line about
# it. Read back what the state machine wrote and say it.
sub _report_result {
    my ($self, $node, $before) = @_;
    my $name  = $node->name;
    my $after = $node->phase;

    # Left alone, not reconciled: someone else holds the lease (k227). Not an
    # error; the next event or resync looks again.
    if (defined(my $lease = $node->lease_conflict)) {
        $self->log("$name: left to the reconciler holding the lease, phase stays "
            . "$after: $lease");
        return;
    }

    # A pinned host key does not match (k171): the phase stays, the message
    # says what to do. Loud in the log, since nothing else will retry it.
    if (defined(my $mismatch = $node->host_key_mismatch)) {
        $self->log_error("$name: $mismatch");
        return;
    }

    unless ($after eq 'Failed') {
        $self->log("$name: reconciled, phase $before -> $after");
        return;
    }

    my $message = $node->cr->{status}{message} // 'no reason recorded';
    chomp $message;
    $self->log_error("$name: reconcile failed, phase $before -> Failed: $message");
    $self->log_error("$name: " . $self->retry_hint($name));

    # The same hint into status.message, where `ocp node ls` shows it. Only
    # the message: the phase OCP::Node wrote stands as it is.
    return if index($message, $self->retry_hint($name)) >= 0;
    eval {
        OCP::K8s->patch_status(
            $self->kube,
            kind      => 'OCPNode',
            name      => $name,
            namespace => $node->namespace,
            status    => { message => $self->_with_hint($name, $message) },
        );
        1;
    } or $self->log_error("ERROR patching status for $name: $@");
    return;
}

# Failed is terminal: nothing retries a failed node on its own. Removing it
# with `ocp node rm` also tears down whatever was provisioned for it.
sub retry_hint {
    my ($self, $name) = @_;
    return 'Failed is terminal; to retry, remove it with `ocp node rm '
        . $name . '` and add it again with `ocp node add ' . $name . '`';
}

# k443: an exception as the one line status.message carries -- `ocp node ls`
# shows it. A Kubernetes::REST::APIError in the CLI's words
# (OCP::ErrorLine::api_error_line), anything else by OCP::ErrorLine::one_line:
# never the raw text with robocop's own " at FILE line N.".
sub _error_line {
    my ($self, $err) = @_;
    return OCP::ErrorLine::api_error_line($err) // OCP::ErrorLine::one_line($err);
}

# Why the OCPNodeProvider spec.providerRef names could not be read. A 404 is
# a provider that does not exist, and is said as such.
sub _provider_load_error {
    my ($self, $err, $ns) = @_;
    return 'it does not exist in namespace '.$ns
        if !$err
        || (Scalar::Util::blessed($err) && $err->isa('Kubernetes::REST::APIError')
            && $err->code == 404);
    return $self->_error_line($err);
}

sub _with_hint {
    my ($self, $name, $message) = @_;
    chomp $message;
    my $hint = $self->retry_hint($name);
    return index($message, $hint) >= 0 ? $message : $message . ' -- ' . $hint;
}

# Patches the OCPNode's status to Failed with the given message, and logs.
#
# Best-effort: the status write itself can fail (the CR was deleted between
# list and patch, the API is unreachable). In that case the failure is logged
# and the caller keeps going -- the alternative is to throw, which would
# bounce the CR back through run()'s catch and try to patch Failed again, or
# if THAT also fails, take the controller down on a single bad CR. The
# operator reads both the status and the logs; one of them is enough to make
# a stuck CR diagnosable.
#
# The two timestamp/reconciler fields are the ones OCP::Node::_patch_status
# adds by default. We write them ourselves here because the controller sits
# outside OCP::Node on every path that calls _mark_failed.
sub _mark_failed {
    my ($self, $cr, $message) = @_;

    my $name = $cr->{metadata}{name}     // '?';
    my $ns   = $cr->{metadata}{namespace} // $self->namespace;

    # One line, no source location: status.message is what `ocp node ls`
    # shows (k443). The callers say an exception by _error_line already.
    $message = OCP::ErrorLine::one_line($message);
    $self->log_error("marking $name Failed: $message");
    $self->log_error("$name: " . $self->retry_hint($name));

    my $status = {
        phase             => 'Failed',
        message           => $self->_with_hint($name, $message),
        lastReconcileTime => Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ'),
        reconciler        => $self->reconciler_id,
    };

    eval {
        OCP::K8s->patch_status(
            $self->kube,
            kind      => 'OCPNode',
            name      => $name,
            namespace => $ns,
            status    => $status,
        );
        1;
    } or $self->log_error("ERROR patching status for $name: $@");
}

#
# Kubernetes API helpers
#

sub list_ocp_nodes {
    my ($self) = @_;

    my $list = $self->kube->list('OCPNode', namespace => $self->namespace);
    return [
        map { $self->kube->k8s->object_to_struct($_) } @{ $list->items // [] }
    ];
}

#
# Helpers
#

# The logger handed to OCP::Node (k242): its lines carry the timestamp.
sub _node_logger {
    my ($self) = @_;
    return sub {
        my ($level, $msg) = @_;
        return $level eq 'warn' ? $self->log_error($msg) : $self->log($msg);
    };
}

sub log {
    my ($self, $msg) = @_;
    my $ts = scalar localtime;
    print "[$ts] $msg\n";
}

# What went wrong goes to STDERR (house rule: STDOUT vs STDERR).
sub log_error {
    my ($self, $msg) = @_;
    my $ts = scalar localtime;
    print STDERR "[$ts] $msg\n";
}

1;

__END__

=head1 SYNOPSIS

    use OCP::Robocop::Controller;

    my $controller = OCP::Robocop::Controller->new(
        namespace    => 'ocp-system',
        kubeconfig   => '/path/to/kubeconfig.yaml',  # or undef for in-cluster
        ssh_key      => $robo_key_content,
        server_url   => 'https://192.168.122.1:9345',
        join_token   => $token,
        distribution => 'rke2',          # required: rke2 or k3s
        pod_cidr     => '10.42.0.0/16',  # required: network.pod_cidr
    );

    # security_level inject: no key yet, `ocp inject-key` delivers it
    my $controller = OCP::Robocop::Controller->new(
        security_level      => 'inject',
        expected_public_key => $robo_public_key,
        server_url          => 'https://192.168.122.1:9345',
        join_token          => $token,
        distribution        => 'k3s',
        pod_cidr            => '10.42.0.0/16',
    );

    # Or, the way bin/robocop builds it, from the environment:
    my $controller = OCP::Robocop::Controller->from_env;

    $controller->run;  # blocks: watches OCPNodes, reconciles via OCP::Node

=head1 DESCRIPTION

Watches OCPNode custom resources over L<Net::Async::Kubernetes> and dispatches
each event to L<OCP::Node> for reconciliation. The state machine lives entirely
in C<OCP::Node>.

The watch stream runs on an async L<Net::Async::Kubernetes> client. The loop
never reconciles itself: an event only enqueues the node, and each reconcile
-- the lease check and the synchronous C<OCP::Node> state machine on the
L<Kubernetes::REST> C<kube> client -- runs in a forked child. The loop stays
free for further events and the key-injection listener while an install runs.
A fresh watch replays existing OCPNodes as C<ADDED> events, so nodes already in
the cluster are reconciled on startup.

=head2 Startup and API checks

C<run> first logs one line with the OCP version, C<security_level>,
namespace, distribution and pod CIDR, with STDOUT unbuffered, so a running pod always
has a log. It then lists OCPNodes once over the watch client -- the same
client, TLS stack and credentials the watch uses -- and dies with the reason
if that fails or takes longer than C<api_check_timeout> seconds (default 30).
The watch itself logs every failed attempt and every C<ERROR> event on its
stream to STDERR (C<watch ERROR: ...>) and retries with a backoff from 1 up
to 30 seconds for as long as the controller runs; it never gives up on its
own. So this check repeats every C<resync_interval> seconds while the
controller runs: each failure is logged to STDERR, and
C<max_api_check_failures> failures in a row (default 3) end C<run> with an
exception. L<robocop> turns that into exit status 1.

=head2 Scheduling

Never two reconciles of the same OCPNode run at once: events for a node that is
being reconciled collapse into one rerun after it ends. At most
C<max_reconciles> children run at the same time (C<ROBOCOP_MAX_RECONCILES>,
default 2); the rest wait in order. The child reads the OCPNode again before it
reconciles, so it never acts on an older copy than the one stored.

Every C<resync_interval> seconds (C<ROBOCOP_RESYNC_INTERVAL>, default 60) the
OCPNodes in C<Pending>, C<Provisioning>, C<Installing> or C<Joining> that are
not being reconciled are enqueued again, because a node waiting on something
outside the cluster gets no watch event. C<Ready>, C<Failed> and
C<Terminating> are left alone -- unless the OCPNode was deleted, see
L</Teardown>.

=head2 Teardown

Worker OCPNodes carry the finalizer C<ocp.internal/teardown>
(L<OCP::Node/The teardown finalizer>); robocop adds it to a worker that has
none the first time it reconciles it, except while the node is
C<Terminating>. Deleting such an OCPNode only sets its C<deletionTimestamp>.
robocop answers with L<OCP::Node/Teardown> in the node's reconcile child --
whatever the phase, a C<Failed> install still has a machine -- and the
teardown removes the finalizer as its last step.

=over 4

=item * An C<ssh> or C<local> provider uninstalls over SSH: the held robo key
is written to a L<OCP::TempKeyPair> for the provider and removed before the
child exits. A Hetzner server is deleted through the API without it.

=item * In C<inject> mode without a key, an OCPNode that needs one is not torn
down; it gets C<SSHKeyAvailable=False> as a C<Pending> node does, and keeps
its finalizer.

=item * A teardown that fails leaves the OCPNode C<Failed> with the reason and
the finalizer on; the resync retries it (not the event of its own status
write). So does one that could not start (provider CR missing), with
C<Teardown not started: ...> as the message.

=item * A teardown under another reconciler's live lease -- C<ocp node rm> at
work -- is not started; the next resync looks again.

=item * A deleted control-plane OCPNode is never torn down by robocop.

=back

C<ocp node rm> runs the same teardown itself and takes the finalizer off
before it deletes the OCPNode, so robocop never sees a deletion from it; the
lease keeps both from working on one node at once.

=head2 enqueue

    $controller->enqueue($ocpnode_struct);

Schedules a reconcile of one OCPNode (plain struct).

=head2 reconciling

    $controller->reconciling($ocpnode_struct);   # 1 or 0

True while a reconcile of that OCPNode is running.

=head2 from_env

Class method. Builds a controller from the environment C<bin/robocop> runs in:
C<ROBO_SSH_KEY>, C<RKE2_SERVER_URL> and C<RKE2_TOKEN> are required (a missing one
is fatal), and so are C<OCP_DISTRIBUTION> (C<rke2> or C<k3s>) and
C<OCP_POD_CIDR> (the cluster's C<network.pod_cidr>, which a control-plane join
must repeat). Those two come from the Deployment that C<ocp apply> and
C<ocp deploy-robocop> write; there is no default, so a Deployment written
before them -- a newer image under an older Deployment -- ends robocop with an
error that says to roll it out again, instead of joining nodes with a guessed
distribution. C<NAMESPACE>, C<ROBOCOP_RESYNC_INTERVAL> and
C<ROBOCOP_MAX_RECONCILES> are optional (the last two must be positive whole
numbers). Extra arguments override the environment-derived ones.

With C<ROBOCOP_SECURITY_LEVEL=inject> the private key must B<not> be in the
environment (a set C<ROBO_SSH_KEY> is fatal); C<ROBO_SSH_PUBLIC_KEY>, the robo
key's public half, is required instead.

=head2 Key injection (security_level inject)

In inject mode the controller starts without a key and listens on
C<127.0.0.1:9999> for C<ocp inject-key>, which reaches it through a Kubernetes
port-forward (protocol: L<OCP::Robocop::KeyInjection>). The key is held in
memory only. A pod restart loses it and the admin injects again; nothing is
checkpointed. Until a key is held:

=over 4

=item * OCPNodes in C<Pending>, C<Provisioning> or C<Installing> -- the phases
whose next step needs SSH -- are not handed to L<OCP::Node>. They keep their
phase and carry the condition C<SSHKeyAvailable=False> (reason
C<KeyInjectionRequired>) plus a C<status.message> naming C<ocp inject-key>.
Other phases reconcile as usual.

=item * The ready file (C</tmp/robocop-key-ready>) is absent, so the
Deployment's readiness probe keeps the pod not Ready.

=back

=head2 accept_key

    $controller->accept_key($material, $fingerprint);

Called by the injection listener with an already validated key: holds it,
writes the ready file, and schedules a pass over every OCPNode, in which the
waiting conditions flip to C<SSHKeyAvailable=True> (reason C<KeyInjected>).

=head2 Reconciliation state machine

    Pending → Provisioning → Installing → Joining → Ready
                     └──────────────┴──────────→ Failed

Every reconcile logs its start (node and phase) and its result (the phase it
reached) on STDOUT. A reconcile that ends in C<Failed> -- whether OCP::Node
recorded the failure into the status or the controller did -- logs the reason
on STDERR, followed by L</retry_hint>, and appends the same hint to
C<status.message> unless it is already there. C<Failed> is terminal: robocop
never reconciles such a node again on its own.

A node whose lease another reconciler holds -- C<ocp node add> or C<ocp apply>
installing it (L<OCP::Node/Lease Mechanics>) -- is left alone in the phase it
is in; the result line on STDOUT says so and names the lease. The next event
or resync looks again, and takes the node over once the lease is released or
has expired.

A control plane robocop installs joins with the cluster's tls-san list, which
it reads from C<status.apiServer.tlsSans> of the cluster object
(L<OCP::ClusterObject>, read only; robocop's ClusterRole grants get, list and
watch on it and nothing more). Without the object, or without a list in it,
the join runs as before: its certificate names its own address only, and a
line on STDERR says why. A read that fails otherwise does not join without
the list either: the cause goes to STDERR, the OCPNode is left as it is, and
the next resync tries again. A worker takes
no list, and nothing is read for it.

=head2 retry_hint

    my $hint = $controller->retry_hint($name);

The one-line instruction for retrying a C<Failed> OCPNode: remove it with
C<ocp node rm> and add it again with C<ocp node add>.

=cut
