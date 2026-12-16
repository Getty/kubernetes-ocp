package OCP::Rex;
# ABSTRACT: Rex task executor wrapper

use Moo;
use Carp qw(croak);
use IPC::Run qw(run);
use JSON::MaybeXS;
use YAML::XS ();
use MIME::Base64;
use Path::Tiny qw(path);
use File::Temp ();
use Rex::Rancher::Distribution;
use Rex::Rancher::Server ();
use OCP::KnownHosts;
use OCP::Share;
use OCP::SSH;
use OCP::Versions;
use OCP::Rex::SnapshotStream;
use Config qw(%Config);

# The lib/ tree this module was loaded from, which the rex child needs for
# share/Rexfile's `use OCP::BooleanEq` (k316) -- see run_task. Taken at load
# time, while a relative @INC entry still resolves against the directory it
# was found in.
my $OCP_LIB = path(__FILE__)->absolute->parent->parent->stringify;

has host => (
    is       => 'ro',
    required => 1,
);

# Where the API server tells the world it lives -- the tls-san and the kubeconfig
# `server` endpoint -- as opposed to `host`, which is only where Rex/SSH connect.
# Defaults to `host`, so every caller that does not distinguish the two (Hetzner,
# SSH: reached at the same address they advertise) is unchanged. The local
# provider is the one that sets it apart: transport 127.0.0.1, advertised the
# machine's routable IP (k138). See OCP::Cmd::Apply::Bootstrap.
has advertised_host => (
    is      => 'lazy',
    builder => sub { $_[0]->host },
);

# Where the nodes reach the API server: Cilium's k8sServiceHost on k3s, whose
# agents serve the API on 127.0.0.1:6444, so no localhost port works on every
# node (k178). That is the address agents join the control plane at
# (OCP::Config::join_host: a pinned public_ip, else the advertised host), which
# need not be advertised_host -- the ssh provider advertises `host`, possibly a
# name only the operator's machine resolves. Live (2026-09-27): `host:
# ocpt-cp.vm` (--add-host in the CLI container) with public_ip 10.5.10.20; the
# k3s worker joined via the IP, and its Cilium agent hung in Init against
# https://ocpt-cp.vm:6443. Defaults to advertised_host, so a caller that does
# not tell the two apart is unchanged. RKE2 ignores it.
has node_api_host => (
    is      => 'lazy',
    builder => sub { $_[0]->advertised_host },
);

has user => (
    is      => 'ro',
    default => 'root',
);

has key_file => (
    is       => 'ro',
    required => 1,
);

has verbose => (
    is      => 'ro',
    default => 0,
);

# Read-only probes (ocp status, dry run) run a Rex task for its return value
# and want nothing printed: no "--- Rex Output ---" block on STDERR (k189).
# A failure still dies with the task's own message.
has quiet => (
    is      => 'ro',
    default => 0,
);

# The known_hosts file Rex::LibSSH verifies the host against -- the same one
# OCP::SSH records into (k168). Reaches the rex child as OCP_KNOWN_HOSTS, which
# the Rexfile turns into UserKnownHostsFile.
has known_hosts => (
    is      => 'lazy',
    builder => sub { OCP::KnownHosts->default_file },
);

# Every SSH call this class makes itself, on the same host, key and
# known_hosts file as the Rex run.
sub _ssh {
    my ($self) = @_;
    return OCP::SSH->new(
        host        => $self->host,
        user        => $self->user,
        key_file    => $self->key_file,
        known_hosts => $self->known_hosts,
    );
}

# Rex::LibSSH (0.004) refuses a host whose key is not in known_hosts and has
# no way to record one: libssh verifies, it does not trust on first use. So a
# host the file does not know yet is contacted once through OCP::SSH, whose
# accept-new records the key, and only then handed to Rex. A known host goes
# straight to Rex, and libssh does the verifying.
sub _ensure_host_key {
    my ($self) = @_;
    my $kh = OCP::KnownHosts->new(file => $self->known_hosts);
    return if $kh->knows($self->host);
    $self->_ssh->learn_host_key;
    return;
}

sub run_task {
    my ($self, $task, %params) = @_;
    return $self->_run_task($task, \%params);
}

# run_task, plus what only this class asks of a run: `stream`, a code ref
# that gets what the child writes to its file descriptor 3, piece by piece as
# it arrives -- the channel the etcd snapshot comes home on, away from the
# stdout and stderr this method reads and prints (k483, OCP::Rex::SnapshotStream).
sub _run_task {
    my ($self, $task, $params, %opt) = @_;
    my %params = %$params;

    $self->_ensure_host_key;

    # A private, writable copy of the shipped Rexfile — see _runtime_rexfile.
    my $rexfile = $self->_runtime_rexfile;

    # OCP_REX_DEBUG makes a long task observable: rex runs with its own -d
    # debug output, and run() below streams that output live instead of
    # buffering it until the task ends (see the run/tee block).
    my $debug = $ENV{OCP_REX_DEBUG};

    my @cmd = (
        'rex',
        '-f', $rexfile,
        '-H', $self->host,
        '-u', $self->user,
    );
    # -m: monochrome. Rex::Logger colours every line whether or not anyone
    # reads it on a terminal; here it is read by _failure_reason and
    # _task_warnings, or printed on STDERR into a pipe or a pod log, and the
    # escapes are noise in all three (k226).
    push @cmd, '-m';
    push @cmd, '-d' if $debug;

    # What the rex child needs from this process travels in its environment:
    # the SSH keys (the Rex way), the known_hosts file, PERL5LIB and the task
    # parameters. Each is set with `local`. The child still sees it -- a
    # localized %ENV element is the process environment while it lasts -- and
    # Perl puts back what was there, or removes what was not, however
    # run_task is left: by its return, or by a die out of run() below --
    # IPC::Run dies when it cannot start rex at all. Restored by hand after
    # run() returned, they stayed set after such a die, and the next run_task
    # inherited this task's parameters and key paths (k343).
    my $old_perl5lib = $ENV{PERL5LIB};

    local $ENV{OCP_KNOWN_HOSTS} = $self->known_hosts;

    # The Rexfile loads OCP::BooleanEq from OCP's lib/ (k316), and in the image
    # the child cannot see that tree on its own: bin/ocp's `use lib` stays in
    # this process, the image's PERL5LIB is its local-lib only, and the Rexfile
    # runs from a temporary copy. So the tree this module came from goes first
    # on the child's PERL5LIB -- the child loads the same code this process
    # runs.
    local $ENV{PERL5LIB} = join $Config{path_sep}, $OCP_LIB,
        (defined $old_perl5lib && length $old_perl5lib ? $old_perl5lib : ());

    # Without a key file the child gets whatever keys this process has.
    local $ENV{REX_PRIVATE_KEY} = $self->key_file          if $self->key_file;
    local $ENV{REX_PUBLIC_KEY}  = $self->key_file . '.pub' if $self->key_file;

    # Parameters travel as one JSON blob in the environment, picked up by
    # task_params() in the Rexfile. Not as trailing key=value CLI arguments:
    # those put the RKE2/K3s join token into the command line, where `ps`
    # hands it to every local user, and they flatten nested structures.
    delete local $ENV{REX_TASK_PARAMS};
    if (%params) {
        my $json = JSON::MaybeXS->new(utf8 => 1, canonical => 1, convert_blessed => 1);
        $ENV{REX_TASK_PARAMS} = $json->encode(\%params);
    }

    push @cmd, $task;

    print "Running Rex task: $task\n";
    print "Command: ", join(' ', @cmd), "\n" if $self->verbose;

    my ($out, $err) = ('', '');
    my @stream = $opt{stream} ? ('3>', $opt{stream}) : ();
    my $success;
    if ($debug) {
        # Tee each chunk: print it to STDERR the moment it arrives, and keep
        # collecting it for the return value. Buffering the whole task showed
        # the operator nothing until it finished -- and when install_rke2_server
        # brought up Cilium and the CNI cut the network mid-task, that meant a
        # frozen terminal with no output at all, right when they most needed to
        # see where it stopped. IPC::Run's coderef sinks give live + collected.
        $success = run \@cmd, \undef,
            '>',  sub { my $c = shift; print STDERR $c; $out .= $c },
            '2>', sub { my $c = shift; print STDERR $c; $err .= $c },
            @stream;
    } else {
        $success = run \@cmd, \undef, \$out, \$err, @stream;
    }

    # What a failed task says: Rex's own ERROR lines, each message once, minus
    # the "Error executing task:" header. Rex repeats that message in its log,
    # in the task error and in the summary, and printing all of it showed the
    # operator one refusal three times (k201). Empty when Rex logged no ERROR
    # line -- then the whole of stderr is the diagnosis, as before.
    my $reason = $success ? '' : _failure_reason("$out\n$err");

    # Rex output is diagnosis, so it goes to STDERR -- STDOUT is reserved for the
    # payload and the apply progress narrative a parser may read (house rule:
    # output channels). In debug mode it already streamed live above; don't
    # print it a second time. A failure whose reason was extracted carries it in
    # the error below, so the raw log is left for --verbose/OCP_REX_DEBUG.
    #
    # A task that succeeded has nothing to diagnose: its log is shown only when
    # --verbose asks for it. Every successful apply used to write the whole
    # block, INFO lines and all, onto STDERR -- where a wrapper or a human
    # reads "something went wrong" (k226, lab 2026-10-15).
    my $show_log = !$self->quiet
        && ($self->verbose || (!$success && !$reason));
    if ($show_log || $debug && !$self->quiet) {
        print STDERR "--- Rex Output ---\n";
        unless ($debug) {
            print STDERR $out if length $out;
            print STDERR $err if length $err;
        }
        print STDERR "--- End Rex Output ---\n";
    }

    # What the task warned about (k226): rex-rancher keeping the running
    # distribution version (hold_running, k193), the Rexfile keeping a
    # running server's cluster-cidr (k199). Said only inside the log, they
    # went wherever the log went -- and with the log off for a successful
    # task, nowhere. A warning on a task that worked is part of what the run
    # did, so it goes into the narrative on STDOUT; on a failed one it is
    # part of the diagnosis, on STDERR, unless the full log already said it.
    my @steps = _task_steps("$out\n$err");
    if (@steps && !$self->quiet && !$show_log && !$debug) {
        print "  [..] $_\n" for @steps;
    }

    my @warnings = _task_warnings("$out\n$err");
    if (@warnings && !$self->quiet) {
        if ($success) {
            print "  [WARN] $_\n" for @warnings;
        } elsif (!$show_log && !$debug) {
            print STDERR "  [WARN] $_\n" for @warnings;
        }
    }

    if (!$success) {
        # libssh's refusal of a key that differs from the recorded one: it
        # names the danger but not the way out once the machine is known to
        # have been rebuilt (k168). OCP::SSH says the same for its own calls.
        my $hint = "$out$err" =~ /host key (?:has changed|type differs)/
            ? "\nThe host key of " . $self->host . ' does not match the one recorded in '
              . $self->known_hosts . ". If the machine was rebuilt on purpose,\n"
              . "remove the stale entry and run again:\n  "
              . OCP::KnownHosts->new(file => $self->known_hosts)->remove_hint($self->host) . "\n"
            : '';
        # die with a trailing newline, not croak: croak appends this caller's
        # source line, and OCP::run_cli reads a located error as an internal
        # one ("This is an internal error. Run again with --verbose"). A failed
        # task is the remote step refusing or failing -- a preflight abort with
        # its operator hint among them (k219) -- and its diagnosis is the
        # task's own message above, not a Perl trace --verbose could add.
        my $msg = "Rex task '$task' failed: " . ($reason || $err) . $hint;
        $msg .= "\n" unless $msg =~ /\n\z/;
        die OCP::SSH::HostKeyChanged->new(
            host => $self->host, file => $self->known_hosts, text => $msg)
            if $hint;
        die $msg;
    }

    return {
        stdout   => $out,
        stderr   => $err,
        exit     => $? >> 8,
        warnings => \@warnings,
        steps    => \@steps,
    };
}

=head1 METHODS

=method run_task

    $rex->run_task('task_name', param1 => 'value', ...);

Execute a Rex task with parameters.

=cut

# The task's own progress lines, in order: "[STEP] ..." on its stdout (the
# Rexfile's upgrade_cilium says one per Cilium minor it passes, k195). A task
# that worked shows no log, so these are what the run narrates of it.
sub _task_steps {
    my ($log) = @_;
    my @steps;
    for my $line (split /\n/, $log) {
        $line =~ s/\e\[[0-9;]*m//g;
        push @steps, $1 if $line =~ /^\s*\[STEP\]\s+(.*\S)/;
    }
    return @steps;
}

# The distinct warnings in a task's output, in order, without timestamp or
# colour. Three shapes say "warning" here: Rex::Logger's "[date] WARN - ..."
# (rex-rancher, rex-gpu, Rex::LibSSH), and the Rexfile's own "[WARN] ..." and
# "WARNING: ..." lines on stdout.
sub _task_warnings {
    my ($log) = @_;
    my (%seen, @msgs);
    for my $line (split /\n/, $log) {
        $line =~ s/\e\[[0-9;]*m//g;
        next unless $line =~ /^(?:\[[^\]]*\]\s*)?WARN\s+-\s+(.*\S)/
                 || $line =~ /^\s*\[WARN\]\s+(.*\S)/
                 || $line =~ /^\s*WARNING:\s+(.*\S)/;
        my $m = $1;
        push @msgs, $m unless $seen{$m}++;
    }
    return @msgs;
}

# The distinct messages of Rex's "ERROR - ..." log lines, in order, newline
# separated. The "Error executing task:" header Rex writes first carries no
# diagnosis of its own.
sub _failure_reason {
    my ($log) = @_;
    my (%seen, @msgs);
    for my $line (split /\n/, $log) {
        next unless $line =~ /\bERROR\s+-\s+(.*\S)\s*$/;
        my $m = $1;
        next if $m =~ /^Error executing task:?$/i;
        push @msgs, $m unless $seen{$m}++;
    }
    return join "\n", @msgs;
}

sub _find_rexfile {
    my ($self) = @_;
    return OCP::Share->rexfile->stringify;
}

# Rex writes its lock file next to the Rexfile (Rex::CLI::handle_lock_file,
# unconditionally — even -F only skips the staleness check), so the directory
# holding the Rexfile has to be writable. share/ regularly is not: mounted
# :ro into the container, or installed root-owned through File::ShareDir. Rex
# then dies with "Read-only file system" before running a single task.
#
# The Rexfile is input, the lock file is runtime state; they have no business
# sharing a directory. Run from a private copy instead. That also keeps
# Rexfile.lock out of the working tree, and the copy is self-contained — the
# Rexfile reads no sibling files, its parameters arrive through the
# environment.
sub _rex_workdir {
    my ($self) = @_;
    return $self->{_rex_workdir} ||= File::Temp->newdir(TEMPLATE => 'ocp-rex-XXXXXX', TMPDIR => 1);
}

sub _runtime_rexfile {
    my ($self) = @_;
    return $self->{_runtime_rexfile} if $self->{_runtime_rexfile};

    my $workdir = $self->_rex_workdir;   # File::Temp::Dir, lives as long as $self
    my $source  = path($self->_find_rexfile);
    my $target  = path("$workdir")->child('Rexfile');
    $source->copy($target);

    return $self->{_runtime_rexfile} = "$target";
}

sub install_server {
    my ($self, %opts) = @_;

    my $distribution = $opts{distribution} || 'rke2';
    # Never rotate the token a control plane is already sealed with. RKE2/K3s
    # derive the datastore encryption key from this token at bootstrap and only
    # re-check it at the NEXT start, so minting a fresh one into config.yaml on a
    # re-apply arms a fatal "bootstrap data already found and encrypted with
    # different token" the next time the server restarts -- a latent cluster-down
    # that stays invisible until the reboot (k150). Reuse what the machine
    # already carries; generate only for a server that has none yet.
    my $token = $opts{token}
        || $self->_existing_server_token($distribution)
        || $self->_generate_token();

    # network.pod_cidr (k182): the server's cluster-cidr and Cilium's pool,
    # both from this one value. Empty leaves the Rexfile's fallback in charge.
    my $pod_cidr = $opts{pod_cidr} || '';

    # ocp.yaml cilium: (k210) -- Helm values for install_cilium, left out
    # when there are none so the Rexfile's call stays what it always was.
    my $cilium_values = ref $opts{cilium_helm_values} eq 'HASH' && %{ $opts{cilium_helm_values} }
        ? $opts{cilium_helm_values} : undef;

    my $task = $distribution eq 'k3s' ? 'install_k3s_server' : 'install_rke2_server';

    $self->run_task($task, $self->_server_task_params($token, %opts));

    # Get kubeconfig directly via SSH (more reliable than parsing Rex output)
    my $kubeconfig = $self->fetch_kubeconfig_ssh($distribution);

    # Install Cilium (CNI) - required for nodes to become Ready.
    # Pass the versions explicitly: the Rexfile carries its own constants as a
    # fallback for hand-runs, and those drifted behind OCP::Versions — a fresh
    # cluster came up on the older Cilium and OCP::Drift immediately reported it
    # against its own manifest.
    $self->run_task('install_cilium',
        distribution => $distribution,
        # Where Cilium reaches the API server on k3s, which has no localhost
        # port common to server and agents (k178): the join address, see
        # node_api_host. RKE2 ignores it.
        k8s_service_host => $self->node_api_host,
        pod_cidr         => $pod_cidr,
        ($cilium_values ? (helm_values => $cilium_values) : ()),
        version      => $opts{cilium_version}
            || OCP::Versions->get_component_version('cilium') || '',
        cli_version  => $opts{cilium_cli_version}
            || OCP::Versions->get_component_version('cilium_cli') || '',
        gateway_api_version => $opts{gateway_api_version}
            || OCP::Versions->get_component_version('gateway_api') || '',
    );

    return {
        token      => $token,
        kubeconfig => $kubeconfig,
    };
}

=method install_server

    my $result = $rex->install_server(
        distribution => 'rke2',  # or 'k3s'
        version      => '',      # empty = latest
        token        => '...',   # see below if omitted
        gpu          => 1,       # 0 skips GPU detection entirely
        gpu_driver   => 'host',  # 'operator' leaves the host driver alone
        gpu_toolkit  => 1,       # 0: no operator toolkit, so write CDI specs
        gpu_amd_integrated => 0, # 1: set up an integrated AMD GPU too
        pod_cidr     => '10.42.0.0/16',  # cluster-cidr and Cilium's pool
        cilium_helm_values => { devices => ['enP7s7.30'] },  # optional
        node_ip      => '10.230.30.50',  # optional; or "v4,v6"
        clean_cilium_residue => 1,       # optional; clear Cilium leftovers
        routes       => [ { to => '10.230.30.0/24', via => '10.200.0.1' } ],  # optional
        etcd         => 1,       # optional; OCP::Config->etcd (kubernetes.etcd)
    );

Install Kubernetes control plane. Detects NVIDIA hardware and installs the
driver plus container toolkit unless C<gpu> is false or C<gpu_driver> is
C<operator>.  With C<gpu_toolkit> false (F<ocp.yaml> C<gpu.toolkit: false>)
it also writes the node's CDI specs, which the GPU Operator's toolkit
DaemonSet writes otherwise.  An integrated AMD GPU (the iGPU of a Ryzen CPU
or APU) is set up only with C<gpu_amd_integrated> true (F<ocp.yaml>
C<gpu.amd.integrated: true>); omitted, it is left alone.

C<pod_cidr> becomes the server's C<cluster-cidr> and the cluster pool Cilium
is installed with, on RKE2 and k3s alike. Omitted, the Rexfile falls back to
C<10.42.0.0/16>. A Cilium that already runs keeps the pool it has.

C<cilium_helm_values> (F<ocp.yaml>'s C<cilium:>, merged by
C<OCP::Config-E<gt>cilium_helm_values>) goes to C<install_cilium> as its
C<helm_values>; an empty or missing hash passes none.

C<node_ip> is the address the node registers as its C<InternalIP> (RKE2/K3s
C<node-ip>): one IP, or C<"v4,v6"> for dual-stack, one per family -- only
what the operator asked for (C<control_planes[].node_ip>), never a default.
Pass it on a multi-homed host, where the default route's address -- what
the node registers without it -- may not be reachable from the other nodes.
It goes to the Rexfile as the C<node_ip> task parameter, and from there to
Rex::Rancher, which writes it to C<config.yaml>. Omitted or empty, no
C<node_ip> is passed at all, RKE2/K3s choose the address themselves, and
Rex::Rancher keeps the C<node-ip> the node's C<config.yaml> already holds. A
Rex::Rancher without node_ip support cannot set it: the
task dies before it changes anything on the host. A re-run that changes the
value is a C<[WARN]> from Rex::Rancher, since the node's Cilium agent pod then
needs a restart.

C<clean_cilium_residue> true (C<ocp apply --clean_cilium_residue>) clears
the Cilium datapath state an earlier cluster left on a host without RKE2/K3s,
without a reboot, where the install would refuse the host otherwise
(L<Rex::Rancher::Uninstall/check_cilium_residue> with C<clean>). It goes to
the Rexfile as the task parameter of that name, and only when true. What is
still there afterwards fails the task, asking for a reboot.

C<routes> (k456) is a list of C<{ to =E<gt> CIDR, via =E<gt> IPv4 }>, C<via>
resolved already (L<OCP::Provider::Hetzner/resolve_routes>). It goes to the
Rexfile as the task parameter of that name, which writes the routes into the
node's network configuration before RKE2/K3s start. An empty list removes the
routes an earlier install set; no list leaves the node's routes alone.

C<etcd> (k490, C<OCP::Config-E<gt>etcd>) true has the first K3s server run
on embedded etcd (C<cluster-init>) instead of SQLite. It goes to the Rexfile
as the task parameter of that name, as C<1> or C<0>, and only when given.
RKE2 runs on etcd anyway and gets no C<cluster-init>. A K3s server already set
up on SQLite is not converted: the task says so in a C<[WARN]> and leaves it
on SQLite (L</convert_server_datastore> converts). False or omitted writes
nothing, and a server on etcd keeps its C<cluster-init>.

The tls-san (unless C<tls_san> is given) and the returned kubeconfig's
C<server> are C<advertised_host>. On k3s Cilium reaches the API server at
C<node_api_host> instead, the address agents join the control plane at; it
defaults to C<advertised_host>, which defaults to C<host>.

When C<token> is omitted, an existing cluster's token is B<reused> rather than
regenerated: the machine's on-disk C<server/token> is read first, and a fresh
token is minted only when there is none. RKE2/K3s seal the datastore with this
token at bootstrap and re-check it at the next start, so rotating it on a
re-apply would arm a fatal reconcile failure on the following restart.

Returns hashref with C<token> and C<kubeconfig>.

=cut

# The server task's parameters, from install_server's options: one list for
# install_server and convert_server_datastore, which runs the same install
# (config.yaml is written whole, so a conversion that left an option out would
# drop it from there).
sub _server_task_params {
    my ($self, $token, %opts) = @_;

    # tls_san may be a LIST (every control-plane address, for HA -- k137) or a
    # single value; both travel through run_task's JSON blob unchanged, and the
    # Rexfile emits one "  - <addr>" line per entry. Absent (or an empty list)
    # falls back to the single advertised address, so a lone control plane is
    # exactly as before.
    my $tls_san = $opts{tls_san};
    $tls_san = undef if ref $tls_san eq 'ARRAY' && !@$tls_san;
    $tls_san ||= $self->advertised_host;

    return (
        _node_ip_param($opts{node_ip}),
        _clean_cilium_residue_param($opts{clean_cilium_residue}),
        _routes_param($opts{routes}),
        # kubernetes.etcd (k490), as OCP::Config->etcd gives it: only when the
        # caller says, as 1 or 0. The Rexfile writes cluster-init for the first
        # K3s server only, and never converts one on SQLite.
        (defined $opts{etcd} ? (etcd => $opts{etcd} ? 1 : 0) : ()),
        token             => $token,
        version           => $opts{version} || '',
        tls_san           => $tls_san,
        node_name         => $opts{node_name} || '',
        registry_cache    => $opts{registry_cache}    || '',
        registry_upstream => $opts{registry_upstream} || '',
        registry_name     => $opts{registry_name}     || '',
        hostname          => $opts{hostname} || '',
        domain            => $opts{domain}   || '',
        timezone          => $opts{timezone} || 'UTC',
        locale            => $opts{locale}   || 'en_US.UTF-8',
        ntp               => $opts{ntp}      // 1,
        # Defaults match the Rexfile's own: absent means "do the GPU work".
        gpu               => ($opts{gpu} // 1) ? 1 : 0,
        gpu_driver        => $opts{gpu_driver} || 'host',
        # gpu.toolkit (k223): false has install_nvidia write the CDI specs no
        # operator toolkit writes. Absent means true, as in the Rexfile.
        gpu_toolkit       => ($opts{gpu_toolkit} // 1) ? 1 : 0,
        # gpu.amd.integrated (k253): true has install_amd set up an integrated
        # AMD GPU too. Absent means false, as in the Rexfile.
        gpu_amd_integrated => ($opts{gpu_amd_integrated} // 0) ? 1 : 0,
        # network.pod_cidr (k182). Empty leaves the Rexfile's fallback in charge.
        pod_cidr          => $opts{pod_cidr} || '',
    );
}

# What share/Rexfile's detect_server_datastore prints before the datastore --
# the two cannot import from each other (the Rexfile runs in its own rex
# process), so a change here has to change there too.
our $DATASTORE_MARKER = 'OCP-DATASTORE';

sub server_datastore {
    my ($self, %opts) = @_;
    my $distribution = $opts{distribution} or croak "distribution required (rke2 or k3s)";
    my $result = $self->run_task('detect_server_datastore', distribution => $distribution);
    return $self->datastore_from_output($result->{stdout});
}

sub datastore_from_output {
    my ($class, $out) = @_;
    my ($datastore) = ($out // '') =~ /^\s*\Q$DATASTORE_MARKER\E\s+(etcd|sqlite|none)\s*$/m;
    die "detect_server_datastore printed no $DATASTORE_MARKER line; "
      . "the Rexfile and OCP::Rex do not match\n"
        unless defined $datastore;
    return $datastore eq 'none' ? undef : $datastore;
}

sub convert_server_datastore {
    my ($self, %opts) = @_;
    my $distribution = $opts{distribution} || 'rke2';
    die "Only a K3s server converts its datastore; $distribution always runs on embedded etcd\n"
        unless $distribution eq 'k3s';
    die "convert_server_datastore is for the first K3s server, not one joining $opts{server}\n"
        if $opts{server};

    # The token the server is sealed with, never a fresh one: the conversion
    # restarts the server, and a new token in config.yaml would fail that
    # restart (k150).
    my $token = $opts{token} || $self->_existing_server_token($distribution)
        or die "No cluster token on " . $self->host . " (neither config.yaml nor server/token "
             . "holds one); a K3s server on SQLite would have one. Nothing was changed.\n";

    $self->run_task('convert_k3s_datastore', $self->_server_task_params($token, %opts));
    return 1;
}

=method server_datastore

    my $datastore = $rex->server_datastore(distribution => 'k3s');
    # 'etcd', 'sqlite' or undef

Which datastore the server on C<host> runs on, read only (k490): runs the
Rexfile's C<detect_server_datastore>, which asks
L<Rex::Rancher::Server/server_datastore>. C<undef> when no server is set up
there. RKE2 never answers C<sqlite>. C<distribution> is required. Dies when
the task fails, or when its output carries no answer.

=method datastore_from_output

    my $datastore = OCP::Rex->datastore_from_output($result->{stdout});

The answer in the output of a C<detect_server_datastore> run: C<etcd>,
C<sqlite>, or C<undef> for no server. For a caller that runs the task itself,
such as a drift prober (L<OCP::Role::Cmd/rex_prober>) that hands back
C<run_task>'s result. Dies when the output has no C<OCP-DATASTORE> line
(C<$OCP::Rex::DATASTORE_MARKER>).

=method convert_server_datastore

    $rex->convert_server_datastore(
        distribution => 'k3s',
        # every other option as install_server got it at the bootstrap
    );

Converts the first K3s server on C<host> from SQLite to embedded etcd: the
Rexfile's C<convert_k3s_datastore>, which runs the server install with
C<cluster_init =E<gt> 1> against the SQLite server, K3s' own conversion at
the restart that follows (L<Rex::Rancher::Server/install_server>). It cannot
be undone, and the API server is down while K3s restarts. No confirmation is
asked here; that is the caller's. A server on embedded etcd already is left
alone; a host with no K3s server set up fails the task.

Takes the options of L</install_server> and hands the server task the same
parameters (Cilium is not touched): the install writes C<config.yaml> whole,
so every option the bootstrap passed -- C<tls_san>, C<node_name>, C<node_ip>
and the rest -- has to be passed again, or C<config.yaml> loses it. The token
is C<token> or the one the server is sealed with, never a fresh one; with
neither it dies before anything runs. Dies for any C<distribution> but
C<k3s> and with C<server>. Returns C<1>.

=cut

# --- etcd snapshot (k483) ----------------------------------------------------

# The name a snapshot is saved under: cluster, OCP release and the time, in
# the characters Rex::Rancher::Etcd accepts (A-Z a-z 0-9 . _ -, at most 100,
# starting with a letter or digit). K3s/RKE2 append -NODE-UNIXTS to it.
sub etcd_snapshot_name {
    my ($self, %opts) = @_;
    my $clean = sub {
        my ($v) = @_;
        $v = '' unless defined $v;
        $v =~ s/[^A-Za-z0-9._-]+/-/g;
        $v =~ s/\A[._-]+|[._-]+\z//g;
        return $v;
    };
    my $cluster = $clean->($opts{cluster});
    my $release = $clean->($opts{release});
    die "etcd_snapshot_name needs the cluster's name\n" unless length $cluster;
    die "etcd_snapshot_name needs the OCP release\n"    unless length $release;
    my @t = gmtime($opts{time} // time);
    my $stamp = sprintf '%04d%02d%02dT%02d%02d%02dZ',
        $t[5] + 1900, $t[4] + 1, @t[3, 2, 1, 0];
    # ocp- + -release + -stamp; the cluster's name gives way when it is long
    my $room = 100 - length("ocp--$release-$stamp");
    die "etcd_snapshot_name: the release '$release' leaves no room for the cluster's name\n"
        if $room < 1;
    $cluster = $clean->(substr $cluster, 0, $room) || substr($cluster, 0, 1);
    return "ocp-$cluster-$release-$stamp";
}

sub snapshot_stream_class { 'OCP::Rex::SnapshotStream' }

sub take_etcd_snapshot {
    my ($self, %opts) = @_;
    my $distribution = $opts{distribution}
        or die "take_etcd_snapshot needs distribution (rke2 or k3s)\n";
    my $name = $opts{name}
        or die "take_etcd_snapshot needs name (etcd_snapshot_name)\n";

    # A `to` that is neither a code ref nor an open filehandle dies here,
    # before any task runs.
    my $stream = $self->snapshot_stream_class->new(to => $opts{to});

    my $ran = eval {
        $self->_run_task('etcd_snapshot', {
            distribution => $distribution,
            name         => $name,
            (defined $opts{chunk_size} ? (chunk_size => $opts{chunk_size}) : ()),
        }, stream => sub { $stream->feed($_[0]) });
        1;
    };
    my $task_error = $ran ? undef : ($@ || "Rex task 'etcd_snapshot' failed\n");
    $stream->finish;

    return {
        name   => $name,
        path   => $stream->path,
        size   => $stream->size,
        sha256 => $stream->sha256,
    } if $ran && $stream->complete && $stream->deleted && !$stream->sink_error;

    # What went wrong, the task's own word first. A task that worked while
    # the stream did not means the Rexfile and this class do not match.
    my @why;
    push @why, "$task_error" if defined $task_error;
    push @why, 'The snapshot stream is broken: ' . $stream->error . "\n" if $stream->error;
    push @why, 'Writing the snapshot failed: ' . $stream->sink_error if $stream->sink_error;
    push @why, "The etcd_snapshot task finished without delivering the whole snapshot "
             . "and its deletion; the Rexfile and OCP::Rex do not match\n"
        unless @why;
    $_ .= "\n" for grep { !/\n\z/ } @why;

    my $left = defined $stream->path && !$stream->deleted ? $stream->path : undef;
    die OCP::Rex::SnapshotFailed->new(
        host         => $self->host,
        discard      => $stream->discard,
        received     => $stream->received,
        left_on_host => $left,
        text         => join('', @why)
          . ($stream->discard
              ? "Discard what was received (" . $stream->received . " bytes): it is not the snapshot.\n"
              : "The snapshot arrived whole and verified (" . $stream->size . " bytes, sha256 "
                . $stream->sha256 . ").\n")
          . (defined $left
              ? "The snapshot file $left may still be on " . $self->host
                . ", with every Secret of the cluster in plaintext: remove it there with\n  "
                . "$distribution etcd-snapshot delete --etcd-s3=false " . (split m{/}, $left)[-1] . "\n"
              : ''),
    );
}

=method etcd_snapshot_name

    my $name = OCP::Rex->etcd_snapshot_name(
        cluster => $config->name,
        release => OCP->VERSION,
        time    => time,              # optional, default now
    );
    # ocp-mycluster-0.123-20261215T130405Z

The name L</take_etcd_snapshot> saves a snapshot under: the cluster's name,
the OCP release and the time (UTC), cut to what Rex::Rancher::Etcd accepts --
other characters become C<->, the cluster's name is shortened to keep the
whole at 100. RKE2/K3s append C<-NODE-UNIXTS> to the file name. Dies without
C<cluster> or C<release>.

=method take_etcd_snapshot

    my $got = $rex->take_etcd_snapshot(
        distribution => 'rke2',          # or k3s; required
        name         => $name,           # required, see etcd_snapshot_name
        to           => sub { $age->add($_[0]) },   # or an open filehandle
        chunk_size   => 1048576,         # optional, bytes per SSH round trip
    );
    # { name => ..., path => '/var/lib/rancher/rke2/server/db/snapshots/NAME-NODE-TS',
    #   size => 73748512, sha256 => '9f86d081...' }

Takes an etcd snapshot on C<host>, the first control plane, brings it here
and deletes it there, in that order (k483): the Rexfile's C<etcd_snapshot>,
which runs L<Rex::Rancher::Etcd/save_etcd_snapshot>, then
L<Rex::Rancher::Etcd/fetch_etcd_snapshot> and then
L<Rex::Rancher::Etcd/delete_etcd_snapshot> -- the delete also when the fetch
failed, because the snapshot holds every Secret in plaintext.

The bytes reach C<to> as they arrive, chunk by chunk, raw: a code ref is
called with each chunk (never an empty one), a filehandle is printed to. They
travel on a pipe of their own, file descriptor 3 of the rex child
(L<OCP::Rex::SnapshotStream>), never on its stdout or stderr and never
through a file. What happens to them is C<to>'s business: the caller encrypts
them before anything touches disk. Size and sha256 are checked twice: by the
library against the host's file, and here against what C<to> got.

Returns the C<name>, the C<path> the snapshot had on the host (it is gone
now), its C<size> in bytes and its C<sha256> (hex), only when all of it
arrived, verified, and the file on the host was deleted.

Dies before any task runs without C<distribution> or C<name>, or with a C<to>
that is neither. Otherwise dies with an C<OCP::Rex::SnapshotFailed> (below) that
says what to do with what C<to> received: the save refused (K3s on SQLite,
no embedded etcd on the host -- the task names C<kubernetes.etcd> and
C<ocp update> for the first), the fetch failed or C<to> died (then
C<discard> is true), or the delete failed after a complete fetch (then
C<discard> is false and C<left_on_host> names the file).

The error, an C<OCP::Rex::SnapshotFailed>, stringifies to its message and has:

=over

=item C<discard>

C<1> when what C<to> received is not the whole, verified snapshot: throw it
away. C<0> only when the snapshot arrived complete and only the delete on the
host failed.

=item C<left_on_host>

The path of the snapshot file on the host when it may still be there (saved,
not reported deleted), else C<undef>. The message carries the command that
removes it.

=item C<received>

Bytes handed to C<to>.

=item C<host>, C<text>

=back

=cut

sub fetch_kubeconfig_ssh {
    my ($self, $distribution) = @_;

    my $path = Rex::Rancher::Distribution->new_for($distribution || 'rke2')->kubeconfig;

    my $result = $self->_ssh->run("cat $path");

    if ($result->{exit}) {
        die "Failed to fetch kubeconfig from $path on ${\$self->host}\n" .
            "Error: $result->{stderr}\n" .
            "The kubeconfig file may not exist yet. RKE2/K3s installation might still be in progress.\n";
    }

    # Point the kubeconfig `server` at the advertised address, not the transport.
    # The file is fetched over SSH to $self->host (127.0.0.1 for the local
    # provider), but a kubeconfig pinned to 127.0.0.1 only works from the machine
    # itself. advertised_host defaults to host, so this is a no-op everywhere
    # except the local provider, where it is the routable IP (k138). The rewrite
    # is Rex::Rancher's (rex-rancher k73): https://127.0.0.1:PORT and
    # https://[::1]:PORT, an IPv6 address bracketed.
    my $kubeconfig = Rex::Rancher::Server::patch_kubeconfig_server(
        $result->{stdout}, $self->advertised_host);

    # The cluster CA stays, so every reader verifies the API server (k500):
    # advertised_host is one of the tls-san entries install_server hands the
    # server (and 127.0.0.1, the local provider's fallback, is in every
    # RKE2/K3s certificate), so no tls-server-name is needed either.
    return $kubeconfig;
}

=method fetch_kubeconfig_ssh

    my $kubeconfig = $rex->fetch_kubeconfig_ssh('rke2');

The server's admin kubeconfig, read over SSH from where the distribution
writes it (L<Rex::Rancher::Distribution/kubeconfig>), with C<server> pointed at
C<advertised_host> (L<Rex::Rancher::Server/patch_kubeconfig_server>). The
cluster CA (C<certificate-authority-data>) is kept, so a client verifies the
API server against it: C<advertised_host> is in the server certificate, as
one of the tls-san entries. C<install_server> returns it as C<kubeconfig>.

=cut

sub install_agent {
    my ($self, %opts) = @_;

    my $distribution = $opts{distribution} || 'rke2';
    my $server = $opts{server} or croak "server URL required";
    my $token = $opts{token} or croak "token required";
    my $version = $opts{version} || '';
    my $node_name = $opts{node_name} || '';

    my $registry_cache    = $opts{registry_cache}    || '';
    my $registry_upstream = $opts{registry_upstream}  || '';
    my $registry_name     = $opts{registry_name}      || '';

    my $hostname = $opts{hostname} || '';
    my $domain   = $opts{domain}   || '';
    my $timezone = $opts{timezone} || 'UTC';
    my $locale   = $opts{locale}   || 'en_US.UTF-8';
    my $ntp      = $opts{ntp}      // 1;

    my $gpu        = $opts{gpu}        // 1;
    my $gpu_driver = $opts{gpu_driver} || 'host';
    # gpu.toolkit (k223): false has install_nvidia write the CDI specs no
    # operator toolkit writes. Absent means true, as in the Rexfile.
    my $gpu_toolkit = $opts{gpu_toolkit} // 1;
    # gpu.amd.integrated (k253): true has install_amd set up an integrated
    # AMD GPU too. Absent means false, as in the Rexfile.
    my $gpu_amd_integrated = $opts{gpu_amd_integrated} // 0;

    my $task = $distribution eq 'k3s' ? 'install_k3s_agent' : 'install_rke2_agent';

    $self->run_task($task,
        _node_ip_param($opts{node_ip}),
        _clean_cilium_residue_param($opts{clean_cilium_residue}),
        _routes_param($opts{routes}),
        server            => $server,
        token             => $token,
        version           => $version,
        node_name         => $node_name,
        registry_cache    => $registry_cache,
        registry_upstream => $registry_upstream,
        registry_name     => $registry_name,
        hostname          => $hostname,
        domain            => $domain,
        timezone          => $timezone,
        locale            => $locale,
        ntp               => $ntp,
        gpu               => $gpu ? 1 : 0,
        gpu_driver        => $gpu_driver,
        gpu_toolkit       => $gpu_toolkit ? 1 : 0,
        gpu_amd_integrated => $gpu_amd_integrated ? 1 : 0,
    );

    return 1;
}

=method install_agent

    $rex->install_agent(
        distribution => 'rke2',
        server       => 'https://cp-ip:9345',
        token        => '...',
        node_ip      => '10.230.30.50',  # optional; or "v4,v6"
        clean_cilium_residue => 1,       # optional; clear Cilium leftovers
        routes       => [ { to => '10.230.30.0/24', via => '10.200.0.1' } ],  # optional
    );

Join node to cluster as worker. C<node_ip> is the address the agent
registers by, as for L</install_server>; omitted or empty, none is passed,
and the Rexfile has Rex::Rancher take the node-ip from the host's route to
C<server> (C<node_ip_from_route>), as on every join.
C<clean_cilium_residue> and C<routes> as for L</install_server>.

=cut

# node_ip as a task parameter (k254), only when the operator asked for one
# (there is no default), or nothing: absent stays absent, so the Rexfile hands
# Rex::Rancher no node_ip and the distribution's own choice -- or, on a
# re-run, the node-ip config.yaml already holds -- stands.
sub _node_ip_param {
    my ($node_ip) = @_;
    return defined $node_ip && length $node_ip ? (node_ip => $node_ip) : ();
}

# clean_cilium_residue as a task parameter (k406), only when it is asked for:
# the install task then clears Cilium's leftover datapath state without a
# reboot instead of refusing the host (the Rexfile's _cilium_residue_check).
sub _clean_cilium_residue_param {
    my ($clean) = @_;
    return $clean ? (clean_cilium_residue => 1) : ();
}

# routes as a task parameter (k456): a list of { to, via } with via an
# address already (OCP::Provider::Hetzner::resolve_routes), passed whenever
# the caller passes a list -- an empty one too: it has the install task
# remove the routes OCP set on the node before. No list, no parameter, and
# the install task leaves the node's routes alone.
sub _routes_param {
    my ($routes) = @_;
    return ref $routes eq 'ARRAY' ? (routes => [ map { +{ to => $_->{to}, via => $_->{via} } } @$routes ]) : ();
}

# The cluster token a control plane is already sealed with, read straight off
# the machine, or undef when there is none. install_server reuses this instead
# of minting a new token so a re-apply against an existing cluster never rotates
# it (k150) -- see the comment there for why a rotation is a latent cluster-down.
# A brand-new server has no such file: `cat` exits non-zero, this returns undef,
# and the caller generates a token exactly as before. Wrapped in eval and
# tolerant of an unreachable host on purpose -- a failed read must degrade to
# "no existing token", never abort the install with the token half-decided.
#
# The file is read verbatim (only trailing whitespace trimmed): RKE2/K3s write
# the very value they seal the datastore with here, so handing it back as the
# config `token:` reproduces the same encryption key.
sub _existing_server_token {
    my ($self, $distribution) = @_;
    $distribution ||= 'rke2';

    my $dir = $distribution eq 'k3s' ? 'k3s' : 'rke2';

    # The token the server was started with is the one in its config.yaml.
    # server/token holds the same secret in RKE2's long form
    # (K10<ca-hash>::server:<secret>), so handing that on would rewrite
    # config.yaml and restart a server for nothing (k200: the fresh bootstrap
    # writes OCP's 48-character token, the next re-bootstrap wrote the long
    # form over it). server/token is the fallback for a config.yaml without one.
    my $config = eval { $self->_ssh->run("cat /etc/rancher/$dir/config.yaml") };
    if ($config && !$config->{exit}) {
        my $doc = eval {
            local $YAML::XS::Boolean = 'JSON::PP';
            YAML::XS::Load($config->{stdout} // '');
        };
        my $token = ref $doc eq 'HASH' ? $doc->{token} : undef;
        return "$token" if defined $token && !ref $token && length $token;
    }

    my $path = "/var/lib/rancher/$dir/server/token";

    my $result = eval { $self->_ssh->run("cat $path") };
    return undef unless $result && !$result->{exit};

    my $token = $result->{stdout} // '';
    $token =~ s/\s+\z//;
    return length $token ? $token : undef;
}

sub _generate_token {
    my ($self) = @_;


    my $bytes = '';
    open my $fh, '<', '/dev/urandom' or croak "Can't open /dev/urandom: $!";
    read $fh, $bytes, 48;
    close $fh;
    my $token = MIME::Base64::encode_base64($bytes, '');
    $token =~ tr/+\///d;
    return substr($token, 0, 48);
}

{
    # The error of take_etcd_snapshot, like OCP::SSH::HostKeyChanged.
    package # hide from PAUSE
        OCP::Rex::SnapshotFailed;
    use overload '""' => sub { $_[0]{text} }, fallback => 1;

    sub new          { my ($class, %args) = @_; return bless {%args}, $class }
    sub text         { $_[0]{text} }
    sub host         { $_[0]{host} }
    sub discard      { $_[0]{discard} ? 1 : 0 }
    sub received     { $_[0]{received} // 0 }
    sub left_on_host { $_[0]{left_on_host} }
}

1;

__END__

=head1 SYNOPSIS

    use OCP::Rex;

    my $rex = OCP::Rex->new(
        host     => '1.2.3.4',
        key_file => '/path/to/id_ed25519',
    );

    # Install RKE2 server
    my $result = $rex->install_server(
        distribution => 'rke2',
        version      => 'v1.31.3+rke2r1',
    );

    print "Token: $result->{token}\n";
    print "Kubeconfig: $result->{kubeconfig}\n";

    # Install agent
    $rex->install_agent(
        distribution => 'rke2',
        server       => 'https://1.2.3.4:9345',
        token        => $result->{token},
    );

=head1 DESCRIPTION

OCP::Rex wraps Rex tasks defined in the Rexfile, providing a clean Perl API
for Kubernetes cluster bootstrapping.

=head2 Host keys

Rex connects through Rex::LibSSH, which verifies the host key against
C<known_hosts> (default: L<OCP::KnownHosts/default_file>, the same file
L<OCP::SSH> uses) and refuses a host it cannot find there. libssh cannot record
a key itself, so C<run_task> first contacts a host the file does not know yet
through L<OCP::SSH/learn_host_key>, which trusts it on first use; a known host
goes straight to Rex. The file reaches the Rexfile as C<OCP_KNOWN_HOSTS>. A
refused changed key fails the task with the C<ssh-keygen -R> command that
removes the stale entry.
