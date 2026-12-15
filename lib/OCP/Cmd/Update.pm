package OCP::Cmd::Update;
# ABSTRACT: Update cluster components to current OCP version

use Moo;
use MooX::Cmd;
use MooX::Options;
use OCP::Choices;
use OCP::ClusterObject ();
use OCP::Cmd::Apply::Bootstrap ();
use OCP::Cmd::Apply::K8s ();
use OCP::Config;
use OCP::Drift;
use OCP::ErrorLine ();
use OCP::Versions;
use OCP::Rex;
use OCP::Secrets ();
use OCP;
use Term::ANSIColor qw(colored);

with 'OCP::Role::Cmd';
with 'OCP::Role::Cmd::Confirm';
with 'OCP::Role::Cmd::ClusterLock';

option dry_run => (
    is      => 'ro',
    short   => 'n',
    doc     => 'Show what would be updated without making changes',
);

option component => (
    is      => 'ro',
    format  => 's',
    short   => 'c',
    doc     => 'Update only specific component (e.g. cilium, cert_manager)',
);

option force => (
    is      => 'ro',
    short   => 'f',
    doc     => 'Force update even if versions match',
);

# The conversion of a K3s server from SQLite to embedded etcd (k490) is asked
# at a terminal; --yes answers that question from a script. It answers no
# other: manual steps still need a person at a terminal (k303).
option yes => (
    is  => 'ro',
    doc => 'Convert a K3s server from SQLite to embedded etcd without asking',
);

# What update reads of ocp.yaml, declared as its spec_paths: OCP::Role::Cmd
# refuses their lines, validate()'s own, before the plan is printed and
# before any component runs (k400). Each accessor refused on its own when it
# was reached, so update upgraded cert-manager first and then said "Failed to
# update cilium: cilium: must be a mapping" with the cluster half updated
# (k394).
#
# The plan reads the distribution and its version (kubernetes), nocert and
# gpu.enabled; the question names the cluster; the Rex remedies reach the
# first control plane (cluster_status: its public_ip, host and name; the key
# by its provider, and ssh: for the bootstrap key in dev mode:
# first_control_plane_spec_paths, k401) and hand Cilium its values (cilium:)
# and the pod network (network.pod_cidr). Not network.lb_pool or network.l2,
# which update does not read.
#
# On a K3s cluster, without --component, update reads the datastore and may
# convert it (k490): the conversion runs the server install again with the
# bootstrap's options (OCP::Cmd::Apply::Bootstrap::server_install_opts), which
# read every control plane (the tls-san), registry:, system: and api_endpoint
# besides.
sub spec_paths {
    my ($self, $config) = @_;
    return (
        'name', 'kubernetes', 'nocert', 'gpu',
        $self->first_control_plane_spec_paths,
        'cilium', 'network', 'network.pod_cidr',
        ($self->_reads_datastore($config)
            ? ('control_planes[*]', 'registry', 'system', 'api_endpoint') : ()),
    );
}

# Whether this run reads the datastore of the first server (k490): a K3s
# cluster, as the raw ocp.yaml says -- spec_paths runs before validate()'s
# lines are refused, and never dies on a shape --, and no --component, which
# limits the run to that one component.
sub _reads_datastore {
    my ($self, $config) = @_;
    return 0 if ref $self && $self->component;
    my $k8s  = $config ? $config->spec->{kubernetes} : undef;
    my $dist = ref $k8s eq 'HASH' ? $k8s->{dist} : undef;
    return defined $dist && !ref $dist && $dist eq 'k3s' ? 1 : 0;
}

sub execute {
    my ($self, $args_ref, $chain_ref) = @_;

    my $file = $self->ocp->config;
    unless (-f $file) {
        die "Config file '$file' not found. Run 'ocp init' first.\n";
    }

    my $config = OCP::Config->new(file => $file);

    # The OCP release the cluster runs is recorded in the cluster, in its
    # object (OCPCluster ocp-system/cluster, k480), not in a gitignored
    # .ocp/status.yaml only one checkout has. Three answers, never merged: a
    # stamp to update from; no object or no stamp, which one `ocp apply`
    # fixes; and no answer at all, which says nothing about the stamp.
    die "Cluster not yet deployed. Run 'ocp apply' first.\n"
        unless $config->cluster_exists;

    my $current_version = $self->_recorded_release($config);
    my $target_version = $OCP::VERSION;

    # Compared as releases, not as text: '0.01' and '0.010' are the same
    # release (k487). update is the one bridge from an older release to this
    # one; a newer cluster it would roll back to older pins and stamp older,
    # and a stamp that is no release it cannot place: both refused before the
    # plan, whatever --force says.
    my $relation = OCP::Versions->release_relation($current_version, $target_version);
    die OCP::Versions->invalid_release_refusal($current_version) if $relation eq 'invalid';
    die OCP::Versions->newer_cluster_refusal($current_version, $target_version)
        if $relation eq 'newer';

    print "Current OCP Version: $current_version\n";
    print "Target OCP Version:  $target_version\n\n";

    # The K3s datastore (k490), read on the first server before the plan: on
    # SQLite with kubernetes.etcd: true it is a conversion this run plans; on
    # embedded etcd with kubernetes.etcd: false the run is refused here.
    my $convert = $self->_datastore_conversion($config);

    # Components move only between releases, or with --force.
    my $components = !($relation eq 'same' && !$self->force);
    unless ($components || $convert) {
        print "✓ Already up to date.\n";
        return 0;
    }

    # Get version manifests
    my $current_manifest = OCP::Versions->get_versions($current_version);
    my $target_manifest = OCP::Versions->get_versions($target_version);

    unless ($target_manifest) {
        # $target_version is $OCP::VERSION — this OCP's own version, never
        # something the operator typed. So the hint is always true here: the
        # only way to reach this line is an OCP.pm bumped without a matching
        # entry in OCP::Versions, and saying so is more use than saying the
        # version is unknown (k103).
        die OCP::Choices::unknown('OCP version', $target_version,
            [ OCP::Versions->known_versions ],
            hint => "This OCP reports version $target_version, and"
                  . " OCP::Versions carries no component manifest for it.\n",
        );
    }

    my $current_comps = $current_manifest->{components} // {};
    my $target_comps = $target_manifest->{components};

    # Determine what needs updating
    my @updates;
    my $selected = $self->component;

    # k113: --component TYPO used to skip every iteration of the loop
    # below, fall through with @updates empty, and reach the
    # "All components up to date" branch as if nothing had happened. Refuse
    # here instead — same shape `ocp quatschkommando` answers in (k67,
    # k103). Without this guard, a typo is indistinguishable from a real
    # no-op: same line, same exit 0.
    die OCP::Choices::unknown('component', $selected, [ sort keys %$target_comps ])
        if $selected && !exists $target_comps->{$selected};

    for my $comp ($components ? sort keys %$target_comps : ()) {
        # Skip if specific component requested and this isn't it
        next if $selected && $comp ne $selected;

        my $current = $current_comps->{$comp} // 'not installed';
        my $target = $target_comps->{$comp};

        if ($current ne $target || $self->force) {
            push @updates, {
                component => $comp,
                from      => $current,
                to        => $target,
            };
        }
    }

    unless (@updates) {
        print $components ? "✓ All components up to date.\n" : "✓ Components already up to date.\n";
        return 0 unless $convert;
    }

    # Decide every component's outcome before anything runs (k165), so the
    # plan printed below, a --dry-run and a refusal all tell the same story.
    my %planned = map { $_->{component} => 1 } @updates;
    $_->{plan} = $self->_plan_component($config, $_, \%planned) for @updates;

    # Show update plan
    if (@updates) {
        print "Updates planned:\n";
        for my $update (@updates) {
            printf("  %-20s %s -> %s  (%s)\n",
                $update->{component},
                $update->{from},
                $self->_paint(\*STDOUT, $update->{to}, 'green'),
                $self->_plan_label($update->{plan}),
            );
        }
        print "\n";
    }

    # The conversion, with what it costs (k490).
    if ($convert) {
        print "Datastore conversion planned (kubernetes.etcd: true):\n";
        printf("  %-20s SQLite -> %s\n", $convert->{name},
            $self->_paint(\*STDOUT, 'embedded etcd', 'green'));
        print $self->_paint(\*STDOUT, '  '.$self->_datastore_outage."\n", 'yellow'), "\n";
    }

    # The breaking changes of every release between the cluster's and this
    # one, oldest first, each with its manual steps (k487). Only for a
    # cluster behind this release, and only when its components move: there
    # is nothing between otherwise.
    my @between = $relation eq 'older' && @updates
        ? OCP::Versions->breaks_between($current_version, $target_version)
        : ();
    # Grouped per release, each break's manual steps under it.
    if (@between) {
        print $self->_paint(\*STDOUT, "⚠️  BREAKING CHANGES:\n", 'yellow bold');
        for my $release (@between) {
            print $self->_paint(\*STDOUT, "  OCP $release->{release}:\n", 'yellow');
            for my $break (@{ $release->{breaks} }) {
                print $self->_paint(\*STDOUT, "    - $break->{what}\n", 'yellow');
                print $self->_paint(\*STDOUT, "        manual step: $_\n", 'yellow')
                    for @{ $break->{steps} };
            }
        }
        print "\n";
    }

    my $manual_steps = 0;
    $manual_steps += @{ $_->{steps} } for map { @{ $_->{breaks} } } @between;
    print $self->_paint(\*STDOUT, "⚠️  MANUAL STEPS REQUIRED: $manual_steps, listed above.\n\n", 'yellow bold')
        if $manual_steps;

    # A refusal stops the run before anything changes: half an update plus an
    # unstamped status is harder to reason about than none. Every refusal
    # says what to do instead, and --component still reaches the rest.
    my @refused = grep { $_->{plan}{action} eq 'refuse' } @updates;
    if (@refused) {
        print STDERR $self->_paint(\*STDERR, "✗ $_->{component}: ", 'red').$_->{plan}{note} for @refused;
        print STDERR "Nothing was changed. 'ocp update --component NAME' updates"
                   . " the other components on their own.\n";
        return 1;
    }

    # Dry-run exit
    if ($self->dry_run) {
        print $self->_paint(\*STDOUT, "Dry-run mode. No changes made.\n", 'cyan');
        print "Run without --dry-run to apply updates.\n";
        return 0;
    }

    # Manual steps need a person who has read them: a yes at a terminal, the
    # way `ocp destroy` asks (k303). A piped y used to confirm here. There is
    # no switch that confirms without a terminal -- --force means "even if
    # the versions match" -- so the refusal names none.
    if ($manual_steps) {
        unless ($self->confirmed(
            question => 'Manual steps required. Continue?',
            action   => "updating cluster '".$config->name."' with manual steps",
        )) {
            print STDERR "Aborted; nothing was changed.\n";
            return 1;
        }
    }

    # The conversion cannot be undone and takes the API down while K3s
    # restarts (k490): a yes at a terminal, or --yes. Without either nothing
    # is read from STDIN and nothing changes.
    if ($convert) {
        unless ($self->yes || $self->confirmed(
            question => 'The K3s server '.$convert->{name}.' runs on SQLite; kubernetes.etcd: true'
                      . " converts it to embedded etcd.\n"
                      . $self->_datastore_outage."\n"
                      . 'Convert it now?',
            action   => 'converting the K3s server '.$convert->{name}.' to embedded etcd',
            switch   => '--yes',
        )) {
            print STDERR "Aborted; nothing was changed.\n";
            return 1;
        }
    }

    # The cluster lock (k481) before the first write, held until execute
    # ends. After the dry run, which changes nothing, and after the question:
    # a person reading the manual steps keeps nobody else waiting. A run that
    # finds it held dies with the holder named, nothing changed.
    $self->_take_cluster_lock($self->_k8s_api($config), 'update');

    # The plan was made from the stamp read before the lock; another run may
    # have moved it since (k487). Read once more under the lock: moved, the
    # plan is stale, and nothing was changed yet.
    my $now = $self->_recorded_release($config);
    die "Another run changed the cluster's release while this one planned: it records"
      . " OCP $now now, the plan was made from $current_version.\n"
      . "Run 'ocp update' again. Nothing was changed.\n"
        unless OCP::Versions->release_relation($now, $current_version) eq 'same';

    # Perform updates
    print "\nStarting updates...\n\n";

    # The conversion first: the component updates after it find the API up
    # again (the conversion waits for it), and a failed one stops the run
    # before any component moved.
    if ($convert) {
        print 'Converting the K3s server '.$convert->{name}." to embedded etcd...\n";
        unless (eval { $self->_convert_datastore($config); 1 }) {
            print STDERR $self->_paint(\*STDERR, '✗ ', 'red')
                . 'Failed to convert the K3s server '.$convert->{name}.' to embedded etcd: '
                . OCP::ErrorLine::cause_line($@)."\n"
                . (@updates ? "No component was updated.\n" : '');
            return 1;
        }
        print $self->_paint(\*STDOUT, '✓ The K3s server '.$convert->{name}." runs on embedded etcd.\n", 'green');
        unless (@updates) {
            print "\n";
            print $self->_paint(\*STDOUT, "✓ All updates completed successfully.\n", 'green bold');
            return 0;
        }
    }

    for my $update (@updates) {
        eval {
            $self->_update_component($config, $update);
        };
        if ($@) {
            print STDERR $self->_paint(\*STDERR, "✗ Failed to update $update->{component}: $@", 'red');
            return 1;
        }
    }

    # Every component is done; only now does the cluster record the release
    # (status.release.ocpVersion). A failed record is no success: the next
    # `ocp update` plans from the old release again.
    eval { $self->_cluster_object($config)->stamp_release($target_version); 1 } or do {
        my $err = OCP::ErrorLine::cause_line($@);
        print STDERR $self->_paint(\*STDERR, '✗ ', 'red')
            . "The components were updated, but recording OCP version $target_version"
            . " in the cluster object failed: $err\n"
            . "Run 'ocp update' again; it plans from the release the cluster still records.\n";
        return 1;
    };

    print "\n";
    print $self->_paint(\*STDOUT, "✓ All updates completed successfully.\n", 'green bold');
    print "Cluster is now at OCP version $target_version.\n";

    my @by_apply = map { $_->{component} }
                   grep { $_->{plan}{action} eq 'apply' } @updates;
    print "Run 'ocp apply' to roll out: ".join(', ', @by_apply).".\n"
        if @by_apply;

    return 0;
}

# Components whose version lives in a manifest `ocp apply` generates and
# re-applies: a pin bump changes the manifest hash and apply rolls it out
# (OCP::Drift marks NFD and the GPU operator self_healing for the same
# reason). No Rex task upgrades them, so ocp update leaves them to apply.
# The AMD GPU stack (k249) is the same shape: apply deploys it at the pinned
# images through Rex::Rancher::K8s, hash-reconciled like the GPU operator
# (k251), and no Rex task upgrades it. Like the NVIDIA stack it sits behind
# gpu.enabled.
our %APPLIED_BY_APPLY = map { $_ => 1 } qw(
    nfd gpu_operator nvidia_toolkit nvidia_driver
    nvidia_device_plugin dcgm_exporter nvidia_dcgm
    amd_device_plugin amd_dra_driver amd_metrics_exporter
    registry
);

our %DIST_UPGRADE_DOCS = (
    rke2 => 'https://docs.rke2.io/upgrade/basic_upgrade',
    k3s  => 'https://docs.k3s.io/upgrades',
);

# What ocp update does with one component of the plan (k165). Before, a
# component without an _update_<comp> method fell back to a Rex task
# update_<comp> the Rexfile mostly did not have, and the distribution
# updaters ran whatever the cluster's distribution was. Now every component
# gets one of
#
#   { action => 'rex',    task => ... }  run that Rex task on the control plane
#   { action => 'skip',   note => ... }  nothing to do here, and why
#   { action => 'apply',  note => ... }  `ocp apply` rolls the new pin out
#   { action => 'refuse', note => ... }  ocp update will not do this, and what
#                                        to do instead (ends in a newline)
#
# $planned holds the components in this run: what moves with Cilium needs to
# know whether Cilium moves.
sub _plan_component {
    my ( $self, $config, $update, $planned ) = @_;
    my $comp = $update->{component};
    my $dist = $config->distribution;

    if ($DIST_UPGRADE_DOCS{$comp}) {
        return { action => 'skip', note => 'not relevant for '.$dist }
            unless $comp eq $dist;
        # OCP::Drift::distribution_drift measures against the same value: an
        # explicit version in ocp.yaml wins over the manifest pin.
        return { action => 'skip',
                 note   => 'ocp.yaml pins kubernetes.version ('.$config->version.')' }
            if length $config->version;
        return { action => 'skip', note => 'pin unchanged; ocp update does not reinstall '.$comp }
            if $update->{from} eq $update->{to};
        return { action => 'refuse', note =>
            'the pin moved '.$update->{from}.' -> '.$update->{to}.', and ocp update'
          . " does not upgrade the Kubernetes distribution in place:\n"
          . "  that is a node-by-node upgrade. Upgrade the nodes by hand ("
          . $DIST_UPGRADE_DOCS{$comp}.")\n"
          . "  and record the version they run as kubernetes.version in ocp.yaml,"
          . " then run 'ocp update' again.\n" };
    }

    return { action => 'rex', task => 'upgrade_cilium' } if $comp eq 'cilium';

    # upgrade_cilium installs the CLI (remedy_pins), and there is no task
    # that installs it alone.
    if ($comp eq 'cilium_cli') {
        return { action => 'skip', note => 'installed with cilium' } if $planned->{cilium};
        return { action => 'skip', note =>
            "moves with cilium; 'ocp update --component cilium --force' refreshes it" };
    }

    # upgrade_cilium applies the CRD bundle as well (k160); running
    # update_gateway_api after it would only bounce the operator again.
    if ($comp eq 'gateway_api') {
        return { action => 'skip', note => 'applied with cilium' } if $planned->{cilium};
        return { action => 'rex', task => 'update_gateway_api' };
    }

    if ($comp eq 'cert_manager') {
        return { action => 'skip', note => 'cert-manager is disabled (nocert)' }
            if $config->no_cert;
        return { action => 'api', task => 'upgrade_cert_manager' };
    }

    if ($APPLIED_BY_APPLY{$comp}) {
        return { action => 'skip', note => 'GPU stack is off (gpu.enabled: false)' }
            if $comp ne 'nfd' && $comp ne 'registry' && !$config->gpu_enabled;
        return { action => 'apply', note => "rolled out by 'ocp apply' (it re-applies the manifest)" };
    }

    # A component added to OCP::Versions without a line here: refuse rather
    # than guess a task name.
    return { action => 'refuse', note =>
        "ocp update has no updater for this component.\n"
      . "  Run 'ocp apply', which reconciles what it can, and check 'ocp status'.\n" };
}

sub _plan_label {
    my ( $self, $plan ) = @_;
    return $plan->{action} eq 'rex'    ? 'via '.$plan->{task}
         : $plan->{action} eq 'api'    ? 'via the cluster API ('.$plan->{task}.')'
         : $plan->{action} eq 'apply'  ? 'via ocp apply'
         : $plan->{action} eq 'refuse' ? 'refused, see below'
         :                               'skip: '.$plan->{note};
}

sub _update_component {
    my ($self, $config, $update) = @_;

    my $comp = $update->{component};
    my $version = $update->{to};
    my $plan = $update->{plan}
        // $self->_plan_component($config, $update, { $comp => 1 });

    unless ($plan->{action} eq 'rex' || $plan->{action} eq 'api') {
        # execute stops on refusals before this runs; a direct caller gets
        # one as the error it is.
        die $plan->{note} if $plan->{action} eq 'refuse';
        print "- $comp: $plan->{note}\n";
        return;
    }

    print "Updating $comp to $version...\n";
    if ($plan->{action} eq 'api') {
        $self->_update_via_api($config, $comp, $version, $plan->{task});
    }
    else {
        $self->_update_via_rex($config, $comp, $version, $plan->{task});
    }

    # Recorded in the cluster object (status.release.components): what was
    # rolled out, never what runs -- that is read from the cluster.
    eval { $self->_cluster_object($config)->set_component($comp, $version); 1 }
        or die "$comp is at $version, but recording that in the cluster object failed: "
             . OCP::ErrorLine::cause_line($@)."\n";

    print $self->_paint(\*STDOUT, "✓ $comp updated to $version\n", 'green');
}

# Both Rex paths below reach the control plane over SSH, and both used to
# hand Rex $config->ssh_private_key_path unconditionally. In secure mode that
# file is the wrong answer twice over: the machines trust the ADMIN key, and
# `ocp init` does not even create a bootstrap key there — so `ocp update` on a
# secure cluster could not work at all. OCP::ClusterKey answers the question
# properly; cluster_ssh_key caches it so a multi-component update prompts for
# PIN2 once. k87.
# The API remedies (k198): server-side apply from this machine with the
# project kubeconfig, the way `ocp apply` does -- no SSH key, no PIN2.
# Colour only where a terminal reads it (k226): piped into a file, a CI log or
# a parser, the escape codes are garbage. Asked per channel -- STDOUT can be a
# pipe while STDERR is still the terminal. Same rule as OCP::_report_error's
# "Error:" label.
sub _paint {
    my ($self, $fh, $text, $color) = @_;
    return $self->_on_terminal($fh) ? colored($text, $color) : $text;
}

sub _on_terminal {
    my ($self, $fh) = @_;
    return -t $fh ? 1 : 0;
}

sub _update_via_api {
    my ($self, $config, $component, $version, $task) = @_;

    die "unknown API update $task\n" unless $task eq 'upgrade_cert_manager';

    require OCP::Cmd::Apply::Network;

    OCP::Cmd::Apply::Network::upgrade_cert_manager($self, $self->_k8s_api($config), $version);
}

# The cluster API, from the project's kubeconfig.yaml, built once per command:
# the stamp read, the records and the API remedies share it (one decryption).
sub _k8s_api {
    my ($self, $config) = @_;
    return $self->{_k8s_api} if $self->{_k8s_api};
    my $kubeconfig = OCP::Secrets->new(project_dir => $config->project_dir)->read_kubeconfig
        or die OCP::Secrets->no_kubeconfig_refusal;
    return OCP::Cmd::Apply::K8s::api($self, $kubeconfig);
}

# The override point for tests.
sub _cluster_object {
    my ($self, $config) = @_;
    return $self->{_cluster_object} //= OCP::ClusterObject->new(api => $self->_k8s_api($config));
}

# The OCP release the cluster object records, or a refusal. A 404 (no object,
# or a cluster without the CRD: deployed before k480) and an object without a
# stamp are what one `ocp apply` fixes -- it creates the object, moves what
# an older checkout's .ocp/ files recorded into it, and stamps it. A read that
# fails otherwise is no "not stamped": it dies with its cause and blames no
# stamp.
sub _recorded_release {
    my ($self, $config) = @_;
    my $recorded = eval { $self->_cluster_object($config)->recorded_release };
    if (my $err = $@) {
        die "Could not read the OCP version this cluster records: "
          . OCP::ErrorLine::cause_line($err)."\n"
          . "Nothing was changed.\n";
    }

    my $where = $OCP::ClusterObject::KIND.' '.$OCP::ClusterObject::NAMESPACE.'/'.$OCP::ClusterObject::NAME;
    die "This cluster has no cluster object ($where), so it records no OCP version.\n"
      . "Run 'ocp apply' once to stamp it, then 'ocp update'.\n"
        if $recorded->{state} eq 'absent';
    die "The cluster object ($where) records no OCP version: no 'ocp apply' has finished on it yet.\n"
      . "Run 'ocp apply' once to stamp it, then 'ocp update'.\n"
        unless $recorded->{state} eq 'recorded';

    return $recorded->{version};
}

sub _update_via_rex {
    my ($self, $config, $component, $version, $task) = @_;

    # Same params the drift remedy passes for this task (k163): before, only
    # the version travelled, so cert-manager on k3s ran RKE2's kubectl.
    $self->_first_server_rex($config)->run_task($task,
        %{ OCP::Drift->remedy_params($config, $component, $version) },
    );
}

# The address of the first control plane, where the Rex tasks run. The API
# handle the stamp read built: a Hetzner control plane with no public_ip in
# ocp.yaml is found at the kubeconfig's API server address (k480).
sub _first_server_host {
    my ($self, $config) = @_;
    my $cp_status = $config->cluster_status(api => $self->_k8s_api($config));
    return $cp_status->{public_ip} || die "No control plane IP found\n";
}

# OCP::Rex on the first control plane, with the key it trusts. --verbose shows
# the task's log, as it does for `ocp apply`: a task that succeeded writes none
# otherwise (k226).
sub _first_server_rex {
    my ($self, $config) = @_;
    return OCP::Rex->new(
        host     => $self->_first_server_host($config),
        key_file => $self->cluster_ssh_key($config, reason => 'ocp update')->path,
        verbose  => eval { $self->ocp->verbose } || 0,
    );
}

#### The K3s datastore (k490)

# What the conversion costs, in the plan and in the question.
sub _datastore_outage {
    return 'The K3s server restarts with cluster-init: the API is down briefly while it does,'
         . ' and the conversion cannot be undone.';
}

# Which datastore the first K3s server runs on: 'etcd', 'sqlite', or undef for
# none set up there (OCP::Rex server_datastore, read only). The override point
# for tests.
sub _first_server_datastore {
    my ($self, $config) = @_;
    return $self->_first_server_rex($config)->server_datastore(distribution => 'k3s');
}

# What the run does about the datastore of the first K3s server, decided before
# the plan: a conversion, as { name => NODE }, when it runs on SQLite and
# kubernetes.etcd is true; nothing when the two agree, on RKE2 (always etcd)
# and with --component. kubernetes.etcd false against a server on embedded etcd
# dies: K3s has no way back to SQLite, so the line it can only mean is the
# wrong one.
sub _datastore_conversion {
    my ($self, $config) = @_;
    return unless $self->_reads_datastore($config);

    my $name = $config->control_plane_node_name(0);
    my $datastore;
    eval { $datastore = $self->_first_server_datastore($config); 1 } or do {
        die "Could not read which datastore the K3s server $name runs on: "
          . OCP::ErrorLine::cause_line($@)."\n"
          . "Nothing was changed.\n";
    };
    return unless defined $datastore;

    die "kubernetes.etcd is false, but the K3s server $name runs on embedded etcd, and a cluster"
      . " cannot go back to SQLite: set kubernetes.etcd: true in ocp.yaml. Nothing was changed.\n"
        if $datastore eq 'etcd' && !$config->etcd;

    return unless $datastore eq 'sqlite' && $config->etcd;
    return { name => $name };
}

# The conversion itself (OCP::Rex convert_server_datastore), with the options
# the bootstrap installed the server with (server_install_opts): config.yaml
# is written whole. The first control plane's address is both where Rex
# connects and what it is advertised at, as cluster_status gives it. No
# routes: they are the machine's network configuration, not config.yaml, and
# a server install handed none leaves them as they are.
sub _convert_datastore {
    my ($self, $config) = @_;
    my $rex  = $self->_first_server_rex($config);
    my $host = $rex->host;
    return $rex->convert_server_datastore(
        OCP::Cmd::Apply::Bootstrap::server_install_opts($config,
            advertised => $host,
            cp_ip      => $host,
        ),
    );
}

1;

__END__

=head1 SYNOPSIS

    # Show what would be updated
    ocp update --dry-run

    # Update all components
    ocp update

    # Update only Cilium
    ocp update --component cilium

    # Force update even if versions match
    ocp update --force

    # Convert a K3s cluster to embedded etcd (kubernetes.etcd: true) from a script
    ocp update --yes

=head1 DESCRIPTION

Updates cluster components to the versions bundled with the current OCP CLI
version.

The update process:

1. Compares installed versions with target versions
2. Plans an outcome per component (see L</COMPONENT-SPECIFIC UPDATES>)
3. Shows breaking changes and manual steps if any
4. Stops on STDERR, before any change, if a component is refused
5. Performs updates via Rex tasks and the cluster API
6. Records each updated component and, once all are done, the OCP version in
the cluster object (C<OCPCluster> C<ocp-system/cluster>, L<OCP::ClusterObject>)

The current OCP version is the one the cluster object records
(C<status.release.ocpVersion>), so C<ocp update> reads it from the cluster,
also for a C<--dry-run>: any checkout with the keys and F<kubeconfig.yaml>
sees the same.  Without F<kubeconfig.yaml> it says the cluster is not
deployed.  A cluster without the object (deployed by an OCP before it), or
an object that records no version, gets a refusal on STDERR: run C<ocp apply>
once, which creates the object, moves what an older checkout kept in
F<.ocp/status.yaml> into it and stamps it.  When the cluster cannot be read,
C<ocp update> says why on STDERR, changes nothing and exits non-zero.

The recorded release and this ocp's are compared as releases (k487):
C<0.01> is C<0.010>, so "Already up to date".  C<ocp update> is the one
command that moves a cluster from an older release to this one, and the
plan lists the breaking changes of every release between, oldest first,
each with its manual steps (L<OCP::Versions/breaks_between>).  A cluster
that records a newer release is refused before the plan, C<--force> or not,
naming the image of its release (L<OCP::Versions/newer_cluster_refusal>): an
older ocp would roll it back to older pins.  A stamp that is no release is
refused the same way (L<OCP::Versions/invalid_release_refusal>).  Right
after the cluster lock the stamp is read once more; when another run moved
it since the plan, C<ocp update> stops, nothing changed, and says to run it
again.

Before any of it, C<ocp update> checks what it reads of F<ocp.yaml> -- the
cluster's name, C<kubernetes>, C<nocert>, C<gpu>, the first control plane,
C<ssh>, C<cilium> and C<network.pod_cidr> -- and refuses with
L<OCP::Config/validate>'s lines for them, all at once, before the plan is
printed (L<OCP::Role::Cmd/refuse_spec_errors>).

When the version manifest lists manual steps, the update asks on STDERR
whether to continue, after the plan and before anything changes (a
C<--dry-run> asks nothing).  It asks on a terminal only and goes on only on
C<y> or C<yes> (case-insensitive); anything else, or an EOF, aborts with
exit 1 and nothing changed.  Without a terminal (a pipe, a CI step, a closed
STDIN) it reads nothing, says on STDERR that a person at a terminal is
needed, changes nothing and exits 1.  A piped C<y> is not a
confirmation, and there is no switch that confirms from a script.

=head1 K3S DATASTORE

A K3s cluster runs on SQLite unless F<ocp.yaml> sets C<kubernetes.etcd: true>
(L<OCP::Config/etcd>); RKE2 always runs on embedded etcd.  On a K3s cluster,
and without C<--component>, C<ocp update> reads which datastore the first
server runs on (L<OCP::Rex/server_datastore>), before the plan and also for a
C<--dry-run>:

=over 4

=item * SQLite, and C<kubernetes.etcd: true>: the plan lists the conversion
to embedded etcd, and the run converts the server
(L<OCP::Rex/convert_server_datastore>) before any component, under the
cluster lock, also when the components are up to date.  The K3s server
restarts with C<cluster-init>: the API is down briefly, and the conversion
cannot be undone.  It is asked on a terminal, after the manual steps if
there are any; C<--yes> answers it from a script.  Without a terminal and
without C<--yes> it reads nothing from STDIN, says on STDERR that C<--yes>
or a person at a terminal is needed, changes nothing and exits 1.  The
server is installed again with the options C<ocp apply> installed it with
(L<OCP::Cmd::Apply::Bootstrap/server_install_opts>), its static routes left
as they are.  A failed conversion stops the run before any component.

=item * embedded etcd, and C<kubernetes.etcd> false or not set: refused in
one line on STDERR, nothing changed, exit 1.  A cluster cannot go back to
SQLite; set C<kubernetes.etcd: true>.

=item * anything else, or no server set up: nothing to do.

=back

=head1 SSH ACCESS

Updates run over SSH on the control plane, so C<ocp update> needs the key
that machine trusts (see L<OCP::ClusterKey>).

In a secure-mode project that is the PIN2-protected admin key, whatever the
provider, and the first component to be updated prompts for PIN2 once.  A
C<--dry-run> and an already-up-to-date cluster never prompt on RKE2, nor with
C<--component>: they reach no Rex task.  On K3s the datastore read (see
L</K3S DATASTORE>) is the first, so there PIN2 is asked before the plan, for
a C<--dry-run> too.  A C<--nopassword> project never prompts: it uses the
unencrypted bootstrap key in F<.ocp/id_ed25519>.

=head1 OPTIONS

=head2 --dry-run, -n

Show what would be updated without making changes.

=head2 --component COMPONENT, -c COMPONENT

Update only a specific component (e.g. cilium, cert_manager).

=head2 --force, -f

Force update even if versions already match.

=head2 --yes

Convert a K3s server from SQLite to embedded etcd without asking (see
L</K3S DATASTORE>); the only way to convert it without a terminal.  It
answers no other question: manual steps still need a person at a terminal.

=head1 EXAMPLES

    # Check what needs updating
    ocp version
    ocp update --dry-run

    # Update all components
    ocp update

    # Update only Cilium
    ocp update -c cilium

=head1 COMPONENT-SPECIFIC UPDATES

Every component in the version manifest has one outcome, shown in the plan:

=over 4

=item * B<cilium> - Rex task C<upgrade_cilium>, which also installs the
pinned Cilium CLI and applies the pinned Gateway API CRDs.

=item * B<cilium_cli> - moves with cilium. On its own it is skipped;
C<ocp update --component cilium --force> refreshes it.

=item * B<gateway_api> - applied with cilium when cilium is updated too,
otherwise Rex task C<update_gateway_api>.

=item * B<cert_manager> - Rex task C<upgrade_cert_manager>; skipped with
C<nocert>.

=item * B<registry> (registry.local and the ocp-cache) - like NFD, from the
manifest C<ocp apply> re-applies.

=item * B<nfd> and the GPU stack (C<gpu_operator>, C<nvidia_*>, C<dcgm_*>,
C<amd_*>) -
their versions live in manifests C<ocp apply> re-applies, so C<ocp update>
leaves them to it and names them at the end. The GPU stack is skipped when
C<gpu.enabled> is false.

=item * B<rke2>/B<k3s> - the other distribution is skipped. A moved pin of
the cluster's own distribution is refused before anything changes: that is a
node-by-node upgrade done by hand. Recording the running version as
C<kubernetes.version> in F<ocp.yaml> makes the manifest pin irrelevant, and
the next C<ocp update> skips it.

=back

A component C<ocp update> does not know is refused, never guessed at.

=cut
