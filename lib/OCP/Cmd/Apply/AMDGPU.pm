package OCP::Cmd::Apply::AMDGPU;
# ABSTRACT: The AMD GPU cluster stack on AMD nodes (device plugin, DRA driver, labeller, metrics)

use strict;
use warnings;

use Digest::MD5 ();
use JSON::MaybeXS ();

use OCP::Choices ();
use OCP::Config ();
use OCP::Drift ();
use OCP::ErrorLine ();
use OCP::Versions;
use OCP::Cmd::Apply::DeployedHash ();
use OCP::Cmd::Apply::K8s ();

=head1 SYNOPSIS

    print "  [..] Checking AMD GPU stack...\n";
    my $r = OCP::Cmd::Apply::AMDGPU::step($apply, $config);
    push @failed, @{ $r->{failed} };

    # once the worker step brought nodes up
    push @failed, OCP::Cmd::Apply::AMDGPU::after_join($apply, $config, \@results);

    # ocp apply --dry-run: what the step would do, nothing done
    my @found = OCP::Cmd::Apply::AMDGPU::dry_run($apply, $config);

=head1 DESCRIPTION

What a cluster runs on its AMD GPU nodes, once the host step installed the
driver: ROCm's device plugin (C<amd.com/gpu>), ROCm's DRA driver
(ResourceSlices of driver C<gpu.amd.com>, experimental), AMD's node labeller
and, with C<gpu.amd.metrics>, ROCm's device-metrics-exporter (C</metrics> on
port 5000; upstream does not support Ryzen APUs, where many of its fields
read 0). The objects themselves come from L<Rex::Rancher::K8s>; this module
decides which of them the cluster needs, where they run, and whether they
came up.

=over

=item Trigger

C<gpu.enabled> and at least one Node with
C<$OCP::Config::AMD_GPU_PRESENT_LABEL> set to C<true> -- the marker the host
step sets at registration for a GPU it set up. NFD's C<pci-*_1002> labels are
not asked: they cannot tell an iGPU the integrated gate skipped from one OCP
set up.

=item Placement

Every component selects on the marker; the labeller and the metrics exporter
on nothing else. The device plugin and the DRA driver also select on the
node's allocation: the C<$OCP::Config::AMD_GPU_ALLOCATION_LABEL>
label where a node has one, else C<gpu.amd.allocation>. The default
allocation's component takes C<NotIn> the other two values, the other one
C<In> its own value only, so a node gets exactly one of them (L</affinity>).

=item Selection

A component no AMD node selects is not deployed, and one OCP recorded or the
cluster has is removed: the last AMD node gone, C<gpu.enabled: false>, the
labeller or the metrics exporter switched off, the allocation switched. Unlike the NVIDIA GPU
Operator, which nothing removes: these are a few DaemonSets in
C<kube-system> with nothing of the user's in them, and a device plugin left
on a node whose allocation switched to DRA would hand out the same GPU twice.

=item Reconcile

Each component's options (version pin, affinity, resource naming) are hashed
into the cluster object (C<status.hashes>, L<OCP::ClusterObject>); an equal
hash with the DaemonSet still in the cluster, running its pin, is C<unchanged>, anything else re-deploys. Its pin
is read as the drift probe on that DaemonSet reads it
(L<OCP::Drift/version_against_pin>): an image changed in the cluster with the
hash unchanged is the drift C<ocp status> counts as one C<ocp apply> closes,
and this step closes it, C<updated>. What that probe does not read,
such as the args, is not compared. Either way the step then
waits for the component to be ready by OCP's own check (300 s,
C<ready_timeout>; 600 s, C<join_ready_timeout>, for a node that just joined): the DaemonSet
rolled out, then C<status.allocatable> C<amd.com/gpu> on every node the plugin
selects, or a ResourceSlice of driver C<gpu.amd.com> for every node the DRA
driver selects. C<unchanged> waits too, because a node that joined since
gets its pods only now. The labeller and the metrics exporter are ready with their
DaemonSet (the exporter has no readinessProbe upstream, so its pods turn
Ready a few seconds before port 5000 answers; apply does not probe it).

=back

A Rex::Rancher without the AMD functions (older than 0.005) is one
C<[WARN]> on STDERR and nothing deployed -- never a failed apply.

=cut

# What each component is, in the order removals run: the DRA driver first,
# so a node never has the plugin and the driver at once while one goes.
my @COMPONENTS = qw( dra device_plugin labeller metrics );

my %COMPONENT = (
    device_plugin => {
        label      => 'AMD GPU device plugin',
        key        => 'amd-gpu-device-plugin',
        allocation => 'device-plugin',
        deploy     => 'deploy_amd_device_plugin',
        remove     => 'remove_amd_device_plugin',
        version    => 'amd_device_plugin',
    },
    dra => {
        label      => 'AMD GPU DRA driver',
        key        => 'amd-gpu-dra-driver',
        allocation => 'dra',
        deploy     => 'deploy_amd_dra_driver',
        remove     => 'remove_amd_dra_driver',
        version    => 'amd_dra_driver',
    },
    labeller => {
        label      => 'AMD GPU node labeller',
        key        => 'amd-gpu-node-labeller',
        deploy     => 'deploy_amd_node_labeller',
        remove     => 'remove_amd_node_labeller',
        # A second image of the device plugin's release, under its own tag.
        version    => 'amd_device_plugin',
    },
    metrics => {
        # The label OCP::Drift's probe uses for the same DaemonSet.
        label      => 'AMD device metrics exporter',
        key        => 'amd-gpu-metrics-exporter',
        deploy     => 'deploy_amd_metrics_exporter',
        remove     => 'remove_amd_metrics_exporter',
        version    => 'amd_metrics_exporter',
    },
);

my $LIB = 'Rex::Rancher::K8s';

# Readiness budget per component, in seconds: the DaemonSet's pods pull their
# image cold through the registry cache, then the plugin has to report.
sub ready_timeout  { 300 }
sub ready_interval { 10 }

# The budget of a step that runs for a node that just joined (`ocp node add
# --gpu`, after_join; k286). The marker is there from registration, so the
# wait starts while Cilium is still on its first BPF compile for the fresh
# node, and no pod there gets a sandbox until it is done: on synapse
# (amdlab, 2026-10-31) that took ~5.5 min, and the plugin pod came up ~7 min
# after registration, which ran out the 300 s. The NVIDIA side waits for
# NFD's label first (OCP::Cmd::Apply::Workloads gpu_label_timeout, also 600
# for the same cause), so its 300 s start on a node whose CNI works.
sub join_ready_timeout { 600 }

=head1 FUNCTIONS

=func affinity

    my $affinity = OCP::Cmd::Apply::AMDGPU::affinity($component, $default_allocation);

The pod affinity for C<device_plugin>, C<dra>, C<labeller> or C<metrics>,
given C<gpu.amd.allocation>. Marker C<In [true]>, and for the two allocation
components the allocation term.

=cut

sub affinity {
    my ($component, $default) = @_;

    my @terms = ({
        key => $OCP::Config::AMD_GPU_PRESENT_LABEL, operator => 'In', values => ['true'],
    });
    if (my $own = $COMPONENT{$component}{allocation}) {
        push @terms, $own eq $default
            ? { key => $OCP::Config::AMD_GPU_ALLOCATION_LABEL, operator => 'NotIn',
                values => [ grep { $_ ne $own } @OCP::Config::GPU_AMD_ALLOCATIONS ] }
            : { key => $OCP::Config::AMD_GPU_ALLOCATION_LABEL, operator => 'In',
                values => [ $own ] };
    }

    return { nodeAffinity => { requiredDuringSchedulingIgnoredDuringExecution => {
        nodeSelectorTerms => [ { matchExpressions => \@terms } ],
    } } };
}

# Whether $affinity selects a node with $labels -- the scheduler's reading of
# In and NotIn (NotIn holds for a node without the label), the only two
# operators affinity() writes. The same terms that go to the cluster decide
# here which nodes a component is for, so the two cannot disagree.
sub selects {
    my ($affinity, $labels) = @_;
    my $terms = $affinity->{nodeAffinity}{requiredDuringSchedulingIgnoredDuringExecution}{nodeSelectorTerms};
    TERM: for my $term (@$terms) {
        for my $e (@{ $term->{matchExpressions} }) {
            my $v  = $labels->{ $e->{key} };
            my $in = defined $v && grep { $_ eq $v } @{ $e->{values} };
            next TERM if $e->{operator} eq 'In' ? !$in : $in;
        }
        return 1;
    }
    return 0;
}

=func setup

    my @results = OCP::Cmd::Apply::AMDGPU::setup($apply, $config, %opt);

Brings the stack to what C<$config> and the marker nodes ask for. C<< joined => 1 >>
says the step runs for a node that just joined: each readiness wait then has
C<join_ready_timeout> instead of C<ready_timeout>. Returns one
result per component it acted on or confirmed: C<< { label, outcome } >> with
an outcome for L<OCP::Cmd::Apply::DeployedHash/report_component>
(C<removed> included) and, for an image that was not the pin, C<changed>
(C<ran 0.0.1, expected 1.31.0.11>), or C<< { label, error, hint } >> for one
that failed.
A cluster with nothing to do is one C<skipped> result for C<AMD GPU stack>,
and so is a Rex::Rancher without the AMD functions (with C<warned>). Dies
only when the Nodes cannot be listed: then nothing is removed either.

=cut

sub setup {
    my ($self, $config, %opt) = @_;

    my $budget = $opt{joined} ? join_ready_timeout() : ready_timeout();
    my $api    = $self->_k8s_api;
    my $plan   = plan($self, $config, $api);
    report_nodes($plan, '      ');

    my @unreadable = @{ $plan->{unreadable} };
    unless (@{ $plan->{remove} } || @{ $plan->{deploy} }) {
        return @unreadable if @unreadable;
        print !$config->gpu_enabled
            ? "      gpu.enabled is false — nothing to deploy\n"
            : !@{ $plan->{nodes} }
            ? "      No AMD GPU nodes (no node carries $OCP::Config::AMD_GPU_PRESENT_LABEL=true)\n"
            : "      No AMD GPU node selects a component (allocation none, labeller and metrics off)\n";
        return ({ label => 'AMD GPU stack', outcome => 'skipped' });
    }

    return (@unreadable, { label => 'AMD GPU stack', outcome => 'skipped', warned => 1 })
        if lib_too_old($plan);

    my $kubeconfig = OCP::Cmd::Apply::K8s::kubeconfig_path($self);
    my @results = @unreadable;

    for my $c (@{ $plan->{remove} }) {
        my $comp = $COMPONENT{$c};
        print "      Removing $comp->{label} (" . remove_why($config, $plan, $c) . ")...\n";
        my $ok = eval {
            lib_call($comp->{remove}, kubeconfig => $kubeconfig);
            OCP::Cmd::Apply::DeployedHash::forget($self, $config, $comp->{key});
            1;
        };
        push @results, $ok ? { label => $comp->{label}, outcome => 'removed' }
                           : { label => $comp->{label}, error => $@ };
    }

    for my $c (deploy_order($plan)) {
        my $opts = deploy_options($config, $plan, $c);
        my ($outcome, $changed) = eval { ensure($self, $config, $api, $kubeconfig, $c, $opts, $plan->{for}{$c}, $budget) };
        if (my $err = $@) {
            push @results, { label => $COMPONENT{$c}{label}, error => $err,
                             hint  => $c eq 'dra' ? dra_hint($err) : undef };
        } else {
            push @results, { label => $COMPONENT{$c}{label}, outcome => $outcome,
                             ($changed ? (changed => $changed) : ()) };
        }
    }

    return @results;
}

# What the stack needs on this cluster, read off ocp.yaml, the Nodes, the
# record and the DaemonSets -- the one reading both setup and dry_run act
# on, so a dry run cannot say other than the run does:
#
#   nodes       the marker nodes
#   affinity    per component, what goes to the cluster
#   for         per component, the marker nodes it selects
#   remove      the components nothing selects that OCP recorded or the
#               cluster has
#   deploy      the components something selects
#   unreadable  { label, error } of a component nothing selects whose
#               DaemonSet could not be read
#
# Dies when the Nodes cannot be listed.
sub plan {
    my ($self, $config, $api) = @_;

    my $default = $config->gpu_amd_allocation;
    my @nodes   = $config->gpu_enabled ? marker_nodes($api) : ();

    my (%affinity, %for);
    for my $c (@COMPONENTS) {
        $affinity{$c} = affinity($c, $default);
        $for{$c} = [ grep { selects($affinity{$c}, $_->{labels}) } @nodes ];
    }
    $for{labeller} = [] unless $config->gpu_amd_labeller;
    $for{metrics}  = [] unless $config->gpu_amd_metrics;

    # A component nothing selects goes when OCP recorded it or the cluster has
    # its DaemonSet. A DaemonSet that cannot be read is neither: that
    # component fails with the cause, nothing is removed for it, and the
    # others carry on (k269).
    my $deployed = $self->_load_deployed_hashes($config);
    my (@remove, @unreadable);
    for my $c (grep { !@{ $for{$_} } } @COMPONENTS) {
        if (defined $deployed->{ $COMPONENT{$c}{key} }) {
            push @remove, $c;
            next;
        }
        my $present = eval { ds_present($self, $api, $c) };
        if (my $err = $@) {
            push @unreadable, { label => $COMPONENT{$c}{label}, error => $err };
            next;
        }
        push @remove, $c if $present;
    }

    return {
        default    => $default,
        nodes      => \@nodes,
        affinity   => \%affinity,
        for        => \%for,
        remove     => \@remove,
        deploy     => [ grep { @{ $for{$_} } } @COMPONENTS ],
        unreadable => \@unreadable,
    };
}

# The marker nodes with the allocation each one gets, after $lead on STDOUT;
# an allocation label that is none of the values, on STDERR.
sub report_nodes {
    my ($plan, $lead) = @_;
    my @nodes = @{ $plan->{nodes} } or return;
    my %alloc = map { $_->{name} => 'none' } @nodes;
    for my $c (qw(device_plugin dra)) {
        $alloc{ $_->{name} } = $COMPONENT{$c}{allocation} for @{ $plan->{for}{$c} };
    }
    print $lead . "AMD GPU node(s): "
        . join(', ', map { "$_->{name} ($alloc{ $_->{name} })" } @nodes) . "\n";
    warn_bad_allocation_labels($plan->{default}, @nodes);
    return;
}

# One look before any call: a Rex::Rancher that lacks one function the plan
# needs gets no call at all, rather than half a stack. Says so on STDERR and
# returns true then.
sub lib_too_old {
    my ($plan) = @_;
    my @need    = ((map { $COMPONENT{$_}{remove} } @{ $plan->{remove} }),
                   (map { $COMPONENT{$_}{deploy} } @{ $plan->{deploy} }));
    my @missing = lib_missing(@need) or return 0;
    my $version = do { no strict 'refs'; ${"${LIB}::VERSION"} } // 'not loadable';
    print STDERR "  [WARN] The AMD GPU stack needs a newer Rex::Rancher: $LIB $version has no "
        . join(', ', @missing) . "; nothing deployed or removed\n";
    return 1;
}

# Why the plan removes component $c.
sub remove_why {
    my ($config, $plan, $c) = @_;
    return !$config->gpu_enabled   ? 'gpu.enabled is false'
         : !@{ $plan->{nodes} }    ? 'no AMD GPU node left'
         : $c eq 'labeller'        ? 'gpu.amd.labeller is false'
         : $c eq 'metrics'         ? 'gpu.amd.metrics is false'
         :                           "no AMD GPU node has allocation $COMPONENT{$c}{allocation}";
}

# The components to deploy, in the order they go: the one that narrows to In
# first, the default's NotIn after it -- a switched allocation takes the old
# one off a node before the new one lands there.
sub deploy_order {
    my ($plan) = @_;
    my @deploy     = @{ $plan->{deploy} };
    my %is_default = map { $_ => ($COMPONENT{$_}{allocation} // '') eq $plan->{default} } @deploy;
    return ((grep { $COMPONENT{$_}{allocation} && !$is_default{$_} } @deploy),
            (grep { $is_default{$_} } @deploy),
            (grep { !$COMPONENT{$_}{allocation} } @deploy));
}

# What component $c is deployed with: its pin, its affinity, and for the
# plugin the resource naming.
sub deploy_options {
    my ($config, $plan, $c) = @_;
    return {
        version  => OCP::Versions->get_component_version($COMPONENT{$c}{version}),
        affinity => $plan->{affinity}{$c},
        ($c eq 'device_plugin' ? (
            resource_naming => $config->gpu_amd_resource_naming,
            # OCP waits by its own check (wait_ready), and deploys the
            # labeller as its own component.
            wait            => 0,
            node_labeller   => 0,
        ) : ()),
    };
}

# The Nodes with the marker, as { name, labels }, sorted by name. The label
# selector asks the cluster; the value is checked again here.
sub marker_nodes {
    my ($api) = @_;
    my $list = $api->list('Node', labelSelector => "$OCP::Config::AMD_GPU_PRESENT_LABEL=true");
    my @nodes;
    for my $node (@{ $list->items // [] }) {
        my $h      = $api->k8s->object_to_struct($node);
        my $labels = $h->{metadata}{labels} // {};
        next unless ($labels->{$OCP::Config::AMD_GPU_PRESENT_LABEL} // '') eq 'true';
        push @nodes, { name => $h->{metadata}{name}, labels => $labels };
    }
    return sort { $a->{name} cmp $b->{name} } @nodes;
}

# A node whose allocation label is none of the three values gets the default
# (NotIn holds, no In does): said, since the label was meant to say otherwise.
sub warn_bad_allocation_labels {
    my ($default, @nodes) = @_;
    my $key = $OCP::Config::AMD_GPU_ALLOCATION_LABEL;
    for my $n (@nodes) {
        my $v = $n->{labels}{$key};
        next if !defined $v || grep { $_ eq $v } @OCP::Config::GPU_AMD_ALLOCATIONS;
        print STDERR "  [WARN] Node '$n->{name}': $key=$v is not "
            . OCP::Choices::or_list(@OCP::Config::GPU_AMD_ALLOCATIONS)
            . "; the node gets gpu.amd.allocation ($default)\n";
    }
    return;
}

# Whether the cluster has component $c's DaemonSet. Dies when it cannot be
# read (anything but a 404): an unreadable DaemonSet is neither there nor
# gone, so it can decide no deploy, no removal and no outcome (k269).
sub ds_present {
    my ($self, $api, $c) = @_;
    my $ds = $OCP::Drift::AMD_GPU_DAEMONSETS{$c};
    return $self->_resource_exists($api, 'DaemonSet', $ds->{name}, namespace => $ds->{namespace});
}

# The functions of @names the loaded Rex::Rancher::K8s lacks (all of them when
# it does not load).
sub lib_missing {
    my (@names) = @_;
    return @names unless eval { require Rex::Rancher::K8s; 1 };
    return grep { !$LIB->can($_) } @names;
}

# A Rex::Rancher::K8s call with Rex::Logger quiet: it logs coloured lines to
# STDERR, which is the error channel here. The progress is OCP's own, on STDOUT.
sub lib_call {
    my ($name, %opts) = @_;
    my $fn = $LIB->can($name) or die "$LIB has no $name\n";
    require Rex::Logger;
    no warnings 'once';
    local $Rex::Logger::silent = 1;
    return $fn->(%opts);
}

# The hash of what a component is deployed with: the call, its options, and
# the Rex::Rancher release, whose specs are the manifest.
sub options_hash {
    my ($c, $opts) = @_;
    my $version = do { no strict 'refs'; ${"${LIB}::VERSION"} } // '';
    return Digest::MD5::md5_hex(JSON::MaybeXS->new(canonical => 1)->encode({
        call => $COMPONENT{$c}{deploy}, lib => "$version", options => $opts,
    }));
}

# What ensure does with component $c and $opts: 'unchanged' (the recorded
# hash is this one, the DaemonSet is there and runs its pin), 'deployed' (no
# record), 'restored' (recorded, gone from the cluster) or 'updated' (other
# options, or another image). Returns (outcome, hash, present, off): off is
# [ actual, wanted ] tag when the image is what makes it 'updated'. Dies when
# the DaemonSet cannot be read (k269).
sub outcome {
    my ($self, $config, $api, $c, $opts) = @_;
    my $hash     = options_hash($c, $opts);
    my $recorded = $self->_load_deployed_hashes($config)->{ $COMPONENT{$c}{key} };
    my $present  = ds_present($self, $api, $c);
    # The hash is what OCP deployed, not what the cluster runs: an image
    # changed since (kubectl set image, an edit) leaves it as it was. The
    # k250 probe reads that image, and ocp status counts what it finds as
    # drift ocp apply closes; this step asks the same (k350).
    my $off      = defined $recorded && $present && $recorded eq $hash
                 ? off_pin($self, $api, $c, $opts) : undef;
    my $outcome  = !defined $recorded ? 'deployed'
                 : !$present          ? 'restored'
                 : $recorded ne $hash ? 'updated'
                 : $off               ? 'updated'
                 :                      'unchanged';
    return ($outcome, $hash, $present, $off);
}

# [ actual, wanted ] tag when component $c's DaemonSet runs another image
# than the pin it is deployed with, read as the k250 probe on that DaemonSet
# reads it (OCP::Drift version_against_pin: the first container's tag, the
# probe's tag_prefix, a leading v alike); undef when it runs the pin, carries
# no tag, or is gone. Dies when it cannot be read (k269).
sub off_pin {
    my ($self, $api, $c, $opts) = @_;
    my $ref = $OCP::Drift::AMD_GPU_DAEMONSETS{$c};
    my ($probe) = grep {
        $_->{kind} eq 'DaemonSet' && $_->{name} eq $ref->{name} && $_->{namespace} eq $ref->{namespace}
    } @OCP::Drift::COMPONENT_PROBES;
    die "OCP::Drift has no probe for DaemonSet $ref->{namespace}/$ref->{name}\n" unless $probe;

    my $ds = OCP::Cmd::Apply::K8s::read_or_absent("DaemonSet $ref->{namespace}/$ref->{name}",
        sub { $api->get('DaemonSet', name => $ref->{name}, namespace => $ref->{namespace}) })
        or return;
    my ($actual, $want, $same) = OCP::Drift->version_against_pin($probe, $ds, $opts->{version});
    return if !length $actual || $same;
    return [ $actual, $want ];
}

# Component $c as $opts asks, then ready on $nodes: (outcome, what changed)
# -- the latter only for an image that was not the pin (k350).
sub ensure {
    my ($self, $config, $api, $kubeconfig, $c, $opts, $nodes, $budget) = @_;
    my $comp = $COMPONENT{$c};

    my ($outcome, $hash, undef, $off) = outcome($self, $config, $api, $c, $opts);

    # Up to date says nothing about the nodes: one that joined since (`ocp
    # node add --gpu`, the worker step) gets its pod only now, so it is waited
    # for like a deploy (k286). A wait that runs out keeps the record: the
    # next apply has nothing to redeploy, and waits again.
    if ($outcome eq 'unchanged') {
        print "      $comp->{label} already deployed (up to date)\n";
        wait_ready($self, $api, $c, $opts, $nodes, $budget);
        return 'unchanged';
    }

    print "      Deploying $comp->{label} $opts->{version}...\n";
    lib_call($comp->{deploy}, kubeconfig => $kubeconfig, %$opts);

    wait_ready($self, $api, $c, $opts, $nodes, $budget);

    $self->_save_deployed_hash($config, $comp->{key}, $hash);
    return ($outcome, $off ? "ran $off->[0], expected $off->[1]" : undef);
}

# Waits up to $budget seconds (ready_timeout when not given) until component
# $c is ready on $nodes; dies with the last why when it is not.
sub wait_ready {
    my ($self, $api, $c, $opts, $nodes, $budget) = @_;
    $budget //= ready_timeout();
    print "      Waiting for $COMPONENT{$c}{label} on " . join(', ', map { $_->{name} } @$nodes) . "...\n";
    my $interval = ready_interval();
    my $tries    = int($budget / $interval);
    my $short;
    for my $try (0 .. $tries) {
        $short = not_ready($self, $api, $c, $opts, $nodes);
        return 1 unless defined $short;
        $self->wait_seconds($interval) if $try < $tries;
    }
    die "$COMPONENT{$c}{label} not ready after ${budget}s: $short\n";
}

# Why component $c is not ready yet, or undef when it is. Readiness is what
# a workload can use: the DaemonSet rolled out, and for the plugin the GPU in
# status.allocatable (not capacity, which a failing plugin leaves standing),
# for the DRA driver a ResourceSlice per node. The labeller and the metrics
# exporter have nothing beyond their DaemonSet to ask; the exporter's /metrics
# is not probed from here (no readinessProbe upstream, and apply is no
# scraper).
sub not_ready {
    my ($self, $api, $c, $opts, $nodes) = @_;
    my $ds_ref = $OCP::Drift::AMD_GPU_DAEMONSETS{$c};
    my $where  = "DaemonSet $ds_ref->{namespace}/$ds_ref->{name}";

    my ($ds, $why) = OCP::Cmd::Apply::K8s::read_or_why($where,
        sub { $api->get('DaemonSet', name => $ds_ref->{name}, namespace => $ds_ref->{namespace}) });
    return $why if $why;
    return "$where not found" unless $ds;
    my $h = $api->k8s->object_to_struct($ds);
    my $st = $h->{status} // {};
    my $desired = $st->{desiredNumberScheduled} // 0;
    return "$where not rolled out yet (generation not observed)"
        if ($st->{observedGeneration} // 0) < ($h->{metadata}{generation} // 0);
    return "$where schedules no pod" unless $desired;
    return "$where has " . ($st->{numberReady} // 0) . " of $desired pod(s) ready"
        if ($st->{numberReady} // 0) < $desired;
    return "$where has " . ($st->{updatedNumberScheduled} // 0) . " of $desired pod(s) updated"
        if ($st->{updatedNumberScheduled} // 0) < $desired;

    if ($c eq 'device_plugin') {
        my $mixed = ($opts->{resource_naming} // 'single') eq 'mixed';
        for my $n (@$nodes) {
            my ($node, $why) = OCP::Cmd::Apply::K8s::read_or_why("Node '$n->{name}'", sub { $api->get('Node', name => $n->{name}) });
            return $why if $why;
            my $alloc = $node ? ($api->k8s->object_to_struct($node)->{status}{allocatable} // {}) : {};
            my @gpu   = grep { $mixed ? index($_, $OCP::Config::AMD_GPU_RESOURCE_PREFIX) == 0
                                      : $_ eq $OCP::Config::AMD_GPU_RESOURCE } keys %$alloc;
            next if grep { ($alloc->{$_} // '0') =~ /\A([0-9]+)/ && $1 > 0 } @gpu;
            return "node '$n->{name}' shows no "
                . ($mixed ? "$OCP::Config::AMD_GPU_RESOURCE_PREFIX*" : $OCP::Config::AMD_GPU_RESOURCE)
                . " in status.allocatable";
        }
    }
    elsif ($c eq 'dra') {
        my ($slices, $why) = OCP::Cmd::Apply::K8s::read_or_why('ResourceSlices',
            sub { $self->_crd_get($api, '/apis/resource.k8s.io/v1/resourceslices') });
        return $why if $why;
        $slices //= {};
        my %has = map { ($_->{spec}{nodeName} // '') => 1 }
                  grep { ($_->{spec}{driver} // '') eq $OCP::Config::AMD_GPU_DRA_DRIVER }
                  @{ $slices->{items} // [] };
        for my $n (@$nodes) {
            return "no ResourceSlice of driver $OCP::Config::AMD_GPU_DRA_DRIVER for node '$n->{name}'"
                unless $has{ $n->{name} };
        }
    }
    return undef;
}

# What the DRA driver's refusal on a cluster without resource.k8s.io/v1
# means for the nodes, and the way out.
sub dra_hint {
    my ($err) = @_;
    return undef unless ($err // '') =~ m{resource\.k8s\.io/v1};
    return "       Nodes with allocation dra get no GPU until the cluster runs Kubernetes 1.34 or later;\n"
         . "       use gpu.amd.allocation (or the node's $OCP::Config::AMD_GPU_ALLOCATION_LABEL label)\n"
         . "       device-plugin meanwhile.\n";
}

=func step

    my $r = OCP::Cmd::Apply::AMDGPU::step($apply, $config);
    my $r = OCP::Cmd::Apply::AMDGPU::step($apply, $config, joined => 1);   # ocp node add --gpu

L</setup> (C<%opt> goes to it), reported: one C<[ok]> line per result on STDOUT, a failure as
C<[!!]> on STDERR with its cause. Never dies. Returns
C<< { changed, failed => [labels], warned } >>, also kept on the command
object for L</after_join>. The caller prints the C<[..] Checking AMD GPU
stack...> line in front of it.

=cut

sub step {
    my ($self, $config, %opt) = @_;

    my $r = { changed => 0, failed => [], warned => 0 };
    my @results = eval { setup($self, $config, %opt) };
    if (my $err = $@) {
        # In one line, without a Perl source location (k435).
        print STDERR '  [!!] AMD GPU stack setup failed: '.OCP::ErrorLine::cause_line($err)."\n";
        push @{ $r->{failed} }, 'AMD GPU stack';
    }
    for my $res (@results) {
        if (defined $res->{error}) {
            print STDERR "  [!!] $res->{label} setup failed: "
                .OCP::ErrorLine::cause_line($res->{error})."\n";
            print STDERR $res->{hint} if $res->{hint};
            push @{ $r->{failed} }, $res->{label};
            next;
        }
        $r->{warned} = 1 if $res->{warned};
        $r->{changed} += $self->_report_component($res->{label}, $res->{outcome}, $res->{changed});
    }

    $self->{_amd_gpu_step} = $r;
    return $r;
}

=func dry_run

    my @found = OCP::Cmd::Apply::AMDGPU::dry_run($apply, $config);   # ocp apply --dry-run

What L</setup> would do, said and not done: the same plan, the same
comparison against the recorded hashes and the cluster, then no call into
Rex::Rancher::K8s and no write. On STDOUT, under C<[amd]>: the marker nodes
with their allocation, and per component that a real run would deploy,
redeploy, update or remove, what it finds and what it would do, with the pin
and the nodes; a component it would leave as it is, up to date on its nodes.
A component nothing selects and nothing has is not named, so a cluster
without the stack prints nothing.

Returns one C<< { kind =E<gt> 'amd', label, outcome } >> per change (an
outcome of L<OCP::Cmd::Apply::DeployedHash/report_component>), and one
C<< { kind =E<gt> 'error', label, cause, message } >> per read it could not
make -- the Node list, a DaemonSet -- which is "could not be checked" on
STDOUT and its cause on STDERR, the shape
L<OCP::Cmd::Apply::Drift/dry_run_report> counts with the drift probes it
could not read. A Rex::Rancher without the AMD functions is the real run's
C<[WARN]> on STDERR, and on STDOUT that a real run deploys and removes
nothing; nothing is counted for it.

=cut

sub dry_run {
    my ($self, $config) = @_;
    my $api = $self->_k8s_api;

    my $plan = eval { plan($self, $config, $api) };
    return unchecked('AMD GPU stack', $@) if $@;
    report_nodes($plan, '  [amd] ');

    my @found = map { unchecked($_->{label}, $_->{error}) } @{ $plan->{unreadable} };
    return @found unless @{ $plan->{remove} } || @{ $plan->{deploy} };
    if (lib_too_old($plan)) {
        print "  [amd] A real run deploys and removes nothing: Rex::Rancher is too old for the AMD GPU stack\n";
        return @found;
    }

    for my $c (@{ $plan->{remove} }) {
        my $label = $COMPONENT{$c}{label};
        print "  [amd] $label is no longer selected (" . remove_why($config, $plan, $c) . ")\n"
            . "          would remove it\n";
        push @found, { kind => 'amd', label => $label, outcome => 'removed' };
    }

    for my $c (deploy_order($plan)) {
        my $label = $COMPONENT{$c}{label};
        my $opts  = deploy_options($config, $plan, $c);
        my ($outcome, undef, $present, $off) = eval { outcome($self, $config, $api, $c, $opts) };
        if (my $err = $@) {
            push @found, unchecked($label, $err);
            next;
        }
        my $on = join ', ', map { $_->{name} } @{ $plan->{for}{$c} };
        if ($outcome eq 'unchanged') {
            print "  [amd] $label is up to date on $on\n";
            next;
        }
        my ($is, $verb) = $outcome eq 'restored' ? ('is gone from the cluster', 'redeploy')
                        : $off                   ? ("runs $off->[0], expected $off->[1]", 'update')
                        : $outcome eq 'updated'  ? ('was deployed with other options', 'update')
                        : $present               ? ('has no record in the cluster object', 'deploy')
                        :                          ('is not deployed', 'deploy');
        print "  [amd] $label $is\n"
            . "          would $verb it ($opts->{version}) on $on\n";
        push @found, { kind => 'amd', label => $label, outcome => $outcome };
    }

    return @found;
}

# A read dry_run could not make: "could not be checked" on STDOUT, the cause
# on STDERR, and the entry the dry-run report counts as such.
sub unchecked {
    my ($label, $err) = @_;
    my $cause = OCP::ErrorLine::cause_line($err);   # no Perl source location (k435)
    print "  [amd] $label could not be checked\n";
    print STDERR "  [!!] $label not checked: $cause\n";
    return { kind => 'error', label => $label, cause => $cause, message => "$label: $cause" };
}

=func after_join

    my @failed = OCP::Cmd::Apply::AMDGPU::after_join($apply, $config, \@worker_results);

The AMD check once more after the worker step, when a worker that came up
Ready carries the marker: its allocation may need a component the first
check had no node for, and an up-to-date one still has to come up on it. The
marker is set at registration, so there is no label to wait for; the step
runs with C<< joined => 1 >> and waits for the new node's readiness with
C<join_ready_timeout>. Not run when the first check failed or warned (said
already), or did not run. Returns the labels that failed, empty otherwise.

=cut

sub after_join {
    my ($self, $config, $results) = @_;

    my $first = $self->{_amd_gpu_step} or return;
    return if @{ $first->{failed} } || $first->{warned};
    return unless $config->gpu_enabled;

    my @joined = map { $_->{name} } grep { ($_->{phase} // '') eq 'Ready' } @{ $results // [] };
    return unless @joined;

    my $api = $self->_k8s_api;
    # Only a 404 is absent: an OCPNode that is not there leaves the name, a
    # Node that is not there carries no marker. A read that fails otherwise
    # answers nothing about the marker: the check is not made, said with its
    # cause and counted (k277).
    my @amd = eval {
        grep {
            my $n      = $_;
            my $node   = OCP::Cmd::Apply::K8s::read_or_absent("Node '$n'",
                sub { $api->get('Node', name => $n) });
            my $labels = $node ? ($api->k8s->object_to_struct($node)->{metadata}{labels} // {}) : {};
            ($labels->{$OCP::Config::AMD_GPU_PRESENT_LABEL} // '') eq 'true';
        } map {
            my $name = $_;
            my $cr = OCP::Cmd::Apply::K8s::read_or_absent("OCPNode ocp-system/$name",
                sub { $api->get('OCPNode', name => $name, namespace => 'ocp-system') });
            my $h  = $cr ? $api->k8s->object_to_struct($cr) : {};
            $h->{status}{kubernetesNodeName} // $name;
        } @joined;
    };
    if (my $err = $@) {
        # In one line, without a Perl source location (k435).
        print STDERR '  [!!] AMD GPU stack not checked after the worker join: '
            .OCP::ErrorLine::cause_line($err)."\n";
        return ('AMD GPU stack');
    }
    return unless @amd;

    print "  [..] Checking AMD GPU stack again, after the worker join (" . join(', ', @amd) . ")...\n";
    return @{ step($self, $config, joined => 1)->{failed} };
}

1;

__END__

=head1 SEE ALSO

L<Rex::Rancher::K8s>, L<OCP::Cmd::Apply::Workloads> (the NVIDIA side),
L<OCP::Drift/%AMD_GPU_DAEMONSETS>, F<docs/superpowers/specs/2026-10-31-amd-gpu-worker-design.md>.

=cut
