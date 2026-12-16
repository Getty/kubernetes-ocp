package OCP::Drift;
# ABSTRACT: Detect drift between the OCP spec and the running cluster

use Moo;
use Socket;
use Carp qw(croak carp);
use OCP::ClusterObject ();
use OCP::Corefile;
use OCP::Versions;
use OCP::Config ();
use OCP::ErrorLine ();

has config => (is => 'ro', required => 1);

=head1 ATTRIBUTES

=attr config

An L<OCP::Config>. Required.

=cut

# Kubernetes::REST api. Without it only spec drift is detectable.
has api => (is => 'ro');

=attr api

A L<Kubernetes::REST> API object. Without it, only spec drift is detected.

=cut

# A rex prober: a coderef, called as $prober->($host, $task, \%params), that
# runs a read-only detection task over SSH on $host and returns OCP::Rex's
# result ({ stdout => ..., exit => ... }), or throws when the host cannot be
# reached. This is OCP::Drift's second, SSH-side detection mode, and it has
# failure modes the Kubernetes API does not -- host down, no key, slow link.
# Without it, host-side probes are skipped, the same graceful degradation the
# missing `api` gives spec-only detection. Built by OCP::Role::Cmd::rex_prober.
has rex_prober => (is => 'ro');

=attr rex_prober

A coderef, called as C<< $prober->($host, $task, \%params) >>, that runs a
read-only detection task over SSH on C<$host> and returns L<OCP::Rex>'s result
(C<< { stdout => ..., exit => ... } >>), throws when the probe could not run
(the host does not answer, its host key changed), or returns nothing for a
probe it skipped. This is the second, SSH-side detection mode; without it, host-side
probes are skipped just as spec-only detection skips the API when C<api> is
absent. L<OCP::Role::Cmd/rex_prober> builds it, non-prompting, so C<ocp status>
and the top of C<ocp apply> never grow a password prompt.

=cut

# The certificate prober (k137): a class or object whose missing_names($host,
# $port, \@names) says which of the names the API server certificate at
# $host:$port does not carry, and dies when it cannot be reached
# (OCP::APIEndpoint). Without it the certificate check is skipped -- the
# commands that reach the cluster (apply, status) hand it in, so a detector
# built anywhere else makes no TLS connection.
has cert_prober => (is => 'ro');

=attr cert_prober

C<OCP::APIEndpoint>, or anything with its C<missing_names>. Without it
L</api_server_cert_drift> checks nothing.

=cut

# What each step_skips method answered, as [$why, $err], asked once per
# detector: the GPU Operator image probe and the CRD probe ask the same GPU
# step, and one refused Node list is one failure, carped once (k413).
has _step_answers => (is => 'lazy', init_arg => undef);
sub _build__step_answers { {} }

# The GPU step's Node list (nvidia_gpu_nodes over api), as [$err, \@nodes],
# read once per detector: gpu_operator_step_skips and the dry run's
# gpu_dry_run both gate on it, so one list is one answer for both (k469).
has _gpu_step_nodes => (is => 'lazy', init_arg => undef);
sub _build__gpu_step_nodes {
    my ($self) = @_;
    my @nodes = eval { $self->nvidia_gpu_nodes($self->api) };
    return [ $@, \@nodes ];
}

# Where the AMD GPU stack runs (k250), by role, as { namespace, name } of its
# DaemonSet. Rex::Rancher::K8s deploys it, not OCP, so these are the names that
# library gives them. One table for every reader: the probes below, ocp apply's
# AMD step (k251), ocp status (k252).
our %AMD_GPU_DAEMONSETS = (
    # Rex::Rancher::K8s deploy_amd_device_plugin (rex-rancher k95).
    device_plugin => { namespace => 'kube-system', name => 'amdgpu-device-plugin-daemonset' },
    labeller      => { namespace => 'kube-system', name => 'amdgpu-labeller-daemonset' },
    # Upstream's Helm defaults, which Rex::Rancher adopts in rex-rancher k102
    # (DRA driver) and k103 (metrics exporter, GPU branch; the NIC branch is
    # amd-device-metrics-exporter). Not in a released Rex::Rancher yet.
    dra           => { namespace => 'kube-system', name => 'k8s-gpu-dra-driver-kubeletplugin' },
    metrics       => { namespace => 'kube-system', name => 'amdgpu-metrics-exporter' },
);

# The labels NFD v0.17 gives a node with an NVIDIA GPU, pci-{CLASS}_{VENDOR}.present:
#   0300 = VGA controller (consumer/workstation GPUs: RTX, GTX, Quadro)
#   0302 = 3D controller  (datacenter GPUs: Tesla, A100, H100, L40)
# A node with either is one the GPU step of ocp apply runs for; with none it
# skips. One table for every reader (k313): that step, its dry run, and the
# GPU Operator probe below, which asks whether that step closes its drift.
our @NVIDIA_GPU_LABELS = map { "feature.node.kubernetes.io/pci-${_}.present" } qw(0300_10de 0302_10de);

# Components whose running version can be read off one object in the cluster:
# by default the first container image of a workload, or an annotation for
# objects that run nothing (a CRD bundle).
#
#   kind/name/namespace  the object to GET; no namespace for cluster-scoped
#                kinds, which is then left out of the request entirely
#   version_annotation  read the running version from this metadata
#                annotation instead of a container image. An object without
#                it is not compared, the same as an untagged image.
#   expect_annotations  { annotation => value } that must also hold; a
#                mismatch is drift at the right version too. An absent
#                annotation is not compared.
#   remedy       the Rex task that brings the cluster back to the target, or
#                undef when nothing upgrades this in place
#   remedy_pins  further OCP::Versions pins the remedy task needs, as
#                { task param => component }; the target version and the
#                distribution always travel
#   remedy_config  task params read off OCP::Config, as { task param =>
#                config method }; left out when the method returns nothing
#                (undef, or an empty hash or list)
#   remedy_lists  further task params that are lists kept in OCP::Versions,
#                as { task param => OCP::Versions method }
#   remedy_if_missing  the remedy installs from nothing too, so a 'missing'
#                entry carries it. Without this a 'missing' entry carries no
#                remedy, and reconcile deploys the component with a step of
#                its own instead: its cert-manager check installs a missing
#                cert-manager, the upgrade task does not (k313).
#   skip_if      config predicate: this cluster asked not to have the thing.
#                One that croaks (a switch OCP::Config refuses) makes the
#                probe an error entry, drift unknown (k332)
#   optional     absence is not drift — the component only exists on some
#                clusters, so "not deployed" is a normal state and not a fault
#   self_healing a plain `ocp apply` re-applies this component's manifest, so
#                the run that reports the difference is also the run that
#                closes it. Reconcile uses it to not send the user looking for
#                a manual step, the same reason 'missing' entries stay quiet.
#   step_skips   for a self_healing probe: an OCP::Drift method that says
#                why the step re-applying its manifest skips this cluster, or
#                returns nothing when that step runs (k313). Where it skips,
#                the 'version' entry is report only, not self_healing, and
#                carries the why as its manual_step. A method that cannot
#                tell dies, and the entry is one that could not be checked.
#                Without it, the step runs wherever the component is found.
#   tag_prefix   the image tag is this prefix plus the pinned version (AMD's
#                labeller ships as k8s-device-plugin:labeller-<version>). The
#                whole tag is compared, so the same repository's image under
#                a tag without the prefix is drift, not a match.
#
# What is NOT in here, and why: the rest of the GPU stack (nvidia_toolkit,
# nvidia_device_plugin, dcgm_exporter, nvidia_dcgm, nvidia_driver) is pinned in
# OCP::Versions but never appears in a workload OCP writes. OCP puts those
# versions into the ClusterPolicy CR and the GPU operator turns them into
# DaemonSets under names and container layouts it owns and changes between
# releases. Reading an image off a guessed DaemonSet name would report a
# version this module cannot stand behind; measuring them honestly means
# reading the ClusterPolicy spec, which has no IO::K8s class and needs a raw
# request plus a field path per component — a different mechanism than a probe
# table, and not one to invent on the way past.
our @COMPONENT_PROBES = (
    {
        component => 'cilium',
        label     => 'Cilium',
        kind      => 'Deployment',
        name      => 'cilium-operator',
        namespace => 'kube-system',
        remedy    => 'upgrade_cilium',
        # Cilium's CLI and the Gateway API CRDs move with it (k160): the
        # task refreshes both, and dies without the pins.
        remedy_pins => {
            cli_version         => 'cilium_cli',
            gateway_api_version => 'gateway_api',
        },
        # ocp.yaml cilium: (k210): the Helm upgrade re-applies them, or it
        # would drop the devices the install set.
        remedy_config => {
            helm_values => 'cilium_helm_values',
            # Only for a cluster without a Cilium release, where the task
            # installs instead of upgrading (k206); an upgrade ignores it.
            pod_cidr    => 'pod_cidr',
        },
        # Cilium moves one minor at a time: the stations between a far-away
        # cluster and the pin (k195), { task param => OCP::Versions method }.
        remedy_lists => { cilium_stations => 'cilium_stations' },
        # No Cilium at all is a cluster without a pod network: the task
        # installs it (k206).
        remedy_if_missing => 1,
    },
    # The Gateway API CRDs run no image, and a bump of only their pin (Cilium
    # unchanged) never showed on the cilium probe (k164). The bundle stamps
    # its version and channel on every CRD it ships; the gateways CRD stands
    # for the bundle. Standard is the only channel OCP applies (k157).
    # Cilium is on every cluster and always wants the CRDs, so absence is
    # drift -- and the task that refreshes them installs them from nothing.
    # Not self_healing: install_cilium applies them, reconcile never runs it.
    {
        component          => 'gateway_api',
        label              => 'Gateway API CRD bundle',
        kind               => 'CustomResourceDefinition',
        name               => 'gateways.gateway.networking.k8s.io',
        version_annotation => 'gateway.networking.k8s.io/bundle-version',
        expect_annotations => { 'gateway.networking.k8s.io/channel' => 'standard' },
        remedy             => 'update_gateway_api',
        remedy_if_missing  => 1,
    },
    {
        component => 'cert_manager',
        label     => 'cert-manager',
        kind      => 'Deployment',
        name      => 'cert-manager',
        namespace => 'cert-manager',
        remedy    => 'upgrade_cert_manager',
        remedy_type => 'api',    # server-side apply from the CLI, no kubectl on the node (k198)
        skip_if   => 'no_cert',
    },
    # NFD is deployed on every cluster (the GPU operator's gating reads the
    # labels it writes), from a manifest OCP generates, so both "not there"
    # and "wrong version" are real findings. No Rex task upgrades it: the
    # version is in the manifest, and apply re-applies the manifest.
    # The manifest runs the pin twice, in the nfd-master Deployment and the
    # nfd-worker DaemonSet, and either can move or go on its own: one
    # component, one pin, a probe per object, as the AMD device plugin and
    # its labeller below (k369). setup_nfd asks both. The label says
    # DaemonSet, not worker: a drift line about a worker reads as one about
    # the worker nodes, which a cluster without any has none of (k26).
    {
        component    => 'nfd',
        label        => 'NFD',
        kind         => 'Deployment',
        name         => 'nfd-master',
        namespace    => 'node-feature-discovery',
        remedy       => undef,
        self_healing => 1,
    },
    {
        component    => 'nfd',
        label        => 'NFD DaemonSet',
        kind         => 'DaemonSet',
        name         => 'nfd-worker',
        namespace    => 'node-feature-discovery',
        remedy       => undef,
        self_healing => 1,
    },
    # The GPU operator only exists where there is an NVIDIA card and
    # gpu.enabled — which is why absence is not drift here. A cluster that has
    # one still gets told when the pinned version moved; that OCP writes this
    # Deployment itself is what makes the image readable at all. An operator
    # still running after gpu.enabled went false, or after the last NVIDIA
    # node went, is told too -- but setup_gpu_operator skips such a cluster
    # and leaves it as it is, so there it is report only (step_skips, k313).
    {
        component    => 'gpu_operator',
        label        => 'GPU Operator',
        kind         => 'Deployment',
        name         => 'gpu-operator',
        namespace    => 'gpu-operator',
        remedy       => undef,
        optional     => 1,
        self_healing => 1,
        step_skips   => 'gpu_operator_step_skips',
    },
    # The AMD GPU stack (k250), probed for the GPU operator's reasons: the
    # DaemonSets in %AMD_GPU_DAEMONSETS carry the pinned image as their first
    # container, so the version is readable, and `ocp apply` deploys them
    # (through Rex::Rancher::K8s) with that pin. Absence is never drift: they
    # exist only where an AMD card and gpu.enabled are, and gpu.amd
    # (allocation, labeller, metrics) decides which of the four run at all.
    # The labeller is a second image of the device plugin's release, under its
    # own tag.
    {
        component    => 'amd_device_plugin',
        label        => 'AMD GPU device plugin',
        kind         => 'DaemonSet',
        %{ $AMD_GPU_DAEMONSETS{device_plugin} },
        remedy       => undef,
        optional     => 1,
        self_healing => 1,
    },
    {
        component    => 'amd_device_plugin',
        label        => 'AMD GPU node labeller',
        kind         => 'DaemonSet',
        %{ $AMD_GPU_DAEMONSETS{labeller} },
        tag_prefix   => 'labeller-',
        remedy       => undef,
        optional     => 1,
        self_healing => 1,
    },
    {
        component    => 'amd_dra_driver',
        label        => 'AMD GPU DRA driver',
        kind         => 'DaemonSet',
        %{ $AMD_GPU_DAEMONSETS{dra} },
        remedy       => undef,
        optional     => 1,
        self_healing => 1,
    },
    {
        component    => 'amd_metrics_exporter',
        label        => 'AMD device metrics exporter',
        kind         => 'DaemonSet',
        %{ $AMD_GPU_DAEMONSETS{metrics} },
        remedy       => undef,
        optional     => 1,
        self_healing => 1,
    },
);

# CoreDNS ships under a different name per distribution: k3s (like stock
# Kubernetes) calls the ConfigMap "coredns", RKE2 installs CoreDNS from a Helm
# chart and ends up with "rke2-coredns-rke2-coredns". The list lives here
# because both the writer (OCP::Cmd::Apply) and this reader need it, and Apply
# already loads this module — one list means the two can never end up looking
# in different places.
our @COREDNS_CONFIGMAPS = ('coredns', 'rke2-coredns-rke2-coredns');

# k3s mounts the coredns-custom ConfigMap at /etc/coredns/custom (optional),
# and its stock Corefile imports the *.server keys from there as server blocks
# of their own (ADR 0022 measured both). A snippet there answers registry.local
# like a block in the Corefile, so the writer and the probe read it too --
# when the Corefile imports from that directory, which RKE2's chart Corefile
# does not (k348).
our $COREDNS_CUSTOM_CONFIGMAP = 'coredns-custom';
our $COREDNS_CUSTOM_DIR       = '/etc/coredns/custom';

# The name `ocp apply` points at the node that serves the registry NodePorts.
our $REGISTRY_HOSTNAME = 'registry.local';

# Host-side probes: drift that lives on the machine, not in the Kubernetes API,
# so no query the apiserver answers can see it. Each entry runs a read-only Rex
# task over SSH on the hosts its selector names; a host whose stdout carries
# $REX_DRIFT_MARKER gets a drift entry whose remedy is the cleanup task, run by
# OCP::Cmd::Apply::Drift exactly like every other rex remedy. See rex_probe_drift.
#
#   host_selector   which machines to probe -- 'control_planes', or 'machines'
#                   (the control planes plus the workers OCP can reach)
#   detection_task  read-only Rex task; prints $REX_DRIFT_MARKER when the residue is present
#   remedy_task     the Rex task that removes it
#   message         the tail of the human-readable finding, after "<label> on <host>: "
#
# The marker string is shared with the detection tasks in share/Rexfile; the two
# cannot import from each other (the Rexfile runs in its own rex process), so a
# change here has to change there too, the same coupling @COREDNS_CONFIGMAPS has
# with its writer.
our $REX_DRIFT_MARKER = 'OCP-DRIFT-PRESENT';
our @REX_PROBES = (
    # The obsolete pre-k23 containerd config template (share/Rexfile's
    # cleanup_legacy_containerd_template removes it). An install removes it
    # too -- Rex::Rancher's install_server/install_agent, before the service
    # starts (rex-rancher k72) --, but an already-bootstrapped, only-ever-upgraded
    # cluster never installs on the reconcile path -- which is precisely the
    # host that has it (k45/k71). The detection task is read-only so
    # `ocp status` can run it without touching the host.
    {
        component      => 'legacy_containerd_template',
        label          => 'Legacy containerd template',
        host_selector  => 'machines',
        detection_task => 'detect_legacy_containerd_template',
        remedy_task    => 'cleanup_legacy_containerd_template',
        message        => 'obsolete pre-k23 containerd config template present; ocp apply removes it',
    },
);

# The GPU Operator's CRDs OCP ships (share/gpu-operator/crds) and applies with
# the operator. A CRD in the cluster that differs from the shipped one -- an
# older stub that required nothing, a CRD of another operator release --
# went unnoticed: the drift check compared only the local hash in
# .ocp/deployed.yaml (k228 point 3, lab 2026-10-16).
our @GPU_CRDS = (
    [ 'clusterpolicies.nvidia.com', 'clusterpolicy-crd.yaml' ],
    [ 'nvidiadrivers.nvidia.com',   'nvidiadriver-crd.yaml' ],
);

# What two CRDs must agree on to count as the same: per version its name and
# the field names of its spec. Coarse on purpose -- the apiserver stores a CRD
# normalised (defaults filled, numbers and booleans re-encoded), so comparing
# the schemas as text would be drift on every cluster; the names are what a
# stub or another release changes.
sub crd_fingerprint {
    my ($class, $crd) = @_;
    return join ';', map {
        my $props = _dig($_, qw(schema openAPIV3Schema properties spec properties));
        ($_->{name} // '?') . ':' . join(',', sort keys %{ ref $props eq 'HASH' ? $props : {} });
    } sort { ($a->{name} // '') cmp ($b->{name} // '') }
      @{ _dig($crd, qw(spec versions)) // [] };
}

=head1 METHODS

=method crd_fingerprint

    my $fp = OCP::Drift->crd_fingerprint($crd);

What two CRDs (plain hashes) must agree on to count as the same: per version,
sorted by name, the version name and the sorted names of the properties under
C<spec>, as C<v1:a,b;v2:...>. Coarse on purpose: the API server stores a CRD
normalised, so comparing the schemas as text would read as drift on every
cluster, while the property names are what a stub or another release changes.
Callable on the class.

=cut

# The name of every shipped GPU Operator CRD whose cluster copy differs.
# A CRD the cluster does not have is not drift: the operator is optional, and
# apply puts both in place with it. $get is how the CRD is read -- by name,
# returning it as cluster_crd does, or undef --, so the reconcile path and
# this detector read it the same way.
sub gpu_crds_differing {
    my ($class, $get) = @_;
    require OCP::Share;
    require YAML::XS;
    my $dir = OCP::Share->dir->child('gpu-operator', 'crds');
    my @differ;
    for my $crd (@GPU_CRDS) {
        my ($name, $file) = @$crd;
        my $have = $get->($name) or next;
        my $want = eval {
            local $YAML::XS::Boolean = 'JSON::PP';
            YAML::XS::LoadFile($dir->child($file)->stringify);
        } or next;
        next if $class->crd_fingerprint($have) eq $class->crd_fingerprint($want);
        push @differ, $name;
    }
    return @differ;
}

=method gpu_crds_differing

    my @names = OCP::Drift->gpu_crds_differing($get);

The names of the GPU Operator CRDs OCP ships (F<share/gpu-operator/crds>:
C<clusterpolicies.nvidia.com>, C<nvidiadrivers.nvidia.com>) whose copy in the
cluster differs from the shipped one, by L</crd_fingerprint>. C<$get> is a
coderef called with the API path of the CRD that returns the decoded CRD, or
undef when the cluster has none. A CRD the cluster does not have is not
drift (the operator is optional, and C<ocp apply> puts both in place with it),
and a shipped file that cannot be read is skipped. Callable on the class, so
the reconcile path and L</gpu_crd_drift> read the CRDs the same way.

=cut

# The GPU step re-applies the CRDs only where it runs, as it does the
# operator: elsewhere a differing CRD is report only, and its manual_step
# says why -- the GPU Operator probe's step_skips (k413).
my %GPU_CRD_PROBE = (
    component    => 'gpu_operator_crd',
    self_healing => 1,
    step_skips   => 'gpu_operator_step_skips',
);

sub gpu_crd_drift {
    my ($self) = @_;
    my @unknown;
    my $get = sub {
        my ($name) = @_;
        my ($crd, $unknown) = $self->_read_crd($name,
            in        => 'gpu_crd_drift',
            component => 'gpu_operator_crd',
            label     => "CRD $name",
        );
        push @unknown, $unknown if $unknown;
        return $crd;
    };
    my @differ = __PACKAGE__->gpu_crds_differing($get);
    my @drift;
    for my $name (@differ) {
        my $found = "GPU Operator CRD $name in the cluster differs from the one OCP ships";
        my ($skips, $unknown) = $self->_step_skips({ %GPU_CRD_PROBE, label => "CRD $name" }, undef, $found);
        if ($unknown) {
            push @drift, $unknown;
            next;
        }
        push @drift, {
            kind      => 'version',
            component => 'gpu_operator_crd',
            label     => "CRD $name",
            message   => defined $skips ? $found : $found.'; ocp apply re-applies it',
            remedy    => undef,
            (defined $skips ? (manual_step => $skips) : (self_healing => 1)),
        };
    }
    return @unknown, @drift;
}

=method gpu_crd_drift

    my @entries = $detector->gpu_crd_drift;

The GPU Operator CRDs in the cluster that differ from the ones OCP ships
(L</gpu_crds_differing>). One entry per CRD, C<kind =E<gt> 'version'>,
C<component =E<gt> 'gpu_operator_crd'>, label C<CRD NAME>, no remedy. Where the
GPU step of C<ocp apply> runs, the entry is C<self_healing>; where it skips the
cluster, the entry is report only and its C<manual_step> says why
(L</gpu_operator_step_skips>). A CRD that cannot be read (anything but a 404),
or a step check that cannot be made, is one C<kind =E<gt> 'error'> entry, drift
unknown, the cause carped to stderr once; those come first in the list.

=cut

# The cluster's CustomResourceDefinition $name as a plain struct, or undef
# when the cluster has none -- a 404, and only a 404 (k268). Any other
# failure dies with the client's error as it came; the caller says it.
#
# The one way OCP reads a CRD from the cluster (k471). The drift check
# (_read_crd below) and the writers (OCP::Cmd::Apply::K8s::crd_read, which
# skip_newer_crd, the reconcile path's gpu_crds_differing and node add's
# --node_ip check take) read it here: the one compares what the other is
# about to write, so both have to see the same CRD. A typed get of
# CustomResourceDefinition, made plain with object_to_struct; IO::K8s
# round-trips the four CRDs OCP ships without loss, so crd_fingerprint and
# crd_schema_diff see what the raw GET and decode_json handed them before
# (k420; t/471 holds it).
sub cluster_crd {
    my ($self, $api, $name) = @_;
    my $crd = eval { $api->get('CustomResourceDefinition', name => $name) };
    if (my $err = $@) {
        return undef if OCP::ErrorLine::api_status_is($err, 404);
        die $err;
    }
    return $crd ? $api->k8s->object_to_struct($crd) : undef;
}

=method cluster_crd

    my $crd = OCP::Drift->cluster_crd($api, 'ocpnodes.ocp.internal');

The cluster's C<CustomResourceDefinition> of that name as a plain hashref
(a typed get, through C<object_to_struct>), or C<undef> when the cluster
answers 404. Any other failure dies with the client's error. The drift check
and the writers of OCP's and the GPU Operator's CRDs read a CRD through it
alike.

=cut

# The cluster's CRD $name, as ($crd, $unknown): cluster_crd's struct, or
# undef when the cluster has none. Any other failure leaves $crd undef and
# makes $unknown its error entry (drift unknown, the cause carped once),
# built from %e: in, component, label.
sub _read_crd {
    my ($self, $name, %e) = @_;
    my $crd = eval { $self->cluster_crd($self->api, $name) };
    my $err = $@ or return $crd;
    return (undef, $self->_unknown_drift($err,
        %e,
        op     => 'get',
        object => "CustomResourceDefinition $name",
    ));
}

#
# OCP's own CRDs (k291)
#
# OCPNode and OCPNodeProvider, as share/robocop/crds ships them: the files
# OCP::Cmd::Apply::CR::ensure_crds applies on every ocp apply, deploy and
# reconcile alike. A cluster whose copy an older OCP installed went unnoticed:
# the drift check did not look, and only the node CR step re-applied the CRD,
# silently -- while the API server dropped, without an error, every field the
# old schema did not declare. Live on amdlab: spec.nodeIP from `ocp node add
# --node_ip` against a CRD from before k254 (k290).
#
# Compared are property paths, not schemas as text, for crd_fingerprint's
# reason: the apiserver stores a CRD normalised. The names are also exactly
# what decides what it keeps of an object. Two directions:
#
#   the image declares what the cluster does not -- the cluster's CRD is
#     older: drift that the node CR step of ocp apply closes (self_healing).
#   the cluster declares what the image does not -- it is newer than this
#     ocp. Reported, not "fixed": writing this ocp's CRD over it would drop
#     those fields from every object, which is the bug above the other way
#     round, so ensure_crds leaves such a CRD as it is, and so does `ocp
#     deploy-robocop` since k311 -- both through
#     OCP::Cmd::Apply::CR::skip_newer_crd, whose judge is crd_schema_diff as
#     well. The flip side: the day OCP drops a field from its own
#     CRDs, every cluster will read as newer than the image that dropped it,
#     until something better than field names tells the two apart.

# Every CustomResourceDefinition in share/robocop/crds, in the order
# ensure_crds applies them. Dies when the directory is not there.
sub shipped_ocp_crds {
    my ($class) = @_;
    require OCP::Share;
    require YAML::XS;
    my $dir = OCP::Share->dir->child('robocop', 'crds');
    die "OCP's CRDs not found: $dir is not a directory\n" unless -d $dir;
    return grep { ref $_ eq 'HASH' && ($_->{kind} // '') eq 'CustomResourceDefinition' }
        map {
            local $YAML::XS::Boolean = 'JSON::PP';
            YAML::XS::LoadFile($_->stringify);
        } sort $dir->children(qr/\.ya?ml$/);
}

=method shipped_ocp_crds

    my @crds = OCP::Drift->shipped_ocp_crds;

Every C<CustomResourceDefinition> in F<share/robocop/crds>, decoded, in file
order. Dies with the path when the directory is not there.

=cut

# Every property path a CRD's schema declares under spec and status, as
# { version name => { path => 1 } }. A path names a property from the top of
# the object, the items of an array through []: spec.nodeIP,
# status.hostKeys[].fingerprint. spec and status count themselves.
sub crd_property_paths {
    my ($class, $crd) = @_;
    my %paths;
    for my $version (@{ _dig($crd, qw(spec versions)) // [] }) {
        next unless ref $version eq 'HASH';
        my $root = _dig($version, qw(schema openAPIV3Schema properties));
        my %p;
        for my $part (qw(spec status)) {
            my $schema = ref $root eq 'HASH' ? $root->{$part} : undef;
            next unless ref $schema eq 'HASH';
            $p{$part} = 1;
            $class->_schema_paths($schema, $part, \%p);
        }
        $paths{ $version->{name} // '?' } = \%p;
    }
    return \%paths;
}

=method crd_property_paths

    my $paths = OCP::Drift->crd_property_paths($crd);
    # { v1 => { spec => 1, 'spec.nodeIP' => 1, 'status.hostKeys[].fingerprint' => 1, ... } }

Every property path a CRD's schema declares under C<spec> and C<status>, per
version name. The items of an array are named by C<[]>; C<spec> and
C<status> count themselves.

=cut

sub _schema_paths {
    my ($class, $schema, $path, $into) = @_;
    return unless ref $schema eq 'HASH';
    $class->_schema_paths($schema->{items}, $path . '[]', $into)
        if ref $schema->{items} eq 'HASH';
    my $props = $schema->{properties};
    return unless ref $props eq 'HASH';
    for my $name (keys %$props) {
        $into->{"$path.$name"} = 1;
        $class->_schema_paths($props->{$name}, "$path.$name", $into);
    }
}

# What two CRDs' schemas do not share, as (\@want_only, \@have_only): the
# property paths only $want declares (the shipped CRD) and only $have
# declares (the cluster's), sorted. A path under one that is missing as well
# is left out -- spec.hetzner stands for everything under it. Each carries its
# version ("v1:spec.nodeIP") only where the two hold more than one version
# between them.
sub crd_schema_diff {
    my ($class, $have, $want) = @_;
    my $h = $class->crd_property_paths($have);
    my $w = $class->crd_property_paths($want);
    my @versions = do { my %v = map { $_ => 1 } keys %$h, keys %$w; sort keys %v };
    my $only = sub {
        my ($in, $not) = @_;
        my @out;
        for my $v (@versions) {
            my %there = %{ $not->{$v} // {} };
            my %diff  = map { $_ => 1 } grep { !$there{$_} } keys %{ $in->{$v} // {} };
            for my $path (sort keys %diff) {
                (my $parent = $path) =~ s/(?:\A[^.]*|\.[^.]*)\z//;
                $parent =~ s/(?:\[\])+\z//;
                next if length $parent && $diff{$parent};
                push @out, (@versions > 1 ? "$v:" : '') . $path;
            }
        }
        return \@out;
    };
    return ($only->($w, $h), $only->($h, $w));
}

=method crd_schema_diff

    my ($want_only, $have_only) = OCP::Drift->crd_schema_diff($live, $shipped);

The property paths only C<$shipped> declares and those only C<$live>
declares, each a sorted arrayref. A path whose parent is in the same list is
left out (C<spec.hetzner> stands for everything under it), and a path
carries its version (C<v1:spec.nodeIP>) only when the two CRDs hold more than
one version between them. L</ocp_crd_drift> and
L<OCP::Cmd::Apply::CR/ensure_crds> judge by it alike.

=cut

sub ocp_crd_drift {
    my ($self) = @_;

    my @shipped = eval { $self->shipped_ocp_crds };
    if (my $err = $@) {
        # A package without them is no cluster without drift: unknown.
        chomp $err;
        carp "OCP::Drift::ocp_crd_drift: $err";
        return {
            kind      => 'error',
            component => 'ocp_crd',
            label     => 'OCP CRDs',
            expected  => undef,
            actual    => undef,
            message   => "OCP CRDs: could not read the ones this ocp ships, drift unknown: $err",
            remedy    => undef,
        };
    }

    my @drift;
    for my $want (@shipped) {
        my $name  = _dig($want, qw(metadata name)) or next;
        my $kind  = _dig($want, qw(spec names kind)) // $name;
        my $label = "$kind CRD";
        my ($have, $unknown) = $self->_read_crd($name,
            in        => 'ocp_crd_drift',
            component => 'ocp_crd',
            label     => $label,
        );
        if ($unknown) {
            push @drift, $unknown;
            next;
        }

        my %entry = (
            component => 'ocp_crd',
            label     => $label,
            expected  => undef,
            actual    => undef,
            remedy    => undef,
        );

        # Every apply installs them, with or without robocop.
        unless ($have) {
            push @drift, { %entry,
                kind         => 'missing',
                message      => "$label ($name) is not installed; ocp apply installs it",
                self_healing => 1,
            };
            next;
        }

        my ($lacks, $extra) = $self->crd_schema_diff($have, $want);
        next unless @$lacks || @$extra;

        if (@$extra) {
            push @drift, { %entry,
                kind        => 'version',
                message     => "$label ($name) in the cluster declares " . join(', ', @$extra)
                    . ', which this ocp does not know'
                    . (@$lacks ? ', and lacks ' . join(', ', @$lacks) . ', which it declares' : '')
                    . ': newer than this ocp, which leaves it as it is',
                manual_step => 'Run ocp apply with the ocp that installed it. This one does not'
                    . ' write its own CRD over it: the API server would drop '
                    . (@$extra == 1 ? 'that field' : 'those fields') . " from every $kind.",
            };
            next;
        }

        push @drift, { %entry,
            kind         => 'version',
            message      => "$label ($name) in the cluster lacks " . join(', ', @$lacks)
                . ', which this ocp declares, and the API server drops what it does not declare;'
                . ' ocp apply updates it',
            self_healing => 1,
        };
    }

    return @drift;
}

=method ocp_crd_drift

    my @entries = $detector->ocp_crd_drift;

OCP's own CRDs, C<OCPNode> and C<OCPNodeProvider>, compared with the ones
this ocp ships in F<share/robocop/crds>. The API server drops every
field of an object that the stored CRD does not declare, without an error, so
an OCPNode CRD from before it declared C<spec.nodeIP> lost that field from
C<ocp node add --node_ip> while the drift check said nothing. Compared are the property
paths under C<spec> and C<status> (L</crd_schema_diff>), not the schemas as
text, which the API server stores normalised. One entry per CRD that
differs, C<component =E<gt> 'ocp_crd'>, label C<"$kind CRD">, and none carries
a C<remedy>. What else an entry says depends on why the CRD differs:

=over 4

=item * The cluster's CRD lacks paths the shipped one declares: it is older.
C<kind =E<gt> 'version'>, C<self_healing>: the node CR step of C<ocp apply>
writes the shipped one over it.

=item * The cluster's CRD declares paths the shipped one does not: it is
newer than this ocp (a downgrade). C<kind =E<gt> 'version'>, with a
C<manual_step>, and reported only: L<OCP::Cmd::Apply::CR> leaves such a CRD
as it is, for C<ocp apply> and C<ocp deploy-robocop> alike, because writing
this one over it would drop those fields from every object. The flip side:
once OCP drops a field from its own CRDs, every cluster reads as newer than
the ocp that dropped it.

=item * The cluster has no such CRD (a 404, and only a 404): C<kind =E<gt>
'missing'>, C<self_healing>.

=item * It cannot be read, or the shipped CRDs cannot: one C<kind =E<gt>
'error'> entry naming the cause, carped to stderr, as for the probes of
L</component_drift>.

=back

=cut

sub detect {
    my ($self) = @_;

    my @drift;
    if ($self->api) {
        push @drift, $self->spec_drift;
        push @drift, $self->component_drift;
        push @drift, $self->gpu_crd_drift;
        push @drift, $self->ocp_crd_drift;
        push @drift, $self->registry_dns_drift;
        push @drift, $self->pod_cidr_drift;
        push @drift, $self->gateway_mode_drift;
        push @drift, $self->cert_manager_gateway_api_drift;
        push @drift, $self->api_server_cert_drift;
    }
    push @drift, $self->rex_probe_drift, $self->datastore_drift if $self->rex_prober;

    return \@drift;
}

=method detect

    my $drift = $detector->detect;

All drift, as an arrayref of entries.

=cut

#
# Spec drift: what ocp.yaml pinned vs. what the cluster reports
#

sub spec_drift {
    my ($self) = @_;

    my $config = $self->config;
    my @cps    = @{ $config->control_planes };

    # The address OCP reaches each control plane at: private_ip under
    # address: private (k453), else public_ip -- as cluster_status and
    # _probe_hosts read it.
    my @pinned;
    for my $i (0 .. $#cps) {
        my $cp = $cps[$i];
        next unless ref $cp eq 'HASH';
        my $key = $config->uses_private_address($cp) ? 'private_ip' : 'public_ip';
        my $pin = $cp->{$key};
        push @pinned, [ $config->control_plane_node_name($i), $key, $pin ]
            if defined $pin && !ref $pin && length $pin;
    }
    return unless @pinned && $self->api;

    my %unknown = (in => 'spec_drift', op => 'list', component => 'spec', label => 'Control-plane addresses');

    # The OCPNodes apply wrote for the control planes. No OCPNode CRD (a 404)
    # is nothing to compare, ocp_crd_drift reports the CRD; any other failed
    # list is drift unknown, never "no drift" (k268).
    my $list = eval { $self->api->list('OCPNode', namespace => 'ocp-system') };
    my $err  = $@;
    return $self->_unknown_drift($err, %unknown, object => 'OCPNode in ocp-system') unless $list;
    my %ocpnode;
    my $items = _dig($list, 'items');
    for my $item (ref $items eq 'ARRAY' ? @$items : ()) {
        my $h = $self->_plain($item) or next;
        my $name = _dig($h, qw(metadata name));
        $ocpnode{$name} = $h if defined $name;
    }

    my (%node_addresses, $nodes_read, @drift);
    for my $p (@pinned) {
        my ($name, $key, $pin) = @$p;
        my $h = $ocpnode{$name} or next;

        # Its status.publicIP is the Node's ExternalIP, else its InternalIP:
        # behind NAT or on a private network that is not the pinned address.
        # So the pin is drift only when it is none of the addresses the
        # cluster knows the machine by.
        my @reported = grep { defined $_ && !ref $_ && length $_ && $_ ne '-' }
            map { _dig($h, 'status', $_) } qw(publicIP nodeIP);
        next unless @reported;
        next if grep { $_ eq $pin } @reported;

        unless ($nodes_read++) {
            my $nodes = eval { $self->api->list('Node') };
            my $nerr  = $@;
            unless ($nodes) {
                my $u = $self->_unknown_drift($nerr, %unknown, object => 'Node');
                return $u if $u;
            }
            my $node_items = $nodes ? _dig($nodes, 'items') : undef;
            for my $item (ref $node_items eq 'ARRAY' ? @$node_items : ()) {
                my $n = $self->_plain($item) or next;
                my $nn = _dig($n, qw(metadata name));
                next unless defined $nn;
                my $addrs = _dig($n, qw(status addresses));
                $node_addresses{$nn} = [ map { ref $_ eq 'HASH' ? $_->{address} // () : () }
                                         @{ ref $addrs eq 'ARRAY' ? $addrs : [] } ];
            }
        }
        next if grep { defined $_ && $_ eq $pin } @{ $node_addresses{$name} // [] };

        my $actual = $reported[0];
        push @drift, {
            kind      => 'spec',
            component => $name,
            label     => $name,
            expected  => $pin,
            actual    => $actual,
            message   => "$name: ocp.yaml pins $key $pin, the cluster reports $actual",
            remedy    => undef,
        };
    }

    return @drift;
}

# A listed item as a plain hash: an IO::K8s object through object_to_struct,
# a hash as it is; undef when neither works.
sub _plain {
    my ($self, $item) = @_;
    return $item if ref $item eq 'HASH';
    return eval { $self->api->k8s->object_to_struct($item) };
}

=method spec_drift

    my @entries = $detector->spec_drift;

The control-plane addresses F<ocp.yaml> pins, held against what the cluster
reports. Only with an L</api>. The pinned address is C<private_ip> under
C<address: private>, else C<public_ip>; control plane I<i> is matched to the
OCPNode of the name apply gives it (L<OCP::Config/control_plane_node_name>).
A pin is drift only when it is none of that OCPNode's C<status.publicIP> and
C<status.nodeIP> and none of its Node's C<status.addresses>: one
C<kind =E<gt> 'spec'> entry per control plane, with no C<remedy> -- a moved
address is for a human to judge. No pin, no such OCPNode or no address on it is
no entry. No OCPNode CRD (a 404) is none; any other failed list of the
OCPNodes or Nodes is one C<kind =E<gt> 'error'> entry, component C<spec>,
drift unknown.

=cut

#
# Component drift: target versions vs. what runs in the cluster
#

# The params a component's upgrade task runs with: the target version, the
# distribution (the Rex tasks fetch the node's admin kubeconfig by it, RKE2's
# when it is missing, and hand it on to Rex::Rancher's Cilium calls; no task
# runs kubectl since k198) and the probe's remedy_pins. `ocp update` drives
# the same tasks and builds its params here too, so the two paths cannot
# drift apart (k163).
# Callable on the class: update has a config, not a drift detector.
sub remedy_params {
    my ( $self, $config, $component, $version ) = @_;
    my ($probe) = grep { $_->{component} eq $component } @COMPONENT_PROBES;
    my $pins = $probe ? $probe->{remedy_pins} // {} : {};
    my $from_config = $probe ? $probe->{remedy_config} // {} : {};
    my %configured;
    for my $param (keys %$from_config) {
        my $method = $from_config->{$param};
        my $v = $config->$method;
        next unless defined $v;
        next if ref $v eq 'HASH'  && !%$v;
        next if ref $v eq 'ARRAY' && !@$v;
        $configured{$param} = $v;
    }
    my $lists = $probe ? $probe->{remedy_lists} // {} : {};
    return {
        version      => $version,
        distribution => $config->distribution,
        (map { $_ => OCP::Versions->get_component_version($pins->{$_}) } keys %$pins),
        (map { my $m = $lists->{$_}; $_ => [ OCP::Versions->$m ] } keys %$lists),
        %configured,
    };
}

=method remedy_params

    my $params = OCP::Drift->remedy_params($config, 'cert_manager', $version);

The params a component's upgrade task runs with: C<version>, the config's
C<distribution>, the probe's C<remedy_pins> resolved from
L<OCP::Versions>, and its C<remedy_config> read off the config (for Cilium the
C<helm_values> from F<ocp.yaml>'s C<cilium:>, so an upgrade keeps them).
Callable on the class. Both a drift remedy and
L<OCP::Cmd::Update> build their Rex params here, so the two paths drive a
task the same way.

=cut

sub component_drift {
    my ($self) = @_;

    my $config = $self->config;
    my @drift;

    for my $probe (@COMPONENT_PROBES) {
        my $skip = $probe->{skip_if};

        # The name is from a constant table in this distribution, the target
        # is a method on OCP::Config in the same distribution. There is no
        # scenario where the table names something the target legitimately
        # lacks -- it can only mean the probe or the predicate was renamed
        # out of sync. The old `can &&` silently let such a probe run and
        # turned `nocert: true` into a false cert-manager drift report.
        croak "skip_if target not found on OCP::Config: $skip"
            if $skip && !$config->can($skip);

        # A predicate OCP::Config refuses -- a switch that is neither true nor
        # false (k320), nocert: no -- says neither skip nor check. detect died
        # on it, and ocp status had no drift report at all (k332). The probe
        # is a check that could not be made instead, and the others run.
        my $skipped = $skip ? eval { $config->$skip ? 1 : 0 } : 0;
        unless (defined $skipped) {
            push @drift, $self->_refused_drift($@, $probe);
            next;
        }
        next if $skipped;

        my $expected = OCP::Versions->get_component_version($probe->{component});
        next unless defined $expected;

        my $object = eval {
            $self->api->get($probe->{kind},
                name => $probe->{name},
                (defined $probe->{namespace} ? (namespace => $probe->{namespace}) : ()),
            );
        };
        my $err = $@;

        unless ($object) {
            # Only a 404 says the object is not there. Every other failed read
            # -- an RBAC denial, an apiserver 5xx, a TLS error -- says nothing
            # about the component, and used to read as absent all the same: no
            # drift at all for an optional probe, a 'missing' entry for the
            # others, one whose remedy installs from nothing (k256, the class
            # of k119). It is an 'error' entry instead: drift unknown, not clean.
            my $where = join '/', grep { defined } $probe->{namespace}, $probe->{name};
            my $unknown = $self->_unknown_drift($err,
                in        => 'component_drift',
                op        => 'get',
                object    => "$probe->{kind} $where",
                component => $probe->{component},
                label     => $probe->{label},
                expected  => $expected,
            );
            if ($unknown) {
                push @drift, $unknown;
                next;
            }

            # Not every component belongs on every cluster. Reporting the GPU
            # operator as missing on a machine with no NVIDIA card would put a
            # permanent finding on `ocp status` that nothing should ever act on.
            next if $probe->{optional};

            push @drift, {
                kind      => 'missing',
                component => $probe->{component},
                label     => $probe->{label},
                expected  => $expected,
                actual    => undef,
                message   => "$probe->{label} is not deployed (expected $expected)",
                # A deploy step of ocp apply handles this, not an upgrade --
                # unless the remedy is one that installs from nothing.
                remedy    => $probe->{remedy_if_missing}
                    ? $self->_probe_remedy($probe, $expected) : undef,
                ($probe->{self_healing} ? (self_healing => 1) : ()),
            };
            next;
        }

        my ($actual, $want_tag, $same) = $self->version_against_pin($probe, $object, $expected);

        next unless length $actual;

        my @wrong;
        my $want = $probe->{expect_annotations} // {};
        for my $annotation (sort keys %$want) {
            my $have = _dig($object, qw(metadata annotations), $annotation);
            push @wrong, "$annotation is $have, expected $want->{$annotation}"
                if defined $have && $have ne $want->{$annotation};
        }

        next if $same && !@wrong;

        my $message = "$probe->{label} runs $actual"
            . ($same ? '' : ", expected $want_tag")
            . join('', map { "; $_" } @wrong);

        # A self_healing probe whose step skips this cluster is report only,
        # and says why (k313).
        my ($skips, $unknown) = $self->_step_skips($probe, $expected, $message);
        if ($unknown) {
            push @drift, $unknown;
            next;
        }

        push @drift, {
            kind      => 'version',
            component => $probe->{component},
            label     => $probe->{label},
            expected  => $expected,
            actual    => $actual,
            message   => $message,
            remedy    => $self->_probe_remedy($probe, $expected),
            ($probe->{self_healing} && !defined $skips ? (self_healing => 1) : ()),
            (defined $skips ? (manual_step => $skips) : ()),
        };
    }

    push @drift, $self->distribution_drift;

    return @drift;
}

=method component_drift

Running component versions that differ from the version manifest, plus
components that should be deployed but are missing.

Probed are Cilium, cert-manager, NFD, the GPU operator and the AMD GPU
DaemonSets: those whose running version can be read off a workload OCP writes
itself. Beside them the
Gateway API CRD bundle, which runs no image: its version is the
C<gateway.networking.k8s.io/bundle-version> annotation on the C<gateways> CRD,
and a C<gateway.networking.k8s.io/channel> other than C<standard> is drift too.
Its remedy, the Rex task C<update_gateway_api>, re-applies the pinned bundle
and restarts C<cilium-operator>; it installs from nothing as well, so a
missing bundle carries the remedy too. The remaining
GPU pins (toolkit, device plugin, DCGM, DCGM exporter, driver) go into the
C<ClusterPolicy> the operator reconciles, not into a Deployment of OCP's, and
are deliberately not guessed at — see the comment on C<@COMPONENT_PROBES>.

Absence of the GPU operator is not reported: it only belongs on a cluster with
an NVIDIA card. Neither it nor NFD carries a remedy, because no Rex task
upgrades them — their version lives in a generated manifest that C<ocp apply>
re-applies, which is what C<self_healing> on those entries says.

The GPU operator's entry says so only where that happens: the GPU step of
C<ocp apply> runs under C<gpu.enabled> and for a node NFD labelled NVIDIA
(L</nvidia_gpu_nodes>), and skips any other cluster, leaving a running
operator as it is. An operator off its pin under C<gpu.enabled: false>, or
with no such node, is reported without C<self_healing>, with a
C<manual_step> that says why: report only, as C<ocp apply> treats it. When
that cannot be told -- a C<gpu.enabled> L<OCP::Config> refuses, a Node list
that fails with anything but a 404 -- the finding is a C<kind =E<gt>
'error'> entry instead, its message the difference found and that what
C<ocp apply> does about it is unknown, with the cause, carped to stderr.

NFD is two probes of the one C<nfd> pin, because its manifest runs that image
twice: the C<nfd-master> Deployment (label C<NFD>) and the C<nfd-worker>
DaemonSet (label C<NFD DaemonSet>). Either can run another image, or be gone,
on its own, and the entry names the one that does.

The AMD GPU stack is probed the same way: the device plugin, the node
labeller (tag C<labeller-E<lt>amd_device_pluginE<gt>>), the DRA kubelet plugin
and the metrics exporter, each read off its DaemonSet's first container image.
Their namespace and names are C<%OCP::Drift::AMD_GPU_DAEMONSETS>, keyed
C<device_plugin>, C<labeller>, C<dra> and C<metrics>: the names
L<Rex::Rancher::K8s> deploys them under, all in C<kube-system> (the C<dra> and
C<metrics> entries are upstream's Helm defaults, which no released Rex::Rancher
deploys yet). All four
are optional — they exist only on clusters with an AMD card, and C<gpu.amd>
decides which of them run — and C<self_healing>: the AMD GPU step of
C<ocp apply> redeploys a DaemonSet that runs another tag than its pin. It
sees a pin bump in its options hash, and an image changed in the cluster by
reading the DaemonSet as this probe does, through L</version_against_pin>.

Only a 404 on a probe's read counts as "not there". Any other failed
read -- an RBAC denial, an apiserver 5xx, a TLS error -- says nothing about
the component: the probe becomes one C<kind =E<gt> 'error'> entry with no
remedy, whose message names the object and the exception, and the same
exception is carped to stderr. That holds for the optional probes, which
would otherwise report nothing, and for the others, which would otherwise
report the component missing.

A probe whose switch in F<ocp.yaml> L<OCP::Config> refuses -- cert-manager
under a C<nocert> that is neither true nor false, such as C<nocert: no>
-- is neither skipped nor read: it is one C<kind =E<gt> 'error'> entry
too, whose message carries the line L<OCP::Config/validate> gives, carped to
stderr once, and the other probes run.

=cut

# The Rex remedy a probe names, its params built by remedy_params; undef when
# the probe names none. One place for the version and the missing entry.
sub _probe_remedy {
    my ($self, $probe, $expected) = @_;
    return undef unless $probe->{remedy};

    return {
        type   => $probe->{remedy_type} // 'rex',
        task   => $probe->{remedy},
        params => $self->remedy_params($self->config, $probe->{component}, $expected),
    };
}

# What $object runs against $probe's pin $expected, read the way
# component_drift reads every probe: ($actual, $want_tag, $same). $actual is
# the version annotation, or the tag of the first container's image -- ''
# when there is none, which is not compared. $want_tag is the tag the pin
# stands for (the entry keeps the pin as written), $same whether the two are
# one version. The steps of ocp apply that close such drift ask the same
# before they call a workload up to date, so status and apply read it one
# way: the AMD GPU step for its DaemonSets (k350), setup_nfd and
# setup_gpu_operator for theirs (OCP::Cmd::Apply::Workloads::off_pin, k351).
sub version_against_pin {
    my ($class, $probe, $object, $expected) = @_;

    my $actual;
    if (my $annotation = $probe->{version_annotation}) {
        $actual = _dig($object, qw(metadata annotations), $annotation) // '';
    } else {
        my $image = _dig($object, qw(spec template spec containers)) || [];
        $image = ref $image eq 'ARRAY' ? _dig($image->[0], 'image') : undef;
        $actual = image_version($image);
    }

    my $want_tag = ($probe->{tag_prefix} // '') . $expected;
    return ($actual, $want_tag, _same_version($actual, $want_tag));
}

=method version_against_pin

    my ($actual, $want_tag, $same) = OCP::Drift->version_against_pin($probe, $object, $expected);

What C<$object> runs against the pin C<$expected> of C<$probe> (an entry of
C<@COMPONENT_PROBES>), read as L</component_drift> reads it: the version
annotation or the tag of the first container's image (C<''> when there is
none, which is not compared), the tag the pin stands for with the probe's
C<tag_prefix>, and whether the two are one version. Callable on the class.
L<OCP::Cmd::Apply::AMDGPU> asks it before it calls a DaemonSet up to date,
and L<OCP::Cmd::Apply::Workloads> before it calls NFD or the GPU
operator up to date.

=cut

# Whether a plain `ocp apply` closes drift entry $entry (k313): it runs the
# entry's remedy, re-applies its manifest (self_healing), or deploys what is
# missing. Everything else it names and leaves, report only; a check that
# could not be made (kind error) is neither. ocp status counts the entries
# this says yes to as reconcilable, ocp apply --dry-run as the differences a
# real run acts on, and reconcile sends no one to ocp update over them: one
# line for all three. The entry alone decides. Where the step that re-applies
# a component skips the cluster, its probe has left self_healing off already
# (step_skips), so no caller needs to know more about the cluster.
sub apply_closes {
    my ($class, $entry) = @_;
    my $kind = $entry->{kind} // '';
    return 0 if $kind eq 'error';
    return $entry->{remedy} || $entry->{self_healing} || $kind eq 'missing' ? 1 : 0;
}

=method apply_closes

    my $closes = OCP::Drift->apply_closes($entry);

True when a plain C<ocp apply> closes the drift entry: it runs its
C<remedy>, re-applies its manifest (C<self_healing>), or deploys what is
C<missing>. Every other entry is report only, and an entry of kind C<error>
is neither. L<OCP::Cmd::Status> counts these entries as "can be reconciled
automatically" and sets C<fixable> by it, and C<ocp apply --dry-run> counts
them as the differences a real run would act on: one rule for both.
Callable on the class; it reads nothing but the entry.

=cut

# The Nodes NFD labelled with an NVIDIA GPU (@NVIDIA_GPU_LABELS), each once,
# in the order listed: the nodes setup_gpu_operator runs for, and with none
# it skips. Listed through $api one label selector at a time, as that step
# lists them. A 404 lists nothing; any other failure dies with its cause,
# naming the selector, as OCP::Cmd::Apply::K8s::read_or_absent words it.
# That step, the dry run's gpu_dry_run and the GPU Operator probe's
# step_skips read it here, so the three cannot tell it apart (k313).
sub nvidia_gpu_nodes {
    my ($class, $api) = @_;
    my (%seen, @nodes);
    for my $label (@NVIDIA_GPU_LABELS) {
        my $selector = "$label=true";
        my $list = eval { $api->list('Node', labelSelector => $selector) };
        if (my $err = $@) {
            next if OCP::ErrorLine::api_status_is($err, 404);
            # In read_or_absent's words since k437: an API error as the
            # line naming the server, no location, no raw body.
            die "could not read Nodes labelled $selector: ".OCP::ErrorLine::cause_line($err)."\n";
        }
        my $items = _dig($list, 'items');
        push @nodes, grep { !$seen{ _dig($_, qw(metadata name)) // '' }++ }
            @{ ref $items eq 'ARRAY' ? $items : [] };
    }
    return @nodes;
}

=method nvidia_gpu_nodes

    my @nodes = OCP::Drift->nvidia_gpu_nodes($api);

The Nodes NFD labelled with an NVIDIA GPU, each once: those with
C<feature.node.kubernetes.io/pci-0300_10de.present> or
C<feature.node.kubernetes.io/pci-0302_10de.present> set to C<true>
(C<@OCP::Drift::NVIDIA_GPU_LABELS>), listed one label selector at a time. A
404 lists nothing; any other failure dies with
C<could not read Nodes labelled SELECTOR: CAUSE>. The GPU step of C<ocp
apply> runs for these nodes and skips a cluster without one; its dry run and
the GPU operator probe read them here as well. Callable on the class.

=cut

# Why the step that re-applies $probe's manifest skips this cluster: ($why),
# the 'version' entry's manual_step, or () when that step runs -- or when the
# probe is not self_healing or names no step_skips (k313). A step_skips that
# cannot tell makes the entry one that could not be checked, returned as
# (undef, $entry): its message what was found ($found) and that what ocp
# apply does about it is unknown, with the cause. Each step_skips method is
# asked once per detector (k413): the probes that share a step share its
# answer, and its failure is carped once. The entry names the method as its
# step, so a caller can count every entry of one failed step check as one.
sub _step_skips {
    my ($self, $probe, $expected, $found) = @_;
    my $method = $probe->{self_healing} && $probe->{step_skips} or return;
    my $answer = $self->_step_answers->{$method} //= do {
        my $why = eval { $self->$method };
        my $err = $@;
        _say_failed("OCP::Drift: whether ocp apply re-applies $probe->{label}: ", $err) if $err;
        [ $why, $err ];
    };
    my ($why, $err) = @$answer;
    return $why unless $err;
    return (undef, {
        kind      => 'error',
        component => $probe->{component},
        label     => $probe->{label},
        expected  => $expected,
        actual    => undef,
        message   => "$found; whether ocp apply re-applies it is unknown: " . OCP::ErrorLine::one_line($err),
        remedy    => undef,
        step      => $method,
    });
}

# The nodes the GPU step runs for, from this detector's one read of them
# (k469); a read that failed dies with its error on every ask.
sub gpu_step_nodes {
    my ($self) = @_;
    my ($err, $nodes) = @{ $self->_gpu_step_nodes };
    die $err if $err;
    return @$nodes;
}

=method gpu_step_nodes

    my @nodes = $detector->gpu_step_nodes;    # dies when the list failed

L</nvidia_gpu_nodes> over the detector's C<api>, read once per detector:
every later ask answers from that read, and a list that failed dies with the
same error each time. L</gpu_operator_step_skips> asks it, and so does the
dry run's C<gpu_dry_run> when it is handed the detector: the GPU step's gate
is one Node list for both.

=cut

# step_skips of the GPU Operator probe (k313) and the GPU Operator CRD probe
# (k413): setup_gpu_operator re-applies the operator and its CRDs only under
# gpu.enabled and for a node NFD labelled NVIDIA, and anywhere else skips,
# leaving them as they are. The same two reads that step makes, in its
# order; a gpu.enabled OCP::Config refuses, or a Node list that fails, dies
# here as it fails the step there. The dry run's gpu_dry_run reads the same
# nodes and names this check as its step when that list fails.
sub gpu_operator_step_skips {
    my ($self) = @_;
    return 'gpu.enabled is false, so ocp apply leaves the GPU Operator as it is;'
        . ' with gpu.enabled: true it re-applies it.'
        unless $self->config->gpu_enabled;
    return if $self->gpu_step_nodes;
    return 'No node carries an NFD NVIDIA label (pci-0300_10de or pci-0302_10de),'
        . ' so ocp apply leaves the GPU Operator as it is.';
}

=method gpu_operator_step_skips

    my $why = $detector->gpu_operator_step_skips;    # dies when it cannot tell

Why the GPU step of C<ocp apply> skips this cluster -- C<gpu.enabled> is
false, or no node NFD labelled NVIDIA (L</nvidia_gpu_nodes>) -- as one
sentence, or nothing when the step runs. These are the step's own reads, in
its order: a C<gpu.enabled> L<OCP::Config> refuses, or a Node list that
fails, dies here as the step does. The GPU Operator probe and the GPU
Operator CRD probe ask it, so neither tells another story than the step.

=cut

# The Kubernetes distribution itself. Upgrading it is a node-by-node dance,
# so this is reported but never auto-remedied.
sub distribution_drift {
    my ($self) = @_;

    my $config = $self->config;
    my $dist   = $config->distribution;
    my $expected = $config->version || OCP::Versions->get_component_version($dist);
    return unless defined $expected && length $expected;

    my $list = eval { $self->api->list('Node') };
    if (!$list && $@) {
        # The bare `eval { ... } or return` here used to swallow API failures
        # entirely: a revoked token, an RBAC denial, a TLS error, an apiserver
        # 5xx -- any of them made `ocp status` print a green drift summary
        # saying nothing was drifted, with no warning, no log, and no entry
        # in the drift table (k119). Surface it as a drift entry of its
        # own kind and carp it to stderr, the same way OCP::Cmd::Status
        # handles its `list_nodes` failure.
        my $err = $@;
        _say_failed("OCP::Drift::distribution_drift: list('Node') failed: ", $err);
        return {
            kind      => 'error',
            component => $dist,
            label     => "$dist kubelet versions",
            expected  => $expected,
            actual    => undef,
            message   => "$dist kubelet versions: could not list Nodes: " . _failed_line($err),
            remedy    => undef,
        };
    }
    return unless $list;
    my $items = _dig($list, 'items') || [];
    return unless ref $items eq 'ARRAY' && @$items;

    my @drift;
    for my $node (@$items) {
        my $name    = _dig($node, qw(metadata name)) // '<unknown>';
        my $running = _dig($node, qw(status nodeInfo kubeletVersion));
        next unless defined $running && length $running;
        next if _same_version($running, $expected);

        push @drift, {
            kind      => 'version',
            component => $dist,
            label     => "$dist on $name",
            expected  => $expected,
            actual    => $running,
            message   => "$name runs $running, expected $expected",
            remedy    => undef,
        };
    }

    return @drift;
}

=method distribution_drift

Nodes whose kubelet version differs from the configured distribution version.
Never carries a remedy — distribution upgrades are a manual, node-by-node
operation.

If the C<list('Node')> call fails (revoked token, RBAC denial, TLS, apiserver
5xx), the sub returns one C<kind =E<gt> 'error'> entry naming the distribution
and the underlying exception, and carps the same exception to stderr. The
silent return that used to leave C<ocp status> printing a green drift summary
on a cluster it could not actually query is gone.

=cut

#
# registry.local in CoreDNS
#
# Neither distribution lets OCP own this record. On k3s the ConfigMap belongs
# to the coredns addon (owner-gvk k3s.cattle.io/v1, Kind=Addon); the deploy
# controller restores its own Corefile whenever it re-applies that addon — a
# k3s upgrade, a server restart — and takes the registry.local entry with it.
# On RKE2 the ConfigMap belongs to the rke2-coredns Helm release and a chart
# upgrade resets it the same way. Observed on cortex: the entry was gone.
#
# `ocp apply` writes it back on every run, so the cluster heals itself the next
# time someone applies. What it did not do is say that the record was missing
# in the meantime, and the gap is quiet: image pulls for registry.local go
# through the containerd mirror to localhost:30501 and never ask DNS, so
# nothing breaks loudly. This probe is what makes the window visible.
#
# Why a probe and not an upgrade-proof record:
#
#   * k3s has a hook for it — the coredns-custom ConfigMap, mounted at
#     /etc/coredns/custom with optional=true (verified on the live k3s CoreDNS
#     deployment), imported by the stock Corefile as `*.server` outside the
#     root block. A `registry.local:53 { hosts { IP registry.local } }` snippet
#     there survives every addon re-apply, and CoreDNS 1.14.6 picks it up
#     live: its reload plugin hashes the Corefile *after* import expansion, so
#     a new snippet takes effect within one reload interval, no restart.
#   * RKE2 has no such hook. Its chart renders extraConfig as name plus
#     parameters and nothing else, so no `hosts { ... }` block can be
#     expressed through it; the only other lever is replacing the whole
#     `servers:` list in a HelmChartConfig, which means carrying a copy of the
#     chart's default Corefile in OCP and keeping it in sync per chart version.
#   * Running both at once is worse than either: measured, the more specific
#     `registry.local:53` block shadows the inline record completely, so a
#     stale snippet would silently win over the entry OCP keeps correct and
#     `ocp apply` would report an address the cluster does not answer with.
#
# So an upgrade-proof record would replace one verified common path with one
# verified path, one brittle path, and a migration to strip the inline entry
# from every existing cluster — for a name no OCP component resolves. Report
# the window instead; fix it when something is actually shown to fall into it.
#
sub registry_dns_drift {
    my ($self) = @_;

    # The same value the writer is handed (OCP::Cmd::Apply's reconcile path
    # passes cluster_status(api => ...)->{public_ip} straight into
    # _configure_registry_dns; without an address in ocp.yaml, both take the
    # API server's host, k480) and, crucially, put through the same
    # resolution — see resolve_address.
    my $cp = $self->config->cluster_status(api => $self->api)->{public_ip};
    return unless defined $cp && length $cp && $cp ne '-';

    my $expected = resolve_address($cp);
    return unless defined $expected;

    # The first of the names that exists, as the writer takes it (k348): a
    # ConfigMap without a Corefile key is still the one CoreDNS mounts, not a
    # reason to read the next name.
    my ($cm_name, $corefile);
    for my $name (@COREDNS_CONFIGMAPS) {
        my $cm = eval {
            $self->api->get('ConfigMap', name => $name, namespace => 'kube-system');
        };
        my $err = $@;
        unless ($cm) {
            # Only a 404 says this name is not the distribution's (k268). Any
            # other failed read ends the probe as drift unknown: the writer
            # takes the first of these names that exists, so the one that
            # could not be read may well be the one that answers.
            my $unknown = $self->_unknown_drift($err,
                in        => 'registry_dns_drift',
                op        => 'get',
                object    => "ConfigMap kube-system/$name",
                component => 'registry_dns',
                label     => "$REGISTRY_HOSTNAME DNS",
                expected  => $expected,
            );
            return $unknown if $unknown;
            next;
        }
        ($cm_name, $corefile) = ($name, _dig($cm, qw(data Corefile)));
        last;
    }

    # What every entry below shares. Each is kind 'spec' with a manual step,
    # not 'missing', wherever the writer leaves the Corefile as it is: no ocp
    # apply closes those.
    my %entry = (
        component => 'registry_dns',
        label     => "$REGISTRY_HOSTNAME DNS",
        expected  => $expected,
        remedy    => undef,
    );

    # No CoreDNS ConfigMap under a name we know: the writer stops there with
    # an error (k319), so this is drift no ocp apply closes, named as the
    # writer names it (k393).
    return {
        %entry,
        kind        => 'spec',
        actual      => undef,
        message     => "$REGISTRY_HOSTNAME is not in CoreDNS (expected $expected): found no CoreDNS"
            . ' ConfigMap in kube-system (tried ' . join(', ', @COREDNS_CONFIGMAPS) . '),'
            . ' the place ocp apply writes the record into',
        manual_step => "Bring back the distribution's CoreDNS ConfigMap in kube-system, then run ocp apply",
    } unless defined $cm_name;

    # Nothing for CoreDNS to answer from, nowhere for the writer to write
    return {
        %entry,
        kind        => 'spec',
        actual      => undef,
        message     => "$REGISTRY_HOSTNAME does not resolve (expected $expected):"
            . " ConfigMap kube-system/$cm_name has no Corefile key",
        manual_step => "Give ConfigMap kube-system/$cm_name its Corefile back -- the distribution"
            . " restores its own when it re-applies CoreDNS --, then run ocp apply",
    } unless defined $corefile;

    # The server blocks k3s imports from coredns-custom, when this Corefile
    # imports them (k348). Only a 404 is none: a read that fails otherwise is
    # drift unknown, as for the Corefile's own ConfigMap.
    my $files = {};
    if (corefile_imports_custom($corefile)) {
        my $custom = eval {
            $self->api->get('ConfigMap', name => $COREDNS_CUSTOM_CONFIGMAP, namespace => 'kube-system');
        };
        my $err = $@;
        unless ($custom) {
            my $unknown = $self->_unknown_drift($err,
                in        => 'registry_dns_drift',
                op        => 'get',
                object    => "ConfigMap kube-system/$COREDNS_CUSTOM_CONFIGMAP",
                component => 'registry_dns',
                label     => "$REGISTRY_HOSTNAME DNS",
                expected  => $expected,
            );
            return $unknown if $unknown;
        }
        $files = coredns_custom_files(_dig($custom, 'data'));
    }

    # The writer puts the record only into the Corefile's own root block, and
    # only where that block is the one answering for the name (k338).
    my $answers = OCP::Corefile->new(text => $corefile, imports => $files);
    my $block   = $answers->block_for($REGISTRY_HOSTNAME);
    my $ours    = $block && $block->{root} && !defined $block->{file};

    # Two server blocks with the same key are a Corefile CoreDNS rejects
    # ("already defined"), whichever block answers: block_for takes the first
    # on a tie, CoreDNS takes none. ocp apply adds and removes no server
    # block, so it stays as it is (k440).
    if (my $twice = $answers->doubled_key) {
        return {
            %entry,
            kind        => 'spec',
            actual      => undef,
            message     => "$REGISTRY_HOSTNAME does not resolve from the CoreDNS Corefile (expected $expected):"
                . ' CoreDNS rejects it, as it ' . corefile_key_twice($twice)
                . ' (' . corefile_rejected() . '); ocp apply leaves it as it is',
            manual_step => "Leave server block key $twice->{key} in one server block only (the Corefile"
                . " in ConfigMap kube-system/$cm_name and the coredns-custom snippets it imports),"
                . ' then run ocp apply',
        };
    }

    # A server block running the hosts plugin twice is a Corefile CoreDNS
    # rejects: nothing resolves from it, whatever the record says: a running
    # CoreDNS keeps serving its previous Corefile, a restarted one does not
    # start at all (k440). Any block, the
    # root block or another, the Corefile's own or a snippet (k393). The
    # writer takes out the hosts blocks an older OCP added to the root block
    # it writes the record into and nothing else (k348); where it does not
    # write, the Corefile stays as it is.
    if (my $now = $answers->doubled_hosts_block) {
        my $after = $ours
            ? OCP::Corefile->new(text => $answers->without_added_hosts($REGISTRY_HOSTNAME), imports => $files)
            : $answers;
        my $left = $after->doubled_hosts_block;
        my ($where, $tail) = corefile_hosts_twice($left // $now, $ours);
        my $refused = "$REGISTRY_HOSTNAME does not resolve from the CoreDNS Corefile (expected $expected):"
            . " CoreDNS rejects it, as its $where runs the hosts plugin more than once";
        my $rejected = ' (' . corefile_rejected() . ')';

        if ($left) {
            my $in = defined $left->{file} ? $where : "$where of the Corefile in ConfigMap kube-system/$cm_name";
            # A hosts plugin an override snippet inside the block imports
            # counts as well (k439): it lives in coredns-custom
            $in .= " and the snippets it imports from ConfigMap kube-system/$COREDNS_CUSTOM_CONFIGMAP"
                if $after->imported_hosts_count($left);
            return {
                %entry,
                kind        => 'spec',
                actual      => undef,
                message     => "$refused$rejected; $tail",
                manual_step => "Leave one hosts plugin in the $in, then run ocp apply",
            };
        }

        return {
            %entry,
            kind    => 'missing',
            actual  => undef,
            message => "$refused, one of them a block an older ocp added$rejected; ocp apply restores it",
        };
    }

    my $actual = corefile_host_address($corefile, $REGISTRY_HOSTNAME, $files);
    return if defined $actual && $actual eq $expected;

    # Read through the same OCP::Corefile as the writer, so this says what
    # that run does: a block of its own that answers otherwise, or no block
    # that answers at all, stays as it is.
    unless ($ours) {
        my $name = $block ? corefile_block_name($block) : undef;
        return {
            %entry,
            kind        => 'spec',
            actual      => $actual,
            message     => !$block
                ? "$REGISTRY_HOSTNAME does not resolve from the CoreDNS Corefile (expected $expected):"
                  . " it has no server block for the root zone (.), the one ocp apply writes the record into"
                : (defined $actual
                    ? "$REGISTRY_HOSTNAME resolves to $actual, expected $expected, from the $name"
                    : "$REGISTRY_HOSTNAME does not resolve from the $name that answers for it"
                      . " (expected $expected)")
                  . '; ' . corefile_shadow_tail($corefile),
            manual_step => $block
                ? "Map $REGISTRY_HOSTNAME to $expected in the CoreDNS $name"
                : "Give the CoreDNS Corefile a server block for the root zone (.), or map"
                  . " $REGISTRY_HOSTNAME to $expected in a server block for it",
        };
    }

    my $what = defined $actual
        ? "$REGISTRY_HOSTNAME resolves to $actual, expected $expected"
        : "$REGISTRY_HOSTNAME is missing from the CoreDNS Corefile (expected $expected)";

    # 'missing', not 'spec': `ocp apply` puts the record back as part of a
    # normal run, so the reconcile path must not tell the user to go looking
    # for a manual step. The message says so as a statement rather than as an
    # instruction, because the reconcile path prints it in the middle of the
    # very apply that is about to fix it.
    return {
        kind      => 'missing',
        component => 'registry_dns',
        label     => "$REGISTRY_HOSTNAME DNS",
        expected  => $expected,
        actual    => $actual,
        message   => "$what; ocp apply restores it",
        remedy    => undef,
    };
}

=method registry_dns_drift

The C<registry.local> record in the CoreDNS Corefile: missing, or pointing at
an address that is not the control plane's. Both distributions own that
ConfigMap themselves and reset it on an upgrade or a restart, taking the record
with them; C<ocp apply> writes it back, so the entry reports the window in
between rather than a permanent fault, and carries no remedy of its own.

The record is read from the server block that answers for the name
(L<OCP::Corefile>), as the writer reads it. When that is not the root block
(a block of its own for the name that maps it elsewhere, or none at all),
C<ocp apply> does not write it, and the entry is C<kind =E<gt> 'spec'> with a
C<manual_step> instead.

Read as the writer reads it in every case: the server blocks a k3s
Corefile imports from the C<coredns-custom> ConfigMap answer like its own
(read only when the Corefile imports from C</etc/coredns/custom>, which RKE2's
does not); a server block answers only for plain DNS on port 53; the first
CoreDNS ConfigMap that exists is the one read, and one without a C<Corefile>
key is a C<spec> entry; a root block that runs the C<hosts> plugin more than
once, which CoreDNS rejects, is C<missing> when the block an older OCP added is
what C<ocp apply> takes out, and C<spec> when one would still be left over.

CoreDNS rejects the whole Corefile over any server block that runs the
C<hosts> plugin more than once: the root block or another, on any port, the
Corefile's own or a C<coredns-custom> snippet. Each of them is checked
(L<OCP::Corefile/doubled_hosts_block>). C<ocp apply> repairs only the root
block it writes the record into, so every other case is a C<spec> entry. That
includes a doubled root block while another block answers for the name.

CoreDNS also rejects a Corefile in which two server blocks share a key (two
C<.:53>, or a C<coredns-custom> snippet C<.:53> next to the Corefile's own;
L<OCP::Corefile/doubled_key>). C<ocp apply> adds and removes no server block,
so that is a C<spec> entry naming the key and both blocks (k440).

A rejected Corefile is one nothing resolves from, but not necessarily a
CoreDNS that answers nothing: on a reload a running CoreDNS keeps serving its
previous Corefile, and only one that restarts on it does not start
(L</corefile_rejected>). The entry says both.

A CoreDNS ConfigMap name answering 404 is not the distribution's, and the next
name is read. When neither name exists, the writer stops with an error and the
probe gives a C<spec> entry with a C<manual_step>. A C<coredns-custom>
answering 404 has no snippets. Any other failed read ends the probe with one
C<kind =E<gt> 'error'> entry, drift unknown, as for
L</component_drift>.

=cut

#
# Pod CIDR drift (k182): the pool Cilium hands out vs. network.pod_cidr.
#
# OCP writes the pod CIDR once, at install: into the server's cluster-cidr and
# into Cilium's cluster pool. Moving it on a running cluster is a migration --
# every pod holds an address from the old pool, every CiliumNode a /24 of it --
# so there is no remedy, and upgrade_cilium deliberately keeps the live pool.
# The typical finding is an RKE2 cluster installed before k182, which runs
# Cilium's own default 10.0.0.0/8 and overlaps most 10.x host LANs. The human
# either states the running pool in ocp.yaml or rebuilds the cluster.
#
# Read from the cilium-config ConfigMap Cilium renders its values into; no
# ConfigMap or no cluster-pool key (another IPAM mode) is nothing to compare.
sub pod_cidr_drift {
    my ($self) = @_;

    my $cm = eval {
        $self->api->get('ConfigMap', name => 'cilium-config', namespace => 'kube-system');
    };
    my $err = $@;
    unless ($cm) {
        # A 404 is a cluster without Cilium's ConfigMap: nothing to compare.
        # Any other failed read is drift unknown, not that (k268).
        my $unknown = $self->_unknown_drift($err,
            in        => 'pod_cidr_drift',
            op        => 'get',
            object    => 'ConfigMap kube-system/cilium-config',
            component => 'pod_cidr',
            label     => 'Pod CIDR',
            expected  => $self->config->pod_cidr,
        );
        return $unknown if $unknown;
        return;
    }
    my $live = _dig($cm, qw(data cluster-pool-ipv4-cidr));
    return unless defined $live && $live =~ /\S/;

    my $actual   = join ' ', split ' ', $live;
    my $config   = $self->config;
    my $expected = $config->pod_cidr;
    return if $actual eq $expected;

    # Offer to state the running pool in ocp.yaml only where validation would
    # take it. Cilium's 10.0.0.0/8 contains the service network, so a cluster
    # that runs it has one way out, and the step says so.
    my $rebuild = "Moving to $expected means rebuilding the cluster"
                . " (pods and nodes hold addresses from the running pool)";
    my $service = $OCP::Config::SERVICE_CIDR;
    my $clashes = grep { OCP::Config::_looks_like_cidr($_)
                         && OCP::Config::_cidrs_overlap($_, $service) } split ' ', $actual;
    my $manual = $clashes
        ? "The running pool overlaps the service network $service, so ocp.yaml cannot"
          . " state it. $rebuild"
        : "Keep the running pool: set network.pod_cidr: $actual in ocp.yaml. $rebuild";

    my $source = $config->pod_cidr_is_set ? 'network.pod_cidr' : 'default';
    return {
        kind        => 'spec',
        component   => 'pod_cidr',
        label       => 'Pod CIDR',
        expected    => $expected,
        actual      => $actual,
        message     => "Pod CIDR: Cilium pod pool is $actual, ocp.yaml expects $expected ($source);"
                     . " the pod network of a running cluster is not changed automatically",
        manual_step => $manual,
        remedy      => undef,
    };
}

=method pod_cidr_drift

Compares the pool in Cilium's C<cilium-config> ConfigMap
(C<cluster-pool-ipv4-cidr>) with C<network.pod_cidr> (default
C<10.42.0.0/16>). A difference is a C<spec> entry with no remedy and a
C<manual_step>: the pod network of a running cluster is never moved
automatically, and C<upgrade_cilium> keeps the live pool.

No C<cilium-config> (a 404) is nothing to compare. Any other failed read is
one C<kind =E<gt> 'error'> entry, drift unknown, as for
L</component_drift>.

=cut

#
# API server certificate drift (k137): every control plane's serving
# certificate carries the names a client may reach it by.
#
# A control plane gets its tls-san list when it is installed or joined, and
# never again: RKE2 and K3s keep a certificate they issued, and a SAN added
# after install takes a certificate rotation (the K3s docs' "Rotate K3s
# certificates to include VIP"; RKE2 documents the same rke2 certificate
# rotate). So an api_endpoint or tls_san: entry added to a running cluster,
# and police1 of a fresh Hetzner cluster -- installed before police2/3 had
# addresses -- carry fewer names than OCP records. Report only, with the step.
#
# The control planes are those the cluster object records (status.controlPlanes,
# k480), at the address OCP reaches them at; the names are the tls-san list it
# records (status.apiServer.tlsSans) and what ocp.yaml adds now. No object (a
# 404) is nothing to compare; another failed read is drift unknown. A control
# plane whose certificate cannot be read here is said on STDERR and skipped:
# from a laptop a private address may not answer, and that is no drift.
sub api_server_cert_drift {
    my ($self) = @_;
    my $prober = $self->cert_prober or return;

    # Through OCP::ClusterObject, the one reader of the object: undef for a
    # 404, a die for any other failure.
    my $object = eval { OCP::ClusterObject->new(api => $self->api)->read };
    my $err    = $@;
    unless ($object) {
        my $unknown = $self->_unknown_drift($err,
            in        => 'api_server_cert_drift',
            op        => 'get',
            object    => "$OCP::ClusterObject::KIND $OCP::ClusterObject::NAMESPACE/$OCP::ClusterObject::NAME",
            component => 'apiserver_cert',
            label     => 'API server certificate',
        );
        return $unknown ? $unknown : ();
    }
    my $status = ref $object->{status} eq 'HASH' ? $object->{status} : {};
    my $cps    = ref $status->{controlPlanes} eq 'ARRAY' ? $status->{controlPlanes} : [];
    my $sans   = _dig($status, qw(apiServer tlsSans));

    my $config = $self->config;
    my %seen;
    my @names = grep { defined && !ref && length && !$seen{lc $_}++ }
        (ref $sans eq 'ARRAY' ? @$sans : ()),
        (map { ref $_ eq 'HASH' ? $_->{address} : () } @$cps),
        $config->extra_tls_sans;
    return unless @names;

    my $dist    = $config->distribution || 'rke2';
    my $service = $dist eq 'k3s' ? 'k3s' : 'rke2-server';
    my @drift;
    for my $cp (@$cps) {
        next unless ref $cp eq 'HASH';
        my ($name, $address) = @{$cp}{qw( name address )};
        next unless defined $address && !ref $address && length $address;
        $name //= $address;

        my @missing = eval { $prober->missing_names($address, 6443, \@names) };
        if (my $perr = $@) {
            warn "[WARN] API server certificate of $name at $address not checked: "
                . OCP::ErrorLine::cause_line($perr) . "\n";
            next;
        }
        next unless @missing;

        my $lacks = join ', ', @missing;
        push @drift, {
            kind        => 'spec',
            component   => "apiserver_cert:$name",
            label       => "API server certificate ($name)",
            expected    => join(', ', @names),
            actual      => "lacks $lacks",
            message     => "$name: the API server certificate at $address does not carry $lacks;"
                         . ' a client reaching it by that name is refused',
            manual_step => "On $name: add $lacks under tls-san: in /etc/rancher/$dist/config.yaml, then"
                         . " systemctl stop $service && $dist certificate rotate && systemctl start $service"
                         . ' (one control plane at a time; the cluster CA and kubeconfig.yaml stay valid)',
            remedy      => undef,
        };
    }
    return @drift;
}

=method api_server_cert_drift

With a L</cert_prober>: for every control plane the cluster object records
(C<status.controlPlanes>), the names its API server certificate (port 6443)
does not carry, of C<status.apiServer.tlsSans>, the recorded addresses and
L<OCP::Config/extra_tls_sans> (the control planes' C<tls_san:> and
C<api_endpoint>). One C<spec> entry per control plane that lacks any, no
remedy, and a C<manual_step>: the name into C<tls-san> of its
F<config.yaml>, then a certificate rotation (C<rke2 certificate rotate> /
C<k3s certificate rotate> with the service stopped), as the RKE2 and K3s
docs give it for a SAN added after install.

No cluster object (a 404) or none recorded is nothing to compare; another
failed read is one C<kind =E<gt> 'error'> entry. A certificate that cannot be
read is a C<[WARN]> on STDERR and no entry.

=cut

#
# Gateway mode drift (k458): Cilium's Gateway host-network mode vs. gateway:.
#
# gateway.mode: host_network travels as Cilium Helm values (k454), which reach
# a running cluster only through the Helm release: ocp apply re-runs it on a
# version upgrade only, so a mode switch takes ocp update --component cilium
# --force. Report only, no remedy. Read from the cilium-config ConfigMap, as
# pod_cidr_drift reads it: no ConfigMap is nothing to compare, an absent key is
# a Cilium that is not in host-network mode.
sub gateway_mode_drift {
    my ($self) = @_;

    my $config   = $self->config;
    my $expected = $config->gateway_host_network ? 'host_network' : 'load_balancer';
    my $cm = eval {
        $self->api->get('ConfigMap', name => 'cilium-config', namespace => 'kube-system');
    };
    my $err = $@;
    unless ($cm) {
        my $unknown = $self->_unknown_drift($err,
            in        => 'gateway_mode_drift',
            op        => 'get',
            object    => 'ConfigMap kube-system/cilium-config',
            component => 'cilium_gateway',
            label     => 'Gateway mode',
            expected  => $expected,
        );
        return $unknown if $unknown;
        return;
    }
    my $live   = _dig($cm, qw(data gateway-api-hostnetwork-enabled)) // '';
    my $actual = lc($live) eq 'true' ? 'host_network' : 'load_balancer';
    return $self->_gateway_selector_drift($cm) if $actual eq $expected;

    return {
        kind        => 'spec',
        component   => 'cilium_gateway',
        label       => 'Gateway mode',
        expected    => $expected,
        actual      => $actual,
        message     => "Gateway mode: Cilium runs the Gateway in $actual mode, ocp.yaml"
                     . " expects $expected (gateway.mode); ocp apply does not re-run"
                     . ' the Cilium Helm release',
        manual_step => 'Switch the running Cilium: ocp update --component cilium --force',
        remedy      => undef,
    };
}

# The node selector of host_network (k460), from the same cilium-config read.
# The Cilium 1.20 chart renders gatewayAPI.hostNetwork.nodes.matchLabels into
# gateway-api-hostnetwork-nodelabelselector with its mapToString helper:
# key=value pairs, keys sorted (a Go template range over a map), joined with
# ",". Expected is that string of what Config->cilium_helm_values renders;
# the live string is compared as a set of pairs, its order and blanks aside.
# Under load_balancer OCP renders no selector and Cilium reads none.
sub _gateway_selector_drift {
    my ($self, $cm) = @_;

    my $config = $self->config;
    return unless $config->gateway_host_network;
    my $labels = _dig($config->cilium_helm_values,
        qw(gatewayAPI hostNetwork nodes matchLabels)) // {};
    my @pairs    = map { $_ . '=' . $labels->{$_} } sort keys %$labels;
    my $expected = join ',', @pairs;
    my $actual   = _dig($cm, qw(data gateway-api-hostnetwork-nodelabelselector)) // '';
    my @live     = grep { length } map { s/^\s+|\s+$//gr } split /,/, $actual;
    return if join(',', sort @live) eq join(',', sort @pairs);

    return {
        kind        => 'spec',
        component   => 'cilium_gateway',
        label       => 'Gateway node selector',
        expected    => $expected,
        actual      => $actual,
        message     => "Gateway node selector: Cilium runs the host-network Gateway on nodes '$actual',"
                     . " ocp.yaml expects '$expected' (gateway.node_selector); ocp apply does not"
                     . ' re-run the Cilium Helm release',
        manual_step => 'Switch the running Cilium: ocp update --component cilium --force',
        remedy      => undef,
    };
}

=method gateway_mode_drift

Compares Cilium's Gateway host-network mode, C<gateway-api-hostnetwork-enabled>
in the C<cilium-config> ConfigMap, with C<gateway.mode> of F<ocp.yaml>
(L<OCP::Config/gateway_host_network>). A difference is a C<spec> entry,
C<component =E<gt> 'cilium_gateway'>, with no remedy and the C<manual_step>
C<ocp update --component cilium --force>: the mode is a Cilium Helm value, and
C<ocp apply> re-runs the Helm release only for a version upgrade.

Under C<host_network> on both sides it also compares
C<gateway-api-hostnetwork-nodelabelselector> with C<gateway.node_selector>, as
L<OCP::Config/cilium_helm_values> renders it and the Cilium chart writes it
(C<key=value> pairs, keys sorted, joined with C<,>; the live pairs are compared
in any order). A difference is a C<spec> entry labelled
C<Gateway node selector> with the same manual step. A mode difference is the
one entry; the selector is not compared then.

No C<cilium-config> (a 404) is nothing to compare; a ConfigMap without the key
reads as C<load_balancer>. Any other failed read is one C<kind =E<gt> 'error'>
entry, drift unknown, as for L</component_drift>.

=cut

#
# cert-manager's Gateway API support (k451)
#
# The ACME issuers OCP writes (OCP::Cmd::Apply::Network::acme_issuer) solve
# HTTP-01 through a gatewayHTTPRoute on cilium-gateway. cert-manager answers
# that solver only with --enable-gateway-api, which its release manifest does
# not set: the issuers read Ready and every order hangs at the challenge.
# OCP's apply of the manifest sets the flag (cert_manager_with_gateway_api);
# this probe finds a controller running without it -- applied before k451, or
# patched since -- and hands it the same API remedy as a version drift, which
# re-applies the pinned manifest. The writer and this reader name the
# container and the flag from here.
our %CERT_MANAGER_CONTROLLER = (
    namespace  => 'cert-manager',
    deployment => 'cert-manager',
    container  => 'cert-manager-controller',
);
our $CERT_MANAGER_GATEWAY_API_ARG = '--enable-gateway-api';

# Whether the controller container of a cert-manager Deployment (plain hash or
# IO::K8s object) runs with Gateway API support: 1 or 0, undef when it has no
# such container. A bool flag the Go way: bare, or =true/=false; the last one
# wins.
sub cert_manager_gateway_api_on {
    my ($deployment) = @_;
    my ($container) = grep { (_dig($_, 'name') // '') eq $CERT_MANAGER_CONTROLLER{container} }
        @{ _dig($deployment, qw(spec template spec containers)) // [] };
    return undef unless $container;

    my $on = 0;
    for my $arg (@{ _dig($container, 'args') // [] }) {
        next unless $arg =~ /\A\Q$CERT_MANAGER_GATEWAY_API_ARG\E(?:=(.*))?\z/;
        $on = !defined $1 || $1 =~ /\A(?:1|t|true)\z/i ? 1 : 0;
    }
    return $on;
}

sub cert_manager_gateway_api_drift {
    my ($self) = @_;

    my $config = $self->config;
    # A nocert that OCP::Config refuses is component_drift's error entry
    # already; nocert: true has no cert-manager to ask.
    my $no_cert = eval { $config->no_cert ? 1 : 0 };
    return if !defined $no_cert || $no_cert;

    my %c     = %CERT_MANAGER_CONTROLLER;
    my $label = 'cert-manager Gateway API';
    my $object = eval {
        $self->api->get('Deployment', name => $c{deployment}, namespace => $c{namespace});
    };
    my $err = $@;
    unless ($object) {
        # A 404 is the cert-manager probe's 'missing' entry, not this one's.
        my $unknown = $self->_unknown_drift($err,
            in        => 'cert_manager_gateway_api_drift',
            op        => 'get',
            object    => "Deployment $c{namespace}/$c{deployment}",
            component => 'cert_manager',
            label     => $label,
            expected  => 'enabled',
        );
        return $unknown if $unknown;
        return;
    }

    # No controller container by that name is not compared, as an untagged
    # image is not: what runs there is not the Deployment OCP applied, whose
    # writer dies on a manifest without that container.
    my $on = cert_manager_gateway_api_on($object);
    return if !defined $on || $on;

    my $pin = OCP::Versions->get_component_version('cert_manager');
    return {
        kind      => 'spec',
        component => 'cert_manager',
        label     => $label,
        expected  => 'enabled',
        actual    => 'disabled',
        message   => "$label: $c{container} in Deployment $c{namespace}/$c{deployment}"
                   . " runs without $CERT_MANAGER_GATEWAY_API_ARG; the ACME issuers' HTTP-01"
                   . " challenges through cilium-gateway are never answered",
        remedy    => defined $pin ? {
            type   => 'api',
            task   => 'upgrade_cert_manager',
            params => $self->remedy_params($config, 'cert_manager', $pin),
        } : undef,
    };
}

=method cert_manager_gateway_api_on

    my $on = OCP::Drift::cert_manager_gateway_api_on($deployment);

Whether the C<cert-manager-controller> container of a cert-manager
Deployment (hash or L<IO::K8s> object) runs with C<--enable-gateway-api>: 1
or 0, C<undef> when it has no such container. The flag is read as Go reads a
bool flag: bare or C<=true> is on, C<=false> off, the last one wins.

=method cert_manager_gateway_api_drift

The ACME issuers OCP writes solve HTTP-01 through a C<gatewayHTTPRoute> on
C<cilium-gateway>, which cert-manager only answers with
C<--enable-gateway-api>. OCP's apply of the cert-manager manifest sets it;
this reads C<Deployment cert-manager/cert-manager> and reports a controller
without it as a C<spec> entry, label C<cert-manager Gateway API>, whose remedy
is the same API remedy as a cert-manager version drift
(C<upgrade_cert_manager> at the pin): it re-applies the manifest, flag
included, so C<ocp apply> closes it. A Deployment without a
C<cert-manager-controller> container is not compared, as an untagged image
is not.

Nothing under C<nocert> (or a C<nocert> L<OCP::Config> refuses, which
L</component_drift> reports). No Deployment (a 404) is the cert-manager
probe's C<missing> entry, not this one's. Any other failed read is one
C<kind =E<gt> 'error'> entry, drift unknown.

=cut

#
# Host-side drift: state on the machine that no Kubernetes query can see
#
# This is the SSH-side detection mode. Where component_drift asks the apiserver,
# this runs a read-only Rex task on each host a probe selects and reads its
# stdout for $REX_DRIFT_MARKER. Its failure modes are the ones the API path does
# not have -- the host is down, the key needs a PIN, the link is slow, the host
# key changed -- and none of them is drift. A probe the prober skipped (it
# returns nothing; OCP::Role::Cmd says why on its skip line) is no entry. A
# probe that threw is one error entry, drift unknown, the cause carped to
# stderr once (k380): it used to be no entry at all, and every command then
# read the host as clean -- "[ok] No drift detected" under the error. So `ocp
# status` on an unreachable machine degrades to "could not be checked" rather
# than blocking or reporting a clean host. A host that answers with the marker
# becomes an entry that carries the cleanup task as its remedy, with the host
# it drifted on, so the reconcile loop runs the fix where the drift is.
sub rex_probe_drift {
    my ($self) = @_;

    my $prober = $self->rex_prober or return;

    # The workers are listed once for every probe. A list that failed is one
    # error entry, carped once (k268): the control planes are probed all the
    # same, and the workers' host-side drift is unknown -- not "no workers".
    my ($workers, $unknown) = $self->_worker_hosts('rex_probe_drift');
    my @drift = $unknown ? ($unknown) : ();

    for my $probe (@REX_PROBES) {
        for my $host ($self->_probe_hosts($probe->{host_selector}, $workers)) {
            my $result = eval { $prober->($host, $probe->{detection_task}, {}) };
            if (my $err = $@) {
                chomp $err;
                carp "OCP::Drift: probe '$probe->{detection_task}' on $host failed: $err";
                # The entry's message is one line: the cause's first. The
                # whole of it -- a changed host key's ssh-keygen -R line --
                # is the carp above.
                my ($cause) = grep { /\S/ } split /\n/, "$err";
                push @drift, {
                    kind      => 'error',
                    component => $probe->{component},
                    label     => $probe->{label},
                    expected  => undef,
                    actual    => undef,
                    host      => $host,
                    message   => "$probe->{label}: could not probe $host, drift unknown: "
                               . ($cause // 'no reason given'),
                    remedy    => undef,
                };
                next;
            }
            next unless $result;

            my $out = ref $result eq 'HASH' ? ($result->{stdout} // '') : $result;
            next unless defined $out && index($out, $REX_DRIFT_MARKER) >= 0;

            push @drift, {
                kind      => 'rex_probe',
                component => $probe->{component},
                label     => $probe->{label},
                expected  => undef,
                actual    => undef,
                host      => $host,
                message   => "$probe->{label} on $host: $probe->{message}",
                remedy    => {
                    type   => 'rex',
                    task   => $probe->{remedy_task},
                    host   => $host,
                    params => {},
                },
            };
        }
    }

    return @drift;
}

=method rex_probe_drift

Host-side drift found by running a read-only Rex task over SSH on the hosts a
probe selects (C<@REX_PROBES>) and matching its stdout against
C<$REX_DRIFT_MARKER>. A host that answers with the marker gets one
C<kind =E<gt> 'rex_probe'> entry naming the host it drifted on and carrying the
cleanup task as its C<remedy> (with that same host), so
L<OCP::Cmd::Apply::Drift> runs the fix where the drift is.

Needs L</rex_prober>; without it, nothing is probed. A probe the prober
skipped (it returned nothing) is no entry; the command says why on its skip
line (L<OCP::Role::Cmd/host_probe_warning>). A probe that throws -- host
unreachable, timeout, a host key that no longer matches the recorded one -- is
carped to stderr, the whole cause once, and is one C<kind =E<gt> 'error'>
entry with the probe's C<component> and C<label>, the C<host>, and the first
line of the cause in its C<message>: drift unknown, never drift and
never an exception, so a single unreachable machine cannot block C<detect> or
make C<ocp status> a no-go, and is not read as a clean host either. The first probe is the obsolete
legacy containerd config template on the control planes.

The workers a C<machines> probe adds come from one list of the OCPNodes in
C<ocp-system>. A 404 there (no OCPNode CRD) is no workers. Any other failed
list is one C<kind =E<gt> 'error'> entry, component C<worker_host_probes>, its
cause carped to stderr: the control planes are still probed, and the
workers' drift is unknown rather than reported clean.

=cut

#
# The K3s datastore (k490): the first server on SQLite or on embedded etcd
#
# ocp.yaml's kubernetes.etcd says which a K3s cluster runs on; the first
# server's config.yaml (cluster-init) and its data directory say which it does.
# The install never converts (share/Rexfile _cluster_init_opt), so the two can
# disagree on a running cluster, and both ways are drift with a step, never a
# remedy: false -> true is K3s' conversion, which `ocp update` makes after a
# confirmation (API down while the server restarts, no way back); true -> false
# does not exist, so the step is to say etcd in ocp.yaml. RKE2 always runs on
# etcd and is never asked.
#
# The answer is share/Rexfile's detect_server_datastore line, parsed here and
# not by OCP::Rex->datastore_from_output: OCP::Rex loads Rex, and `ocp status`
# loads none (t/391, t/395). The two parse the same line, and t/490 holds them
# to it; the marker is coupled to the Rexfile as $REX_DRIFT_MARKER is.
our $DATASTORE_MARKER = 'OCP-DATASTORE';

our %DATASTORE_STEP = (
    # kubernetes.etcd true, the first server on SQLite
    sqlite => "Run 'ocp update' to convert it to embedded etcd: it asks first, the API is down "
            . 'while the first server restarts, and the conversion cannot be undone.',
    # kubernetes.etcd false or not set, the first server on etcd
    etcd   => 'Set kubernetes.etcd: true in ocp.yaml: a K3s cluster on embedded etcd cannot go back to SQLite.',
);

sub datastore_drift {
    my ($self) = @_;

    my $prober = $self->rex_prober or return;
    my $config = $self->config;
    my %entry  = (component => 'k3s_datastore', label => 'K3s datastore', expected => undef, actual => undef);

    # Which datastore ocp.yaml expects. A dist or etcd OCP::Config refuses is
    # drift unknown, as a refused skip_if is (k332). RKE2 is not asked.
    my $want = eval {
        $config->distribution ne 'k3s' ? '' : $config->etcd ? 'etcd' : 'sqlite';
    };
    unless (defined $want) {
        my $line = OCP::ErrorLine::one_line($@);
        carp 'OCP::Drift::datastore_drift: K3s datastore not checked: '.$line;
        return { %entry, kind => 'error', remedy => undef,
            message => 'K3s datastore: ocp.yaml does not say which datastore to expect, drift unknown: '.$line };
    }
    return unless length $want;

    # The first server: the one that runs with cluster-init, or on SQLite.
    my $host = $self->_cp_probe_address($config->control_planes->[0]);
    return unless defined $host && length $host && $host ne '-';
    $entry{host} = $host;

    my ($result, $datastore);
    my $read = eval {
        $result = $prober->($host, 'detect_server_datastore', { distribution => 'k3s' });
        $datastore = $self->datastore_from_output(ref $result eq 'HASH' ? $result->{stdout} : $result)
            if $result;
        1;
    };
    unless ($read) {
        my $err = $@;
        chomp $err;
        carp "OCP::Drift: probe 'detect_server_datastore' on $host failed: $err";
        my ($cause) = grep { /\S/ } split /\n/, "$err";
        return { %entry, kind => 'error', remedy => undef,
            message => 'K3s datastore: could not probe '.$host.', drift unknown: '.($cause // 'no reason given') };
    }

    # Skipped by the prober (the command says why), or no server set up yet.
    return unless $result && defined $datastore;
    return if $datastore eq $want;

    my $setting = $want eq 'etcd' ? 'true' : 'false or not set';
    my $runs    = $datastore eq 'etcd' ? 'embedded etcd' : 'SQLite';
    return {
        %entry,
        kind        => 'rex_probe',
        expected    => $want,
        actual      => $datastore,
        message     => 'K3s datastore on '.$host.': kubernetes.etcd is '.$setting
                     . ', but the first server runs on '.$runs,
        manual_step => $DATASTORE_STEP{$datastore},
        remedy      => undef,
    };
}

=method datastore_drift

    my @entries = $detector->datastore_drift;

Whether the first K3s server runs on the datastore F<ocp.yaml>'s
C<kubernetes.etcd> asks for (k490). Needs L</rex_prober>; it runs the
read-only C<detect_server_datastore> on the first control plane, at the
address L</rex_probe_drift> probes it at. RKE2 always runs on etcd and is never
probed.

A mismatch is one C<kind =E<gt> 'rex_probe'> entry, component
C<k3s_datastore>, with the C<host>, C<expected> and C<actual> datastore
(C<etcd> or C<sqlite>) and a C<manual_step>, never a C<remedy>: C<ocp apply>
does not convert. C<kubernetes.etcd: true> on SQLite: C<ocp update> converts,
after a confirmation, with a brief API outage, and cannot be undone. False or
not set on etcd: set it to true, since a cluster cannot go back to SQLite.

No entry when the datastores agree, no K3s server is set up there yet, the
prober skipped the host, or ocp.yaml names no address for the first control
plane. A probe that throws, an answer without the C<OCP-DATASTORE> line, or a
C<kubernetes.dist> or C<kubernetes.etcd> that L<OCP::Config> refuses is one
C<kind =E<gt> 'error'> entry, drift unknown, its cause carped.

=cut

sub datastore_from_output {
    my ($self, $out) = @_;
    my ($datastore) = ($out // '') =~ /^\s*\Q$DATASTORE_MARKER\E\s+(etcd|sqlite|none)\s*$/m;
    die 'detect_server_datastore printed no '.$DATASTORE_MARKER." line; the Rexfile and OCP::Drift do not match\n"
        unless defined $datastore;
    return $datastore eq 'none' ? undef : $datastore;
}

=method datastore_from_output

    my $datastore = OCP::Drift->datastore_from_output($result->{stdout});

The answer in a C<detect_server_datastore> run's output: C<etcd>, C<sqlite>,
or C<undef> for no server. Dies when there is no C<OCP-DATASTORE> line
(C<$OCP::Drift::DATASTORE_MARKER>). The same parse as
L<OCP::Rex/datastore_from_output>, without loading Rex.

=cut

# A control plane's address for a host probe: private_ip under address:
# private (k453), else public_ip; the host when neither is pinned.
sub _cp_probe_address {
    my ($self, $cp) = @_;
    return unless ref $cp eq 'HASH';
    my $ip = $self->config->uses_private_address($cp) ? $cp->{private_ip} : $cp->{public_ip};
    return $ip // $cp->{host};
}

# The machines a host_selector names. 'control_planes': the CPs from ocp.yaml,
# addressed by their pinned public_ip -- private_ip under address: private --
# (or host). 'machines': those plus every
# worker OCPNode whose provider is ssh or local -- the machines OCP reaches by
# an address of its own (status.publicIP, else spec.host); a Hetzner server or a
# node robocop alone can reach is not probed (k234: a worker with the bare
# containerd template went unseen, with the same effect as on a CP). The workers
# are the caller's, from _worker_hosts: listed once however many probes select
# them. A selector this module does not know is a programmer error -- a probe
# table that named one out of sync -- not a quiet empty list that silently
# probes nothing.
sub _probe_hosts {
    my ($self, $selector, $workers) = @_;
    $selector //= 'control_planes';

    croak "OCP::Drift: unknown host_selector '$selector'"
        unless $selector eq 'control_planes' || $selector eq 'machines';

    my (@hosts, %seen);
    my $add = sub {
        my $host = shift;
        push @hosts, $host if defined $host && length $host && $host ne '-' && !$seen{$host}++;
    };

    # Under address: private (k453) a control plane is reached at its
    # private_ip, as join_host, cluster_status and cp_tls_sans read it (k474).
    $add->($self->_cp_probe_address($_)) for @{ $self->config->control_planes };

    if ($selector eq 'machines') {
        $add->($_) for @{ $workers // [] };
    }
    return @hosts;
}

# The worker machines the 'machines' selector adds, as (\@hosts, $unknown):
# every worker OCPNode whose provider is ssh or local, by status.publicIP, else
# spec.host. Listed only with an API and a probe that selects them. A 404 (no
# OCPNode CRD) names none. Any other failed list names none either, and
# $unknown is its error entry, carped once under $in, the public sub asking
# (k268): it used to read as an empty list, a cluster with no workers to probe.
sub _worker_hosts {
    my ($self, $in) = @_;
    return [] unless $self->api
        && grep { ($_->{host_selector} // 'control_planes') eq 'machines' } @REX_PROBES;

    my $list = eval { $self->api->list('OCPNode', namespace => 'ocp-system') };
    my $err = $@;
    unless ($list) {
        return [], $self->_unknown_drift($err,
            in        => $in,
            op        => 'list',
            object    => 'OCPNode in ocp-system',
            component => 'worker_host_probes',
            label     => 'Worker host probes',
        );
    }

    # An IO::K8s::List or a plain hash, read alike, as distribution_drift does.
    my $items = _dig($list, 'items');
    my @hosts;
    for my $item (ref $items eq 'ARRAY' ? @$items : ()) {
        my $h = eval { $self->api->k8s->object_to_struct($item) } or next;
        next unless ($h->{spec}{role} // '') eq 'worker';
        next unless ($h->{spec}{providerRef} // '') =~ /^(?:ssh|local)-/;
        push @hosts, $h->{status}{publicIP} // $h->{spec}{host};
    }
    return \@hosts;
}

# Every machine any host-side probe would look at, once each. Public so the
# command can name them when it had to skip the probes (k234). A failed
# OCPNode list leaves the workers out; _worker_hosts has carped why, so the
# list this names is short for a stated reason, not silently.
sub probe_targets {
    my ($self) = @_;
    my ($workers) = $self->_worker_hosts('probe_targets');
    my (@hosts, %seen);
    for my $probe (@REX_PROBES) {
        for my $h ($self->_probe_hosts($probe->{host_selector}, $workers)) {
            push @hosts, $h unless $seen{$h}++;
        }
    }
    return @hosts;
}

=method probe_targets

    my @hosts = $detector->probe_targets;

Every machine a host-side probe (L</rex_probe_drift>) would look at, once each:
the control planes of F<ocp.yaml> by C<public_ip> (C<private_ip> under
C<address: private>; or C<host>), and the worker
OCPNodes whose provider is C<ssh> or C<local> for the probes that select all
machines. The command names them when it had to skip the probes. A failed
OCPNode list leaves the workers out, with the cause carped once.

=cut

#
# Helpers
#

# The entry for a read that failed, or nothing when it did not fail or failed
# with a 404 -- the one answer that says the object is not there. Any other
# failure -- an RBAC denial, an apiserver 5xx, a TLS or transport error --
# says nothing about the object, and every probe used to read it as absent all
# the same (k256 for the component probes, k268 for the rest; the class of
# k119). It is an 'error' entry instead: drift unknown, no remedy, and the
# cause carped to stderr once, here. Every probe goes through this, so all of
# them draw the line at the same place.
#
#   in      the probe's sub, for the diagnosis "OCP::Drift::<in>: ..."
#   op      'get' or 'list', the call that failed
#   object  what it asked for: "<Kind> <namespace>/<name>", "<Kind> in <ns>"
#   component / label / expected   the entry's
sub _unknown_drift {
    my ($self, $err, %e) = @_;
    return unless $err;
    return if OCP::ErrorLine::api_status_is($err, 404);

    my $reason = _failed_line($err);
    _say_failed("OCP::Drift::$e{in}: $e{op} $e{object} failed: ", $err);
    my $could = $e{op} eq 'get' ? 'read' : $e{op};
    return {
        kind      => 'error',
        component => $e{component},
        label     => $e{label},
        expected  => $e{expected},
        actual    => undef,
        message   => "$e{label}: could not $could $e{object}, drift unknown: $reason",
        remedy    => undef,
    };
}

# A read that failed, said on stderr once: an API error as its one line,
# naming the server, without a source location (k395); anything else carped
# as it came, with the caller's.
sub _say_failed {
    my ($what, $err) = @_;
    my $line = OCP::ErrorLine::user_line($err);
    return warn $what.$line."\n" if defined $line;
    (my $s = "$err") =~ s/\n\z//;
    carp $what.$s;
}

# The cause in a read's error entry, the message the drift table shows: one
# line, with no source location (k395). The diagnosis above took an API
# error's location off STDERR; the entry still held the raw text, so
# Kubernetes::REST's "at FILE line N." stood in the drift table. An API
# error is the line the diagnosis says, anything else one_line of it, as
# _step_skips and _refused_drift word their causes.
sub _failed_line {
    my ($err) = @_;
    return OCP::ErrorLine::cause_line($err);
}

# The entry for a probe whose skip_if OCP::Config refused (k332): whether
# this cluster has the thing at all is not known, so its drift is not either.
# The cause is validate()'s line, as the accessor refuses it (k379: with a
# newline, no location; a location, should a die carry one, goes too -- one
# in the middle as well, by OCP::ErrorLine, k363), carped once, here, as
# _unknown_drift carps its cause.
sub _refused_drift {
    my ($self, $err, $probe) = @_;
    my $line = OCP::ErrorLine::one_line($err);
    carp "OCP::Drift::component_drift: $probe->{label} not checked: $line";
    return {
        kind      => 'error',
        component => $probe->{component},
        label     => $probe->{label},
        expected  => undef,
        actual    => undef,
        message   => "$probe->{label}: ocp.yaml does not say whether to check it, drift unknown: $line",
        remedy    => undef,
    };
}

# A control plane's address as a dotted quad, or undef when it does not
# resolve to one.
#
# `control_planes: host:` is routinely a DNS name — cortex is reached as
# cortex.ai.citilan.de and answers on 10.230.30.155 — and with no node status
# recorded yet OCP::Config's cluster_status hands that name back as the
# public_ip. A Corefile can only carry an address, so the writer resolves
# before it writes. A reader that skips that step compares a name against an
# address and calls every correctly configured cluster drifted, which is what
# the first version of registry_dns_drift did. Both sides go through here.
sub resolve_address {
    my ($value) = @_;
    return undef unless defined $value && length $value;
    return $value if $value =~ /^\d+\.\d+\.\d+\.\d+$/;

    my $packed = Socket::inet_aton($value) or return undef;
    return Socket::inet_ntoa($packed);
}

=method resolve_address

    my $ip = OCP::Drift::resolve_address('cortex.ai.citilan.de');

A control plane's address as a dotted quad, or C<undef> when it does not
resolve to one. Addresses pass through untouched. Both the writer of the
C<registry.local> record and L</registry_dns_drift> derive the address they
expect through this function, so a control plane named by DNS cannot read as
drifted.

=cut

# The address a Corefile maps a name to, or undef when it maps none.
#
# Read from the server block CoreDNS answers the name from (OCP::Corefile,
# k338). OCP writes the record into the root block the distribution already
# runs, but a server block someone added for the name answers just as well —
# a probe that only looked where OCP writes would call a working cluster
# drifted. And it answers instead: a record anywhere else in the file is not
# what the cluster resolves the name to (ADR 0022 measured the shadowing).
#
# With \%imports ({ path => text }), the server blocks the Corefile's
# top-level imports read answer as well (k348).
sub corefile_host_address {
    my ($corefile, $hostname, $imports) = @_;
    return undef unless defined $corefile && defined $hostname;

    my $address = OCP::Corefile->new(text => $corefile, imports => $imports // {})->address_of($hostname);
    return $address;
}

=method corefile_host_address

    my $ip = OCP::Drift::corefile_host_address($corefile, 'registry.local');

The address a Corefile maps a name to, or C<undef> when it maps none: the
record in the server block that answers for the name (L<OCP::Corefile>). An
optional third argument, C<{ path =E<gt> text }>, gives the files the
Corefile's top-level imports read.

=cut

# Whether the Corefile imports anything from where k3s mounts coredns-custom:
# the one question that decides whether the writer and the probe read that
# ConfigMap (k348). A top-level import reads server blocks from there, one
# inside a server block the override snippets whose hosts plugins count for
# that block (k439), so either one is a reason to read it (k505).
sub corefile_imports_custom {
    my ($corefile) = @_;
    return 0 unless defined $corefile;
    my $parsed = OCP::Corefile->new(text => $corefile);
    return ( grep { index($_, "$COREDNS_CUSTOM_DIR/") == 0 }
             $parsed->import_patterns, $parsed->block_import_patterns ) ? 1 : 0;
}

=method corefile_imports_custom

    my $read = OCP::Drift::corefile_imports_custom($corefile);

Whether the Corefile imports from C<$COREDNS_CUSTOM_DIR>
(C</etc/coredns/custom>), where k3s mounts C<$COREDNS_CUSTOM_CONFIGMAP>
(C<coredns-custom>): server blocks at the top level, or snippets inside a
server block (k3s' C<*.override>). The writer of the C<registry.local> record
and L</registry_dns_drift> read that ConfigMap only then.

=cut

# coredns-custom's data as the files CoreDNS sees under its mount, for
# OCP::Corefile's imports: { "/etc/coredns/custom/<key>" => text }.
sub coredns_custom_files {
    my ($data) = @_;
    return {} unless ref $data eq 'HASH';
    return { map { ("$COREDNS_CUSTOM_DIR/$_" => $data->{$_}) } grep { defined $data->{$_} } keys %$data };
}

=method coredns_custom_files

    my $files = OCP::Drift::coredns_custom_files($cm->data);

C<coredns-custom>'s data as the files CoreDNS sees under its mount, for
L<OCP::Corefile/imports>.

=cut

# A server block as the writer's and the probe's messages name it: its keys,
# and for one imported from coredns-custom, the ConfigMap key it is in.
sub corefile_block_name {
    my ($block) = @_;
    my $name = 'server block ' . join(' ', @{ $block->{keys} });
    return $name unless defined $block->{file};

    my $file = $block->{file};
    $file =~ s{^\Q$COREDNS_CUSTOM_DIR\E/}{}
        and return "$name (ConfigMap kube-system/$COREDNS_CUSTOM_CONFIGMAP, key $file)";
    return "$name ($file)";
}

=method corefile_block_name

    my $name = OCP::Drift::corefile_block_name($block);

A server block (a hash with C<keys>, and C<file> for one imported from another
file; see L<OCP::Corefile>) as messages name it: C<server block> and its keys,
and for one imported from C<coredns-custom>, the ConfigMap and key it is in
(C<server block .:53 (ConfigMap kube-system/coredns-custom, key registry.server)>).
A block imported from any other file names that path in parentheses.

=cut

# A server block that runs the hosts plugin more than once, as the writer's
# and the probe's messages name it (k393): the block, "root block" for the
# Corefile's own, and what ocp apply does about it. It repairs only that root
# block, and only on a run that writes the record there ($writes).
sub corefile_hosts_twice {
    my ($block, $writes) = @_;
    my $own_root = $block->{root} && !defined $block->{file};
    return (
        $own_root ? 'root block' : corefile_block_name($block),
        $own_root && $writes
            ? 'ocp apply removes only a hosts block an older ocp added'
            : 'ocp apply leaves that block as it is',
    );
}

=method corefile_hosts_twice

    my ($where, $tail) = OCP::Drift::corefile_hosts_twice($block, $writes);

A server block that runs the C<hosts> plugin more than once, as the writer of
the C<registry.local> record and L</registry_dns_drift> name it: C<root block>
for the Corefile's own, L</corefile_block_name> for any other. Also returns
what C<ocp apply> does about it. It removes a C<hosts> block an older OCP
added only from that root block, and only on a run that writes the record
there (C<$writes>). Any other block it leaves as it is.

=cut

# A server block key two blocks share (OCP::Corefile's doubled_key), as the
# writer's and the probe's messages name it (k440): the key and where it
# stands twice. ocp apply never adds or removes a server block, so it closes
# none of these.
sub corefile_key_twice {
    my ($twice) = @_;
    my ($first, $second) = @{ $twice->{blocks} };
    my @name = map { corefile_block_name($_) } $first, $second;
    (my $both = $name[0]) =~ s/^server block\b/two server blocks/;
    my $where = $first == $second    ? "the header of the $name[0]"
              : $name[0] eq $name[1] ? $both
              : "the $name[0] and the $name[1]";
    return "defines server block key $twice->{key} twice, in $where";
}

=method corefile_key_twice

    my $clause = OCP::Drift::corefile_key_twice($corefile->doubled_key);

A server block key two blocks share, as the writer of the C<registry.local>
record and L</registry_dns_drift> name it: the key and the two blocks
(L</corefile_block_name>). CoreDNS rejects such a Corefile; C<ocp apply>
leaves it as it is.

=cut

# What CoreDNS does with a Corefile it rejects, as the writer's and the
# probe's messages say it. The reload plugin keeps the running server on its
# previous config; a CoreDNS that starts on it does not start (k440).
sub corefile_rejected {
    return 'a running CoreDNS keeps serving its previous Corefile, a restarted one does not start';
}

=method corefile_rejected

What CoreDNS does with a Corefile it rejects, as messages say it: a running
CoreDNS keeps serving its previous Corefile (the C<reload> plugin does not
swap in one it cannot load), a restarted one does not start.

=cut

# What ocp apply does about a block that answers for the name in the root
# block's place, as the writer's and the probe's messages say it: it writes
# only into the Corefile's own root block, which that block shadows -- or
# which the Corefile does not have, when a coredns-custom snippet brings the
# only root block or no root block answers at all (k393).
sub corefile_shadow_tail {
    my ($corefile) = @_;
    return OCP::Corefile->new(text => $corefile)->root_block
        ? 'ocp apply writes the record only into the root block, which that one shadows'
        : "ocp apply writes the record only into the Corefile's own root block, and there is none";
}

=method corefile_shadow_tail

    my $tail = OCP::Drift::corefile_shadow_tail($corefile);

What the writer and the probe say when another server block answers for the
name in the root block's place: C<ocp apply> writes the record only into the
Corefile's own root block. The tail says that block is shadowed, or, when the
Corefile has no root block of its own, that there is none.

=cut

# Tag of a container image reference, digest and registry port aware.
sub image_version {
    my ($image) = @_;
    return '' unless defined $image && length $image;

    (my $ref = $image) =~ s/\@sha256:[0-9a-f]+\z//i;
    my ($tag) = $ref =~ m{:([^:/]+)\z};

    return $tag // '';
}

=method image_version

    my $tag = OCP::Drift::image_version('quay.io/cilium/operator-generic:v1.20.0');

The tag of a container image reference. Handles digests and registry ports.

=cut

# Version strings are written inconsistently across manifests ('1.19.2' vs
# 'v1.19.2', '+rke2r1' suffixes). Compare on the numeric core.
sub _same_version {
    my ($a, $b) = @_;
    return 0 unless defined $a && defined $b;

    for ($a, $b) {
        s/\A[vV]//;
        s/\s+\z//;
    }

    return $a eq $b ? 1 : 0;
}

# Works on both plain hashrefs and IO::K8s objects.
sub _dig {
    my ($value, @path) = @_;

    for my $part (@path) {
        return undef unless defined $value;
        if (ref($value) eq 'HASH') {
            $value = $value->{$part};
        } elsif (ref($value) && eval { $value->can($part) }) {
            $value = $value->$part();
        } else {
            return undef;
        }
    }

    return $value;
}

# One line per drift entry, ready to print, plus an indented second line for
# an entry that names its manual step.
sub format_lines {
    my ($class, $drift) = @_;
    return map {
        ("  [drift] $_->{message}",
         ($_->{manual_step} ? "          $_->{manual_step}" : ()))
    } @$drift;
}

=method format_lines

    print "$_\n" for OCP::Drift->format_lines($drift);

Drift entries as printable lines.

=cut

1;

__END__

=head1 SYNOPSIS

    use OCP::Drift;

    my $drift = OCP::Drift->new(config => $config, api => $api)->detect;

    for my $entry (@$drift) {
        print "$entry->{message}\n";
        next unless $entry->{remedy};
        $rex->run_task($entry->{remedy}{task}, %{ $entry->{remedy}{params} });
    }

=head1 DESCRIPTION

F<ocp.yaml> holds what the operator wrote, and OCP never writes it after
C<ocp init>; the component versions are pinned in L<OCP::Versions>. Reality
can move away from both: a server gets a new address, a component was
upgraded by hand, a deploy half-finished. This module compares them with the
cluster and reports every difference it finds, together with the step that
would fix it where such a step exists. An address F<ocp.yaml> does not name
is not pinned, so it cannot be reported as moved.

Detection is read-only. Applying the remedies is L<OCP::Cmd::Apply>'s job.

=head2 Drift entries

Each entry is a hashref:

=over 4

=item * B<kind> - C<spec>, C<version>, C<missing>, C<error> or C<rex_probe>.
C<error> is a query that could not be made -- revoked token, RBAC denial, TLS
failure, apiserver 5xx, a switch in F<ocp.yaml> that is neither true nor
false, a host probe that threw -- rather than a comparison that came back
wrong: the drift of what it names is unknown, and the cause was carped to
stderr. It carries no remedy.
C<rex_probe> is host-side drift found over SSH rather than through the API.

=item * B<component> - key in the version manifest, or the node name for spec drift

=item * B<label> - human readable name

=item * B<expected> / B<actual> - the two versions or values

=item * B<message> - one-line description

=item * B<host> - the machine a C<rex_probe> entry, or the C<error> entry of a
host probe that threw, is about

=item * B<remedy> - C<< { type => 'rex', task => ..., params => {...} } >>, or undef
when no automatic fix exists

=item * B<self_healing> - present and true when a plain C<ocp apply> re-applies
this component and thereby closes the entry. The reconcile path uses it to not
point the user at a manual step it is about to take itself.

=item * B<manual_step> - optional; what the human does about an entry without a
remedy, where C<ocp update> is not the answer either. The reconcile path prints
it instead of its generic hint.

=item * B<step> - on an C<error> entry only, when what could not be told is
whether the step of C<ocp apply> that closes it runs (the GPU step, see
L</gpu_operator_step_skips>): the name of that check. Entries naming the same
one are one failed read, which the dry run counts once.

=back

