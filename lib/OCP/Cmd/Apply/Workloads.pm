package OCP::Cmd::Apply::Workloads;
# ABSTRACT: Opt-in cluster workloads (NFD + GPU operator)

use strict;
use warnings;

use Digest::MD5;
use JSON::MaybeXS ();
use Path::Tiny qw(path);
use Scalar::Util ();

use OCP::Drift ();
use OCP::Kubernetes;
use OCP::Versions;
use OCP::Cmd::Apply::CR ();
use OCP::Cmd::Apply::K8s ();

=head1 SYNOPSIS

    OCP::Cmd::Apply::Workloads::setup_nfd($apply, $config);
    OCP::Cmd::Apply::Workloads::setup_gpu_operator($apply, $config);

=head1 DESCRIPTION

The two opt-in cluster workloads the deploy path installs alongside the
core stack. NFD runs everywhere (it is how the GPU operator later finds the
hardware), the GPU operator only when a node has an NFD-detected NVIDIA card
AND C<gpu.enabled> is true in ocp.yaml.

Both follow the same shape: hash the manifest + the CRD bundle, ask the
cluster whether the deployment is actually there, and only then decide
"unchanged / restored / deployed / updated". The cluster-truth check is the
lesson registry paid for the hard way — without it, an `ocp destroy` left
a record of a workload the next apply happily skipped.

An equal hash says what OCP deployed, not what the cluster runs. So the
step also reads the image of each workload an L<OCP::Drift> probe reads
(C<nfd-master> and the C<nfd-worker> DaemonSet; C<gpu-operator>), the
way that probe reads it (L<OCP::Drift/version_against_pin>). An image changed
in the cluster (C<kubectl set image>, an edit) is the drift C<ocp status>
counts as one C<ocp apply> closes, and this step closes it: C<updated>, the
manifest re-applied. A server-side apply with force takes the image back from
whoever set it. What that probe does not read, such as the args, is
not compared. NFD counts as there when both its workloads are: one that is
gone is C<restored>, as L<OCP::Drift> reports it missing.

That decision is the return value, and the caller reports it through
L<OCP::Cmd::Apply::DeployedHash/report_component>: here is the only place
that holds both the record and the cluster's answer, so anyone judging from
the hash file afterwards is guessing. In list context an C<updated> for an
image that was not the pin comes with why, C<ran v0.0.1, expected v0.18.3>,
for C<report_component>'s line. C<setup_gpu_operator> has a fifth
answer, C<skipped> — no NVIDIA card, or C<gpu.enabled: false> — for the
cluster where this component is not part of the spec at all.

A workload whose image cannot be read (anything but a 404) is no verdict:
the step dies with the cause and applies nothing.

Every C<setup_gpu_operator> that does not skip, C<unchanged> included,
then waits (300 s, C<gpu_ready_timeout>) until C<status.allocatable> shows
C<nvidia.com/gpu> above 0 on every NVIDIA node it detected. That is what a pod
can get, unlike capacity, which the kubelet keeps after a device plugin
unregisters. A node that does not get there fails the step, as an AMD node
fails the AMD GPU stack's (L<OCP::Cmd::Apply::AMDGPU>). It dies with
why:

    NVIDIA GPU not ready after 300s: node 'crag' shows no nvidia.com/gpu in status.allocatable

C<ocp apply> says that as C<[!!]> and counts it, also for the check after
the worker join, so the run ends APPLY INCOMPLETE and exits 1. C<ocp node
add> says it with C<ocp apply> as the way on and keeps its exit code. The
rollout stays recorded. OCP's ClusterPolicy turns on neither time-slicing nor
MIG mixed, so its device plugin publishes C<nvidia.com/gpu>; the renamed
resources (C<nvidia.com/gpu.shared>, C<nvidia.com/mig-*>) come only from a
ClusterPolicy OCP does not write.

L<OCP::Cmd::Apply> re-exports these as thin forwarders so the test surface
(t/40-gpu-clusterpolicy.t) keeps working.

=cut

# Readiness budget for nfd-master, in seconds. The first apply on a fresh
# cluster pulls the NFD image cold through the pull-through cache: measured at
# ~2m31s for the 83 MB image on ocp-police1 (k149), which overran the old 120s
# gate and killed the very first apply with "nfd-master not ready" — the image
# was still downloading, not stuck. The poll returns the instant the deployment
# reports an available replica, so a warm cluster still clears in one cycle;
# this only lifts the ceiling for the cold-pull first run, with headroom for a
# slow or flaky external registry (cf. k144).
sub nfd_ready_timeout { 300 }

sub setup_nfd {
    my ($self, $config) = @_;

    my $api = $self->_k8s_api;

    # Ensure NFD image is built and pushed to ocp-registry
    # (required because released NFD versions crash on K8s 1.34+)
    ensure_nfd_image($self, $config);

    # Apply CRDs first (before any NFD components)
    my $share_dir = $self->_find_share_dir;
    # Full upstream CRD bundle: NodeFeature + NodeFeatureGroup + NodeFeatureRule.
    # All three are required — nfd-master v0.17 watches NodeFeatureGroup and
    # gets stuck in an error loop if the CRD is missing, never processing labels.
    my $crd_file = $share_dir->child('nfd', 'crds', 'nfd-api-crds.yaml');
    die "NFD CRD file not found: $crd_file\n" unless -f $crd_file;

    my $manifest = generate_nfd_manifest($self);


    my $hash = Digest::MD5::md5_hex($manifest . path($crd_file)->slurp);
    my $deployed = $self->_load_deployed_hashes($config);

    # Check if NFD is actually running (not just hash match): both workloads
    # its manifest runs, which OCP::Drift reports missing one by one (k369).
    my $ns_exists = $self->_resource_exists($api, 'Namespace', 'node-feature-discovery');
    my $nfd_running = $ns_exists &&
        $self->_resource_exists($api, 'Deployment', 'nfd-master', namespace => 'node-feature-discovery') &&
        $self->_resource_exists($api, 'DaemonSet', 'nfd-worker', namespace => 'node-feature-discovery');

    my $recorded = exists $deployed->{nfd};
    my $current  = ($deployed->{nfd} // '') eq $hash && $nfd_running;

    # The hash is what OCP deployed, not what the cluster runs: an image
    # changed since (kubectl set image, an edit) leaves it as it was. The NFD
    # probes of OCP::Drift read that image, nfd-master's and nfd-worker's,
    # and ocp status counts what they find as drift ocp apply closes; this
    # step asks the same (k351, k369).
    my $off = $current ? off_pin($self, $api, 'nfd') : undef;

    if ($current && !$off) {
        print "      NFD already deployed (up to date)\n";
        return 'unchanged';
    }

    my $outcome = !$recorded    ? 'deployed'
                : !$nfd_running ? 'restored'
                :                 'updated';

    # Apply CRDs
    print "      Applying NFD CRDs...\n";
    $self->_apply_yaml_file($api, $crd_file->stringify);

    # Apply NFD components
    print "      Deploying NFD master + worker...\n";
    $self->_apply_yaml_string($api, $manifest);

    # Wait for nfd-master
    my $nfd_timeout = nfd_ready_timeout();
    print "      Waiting for nfd-master...\n";
    $self->_poll_deployment_ready($api, 'nfd-master', 'node-feature-discovery', $nfd_timeout)
        or die "nfd-master not ready within ${nfd_timeout}s\n";

    # Wait for nfd-worker DaemonSet. A DaemonSet that is not there (a 404) has
    # no pod ready yet. A read that fails otherwise is polled again. A wait
    # that runs out says why on STDERR: the last read's cause when it failed
    # (k319), the 404 or the pods ready otherwise (k328) -- it used to run out
    # without a word. The label wait below decides either way.
    print "      Waiting for nfd-worker...\n";
    my ($read_err, $ds, $seen);
    for my $i (1..12) {
        $ds = eval { OCP::Cmd::Apply::K8s::read_or_absent('DaemonSet node-feature-discovery/nfd-worker',
            sub { $api->get('DaemonSet', 'nfd-worker', namespace => 'node-feature-discovery') }) };
        $read_err = $@;
        if ($ds && $ds->status && ($ds->status->numberReady // 0) > 0) {
            print "      NFD worker running on " . $ds->status->numberReady . " node(s)\n";
            $seen = 1;
            last;
        }
        $self->wait_seconds(10);
    }
    print STDERR "  [WARN] nfd-worker not seen ready within 120s" . nfd_worker_why($ds, $read_err) . "\n"
        unless $seen;

    # Wait for NFD to label nodes (needs a few seconds after worker starts).
    # As above: a failed read is polled again, and the death names the last
    # one's cause when it failed too (k319).
    print "      Waiting for NFD labels...\n";
    for my $i (1..12) {
        my $nodes = eval { OCP::Cmd::Apply::K8s::read_or_absent('Nodes', sub { $api->list('Node') }) };
        $read_err = $@;
        if ($nodes && $nodes->items && @{ $nodes->items }) {
            my $labels = $nodes->items->[0]->metadata->labels;
            if ($labels && grep { /^feature\.node\.kubernetes\.io/ } keys %$labels) {
                print "      NFD labels detected on nodes\n";
                last;
            }
        }
        if ($i == 12) {
            chomp $read_err if $read_err;
            die "NFD labels not detected on any node after 120s"
                . ($read_err ? "; the last read failed: $read_err" : '') . "\n";
        }
        $self->wait_seconds(10);
    }

    $self->_save_deployed_hash($config, 'nfd', $hash);

    return wantarray && $off ? ($outcome, $off) : $outcome;
}

# Why $component's workload is re-applied although its hash has not moved:
# "ran X, expected Y" when an object one of its OCP::Drift probes reads runs
# another image than the pin, read as that probe reads it (OCP::Drift
# version_against_pin: the first container's tag, a leading v alike) -- so
# the step and ocp status cannot tell two stories (k351). Every probe of the
# component is asked, in table order: NFD has two, nfd-master and nfd-worker
# (k369). undef when each runs the pin, carries no tag, or is gone. Only a
# 404 is gone: any other failed read dies with its cause (k269).
sub off_pin {
    my ($self, $api, $component) = @_;
    my @probes = grep { $_->{component} eq $component } @OCP::Drift::COMPONENT_PROBES;
    die "OCP::Drift has no probe for $component\n" unless @probes;

    for my $probe (@probes) {
        my $object = OCP::Cmd::Apply::K8s::read_or_absent("$probe->{kind} $probe->{namespace}/$probe->{name}",
            sub { $api->get($probe->{kind}, name => $probe->{name}, namespace => $probe->{namespace}) })
            or next;
        my ($actual, $want, $same) = OCP::Drift->version_against_pin($probe, $object,
            OCP::Versions->get_component_version($component));
        next if !length $actual || $same;
        return "ran $actual, expected $want";
    }
    return;
}

# Whether drift entry $entry is one setup_nfd or setup_gpu_operator closes by
# re-applying its manifest: a probe on its workload found another image than
# the pin -- a pin that moved, or an image changed in the cluster (k351) --,
# and ocp apply closes it (OCP::Drift apply_closes). The dry run says so
# under the entry. Not for a GPU Operator the step skips (gpu.enabled: false,
# no node NFD labelled NVIDIA): its probe leaves such an entry report only
# (k313), the rule gpu_dry_run follows for its own lines.
sub reapplies {
    my ($entry) = @_;
    return 0 unless ($entry->{kind} // '') eq 'version';
    my $component = $entry->{component} // '';
    return 0 unless $component eq 'nfd' || $component eq 'gpu_operator';
    return OCP::Drift->apply_closes($entry);
}

# Why the nfd-worker wait of setup_nfd ended without a ready pod, as the end
# of its [WARN] on STDERR (k328): the last read's failure (k319), the
# DaemonSet not there (a 404, $ds undef), or how many of the pods it wants
# are ready -- 0 of 0 is a DaemonSet no node takes.
sub nfd_worker_why {
    my ($ds, $read_err) = @_;
    if ($read_err) {
        my $reason = "$read_err";
        chomp $reason;
        return "; the last read failed: $reason";
    }
    return ': DaemonSet node-feature-discovery/nfd-worker not found' unless $ds;
    return ': the DaemonSet reports no status yet' unless $ds->status;
    return ': ' . ($ds->status->numberReady // 0) . ' of '
        . ($ds->status->desiredNumberScheduled // 0) . ' pod(s) ready';
}

sub ensure_nfd_image {
    my ($self, $config) = @_;

    # Use pinned release image from registry.k8s.io (no Kaniko build needed)
    my $nfd_version = OCP::Versions->get_component_version('nfd');
    print "      Using NFD release image: registry.k8s.io/nfd/node-feature-discovery:$nfd_version\n";

    # No build needed — the manifest references the upstream image directly
    return;
}

sub generate_nfd_manifest {
    my ($self) = @_;

    my $nfd_version = OCP::Versions->get_component_version('nfd');
    my $nfd_image = "registry.k8s.io/nfd/node-feature-discovery:$nfd_version";

    my @resources = (
        # Namespace
        {
            apiVersion => 'v1',
            kind       => 'Namespace',
            metadata   => { name => 'node-feature-discovery' },
        },

        # ServiceAccount
        {
            apiVersion => 'v1',
            kind       => 'ServiceAccount',
            metadata   => {
                name      => 'nfd-master',
                namespace => 'node-feature-discovery',
            },
        },
        {
            apiVersion => 'v1',
            kind       => 'ServiceAccount',
            metadata   => {
                name      => 'nfd-worker',
                namespace => 'node-feature-discovery',
            },
        },

        # ClusterRole for nfd-master — mirrors upstream NFD v0.17 RBAC.
        # Every rule here is required: missing any single one makes nfd-master
        # start cleanly but silently stop processing NodeFeatures somewhere
        # along the pipeline, with the symptom of "no labels appearing".
        # In particular, 'namespaces: watch, list' is needed for NodeFeature
        # discovery, and 'nodefeaturegroups' was introduced in v0.16.
        {
            apiVersion => 'rbac.authorization.k8s.io/v1',
            kind       => 'ClusterRole',
            metadata   => { name => 'nfd-master' },
            rules      => [
                {
                    apiGroups => [''],
                    resources => ['namespaces'],
                    verbs     => ['list', 'watch'],
                },
                {
                    apiGroups => [''],
                    resources => ['nodes', 'nodes/status'],
                    verbs     => ['get', 'list', 'watch', 'patch', 'update'],
                },
                {
                    apiGroups => ['nfd.k8s-sigs.io'],
                    resources => ['nodefeatures', 'nodefeaturerules', 'nodefeaturegroups'],
                    verbs     => ['get', 'list', 'watch'],
                },
                {
                    apiGroups => ['nfd.k8s-sigs.io'],
                    resources => ['nodefeaturegroups/status'],
                    verbs     => ['patch', 'update'],
                },
                {
                    apiGroups => ['coordination.k8s.io'],
                    resources => ['leases'],
                    verbs     => ['create', 'delete', 'get', 'list', 'update', 'watch'],
                },
            ],
        },

        # ClusterRoleBinding for nfd-master
        {
            apiVersion => 'rbac.authorization.k8s.io/v1',
            kind       => 'ClusterRoleBinding',
            metadata   => { name => 'nfd-master' },
            roleRef    => {
                apiGroup => 'rbac.authorization.k8s.io',
                kind     => 'ClusterRole',
                name     => 'nfd-master',
            },
            subjects => [{
                kind      => 'ServiceAccount',
                name      => 'nfd-master',
                namespace => 'node-feature-discovery',
            }],
        },

        # ClusterRole for nfd-worker — upstream NFD v0.17 uses a namespaced
        # Role, but ClusterRole is a valid superset here and matches our
        # pattern elsewhere. The 'pods: get' rule is required because the
        # worker reads its own pod spec for some feature sources.
        {
            apiVersion => 'rbac.authorization.k8s.io/v1',
            kind       => 'ClusterRole',
            metadata   => { name => 'nfd-worker' },
            rules      => [
                {
                    apiGroups => ['nfd.k8s-sigs.io'],
                    resources => ['nodefeatures'],
                    verbs     => ['create', 'get', 'update'],
                },
                {
                    apiGroups => [''],
                    resources => ['pods'],
                    verbs     => ['get'],
                },
            ],
        },

        # ClusterRoleBinding for nfd-worker
        {
            apiVersion => 'rbac.authorization.k8s.io/v1',
            kind       => 'ClusterRoleBinding',
            metadata   => { name => 'nfd-worker' },
            roleRef    => {
                apiGroup => 'rbac.authorization.k8s.io',
                kind     => 'ClusterRole',
                name     => 'nfd-worker',
            },
            subjects => [{
                kind      => 'ServiceAccount',
                name      => 'nfd-worker',
                namespace => 'node-feature-discovery',
            }],
        },

        # nfd-master Deployment (Controller)
        {
            apiVersion => 'apps/v1',
            kind       => 'Deployment',
            metadata   => {
                name      => 'nfd-master',
                namespace => 'node-feature-discovery',
                labels    => { app => 'nfd-master' },
            },
            spec => {
                replicas => 1,
                selector => { matchLabels => { app => 'nfd-master' } },
                template => {
                    metadata => { labels => { app => 'nfd-master' } },
                    spec     => {
                        serviceAccountName => 'nfd-master',
                        tolerations        => [{
                            key      => 'node-role.kubernetes.io/master',
                            operator => 'Exists',
                            effect   => 'NoSchedule',
                        }, {
                            key      => 'node-role.kubernetes.io/control-plane',
                            operator => 'Exists',
                            effect   => 'NoSchedule',
                        }],
                        affinity => {
                            nodeAffinity => {
                                preferredDuringSchedulingIgnoredDuringExecution => [{
                                    weight     => 1,
                                    preference => {
                                        matchExpressions => [{
                                            key      => 'node-role.kubernetes.io/control-plane',
                                            operator => 'Exists',
                                        }],
                                    },
                                }],
                            },
                        },
                        containers => [{
                            name            => 'nfd-master',
                            image           => $nfd_image,
                            imagePullPolicy => 'IfNotPresent',
                            command         => ['nfd-master'],
                            # Mirror the upstream helm template defaults. Without
                            # explicit args the master starts but doesn't enable
                            # leader election, and never writes node labels.
                            #
                            # Keep this list minimal: nfd-master rejects any flag
                            # it doesn't know, and its usage dump then trips a Go
                            # bug (`panic calling String method on zero
                            # featuregate.featureGate`) that buries the real cause.
                            # Two flags that look plausible but do NOT exist:
                            #   -featurerules-controller — config-file option only;
                            #     the controller is on by default since v0.17.
                            #   -metrics / -grpc-health   — folded into the single
                            #     -port flag (default 8080) as of v0.18.
                            args => [
                                '-enable-leader-election',
                                '-enable-taints',
                                '-resync-period=1h',
                            ],
                            # -port serves metrics and healthz. Not gRPC: the
                            # gRPC transport is gone since v0.17, workers report
                            # through the NodeFeature API instead.
                            ports           => [{ containerPort => 8080, name => 'metrics' }],
                            env             => [{ name => 'NODE_NAME', valueFrom => { fieldRef => { fieldPath => 'spec.nodeName' } } }],
                            securityContext => {
                                allowPrivilegeEscalation => JSON::MaybeXS::false,
                                capabilities             => { drop => ['ALL'] },
                                readOnlyRootFilesystem   => JSON::MaybeXS::true,
                                runAsNonRoot             => JSON::MaybeXS::true,
                            },
                            resources => {
                                requests => { cpu => '50m',  memory => '64Mi' },
                                limits   => { cpu => '200m', memory => '128Mi' },
                            },
                        }],
                    },
                },
            },
        },

        # nfd-worker DaemonSet
        {
            apiVersion => 'apps/v1',
            kind       => 'DaemonSet',
            metadata   => {
                name      => 'nfd-worker',
                namespace => 'node-feature-discovery',
                labels    => { app => 'nfd-worker' },
            },
            spec => {
                selector => { matchLabels => { app => 'nfd-worker' } },
                template => {
                    metadata => { labels => { app => 'nfd-worker' } },
                    spec     => {
                        serviceAccountName => 'nfd-worker',
                        dnsPolicy          => 'ClusterFirstWithHostNet',
                        tolerations        => [{
                            operator => 'Exists',
                            effect   => 'NoSchedule',
                        }],
                        containers => [{
                            name            => 'nfd-worker',
                            image           => $nfd_image,
                            imagePullPolicy => 'IfNotPresent',
                            command         => ['nfd-worker'],
                            env             => [{ name => 'NODE_NAME', valueFrom => { fieldRef => { fieldPath => 'spec.nodeName' } } }],
                            securityContext => {
                                allowPrivilegeEscalation => JSON::MaybeXS::false,
                                capabilities             => { drop => ['ALL'] },
                                readOnlyRootFilesystem   => JSON::MaybeXS::true,
                                runAsNonRoot             => JSON::MaybeXS::true,
                            },
                            resources => {
                                requests => { cpu => '50m',  memory => '64Mi' },
                                limits   => { cpu => '200m', memory => '128Mi' },
                            },
                            volumeMounts => [
                                { name => 'host-boot',     mountPath => '/host-boot',     readOnly => JSON::MaybeXS::true },
                                { name => 'host-os-release', mountPath => '/host-etc/os-release', readOnly => JSON::MaybeXS::true },
                                { name => 'host-sys',      mountPath => '/host-sys',      readOnly => JSON::MaybeXS::true },
                                { name => 'host-usr-lib',  mountPath => '/host-usr/lib',   readOnly => JSON::MaybeXS::true },
                                { name => 'host-lib',      mountPath => '/host-lib',       readOnly => JSON::MaybeXS::true },
                            ],
                        }],
                        volumes => [
                            { name => 'host-boot',       hostPath => { path => '/boot' } },
                            { name => 'host-os-release', hostPath => { path => '/etc/os-release' } },
                            { name => 'host-sys',        hostPath => { path => '/sys' } },
                            { name => 'host-usr-lib',    hostPath => { path => '/usr/lib' } },
                            { name => 'host-lib',        hostPath => { path => '/lib' } },
                        ],
                    },
                },
            },
        },

        # Service for nfd-master metrics/healthz
        {
            apiVersion => 'v1',
            kind       => 'Service',
            metadata   => {
                name      => 'nfd-master',
                namespace => 'node-feature-discovery',
            },
            spec => {
                selector => { app => 'nfd-master' },
                ports    => [{ port => 8080, targetPort => 8080, protocol => 'TCP', name => 'metrics' }],
                type     => 'ClusterIP',
            },
        },
    );

    {
        local $YAML::XS::Boolean = 'JSON::PP';
        return $self->ocp->dump(@resources);
    }
}

# NFD's labels for a node with an NVIDIA GPU, pci-{CLASS}_{VENDOR}.present:
# OCP::Drift's table, which the GPU Operator probe and the dry run read too
# (k313).
my @NVIDIA_LABELS = @OCP::Drift::NVIDIA_GPU_LABELS;

sub setup_gpu_operator {
    my ($self, $config) = @_;

    # `gpu.enabled: false` is one switch for the whole GPU story: Rex skips the
    # host driver, and nothing gets deployed in-cluster either. Deploying the
    # operator anyway would put the stack back on a node the spec asked to keep
    # GPU-free.
    unless ($config->gpu_enabled) {
        print "      gpu.enabled is false — nothing to deploy\n";
        return 'skipped';
    }

    my $api = $self->_k8s_api;

    # Check if any node has NVIDIA GPU via NFD labels (@NVIDIA_LABELS), each
    # node once. A list that fails is no "no GPU nodes": it dies with its
    # cause, and the step is [!!] instead of skipped (k277). A 404 lists
    # nothing. OCP::Drift reads them, so the GPU Operator probe and the dry
    # run see the nodes this step does (k313).
    my @gpu_nodes = OCP::Drift->nvidia_gpu_nodes($api);

    unless (@gpu_nodes) {
        print "      No GPU nodes detected (no NFD pci-0300_10de or pci-0302_10de label)\n";
        return 'skipped';
    }

    my @gpu_names = map { $_->metadata->name } @gpu_nodes;
    print "      GPU node(s) detected: ", join(', ', @gpu_names), "\n";

    # Apply CRDs first
    my $share_dir = $self->_find_share_dir;
    my $crd_file = $share_dir->child('gpu-operator', 'crds', 'clusterpolicy-crd.yaml');
    die "GPU Operator CRD file not found: $crd_file\n" unless -f $crd_file;
    my $driver_crd_file = $share_dir->child('gpu-operator', 'crds', 'nvidiadriver-crd.yaml');
    die "NVIDIADriver CRD file not found: $driver_crd_file\n" unless -f $driver_crd_file;

    my $manifest = generate_gpu_operator_manifest($self, $config);

    my $hash = Digest::MD5::md5_hex($manifest . path($crd_file)->slurp . path($driver_crd_file)->slurp);
    my $deployed = $self->_load_deployed_hashes($config);

    # Check if GPU Operator is actually running (not just hash match)
    my $gpu_ns_exists = $self->_resource_exists($api, 'Namespace', 'gpu-operator');
    my $gpu_running = $gpu_ns_exists &&
        $self->_resource_exists($api, 'Deployment', 'gpu-operator', namespace => 'gpu-operator');

    my $recorded = exists $deployed->{'gpu-operator'};

    # gpu.toolkit decides who prepares each GPU node -- Rex::GPU on the host
    # (CDI specs) or the operator's toolkit DaemonSet -- and that happens at
    # join time. Changing it under a running cluster flips the ClusterPolicy,
    # but the nodes keep what their join left them, and the two mix (k228
    # point 5, lab note 15). Said, not acted on: the clean way is a re-join,
    # named per kind of node (k359). On STDERR, as a value that does not take
    # effect is, and counted like CR.pm's [WARN]s (k367): WITH WARNINGS.
    if ($gpu_running) {
        my $cp = $self->_crd_get($api, '/apis/nvidia.com/v1/clusterpolicies/gpu-cluster-policy');
        my $warning = toolkit_switch_warning($cp, $config->gpu_toolkit, @gpu_nodes);
        if ($warning) {
            print STDERR $warning;
            push @{ $self->{_apply_warnings} }, 'gpu.toolkit' if ref $self;
        }
    }

    # The recorded hash is only what this project applied last; the CRDs in
    # the cluster are compared too (k228 point 3), so a stub or a CRD of
    # another release is put right instead of called up to date.
    my @crd_differ = $gpu_running
        ? OCP::Drift->gpu_crds_differing(sub { $self->_crd_read($api, $_[0]) })
        : ();
    print "      CRD $_ differs from the shipped one, re-applying\n" for @crd_differ;

    # The same for the ClusterPolicy's content (lab note 24): a hand edit --
    # the runc pin taken out with kubectl patch -- kept the hash and was
    # called up to date.
    my @cp_differ = $gpu_running
        ? cluster_policy_differences($self, $config, $api, $manifest)
        : ();
    print "      " . cluster_policy_difference($_) . ", re-applying\n" for @cp_differ;

    # And for the operator's own image, as setup_nfd asks it (k351): the
    # GPU Operator probe of OCP::Drift reads it, and ocp status counts an
    # image changed in the cluster as drift ocp apply closes.
    my $same_hash = ($deployed->{'gpu-operator'} // '') eq $hash;
    my $off       = $same_hash && $gpu_running ? off_pin($self, $api, 'gpu_operator') : undef;

    if ($same_hash && $gpu_running && !@crd_differ && !@cp_differ && !$off) {
        print "      GPU Operator already deployed (up to date)\n";
        # Up to date says nothing about the nodes: one that joined since
        # (`ocp node add --gpu`) gets its device plugin only now.
        wait_gpu_allocatable($self, $api, @gpu_names);
        return 'unchanged';
    }

    # What the caller gets told afterwards, decided here because here is the
    # only place that holds both the record and the cluster's answer. The
    # reconcile path used to form this verdict itself, from _load_deployed_hashes
    # before and after — which could not see 'restored' at all: an operator gone
    # from the cluster with an unchanged manifest was rolled out again and
    # reported as "up to date".
    my $outcome = !$recorded    ? 'deployed'
                : !$gpu_running ? 'restored'
                :                 'updated';

    # Apply CRDs (ClusterPolicy + NVIDIADriver)
    print "      Applying GPU Operator CRDs...\n";
    $self->_apply_yaml_file($api, $crd_file->stringify);
    $self->_apply_yaml_file($api, $driver_crd_file->stringify);

    # Wait briefly for CRDs to be established
    $self->wait_seconds(3);

    # Apply operator + ClusterPolicy
    print "      Deploying GPU Operator...\n";
    $self->_apply_yaml_string($api, $manifest);

    # Wait for operator deployment
    print "      Waiting for gpu-operator...\n";
    $self->_poll_deployment_ready($api, 'gpu-operator', 'gpu-operator', 120)
        or die "gpu-operator not ready within 120s\n";

    # Check ClusterPolicy status via raw API (CRD, no IO::K8s class). A read
    # that fails is polled again like a state that is not ready yet; when the
    # last one failed too, its cause is the answer, on STDERR (k269).
    my $cp_path = '/apis/nvidia.com/v1/clusterpolicies/gpu-cluster-policy';
    for my $i (1..12) {
        my $cp = eval { $self->_crd_get($api, $cp_path) };
        my $read_err = $@;
        if ($cp && $cp->{status} && ($cp->{status}{state} // '') eq 'ready') {
            print "      ClusterPolicy state: ready\n";
            last;
        }
        if ($i == 12) {
            if ($read_err) {
                chomp $read_err;
                print STDERR "  [WARN] ClusterPolicy state unknown: could not read ClusterPolicy"
                    . " gpu-cluster-policy: $read_err\n";
            } else {
                my $state = ($cp && $cp->{status}) ? ($cp->{status}{state} // 'unknown') : 'unknown';
                print "      ClusterPolicy state: $state (may still be reconciling)\n";
            }
        }
        $self->wait_seconds(10);
    }

    # Recorded before the wait: a node short of its GPU is not put right by
    # rolling the operator out again, and the next apply waits for it again.
    $self->_save_deployed_hash($config, 'gpu-operator', $hash);

    wait_gpu_allocatable($self, $api, @gpu_names);

    return wantarray && $off ? ($outcome, $off) : $outcome;
}

# k273: the GPU Operator is done with a node once a pod can get its GPU,
# which means the device plugin has registered nvidia.com/gpu and
# status.allocatable shows it. A ready ClusterPolicy does not prove that.
# Neither does capacity: the kubelet keeps it after a device plugin
# unregisters (k106/k270; capacity 1, allocatable 0 on amdlab). The budget
# is the AMD device plugin's (OCP::Cmd::Apply::AMDGPU ready_timeout). The
# operands pull their images cold through the registry cache, and the
# validator holds the plugin back until the toolkit is in place.
sub gpu_ready_timeout  { 300 }
sub gpu_ready_interval { 10 }

# Waits up to gpu_ready_timeout until every node of @names shows
# nvidia.com/gpu above 0 in status.allocatable. Progress goes to STDOUT.
# A node that does not get there fails the step, as on AMD (k285, AMDGPU
# wait_ready): it dies with each such node's why, in the AMD device plugin's
# words (AMDGPU not_ready). OCP's ClusterPolicy sets neither time-slicing nor
# MIG mixed, so its device plugin publishes nvidia.com/gpu (live check on an
# RTX 3090 node, 2026-11-03); nvidia.com/gpu.shared and nvidia.com/mig-* come
# only from a ClusterPolicy OCP does not write. A read that fails is polled
# again; when the last one failed too, its cause is the why (k269).
sub wait_gpu_allocatable {
    my ($self, $api, @names) = @_;
    my $k8s = OCP::Kubernetes->new(api => $api);

    print "      Waiting for nvidia.com/gpu on " . join(', ', @names) . "...\n";
    my $interval = gpu_ready_interval();
    my $tries    = int(gpu_ready_timeout() / $interval);
    my @waiting  = @names;
    my %why;
    for my $try (0 .. $tries) {
        @waiting = grep { defined($why{$_} = gpu_not_allocatable($k8s, $api, $_)) } @waiting;
        last unless @waiting;
        $self->wait_seconds($interval) if $try < $tries;
    }

    my %short = map { $_ => 1 } @waiting;
    my @ready = grep { !$short{$_} } @names;
    print "      nvidia.com/gpu allocatable on " . join(', ', @ready) . "\n" if @ready;
    die "NVIDIA GPU not ready after " . gpu_ready_timeout() . "s: "
        . join('; ', map { $why{$_} } @waiting) . "\n" if @waiting;
    return 1;
}

# Why node $name cannot hand out an NVIDIA GPU yet, or undef when it can.
# The count is OCP::Kubernetes node_gpu_count (allocatable). Capacity only
# explains a 0: when it stands above allocatable, the plugin has gone or
# devices are unhealthy.
sub gpu_not_allocatable {
    my ($k8s, $api, $name) = @_;
    my ($node, $why) = OCP::Cmd::Apply::K8s::read_or_why("Node '$name'",
        sub { $api->get('Node', name => $name) });
    return $why if $why;
    return "Node '$name' not found" unless $node;
    return undef if $k8s->node_gpu_count($node) =~ /\A([0-9]+)/ && $1 > 0;
    my $capacity = $k8s->node_gpu_capacity($node) // '0';
    return "node '$name' shows no nvidia.com/gpu in status.allocatable"
        . ($capacity =~ /\A([0-9]+)/ && $1 > 0
            ? " (capacity $capacity: stale after a device plugin unregisters, or unhealthy devices)"
            : '');
}

# Where the live ClusterPolicy differs from the one in $manifest (the
# generated operator manifest), as paths like spec.toolkit.env. Only what OCP
# sets is compared: the apiserver fills in the CRD's defaults, and the
# operator never writes spec, so a key OCP does not name is not drift. A list
# (toolkit.env) must match as a whole. Asked only while the operator runs,
# which has nothing to run its operands by without a ClusterPolicy: one the
# cluster does not have (a 404) differs as a whole, at 'spec' (k277). Dies
# when it cannot be read (k269).
sub cluster_policy_differences {
    my ($self, $config, $api, $manifest) = @_;
    $manifest //= generate_gpu_operator_manifest($self, $config);
    require YAML::XS;
    my ($want) = do {
        local $YAML::XS::Boolean = 'JSON::PP';
        grep { ref $_ eq 'HASH' && ($_->{kind} // '') eq 'ClusterPolicy' }
            YAML::XS::Load($manifest);
    };
    return () unless $want;
    my $live = $self->_crd_get($api, '/apis/nvidia.com/v1/clusterpolicies/gpu-cluster-policy')
        or return ('spec');
    my @paths;
    _differ($want->{spec}, $live->{spec}, 'spec', \@paths);
    return @paths;
}

# A path of cluster_policy_differences as it is said. 'spec' as a whole is a
# ClusterPolicy the cluster does not have, or one without a spec.
sub cluster_policy_difference {
    my ($path) = @_;
    return $path eq 'spec'
        ? 'ClusterPolicy is not on the cluster (or has no spec)'
        : "ClusterPolicy differs from the spec at $path";
}

sub _differ {
    my ($want, $have, $path, $out) = @_;
    if (ref $want eq 'HASH') {
        return push @$out, $path unless ref $have eq 'HASH';
        _differ($want->{$_}, $have->{$_}, "$path.$_", $out) for sort keys %$want;
        return;
    }
    if (ref $want eq 'ARRAY') {
        return push @$out, $path unless ref $have eq 'ARRAY' && @$want == @$have;
        my @sub;
        _differ($want->[$_], $have->[$_], "$path\[$_]", \@sub) for 0 .. $#$want;
        push @$out, $path if @sub;
        return;
    }
    return push @$out, $path unless defined $have || !defined $want;
    # Booleans arrive as JSON booleans from the API and as YAML ones from the
    # manifest; numbers and strings compare as text.
    my $norm = sub { my $v = shift; ref $v ? ($v ? 'true' : 'false') : "$v" };
    push @$out, $path if defined $want && $norm->($want) ne $norm->($have);
    return;
}

# The [WARN] for a gpu.toolkit that differs from the running ClusterPolicy's
# toolkit.enabled, or undef when they agree or there is nothing to compare.
# @gpu_nodes, the NVIDIA nodes (Node objects), are named in it with the
# re-join for their kind: a worker has one, a control plane none (k359,
# OCP::Cmd::Apply::CR::install_time_warning). Without them both are said.
sub toolkit_switch_warning {
    my ($cluster_policy, $toolkit, @gpu_nodes) = @_;
    my $was = $cluster_policy && ref $cluster_policy->{spec}{toolkit} eq 'HASH'
        ? $cluster_policy->{spec}{toolkit}{enabled} : undef;
    return undef unless defined $was;
    return undef if !!$was == !!$toolkit;
    return OCP::Cmd::Apply::CR::install_time_warning(
        setting => 'gpu.toolkit', was => $was, now => $toolkit, what => 'GPU nodes',
        (@gpu_nodes ? (nodes => [ map { _node_kind($_) } @gpu_nodes ]) : ()),
    );
}

# [ name, is_control_plane ] of a Node, by the label RKE2 and k3s give a
# server. An IO::K8s object or its struct.
sub _node_kind {
    my ($node) = @_;
    my $meta = Scalar::Util::blessed($node) ? $node->metadata : $node->{metadata} // {};
    my ($name, $labels) = Scalar::Util::blessed($meta)
        ? ($meta->name, $meta->can('labels') ? $meta->labels : undef)
        : ($meta->{name}, $meta->{labels});
    return [ $name, exists +($labels // {})->{'node-role.kubernetes.io/control-plane'} ? 1 : 0 ];
}

# k228 point 2: the GPU check runs before the worker step on both apply paths
# (it needs NFD, which needs the cluster), so in an apply that joins a GPU
# worker through an ssh pool it found no NVIDIA label and skipped -- the
# operator only came with the second apply. When that check skipped and this
# run brought workers up, the check runs once more, after NFD has looked at
# the new nodes. "Has looked" is any NFD label on the node: NFD labels every
# node it inspects (system-os_release, cpu-*), so a worker without a GPU does
# not hold the run for the whole budget, only a node NFD never reaches does.
#
# k287: a first check that ran covered the NVIDIA nodes it detected, and the
# operator's DaemonSets come to a new one by themselves -- but nothing waited
# for that node's nvidia.com/gpu in allocatable until the next apply. So after
# the same wait for NFD the check runs once more when a joined worker carries
# an NFD NVIDIA label: up to date, setup_gpu_operator waits for it (k273).
#
# Returns undef when no second check is needed (gpu.enabled false, the first
# check failed, nobody joined, or the first check ran and no joined worker
# shows an NVIDIA GPU), else the step's verdict like setup_gpu_operator, and
# dies like it on a real failure. After a skipped check, a node NFD has not
# labelled in time is said and checked anyway: setup_gpu_operator decides on
# what it sees.
# 600: on a freshly joined node NFD's worker pod waits for the CNI first --
# brain needed 4-5 minutes before its sandbox got a network (lab note 25), and
# the old 300 s ran out with the GPU node missing from the check.
sub gpu_label_timeout  { 600 }
sub gpu_label_interval { 10 }

sub setup_gpu_operator_after_join {
    my ($self, $config, $first_outcome, @ocpnode_names) = @_;

    return undef unless $config->gpu_enabled;
    return undef unless defined $first_outcome;    # failed: said already, not retried here
    return undef unless @ocpnode_names;

    my $api = $self->_k8s_api;
    # An OCPNode that is not there (a 404) leaves its name; one that cannot be
    # read otherwise dies with the cause, as the step does (k277).
    my @k8s_names = map {
        my $name = $_;
        my $cr = OCP::Cmd::Apply::K8s::read_or_absent("OCPNode ocp-system/$name",
            sub { $api->get('OCPNode', name => $name, namespace => 'ocp-system') });
        my $h  = $cr ? $api->k8s->object_to_struct($cr) : {};
        $h->{status}{kubernetesNodeName} // $name;
    } @ocpnode_names;

    print "  [..] Waiting for NFD on the new worker(s): " . join(', ', @k8s_names) . "\n";
    my $interval = gpu_label_interval();
    my $tries    = int(gpu_label_timeout() / $interval);
    my @waiting  = @k8s_names;
    # A Node that is not there (a 404) has no labels yet. A read that fails
    # otherwise is polled again; $unread{name} is the last one's cause (k277).
    my (%labels, %unread);
    for my $try (0 .. $tries) {
        @waiting = grep {
            my $n = $_;
            my $node = eval { OCP::Cmd::Apply::K8s::read_or_absent("Node '$n'",
                sub { $api->get('Node', name => $n) }) };
            $unread{$n} = $@ || undef;
            $labels{$n} = $node ? ($api->k8s->object_to_struct($node)->{metadata}{labels} // {}) : {};
            !grep { index($_, 'feature.node.kubernetes.io/') == 0 } keys %{ $labels{$n} };
        } @waiting;
        last unless @waiting;
        $self->wait_seconds($interval) if $try < $tries;
    }
    # STDERR (k278): a label that did not come is something that went wrong.
    if (@waiting) {
        print STDERR "  [WARN] NFD has not labelled " . join(', ', @waiting) . " after "
            . gpu_label_timeout() . "s; checking with what is there\n";
        print STDERR "         the last read failed: $unread{$_}" for grep { $unread{$_} } @waiting;
    }

    if ($first_outcome ne 'skipped') {
        # A node that could not be read is no node without a GPU: the check
        # runs for it, and decides on what it sees (k277).
        my @nvidia = grep {
            my $l = $labels{$_};
            $unread{$_} || grep { ($l->{$_} // '') eq 'true' } @NVIDIA_LABELS
        } @k8s_names;
        unless (@nvidia) {
            print "      No NVIDIA GPU on the new worker(s)\n";
            return undef;
        }
    }

    print "  [..] Checking GPU Operator again, after the worker join...\n";
    return setup_gpu_operator($self, $config);
}

sub generate_gpu_operator_manifest {
    my ($self, $config) = @_;

    my $gpu_version = OCP::Versions->get_component_version('gpu_operator');
    my $operator_image = "nvcr.io/nvidia/gpu-operator:$gpu_version";
    my $distribution = $config->distribution || 'rke2';

    # Where the operator finds containerd. Both values are paths on the *node*:
    # the operator mounts the directory of each into the toolkit DaemonSet, as
    # /runtime/sock-dir and /runtime/config-dir. A directory that merely exists
    # is therefore not good enough — what has to be in it is the socket.
    #
    # The socket does NOT differ between the distributions. RKE2 runs k3s' agent
    # code and inherits its containerd invocation along with it; measured on an
    # RKE2 node (v1.36.3+rke2r1, aarch64), the process is:
    #
    #   containerd -c /var/lib/rancher/rke2/agent/etc/containerd/config.toml
    #              -a /run/k3s/containerd/containerd.sock
    #              --state /run/k3s/containerd
    #              --root  /var/lib/rancher/rke2/agent/containerd
    #
    # The value here used to be .../rke2/agent/containerd/containerd.sock for
    # RKE2, which is --root with a socket name pinned on: the directory exists,
    # so the hostPath mounted without complaint and the DaemonSet only fell over
    # much later, when it tried to SIGHUP containerd through a socket that had
    # never been there ("unable to dial: connect: no such file or directory",
    # CrashLoopBackOff). Same reason the RKE2 GPU docs name /run/k3s/... too.
    #
    # /run, not /var/run: /run is the path containerd binds and the one in the
    # command line above. /var/run is a compatibility symlink onto it, so it
    # resolves to the same socket — but only as long as the symlink exists, and
    # it buys nothing.
    my $containerd_socket = '/run/k3s/containerd/containerd.sock';

    # The config path DOES differ, because each distribution keeps its agent
    # state under its own name. Only that name varies, so vary only the name:
    # two full paths side by side is what let the socket drift in the first
    # place. Unknown values fall back to RKE2 rather than interpolating into
    # the path — kubernetes.dist is not validated anywhere.
    my $rancher_dir = $distribution eq 'k3s' ? 'k3s' : 'rke2';
    my $containerd_config = "/var/lib/rancher/$rancher_dir/agent/etc/containerd/config.toml";

    # Deliberately NOT set: CONTAINERD_SET_AS_DEFAULT and
    # CONTAINERD_RUNTIME_CLASS, the other half of the archived 22.9 recipe
    # (k30). The two above are the whole input the operator wants.
    #
    # CONTAINERD_RUNTIME_CLASS was only ever a restatement of the default:
    # transformForRuntime() overwrites whatever the ClusterPolicy puts there
    # with operator.runtimeClass, which is "nvidia" unless someone says
    # otherwise. Removing it changes the rendered DaemonSet by nothing.
    #
    # CONTAINERD_SET_AS_DEFAULT is the one that matters, and it was never dead
    # code — it is a back door that happens to stand behind a shut door. k23
    # decided OCP does not make the nvidia runtime the node default, not even
    # sideways: management pods get it through RuntimeClass, everything else
    # keeps runc. Sending 1 here IS the sideways route. The toolkit still reads
    # the variable at the pinned v1.19.1 — cmd/nvidia-ctk-installer/container/
    # runtime/runtime.go lists NVIDIA_RUNTIME_SET_AS_DEFAULT, then
    # CONTAINERD_SET_AS_DEFAULT, then DOCKER_SET_AS_DEFAULT as sources for
    # --set-as-default, and the first one that is set wins. It loses today only
    # because cdi.enabled defaults to true, which makes the operator hand the
    # toolkit NVIDIA_RUNTIME_SET_AS_DEFAULT=false ahead of it; measured on
    # cortex, where crictl reported defaultRuntimeName runc while we were
    # sending 1. Meet an operator that stops setting that variable and the 1
    # quietly becomes the default runtime for every container on the node — a
    # decision reversed by a leftover.
    #
    # What this does NOT buy: with CDI off nothing here keeps runc the default,
    # because the toolkit's own default for --set-as-default is true. CDI being
    # on is what holds that line, and OCP leans on the CRD default for it rather
    # than saying so in the spec. Removing the variable only stops OCP asking
    # for the opposite of what it decided.

    # Who installs the driver, and does the toolkit need installing at all?
    #
    # driver: the two halves must never both be on — a driver container on top
    # of a host driver is two drivers for one card. 'host' is the default and
    # what Rex does; 'operator' flips both sides at once (OCP::Rex stops the
    # Rex-side install with the same config value).
    #
    # toolkit: on by default, because a plain host has no NVIDIA runtime. A
    # vendor image does: on a DGX, /usr/bin/nvidia-container-runtime and
    # nvidia-ctk are there before OCP is, and NVIDIA's guidance for those hosts
    # is toolkit.enabled=false next to driver.enabled=false, so the toolkit
    # DaemonSet does not rewrite a containerd configuration that already works.
    my $driver_by_operator = $config->gpu_driver eq 'operator';
    my $toolkit_enabled    = $config->gpu_toolkit;

    my @resources = (
        # Namespace
        {
            apiVersion => 'v1',
            kind       => 'Namespace',
            metadata   => { name => 'gpu-operator' },
        },

        # ServiceAccount
        {
            apiVersion => 'v1',
            kind       => 'ServiceAccount',
            metadata   => {
                name      => 'gpu-operator',
                namespace => 'gpu-operator',
            },
        },

        # ClusterRole
        {
            apiVersion => 'rbac.authorization.k8s.io/v1',
            kind       => 'ClusterRole',
            metadata   => { name => 'gpu-operator' },
            rules      => [
                {
                    apiGroups => [''],
                    resources => ['nodes', 'nodes/status', 'pods', 'pods/eviction', 'configmaps', 'events',
                                  'secrets', 'serviceaccounts', 'services', 'namespaces',
                                  'endpoints', 'persistentvolumeclaims'],
                    verbs     => ['*'],
                },
                {
                    apiGroups => ['apps'],
                    resources => ['deployments', 'daemonsets', 'replicasets', 'statefulsets'],
                    verbs     => ['*'],
                },
                {
                    apiGroups => ['rbac.authorization.k8s.io'],
                    resources => ['clusterroles', 'clusterrolebindings', 'roles', 'rolebindings'],
                    verbs     => ['*'],
                },
                {
                    apiGroups => ['nvidia.com'],
                    resources => [
                        'clusterpolicies', 'clusterpolicies/status', 'clusterpolicies/finalizers',
                        'nvidiadrivers', 'nvidiadrivers/status', 'nvidiadrivers/finalizers',
                    ],
                    verbs     => ['*'],
                },
                {
                    # GPU Operator probes config.openshift.io to detect OpenShift.
                    # On non-OpenShift clusters the API group doesn't exist, so this
                    # returns 404 ("not OpenShift") — but only if RBAC allows the
                    # request.  Without this rule the SA gets 403 Forbidden, which
                    # the operator treats as a fatal error.
                    apiGroups => ['config.openshift.io'],
                    resources => ['clusterversions'],
                    verbs     => ['get', 'list', 'watch'],
                },
                {
                    apiGroups => ['scheduling.k8s.io'],
                    resources => ['priorityclasses'],
                    verbs     => ['get', 'list', 'watch', 'create', 'update'],
                },
                {
                    apiGroups => ['coordination.k8s.io'],
                    resources => ['leases'],
                    verbs     => ['*'],
                },
                {
                    apiGroups => ['node.k8s.io'],
                    resources => ['runtimeclasses'],
                    verbs     => ['*'],
                },
                {
                    apiGroups => ['apiextensions.k8s.io'],
                    resources => ['customresourcedefinitions'],
                    verbs     => ['get', 'list', 'watch'],
                },
            ],
        },

        # ClusterRoleBinding
        {
            apiVersion => 'rbac.authorization.k8s.io/v1',
            kind       => 'ClusterRoleBinding',
            metadata   => { name => 'gpu-operator' },
            roleRef    => {
                apiGroup => 'rbac.authorization.k8s.io',
                kind     => 'ClusterRole',
                name     => 'gpu-operator',
            },
            subjects => [{
                kind      => 'ServiceAccount',
                name      => 'gpu-operator',
                namespace => 'gpu-operator',
            }],
        },

        # GPU Operator Deployment
        {
            apiVersion => 'apps/v1',
            kind       => 'Deployment',
            metadata   => {
                name      => 'gpu-operator',
                namespace => 'gpu-operator',
                labels    => { app => 'gpu-operator' },
            },
            spec => {
                replicas => 1,
                selector => { matchLabels => { app => 'gpu-operator' } },
                template => {
                    metadata => { labels => { app => 'gpu-operator' } },
                    spec     => {
                        serviceAccountName => 'gpu-operator',
                        tolerations        => [{
                            key      => 'node-role.kubernetes.io/control-plane',
                            operator => 'Exists',
                            effect   => 'NoSchedule',
                        }],
                        # Operator needs host's /etc/os-release to detect OS for
                        # templating DaemonSets like dcgm-exporter.
                        volumes => [{
                            name     => 'host-os-release',
                            hostPath => { path => '/etc/os-release' },
                        }],
                        containers => [{
                            name            => 'gpu-operator',
                            image           => $operator_image,
                            command         => ['gpu-operator'],
                            env             => [
                                { name => 'WATCH_NAMESPACE', value => '' },
                                { name => 'OPERATOR_NAMESPACE', value => 'gpu-operator' },
                                { name => 'USE_OSHIFT_DRIVER_TOOLKIT', value => 'false' },
                                { name => 'CLUSTER_PLATFORM', value => 'container' },
                                { name => 'POD_NAME', valueFrom => { fieldRef => { fieldPath => 'metadata.name' } } },
                            ],
                            volumeMounts => [{
                                name      => 'host-os-release',
                                mountPath => '/host-etc/os-release',
                                readOnly  => JSON::MaybeXS::true,
                            }],
                            securityContext => {
                                allowPrivilegeEscalation => JSON::MaybeXS::false,
                                capabilities             => { drop => ['ALL'] },
                            },
                            resources => {
                                requests => { cpu => '100m',  memory => '128Mi' },
                                limits   => { cpu => '500m',  memory => '256Mi' },
                            },
                            ports => [{ containerPort => 8080, name => 'metrics' }],
                        }],
                    },
                },
            },
        },

        # ClusterPolicy CR (GPU Operator configuration)
        # driver.enabled follows gpu.driver — see above
        # no nfd section — OCP deploys NFD itself, and the operator never does
        # gfd.enabled: false — NFD handles GPU feature discovery
        # cdi.enabled: true — keep runc the default runtime (k76, decision k23)
        {
            apiVersion => 'nvidia.com/v1',
            kind       => 'ClusterPolicy',
            metadata   => { name => 'gpu-cluster-policy' },
            spec       => {
                operator => {
                    defaultRuntime => 'containerd',
                },
                # Required by NVIDIA's CRD (spec.required: daemonsets, dcgm,
                # dcgmExporter, devicePlugin, driver, gfd, nodeStatusExporter,
                # operator, toolkit — the rest are set below). Empty on
                # purpose: the operator reads an empty and an absent daemonsets
                # as the same zero value, which is what it ran with while
                # share/ carried a stub CRD that required nothing, and the one
                # default the CRD fills in (updateStrategy: RollingUpdate) is
                # the operator's own.
                daemonsets => {},
                # CDI is the operator gate that writes
                # NVIDIA_RUNTIME_SET_AS_DEFAULT=false into the toolkit env, which
                # is what outvotes CONTAINERD_SET_AS_DEFAULT=1 (deleted in k30)
                # and keeps runc as defaultRuntimeName. The CRD's
                # kubebuilder default makes the field true when OCP leaves it
                # out, so today this works by accident; set it explicitly so
                # the k23 decision does not ride on an upstream default OCP has
                # not pinned (k76).
                cdi => {
                    enabled => JSON::MaybeXS::true,
                },
                driver => $driver_by_operator
                    ? {
                        enabled         => JSON::MaybeXS::true,
                        repository      => 'nvcr.io/nvidia',
                        image           => 'driver',
                        version         => OCP::Versions->get_component_version('nvidia_driver'),
                        imagePullPolicy => 'IfNotPresent',
                    }
                    : { enabled => JSON::MaybeXS::false },
                toolkit => {
                    enabled         => $toolkit_enabled ? JSON::MaybeXS::true : JSON::MaybeXS::false,
                    repository      => 'nvcr.io/nvidia/k8s',
                    image           => 'container-toolkit',
                    version         => OCP::Versions->get_component_version('nvidia_toolkit'),
                    imagePullPolicy => 'IfNotPresent',
                    env => [
                        { name => 'CONTAINERD_SOCKET', value => $containerd_socket },
                        { name => 'CONTAINERD_CONFIG', value => $containerd_config },
                        # The low-level runtime the NVIDIA runtime wraps, in
                        # order: runc first, crun only where runc is missing.
                        # RKE2 adds a crun runtime entry wherever it finds
                        # /usr/bin/crun (podman brings one), and the toolkit
                        # then put crun first -- crun 1.14.1 rejects the OCI
                        # spec ("unknown version specified") and every GPU
                        # sandbox on that node failed (k228, crag 2026-10-16,
                        # live with toolkit v1.19.1). Rex::GPU warns about an
                        # old crun; this keeps the node working regardless.
                        { name => 'NVIDIA_CONTAINER_RUNTIME_RUNTIMES', value => 'runc,crun' },
                    ],
                },
                devicePlugin => {
                    enabled         => JSON::MaybeXS::true,
                    repository      => 'nvcr.io/nvidia',
                    image           => 'k8s-device-plugin',
                    version         => OCP::Versions->get_component_version('nvidia_device_plugin'),
                    imagePullPolicy => 'IfNotPresent',
                },
                dcgmExporter => {
                    enabled         => JSON::MaybeXS::true,
                    repository      => 'nvcr.io/nvidia/k8s',
                    image           => 'dcgm-exporter',
                    version         => OCP::Versions->get_component_version('dcgm_exporter'),
                    imagePullPolicy => 'IfNotPresent',
                },
                dcgm => {
                    enabled         => JSON::MaybeXS::true,
                    repository      => 'nvcr.io/nvidia/cloud-native',
                    image           => 'dcgm',
                    version         => OCP::Versions->get_component_version('nvidia_dcgm'),
                    imagePullPolicy => 'IfNotPresent',
                },
                gfd => {
                    enabled => JSON::MaybeXS::false,  # NFD handles feature discovery
                },
                # No nfd section: ClusterPolicySpec has no such field, and
                # NVIDIA's CRD rejects it ("field not declared in schema").
                # NFD is a subchart of the Helm chart, not something the
                # operator deploys, so nfd.enabled was only ever dropped on the
                # floor — OCP deploys NFD itself (setup_nfd).
                migManager => {
                    enabled => JSON::MaybeXS::false,
                },
                # The standalone gpu-operator-validator image stops at v25.3.4:
                # from v25.10 on the operator image carries the validator
                # itself (/usr/bin/nvidia-validator), which is why upstream's
                # values.yaml points validator at nvcr.io/nvidia/gpu-operator
                # with the chart's own appVersion. Anything else 404s and every
                # GPU DaemonSet stays in Init:ImagePullBackOff — its init
                # container is the validator.
                #
                # No enabled switch: the validator always runs, and
                # ValidatorSpec has no such field for the CRD to accept.
                validator => {
                    repository      => 'nvcr.io/nvidia',
                    image           => 'gpu-operator',
                    version         => $gpu_version,
                    imagePullPolicy => 'IfNotPresent',
                },
                nodeStatusExporter => {
                    enabled => JSON::MaybeXS::false,
                },
            },
        },
    );

    {
        local $YAML::XS::Boolean = 'JSON::PP';
        return $self->ocp->dump(@resources);
    }
}

1;

__END__

=head1 SEE ALSO

L<OCP::Cmd::Apply>, L<OCP::Versions>.

=cut
