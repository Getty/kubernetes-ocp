#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Path::Tiny qw(path);
use JSON::MaybeXS ();
use YAML::XS ();

use OCP;
use OCP::Config;
use OCP::Drift;
use OCP::Versions;
use IO::K8s;
use Kubernetes::REST::APIError;

#
# Fake Kubernetes API: hands back plain hashrefs, like the real client does
# once objects are converted.
#

package FakeApi {
    # OCP's own CRDs are the ones share/robocop/crds ships, which every apply
    # installs: t/291 is where they differ (k291). Read with a typed get of
    # CustomResourceDefinition, as OCP::Drift::cluster_crd reads every CRD
    # (k471). These fixtures have no GPU Operator CRDs, and a cluster without
    # them answers 404 -- the only failure OCP::Drift reads as absent (k268).
    my %OCP_CRDS = map { $_->{metadata}{name} => $_ }
        map { YAML::XS::LoadFile("$_") }
        Path::Tiny::path(__FILE__)->parent->parent->child(qw(share robocop crds))->children(qr/\.yaml$/);

    sub new { my ($class, %args) = @_; bless { objects => {}, lists => {}, %args }, $class }

    sub k8s { IO::K8s->new }

    sub get {
        my ($self, $kind, %args) = @_;
        my $key = join '/', $kind, $args{namespace} // '', $args{name} // '';
        die $self->{get_die}{$key} if $self->{get_die}{$key};
        my $obj = $self->{objects}{$key};
        $obj //= IO::K8s->new->struct_to_object($kind, $OCP_CRDS{ $args{name} })
            if $kind eq 'CustomResourceDefinition' && $OCP_CRDS{ $args{name} // '' };
        # What Kubernetes::REST dies with for an object that is not there:
        # only a 404 reads as absent (k256).
        die "Kubernetes API error (get $kind): 404 $kind $args{name} not found\n" unless $obj;
        return $obj;
    }

    sub list {
        my ($self, $kind) = @_;
        die $self->{list_die}{$kind} if $self->{list_die}{$kind};
        return $self->{lists}{$kind} // { items => [] };
    }
}

sub deployment {
    my ($image) = @_;
    return { spec => { template => { spec => { containers => [ { image => $image } ] } } } };
}

# The Gateway API bundle stamps its version and channel on every CRD it
# ships; OCP::Drift reads them off the gateways CRD (k164). Built through
# IO::K8s because the real client hands back a typed object, not a hashref.
my $GATEWAY_CRD_KEY = 'CustomResourceDefinition//gateways.gateway.networking.k8s.io';

sub gateway_crd {
    my (%annotations) = @_;
    return IO::K8s->new->struct_to_object('CustomResourceDefinition', {
        apiVersion => 'apiextensions.k8s.io/v1',
        kind       => 'CustomResourceDefinition',
        metadata   => {
            name        => 'gateways.gateway.networking.k8s.io',
            annotations => \%annotations,
        },
        spec => {
            group    => 'gateway.networking.k8s.io',
            scope    => 'Namespaced',
            names    => { kind => 'Gateway', plural => 'gateways' },
            versions => [],
        },
    });
}

sub gateway_bundle {
    my ($version, $channel) = @_;
    return gateway_crd(
        'gateway.networking.k8s.io/bundle-version' => $version,
        'gateway.networking.k8s.io/channel'        => $channel // 'standard',
    );
}

# Every probed component, at the version the manifest pins. A fixture that
# leaves one out is a cluster missing that component, not a matching one — so
# this is what "no drift" has to be measured against.
sub matching_cluster {
    return (
        'Deployment/kube-system/cilium-operator' => deployment('quay.io/cilium/operator-generic:v1.20.0'),
        'Deployment/cert-manager/cert-manager'   => deployment('quay.io/jetstack/cert-manager-controller:v1.21.2'),
        'Deployment/node-feature-discovery/nfd-master'
            => deployment('registry.k8s.io/nfd/node-feature-discovery:v0.18.3'),
        # NFD's second workload, at the same pin (k369).
        'DaemonSet/node-feature-discovery/nfd-worker'
            => deployment('registry.k8s.io/nfd/node-feature-discovery:v0.18.3'),
        $GATEWAY_CRD_KEY => gateway_bundle(OCP::Versions->get_component_version('gateway_api')),
    );
}

sub write_config {
    my (%args) = @_;
    my $dir = tempdir(CLEANUP => 1);
    path($dir)->child('ocp.yaml')->spew_utf8($args{spec});
    if ($args{status}) {
        path($dir)->child('.ocp')->mkpath;
        path($dir)->child('.ocp', 'status.yaml')->spew_utf8($args{status});
    }
    return OCP::Config->new(file => path($dir)->child('ocp.yaml')->stringify);
}

my $BASE_SPEC = <<'YAML';
name: testcluster
kubernetes:
  version: v1.31.3+rke2r1
control_planes:
  provider: hetzner
  server_type: cx32
YAML

#
# Test: image_version
#

{
    is(OCP::Drift::image_version('quay.io/cilium/operator-generic:v1.19.2'), 'v1.19.2',
        'plain tag');
    is(OCP::Drift::image_version('quay.io/jetstack/cert-manager-controller:v1.14.0'), 'v1.14.0',
        'tag with dots');
    is(OCP::Drift::image_version('registry:5000/team/app:v2'), 'v2',
        'registry port is not the tag');
    is(OCP::Drift::image_version('quay.io/cilium/operator:v1.19.2@sha256:'. ('a' x 64)), 'v1.19.2',
        'digest stripped');
    is(OCP::Drift::image_version('nginx'), '', 'untagged image has no version');
    is(OCP::Drift::image_version(undef), '', 'undef is handled');
}

#
# Test: no drift when everything matches
#

{
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(
        objects => { matching_cluster() },
        lists => {
            Node => { items => [
                { metadata => { name => 'police1' },
                  status => { nodeInfo => { kubeletVersion => 'v1.31.3+rke2r1' } } },
            ] },
        },
    );

    my $drift = OCP::Drift->new(config => $config, api => $api)->detect;
    is_deeply($drift, [], 'matching cluster reports no drift');
}

#
# Test: version drift carries the remediation step
#

{
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(
        objects => {
            matching_cluster(),
            'Deployment/kube-system/cilium-operator' => deployment('quay.io/cilium/operator-generic:v1.17.0'),
        },
        lists => {
            Node => { items => [
                { metadata => { name => 'police1' },
                  status => { nodeInfo => { kubeletVersion => 'v1.31.3+rke2r1' } } },
            ] },
        },
    );

    my $drift = OCP::Drift->new(config => $config, api => $api)->detect;
    is(scalar @$drift, 1, 'one drift entry');
    is($drift->[0]{kind}, 'version', 'classified as version drift');
    is($drift->[0]{component}, 'cilium', 'names the component');
    is($drift->[0]{actual}, 'v1.17.0', 'running version, tag as written in the image');
    is($drift->[0]{expected}, '1.20.0', 'target version, as written in the manifest');
    is($drift->[0]{remedy}{task}, 'upgrade_cilium', 'remedy is the Rex upgrade task');
    is($drift->[0]{remedy}{params}{version}, '1.20.0', 'remedy carries the target version');
    # k160: upgrade_cilium re-applies the Gateway API CRDs and refreshes the
    # CLI, so the remedy has to carry those pins too -- and the distribution,
    # or a k3s cluster gets RKE2's kubectl and kubeconfig paths.
    is($drift->[0]{remedy}{params}{cli_version},
        OCP::Versions->get_component_version('cilium_cli'), 'remedy carries the CLI pin');
    is($drift->[0]{remedy}{params}{gateway_api_version},
        OCP::Versions->get_component_version('gateway_api'), 'remedy carries the Gateway API pin');
    is($drift->[0]{remedy}{params}{distribution}, 'rke2', 'remedy carries the distribution');
    like($drift->[0]{message}, qr/Cilium runs v1\.17\.0, expected 1\.20\.0/, 'readable message');
}

#
# Test: a leading v never counts as a difference
#

{
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(
        objects => {
            # manifest says v1.20.0, version manifest says 1.20.0
            'Deployment/kube-system/cilium-operator' => deployment('quay.io/cilium/operator-generic:v1.20.0'),
            'Deployment/cert-manager/cert-manager'   => deployment('quay.io/jetstack/cert-manager-controller:1.21.2'),
        },
    );

    my @drift = OCP::Drift->new(config => $config, api => $api)->component_drift;
    is_deeply([grep { $_->{kind} eq 'version' } @drift], [], 'v-prefix differences ignored');
}

#
# Test: missing component
#

{
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(
        objects => {
            'Deployment/cert-manager/cert-manager' => deployment('quay.io/jetstack/cert-manager-controller:v1.14.0'),
        },
    );

    my ($drift) = grep { $_->{component} eq 'cilium' }
                  OCP::Drift->new(config => $config, api => $api)->component_drift;
    is($drift->{kind}, 'missing', 'absent deployment reported as missing');
    # k206: the exception is Cilium (and the Gateway API CRDs): a cluster
    # without a pod network is fixed by the task, which installs when there is
    # no release to upgrade. Components a full deploy owns have no remedy.
    is($drift->{remedy}{task}, 'upgrade_cilium', 'a missing Cilium carries the task that installs it');
    is($drift->{remedy}{params}{pod_cidr}, $config->pod_cidr, 'with network.pod_cidr, for the fresh pool');
    my ($nfd) = grep { $_->{component} eq 'nfd' }
                OCP::Drift->new(config => $config, api => $api)->component_drift;
    is($nfd->{remedy}, undef, 'other missing components have no upgrade remedy') if $nfd;
}

#
# Test: nocert skips the cert-manager probe
#

{
    my $config = write_config(spec => $BASE_SPEC . "nocert: true\n");
    my $api = FakeApi->new(objects => {});

    my @drift = OCP::Drift->new(config => $config, api => $api)->component_drift;
    is_deeply([grep { $_->{component} eq 'cert_manager' } @drift], [],
        'cert-manager not checked when disabled');
}

#
# Test: a skip_if that names a method OCP::Config does not have is a
# programmer error and dies loudly. Before k106 the missing method made
# the can() probe fall through and the probe ran as if no skip_if was set --
# a cluster with `nocert: true` would then be reported as cert-manager-
# drifting after someone renamed or removed OCP::Config::no_cert.
#

{
    # Splicing a single bogus probe keeps the rest of the table from running
    # and going through the real skip_if code path, which is what we want to
    # exercise -- not the broader component_drift behaviour.
    local @OCP::Drift::COMPONENT_PROBES = (
        { component => 'never', label => 'Never', kind => 'Deployment',
          name => 'never', namespace => 'never',
          skip_if => 'definitely_not_a_real_method', },
    );

    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => {});

    eval { OCP::Drift->new(config => $config, api => $api)->component_drift };
    like($@, qr/definitely_not_a_real_method/,
        'croak names the offending skip_if target');
    like($@, qr/skip_if target not found on OCP::Config/,
        'croak says what is wrong');
}

#
# Test: the GPU stack
#
# @COMPONENT_PROBES had two entries, cilium and cert_manager, while the whole
# GPU stack sat in OCP::Versions unchecked — a version bump there never showed
# up in `ocp status`. Reconciliation did redeploy on the manifest hash, so the
# cluster converged; nothing said that it had to.
#
# Only what can be measured is probed. NFD and the GPU operator run from
# Deployments OCP writes itself, so their image carries the pinned version.
# The rest of the stack (toolkit, device plugin, DCGM, its exporter, the
# driver) goes into the ClusterPolicy and comes back out as DaemonSets the
# operator names and shapes — read off a guessed name, the "running version"
# would be a version this module cannot stand behind, so it is left out.
#

{
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => {
        matching_cluster(),
        'Deployment/node-feature-discovery/nfd-master'
            => deployment('registry.k8s.io/nfd/node-feature-discovery:v0.17.0'),
    });

    my ($drift) = grep { $_->{component} eq 'nfd' }
                  OCP::Drift->new(config => $config, api => $api)->component_drift;

    ok($drift, 'an NFD behind the pin is drift');
    is($drift->{kind}, 'version', 'classified as version drift');
    is($drift->{actual}, 'v0.17.0', 'the tag the cluster runs');
    is($drift->{expected}, 'v0.18.3', 'the tag the manifest pins');
    is($drift->{remedy}, undef, 'no Rex task upgrades NFD');
    ok($drift->{self_healing}, 'ocp apply re-applies the manifest, and says so');
}

{
    # NFD is on every cluster, so its absence is a finding like any other.
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => {
        'Deployment/kube-system/cilium-operator' => deployment('quay.io/cilium/operator-generic:v1.20.0'),
        'Deployment/cert-manager/cert-manager'   => deployment('quay.io/jetstack/cert-manager-controller:v1.21.2'),
    });

    my ($drift) = grep { $_->{component} eq 'nfd' }
                  OCP::Drift->new(config => $config, api => $api)->component_drift;

    is($drift->{kind}, 'missing', 'an NFD that is not there is reported');
    is($drift->{remedy}, undef, 'and still has no upgrade task');
}

{
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => {
        matching_cluster(),
        'Deployment/gpu-operator/gpu-operator' => deployment('nvcr.io/nvidia/gpu-operator:v26.0.0'),
    });

    my ($drift) = grep { $_->{component} eq 'gpu_operator' }
                  OCP::Drift->new(config => $config, api => $api)->component_drift;

    ok($drift, 'a GPU operator behind the pin is drift');
    is($drift->{actual}, 'v26.0.0', 'the running version');
    is($drift->{expected}, 'v26.3.3', 'the pinned one');
    is($drift->{remedy}, undef, 'reported, not healed by a Rex task');
    like($drift->{message}, qr/GPU Operator runs v26\.0\.0/, 'readable message');
}

{
    # Most clusters have no NVIDIA card, and a permanent "GPU Operator is not
    # deployed" on `ocp status` would be noise nothing should ever act on.
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => { matching_cluster() });

    is_deeply([grep { $_->{component} eq 'gpu_operator' }
               OCP::Drift->new(config => $config, api => $api)->component_drift],
        [], 'a cluster without the GPU operator is not drifted for lacking it');
}

{
    # What is deliberately absent, so a later reader does not take it for an
    # oversight: these are pinned in OCP::Versions but not probed.
    my %probed = map { $_->{component} => 1 } @OCP::Drift::COMPONENT_PROBES;

    ok(!$probed{$_}, "$_ is left unprobed — its version lives in the ClusterPolicy")
        for qw(nvidia_toolkit nvidia_device_plugin dcgm_exporter nvidia_dcgm nvidia_driver);
}

{
    # A probe whose component has no pin is skipped without a word
    # (component_drift: `next unless defined $expected`), so a probe named out
    # of sync with OCP::Versions would probe nothing, forever, in silence.
    for my $probe (@OCP::Drift::COMPONENT_PROBES) {
        ok(defined OCP::Versions->get_component_version($probe->{component}),
            "$probe->{label}: component '$probe->{component}' is pinned in OCP::Versions");
    }
}

#
# Test: the AMD GPU stack (k250)
#
# The AMD DaemonSets carry the pin in their image -- the GPU operator's
# reasoning, and its shape: report only, self-healing, and absent is not
# drift, because they exist only where an AMD card is and gpu.amd decides
# which of them run. Rex::Rancher::K8s deploys them, so the probes look under
# the names that library uses (%OCP::Drift::AMD_GPU_DAEMONSETS).
#

{
    # Pinned here so a rename is a decision, not an accident: the device
    # plugin and labeller names are Rex::Rancher::K8s's (rex-rancher k95);
    # dra and metrics are upstream's Helm defaults (rex-rancher k102/k103,
    # not released yet).
    is_deeply(\%OCP::Drift::AMD_GPU_DAEMONSETS, {
        device_plugin => { namespace => 'kube-system', name => 'amdgpu-device-plugin-daemonset' },
        labeller      => { namespace => 'kube-system', name => 'amdgpu-labeller-daemonset' },
        dra           => { namespace => 'kube-system', name => 'k8s-gpu-dra-driver-kubeletplugin' },
        metrics       => { namespace => 'kube-system', name => 'amdgpu-metrics-exporter' },
    }, 'the AMD DaemonSets are where Rex::Rancher::K8s puts them, in one table');
}

sub daemonset { deployment(@_) }    # the same spec.template.spec.containers path

my @AMD = (
    # [ role in %AMD_GPU_DAEMONSETS, component, image repository, tag prefix ]
    [ 'device_plugin', 'amd_device_plugin',    'rocm/k8s-device-plugin',       ''          ],
    [ 'labeller',      'amd_device_plugin',    'rocm/k8s-device-plugin',       'labeller-' ],
    [ 'dra',           'amd_dra_driver',       'rocm/k8s-gpu-dra-driver',      ''          ],
    [ 'metrics',       'amd_metrics_exporter', 'rocm/device-metrics-exporter', ''          ],
);

# The FakeApi key of a role's DaemonSet.
sub amd_key {
    my ($role) = @_;
    my $ds = $OCP::Drift::AMD_GPU_DAEMONSETS{$role};
    return "DaemonSet/$ds->{namespace}/$ds->{name}";
}

sub amd_drift {
    my (%objects) = @_;
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => { matching_cluster(), %objects });
    return grep { $_->{component} =~ /^amd_/ }
        OCP::Drift->new(config => $config, api => $api)->component_drift;
}

sub amd_at_pin {
    return map {
        my ($role, $comp, $repo, $prefix) = @$_;
        (amd_key($role) => daemonset("$repo:$prefix"
            . (OCP::Versions->get_component_version($comp) // 'unpinned')));
    } @AMD;
}

{
    is_deeply([ amd_drift() ], [], 'a cluster without the AMD stack is not drifted for lacking it');
    is_deeply([ amd_drift(amd_at_pin()) ], [], 'all four DaemonSets at the pin: no drift');
}

for my $amd (@AMD) {
    my ($role, $comp, $repo, $prefix) = @$amd;
    my $pin = OCP::Versions->get_component_version($comp) // 'unpinned';
    my $ds  = $OCP::Drift::AMD_GPU_DAEMONSETS{$role}{name};

    my @drift = amd_drift(amd_at_pin(), amd_key($role) => daemonset("$repo:${prefix}0.0.1"));
    is(scalar @drift, 1, "$ds behind the pin is one drift entry");
    my ($d) = @drift;
    is($d->{kind}, 'version', "$ds: version drift");
    is($d->{component}, $comp, "$ds: names the component $comp");
    is($d->{actual}, "${prefix}0.0.1", "$ds: the tag the cluster runs");
    is($d->{expected}, $pin, "$ds: the pin as OCP::Versions writes it");
    is($d->{remedy}, undef, "$ds: no Rex task upgrades it");
    ok($d->{self_healing}, "$ds: ocp apply re-applies the DaemonSet, and says so");
    like($d->{message}, qr/ runs \Q${prefix}0.0.1\E, expected \Q$prefix$pin\E\z/,
        "$ds: the message compares like with like");
}

{
    # The labeller is a second image of the device plugin's release. Its tag
    # is labeller-<pin>; the plugin's own image under that DaemonSet's name is
    # the wrong image, even though the bare tag equals the pin.
    my $pin = OCP::Versions->get_component_version('amd_device_plugin') // 'unpinned';
    my @drift = amd_drift(amd_at_pin(),
        amd_key('labeller') => daemonset("rocm/k8s-device-plugin:$pin"));
    is(scalar @drift, 1, 'the device plugin image in the labeller DaemonSet is drift');
    is($drift[0]{label}, 'AMD GPU node labeller', 'reported against the labeller');
    like($drift[0]{message}, qr/expected labeller-\Q$pin\E\z/, 'and says which tag was expected');
}

#
# Test: the Gateway API CRD bundle (k164)
#
# Every other probe reads a version off a workload image, and the Gateway API
# CRDs have none: a bump of only the gateway_api pin (Cilium unchanged) went
# unnoticed, and existing clusters kept the bundle they were installed with.
# The bundle stamps gateway.networking.k8s.io/bundle-version and .../channel
# on each CRD it ships (verified against the v1.6.1 standard-install.yaml);
# the gateways CRD stands for the bundle.
#

sub gateway_drift {
    my (%objects) = @_;
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => { matching_cluster(), %objects });
    return grep { $_->{component} eq 'gateway_api' }
        OCP::Drift->new(config => $config, api => $api)->component_drift;
}

{
    my @drift = gateway_drift($GATEWAY_CRD_KEY => gateway_bundle('v1.5.0'));
    is(scalar @drift, 1, 'a bundle behind the pin is drift');
    my ($d) = @drift;
    is($d->{kind}, 'version', 'classified as version drift');
    is($d->{actual}, 'v1.5.0', 'the bundle-version the CRD carries');
    is($d->{expected}, OCP::Versions->get_component_version('gateway_api'), 'the pin');
    is($d->{remedy}{task}, 'update_gateway_api', 'remedy is the Gateway API Rex task');
    is($d->{remedy}{params}{version}, OCP::Versions->get_component_version('gateway_api'),
        'remedy carries the pinned bundle version');
    is($d->{remedy}{params}{distribution}, 'rke2',
        'and the distribution, for the node kubectl and kubeconfig');
    ok(!$d->{self_healing}, 'nothing else in ocp apply re-applies the bundle');
    like($d->{message}, qr/^Gateway API CRD bundle runs v1\.5\.0, expected v1\.6\.1$/,
        'readable message');
}

{
    my @drift = gateway_drift($GATEWAY_CRD_KEY => gateway_bundle('v1.6.1', 'experimental'));
    is(scalar @drift, 1, 'the right version from the wrong channel is drift');
    is($drift[0]{message},
        'Gateway API CRD bundle runs v1.6.1; gateway.networking.k8s.io/channel is experimental, expected standard',
        'the message names the channel it found and the one it expects');
    is($drift[0]{remedy}{task}, 'update_gateway_api',
        'the remedy re-applies standard, which safe-upgrades allows over experimental');
}

{
    is_deeply([ gateway_drift($GATEWAY_CRD_KEY => gateway_bundle('1.6.1')) ], [],
        'a missing leading v is not a difference');
}

{
    # A CRD someone installed without the bundle's stamps: nothing to compare
    # against, and guessing would be the kind of claim the image probes refuse
    # to make for an untagged image.
    is_deeply([ gateway_drift($GATEWAY_CRD_KEY => gateway_crd()) ], [],
        'a CRD without the bundle annotation is not called drifted');
}

{
    my $config = write_config(spec => $BASE_SPEC);
    my %cluster = matching_cluster();
    delete $cluster{$GATEWAY_CRD_KEY};
    my $api = FakeApi->new(objects => \%cluster);

    my ($d) = grep { $_->{component} eq 'gateway_api' }
              OCP::Drift->new(config => $config, api => $api)->component_drift;
    ok($d, 'a cluster without the Gateway API CRDs is drifted: Cilium always wants them');
    is($d->{kind}, 'missing', 'classified as missing');
    is($d->{remedy}{task}, 'update_gateway_api',
        'and, unlike a missing Deployment, carries the remedy -- the task installs from nothing');
}

{
    # The CRD is cluster-scoped: asking for it with a namespace builds a path
    # the apiserver answers with 404, which would read as "missing".
    my @asked;
    no warnings 'redefine';
    local *FakeApi::get = sub {
        my ($self, $kind, %args) = @_;
        push @asked, { kind => $kind, %args } if $kind eq 'CustomResourceDefinition';
        my $obj = $self->{objects}{ join '/', $kind, $args{namespace} // '', $args{name} // '' };
        die "Kubernetes API error (get $kind): 404 not found\n" unless $obj;
        return $obj;
    };
    gateway_drift();
    is_deeply(\@asked, [ { kind => 'CustomResourceDefinition',
                           name => 'gateways.gateway.networking.k8s.io' } ],
        'the CRD is fetched by name alone, no namespace');
}

#
# Test: distribution drift, one entry per node, never auto-remedied
#

{
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(
        lists => {
            Node => { items => [
                { metadata => { name => 'police1' },
                  status => { nodeInfo => { kubeletVersion => 'v1.31.3+rke2r1' } } },
                { metadata => { name => 'worker-1' },
                  status => { nodeInfo => { kubeletVersion => 'v1.30.0+rke2r1' } } },
            ] },
        },
    );

    my @drift = OCP::Drift->new(config => $config, api => $api)->distribution_drift;
    is(scalar @drift, 1, 'only the outdated node drifts');
    is($drift[0]{label}, 'rke2 on worker-1', 'names the node');
    is($drift[0]{remedy}, undef, 'distribution upgrades stay manual');
}

#
# Test: a list('Node') that throws must be surfaced, not swallowed (k119).
#
# Before the fix: `my $list = eval { ... } or return` collapsed every API
# failure -- revoked token, RBAC denial, TLS, apiserver 5xx -- into a silent
# undef. `ocp status` then printed a green drift summary with no entry, no
# warning, no log, while the actual reason nothing was compared was that the
# API never answered. The fix returns an error-kind drift entry and carps
# the underlying exception, same as OCP::Cmd::Status handles its
# list_nodes failure.
#

{
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(
        list_die => { Node => "token \xE2\x9D\x8C expired, please re-auth\n" },
    );

    my @warn;
    local $SIG{__WARN__} = sub { push @warn, $_[0] };

    my @drift = OCP::Drift->new(config => $config, api => $api)->distribution_drift;
    is(scalar @drift, 1, 'an API error returns one entry, not undef');
    is($drift[0]{kind}, 'error', 'the entry is its own kind, not missing');
    is($drift[0]{remedy}, undef, 'API errors carry no automatic remedy');
    like($drift[0]{message}, qr/could not list Nodes/,
        'the message says what was being asked');
    like($drift[0]{message}, qr/expired/,
        'the message carries the underlying error text');
    like($drift[0]{message}, qr/rke2/,
        'the message names the distribution that could not be checked');
    ok(@warn, 'a warning went to stderr (carp), so a stray ocp status does not stay silent');
    like($warn[0], qr/list\('Node'\) failed/,
        'warning names the API call that failed');
    like($warn[0], qr/expired/,
        'warning carries the underlying error text');
}

{
    # The error must travel through detect() into the drift list a real
    # `ocp status` reads. Otherwise the silent path is just moved one level
    # up.
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(
        list_die => { Node => "apiserver unreachable\n" },
    );

    my @warn;
    local $SIG{__WARN__} = sub { push @warn, $_[0] };

    my $drift = OCP::Drift->new(config => $config, api => $api)->detect;
    my ($entry) = grep { $_->{kind} eq 'error' } @$drift;
    ok($entry, 'detect() surfaces a distribution API error as a drift entry');
    is($entry->{component}, 'rke2', 'the entry attributes the error to the distribution');
}

#
# Test: a probe's read that fails with anything but a 404 is "drift unknown",
# never "not there" (k256, the class of k119).
#
# component_drift took every failed GET for an absent object. For an optional
# probe -- the GPU operator, the AMD GPU DaemonSets -- absence is no drift, so
# an RBAC denial or an apiserver 5xx came out as a clean cluster. For a
# required one it came out as 'missing', and Cilium's missing entry carries
# the remedy that installs it from nothing.
#

# What Kubernetes::REST dies with for an HTTP error status.
sub api_error {
    my ($code, $reason, $context) = @_;
    return Kubernetes::REST::APIError->new(
        code    => $code,
        context => $context,
        body    => qq({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"$reason","code":$code}),
    );
}

my $NODES = { Node => { items => [
    { metadata => { name => 'police1' },
      status => { nodeInfo => { kubeletVersion => 'v1.31.3+rke2r1' } } },
] } };

# [ label, FakeApi key, kind, "<namespace>/<name>" as the message names it ]
my @OPTIONAL = (
    [ 'GPU Operator', 'Deployment/gpu-operator/gpu-operator', 'Deployment', 'gpu-operator/gpu-operator' ],
    [ 'AMD GPU device plugin', amd_key('device_plugin'), 'DaemonSet',
      'kube-system/' . $OCP::Drift::AMD_GPU_DAEMONSETS{device_plugin}{name} ],
);

for my $optional (@OPTIONAL) {
    my ($label, $key, $kind, $where) = @$optional;
    my $config = write_config(spec => $BASE_SPEC);

    {
        my @warn;
        local $SIG{__WARN__} = sub { push @warn, $_[0] };
        my $api = FakeApi->new(objects => { matching_cluster() }, lists => $NODES,
            get_die => { $key => api_error(404, 'NotFound', "get $kind") });
        is_deeply(OCP::Drift->new(config => $config, api => $api)->detect, [],
            "$label answering 404: not deployed, which is no drift for an optional probe");
        is_deeply(\@warn, [], "$label answering 404: nothing on stderr");
    }

    for my $case ([ 403, 'Forbidden' ], [ 500, 'InternalError' ]) {
        my ($code, $reason) = @$case;
        my @warn;
        local $SIG{__WARN__} = sub { push @warn, $_[0] };
        my $api = FakeApi->new(objects => { matching_cluster() }, lists => $NODES,
            get_die => { $key => api_error($code, $reason, "get $kind") });

        my $drift = OCP::Drift->new(config => $config, api => $api)->detect;
        is(scalar @$drift, 1, "$label answering $code: one entry, not a clean cluster");
        my ($d) = @$drift;
        is($d->{kind}, 'error', "$label answering $code: an error entry, drift unknown");
        is($d->{label}, $label, "$label answering $code: named after the probe");
        is($d->{actual}, undef, "$label answering $code: no running version claimed");
        is($d->{remedy}, undef, "$label answering $code: nothing to run");
        ok(!$d->{self_healing}, "$label answering $code: not one a plain apply closes");
        like($d->{message}, qr/^\Q$label\E: could not read \Q$kind $where\E, drift unknown: /,
            "$label answering $code: the message names the object and says drift is unknown");
        # api_error_line says the reason in words (k437).
        (my $words = $reason) =~ s/(?<=[a-z])(?=[A-Z])/ /g;
        like($d->{message}, qr/\b$code\b.*\Q$words\E/,
            "$label answering $code: and carries the API error");
        is(scalar @warn, 1, "$label answering $code: one diagnosis on stderr");
        like($warn[0], qr/component_drift: get \Q$kind $where\E failed: .*\b$code\b/,
            "$label answering $code: the diagnosis names the read and the status");
    }
}

{
    # Not every failure is an HTTP status: a discovery or transport failure
    # dies with a plain string. That is not a 404 either.
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, $_[0] };
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => { matching_cluster() }, lists => $NODES,
        get_die => { amd_key('metrics') => "Could not load resource map from cluster: connection refused\n" });
    my ($d) = OCP::Drift->new(config => $config, api => $api)->component_drift;
    is($d->{kind}, 'error', 'a plain-string failure of an optional probe is drift unknown too');
    like($d->{message}, qr/connection refused/, 'carrying the reason');
    is(scalar @warn, 1, 'said on stderr');
}

{
    # A required probe: a cluster OCP could not read is not a cluster without
    # Cilium. The missing entry would carry upgrade_cilium, which installs.
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, $_[0] };
    my $config = write_config(spec => $BASE_SPEC);
    my $api = FakeApi->new(objects => { matching_cluster() }, lists => $NODES,
        get_die => { 'Deployment/kube-system/cilium-operator' => api_error(403, 'Forbidden', 'get Deployment') });
    my @drift = grep { $_->{component} eq 'cilium' }
                OCP::Drift->new(config => $config, api => $api)->component_drift;
    is(scalar @drift, 1, 'a Cilium read denied with 403 is one entry');
    is($drift[0]{kind}, 'error', 'drift unknown, not missing');
    is($drift[0]{remedy}, undef, 'and no install remedy rides on it');
    is(scalar @warn, 1, 'said on stderr');
}

#
# Test: spec drift against what the cluster reports (k480: from the OCPNodes,
# no longer from .ocp/status.yaml)
#

sub cp_ocpnode {
    my ($name, %status) = @_;
    return { metadata => { name => $name }, spec => { role => 'control-plane' }, status => \%status };
}

my $PINNED_SPEC = <<'YAML';
name: testcluster
control_planes:
  provider: hetzner
  public_ip: 1.2.3.4
YAML

{
    my $api = FakeApi->new(lists => {
        OCPNode => { items => [ cp_ocpnode('police1', publicIP => '9.9.9.9', nodeIP => '10.0.0.2') ] },
        Node    => { items => [ { metadata => { name => 'police1' },
                                  status => { addresses => [ { type => 'InternalIP', address => '10.0.0.2' } ] } } ] },
    });
    my @drift = OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift;
    is(scalar @drift, 1, 'pinned IP the cluster does not know is drift');
    is($drift[0]{kind}, 'spec', 'classified as spec drift');
    is($drift[0]{expected}, '1.2.3.4', 'expected from ocp.yaml');
    is($drift[0]{actual}, '9.9.9.9', 'actual from the OCPNode status.publicIP');
    is($drift[0]{label}, 'police1', 'named by the OCPNode');
    is($drift[0]{remedy}, undef, 'report-only');
    like($drift[0]{message}, qr/\Apolice1: ocp\.yaml pins public_ip 1\.2\.3\.4, the cluster reports 9\.9\.9\.9\z/, 'message');
}

{
    my $api = FakeApi->new(lists => { OCPNode => { items => [ cp_ocpnode('police1', publicIP => '1.2.3.4') ] } });
    is_deeply([OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift], [],
        'matching publicIP is not drift');
}

{
    # Behind NAT or on a private network: status.publicIP is the InternalIP,
    # and the pinned public address is among the Node's addresses.
    my $api = FakeApi->new(lists => {
        OCPNode => { items => [ cp_ocpnode('police1', publicIP => '10.0.0.2') ] },
        Node    => { items => [ { metadata => { name => 'police1' }, status => { addresses => [
            { type => 'InternalIP', address => '10.0.0.2' }, { type => 'ExternalIP', address => '1.2.3.4' } ] } } ] },
    });
    is_deeply([OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift], [],
        'an address the Node reports is not drift');

    $api = FakeApi->new(lists => { OCPNode => { items => [ cp_ocpnode('police1', publicIP => '10.0.0.2', nodeIP => '1.2.3.4') ] } });
    is_deeply([OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift], [],
        'the OCPNode status.nodeIP is not drift');
}

{
    my $api = FakeApi->new(lists => { OCPNode => { items => [] } });
    is_deeply([OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift], [],
        'no OCPNode means nothing to compare');

    $api = FakeApi->new(lists => { OCPNode => { items => [ cp_ocpnode('police1') ] } });
    is_deeply([OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift], [],
        'an OCPNode with no address yet means nothing to compare');

    $api = FakeApi->new(list_die => { OCPNode => "Kubernetes API error (list OCPNode): 404 NotFound\n" });
    is_deeply([OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift], [],
        'no OCPNode CRD (404) means nothing to compare');

    is_deeply([OCP::Drift->new(config => write_config(spec => $PINNED_SPEC))->spec_drift], [],
        'no API means no spec drift');
}

{
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    my $api = FakeApi->new(list_die => { OCPNode => api_error(403, 'Forbidden', 'list OCPNode') });
    my @drift = OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift;
    is(scalar @drift, 1, 'a failed OCPNode list is one entry');
    is($drift[0]{kind}, 'error', 'drift unknown, never "no drift" (k268)');
    is($drift[0]{component}, 'spec', 'component spec');
    ok(scalar @warn, 'said on stderr');

    @warn = ();
    $api = FakeApi->new(lists => { OCPNode => { items => [ cp_ocpnode('police1', publicIP => '9.9.9.9') ] } },
                        list_die => { Node => api_error(403, 'Forbidden', 'list Node') });
    @drift = OCP::Drift->new(config => write_config(spec => $PINNED_SPEC), api => $api)->spec_drift;
    is(scalar @drift, 1, 'a failed Node list is one entry');
    is($drift[0]{kind}, 'error', 'drift unknown, not a moved address');
}

{
    # The second control plane is police2, matched by the name apply gives it.
    my $config = write_config(spec => <<'YAML');
name: testcluster
control_planes:
  - provider: hetzner
    public_ip: 1.2.3.4
  - provider: hetzner
    public_ip: 5.6.7.8
YAML
    my $api = FakeApi->new(lists => { OCPNode => { items => [
        cp_ocpnode('police1', publicIP => '1.2.3.4'), cp_ocpnode('police2', publicIP => '7.7.7.7') ] } });
    my @drift = OCP::Drift->new(config => $config, api => $api)->spec_drift;
    is(scalar @drift, 1, 'one of two control planes moved');
    is($drift[0]{label}, 'police2', 'police2');
    is($drift[0]{expected}, '5.6.7.8', 'its own pin');
}

#
# Test: detect without an API only looks at the spec
#

{
    my $config = write_config(spec => $BASE_SPEC);
    is_deeply(OCP::Drift->new(config => $config)->detect, [],
        'without an API no component drift is claimed');
}

#
# Test: format_lines
#

{
    my @lines = OCP::Drift->format_lines([ { message => 'something moved' } ]);
    is($lines[0], '  [drift] something moved', 'formats one line per entry');
}

done_testing;
