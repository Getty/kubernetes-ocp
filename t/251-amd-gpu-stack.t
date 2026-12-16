#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp ();
use JSON::MaybeXS ();
use Kubernetes::REST::APIError;
use Path::Tiny qw(path);
use YAML::XS ();

use lib 'lib';

use OCP::Cmd::Apply;
use OCP::Cmd::Apply::AMDGPU;
use OCP::Cmd::Apply::DeployedHash;
use OCP::Cmd::Node::Add;
use OCP::Cmd::Status;
use OCP::Config;
use OCP::Drift;
use OCP::Versions;

use lib 't/lib';
use OCPTest::FakeClusterObject;

# Loaded before any glob below is set, so its own subs cannot replace them.
require Rex::Rancher::K8s;

#
# k251: `ocp apply` puts the AMD GPU stack on nodes the host step marked
# (ocp.internal/amd-gpu.present=true, k249): ROCm's device plugin or DRA
# driver by the node's allocation, AMD's node labeller, and with
# gpu.amd.metrics the device-metrics-exporter -- through Rex::Rancher::K8s,
# which is mocked here (the image's Rex::Rancher has none of the functions).
# The fake library acts on a fake cluster the way the real one acts on a real
# cluster that schedules by the affinity it was given, so readiness,
# idempotency and removal are judged on what the cluster then says.
#

my $MARKER = 'ocp.internal/amd-gpu.present';
my $ALLOC  = 'ocp.internal/amd-gpu.allocation';

my %DS = (
    device_plugin => 'amdgpu-device-plugin-daemonset',
    labeller      => 'amdgpu-labeller-daemonset',
    dra           => 'k8s-gpu-dra-driver-kubeletplugin',
    metrics       => 'amdgpu-metrics-exporter',
);
my %FN_DS = (
    deploy_amd_device_plugin    => 'device_plugin',
    deploy_amd_node_labeller    => 'labeller',
    deploy_amd_dra_driver       => 'dra',
    deploy_amd_metrics_exporter => 'metrics',
    remove_amd_device_plugin    => 'device_plugin',
    remove_amd_node_labeller    => 'labeller',
    remove_amd_dra_driver       => 'dra',
    remove_amd_metrics_exporter => 'metrics',
);
my @LIB_FNS = sort keys %FN_DS;
# The first container's image as Rex::Rancher::K8s writes it, before the
# version (rex-rancher k95, k101-k103): what the k250 probes read.
my %IMAGE = (
    device_plugin => 'rocm/k8s-device-plugin:',
    labeller      => 'rocm/k8s-device-plugin:labeller-',
    dra           => 'docker.io/rocm/k8s-gpu-dra-driver:',
    metrics       => 'docker.io/rocm/device-metrics-exporter:',
);

sub capture (&) {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die;
    open my $efh, '>', \$err or die;
    my $rv;
    {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        $rv = $code->();
    }
    return ($rv, $out, $err);
}

# The scheduler's reading of the affinity, written here independently of
# OCP::Cmd::Apply::AMDGPU::selects so the two can be held against each other.
sub scheduler_selects {
    my ($affinity, $labels) = @_;
    my $terms = $affinity->{nodeAffinity}{requiredDuringSchedulingIgnoredDuringExecution}{nodeSelectorTerms};
    for my $t (@$terms) {
        my $all = 1;
        for my $e (@{ $t->{matchExpressions} }) {
            my $v = $labels->{ $e->{key} };
            my $member = defined $v && scalar grep { $_ eq $v } @{ $e->{values} };
            $all = 0 if $e->{operator} eq 'In'    && !$member;
            $all = 0 if $e->{operator} eq 'NotIn' &&  $member;
        }
        return 1 if $all;
    }
    return 0;
}

{
    package FakeList;
    sub new   { bless { items => $_[1] }, $_[0] }
    sub items { $_[0]{items} }
}
{
    package FakeResponse;
    sub new     { my ($c, %a) = @_; bless { %a }, $c }
    sub status  { $_[0]{status} }
    sub content { $_[0]{content} }
}
{
    # A cluster: Nodes (labels, allocatable), DaemonSets and ResourceSlices.
    package AmdApi;
    sub new {
        my ($c, %a) = @_;
        return bless { nodes => {}, ds => {}, slices => [], selectors => [], calls => [], %a }, $c;
    }
    sub k8s              { $_[0] }
    sub object_to_struct { $_[1] }
    sub node {
        my ($self, $name, %labels) = @_;
        $self->{nodes}{$name} = { metadata => { name => $name, labels => { %labels } },
                                  status   => { allocatable => {}, capacity => {} } };
        return $self;
    }
    # Every Node, whatever the selector: the step must check the value itself.
    sub list {
        my ($self, $kind, %a) = @_;
        die $self->{list_dies} if $self->{list_dies};
        push @{ $self->{selectors} }, $a{labelSelector};
        return FakeList->new([ map { $self->{nodes}{$_} } sort keys %{ $self->{nodes} } ]);
    }
    sub get {
        my ($self, $kind, @rest) = @_;
        my $name = @rest % 2 ? shift @rest : undef;
        my %a = @rest;
        $name //= $a{name};
        # A read that fails the way the test says: { "Kind/name" => error }.
        if (my $fail = $self->{get_fails}{"$kind/$name"}) { die $fail }
        if ($kind eq 'DaemonSet') { return $self->{ds}{$name} // die "404 DaemonSet/$name\n" }
        if ($kind eq 'Node')      { return $self->{nodes}{$name} // die "404 Node/$name\n" }
        if ($kind eq 'OCPNode') {
            return { status => { kubernetesNodeName => $self->{k8s_name}{$name} // $name } };
        }
        die "404 $kind/$name\n";
    }
    sub _request {
        my ($self, $method, $path) = @_;
        return FakeResponse->new(status => 404, content => '') unless $path =~ m{/resourceslices\z};
        return FakeResponse->new(status => $self->{slices_status}, content => 'slices refused')
            if $self->{slices_status};
        return FakeResponse->new(status => 200,
            content => JSON::MaybeXS::encode_json({ items => $self->{slices} }));
    }
}
{
    package FakeOcp;
    sub new       { bless {}, shift }
    sub verbose   { 0 }
    sub load_file { YAML::XS::LoadFile("$_[1]") }
    sub dump_file { YAML::XS::DumpFile("$_[1]", $_[2]) }
}

# The library's effect on AmdApi: a deploy puts the DaemonSet there, rolled
# out on the nodes its affinity selects, and the plugin's GPUs in their
# allocatable (the DRA driver's as ResourceSlices); a remove takes it away.
sub fake_lib {
    my ($api) = @_;
    my %impl;
    for my $fn (@LIB_FNS) {
        my $c = $FN_DS{$fn};
        $impl{$fn} = sub {
            my (%o) = @_;
            push @{ $api->{calls} }, [ $fn, { %o } ];
            die "kubeconfig required\n" unless $o{kubeconfig};
            if ($fn =~ /^remove_/) {
                delete $api->{ds}{ $DS{$c} };
                $api->{slices} = [] if $c eq 'dra';
                return;
            }
            die "The cluster does not serve DeviceClass in resource.k8s.io/v1:"
              . " the AMD GPU DRA driver needs Kubernetes 1.34 or later; nothing deployed\n"
                if $c eq 'dra' && $api->{no_dra_v1};
            my @on = grep { main::scheduler_selects($o{affinity}, $_->{metadata}{labels}) }
                     values %{ $api->{nodes} };
            my $gen = ($api->{ds}{ $DS{$c} }{metadata}{generation} // 0) + 1;
            my $ready = $api->{pods_unready}{$c} ? 0 : scalar @on;
            # The DaemonSet that cannot be read once it is there.
            $api->{get_fails}{"DaemonSet/$DS{$c}"} = $api->{fail_after_deploy}{$c}
                if $api->{fail_after_deploy}{$c};
            $api->{ds}{ $DS{$c} } = {
                metadata => { name => $DS{$c}, generation => $gen },
                spec     => { affinity => $o{affinity}, template => { spec => { containers => [
                                  { name => 'c', image => $IMAGE{$c} . $o{version} } ] } } },
                status   => { observedGeneration => $gen, desiredNumberScheduled => scalar @on,
                              numberReady => $ready, updatedNumberScheduled => scalar @on },
            };
            for my $n (@on) {
                if ($c eq 'device_plugin') {
                    $n->{status}{capacity}{'amd.com/gpu'} = '1';
                    my $res = ($o{resource_naming} // 'single') eq 'mixed' ? 'amd.com/cpx_nps4' : 'amd.com/gpu';
                    $n->{status}{allocatable}{$res} = '1' unless $api->{no_allocatable};
                }
                if ($c eq 'dra' && !$api->{no_slices}) {
                    push @{ $api->{slices} }, { spec => { driver => 'gpu.amd.com', nodeName => $n->{metadata}{name} } };
                }
            }
            return;
        };
    }
    return %impl;
}

sub project {
    my ($gpu_yaml) = @_;
    my $dir = path(File::Temp::tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew(<<"YAML" . ($gpu_yaml // ''));
name: amdlab
kubernetes:
  dist: k3s
control_planes:
  provider: ssh
  host: otho.ocp.invalid
YAML
    $dir->child('.ocp')->mkpath;
    return $dir;
}

sub config_for {
    my ($dir, $gpu_yaml) = @_;
    $dir->child('ocp.yaml')->spew(<<"YAML" . ($gpu_yaml // ''));
name: amdlab
kubernetes:
  dist: k3s
control_planes:
  provider: ssh
  host: otho.ocp.invalid
YAML
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

my $KC = File::Temp->new(SUFFIX => '.yaml');

sub new_apply {
    my ($api) = @_;
    my $apply = OCP::Cmd::Apply->new(command_chain => [ FakeOcp->new ]);
    $apply->{_k8s_api} = $api;
    $apply->{_kc_temp} = $KC;
    return $apply;
}

# One AMD GPU stack step against $api with the fake library; %o: gpu (the
# gpu: block of ocp.yaml), dir (the project, kept across runs), missing (lib
# functions this Rex::Rancher lacks), impl (functions replaced), apply, step
# (the step's options), on_wait (called with the seconds waited so far after
# each wait: the cluster moving on), run (called with the apply command and
# the config instead of the step).
my %OBJECT;    # project dir => its OCPTest::FakeClusterObject

sub run_step {
    my ($api, %o) = @_;
    my $dir    = $o{dir} // project();
    my $config = config_for($dir, $o{gpu});
    my $apply  = $o{apply} // new_apply($api);
    my %impl   = (fake_lib($api), %{ $o{impl} // {} });
    my $waited = 0;
    my ($r, $out, $err);
    # The project's cluster object (k480): one per project dir, kept across
    # runs as the dir is -- the hashes live in its status.hashes.
    my $object = $OBJECT{$dir} //= OCPTest::FakeClusterObject->new;
    {
        no strict 'refs';
        no warnings qw( redefine once );
        local *OCP::Cmd::Apply::_cluster_object = sub { $object };
        local (*Rex::Rancher::K8s::deploy_amd_device_plugin, *Rex::Rancher::K8s::deploy_amd_node_labeller,
               *Rex::Rancher::K8s::deploy_amd_dra_driver,    *Rex::Rancher::K8s::deploy_amd_metrics_exporter,
               *Rex::Rancher::K8s::remove_amd_device_plugin, *Rex::Rancher::K8s::remove_amd_node_labeller,
               *Rex::Rancher::K8s::remove_amd_dra_driver,    *Rex::Rancher::K8s::remove_amd_metrics_exporter);
        for my $fn (@LIB_FNS) {
            next if grep { $_ eq $fn } @{ $o{missing} // [] };
            *{"Rex::Rancher::K8s::$fn"} = $impl{$fn};
        }
        local *OCP::Cmd::Apply::wait_seconds = sub {
            $waited += $_[1];
            $o{on_wait}->($waited) if $o{on_wait};
        };
        ($r, $out, $err) = capture {
              $o{run}        ? $o{run}->($apply, $config)
            : $o{after_join} ? [ OCP::Cmd::Apply::AMDGPU::after_join($apply, $config, $o{after_join}) ]
            :                  OCP::Cmd::Apply::AMDGPU::step($apply, $config, %{ $o{step} // {} })
        };
    }
    my @calls = @{ $api->{calls} };
    $api->{calls} = [];
    return { r => $r, out => $out, err => $err, dir => $dir, apply => $apply, waited => $waited,
             calls => \@calls, fns => [ map { $_->[0] } @calls ],
             hashes => { %{ $object->{hashes} } } };
}

sub call_opts { my ($res, $fn) = @_; my ($c) = grep { $_->[0] eq $fn } @{ $res->{calls} }; $c && $c->[1] }

sub exprs {
    my ($c, $default) = @_;
    return OCP::Cmd::Apply::AMDGPU::affinity($c, $default)
        ->{nodeAffinity}{requiredDuringSchedulingIgnoredDuringExecution}{nodeSelectorTerms}[0]{matchExpressions};
}

my $M = { key => $MARKER, operator => 'In', values => ['true'] };

subtest 'affinity: the marker, then the allocation term of the default' => sub {
    is_deeply exprs('device_plugin', 'device-plugin'),
        [ $M, { key => $ALLOC, operator => 'NotIn', values => [qw(dra none)] } ],
        'default device-plugin: the plugin NotIn [dra, none]';
    is_deeply exprs('dra', 'device-plugin'),
        [ $M, { key => $ALLOC, operator => 'In', values => ['dra'] } ],
        'default device-plugin: DRA In [dra]';
    is_deeply exprs('dra', 'dra'),
        [ $M, { key => $ALLOC, operator => 'NotIn', values => [qw(device-plugin none)] } ],
        'default dra: DRA NotIn [device-plugin, none]';
    is_deeply exprs('device_plugin', 'dra'),
        [ $M, { key => $ALLOC, operator => 'In', values => ['device-plugin'] } ],
        'default dra: the plugin In [device-plugin]';
    is_deeply exprs('device_plugin', 'none'),
        [ $M, { key => $ALLOC, operator => 'In', values => ['device-plugin'] } ],
        'default none: the plugin only on an explicit device-plugin';
    is_deeply exprs('dra', 'none'),
        [ $M, { key => $ALLOC, operator => 'In', values => ['dra'] } ],
        'default none: DRA only on an explicit dra';
    for my $default (qw(device-plugin dra none)) {
        is_deeply exprs($_, $default), [ $M ], "$_ with default $default: the marker only"
            for qw(labeller metrics);
    }
};

subtest 'affinity matrix: every default against every override label' => sub {
    # default => { label value (undef: no label) => component, '' for neither }
    my %want = (
        'device-plugin' => { none_label => 'device_plugin', 'device-plugin' => 'device_plugin',
                             dra => 'dra', none => '', bogus => 'device_plugin' },
        'dra'           => { none_label => 'dra', 'device-plugin' => 'device_plugin',
                             dra => 'dra', none => '', bogus => 'dra' },
        'none'          => { none_label => '', 'device-plugin' => 'device_plugin',
                             dra => 'dra', none => '', bogus => '' },
    );
    for my $default (sort keys %want) {
        for my $value (sort keys %{ $want{$default} }) {
            my %labels = ($MARKER => 'true', ($value eq 'none_label' ? () : ($ALLOC => $value)));
            my @got = grep {
                my $aff = OCP::Cmd::Apply::AMDGPU::affinity($_, $default);
                my $mine = OCP::Cmd::Apply::AMDGPU::selects($aff, \%labels);
                is $mine, scheduler_selects($aff, \%labels),
                    "selects() reads $_ like the scheduler (default $default, label $value)";
                $mine;
            } qw(device_plugin dra);
            is join(',', @got), $want{$default}{$value},
                "default $default, label " . ($value eq 'none_label' ? '(none)' : $value)
                . ": " . ($want{$default}{$value} || 'neither');
        }
    }
    ok !OCP::Cmd::Apply::AMDGPU::selects(OCP::Cmd::Apply::AMDGPU::affinity('labeller', 'device-plugin'), {}),
        'no marker, no labeller';
};

subtest 'trigger: no marker node -- nothing deployed, said as skipped' => sub {
    my $api = AmdApi->new;
    $api->node('cpu1');
    $api->node('nfd-only', 'feature.node.kubernetes.io/pci-0300_1002.present' => 'true');
    $api->node('off', $MARKER => 'false');
    my $res = run_step($api);
    is_deeply $res->{fns}, [], 'no library call';
    is_deeply $api->{selectors}, ["$MARKER=true"], 'the cluster was asked for the marker';
    like $res->{out}, qr/No AMD GPU nodes \(no node carries \Q$MARKER\E=true\)/, 'the reason';
    like $res->{out}, qr/\[ok\] AMD GPU stack skipped/, 'the verdict';
    is_deeply $res->{r}{failed}, [], 'nothing failed';
    is $res->{r}{changed}, 0, 'nothing changed';
    is $res->{err}, '', 'nothing on STDERR';
};

subtest 'trigger: a marker node gets the plugin and the labeller, with the pins' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    $api->node('cpu1');
    my $res = run_step($api);
    is_deeply $res->{fns}, [qw(deploy_amd_device_plugin deploy_amd_node_labeller)],
        'the default allocation (device-plugin) and the labeller, nothing else';
    my $dp = call_opts($res, 'deploy_amd_device_plugin');
    is $dp->{kubeconfig}, $KC->filename, 'the kubeconfig file apply decrypted';
    is $dp->{version}, OCP::Versions->get_component_version('amd_device_plugin'), 'the plugin pin';
    is $dp->{resource_naming}, 'single', 'gpu.amd.resource_naming';
    is $dp->{wait}, 0, 'wait => 0: OCP waits by its own check';
    is $dp->{node_labeller}, 0, 'the labeller is its own component';
    is_deeply $dp->{affinity}, OCP::Cmd::Apply::AMDGPU::affinity('device_plugin', 'device-plugin'),
        'the affinity';
    is call_opts($res, 'deploy_amd_node_labeller')->{version},
        OCP::Versions->get_component_version('amd_device_plugin'), 'the labeller: the plugin release';
    like $res->{out}, qr/AMD GPU node\(s\): synapse \(device-plugin\)/, 'the node and its allocation';
    like $res->{out}, qr/\[ok\] AMD GPU device plugin deployed/, 'plugin reported';
    like $res->{out}, qr/\[ok\] AMD GPU node labeller deployed/, 'labeller reported';
    is $res->{r}{changed}, 2, 'two changes';
    ok $res->{hashes}{'amd-gpu-device-plugin'} && $res->{hashes}{'amd-gpu-node-labeller'},
        'both recorded in the cluster object';
    ok !exists $res->{hashes}{'amd-gpu-dra-driver'}, 'no DRA record';
    is $res->{err}, '', 'nothing on STDERR';
};

subtest 'gpu.enabled false: no node is asked for, nothing deployed' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    my $res = run_step($api, gpu => "gpu:\n  enabled: false\n");
    is_deeply $res->{fns}, [], 'no library call';
    is_deeply $api->{selectors}, [], 'no Node listed';
    like $res->{out}, qr/gpu\.enabled is false/, 'the reason';
};

subtest 're-apply with nothing changed does nothing; a vanished DaemonSet comes back' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    my $first = run_step($api);
    my $again = run_step($api, dir => $first->{dir});
    is_deeply $again->{fns}, [], 'no library call';
    like $again->{out}, qr/\[ok\] AMD GPU device plugin up to date/, 'plugin up to date';
    like $again->{out}, qr/\[ok\] AMD GPU node labeller up to date/, 'labeller up to date';
    is $again->{r}{changed}, 0, 'no change counted';
    is $again->{waited}, 0, 'no wait';

    delete $api->{ds}{ $DS{device_plugin} };
    my $back = run_step($api, dir => $first->{dir});
    is_deeply $back->{fns}, ['deploy_amd_device_plugin'], 'only the missing one is deployed';
    like $back->{out}, qr/\[ok\] AMD GPU device plugin redeployed \(was gone from the cluster\)/, 'restored';
};

subtest 'switches remove or redeploy exactly the affected component' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    my $base = run_step($api);
    my $dir  = $base->{dir};

    my $res = run_step($api, dir => $dir, gpu => "gpu:\n  amd:\n    labeller: false\n");
    is_deeply $res->{fns}, ['remove_amd_node_labeller'], 'labeller off: only the labeller is removed';
    like $res->{out}, qr/Removing AMD GPU node labeller \(gpu\.amd\.labeller is false\)/, 'with the reason';
    like $res->{out}, qr/\[ok\] AMD GPU node labeller removed/, 'reported';
    ok !exists $res->{hashes}{'amd-gpu-node-labeller'}, 'and its record dropped';
    ok !$api->{ds}{ $DS{labeller} }, 'gone from the cluster';
    is $res->{r}{changed}, 1, 'a removal is a change';

    $res = run_step($api, dir => $dir, gpu => "gpu:\n  amd:\n    labeller: false\n");
    is_deeply $res->{fns}, [], 'and stays removed without another call';

    $res = run_step($api, dir => $dir, gpu => "gpu:\n  amd:\n    labeller: false\n    resource_naming: mixed\n");
    is_deeply $res->{fns}, ['deploy_amd_device_plugin'], 'resource_naming: the plugin is redeployed';
    like $res->{out}, qr/\[ok\] AMD GPU device plugin updated/, 'as updated';
    is call_opts($res, 'deploy_amd_device_plugin')->{resource_naming}, 'mixed', 'with mixed';

    $res = run_step($api, dir => $dir, gpu => "gpu:\n  amd:\n    labeller: false\n    resource_naming: mixed\n    metrics: true\n");
    is_deeply $res->{fns}, ['deploy_amd_metrics_exporter'], 'metrics on: the exporter, nothing else';
    my $m = call_opts($res, 'deploy_amd_metrics_exporter');
    is $m->{version}, OCP::Versions->get_component_version('amd_metrics_exporter'), 'its pin';
    is_deeply $m->{affinity}, { nodeAffinity => { requiredDuringSchedulingIgnoredDuringExecution => {
        nodeSelectorTerms => [ { matchExpressions => [ $M ] } ] } } }, 'the marker only';
    ok !exists $m->{wait}, 'no wait option: the exporter has none';
    like $res->{out}, qr/\[ok\] AMD device metrics exporter deployed/, 'reported';

    $res = run_step($api, dir => $dir, gpu => "gpu:\n  amd:\n    labeller: false\n    resource_naming: mixed\n");
    is_deeply $res->{fns}, ['remove_amd_metrics_exporter'], 'metrics off again: removed';
    like $res->{out}, qr/gpu\.amd\.metrics is false/, 'with the reason';

    $res = run_step($api, dir => $dir, gpu => "gpu:\n  amd:\n    labeller: false\n    resource_naming: mixed\n    allocation: dra\n");
    is_deeply $res->{fns}, [qw(remove_amd_device_plugin deploy_amd_dra_driver)],
        'allocation dra: the plugin goes before the DRA driver comes';
    like $res->{out}, qr/no AMD GPU node has allocation device-plugin/, 'the plugin\'s reason';
    is_deeply call_opts($res, 'deploy_amd_dra_driver')->{affinity},
        OCP::Cmd::Apply::AMDGPU::affinity('dra', 'dra'), 'DRA with the dra default\'s NotIn';
    is call_opts($res, 'deploy_amd_dra_driver')->{version},
        OCP::Versions->get_component_version('amd_dra_driver'), 'the DRA pin';
    like $res->{out}, qr/\[ok\] AMD GPU DRA driver deployed/, 'reported';

    delete $api->{nodes}{synapse};
    $res = run_step($api, dir => $dir, gpu => "gpu:\n  amd:\n    allocation: dra\n");
    is_deeply $res->{fns}, ['remove_amd_dra_driver'], 'the last AMD node gone: the DRA driver goes';
    like $res->{out}, qr/no AMD GPU node left/, 'with the reason';
    is_deeply [ grep { /^amd-gpu-/ } keys %{ $res->{hashes} } ], [], 'no AMD record left';
};

subtest 'a node override next to the default: both, the narrow one first' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    $api->node('instinct', $MARKER => 'true', $ALLOC => 'dra');
    my $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n");
    is_deeply $res->{fns}, [qw(deploy_amd_dra_driver deploy_amd_device_plugin)],
        'the In [dra] driver before the NotIn plugin';
    like $res->{out}, qr/instinct \(dra\), synapse \(device-plugin\)/, 'each node with its allocation';
    is $api->{ds}{ $DS{dra} }{status}{desiredNumberScheduled}, 1, 'DRA on one node';
    is $api->{ds}{ $DS{device_plugin} }{status}{desiredNumberScheduled}, 1, 'the plugin on the other';
};

subtest 'a DaemonSet OCP did not record is removed when nothing selects it' => sub {
    my $api = AmdApi->new;
    $api->{ds}{ $DS{labeller} } = { metadata => { name => $DS{labeller} } };
    my $res = run_step($api);
    is_deeply $res->{fns}, ['remove_amd_node_labeller'], 'present in the cluster: removed';
};

subtest 'allocation none and the labeller off: nothing to do' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    my $res = run_step($api, gpu => "gpu:\n  amd:\n    allocation: none\n    labeller: false\n");
    is_deeply $res->{fns}, [], 'no call';
    like $res->{out}, qr/synapse \(none\)/, 'the node is named with allocation none';
    like $res->{out}, qr/No AMD GPU node selects a component/, 'the reason';
};

subtest 'an allocation label that is no allocation: warned, the default applies' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true', $ALLOC => 'plugin');
    my $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n");
    like $res->{err}, qr/\[WARN\] Node 'synapse': \Q$ALLOC\E=plugin is not device-plugin, dra, or none; the node gets gpu\.amd\.allocation \(device-plugin\)/,
        'said on STDERR';
    is_deeply $res->{fns}, ['deploy_amd_device_plugin'], 'and it gets the default\'s component';
};

subtest 'a Rex::Rancher without the functions: one WARN, no call, no failure' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    my $res = run_step($api, missing => ['deploy_amd_node_labeller']);
    is_deeply $res->{fns}, [], 'not even the functions it has: no half stack';
    my @warn = $res->{err} =~ /^.*\[WARN\].*$/mg;
    is scalar @warn, 1, 'one line';
    like $warn[0], qr/needs a newer Rex::Rancher: Rex::Rancher::K8s \S+ has no deploy_amd_node_labeller; nothing deployed or removed/,
        'that names the missing function';
    is_deeply $res->{r}{failed}, [], 'no failure';
    ok $res->{r}{warned}, 'but warned';
    like $res->{out}, qr/\[ok\] AMD GPU stack skipped/, 'the block closes';

    $res = run_step($api, missing => [ @LIB_FNS ]);
    like $res->{err}, qr/has no deploy_amd_device_plugin, deploy_amd_node_labeller;/,
        'none at all: every function this run needs is named';
};

subtest 'DRA on a cluster without resource.k8s.io/v1: a diagnosis on STDERR, a failure' => sub {
    my $api = AmdApi->new(no_dra_v1 => 1);
    $api->node('synapse', $MARKER => 'true');
    my $res = run_step($api, gpu => "gpu:\n  amd:\n    allocation: dra\n");
    like $res->{err}, qr/\[!!\] AMD GPU DRA driver setup failed: The cluster does not serve DeviceClass in resource\.k8s\.io\/v1/,
        'the library\'s reason';
    like $res->{err}, qr/allocation dra get no GPU until the cluster runs Kubernetes 1\.34 or later/,
        'what it means for the nodes';
    like $res->{err}, qr/device-plugin meanwhile/, 'and the way out';
    is_deeply $res->{r}{failed}, ['AMD GPU DRA driver'], 'counted as failed';
    ok !exists $res->{hashes}{'amd-gpu-dra-driver'}, 'not recorded';
    like $res->{out}, qr/\[ok\] AMD GPU node labeller deployed/, 'the labeller still went ahead';
    unlike $res->{out}, qr/\[ok\] AMD GPU DRA driver/, 'no [ok] for the driver';
};

subtest 'readiness: allocatable, not capacity; a ResourceSlice per DRA node' => sub {
    my $api = AmdApi->new(no_allocatable => 1);
    $api->node('synapse', $MARKER => 'true');
    my $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n");
    is $res->{waited}, OCP::Cmd::Apply::AMDGPU::ready_timeout(), 'waited the whole budget';
    like $res->{err}, qr/AMD GPU device plugin setup failed: AMD GPU device plugin not ready after 300s: node 'synapse' shows no amd\.com\/gpu in status\.allocatable/,
        'capacity alone is not a GPU a pod can get';
    ok !exists $res->{hashes}{'amd-gpu-device-plugin'}, 'not recorded, so the next apply tries again';
    is_deeply $res->{r}{failed}, ['AMD GPU device plugin'], 'failed';

    $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n    resource_naming: mixed\n");
    is_deeply $res->{r}{failed}, [], 'mixed: a partitioned amd.com/ resource counts';

    $api = AmdApi->new(no_slices => 1);
    $api->node('synapse', $MARKER => 'true');
    $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n    allocation: dra\n");
    like $res->{err}, qr/no ResourceSlice of driver gpu\.amd\.com for node 'synapse'/, 'DRA: no slice, not ready';

    $api = AmdApi->new(pods_unready => { labeller => 1 });
    $api->node('synapse', $MARKER => 'true');
    $res = run_step($api);
    like $res->{err}, qr/AMD GPU node labeller not ready after 300s: DaemonSet kube-system\/amdgpu-labeller-daemonset has 0 of 1 pod\(s\) ready/,
        'the DaemonSet\'s own ready count';
    like $res->{out}, qr/\[ok\] AMD GPU device plugin deployed/, 'the plugin is not held by it';
};

subtest 'a Node list that fails removes nothing' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    my $first = run_step($api);
    $api->{list_dies} = "503 apiserver unavailable\n";
    my $res = run_step($api, dir => $first->{dir});
    is_deeply $res->{fns}, [], 'no removal on a list nobody could read';
    like $res->{err}, qr/\[!!\] AMD GPU stack setup failed: 503 apiserver unavailable/, 'said';
    is_deeply $res->{r}{failed}, ['AMD GPU stack'], 'failed';
};

subtest 'after the worker join: once more for a joined AMD node, and only then' => sub {
    my $api = AmdApi->new;
    $api->node('cpu1');
    my $dir   = project();
    my $first = run_step($api, dir => $dir);
    is_deeply $first->{fns}, [], 'first check: no AMD node yet';

    $api->node('10-230-30-50', $MARKER => 'true');
    $api->{k8s_name} = { synapse => '10-230-30-50' };
    my $res = run_step($api, dir => $dir, apply => $first->{apply},
        after_join => [ { name => 'synapse', phase => 'Ready' }, { name => 'cpu2', phase => 'Failed' } ]);
    like $res->{out}, qr/Checking AMD GPU stack again, after the worker join \(10-230-30-50\)/, 'said, by Node name';
    is_deeply $res->{fns}, [qw(deploy_amd_device_plugin deploy_amd_node_labeller)], 'deployed for it';
    is_deeply $res->{r}, [], 'nothing failed';

    $res = run_step($api, dir => $dir, apply => $first->{apply},
        after_join => [ { name => 'cpu1', phase => 'Ready' } ]);
    is $res->{out}, '', 'a joined node without the marker: nothing';

    my $failed = new_apply($api);
    $failed->{_amd_gpu_step} = { failed => ['AMD GPU stack'], warned => 0 };
    $res = run_step($api, dir => $dir, apply => $failed,
        after_join => [ { name => 'synapse', phase => 'Ready' } ]);
    is $res->{out}, '', 'the first check failed: said there, not retried';

    $res = run_step($api, dir => $dir, apply => new_apply($api),
        after_join => [ { name => 'synapse', phase => 'Ready' } ]);
    is $res->{out}, '', 'the first check did not run: nothing';
};

#
# k269: only a 404 says a DaemonSet is not there. An RBAC denial or an
# apiserver 5xx says nothing about it, and used to read as absent all the
# same: a recorded component was redeployed as "restored", one the cluster
# might hold was never removed, and the readiness wait said "not found".
#

# What Kubernetes::REST dies with for an HTTP error status (as in t/25).
sub api_error {
    my ($code, $reason) = @_;
    return Kubernetes::REST::APIError->new(
        code    => $code,
        context => 'get',
        body    => qq({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"$reason","code":$code}),
    );
}

# k437: a failed API read as the apply lane says it now -- as ocp status,
# drift and destroy do (OCP::ErrorLine::api_error_line): the server, what it
# did and the status with its reason in words, no raw JSON body.
sub api_said {
    my ($code, $reason) = @_;
    (my $words = $reason // '') =~ s/(?<=[a-z])(?=[A-Z])/ /g;
    return 'The cluster API '
        . ($code == 403 ? 'denied the request' : $code >= 500 ? 'failed' : 'answered')
        . ' (' . join(' ', $code, length $words ? $words : ()) . ')';
}
my @REFUSALS = ([403, 'Forbidden'], [500, 'InternalError']);

subtest 'k269: an unreadable DaemonSet of a component to remove: it fails, the others carry on' => sub {
    for my $refusal (@REFUSALS) {
        my ($code, $reason) = @$refusal;
        my $api = AmdApi->new;
        $api->node('synapse', $MARKER => 'true');
        # The DRA driver: no node selects it, no record -- the cluster decides.
        $api->{ds}{ $DS{dra} } = { metadata => { name => $DS{dra} } };
        $api->{get_fails}{"DaemonSet/$DS{dra}"} = api_error($code, $reason);
        my $res = run_step($api);
        is_deeply $res->{fns}, [qw(deploy_amd_device_plugin deploy_amd_node_labeller)],
            "$code: no removal, and the plugin and the labeller still deployed";
        like $res->{err}, qr{\[!!\] AMD GPU DRA driver setup failed: could not read DaemonSet kube-system/\Q$DS{dra}\E: \Q${\ api_said($code, $reason)}\E},
            "$code: the failure, with its cause, on STDERR";
        is_deeply $res->{r}{failed}, ['AMD GPU DRA driver'], "$code: counted as failed";
        ok $api->{ds}{ $DS{dra} }, "$code: the DaemonSet is left in the cluster";
    }

    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    $api->{get_fails}{"DaemonSet/$DS{dra}"} = api_error(404, 'NotFound');
    my $res = run_step($api);
    is_deeply $res->{fns}, [qw(deploy_amd_device_plugin deploy_amd_node_labeller)], '404: nothing to remove';
    is_deeply $res->{r}{failed}, [], '404: no failure';
    is $res->{err}, '', '404: nothing on STDERR';

    $api = AmdApi->new;
    $api->{get_fails}{"DaemonSet/$DS{metrics}"} = api_error(403, 'Forbidden');
    $res = run_step($api);
    is_deeply $res->{fns}, [], 'no AMD node at all: no call';
    is_deeply $res->{r}{failed}, ['AMD device metrics exporter'], 'and the one it could not read failed';
    unlike $res->{out}, qr/AMD GPU stack skipped/, 'not called skipped: whether it is to remove is unknown';

    $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    $api->{get_fails}{"DaemonSet/$DS{dra}"} = api_error(403, 'Forbidden');
    $res = run_step($api, missing => ['deploy_amd_node_labeller']);
    is_deeply $res->{fns}, [], 'a Rex::Rancher without the functions: no call';
    ok $res->{r}{warned}, 'warned';
    is_deeply $res->{r}{failed}, ['AMD GPU DRA driver'], 'and the unreadable one failed all the same';
};

subtest 'k269: a recorded component whose DaemonSet cannot be read is not redeployed' => sub {
    for my $refusal (@REFUSALS) {
        my ($code, $reason) = @$refusal;
        my $api = AmdApi->new;
        $api->node('synapse', $MARKER => 'true');
        my $first = run_step($api);
        $api->{get_fails}{"DaemonSet/$DS{device_plugin}"} = api_error($code, $reason);
        my $res = run_step($api, dir => $first->{dir});
        is_deeply $res->{fns}, [], "$code: no deploy for a DaemonSet nobody could see";
        unlike $res->{out}, qr/device plugin (?:redeployed|updated)/, "$code: neither restored nor updated";
        like $res->{err}, qr{\[!!\] AMD GPU device plugin setup failed: could not read DaemonSet kube-system/\Q$DS{device_plugin}\E: \Q${\ api_said($code, $reason)}\E},
            "$code: the failure, with its cause";
        is_deeply $res->{r}{failed}, ['AMD GPU device plugin'], "$code: counted as failed";
        like $res->{out}, qr/\[ok\] AMD GPU node labeller up to date/, "$code: the labeller carries on";
        ok defined $res->{hashes}{'amd-gpu-device-plugin'}, "$code: the record stays";
    }
};

subtest 'k269: the readiness wait names a read it could not make, not "not found"' => sub {
    for my $refusal (@REFUSALS) {
        my ($code, $reason) = @$refusal;
        my $api = AmdApi->new(fail_after_deploy => { labeller => api_error($code, $reason) });
        $api->node('synapse', $MARKER => 'true');
        my $res = run_step($api);
        like $res->{err}, qr{AMD GPU node labeller not ready after 300s: could not read DaemonSet kube-system/\Q$DS{labeller}\E: \Q${\ api_said($code, $reason)}\E},
            "$code: DaemonSet -- what could not be read, and why";
        unlike $res->{err}, qr/not found/, "$code: DaemonSet -- not called not found";
        is $res->{waited}, OCP::Cmd::Apply::AMDGPU::ready_timeout(), "$code: read again for the whole budget";
        like $res->{out}, qr/\[ok\] AMD GPU device plugin deployed/, "$code: the plugin is not held by it";

        $api = AmdApi->new;
        $api->node('synapse', $MARKER => 'true');
        $api->{get_fails}{'Node/synapse'} = api_error($code, $reason);
        $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n");
        like $res->{err}, qr{AMD GPU device plugin not ready after 300s: could not read Node 'synapse': \Q${\ api_said($code, $reason)}\E},
            "$code: Node -- not called a node without the GPU";

        $api = AmdApi->new(slices_status => $code);
        $api->node('synapse', $MARKER => 'true');
        $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n    allocation: dra\n");
        like $res->{err}, qr{AMD GPU DRA driver not ready after 300s: could not read ResourceSlices: GET /apis/resource\.k8s\.io/v1/resourceslices failed: \Q${\ api_said($code)}\E: slices refused},
            "$code: ResourceSlices -- not called a node without a slice";
    }

    my $api = AmdApi->new(fail_after_deploy => { labeller => api_error(404, 'NotFound') });
    $api->node('synapse', $MARKER => 'true');
    my $res = run_step($api);
    like $res->{err}, qr{AMD GPU node labeller not ready after 300s: DaemonSet kube-system/\Q$DS{labeller}\E not found\n},
        '404: DaemonSet not found';

    $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    $api->{get_fails}{'Node/synapse'} = api_error(404, 'NotFound');
    $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n");
    like $res->{err}, qr{AMD GPU device plugin not ready after 300s: Node 'synapse' not found\n}, '404: Node not found';

    $api = AmdApi->new(slices_status => 404);
    $api->node('synapse', $MARKER => 'true');
    $res = run_step($api, gpu => "gpu:\n  amd:\n    labeller: false\n    allocation: dra\n");
    like $res->{err}, qr{AMD GPU DRA driver not ready after 300s: no ResourceSlice of driver gpu\.amd\.com for node 'synapse'},
        '404: no ResourceSlice';
};

subtest 'DeployedHash: forget drops a record, removed is a change' => sub {
    my $dir    = project();
    my $config = config_for($dir);
    my $apply  = new_apply(AmdApi->new);
    my $object = OCPTest::FakeClusterObject->new;
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_cluster_object = sub { $object };
    OCP::Cmd::Apply::DeployedHash::save($apply, $config, $_, 'h') for qw(a b);
    OCP::Cmd::Apply::DeployedHash::forget($apply, $config, 'a');
    is_deeply OCP::Cmd::Apply::DeployedHash::load($apply, $config), { b => 'h' }, 'only that one';
    my ($changed, $out) = capture { OCP::Cmd::Apply::DeployedHash::report_component($apply, 'X', 'removed') };
    is $changed, 1, 'counts';
    is $out, "  [ok] X removed (no longer selected)\n", 'its line';
};

subtest 'kubeconfig_path: the file api() wrote, or a clear death' => sub {
    is OCP::Cmd::Apply::K8s::kubeconfig_path({ _kc_temp => $KC }), $KC->filename, 'the temp file';
    eval { OCP::Cmd::Apply::K8s::kubeconfig_path({}) };
    like $@, qr/No kubeconfig file at hand/, 'without one';
};

subtest 'both apply paths run the step and the after-join check' => sub {
    for my $file ('lib/OCP/Cmd/Apply/Deploy.pm', 'lib/OCP/Cmd/Apply/Drift.pm') {
        my $src = path($file)->slurp;
        like $src, qr/Checking AMD GPU stack\.\.\.\\n";\s*\n\s*(?:my \$amd = |push \@\{ \$self->\{_failed_components\} \},\s*\@\{ )OCP::Cmd::Apply::AMDGPU::step\(\$self, \$config\)/,
            "$file: the step";
        like $src, qr/OCP::Cmd::Apply::AMDGPU::after_join\(\$self, \$config, \\\@results\)/,
            "$file: after the worker step";
    }
};

#
# k286: "up to date" said nothing about a node that joined since. On amdlab
# (2026-10-31) a second `ocp node add synapse --gpu` into a deployed stack
# printed "[ok] AMD GPU device plugin up to date" and returned while synapse
# had no amd.com/gpu at all; allocatable 1 came ~300 s later. An unchanged
# component now waits like a deployed one, on every node it selects. A step
# that runs for a node that just joined (`ocp node add --gpu`, the check after
# the worker join) gets join_ready_timeout: the marker is there from
# registration, so the wait starts while Cilium is still on its first BPF
# compile for the fresh node, which failed every sandbox there for ~5.5 min
# (the plugin pod came up ~7 min after registration).
#

# A marker node that joins a cluster whose stack is deployed. Each DaemonSet
# that selects it schedules a pod there at once. The pods turn ready after
# `pod` seconds of waiting; the plugin's GPU shows in allocatable, and the
# DRA driver's slice is published, after `gpu` seconds (default: with the
# pods). undef means never. Returns the on_wait hook for run_step.
sub join_node {
    my ($api, $name, %o) = @_;
    $api->node($name, $MARKER => 'true');
    my $n  = $api->{nodes}{$name};
    my @on = grep { my $ds = $api->{ds}{ $DS{$_} };
                    $ds && scheduler_selects($ds->{spec}{affinity}, $n->{metadata}{labels}) } sort keys %DS;
    for my $c (@on) {
        $api->{ds}{ $DS{$c} }{status}{$_}++ for qw(desiredNumberScheduled updatedNumberScheduled);
    }
    my $gpu = exists $o{gpu} ? $o{gpu} : $o{pod};
    my ($pod_done, $gpu_done);
    my $hook = sub {
        my ($waited) = @_;
        if (defined $o{pod} && $waited >= $o{pod} && !$pod_done++) {
            $api->{ds}{ $DS{$_} }{status}{numberReady}++ for @on;
        }
        if (defined $gpu && $waited >= $gpu && !$gpu_done++) {
            for my $c (@on) {
                $n->{status}{$_}{'amd.com/gpu'} = '1' for $c eq 'device_plugin' ? qw(capacity allocatable) : ();
                push @{ $api->{slices} }, { spec => { driver => 'gpu.amd.com', nodeName => $name } }
                    if $c eq 'dra';
            }
        }
    };
    $hook->(0);
    return $hook;
}

my $NOLAB  = "gpu:\n  amd:\n    labeller: false\n";
my $BUDGET = OCP::Cmd::Apply::AMDGPU::ready_timeout();
my $JOINED = OCP::Cmd::Apply::AMDGPU::join_ready_timeout();

# A cluster with the stack deployed for synapse, as $gpu asks.
sub deployed_for_synapse {
    my ($gpu) = @_;
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    my $first = run_step($api, gpu => $gpu);
    die "the first deploy failed\n" if @{ $first->{r}{failed} };
    return ($api, $first);
}

subtest 'k286: up to date waits for a node that joined, on every node the plugin selects' => sub {
    my ($api, $first) = deployed_for_synapse($NOLAB);
    my $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB,
        on_wait => join_node($api, 'nova', pod => 60, gpu => 120));
    is_deeply $res->{fns}, [], 'nothing deployed: the stack is up to date';
    like $res->{out}, qr/AMD GPU device plugin already deployed \(up to date\)\n {6}Waiting for AMD GPU device plugin on nova, synapse\.\.\.\n/,
        'and still waited, on both nodes, in the words of a deploy';
    is $res->{waited}, 120, 'past the pod turning ready, until amd.com/gpu showed in allocatable';
    like $res->{out}, qr/\[ok\] AMD GPU device plugin up to date/, 'then up to date';
    is $res->{r}{changed}, 0, 'no change counted';
    is_deeply $res->{r}{failed}, [], 'nothing failed';
    is $res->{err}, '', 'nothing on STDERR';
};

subtest 'k286: a joined node that never shows its GPU fails the unchanged component' => sub {
    my ($api, $first) = deployed_for_synapse($NOLAB);
    my $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB,
        on_wait => join_node($api, 'nova', pod => 0, gpu => undef));
    is $res->{waited}, $BUDGET, 'the whole budget';
    like $res->{err}, qr/\A  \[!!\] AMD GPU device plugin setup failed: AMD GPU device plugin not ready after ${BUDGET}s: node 'nova' shows no amd\.com\/gpu in status\.allocatable\n\z/,
        'the failure a deploy has, on STDERR';
    unlike $res->{out}, qr/\[ok\] AMD GPU device plugin/, 'no [ok] for it';
    is_deeply $res->{r}{failed}, ['AMD GPU device plugin'], 'a failed component';
    ok defined $res->{hashes}{'amd-gpu-device-plugin'}, 'the record stays: there is nothing to redeploy';

    my $again = run_step($api, dir => $first->{dir}, gpu => $NOLAB);
    is_deeply $again->{fns}, [], 'the next apply deploys nothing';
    is $again->{waited}, $BUDGET, 'and waits again';

    ($api, $first) = deployed_for_synapse($NOLAB);
    $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB, on_wait => join_node($api, 'nova', pod => undef));
    like $res->{err}, qr{not ready after ${BUDGET}s: DaemonSet kube-system/\Q$DS{device_plugin}\E has 1 of 2 pod\(s\) ready\n},
        'a pod that never turns ready: the DaemonSet\'s count';
};

subtest 'k286: under DRA the unchanged driver waits for the new node\'s ResourceSlice' => sub {
    my $dra = "gpu:\n  amd:\n    labeller: false\n    allocation: dra\n";
    my ($api, $first) = deployed_for_synapse($dra);
    my $res = run_step($api, dir => $first->{dir}, gpu => $dra,
        on_wait => join_node($api, 'nova', pod => 0, gpu => 40));
    like $res->{out}, qr/AMD GPU DRA driver already deployed \(up to date\)\n {6}Waiting for AMD GPU DRA driver on nova, synapse\.\.\.\n/,
        'waited on both nodes';
    is $res->{waited}, 40, 'until the slice was there, not just the pod';
    is_deeply $res->{r}{failed}, [], 'nothing failed';

    ($api, $first) = deployed_for_synapse($dra);
    $res = run_step($api, dir => $first->{dir}, gpu => $dra, on_wait => join_node($api, 'nova', pod => 0, gpu => undef));
    like $res->{err}, qr/AMD GPU DRA driver not ready after ${BUDGET}s: no ResourceSlice of driver gpu\.amd\.com for node 'nova'\n/,
        'no slice: failed';
};

subtest 'k286: the labeller waits for the new node\'s pod too' => sub {
    my $lab = "gpu:\n  amd:\n    allocation: none\n";
    my ($api, $first) = deployed_for_synapse($lab);
    my $res = run_step($api, dir => $first->{dir}, gpu => $lab, on_wait => join_node($api, 'nova', pod => 50));
    like $res->{out}, qr/AMD GPU node labeller already deployed \(up to date\)\n {6}Waiting for AMD GPU node labeller on nova, synapse\.\.\.\n/,
        'waited';
    is $res->{waited}, 50, 'until its pod there was ready';

    ($api, $first) = deployed_for_synapse($lab);
    $res = run_step($api, dir => $first->{dir}, gpu => $lab, on_wait => join_node($api, 'nova', pod => undef));
    like $res->{err}, qr{AMD GPU node labeller not ready after ${BUDGET}s: DaemonSet kube-system/\Q$DS{labeller}\E has 1 of 2 pod\(s\) ready},
        'never: failed';
};

subtest 'k286: a step for a node that just joined has join_ready_timeout' => sub {
    cmp_ok $JOINED, '>=', 420, 'the budget covers synapse\'s ~7 min from registration to the plugin pod';
    cmp_ok $BUDGET, '<', 420, 'the step before the worker join keeps its own, shorter budget';

    my ($api, $first) = deployed_for_synapse($NOLAB);
    my $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB, on_wait => join_node($api, 'nova', pod => 420));
    like $res->{err}, qr/not ready after ${BUDGET}s: /, 'the plain step: the fresh node runs out of its budget';

    ($api, $first) = deployed_for_synapse($NOLAB);
    $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB, step => { joined => 1 },
        on_wait => join_node($api, 'nova', pod => 420));
    is $res->{waited}, 420, 'joined: the same node is waited for';
    is_deeply $res->{r}{failed}, [], 'and is ready';
    is $res->{err}, '', 'nothing on STDERR';

    ($api, $first) = deployed_for_synapse($NOLAB);
    $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB, step => { joined => 1 },
        on_wait => join_node($api, 'nova', pod => 0, gpu => undef));
    is $res->{waited}, $JOINED, 'joined, never: the whole join budget';
    like $res->{err}, qr/AMD GPU device plugin not ready after ${JOINED}s: node 'nova' shows no amd\.com\/gpu/,
        'and the failure names it';

    # A deploy for a node that just joined (the check after the worker join
    # with no AMD node before it): its pod turns ready after 420 s as well.
    $api = AmdApi->new(pods_unready => { device_plugin => 1 }, no_allocatable => 1);
    $api->node('nova', $MARKER => 'true');
    $res = run_step($api, gpu => $NOLAB, step => { joined => 1 }, on_wait => sub {
        return if $_[0] < 420;
        $api->{ds}{ $DS{device_plugin} }{status}{numberReady} = 1;
        $api->{nodes}{nova}{status}{allocatable}{'amd.com/gpu'} = '1';
    });
    is_deeply $res->{fns}, ['deploy_amd_device_plugin'], 'a deploy';
    is $res->{waited}, 420, 'a deploy for a node that just joined has the same budget';
    is_deeply $res->{r}{failed}, [], 'and is ready';
};

subtest 'k286 ocp apply: a second AMD node joined by the worker step is waited for' => sub {
    my ($api, $first) = deployed_for_synapse($NOLAB);
    my $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB, apply => $first->{apply},
        on_wait    => join_node($api, 'nova', pod => 0, gpu => 420),
        after_join => [ { name => 'nova', phase => 'Ready' } ]);
    like $res->{out}, qr/Checking AMD GPU stack again, after the worker join \(nova\)/, 'the check after the join';
    like $res->{out}, qr/already deployed \(up to date\)\n {6}Waiting for AMD GPU device plugin on nova, synapse\.\.\.\n/,
        'waits although the stack is up to date';
    is $res->{waited}, 420, 'with the join budget: the fresh node gets there';
    is_deeply $res->{r}, [], 'nothing failed';

    ($api, $first) = deployed_for_synapse($NOLAB);
    $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB, apply => $first->{apply},
        on_wait    => join_node($api, 'nova', pod => 0, gpu => undef),
        after_join => [ { name => 'nova', phase => 'Ready' } ]);
    is_deeply $res->{r}, ['AMD GPU device plugin'], 'never: a failed component of the apply';
    like $res->{err}, qr/not ready after ${JOINED}s: node 'nova' shows no amd\.com\/gpu/, 'said on STDERR';
};

subtest 'k286 ocp node add --gpu: an AMD node joined into an up-to-date stack is waited for' => sub {
    # _ensure_gpu_stack is what `ocp node add --gpu` runs once the node is
    # Ready (t/220 drives it from execute). Here it runs the real step.
    my $node_add = sub {
        my ($api) = @_;
        my $label_waits = 0;
        my $add = OCP::Cmd::Node::Add->new(name => 'nova', gpu => 1, command_chain => [ FakeOcp->new ]);
        $add->{_kc_temp} = $KC;
        return (sub {
            my ($apply, $config) = @_;
            no warnings 'redefine';
            local *OCP::Cmd::Node::Add::wait_seconds = sub { $label_waits++ };
            return $add->_ensure_gpu_stack($api, $config);
        }, \$label_waits);
    };

    my ($api, $first) = deployed_for_synapse($NOLAB);
    my ($run, $label_waits) = $node_add->($api);
    my $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB, run => $run,
        on_wait => join_node($api, 'nova', pod => 0, gpu => 420));
    is $res->{r}, 1, 'ensured';
    is $$label_waits, 0, 'the marker is there from registration: no label wait';
    like $res->{out}, qr/Waiting for node 'nova' to show its GPU\.\.\.\n  \[\.\.\] Checking AMD GPU stack\.\.\.\n.*AMD GPU device plugin already deployed \(up to date\)\n {6}Waiting for AMD GPU device plugin on nova, synapse\.\.\.\n  \[ok\] AMD GPU device plugin up to date\n/s,
        'the check, up to date, and the wait for the new node';
    is $res->{waited}, 420, 'the fresh node\'s plugin within the join budget';
    is $res->{err}, '', 'nothing on STDERR';

    ($api, $first) = deployed_for_synapse($NOLAB);
    ($run) = $node_add->($api);
    $res = run_step($api, dir => $first->{dir}, gpu => $NOLAB, run => $run,
        on_wait => join_node($api, 'nova', pod => 0, gpu => undef));
    ok !$res->{r}, 'never: not ensured';
    is $res->{waited}, $JOINED, 'after the join budget';
    like $res->{err}, qr/\[!!\] AMD GPU device plugin setup failed: AMD GPU device plugin not ready after ${JOINED}s: node 'nova' shows no amd\.com\/gpu in status\.allocatable\n {7}AMD GPU stack not ensured\. Run `ocp apply` to deploy it\.\n/,
        'the cause and the way on, on STDERR, as for a failed rollout';
};

#
# k277: after_join read the joined worker's OCPNode and Node through an eval
# that took every failure for absence: a refused read was a node without the
# marker, and the AMD check after the join was quietly not made. Only a 404
# is absent -- an OCPNode that is not there leaves the name, a Node that is
# not there carries no marker. Any other failure: the check is not made, said
# on STDERR with its cause, and counted.
#

subtest 'k277 after the worker join: a read that fails is not "no AMD node"' => sub {
    for my $case ([ OCPNode => 'OCPNode ocp-system/synapse' ], [ Node => "Node 'synapse'" ]) {
        my ($kind, $what) = @$case;
        my $api = AmdApi->new;
        $api->node('cpu1');
        my $dir   = project();
        my $first = run_step($api, dir => $dir);
        $api->node('synapse', $MARKER => 'true');
        my $joined = [ { name => 'synapse', phase => 'Ready' } ];

        $api->{get_fails} = { "$kind/synapse" => api_error(404, 'NotFound') };
        my $res = run_step($api, dir => $dir, apply => $first->{apply}, after_join => $joined);
        is $res->{err}, '', "$kind 404: nothing on STDERR";
        is_deeply $res->{r}, [], "$kind 404: nothing failed";
        if ($kind eq 'OCPNode') {
            like $res->{out}, qr/Checking AMD GPU stack again, after the worker join \(synapse\)/,
                'OCPNode 404: the OCPNode\'s name is the Node\'s, checked';
        } else {
            is $res->{out}, '', 'Node 404: no Node, no marker, nothing';
        }

        for my $refusal (@REFUSALS) {
            my ($code, $reason) = @$refusal;
            $api->{get_fails} = { "$kind/synapse" => api_error($code, $reason) };
            $res = run_step($api, dir => $dir, apply => $first->{apply}, after_join => $joined);
            like $res->{err},
                qr{\A  \[!!\] AMD GPU stack not checked after the worker join: could not read \Q$what\E: \Q${\ api_said($code, $reason)}\E\n\z},
                "$kind $code: [!!] with the cause, on STDERR";
            is_deeply $res->{r}, ['AMD GPU stack'], "$kind $code: counted";
            is_deeply $res->{fns}, [], "$kind $code: nothing deployed on a guess";
            unlike $res->{out}, qr/Checking AMD GPU stack again/, "$kind $code: no check";
        }
    }
};


#
# k261: `ocp apply --dry-run` returned before the AMD GPU step. Through the
# k250 probes it showed a version that drifted, never which component a real
# run would deploy, update or remove, nor where: after a switched allocation,
# a node label, gpu.enabled: false over a stack that is still there.
# OCP::Cmd::Apply::AMDGPU::dry_run says it, from the plan setup acts on. The
# claims:
#   1. per component, on STDOUT, what a real run would do and on which nodes;
#      a component nothing selects and nothing has is not named;
#   2. no call into Rex::Rancher::K8s, the recorded hashes (the cluster
#      object's, k480) as they were and not written;
#   3. the real run that follows changes exactly what the dry run said;
#   4. a read it could not make is "could not be checked" with its cause on
#      STDERR and an error entry -- never a guess either way.
#

my %V = map { $_ => OCP::Versions->get_component_version($_) }
        qw( amd_device_plugin amd_dra_driver amd_metrics_exporter );

# The dry run against $api (%o as for run_step), with the recorded hashes as
# they were before and after, and the writes made to them.
sub dry_step {
    my ($api, %o) = @_;
    my $dir    = $o{dir} // project();
    my $object = $OBJECT{$dir} //= OCPTest::FakeClusterObject->new;
    my $before = { %{ $object->{hashes} } };
    my $calls  = @{ $object->calls };
    my $res    = run_step($api, %o, dir => $dir,
        run => sub { [ OCP::Cmd::Apply::AMDGPU::dry_run(@_) ] });
    $res->{deployed_before} = $before;
    $res->{deployed_after}  = { %{ $object->{hashes} } };
    $res->{hash_writes} = [ grep { $_->[0] =~ /\A(?:set_hash|forget_hash)\z/ }
                            @{ $object->calls }[ $calls .. $#{ $object->calls } ] ];
    return $res;
}

# The real step's results against the same state: what the dry run is held to.
sub real_step {
    my ($api, %o) = @_;
    return run_step($api, %o, run => sub { [ OCP::Cmd::Apply::AMDGPU::setup(@_) ] })->{r};
}

# label => outcome of what a real run changed, and of what a dry run said it would.
sub real_changes {
    my ($results) = @_;
    return { map { $_->{label} => $_->{outcome} }
             grep { defined $_->{outcome} && $_->{outcome} !~ /\A(?:unchanged|skipped)\z/ } @$results };
}
sub dry_changes {
    my ($dry) = @_;
    return { map { $_->{label} => $_->{outcome} } grep { $_->{kind} eq 'amd' } @{ $dry->{r} } };
}

sub untouched {
    my ($dry, $what) = @_;
    is_deeply $dry->{fns}, [], "$what: no Rex::Rancher::K8s call";
    is_deeply $dry->{deployed_after}, $dry->{deployed_before}, "$what: the recorded hashes as they were";
    is_deeply $dry->{hash_writes}, [], "$what: no hash written";
}

subtest 'k261: a fresh AMD node -- the deploys and where, none of them made' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    $api->node('cpu1');
    my $dry = dry_step($api);
    untouched($dry, 'fresh');
    like $dry->{out}, qr/^  \[amd\] AMD GPU node\(s\): synapse \(device-plugin\)$/m,
        'the node and its allocation';
    like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin is not deployed\n {10}would deploy it \(\Q$V{amd_device_plugin}\E\) on synapse$/m,
        'the plugin: deploy, its pin, on synapse';
    like $dry->{out}, qr/^  \[amd\] AMD GPU node labeller is not deployed\n {10}would deploy it \(\Q$V{amd_device_plugin}\E\) on synapse$/m,
        'the labeller likewise';
    unlike $dry->{out}, qr/DRA|metrics/, 'nothing about what no node selects and nothing has';
    is $dry->{err}, '', 'nothing on STDERR';
    is_deeply dry_changes($dry), { 'AMD GPU device plugin' => 'deployed', 'AMD GPU node labeller' => 'deployed' },
        'two changes returned';
    is_deeply real_changes(real_step($api, dir => $dry->{dir})), dry_changes($dry),
        'the real run then makes exactly these';
};

subtest 'k261: nothing changed -- up to date, on its nodes, no entry' => sub {
    my ($api, $first) = deployed_for_synapse();
    my $dry = dry_step($api, dir => $first->{dir});
    untouched($dry, 'up to date');
    like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin is up to date on synapse$/m, 'the plugin';
    like $dry->{out}, qr/^  \[amd\] AMD GPU node labeller is up to date on synapse$/m, 'the labeller';
    unlike $dry->{out}, qr/would/, 'nothing a real run would do';
    is_deeply $dry->{r}, [], 'no entry';
    is_deeply real_changes(real_step($api, dir => $first->{dir})), {}, 'and the real run changes nothing';
};

subtest 'k261: a switched allocation, a node label -- what goes, what comes, where' => sub {
    my ($api, $first) = deployed_for_synapse();
    my $dra = "gpu:\n  amd:\n    allocation: dra\n";
    my $dry = dry_step($api, dir => $first->{dir}, gpu => $dra);
    untouched($dry, 'allocation dra');
    like $dry->{out}, qr/^  \[amd\] AMD GPU node\(s\): synapse \(dra\)$/m, 'synapse under its new allocation';
    like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin is no longer selected \(no AMD GPU node has allocation device-plugin\)\n {10}would remove it$/m,
        'the plugin goes, and why';
    like $dry->{out}, qr/^  \[amd\] AMD GPU DRA driver is not deployed\n {10}would deploy it \(\Q$V{amd_dra_driver}\E\) on synapse$/m,
        'the DRA driver comes, on synapse';
    like $dry->{out}, qr/^  \[amd\] AMD GPU node labeller is up to date on synapse$/m, 'the labeller stays';
    is_deeply dry_changes($dry), { 'AMD GPU device plugin' => 'removed', 'AMD GPU DRA driver' => 'deployed' },
        'one removal, one deploy';
    is_deeply real_changes(real_step($api, dir => $first->{dir}, gpu => $dra)), dry_changes($dry),
        'the real run makes exactly these';

    ($api, $first) = deployed_for_synapse();
    $api->node('nova', $MARKER => 'true', $ALLOC => 'dra');
    $dry = dry_step($api, dir => $first->{dir});
    untouched($dry, 'node label');
    like $dry->{out}, qr/^  \[amd\] AMD GPU node\(s\): nova \(dra\), synapse \(device-plugin\)$/m,
        'each node with its allocation';
    like $dry->{out}, qr/^  \[amd\] AMD GPU DRA driver is not deployed\n {10}would deploy it \(\Q$V{amd_dra_driver}\E\) on nova$/m,
        'the DRA driver for the labelled node only';
    like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin is up to date on synapse$/m, 'the plugin stays on synapse';
    like $dry->{out}, qr/^  \[amd\] AMD GPU node labeller is up to date on nova, synapse$/m, 'the labeller on both';
    is_deeply real_changes(real_step($api, dir => $first->{dir})), dry_changes($dry),
        'the real run makes exactly this';
};

subtest 'k261: gpu.enabled false over a stack that is still there -- every part goes' => sub {
    my ($api, $first) = deployed_for_synapse("gpu:\n  amd:\n    metrics: true\n");
    my $off = "gpu:\n  enabled: false\n";
    my $dry = dry_step($api, dir => $first->{dir}, gpu => $off);
    untouched($dry, 'gpu off');
    for my $label ('AMD GPU device plugin', 'AMD GPU node labeller', 'AMD device metrics exporter') {
        like $dry->{out}, qr/^  \[amd\] \Q$label\E is no longer selected \(gpu\.enabled is false\)\n {10}would remove it$/m,
            "$label: would go";
    }
    unlike $dry->{out}, qr/node\(s\)|DRA/, 'no node line, nothing about what is not there';
    is_deeply real_changes(real_step($api, dir => $first->{dir}, gpu => $off)), dry_changes($dry),
        'the real run removes exactly these';
};

subtest 'k261: a DaemonSet gone, an option changed, one OCP never recorded' => sub {
    my ($api, $first) = deployed_for_synapse();
    delete $api->{ds}{ $DS{device_plugin} };
    my $dry = dry_step($api, dir => $first->{dir});
    untouched($dry, 'gone');
    like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin is gone from the cluster\n {10}would redeploy it \(\Q$V{amd_device_plugin}\E\) on synapse$/m,
        'gone: redeployed';
    is_deeply real_changes(real_step($api, dir => $first->{dir})), dry_changes($dry), 'as the real run does';

    my $mixed = "gpu:\n  amd:\n    resource_naming: mixed\n";
    $dry = dry_step($api, dir => $first->{dir}, gpu => $mixed);
    untouched($dry, 'option');
    like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin was deployed with other options\n {10}would update it \(\Q$V{amd_device_plugin}\E\) on synapse$/m,
        'resource_naming: updated';
    like $dry->{out}, qr/^  \[amd\] AMD GPU node labeller is up to date on synapse$/m, 'the labeller is not';
    is_deeply real_changes(real_step($api, dir => $first->{dir}, gpu => $mixed)), dry_changes($dry),
        'as the real run does';

    $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    $api->{ds}{ $DS{device_plugin} } = { metadata => { name => $DS{device_plugin} } };
    $api->{ds}{ $DS{labeller} }      = { metadata => { name => $DS{labeller} } };
    my $nolab = "gpu:\n  amd:\n    labeller: false\n";
    $dry = dry_step($api, gpu => $nolab);
    untouched($dry, 'unrecorded');
    like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin has no record in the cluster object\n {10}would deploy it \(\Q$V{amd_device_plugin}\E\) on synapse$/m,
        'in the cluster, not recorded, selected: deployed';
    like $dry->{out}, qr/^  \[amd\] AMD GPU node labeller is no longer selected \(gpu\.amd\.labeller is false\)\n {10}would remove it$/m,
        'in the cluster, not recorded, not selected: removed';
    is_deeply real_changes(real_step($api, dir => $dry->{dir}, gpu => $nolab)), dry_changes($dry),
        'as the real run does';
};

subtest 'k261: a cluster without the stack: not a line' => sub {
    my $api = AmdApi->new;
    $api->node('cpu1');
    my $dry = dry_step($api);
    untouched($dry, 'no stack');
    is $dry->{out}, '', 'nothing on STDOUT';
    is $dry->{err}, '', 'nothing on STDERR';
    is_deeply $dry->{r}, [], 'no entry';
};

subtest 'k261: a read the dry run cannot make -- could not be checked, its cause on STDERR' => sub {
    for my $refusal (@REFUSALS) {
        my ($code, $reason) = @$refusal;

        # The DRA driver: nothing selects it, nothing recorded -- the cluster decides.
        my $api = AmdApi->new;
        $api->node('synapse', $MARKER => 'true');
        $api->{ds}{ $DS{dra} } = { metadata => { name => $DS{dra} } };
        $api->{get_fails}{"DaemonSet/$DS{dra}"} = api_error($code, $reason);
        my $dry = dry_step($api);
        untouched($dry, "$code to remove");
        like $dry->{out}, qr/^  \[amd\] AMD GPU DRA driver could not be checked$/m, "$code: said on STDOUT";
        unlike $dry->{out}, qr/DRA driver (?:is|was|has)\b/, "$code: neither there nor gone";
        like $dry->{err}, qr{\A  \[!!\] AMD GPU DRA driver not checked: could not read DaemonSet kube-system/\Q$DS{dra}\E: \Q${\ api_said($code, $reason)}\E\n\z},
            "$code: the cause, once, on STDERR";
        my @e = grep { $_->{kind} eq 'error' } @{ $dry->{r} };
        is_deeply [ map { $_->{label} } @e ], ['AMD GPU DRA driver'], "$code: one error entry";
        like $dry->{out}, qr/AMD GPU device plugin is not deployed\n {10}would deploy/, "$code: the others carry on";

        # A recorded component the plan selects.
        my $first;
        ($api, $first) = deployed_for_synapse();
        $api->{get_fails}{"DaemonSet/$DS{device_plugin}"} = api_error($code, $reason);
        $dry = dry_step($api, dir => $first->{dir});
        untouched($dry, "$code to deploy");
        like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin could not be checked$/m, "$code: selected, unreadable";
        unlike $dry->{out}, qr/device plugin (?:is|was|has)\b/, "$code: no verdict on it";
        like $dry->{err}, qr{\A  \[!!\] AMD GPU device plugin not checked: could not read DaemonSet kube-system/\Q$DS{device_plugin}\E: },
            "$code: the cause on STDERR";
        like $dry->{out}, qr/AMD GPU node labeller is up to date on synapse/, "$code: the labeller carries on";
        is_deeply [ map { $_->{kind} } @{ $dry->{r} } ], ['error'], "$code: one entry, the error";
    }

    my ($api, $first) = deployed_for_synapse();
    $api->{list_dies} = "503 apiserver unavailable\n";
    my $dry = dry_step($api, dir => $first->{dir});
    untouched($dry, 'list');
    is $dry->{out}, "  [amd] AMD GPU stack could not be checked\n", 'the Node list: one line, nothing guessed';
    is $dry->{err}, "  [!!] AMD GPU stack not checked: 503 apiserver unavailable\n", 'its cause on STDERR';
    is_deeply [ map { "$_->{kind} $_->{label}" } @{ $dry->{r} } ], ['error AMD GPU stack'], 'one error entry';
};

subtest 'k261: a Rex::Rancher without the functions -- the WARN, and a real run does nothing' => sub {
    my $api = AmdApi->new;
    $api->node('synapse', $MARKER => 'true');
    my $dry = dry_step($api, missing => ['deploy_amd_node_labeller']);
    untouched($dry, 'old lib');
    my @warn = $dry->{err} =~ /^.*\[WARN\].*$/mg;
    is scalar @warn, 1, 'one WARN on STDERR';
    like $warn[0], qr/needs a newer Rex::Rancher: Rex::Rancher::K8s \S+ has no deploy_amd_node_labeller; nothing deployed or removed/,
        'the real run\'s, naming the missing function';
    like $dry->{out}, qr/^  \[amd\] A real run deploys and removes nothing: Rex::Rancher is too old for the AMD GPU stack$/m,
        'on STDOUT: what a real run would do';
    unlike $dry->{out}, qr/would deploy/, 'and no deploy it would not make';
    is_deeply $dry->{r}, [], 'nothing counted';
};


#
# k350: a DaemonSet of the stack that runs another image than its pin while
# the recorded hash is still the one OCP deployed it with -- changed
# outside OCP (kubectl set image, an edit). The k250 probe names it as drift a
# real run closes (self_healing), and ocp status counts it so. The step judged
# by the hash alone: up to date, nothing deployed, and the next ocp status
# named the same drift again. The claims:
#   1. ocp status, the dry run and the real run say the same about it: the
#      probe's entry is one status counts as fixable, the dry run would update
#      the component, the real run redeploys it and nothing else -- and the
#      probe finds nothing afterwards.
#   2. the step reads the image as the probe does: a tag the probe takes for
#      the pin (a leading v), an image without a tag and what the probe does
#      not read (the args) are left as they are, and none of the three names
#      them.
#

my %LABEL = (
    device_plugin => 'AMD GPU device plugin',
    labeller      => 'AMD GPU node labeller',
    dra           => 'AMD GPU DRA driver',
    metrics       => 'AMD device metrics exporter',
);
my %PIN = (
    device_plugin => $V{amd_device_plugin},
    labeller      => $V{amd_device_plugin},
    dra           => $V{amd_dra_driver},
    metrics       => $V{amd_metrics_exporter},
);
# The ocp.yaml gpu: block that has the component deployed on synapse.
my %GPU_FOR = (
    device_plugin => undef,
    labeller      => undef,
    dra           => "gpu:\n  amd:\n    allocation: dra\n",
    metrics       => "gpu:\n  amd:\n    metrics: true\n",
);
my %DEPLOY_FN = map { $FN_DS{$_} => $_ } grep { /^deploy_/ } keys %FN_DS;

# What ocp status reads off the cluster for the AMD GPU stack: the k250
# probes' entries, by label.
sub amd_drift {
    my ($api, $dir, $gpu) = @_;
    my $detector = OCP::Drift->new(config => config_for($dir, $gpu), api => $api);
    return { map { $_->{label} => $_ } grep { ($_->{label} // '') =~ /\AAMD / } $detector->component_drift };
}

sub set_container {
    my ($api, $c, %field) = @_;
    my $container = $api->{ds}{ $DS{$c} }{spec}{template}{spec}{containers}[0];
    @{$container}{ keys %field } = values %field;
}

subtest 'k350: an image changed outside OCP -- status, the dry run and the real run agree' => sub {
    for my $c (qw( device_plugin labeller dra metrics )) {
        my ($gpu, $label) = ($GPU_FOR{$c}, $LABEL{$c});
        my ($api, $first) = deployed_for_synapse($gpu);
        my $dir = $first->{dir};
        is_deeply amd_drift($api, $dir, $gpu), {}, "$c: as OCP deployed it, the probes find nothing";

        my $prefix = $c eq 'labeller' ? 'labeller-' : '';
        set_container($api, $c, image => $IMAGE{$c} . '0.0.1');

        my $entry = amd_drift($api, $dir, $gpu)->{$label};
        like $entry && $entry->{message}, qr/\A\Q$label\E runs ${prefix}0\.0\.1, expected \Q$prefix$PIN{$c}\E\z/,
            "$c: status names the image";
        ok $entry && OCP::Cmd::Status->_drift_fixable($entry), "$c: and counts it as drift ocp apply closes";

        my $dry = dry_step($api, dir => $dir, gpu => $gpu);
        untouched($dry, "$c dry run");
        like $dry->{out}, qr/^  \[amd\] \Q$label\E runs ${prefix}0\.0\.1, expected \Q$prefix$PIN{$c}\E\n {10}would update it \(\Q$PIN{$c}\E\) on synapse$/m,
            "$c: the dry run would update it, in the probe's words";
        is_deeply dry_changes($dry), { $label => 'updated' }, "$c: one change, this one";

        my $res = run_step($api, dir => $dir, gpu => $gpu);
        is_deeply $res->{fns}, [ $DEPLOY_FN{$c} ], "$c: the real run redeploys it and nothing else";
        like $res->{out}, qr/^  \[ok\] \Q$label\E updated \(ran ${prefix}0\.0\.1, expected \Q$prefix$PIN{$c}\E\)$/m,
            "$c: and says why";
        is $res->{r}{changed}, 1, "$c: one change counted";
        is_deeply $res->{r}{failed}, [], "$c: nothing failed";
        is_deeply $res->{hashes}, $first->{hashes}, "$c: the record as it was: the options did not move";
        is_deeply amd_drift($api, $dir, $gpu), {}, "$c: then the probes find nothing";
        is_deeply dry_changes(dry_step($api, dir => $dir, gpu => $gpu)), {}, "$c: nor does the next dry run";
    }
};

subtest 'k350: what the probe does not call drift, the step leaves -- all three agree' => sub {
    my %case = (
        'a leading v on the pin'  => [ image => $IMAGE{device_plugin} . "v$PIN{device_plugin}" ],
        'an image without a tag'  => [ image => 'rocm/k8s-device-plugin@sha256:' . ('a' x 64) ],
        'args the probe does not read' => [ args => [ '-resource_naming_strategy=mixed' ] ],
    );
    for my $what (sort keys %case) {
        my ($api, $first) = deployed_for_synapse();
        my $dir = $first->{dir};
        set_container($api, 'device_plugin', @{ $case{$what} });
        is_deeply amd_drift($api, $dir), {}, "$what: status names nothing";
        my $dry = dry_step($api, dir => $dir);
        like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin is up to date on synapse$/m, "$what: the dry run, up to date";
        is_deeply $dry->{r}, [], "$what: no entry";
        my $res = run_step($api, dir => $dir);
        is_deeply $res->{fns}, [], "$what: the real run deploys nothing";
        like $res->{out}, qr/^  \[ok\] AMD GPU device plugin up to date$/m, "$what: up to date";
    }
};

subtest 'k350: a DaemonSet whose image cannot be read is no verdict either way' => sub {
    for my $refusal (@REFUSALS) {
        my ($code, $reason) = @$refusal;
        my ($api, $first) = deployed_for_synapse();
        my $dir = $first->{dir};
        set_container($api, 'device_plugin', image => $IMAGE{device_plugin} . '0.0.1');
        # Readable for the presence check, refused on the read after it.
        my $reads = 0;
        my $get   = AmdApi->can('get');
        no warnings 'redefine';
        local *AmdApi::get = sub {
            my ($self, $kind, @rest) = @_;
            my %a = @rest % 2 ? (name => @rest) : @rest;
            die api_error($code, $reason)
                if $kind eq 'DaemonSet' && $a{name} eq $DS{device_plugin} && $reads++;
            return $get->(@_);
        };
        my $dry = dry_step($api, dir => $dir);
        like $dry->{out}, qr/^  \[amd\] AMD GPU device plugin could not be checked$/m, "$code: the dry run could not check it";
        like $dry->{err}, qr{\[!!\] AMD GPU device plugin not checked: could not read DaemonSet kube-system/\Q$DS{device_plugin}\E: },
            "$code: its cause on STDERR";
        $reads = 0;
        my $res = run_step($api, dir => $dir);
        is_deeply $res->{fns}, [], "$code: the real run deploys nothing it could not see";
        like $res->{err}, qr{\[!!\] AMD GPU device plugin setup failed: could not read DaemonSet kube-system/\Q$DS{device_plugin}\E: },
            "$code: and fails the component with the cause";
        is_deeply $res->{r}{failed}, ['AMD GPU device plugin'], "$code: counted as failed";
    }
};

done_testing;
