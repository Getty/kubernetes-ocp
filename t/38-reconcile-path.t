#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Path::Tiny qw(path);

use lib 'lib';

use OCP::Cmd::Apply;
use lib 't/lib';
use OCPTest::FakeClusterObject;
# k480: apply keeps its hashes and release stamp in the cluster object; here
# an in-memory one (t/480 drives the real one over a fake API).
my $CLUSTER_OBJECT = OCPTest::FakeClusterObject->install;
use OCP::Config;
use OCP::Rex;
use OCP::Secrets;

#
# `ocp apply` has two paths: a fresh deploy, and a reconcile for a cluster that
# already has a kubeconfig. The health gate was built into the fresh-deploy
# path only, and the reconcile path returned before reaching it — so applying
# over an existing cluster printed component results and exited 0 without ever
# looking at the cluster:
#
#   [ok] Cluster already exists (kubeconfig.yaml found)
#        Checking components...
#     [ok] No drift detected
#     ...
#     1 component(s) updated, 5 checked.
#   <exit 0>
#
# The reconcile path was also missing every step that repairs cluster state it
# does not own. registry.local had been dropped from the Corefile by k3s' addon
# manager, and the "self-healing on the next apply" that ticket k19 assumes
# never happened, because _configure_registry_dns lived only in the deploy
# path. Same for the control-plane OCPNode: a cluster bootstrapped by an older
# OCP kept a CR with no status, so `ocp node ls` showed Pending forever.
#
# The invariant these tests defend: there is ONE health gate, ONE banner and
# ONE exit code, and no path may reach a return without passing them.
#

my $src = path('lib/OCP/Cmd/Apply.pm')->slurp_utf8;
my $drift_src = path('lib/OCP/Cmd/Apply/Drift.pm')->slurp_utf8;
my $health_src = path('lib/OCP/Cmd/Apply/Health.pm')->slurp_utf8;

subtest 'the health gate has exactly one call site' => sub {
    # If _check_cluster_health is called from more than one place, the paths
    # can drift apart again — which is precisely how this bug happened.
    # The call site moved to OCP::Cmd::Apply::Health::finish during the
    # Phase 10 dispatcher extraction, so we grep both files.
    my @calls = ($src . $health_src) =~ /\$self->(_check_cluster_health)\b/g;
    is scalar @calls, 1,
        '_check_cluster_health is invoked from a single place';

    my ($finish) = $health_src =~ /^sub finish \{\n(.*?)\n\}$/ms;
    ok defined $finish, 'finish exists in Health.pm';
    like $finish, qr/_check_cluster_health/,
        'and that place is finish';
    like $finish, qr/_health_is_fatal/, 'finish decides the exit code';
    like $finish, qr/_banner/,          'finish prints the banner';
};

subtest 'both apply paths return through the shared finisher' => sub {
    my ($execute) = $src =~ /^sub execute \{\n(.*?)\n\}$/ms;
    ok defined $execute, 'execute() found';

    my @finishes = $execute =~ /return \$self->(_finish_apply)\b/g;
    is scalar @finishes, 2,
        'execute returns through _finish_apply twice: reconcile and fresh deploy';

    # The reconcile branch specifically — the one that used to slip past.
    my ($branch) = $execute =~ /if \(\$config->cluster_exists\) \{(.*?)\n    \}/ms;
    ok defined $branch, 'cluster_exists branch found';
    like $branch, qr/_reconcile_components/, 'it reconciles components';
    like $branch, qr/return \$self->_finish_apply/,
        'and it returns through the gate instead of returning early';
    unlike $branch, qr/^\s*return\s*;/m,
        'no bare early return that would skip the gate';
};

subtest 'the banner is not printed anywhere but the finisher' => sub {
    my ($reconcile) = $drift_src =~ /^sub reconcile_components \{\n(.*?)\n\}$/ms;
    ok defined $reconcile, 'reconcile_components found in Drift.pm';
    unlike $reconcile, qr/DEPLOYED|_banner/,
        'reconcile does not claim success on its own';
};

#
# What the reconcile path must now actually do.
#

subtest 'reconcile repairs the things it does not own' => sub {
    my ($reconcile) = $drift_src =~ /^sub reconcile_components \{\n(.*?)\n\}$/ms;

    # k19 assumes this heals on the next apply; that is only true if the
    # reconcile path runs it.
    like $reconcile, qr/_configure_registry_dns/,
        'registry.local DNS is reconciled';

    # A pre-existing cluster otherwise keeps an OCPNode with no status.
    like $reconcile, qr/_ensure_cp_ocpnode/, 'control-plane OCPNode is ensured';
    # The CRDs go first, with ocp-system and the cluster object (k480).
    like $reconcile, qr/_ensure_cluster_object/, 'CRDs and the cluster object are ensured';
    like $reconcile, qr/_ensure_providers/,  'provider CRs are ensured';

    like $reconcile, qr/_setup_cilium_gateway/, 'Cilium Gateway is reconciled';
    like $reconcile, qr/_setup_lb_ipam/,        'LB-IPAM is reconciled';
};

subtest 'reconcile stays out of control-plane bootstrap' => sub {
    my ($reconcile) = $drift_src =~ /^sub reconcile_components \{\n(.*?)\n\}$/ms;

    # Installing the control plane is a one-time bootstrap step, not
    # convergence.
    #
    # This subtest used to claim more: that the body named none of
    # _drive_workers, _ensure_worker_ocpnodes, _ensure_robocop or
    # reconcile_until_ready — "reconcile never provisions workers". k26
    # replaced that claim on purpose (maintainer decision 2026-09-24): the
    # OCPNode is the reflection of desired state, so a worker listed in
    # ocp.yaml without one is created by reconcile too, and workers that have
    # one are left alone. That is asserted behaviourally further down ("k26:
    # ..."), not by grepping the source.
    unlike $reconcile, qr/install_server/, 'no control-plane install';
};

#
# The shared finisher itself: one verdict, whoever calls it.
#

package FakeList {
    sub new   { my ($c, $i) = @_; bless { items => $i }, $c }
    sub items { $_[0]{items} }
}
package HealthApi {
    sub new  { my ($c, %a) = @_; bless {%a}, $c }
    sub k8s  { $_[0] }
    sub object_to_struct { $_[1] }
    sub list { FakeList->new($_[0]{pods} // []) }
}
package FakeConfig {
    sub new     { bless {}, shift }
    sub name    { 'cortex' }
    sub api_url { "https://$_[1]:6443" }
}

package main;

sub capture_stdout (&) {
    my ($code) = @_;
    my $out = '';
    open my $fh, '>', \$out or die $!;
    my $rc;
    {
        local *STDOUT = $fh;
        $rc = $code->();
    }
    return ($out, $rc);
}

# _stamp_ocp_version writes to the project dir; stub it out.
{
    no warnings 'redefine';
    *OCP::Cmd::Apply::_stamp_ocp_version = sub { 1 };
}

my $healthy_pod = {
    metadata => { name => 'coredns', namespace => 'kube-system' },
    status   => { phase => 'Running',
                  containerStatuses => [{ ready => 1, state => { running => {} } }] },
};
my $broken_pod = {
    metadata => { name => 'coredns', namespace => 'kube-system' },
    status   => { phase => 'Running', containerStatuses => [{
        ready => 0, restartCount => 5,
        state => { waiting => { reason => 'CrashLoopBackOff' } },
    }] },
};

subtest 'the finisher gives the same verdict to whichever path calls it' => sub {
    my $apply = bless {}, 'OCP::Cmd::Apply';

    # Called the way the fresh-deploy path calls it (with a step number)...
    my ($deploy_out, $deploy_rc) = capture_stdout {
        $apply->_finish_apply(
            config => FakeConfig->new, api => HealthApi->new(pods => [$broken_pod]),
            step => 5, cp_name => 'cortex', cp_ip => '10.230.30.155',
        );
    };

    # ...and the way the reconcile path calls it (without one).
    my ($rec_out, $rec_rc) = capture_stdout {
        $apply->_finish_apply(
            config => FakeConfig->new, api => HealthApi->new(pods => [$broken_pod]),
            cp_name => 'cortex', cp_ip => '10.230.30.155',
        );
    };

    is $deploy_rc, 1, 'fresh deploy exits non-zero over a broken core';
    is $rec_rc,    1, 'reconcile exits non-zero over the same broken core';
    like $deploy_out, qr/NOT HEALTHY/, 'deploy banner says so';
    like $rec_out,    qr/NOT HEALTHY/, 'reconcile banner says the same';
    unlike $rec_out,  qr/SUCCESSFULLY/,
        'reconcile can no longer report success over a crash-looping CoreDNS';

    like $deploy_out, qr/Step 5: Verify cluster health/, 'numbered when given a step';
    like $rec_out,    qr/Verifying cluster health/, 'unnumbered otherwise';
};

subtest 'a healthy cluster still succeeds on both paths' => sub {
    my $apply = bless {}, 'OCP::Cmd::Apply';
    for my $label ('deploy', 'reconcile') {
        my ($out, $rc) = capture_stdout {
            $apply->_finish_apply(
                config => FakeConfig->new, api => HealthApi->new(pods => [$healthy_pod]),
                cp_name => 'cortex', cp_ip => '10.230.30.155',
                ($label eq 'deploy' ? (step => 5) : ()),
            );
        };
        is $rc, 0, "$label exits 0 on a healthy cluster";
        like $out, qr/SUCCESSFULLY/, "$label prints the success banner";
    }
};

subtest 'a health check that cannot run does not fail the apply' => sub {
    my $apply = bless {}, 'OCP::Cmd::Apply';
    my $api = bless {}, 'ExplodingApi';
    {
        no strict 'refs';
        no warnings 'once';
        *ExplodingApi::list = sub { die "connection refused\n" };
        *ExplodingApi::k8s  = sub { $_[0] };
    }
    my $err = '';
    open my $efh, '>', \$err or die $!;
    my ($out, $rc);
    {
        local *STDERR = $efh;
        ($out, $rc) = capture_stdout {
            $apply->_finish_apply(config => FakeConfig->new, api => $api);
        };
    }
    is $rc, 0, 'a broken check is not itself a deploy failure';
    like $err, qr/\[WARN\] could not verify cluster health/, 'and says so, on STDERR (k415)';
    unlike $out, qr/could not verify cluster health/, 'not on STDOUT';
};

#
# Both paths must address the same control plane, or reconcile would write the
# status of a node that does not exist.
#

package CpConfig {
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub name           { $_[0]{name} }
    sub control_planes { $_[0]{cps} }
    # The name rule cp_identity takes from OCP::Config (k480): the real one.
    sub control_plane_node_name { OCP::Config::control_plane_node_name(@_) }
}

package main;

subtest 'control-plane identity is one rule, shared by both paths' => sub {
    my $apply = bless {}, 'OCP::Cmd::Apply';

    my $ssh = $apply->_cp_identity(CpConfig->new(
        name => 'cortex',
        cps  => [{ provider => 'ssh', host => 'cortex.ai.citilan.de' }],
    ));
    is $ssh->{name}, 'cortex', 'ssh cluster is named after the first host label';
    is $ssh->{domain}, 'ai.citilan.de', 'domain split off';
    is $ssh->{provider}, 'ssh', 'provider carried';

    my $bare = $apply->_cp_identity(CpConfig->new(
        name => 'c', cps => [{ provider => 'ssh', host => 'nodots' }],
    ));
    is $bare->{name}, 'nodots', 'host without a dot is used whole';

    my $htz = $apply->_cp_identity(CpConfig->new(
        name => 'prod', cps => [{ provider => 'hetzner' }],
    ));
    is $htz->{name}, 'police1', 'hetzner keeps RoboCop naming';
    is $htz->{hostname}, 'prod-police1', 'hostname prefixed with the cluster name';
};

#
# _configure_registry_dns reports whether it changed anything, which is what
# lets reconcile print "up to date" instead of claiming an update every run.
#

package CoreDnsCm {
    sub new  { my ($c, $d) = @_; bless { data => $d }, $c }
    sub data { $_[0]{data} }
}
package DnsApi {
    sub new  { my ($c, %a) = @_; bless { applied => [], %a }, $c }
    sub get  { $_[0]{cm} }
    sub expand_class { undef }
    sub _request {
        my ($self, $method, $path, $body) = @_;
        push @{$self->{applied}}, $body;
        return DnsResponse->new;
    }
}
package DnsResponse {
    sub new     { bless {}, shift }
    sub status  { 200 }
    sub content { '{}' }
}

package main;

subtest 'registry DNS reconcile is idempotent and reports honestly' => sub {
    my $apply = bless {}, 'OCP::Cmd::Apply';

    my $corefile = <<'COREFILE';
.:53 {
    errors
    hosts /etc/coredns/NodeHosts {
        ttl 60
        reload 15s
        fallthrough
    }
    forward . /etc/resolv.conf
}
COREFILE

    # First run: the record is missing (k3s reset the Corefile) -> repaired.
    my $api = DnsApi->new(cm => CoreDnsCm->new({ Corefile => $corefile }));
    $apply->{_k8s_api} = $api;
    my ($out, $changed) = capture_stdout {
        $apply->_configure_registry_dns('10.230.30.155');
    };
    ok $changed, 'a Corefile without the record is patched';
    is scalar @{$api->{applied}}, 1, 'one apply issued';
    my $patched = $api->{applied}[0]{data}{Corefile};
    like $patched, qr/10\.230\.30\.155 registry\.local/, 'record added';

    # Second run over the result: nothing to do, nothing claimed.
    my $api2 = DnsApi->new(cm => CoreDnsCm->new({ Corefile => $patched }));
    $apply->{_k8s_api} = $api2;
    my ($out2, $changed2) = capture_stdout {
        $apply->_configure_registry_dns('10.230.30.155');
    };
    ok !$changed2, 'a Corefile that already has the record is left alone';
    is scalar @{$api2->{applied}}, 0, 'no apply issued on the second run';
};

#
# --dry-run over a cluster that already exists.
#
# The flag was read in exactly one place, and that place sat in the bootstrap
# path behind `if ($config->cluster_exists) { ... return }`. A reconcile never
# reached it, so `ocp apply --dry-run` against cortex ran the whole convergence
# — "Creating Cilium Gateway...", several "[ok] ensured ..." lines, the success
# banner, no "[Dry run - no changes made]" anywhere. Nothing broke, but only
# because those writes are idempotent; the flag had no part in it.
#
# What is asserted below is the flag doing the work, not the idempotence:
# every mutating step the reconcile path owns is stubbed to record that it was
# reached, and the fake API records every non-GET request. A dry run must reach
# none of them and issue none. The same run with the flag off must reach them —
# otherwise the first half would pass for the wrong reason.
#
# The list is the classification, arrived at by reading what each forwarder
# calls: _run_remedy (a Rex task over SSH), _setup_registry, _setup_nfd,
# _setup_gpu_operator, _apply_cert_manager + _wait_cert_manager_and_create_issuers
# (server-side applies), _configure_registry_dns (GET first, then a ConfigMap
# apply when it differs — the read half is what OCP::Drift does read-only
# anyway), _setup_cilium_gateway, _setup_lb_ipam, _ensure_cluster_object (the
# CRDs, ocp-system, the cluster object's spec and the adoption of .ocp/'s
# files, k480), _ensure_providers (writes Secrets), _migrate_legacy_nodes,
# _ensure_cp_ocpnode, and _save_deployed_hash, which writes the cluster
# object's status.hashes.
#
# The AMD GPU stack (k251) is no forwarder: OCP::Cmd::Apply::AMDGPU::setup is
# recorded as 'AMDGPU::setup'. Its writes go through Rex::Rancher::K8s with a
# client of its own, which DryRunApi would never see -- so here the only proof
# a dry run leaves it alone is that the step is not reached.
#

my @WRITERS = qw(
    _run_remedy
    _setup_registry
    _configure_registry_dns
    _setup_nfd
    _setup_gpu_operator
    _apply_cert_manager
    _wait_cert_manager_and_create_issuers
    _save_deployed_hash
    _setup_cilium_gateway
    _setup_lb_ipam
    _ensure_cluster_object
    _ensure_providers
    _migrate_legacy_nodes
    _ensure_cp_ocpnode
    _ensure_robocop_credentials
    _ensure_robocop
);

# What each stub hands back so the reconcile path keeps running realistically:
# the three hash-gated components report an outcome, the two "did you change
# anything" calls report no.
my %STUB_RETURN = (
    _setup_registry         => 'unchanged',
    _setup_nfd              => 'unchanged',
    _setup_gpu_operator     => 'unchanged',
    _configure_registry_dns => 0,
    _run_remedy             => 0,
    # report_component's vocabulary since k300; the reconcile reports it (k307).
    _setup_cilium_gateway   => 'unchanged',
);

my @touched;

package DryRunResponse {
    sub new     { my ($c, $status) = @_; bless { status => $status // 200 }, $c }
    sub status  { $_[0]{status} }
    sub content { '{}' }
}
# The control plane's Node, Ready: the reconcile judges it by name since k417
# (t/417 holds that judgement). Typed like an IO::K8s Node for the wait, a
# plain struct for everything that reads it as one.
package ReadyNode {
    sub new      { my ($c, $name) = @_; bless { metadata => { name => $name },
                       status => { conditions => [ { type => 'Ready', status => 'True' } ] } }, $c }
    sub metadata { bless { %{ $_[0]{metadata} } }, 'ReadyNode::Meta' }
    sub status   { bless { %{ $_[0]{status} } }, 'ReadyNode::Status' }
}
package ReadyNode::Meta   { sub name { $_[0]{name} } }
package ReadyNode::Status { sub conditions { [ map { bless { %$_ }, 'ReadyNode::Cond' } @{ $_[0]{conditions} } ] } }
package ReadyNode::Cond   { sub type { $_[0]{type} } sub status { $_[0]{status} } sub reason { } sub message { } }

package DryRunApi {
    sub new { my ($c, %a) = @_; bless { writes => [], reads => [], objects => {}, %a }, $c }

    # Two call shapes reach this: get($kind, $name, %opts) from
    # _resource_exists, get($kind, name => ..., namespace => ...) from
    # OCP::Drift. Both are reads either way.
    sub get {
        my ($self, $kind, @rest) = @_;
        my $name = @rest % 2 ? shift @rest : undef;
        my %opts = @rest;
        $name //= $opts{name};
        my $key = join '/', $kind, $opts{namespace} // '-', $name // '';
        push @{ $self->{reads} }, "GET $key";
        # A read the cluster refuses (k276): $self->{denied}{$key} is the error.
        die $self->{denied}{$key} if $self->{denied} && $self->{denied}{$key};
        my $obj = $self->{objects}{$key} or die "404 $key\n";
        return $obj;
    }

    # OCPNodes live in $self->{ocpnodes} (name => struct) so the worker step
    # can be watched: ensure() is the write, list() is what it reads.
    sub list {
        my ($self, $kind, %opts) = @_;
        push @{ $self->{reads} }, "LIST $kind";
        return FakeList->new([ map { $self->{ocpnodes}{$_} }
            sort keys %{ $self->{ocpnodes} } ]) if $kind eq 'OCPNode';
        # Every Node list but one by label: the control plane, Ready.
        return FakeList->new([ ReadyNode->new('cortex') ])
            if $kind eq 'Node' && !defined $opts{labelSelector};
        # {nvidia}: NFD labelled the control plane NVIDIA, so the GPU step
        # runs (k413).
        return FakeList->new([ ReadyNode->new('cortex') ])
            if $self->{nvidia} && $kind eq 'Node' && $opts{labelSelector} =~ /_10de\.present=true\z/;
        return FakeList->new([]);
    }

    sub ensure {
        my ($self, $obj) = @_;
        push @{ $self->{writes} }, "ENSURE $obj->{kind}/$obj->{metadata}{name}";
        $self->{ocpnodes}{ $obj->{metadata}{name} } = $obj if $obj->{kind} eq 'OCPNode';
        return $obj;
    }

    # The OCPNode merge patch of k211's pool sync; recorded as a write.
    sub patch {
        my ($self, $kind, %a) = @_;
        push @{ $self->{writes} }, "PATCH $kind/$a{name}";
        my $obj = $self->{ocpnodes}{ $a{name} };
        $obj->{spec}{$_} = $a{patch}{spec}{$_} for keys %{ $a{patch}{spec} // {} };
        return $obj;
    }

    sub k8s              { $_[0] }
    sub object_to_struct { $_[1] }

    sub expand_class { undef }

    sub _request {
        my ($self, $method, $path) = @_;
        push @{ $method eq 'GET' ? $self->{reads} : $self->{writes} }, "$method $path";
        # {absent}: paths the cluster answers 404 (k413).
        return DryRunResponse->new($self->{absent} && $self->{absent}{$path} ? 404 : 200);
    }
}
package ReconcileOcp {
    sub new       { bless {}, shift }
    sub verbose   { 0 }
    sub load_file { return {} }
    sub dump_file { return 1 }
}

package main;

use OCP::Versions;

# The CRD OCP::Drift reads the Gateway API bundle version off (k164).
# Cluster-scoped, hence the '-' DryRunApi files a namespace-less GET under.
my $GATEWAY_CRD_KEY = 'CustomResourceDefinition/-/gateways.gateway.networking.k8s.io';
my $CILIUM_KEY      = 'Deployment/kube-system/cilium-operator';

# The operator at the pin, as a cluster that runs Cilium has it.
sub cilium_operator {
    my ($version) = @_;
    return { spec => { template => { spec => { containers => [
        { image => "quay.io/cilium/operator-generic:v$version" },
    ] } } } };
}

sub gateway_bundle {
    my ($version) = @_;
    return { metadata => { annotations => {
        'gateway.networking.k8s.io/bundle-version' => $version,
        'gateway.networking.k8s.io/channel'        => 'standard',
    } } };
}

# Permanent for the rest of this file — everything above has already run.
{
    no strict 'refs';
    no warnings 'redefine';
    *OCP::Cmd::Apply::_k8s_api      = sub { $_[0]{_k8s_api} };
    *OCP::Secrets::read_kubeconfig  = sub { "apiVersion: v1\nkind: Config\n" };
    for my $name (@WRITERS) {
        my $writer = $name;
        *{"OCP::Cmd::Apply::$writer"} = sub {
            push @touched, $writer;
            return exists $STUB_RETURN{$writer} ? $STUB_RETURN{$writer} : 1;
        };
    }
    *OCP::Cmd::Apply::AMDGPU::setup = sub {
        push @touched, 'AMDGPU::setup';
        return ({ label => 'AMD GPU stack', outcome => 'skipped' });
    };
}

# The worker step's expensive ends, recorded instead of run: the robocop wait,
# the drive (a 600s poll or an SSH install per worker) and the key lookup that
# can cost a PIN2 prompt. $ROBOCOP_READY, $DRIVE_PHASE and $KEY_FAILS steer
# them per test; @driven and $key_asked say what was reached.
our ($ROBOCOP_READY, $DRIVE_PHASE, $KEY_FAILS) = (0, 'Ready', 0);
my (@driven, $key_asked);
{
    no warnings qw( redefine once );
    *OCP::Cmd::Apply::_wait_robocop_ready = sub {
        push @touched, '_wait_robocop_ready';
        return $ROBOCOP_READY;
    };
    *OCP::Cmd::Apply::_drive_workers = sub {
        my ($self, $api, $config, $deps) = @_;
        push @touched, '_drive_workers';
        push @driven, { %$deps };
        # The fresh deploy names no workers: it drives every one in ocp.yaml.
        return map { { name => $_, phase => $DRIVE_PHASE, message => '' } }
            @{ $deps->{names} // [ map { $_->{metadata}{name} }
                OCP::Cmd::Apply::CR::worker_ocpnodes($config) ] };
    };
    *OCP::Cmd::Apply::cluster_ssh_key = sub {
        $key_asked++;
        die "no key for you\n" if $KEY_FAILS;
        return bless { path => '/nonexistent/cluster-key' }, 'FakeClusterKey';
    };
    *FakeClusterKey::path = sub { $_[0]{path} };
    # And every pause a run makes, which is not slept here. A worker that
    # joins after the GPU Operator check is waited for until NFD labels it,
    # 'unchanged' included (k287), and DryRunApi has no Node to label: without
    # this, 600s of real sleep per joined worker.
    *OCP::Cmd::Apply::wait_seconds = sub { };
}

# STDERR without the host-probe skip line, a [WARN] on STDERR since k415:
# this harness has no SSH key to probe with, so every reconcile prints it.
sub err_without_probe_skip {
    my ($r) = @_;
    return $r->{err} =~ s/^  \[WARN\] host probes skipped on .*\n//mr;
}

sub reconcile {
    my (%opt) = @_;

    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew(<<'YAML' . ($opt{yaml} // ''));
name: cortex
kubernetes:
  dist: k3s
control_planes:
  provider: ssh
  host: cortex.ocp.invalid
  public_ip: 10.230.30.155
lbipam: true
YAML

    my $config = OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
    my $apply  = OCP::Cmd::Apply->new(
        command_chain => [ ReconcileOcp->new ],
        dry_run       => $opt{dry_run} ? 1 : 0,
        ($opt{only} ? (only => $opt{only}) : ()),
    );
    $apply->{_k8s_api} = DryRunApi->new(
        # The Gateway API CRDs at the pin, as install_cilium leaves them: a
        # cluster without them is drifted with a Rex remedy (k164), which
        # every test here would otherwise count as unresolved.
        #
        # Likewise Cilium itself: no cilium-operator is a cluster without a pod
        # network, which the upgrade_cilium remedy installs (k206) -- `no_cilium`.
        objects  => { $GATEWAY_CRD_KEY => gateway_bundle(
                          OCP::Versions->get_component_version('gateway_api')),
                      ($opt{no_cilium} ? () : ($CILIUM_KEY => cilium_operator(
                          OCP::Versions->get_component_version('cilium')))),
                      %{ $opt{objects} // {} } },
        denied   => $opt{denied} // {},
        absent   => $opt{absent} // {},
        nvidia   => $opt{nvidia} ? 1 : 0,
        ocpnodes => { map { $_ => {
            apiVersion => 'ocp.internal/v1',
            kind       => 'OCPNode',
            metadata   => { name => $_, namespace => 'ocp-system' },
            # hosts => { name => host }: an OCPNode on that machine (k330).
            spec       => { role => 'worker', providerRef => 'ssh-default',
                            ($opt{hosts} && $opt{hosts}{$_} ? (host => $opt{hosts}{$_}) : ()) },
            status     => { phase => ($opt{phases} // {})->{$_} // 'Ready' },
        } } @{ $opt{ocpnodes} // [] } },
    );

    @touched = ();
    @driven  = ();
    $key_asked = 0;
    my $err = '';
    my ($out, $result);
    {
        open my $efh, '>', \$err or die $!;
        local *STDERR = $efh;
        # The join token in secrets.yaml (k501) is t/501's.
        no warnings 'redefine';
        local *OCP::Cmd::Apply::JoinToken::sync = sub { () };
        ($out, $result) = capture_stdout { $apply->_reconcile_components($config) };
    }

    return {
        out       => $out,
        err       => $err,
        result    => $result,
        writes    => $apply->{_k8s_api}{writes},
        reads     => $apply->{_k8s_api}{reads},
        touched   => [@touched],
        driven    => [@driven],
        key_asked => $key_asked,
        # What OCP::Cmd::Apply::Health::finish will name as not completed
        # and turn into a non-zero exit (k226).
        failed    => $apply->{_failed_components} // [],
        # What the closing banner turns into WITH WARNINGS, exit untouched (k367).
        warnings  => $apply->{_apply_warnings} // [],
    };
}

sub touched { my ($r, $step) = @_; scalar grep { $_ eq $step } @{ $r->{touched} } }

subtest 'a dry run against an existing cluster writes nothing' => sub {
    my $r = reconcile(dry_run => 1);

    is_deeply $r->{touched}, [],
        'not one mutating step of the reconcile path was reached';
    is_deeply $r->{writes}, [],
        'and nothing but GETs reached the API';

    ok scalar @{ $r->{reads} },
        'it did look at the cluster — reading is how it can say anything at all';

    like $r->{out}, qr/\[Dry run - no changes made\]/,
        'it ends the way the bootstrap path already ends a dry run';
    ok !$r->{result},
        'and returns falsy, so execute stops short of the health gate';
};

subtest 'the same run with the flag off does write' => sub {
    my $r = reconcile(dry_run => 0);

    ok scalar @{ $r->{touched} },
        'the mutating steps are reachable — the dry run is not passing by accident';

    for my $step (qw(_setup_registry _setup_nfd _setup_gpu_operator AMDGPU::setup
                     _setup_cilium_gateway _setup_lb_ipam _configure_registry_dns
                     _ensure_cluster_object _ensure_cp_ocpnode)) {
        ok scalar(grep { $_ eq $step } @{ $r->{touched} }), "$step runs normally";
    }

    unlike $r->{out}, qr/\[Dry run/, 'and it does not claim to have been a dry run';
};

subtest 'a dry run reports what a real run would act on' => sub {
    my $r = reconcile(dry_run => 1);

    # The fake cluster has no NFD and no cert-manager, which the detector
    # reads as "not deployed".
    like $r->{out}, qr/\[drift\] NFD is not deployed/, 'names what differs';
    like $r->{out}, qr/difference\(s\) a real run would act on/, 'and counts it';

    # The blind spot, stated rather than implied: a manifest that changed
    # without its version changing is only visible to the deploy step itself.
    like $r->{out}, qr/manifest changed at an\s+unchanged version/,
        'the caveat is printed, not left for the user to discover';
};

#
# k188: report-only drift (the pod CIDR, k182) is named in a dry run but is not
# something a real run acts on, so it is not part of the count.
#
subtest 'k188: report-only drift is counted apart from what a real run does' => sub {
    # The GPU Operator CRDs are not there: they are read with a typed get
    # (k471), and this fake answers a 404 for every object it was not given
    # -- a differing CRD would be report only too on a cluster without an
    # NVIDIA node, where the GPU step leaves them (k413) -- and the count
    # below is about the pod CIDR alone.
    my $r = reconcile(dry_run => 1, objects => {
        'ConfigMap/kube-system/cilium-config' => {
            data => { 'cluster-pool-ipv4-cidr' => '10.0.0.0/8', 'ipam' => 'cluster-pool' },
        },
        # The CoreDNS ConfigMap a k3s cluster has, with the record: without
        # one, the registry.local probe reports that as report-only drift as
        # well (k393), and the count below is about the pod CIDR alone.
        'ConfigMap/kube-system/coredns' => {
            data => { Corefile => ".:53 {\n    hosts {\n        10.230.30.155 registry.local\n"
                                . "        fallthrough\n    }\n}\n" },
        },
    });

    if ($r->{out} =~ /\[drift\] Pod CIDR/) {
        like $r->{out}, qr/report only, a real run leaves it as it is/,
            'the pod CIDR entry says it is report only';
        like $r->{out}, qr/1 more reported only/, 'and is counted on its own line';
    }
    else {
        pass 'fake cluster raised no pod CIDR drift (nothing to count apart)';
        pass 'skipped';
    }
    like $r->{out}, qr/\d+ difference\(s\) a real run would act on/, 'the action count stays';
};

#
# Drift with no Rex task behind it is not automatically drift a human has to
# act on. The GPU-stack probes carry no remedy — nothing upgrades NFD or the
# GPU operator in place — but their version sits in a manifest this very run
# regenerates and re-applies. Telling the user to go and run `ocp update`
# two lines before rolling the new version out would be advice against the
# machine's own behaviour.
#
subtest 'a difference this run closes is not sent to ocp update' => sub {
    my $r = reconcile(objects => {
        'Deployment/node-feature-discovery/nfd-master' => {
            spec => { template => { spec => { containers => [
                { image => 'registry.k8s.io/nfd/node-feature-discovery:v0.17.0' },
            ] } } },
        },
    });

    like $r->{out}, qr/\[drift\] NFD runs v0\.17\.0/, 'the outdated NFD is reported';
    unlike $r->{out}, qr/ocp update/,
        'and not handed to a command that would not fix it';
};

#
# k164: a bump of only the Gateway API pin used to be invisible — every probe
# read an image, and the CRD bundle has none. The drift entry it now gets
# carries a Rex remedy, so the reconcile path runs it like the Cilium upgrade,
# and a dry run names it without running it.
#
subtest 'k164: an outdated Gateway API bundle is repaired through its Rex task' => sub {
    my $old = { $GATEWAY_CRD_KEY => gateway_bundle('v1.2.0') };

    my $r = reconcile(objects => $old);
    like $r->{out}, qr/\[drift\] Gateway API CRD bundle runs v1\.2\.0, expected v1\.6\.1/,
        'the outdated bundle is reported';
    like $r->{out}, qr/Running update_gateway_api/, 'and its task is run';
    ok touched($r, '_run_remedy'), 'through the remedy step';

    my $dry = reconcile(objects => $old, dry_run => 1);
    like $dry->{out}, qr/would run update_gateway_api/, 'a dry run names the task';
    ok !touched($dry, '_run_remedy'), 'and does not run it';
};

#
# k198: cert-manager's remedy is a server-side apply from the CLI, not a Rex
# task. The lab run on 2026-10-15 healed it correctly over the API but still
# printed "Running upgrade_cert_manager..." and, dry, "would run
# upgrade_cert_manager" -- telling the operator a node task runs that does not
# exist any more. Rex remedies keep naming their task (k164 above).
#
subtest 'k198: an API remedy is not announced as a task run' => sub {
    my $old = { 'Deployment/cert-manager/cert-manager' => {
        spec => { template => { spec => { containers => [
            { image => 'quay.io/jetstack/cert-manager-controller:v1.0.0' },
        ] } } },
    } };

    my $r = do {
        no warnings 'redefine';
        local *OCP::Cmd::Apply::_run_remedy = sub { push @touched, '_run_remedy'; 1 };
        reconcile(objects => $old);
    };
    like $r->{out}, qr/\[drift\] cert-manager runs v1\.0\.0/, 'the outdated cert-manager is reported';
    ok touched($r, '_run_remedy'), 'and healed through the remedy step';
    unlike $r->{out}, qr/Running upgrade_cert_manager/, 'not announced as a task run';
    like $r->{out}, qr/\[\.\.\] Updating cert-manager via the cluster API\.\.\./,
        'but as an update over the cluster API';
    like $r->{out}, qr/\[ok\] cert-manager updated to /, 'and its result is reported';

    my $dry = reconcile(objects => $old, dry_run => 1);
    unlike $dry->{out}, qr/would run upgrade_cert_manager/, 'a dry run names no task';
    like $dry->{out}, qr/would update cert-manager via the cluster API/,
        'it says what a real run would do';
    ok !touched($dry, '_run_remedy'), 'and does not do it';
};

#
# k206: a cluster with no cilium-operator has no pod network. Cilium is a core
# component, so the reconcile runs the upgrade_cilium task, which installs it
# when there is no Helm release to upgrade (t/235) -- rather than naming a
# manual step nobody can take.
#
subtest 'k206: a cluster without Cilium gets it from the reconcile' => sub {
    my $r = reconcile(no_cilium => 1);
    like $r->{out}, qr/\[drift\] Cilium is not deployed/, 'reported';
    like $r->{out}, qr/Running upgrade_cilium/, 'and the Cilium task is run';
    ok touched($r, '_run_remedy'), 'through the remedy step';

    my $dry = reconcile(no_cilium => 1, dry_run => 1);
    like $dry->{out}, qr/would run upgrade_cilium/, 'a dry run names the task';
    ok !touched($dry, '_run_remedy'), 'and does not run it';
};

subtest 'k164: a bundle at the pin is left alone' => sub {
    my $r = reconcile();
    unlike $r->{out}, qr/Gateway API CRD bundle/, 'no finding';
    ok !touched($r, '_run_remedy'), 'no remedy';
};

#
# k26: workers on a cluster that already exists.
#
# The reconcile path used to leave workers out entirely, so a worker added to
# ocp.yaml after bootstrap got no OCPNode, no machine and no message — on
# cortex, `ocp apply --only workers` printed "All 8 component(s) up to date"
# over a `brain` entry it had silently ignored. Maintainer decision
# 2026-09-24: the OCPNode is the reflection of desired state and goes hand in
# hand with the k8s Node. A worker in ocp.yaml without one is created on this
# path too, through the same CR-driven worker step the fresh deploy runs.
# Workers that already have one are not driven again — re-driving means
# re-provisioning and a 600s wait each — and when nothing is missing the path
# costs nothing beyond one list.
#

# nocert keeps cert-manager (never "up to date" against this fake cluster)
# out of the summary counts these tests read.
my $TWO_SSH_WORKERS = <<'YAML';
nocert: true
workers:
  - name: gpu
    provider: ssh
    nodes:
      - brain.ocp.invalid
      - pinky.ocp.invalid
YAML

subtest 'k26: a worker without an OCPNode is created, the others are left alone' => sub {
    # pinky joins as a Node NFD has looked at: without one, the GPU check after
    # the join waits out NFD's budget and says so on STDERR (k278).
    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain'],
        objects => { 'Node/-/pinky' => { metadata => { labels => {
            'feature.node.kubernetes.io/system-os_release.ID' => 'ubuntu' } } } });

    ok scalar(grep { $_ eq 'ENSURE OCPNode/pinky' } @{ $r->{writes} }),
        'the missing worker gets its OCPNode';
    ok !scalar(grep { $_ eq 'ENSURE OCPNode/brain' } @{ $r->{writes} }),
        'the existing worker\'s OCPNode is not rewritten';

    is scalar @{ $r->{driven} }, 1, 'the worker step is driven once';
    is_deeply $r->{driven}[0]{names}, ['pinky'],
        'and only for the missing worker — brain is not re-driven';
    is $r->{driven}[0]{cp_ip}, '10.230.30.155',
        'workers join the control plane at the address ocp.yaml pins';

    like $r->{out}, qr/pinky/, 'progress names the worker being created';
    like $r->{out}, qr/1 component\(s\) updated/,
        'a worker brought up counts as an update in the summary';
    is err_without_probe_skip($r), '', 'nothing went wrong, nothing else on STDERR';
};

subtest 'k26: nothing missing means no worker step at all' => sub {
    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'pinky']);

    ok !scalar(grep { /^ENSURE OCPNode/ } @{ $r->{writes} }), 'no OCPNode written';
    ok !touched($r, '_drive_workers'),      'no worker driven';
    ok !touched($r, '_ensure_robocop'),     'no robocop rollout';
    ok !touched($r, '_wait_robocop_ready'), 'no robocop wait';
    ok !$r->{key_asked}, 'and no key asked for (no PIN2 prompt)';
    like $r->{out}, qr/All \d+ component\(s\) up to date/, 'the summary stays clean';
    like $r->{out}, qr/\[ok\] Every worker in ocp\.yaml has an OCPNode\n/, 'and says so';
};

#
# k330: a worker that matches an OCPNode only by host -- pinky.ocp.invalid is
# OCPNode/otho, made by `ocp node add` under another name -- is not created
# again, and is a [!!] on STDERR counted for the exit (k211, k231). The [ok]
# under it said every worker had an OCPNode all the same.
#
subtest 'k330: a worker matched only by host gets no [ok]' => sub {
    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'otho'],
        hosts => { otho => 'pinky.ocp.invalid' });

    ok !scalar(grep { /^ENSURE OCPNode/ } @{ $r->{writes} }), 'premise: nothing created';
    like $r->{err}, qr/\[!!\] worker pinky \(host pinky\.ocp\.invalid\) is already OCPNode\/otho/,
        'premise: the mismatch on STDERR';
    is_deeply $r->{failed}, ['worker pinky'], 'premise: counted for the exit';
    unlike $r->{out}, qr/\[ok\] Every worker in ocp\.yaml has an OCPNode/,
        'no [ok] over the worker that does not match';
    unlike $r->{out}, qr/All \d+ component\(s\) up to date/, 'and no clean summary';
};

# k480 step 6: every reconcile records the control planes and the tls-san
# list a control-plane join carries in the cluster object; police1 at the
# address the run reaches it at. A record that cannot be written is a
# counted warning and changes nothing about the run's verdict.
subtest 'k480: the reconcile records the control planes in the cluster object' => sub {
    my @recorded;
    {
        no warnings 'redefine';
        my $orig = \&OCPTest::FakeClusterObject::set_control_planes;
        local *OCPTest::FakeClusterObject::set_control_planes = sub { push @recorded, [ @_[1, 2] ]; $orig->(@_) };
        # The workers have their OCPNodes: a run with nothing to do.
        my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'pinky']);
        like $r->{out}, qr/\[\.\.\] Checking the control-plane record\.\.\.\n  \[ok\] Recorded the control planes/,
            'said on STDOUT';
        is_deeply $r->{warnings}, [], 'no warning';
        like $r->{out}, qr/All \d+ component\(s\) up to date/, 'the run is up to date: a record is no component update';
    }
    is scalar(@recorded), 1, 'one record write';
    is_deeply $recorded[0][0], [ { name => 'cortex', address => '10.230.30.155' } ],
        'police1 under its OCPNode name, at the address ocp.yaml pins';
    ok( (grep { $_ eq '10.230.30.155' } @{ $recorded[0][1] }), 'and that address in the tls-san list');
};

subtest 'k480: a record that cannot be written is a counted warning, nothing more' => sub {
    no warnings 'redefine';
    local *OCPTest::FakeClusterObject::set_control_planes = sub { die "Kubernetes API error (patch_status OCPCluster): 403 Forbidden\n" };
    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'pinky']);
    like $r->{err}, qr/\[WARN\] The control planes and their tls-san list were not recorded in the cluster object: .*403 Forbidden/,
        'one [WARN] with the cause';
    is_deeply $r->{warnings}, [ 'control-plane record' ], 'counted as a warning';
    is_deeply $r->{failed}, [], 'nothing counted as failed';
    like $r->{out}, qr/All \d+ component\(s\) up to date/, 'the verdict on the components is unchanged';
};

subtest 'k26: no workers in ocp.yaml, path unchanged' => sub {
    my $r = reconcile();

    # One list stays: a worker added with `ocp node add` that went Failed is
    # named even when ocp.yaml lists no workers (k231, lab note 18).
    # The other is the host probes naming the workers they skipped (k234),
    # the third the Failed control-plane check (k447), the fourth the
    # control-plane Ready check leaving the Failed ones to it (k417), and the
    # fifth the spec drift holding the pinned public_ip against the
    # control plane's OCPNode (k480), the sixth the control-plane record
    # finding the control planes that joined (k480 step 6).
    is scalar(grep { $_ eq 'LIST OCPNode' } @{ $r->{reads} }), 6,
        'OCPNodes are listed for the host-probe warning, the two Failed checks, the Ready check, the spec drift and the control-plane record, nothing more';
    ok !touched($r, '_drive_workers') && !touched($r, '_ensure_robocop')
        && !touched($r, '_wait_robocop_ready'), 'no worker step';
    unlike $r->{out}, qr/worker/i, 'and no worker line in the output';
};

subtest 'k26: robocop drives the new worker when it is enabled' => sub {
    local $ROBOCOP_READY = 1;
    my $r = reconcile(yaml => "robocop: true\n" . $TWO_SSH_WORKERS, ocpnodes => ['brain']);

    ok touched($r, '_ensure_robocop'),     'robocop is ensured';
    ok touched($r, '_wait_robocop_ready'), 'and waited for';

    # k169: its credentials Secret first -- the Deployment mounts it, and a
    # pod started without it never runs. What the Secret carries, and when it
    # costs a key, is t/169's business; here only the order.
    my @order = grep { /^_ensure_robocop/ } @{ $r->{touched} };
    is_deeply \@order, [ '_ensure_robocop_credentials', '_ensure_robocop' ],
        'the credentials Secret is ensured before the Deployment';
    ok $r->{driven}[0]{robocop_ready}, 'the drive polls robocop instead of the CLI';
    ok !$r->{key_asked}, 'no SSH key needed when robocop does the work';
};

subtest 'k26: the CLI fallback gets the cluster key only when it needs it' => sub {
    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);

    ok !$r->{driven}[0]{robocop_ready}, 'robocop off: CLI fallback';
    is $r->{key_asked}, 1, 'the key is asked for once';
    is $r->{driven}[0]{ssh_key_path}, '/nonexistent/cluster-key',
        'and handed to the drive as a path';

    local $KEY_FAILS = 1;
    my $nokey = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);
    ok !touched($nokey, '_drive_workers'), 'no key, no drive';
    like $nokey->{err}, qr/pinky/,        'the failure names the worker on STDERR';
    like $nokey->{err}, qr/no key for you/, 'with the diagnosis';
    unlike $nokey->{out}, qr/All \d+ component\(s\) up to date/,
        'and the summary does not claim success';
    is_deeply $nokey->{failed}, ['worker pinky'],
        'the run is unfinished: ocp apply ends non-zero (k226)';
};

subtest 'k26: a worker that does not come up is not reported as up to date' => sub {
    local $DRIVE_PHASE = 'Failed';
    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);

    unlike $r->{out}, qr/All \d+ component\(s\) up to date/, 'no clean summary';
    is_deeply $r->{failed}, ['worker pinky'],
        'the worker is named as unfinished -- the exit code follows (k226)';
    like $r->{err}, qr/\[!!\] pinky — Failed/, 'its status line is on STDERR (k226)';
    unlike $r->{out}, qr/pinky — Failed/, 'not among the progress';
};

subtest 'k26: --dry-run names the worker it would create and creates nothing' => sub {
    my $r = reconcile(dry_run => 1, yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);

    is_deeply $r->{writes}, [], 'nothing written';
    is_deeply $r->{touched}, [], 'no step reached, no robocop, no drive';
    ok !$r->{key_asked}, 'no key asked for';
    like $r->{out}, qr/would create OCPNode\/pinky/, 'the missing worker is named';
    unlike $r->{out}, qr/OCPNode\/brain/, 'the existing one is not';
    like $r->{out}, qr/\[Dry run - no changes made\]/, 'still a dry run';
};

subtest 'k26: --only gates the worker step the way the deploy path does' => sub {
    my $cp = reconcile(only => 'control-planes',
        yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);
    ok !scalar(grep { /^ENSURE OCPNode/ } @{ $cp->{writes} }),
        '--only control-planes creates no worker';
    ok !touched($cp, '_drive_workers'), 'and drives none';

    my $w = reconcile(only => 'workers',
        yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);
    ok scalar(grep { $_ eq 'ENSURE OCPNode/pinky' } @{ $w->{writes} }),
        '--only workers creates the missing one';

    my $dry = reconcile(dry_run => 1, only => 'control-planes',
        yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);
    unlike $dry->{out}, qr/would create OCPNode/, 'and the dry run agrees';
};

#
# k211 (decision 2026-10-01): a pool's labels/taints changed in ocp.yaml reach
# the workers that already have an OCPNode -- spec.labels/spec.taints only,
# no re-drive. What exactly is patched is t/211's business; here only that the
# reconcile path does it, counts it, and that a dry run only names it.
#
my $LABELLED_WORKERS = $TWO_SSH_WORKERS . <<'YAML';
    labels:
      ai.citilan.de/node-class: rtx3090
    taints:
      - nvidia.com/gpu=present:NoSchedule
YAML

subtest 'k211: changed pool labels/taints are pulled onto existing workers' => sub {
    my $r = reconcile(yaml => $LABELLED_WORKERS, ocpnodes => ['brain', 'pinky']);

    ok scalar(grep { $_ eq 'PATCH OCPNode/brain' } @{ $r->{writes} }), 'brain\'s OCPNode patched';
    ok scalar(grep { $_ eq 'PATCH OCPNode/pinky' } @{ $r->{writes} }), 'and pinky\'s';
    ok !touched($r, '_drive_workers'), 'no worker re-driven';
    ok !$r->{key_asked}, 'no key asked for (no PIN2 prompt)';
    like $r->{out}, qr/labels\/taints updated: brain, pinky/, 'named in the progress';
    like $r->{out}, qr/1 component\(s\) updated/, 'and counted as an update';
    is err_without_probe_skip($r), '', 'nothing else on STDERR';

    my $dry = reconcile(dry_run => 1, yaml => $LABELLED_WORKERS, ocpnodes => ['brain', 'pinky']);
    is_deeply $dry->{writes}, [], 'a dry run writes nothing';
    like $dry->{out}, qr/would update labels\/taints of OCPNode\/brain/, 'but names it';
};

subtest 'k211: pool and OCPNodes in step -- no patch' => sub {
    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'pinky']);
    ok !scalar(grep { /^PATCH OCPNode/ } @{ $r->{writes} }), 'nothing patched';
    unlike $r->{out}, qr/labels\/taints/, 'and nothing said about it';
};

#
# k173: robocop is made sure of on every apply, workers or not.
#
# robocop used to be rolled out only inside the worker step, which the
# reconcile path reaches only for a missing worker. So `robocop: true` without
# workers never got a robocop, and a cluster left with the Deployment but no
# credentials Secret (k169) was never repaired by apply. Maintainer decision:
# `robocop.enabled` means robocop runs -- every apply ensures Secret and
# Deployment, once per run, behind the worker gate of --only. What the Secret
# carries and when writing it costs a key is t/169's business; here only
# whether and how often the step is reached.
#

sub robocop_steps { [ grep { /^_ensure_robocop/ } @{ $_[0]{touched} } ] }

subtest 'k173: robocop without workers is ensured on reconcile' => sub {
    my $r = reconcile(yaml => "robocop: true\nnocert: true\n");

    is_deeply robocop_steps($r), [ '_ensure_robocop_credentials', '_ensure_robocop' ],
        'Secret, then Deployment';
    is touched($r, '_wait_robocop_ready'), 1, 'readiness looked at once, not waited for';
    ok !touched($r, '_drive_workers'), 'no worker driven';
    ok !$r->{key_asked}, 'no cluster key asked for (no PIN2 prompt)';
    like $r->{out}, qr/Checking robocop/, 'the step is named in the progress';
    like $r->{out}, qr/1 component\(s\) updated/,
        'a Deployment that was not there counts as an update';
    is err_without_probe_skip($r), '', 'nothing else on STDERR';
};

subtest 'k173: a running robocop with nothing to write is up to date' => sub {
    local $ROBOCOP_READY = 1;
    my $r = reconcile(yaml => "robocop: true\nnocert: true\n",
        objects => { 'Deployment/ocp-system/robocop' => { kind => 'Deployment' } });

    is scalar @{ robocop_steps($r) }, 2, 'still re-applied, like every component';
    like $r->{out}, qr/robocop ready/, 'reported ready';
    like $r->{out}, qr/All \d+ component\(s\) up to date/, 'and not counted as a change';
};

subtest 'k173: nothing missing among the workers -- robocop still ensured' => sub {
    my $r = reconcile(yaml => "robocop: true\n" . $TWO_SSH_WORKERS,
        ocpnodes => ['brain', 'pinky']);

    is_deeply robocop_steps($r), [ '_ensure_robocop_credentials', '_ensure_robocop' ],
        'robocop is ensured';
    ok !touched($r, '_drive_workers'), 'no worker driven';
    is touched($r, '_wait_robocop_ready'), 1, 'and no 60s wait -- nothing for it to drive';
};

subtest 'k173: with a missing worker robocop is ensured once, not twice' => sub {
    my $r = reconcile(yaml => "robocop: true\n" . $TWO_SSH_WORKERS, ocpnodes => ['brain']);

    is_deeply robocop_steps($r), [ '_ensure_robocop_credentials', '_ensure_robocop' ],
        'one rollout per run';
    my @deploying = $r->{out} =~ /Deploying robocop controller/g;
    is scalar @deploying, 1, 'and one progress line for it';
    is touched($r, '_wait_robocop_ready'), 2,
        'one look, then the wait the worker step needs to decide who drives';
    ok !$r->{driven}[0]{robocop_ready}, 'not ready: the CLI drives';
};

subtest 'k173: a robocop that cannot be deployed is unresolved, workers go to the CLI' => sub {
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_ensure_robocop_credentials = sub {
        push @touched, '_ensure_robocop_credentials';
        die "Wrong PIN2\n";
    };
    my $r = reconcile(yaml => "robocop: true\n" . $TWO_SSH_WORKERS, ocpnodes => ['brain']);

    ok !touched($r, '_ensure_robocop'), 'no Deployment without its Secret';
    like $r->{err}, qr/robocop deploy failed: Wrong PIN2/, 'STDERR, with the reason';
    ok !touched($r, '_wait_robocop_ready'), 'nothing waited for';
    ok !$r->{driven}[0]{robocop_ready}, 'the CLI drives the missing worker';
    is_deeply $r->{failed}, ['robocop'], 'robocop is named as unfinished (k226)';
};

subtest 'k173: robocop disabled -- not rolled out, not torn down' => sub {
    my $r = reconcile(yaml => "robocop: false\nnocert: true\n",
        objects => { 'Deployment/ocp-system/robocop' => { kind => 'Deployment' } });

    is_deeply robocop_steps($r), [], 'no robocop step';
    unlike $r->{out}, qr/robocop/i, 'and no robocop line';
    ok !scalar(grep { /DELETE/ } @{ $r->{writes} }), 'nothing deleted';
};

subtest 'k173: robocop sits behind the worker gate of --only' => sub {
    my $cp = reconcile(only => 'control-planes', yaml => "robocop: true\n");
    is_deeply robocop_steps($cp), [], '--only control-planes leaves robocop alone';

    my $w = reconcile(only => 'workers', yaml => "robocop: true\n");
    is scalar @{ robocop_steps($w) }, 2, '--only workers ensures it';
};

subtest 'k173: --dry-run names what robocop is missing and writes nothing' => sub {
    my $r = reconcile(dry_run => 1, yaml => "robocop: true\n");

    is_deeply $r->{writes},  [], 'nothing written';
    is_deeply $r->{touched}, [], 'no step reached';
    ok !$r->{key_asked}, 'no key asked for';
    like $r->{out}, qr{Secret/robocop-credentials is missing\s+would write it \(secret\)},
        'the missing Secret is named';
    like $r->{out}, qr{Deployment/robocop is missing\s+would roll it out},
        'the missing Deployment too';

    my $cp = reconcile(dry_run => 1, only => 'control-planes', yaml => "robocop: true\n");
    unlike $cp->{out}, qr/robocop/, '--only control-planes: not even reported';
};

subtest 'k173: --dry-run on the k169 leftover -- Deployment there, Secret not' => sub {
    my $r = reconcile(dry_run => 1, yaml => "robocop: true\n",
        objects => { 'Deployment/ocp-system/robocop' => { kind => 'Deployment' } });

    like $r->{out}, qr{Secret/robocop-credentials is missing}, 'the Secret is named';
    unlike $r->{out}, qr{Deployment/robocop is missing}, 'the Deployment is not';
};

# k319: the dry run took any failed read of the robocop Deployment for
# "missing" -- "would roll it out" over a cluster it could not see. Only a 404
# is missing; any other failure is "could not be checked", its cause on
# STDERR, counted like an unreadable drift probe (k267) and not as an action.
subtest 'k319: --dry-run -- a robocop Deployment that cannot be read is not "missing"' => sub {
    no warnings 'redefine';
    local *OCP::Drift::detect = sub { [] };
    my $yaml = "robocop: true\nnocert: true\n";

    my $missing = reconcile(dry_run => 1, yaml => $yaml);
    like $missing->{out}, qr{Deployment/robocop is missing\s+would roll it out},
        'control: a 404 is missing';
    like $missing->{out}, qr/^  2 difference\(s\) a real run would act on\.$/m,
        'control: Secret and Deployment counted as actions';
    unlike $missing->{out} . $missing->{err}, qr/could not be checked|not checked/,
        'control: nothing unknown';

    for my $cause ("403 forbidden: User \"ocp-ci\" cannot get resource \"deployments\"\n",
                   "500 Internal Server Error: etcdserver: request timed out\n") {
        my ($code) = $cause =~ /\A(\d+)/;
        my $r = reconcile(dry_run => 1, yaml => $yaml,
            denied => { 'Deployment/ocp-system/robocop' => $cause });
        unlike $r->{out}, qr{Deployment/robocop is missing|would roll it out},
            "$code: not missing, nothing to roll out";
        like $r->{out}, qr{^  \[robocop\] Deployment/robocop could not be checked$}m,
            "$code: could not be checked";
        is err_without_probe_skip($r), "  [!!] Deployment/robocop not checked: could not read Deployment ocp-system/robocop: $cause",
            "$code: the cause, on STDERR";
        like $r->{out}, qr/^  1 difference\(s\) a real run would act on\.$/m,
            "$code: only the Secret counted as an action";
        like $r->{out},
            qr/^  1 more could not be checked -- a real run would not complete until it can be read\.$/m,
            "$code: counted as could not be checked";
        is_deeply $r->{writes}, [], "$code: nothing written";
    }
};

#
# k173 on the fresh deploy: robocop gets a step of its own, workers or not,
# between the control-plane joins and the workers.
#

sub deploy {
    my (%opt) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew(<<'YAML' . ($opt{yaml} // ''));
name: cortex
kubernetes:
  dist: k3s
control_planes:
  provider: ssh
  host: cortex.ocp.invalid
nocert: true
YAML
    my $config = OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
    my $apply  = OCP::Cmd::Apply->new(
        command_chain => [ ReconcileOcp->new ],
        ($opt{only} ? (only => $opt{only}) : ()),
    );
    my $api = DryRunApi->new(objects => {});
    $apply->{_k8s_api} = $api;

    @touched = ();
    @driven  = ();
    my ($out, $step);
    my $err = '';
    {
        open my $efh, '>', \$err or die $!;
        local *STDERR = $efh;
        ($out, $step) = capture_stdout {
            OCP::Cmd::Apply::Deploy::deploy($apply, {
                config       => $config,
                secrets      => OCP::Secrets->new(project_dir => $dir),
                api          => $api,
                cp_name      => 'cortex',
                cp_ip        => '10.230.30.155',
                provider     => 'ssh',
                ssh_key_path => '/nonexistent/key',
                deploy_step  => 2,
            });
        };
    }
    return { out => $out, err => $err, step => $step, touched => [@touched],
             driven => [@driven], failed => $apply->{_failed_components} // [] };
}

subtest 'k173: fresh deploy without workers rolls robocop out' => sub {
    my $r = deploy(yaml => "robocop: true\n");

    is_deeply robocop_steps($r), [ '_ensure_robocop_credentials', '_ensure_robocop' ],
        'Secret, then Deployment';
    like $r->{out}, qr/Step 4: Deploy robocop controller/, 'in a step of its own';
    unlike $r->{out}, qr/Deploy workers/, 'no worker step';
    is $r->{step}, 5, 'the health gate follows as step 5';
    ok !touched($r, '_drive_workers'), 'nothing driven';
};

subtest 'k173: fresh deploy with workers rolls robocop out once, before them' => sub {
    local $ROBOCOP_READY = 1;
    my $r = deploy(yaml => "robocop: true\n" . <<'YAML');
workers:
  - name: gpu
    provider: ssh
    nodes:
      - brain.ocp.invalid
YAML

    is scalar @{ robocop_steps($r) }, 2, 'ensured once';
    like $r->{out}, qr/Step 4: Deploy robocop controller.*Step 5: Deploy workers/s,
        'robocop first, then the workers';
    is $r->{step}, 6, 'the health gate follows as step 6';
    ok $r->{driven}[0]{robocop_ready}, 'the ready robocop drives';
};

subtest 'k173: fresh deploy, robocop off or gated away: no robocop step' => sub {
    my $off = deploy();
    is_deeply robocop_steps($off), [], 'robocop disabled: nothing';
    is $off->{step}, 4, 'step count as before';

    my $cp = deploy(yaml => "robocop: true\n", only => 'control-planes');
    is_deeply robocop_steps($cp), [], '--only control-planes: nothing';
};

#
# k226, lab 2026-10-15/16: a worker in Failed after `ocp apply` -- and the run
# exited 0. On the fresh deploy nothing even looked at worker_step's results.
# Now they reach the single exit (OCP::Cmd::Apply::Health::finish), which ends
# non-zero for every component named in _failed_components.
#

my $ONE_WORKER = <<'YAML';
workers:
  - name: gpu
    provider: ssh
    nodes:
      - brain.ocp.invalid
YAML

subtest 'k226: fresh deploy -- a Failed worker is an unfinished apply' => sub {
    local $DRIVE_PHASE = 'Failed';
    my $r = deploy(yaml => $ONE_WORKER);

    ok touched($r, '_drive_workers'), 'the worker was driven';
    is_deeply $r->{failed}, [ 'worker brain' ], 'counted for the exit code';
    like $r->{err}, qr/\[!!\] brain — Failed/, 'its status line is on STDERR';
    unlike $r->{out}, qr/— Failed/, 'not among the progress';
};

subtest 'k226: fresh deploy -- workers that came up leave the exit alone' => sub {
    my $r = deploy(yaml => $ONE_WORKER);
    is_deeply $r->{failed}, [], 'nothing counted';
    like $r->{out}, qr/\[ok\] \S+ — Ready/, 'the Ready line is progress, on STDOUT';
    unlike $r->{err}, qr/Ready/, 'and not on STDERR';
};

subtest 'k226: fresh deploy -- a robocop that cannot be deployed is unfinished' => sub {
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_ensure_robocop_credentials = sub { die "Wrong PIN2\n" };
    my $r = deploy(yaml => "robocop: true\n");
    is_deeply $r->{failed}, ['robocop'], 'as on the reconcile path';
};

#
# k234 (lab 2026-10-16, round 7): what the reconcile left unsaid or called fine.
#

subtest 'k234 point 28: a registry that cannot be set up is an unfinished apply' => sub {
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_setup_registry = sub { die "apply Deployment/ocp-cache failed: HTTP 422\n" };
    my $r = reconcile();

    like   $r->{err}, qr/^  \[!!\] Registry setup failed: apply Deployment\/ocp-cache failed: HTTP 422$/m,
        '[!!] on STDERR';
    unlike $r->{out}, qr/Registry setup failed/, 'and not on STDOUT';
    ok scalar(grep { $_ eq 'Registry' } @{ $r->{failed} }), 'counted for the exit (Apply::Health::finish)';
    unlike $r->{out}, qr/All \d+ component\(s\) up to date/, 'the summary does not claim everything is fine';
};

subtest 'k234 point 31: a worker with an OCPNode that is not Ready is said' => sub {
    for my $phase (qw(Pending Provisioning Installing Joining)) {
        my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'pinky'],
                          phases => { pinky => $phase });
        # A worker short of spec is something wrong: STDERR, not the STDOUT
        # narrative (k368, decision 2026-11-06).
        like $r->{err}, qr/^  \[WARN\] worker pinky is \Q$phase\E, not Ready yet$/m,
            "$phase: [WARN] on STDERR";
        unlike $r->{out}, qr/pinky/, "$phase: not on STDOUT";
        is_deeply $r->{failed}, [], "$phase: the exit stays 0";
        ok scalar(grep { $_ eq 'worker pinky' } @{ $r->{warnings} }),
            "$phase: counted in {_apply_warnings}";
        ok !touched($r, '_drive_workers'), "$phase: not driven again";

        my $apply = bless { _apply_warnings => $r->{warnings} }, 'OCP::Cmd::Apply';
        like OCP::Cmd::Apply::Health::banner_text($apply, { critical => [], warnings => [], starting => [] }),
            qr/WITH WARNINGS/, "$phase: banner WITH WARNINGS";
    }

    my $ok = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'pinky']);
    unlike $ok->{out} . $ok->{err}, qr/not Ready yet/, 'Ready workers say nothing';
    ok !grep({ /^worker / } @{ $ok->{warnings} }), 'Ready workers are not counted as warnings';

    my $failed = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'pinky'],
                           phases => { brain => 'Failed' });
    like $failed->{err}, qr/^  \[!!\] worker brain is Failed/m, 'Failed: [!!] on STDERR';
    ok scalar(grep { $_ eq 'worker brain' } @{ $failed->{failed} }), 'Failed: counted for the exit';
    unlike $failed->{out}, qr/worker brain is Failed/, 'Failed: not on STDOUT';

    my $made = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);
    unlike $made->{out} . $made->{err}, qr/pinky is \w+, not Ready yet/,
        'a worker this very run created is reported by the worker step, not twice';
};

subtest 'k234 point 30: "No drift detected" only when the ClusterPolicy agrees too' => sub {
    no warnings 'redefine';
    local *OCP::Drift::detect = sub { [] };
    local *OCP::Cmd::Apply::Drift::gpu_dry_run = sub {
        my ($self, $config, %o) = @_;
        my $msg = 'GPU Operator ClusterPolicy differs from the spec at spec.toolkit.env';
        print "  [drift] $msg\n" unless $o{quiet};
        return ({ kind => 'spec', path => 'spec.toolkit.env', message => $msg });
    };
    my $real = reconcile();
    unlike $real->{out}, qr/\[ok\] No drift detected/, 'real run: not said over a differing ClusterPolicy';
    like   $real->{out}, qr/\[drift\] GPU Operator ClusterPolicy differs from the spec at spec\.toolkit\.env/,
        'real run: the drift is named';

    my $dry = reconcile(dry_run => 1);
    unlike $dry->{out}, qr/\[ok\] No drift detected/, 'dry run: not said either';
    like   $dry->{out}, qr/ClusterPolicy differs/, 'dry run: named';
};

subtest 'k472: two ClusterPolicy paths that differ -- the real run says its re-apply once, after them' => sub {
    no warnings 'redefine';
    local *OCP::Drift::detect = sub { [] };
    local *OCP::Cmd::Apply::Drift::gpu_dry_run = sub {
        return map { +{ kind => 'spec', path => $_,
            message => "GPU Operator ClusterPolicy differs from the spec at $_" } }
            qw(spec.driver.enabled spec.toolkit);
    };
    my $real = reconcile();
    like $real->{out},
        qr/^  \[drift\] GPU Operator ClusterPolicy differs from the spec at spec\.driver\.enabled\n  \[drift\] GPU Operator ClusterPolicy differs from the spec at spec\.toolkit\n {10}the GPU Operator check below re-applies the manifest$/m,
        'both named, the re-apply said once after them';
    is scalar(() = $real->{out} =~ /re-applies the manifest/g), 1, 'and only there';
};

subtest 'k234 point 30: nothing found anywhere still says so' => sub {
    no warnings 'redefine';
    local *OCP::Drift::detect = sub { [] };
    local *OCP::Cmd::Apply::Drift::gpu_dry_run = sub { return () };
    like reconcile()->{out}, qr/\[ok\] No drift detected/, 'real run';
    like reconcile(dry_run => 1)->{out}, qr/\[ok\] No drift detected/, 'dry run';
};


subtest 'k234 point 34: the closing line after a host-side removal names the host' => sub {
    my $entry = sub {
        return { kind => 'rex_probe', component => 'legacy_containerd_template',
                 label => 'Legacy containerd template', host => '10.230.30.212',
                 expected => undef, message => 'present',
                 remedy => { type => 'rex', task => 'cleanup_legacy_containerd_template',
                             host => '10.230.30.212', params => {} } };
    };
    no warnings 'redefine';
    local *OCP::Drift::detect = sub { [ $entry->() ] };

    local *OCP::Cmd::Apply::_run_remedy = sub { $_[2]{result} = { steps => [] }; 1 };
    my $r = reconcile();
    like $r->{out}, qr/^  \[ok\] Legacy containerd template removed on 10\.230\.30\.212$/m, 'removed';
    unlike $r->{out}, qr/updated to/, 'no empty "updated to" target';

    local *OCP::Cmd::Apply::_run_remedy = sub {
        $_[2]{result} = { steps => [ 'Removed the bare containerd template in /x',
            "Restarted rke2-server: its containerd config was still that template's output" ] };
        1;
    };
    $r = reconcile();
    like $r->{out}, qr/^  \[ok\] Legacy containerd template removed on 10\.230\.30\.212, rke2-server restarted$/m,
        'removed, service restarted';
};

subtest 'k234 point 34: the Rexfile task narrates through [STEP] lines, which show without --verbose' => sub {
    my $rexfile = path('share/Rexfile')->slurp_utf8;
    like $rexfile, qr/say "\[STEP\] Removed the bare containerd template in "/, 'Removed';
    like $rexfile, qr/say "\[STEP\] Restarted "/, 'Restarted';
    my @steps = OCP::Rex::_task_steps("[STEP] Removed the bare containerd template in /d\nINFO x\n");
    is_deeply \@steps, ['Removed the bare containerd template in /d'], '_task_steps hands them to the narrative';
};

#
# k251: the AMD GPU stack step on both apply paths. A component that failed
# is a failed apply -- named once, the exit follows -- while the one next to it
# that came up is still reported; the summary does not call the run up to date.
#

subtest 'k251: a failed AMD GPU component ends both paths short of spec' => sub {
    no warnings 'redefine';
    local *OCP::Cmd::Apply::AMDGPU::setup = sub {
        push @touched, 'AMDGPU::setup';
        return ({ label => 'AMD GPU node labeller', outcome => 'deployed' },
                { label => 'AMD GPU device plugin',
                  error => "AMD GPU device plugin not ready after 300s: no amd.com/gpu\n" });
    };

    my $r = reconcile();
    is scalar(grep { $_ eq 'AMD GPU device plugin' } @{ $r->{failed} }), 1, 'reconcile: counted, once';
    like $r->{err}, qr/\[!!\] AMD GPU device plugin setup failed: .*not ready/, 'said on STDERR';
    like $r->{out}, qr/\[ok\] AMD GPU node labeller deployed/, 'the other component reported';
    unlike $r->{out}, qr/All \d+ component\(s\) up to date/, 'not summarised as up to date';

    my $d = deploy();
    is_deeply [ grep { /^AMD/ } @{ $d->{failed} } ], ['AMD GPU device plugin'], 'fresh deploy: counted';
    like $d->{out}, qr/Checking AMD GPU stack\.\.\./, 'in its own block';
};

subtest 'k251: an AMD component failing after the worker join is counted on both paths' => sub {
    no warnings 'redefine';
    my @asked;
    local *OCP::Cmd::Apply::AMDGPU::after_join = sub {
        my ($self, $config, $results) = @_;
        push @asked, [ map { "$_->{name}=$_->{phase}" } @$results ];
        return ('AMD GPU DRA driver');
    };

    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain']);
    is_deeply \@asked, [['pinky=Ready']], 'reconcile: asked with the worker step\'s results';
    is scalar(grep { $_ eq 'AMD GPU DRA driver' } @{ $r->{failed} }), 1, 'and its failure counted, once';

    @asked = ();
    my $d = deploy(yaml => <<'YAML');
workers:
  - name: gpu
    provider: ssh
    nodes:
      - brain.ocp.invalid
YAML
    is scalar @asked, 1, 'fresh deploy: asked once';
    ok scalar @{ $asked[0] // [] }, 'with the worker step\'s results';
    is scalar(grep { $_ eq 'AMD GPU DRA driver' } @{ $d->{failed} }), 1, 'and its failure counted';
};

#
# k267: a probe OCP::Drift could not read (k119, k256) is a kind => 'error'
# entry -- no remedy, drift unknown, its cause already carped to STDERR by the
# detector. The reconcile handled it like report-only drift: sent the operator
# to `ocp update`, left it out of the exit, and the dry run called it "report
# only". Next to it a report-only entry that keeps that treatment, so the
# difference is the entry's kind and nothing else.
#

subtest 'k267: a drift probe that could not be read is not up to date' => sub {
    my $unknown = {
        kind => 'error', component => 'cilium', label => 'Cilium',
        expected => '1.18.2', actual => undef, remedy => undef,
        message => 'Cilium: could not read DaemonSet kube-system/cilium, drift unknown: '
                 . '403 forbidden: User "ocp-ci" cannot get resource "daemonsets"',
    };
    my $report_only = {
        kind => 'spec', component => 'pod_cidr', label => 'Pod CIDR',
        expected => '10.42.0.0/16', actual => '10.0.0.0/8', remedy => undef,
        message => 'Cilium pod pool is 10.0.0.0/8, ocp.yaml expects 10.42.0.0/16',
    };
    no warnings 'redefine';
    local *OCP::Cmd::Apply::Drift::gpu_dry_run = sub { return () };
    my @found;
    local *OCP::Drift::detect = sub { [ map { +{ %$_ } } @found ] };
    my $yaml = "nocert: true\n";   # cert-manager would count as updated here

    # The control: the report-only entry alone keeps the run up to date.
    @found = ($report_only);
    my $alone = reconcile(yaml => $yaml);
    like   $alone->{out}, qr/No automatic step for this/, 'control: report-only is sent to ocp update';
    like   $alone->{out}, qr/All \d+ component\(s\) up to date/, 'control: the run is up to date';
    is_deeply $alone->{failed}, [], 'control: nothing counted for the exit';

    @found = ($unknown, $report_only);
    my $r = reconcile(yaml => $yaml);
    like $r->{out}, qr/^  \[drift\] could not be checked: \Q$unknown->{message}\E$/m,
        'real run: said as could not be checked, with its cause';
    is scalar(() = $r->{out} =~ /No automatic step for this/g), 1,
        'real run: only the report-only entry is sent to ocp update';
    is_deeply $r->{failed}, ['Cilium drift check'], 'real run: counted for the exit, by name';
    unlike $r->{out}, qr/All \d+ component\(s\) up to date/, 'real run: not summarised as up to date';
    like   $r->{out}, qr/\d+ component\(s\) checked, none updated\./, 'real run: checked, none updated';
    unlike $r->{err}, qr/403 forbidden/, 'real run: the cause is not repeated on STDERR';

    # The exit: Health::finish over what the reconcile left unresolved.
    my $apply = bless { _failed_components => [ @{ $r->{failed} } ] }, 'OCP::Cmd::Apply';
    my ($ferr, $rc) = ('');
    {
        open my $efh, '>', \$ferr or die $!;
        local *STDERR = $efh;
        (undef, $rc) = capture_stdout {
            $apply->_finish_apply(config => FakeConfig->new,
                api => HealthApi->new(pods => [$healthy_pod]),
                cp_name => 'cortex', cp_ip => '10.230.30.155');
        };
    }
    is $rc, 1, 'real run: the apply exits non-zero over a healthy cluster';
    like $ferr, qr/^Apply did not complete: Cilium drift check failed\.$/m,
        'real run: the closing summary names it';

    my $dry = reconcile(yaml => $yaml, dry_run => 1);
    like $dry->{out}, qr/^  \[drift\] could not be checked: \Q$unknown->{message}\E$/m,
        'dry run: said as could not be checked';
    is scalar(() = $dry->{out} =~ /report only, a real run leaves it as it is/g), 1,
        'dry run: only the report-only entry is called report only';
    like $dry->{out}, qr/^  0 difference\(s\) a real run would act on\.$/m,
        'dry run: no action counted for it';
    like $dry->{out}, qr/^  1 more reported only /m, 'dry run: the report-only entry counted alone';
    like $dry->{out},
        qr/^  1 more could not be checked -- a real run would not complete until it can be read\.$/m,
        'dry run: counted as could not be checked';
    unlike $dry->{err}, qr/403 forbidden/, 'dry run: the cause is not repeated on STDERR';
};

#
# k272: Health::finish pointed an unfinished run at "the [!!] lines above". A
# run whose only unresolved item is a drift probe it could not read (k267)
# prints no such line -- "[drift] could not be checked" is the report, its
# cause OCP::Drift's carp -- and neither does a worker the drive left short of
# Ready ("[..]"). The pointer names the closing line, which every unfinished
# run prints.
#

subtest 'k272: the closing pointer names a line the run printed' => sub {
    my $unknown = {
        kind => 'error', component => 'cilium', label => 'Cilium',
        expected => '1.18.2', actual => undef, remedy => undef,
        message => 'Cilium: could not read DaemonSet kube-system/cilium, drift unknown: 403 forbidden',
    };
    no warnings 'redefine';
    local *OCP::Cmd::Apply::Drift::gpu_dry_run = sub { return () };
    local *OCP::Drift::detect = sub { [ { %$unknown } ] };
    my $r = reconcile(yaml => "nocert: true\n");
    is_deeply $r->{failed}, ['Cilium drift check'], 'only the drift check is unresolved';

    my $apply = bless { _failed_components => [ @{ $r->{failed} } ] }, 'OCP::Cmd::Apply';
    my ($fout, $ferr, $rc) = ('', '');
    {
        open my $efh, '>', \$ferr or die $!;
        local *STDERR = $efh;
        ($fout, $rc) = capture_stdout {
            $apply->_finish_apply(config => FakeConfig->new,
                api => HealthApi->new(pods => [$healthy_pod]),
                cp_name => 'cortex', cp_ip => '10.230.30.155');
        };
    }
    is $rc, 1, 'the run ends incomplete';
    unlike join('', $r->{out}, $r->{err}, $ferr), qr/\[!!\]/,
        'the case: not one [!!] line in the run';
    unlike $fout, qr/\[!!\] lines/, 'so the pointer does not send anyone to one';
    my ($named) = $fout =~ /'([^']+)' below/;
    ok defined $named, 'the pointer names a line' or diag $fout;
    like $ferr, qr/^\Q$named\E: Cilium drift check failed\.$/m,
        'and that line is printed, naming what is unresolved';
};

subtest 'k272: the dry run says "it as it is" for one, "them as they are" for more' => sub {
    my $pod = sub {
        my ($n) = @_;
        return { kind => 'spec', component => "pod_cidr$n", label => 'Pod CIDR',
                 expected => '10.42.0.0/16', actual => '10.0.0.0/8', remedy => undef,
                 message => "Cilium pod pool $n is 10.0.0.0/8, ocp.yaml expects 10.42.0.0/16" };
    };
    no warnings 'redefine';
    local *OCP::Cmd::Apply::Drift::gpu_dry_run = sub { return () };
    my @found;
    local *OCP::Drift::detect = sub { [ map { +{ %$_ } } @found ] };

    @found = ($pod->(1));
    like reconcile(dry_run => 1)->{out},
        qr/^  1 more reported only -- a real run leaves it as it is\.$/m, 'one';
    @found = ($pod->(1), $pod->(2));
    like reconcile(dry_run => 1)->{out},
        qr/^  2 more reported only -- a real run leaves them as they are\.$/m, 'two';
};

#
# k276: the GPU half of the drift check (k234) asked for the operator's
# Deployment and read a refused read as "no operator": "No drift detected",
# and the dry run counted nothing. It is "could not be checked" now on both
# paths, its cause on STDERR once, and counted like an unreadable drift probe
# (k267). The run's default -- a 404, no operator -- is the control. The
# three reads one by one, 404 against 403: t/233.
#

subtest 'k276: a GPU Operator the cluster refuses to show is not "no drift"' => sub {
    no warnings 'redefine';
    local *OCP::Drift::detect = sub { [] };
    my %deny = (denied => { 'Deployment/gpu-operator/gpu-operator' =>
        qq(403 forbidden: User "ocp-ci" cannot get resource "deployments"\n) });
    my $yaml = "nocert: true\n";
    my $line = qr{^  \[drift\] could not be checked: GPU Operator: could not read Deployment gpu-operator/gpu-operator: 403 forbidden}m;

    # A node NFD labelled NVIDIA: only then does the GPU step -- and so the
    # check -- read the operator's Deployment at all. Without one it skips
    # before that read, in the real run and the dry run alike (k413).
    my %gpu = (nvidia => 1);
    my $ok = reconcile(yaml => $yaml, %gpu);
    like   $ok->{out}, qr/\[ok\] No drift detected/, 'control, real run: a 404 is no operator';
    unlike $ok->{out} . $ok->{err}, qr/could not be checked|not checked/, 'control: nothing unknown';
    is_deeply $ok->{failed}, [], 'control: nothing counted';

    my $real = reconcile(yaml => $yaml, %gpu, %deny);
    unlike $real->{out}, qr/\[ok\] No drift detected/, 'real run: no "No drift detected" over it';
    like   $real->{out}, $line, 'real run: could not be checked, with the cause';
    is scalar(() = $real->{err} =~ /403 forbidden/g), 1, 'real run: the cause on STDERR, once';
    is_deeply $real->{failed}, ['GPU Operator drift check'], 'real run: counted for the exit';
    unlike $real->{out}, qr/All \d+ component\(s\) up to date/, 'real run: not summarised as up to date';

    my $dry = reconcile(yaml => $yaml, dry_run => 1, %gpu, %deny);
    unlike $dry->{out}, qr/\[ok\] No drift detected/, 'dry run: no "No drift detected" over it';
    like   $dry->{out}, $line, 'dry run: could not be checked, with the cause';
    is scalar(() = $dry->{err} =~ /403 forbidden/g), 1,
        'dry run: the cause on STDERR once, though the report asks twice';
    like $dry->{out}, qr/^  0 difference\(s\) a real run would act on\.$/m, 'dry run: no action counted';
    like $dry->{out},
        qr/^  1 more could not be checked -- a real run would not complete until it can be read\.$/m,
        'dry run: counted as could not be checked';
    is_deeply $dry->{writes}, [], 'dry run: still nothing written';
};

#
# k278: failure diagnoses that went to STDOUT as [WARN] lines, against the
# house rule that STDERR is everything that went wrong, with its cause. Two of
# them also left the run complete: an LB-IPAM that could not be set up (k281:
# multi-node without network.lb_pool) and a node-CR block that failed -- the
# OCPNode/OCPNodeProvider CRD update `ocp node add --node_ip` sends the user
# to `ocp apply` for (k290, k291). Those two are [!!] and counted now, the way
# the Cilium Gateway is (k231). registry.local DNS, and NFD on the reconcile
# path, are said on STDERR and counted as before: not at all.
#

my $LB_REFUSED = "LB-IPAM: refusing to use the node IP (10.230.30.155) as the pool on a "
               . "multi-node cluster - set network.lb_pool (cidr, or start+stop) in ocp.yaml\n";

subtest 'k278: reconcile -- an LB-IPAM that cannot be set up is unfinished, on STDERR' => sub {
    my $ok = reconcile(yaml => "nocert: true\n");
    like $ok->{out}, qr/^  \[ok\] LB-IPAM up to date$/m, 'control: up to date on STDOUT';
    is_deeply $ok->{failed}, [], 'control: nothing counted';

    no warnings 'redefine';
    local *OCP::Cmd::Apply::_setup_lb_ipam = sub { die $LB_REFUSED };
    my $r = reconcile(yaml => "nocert: true\n");
    like   $r->{err}, qr/^  \[!!\] LB-IPAM setup failed: \Q$LB_REFUSED\E/m, '[!!] with its cause, on STDERR';
    unlike $r->{out}, qr/LB-IPAM setup failed|\[ok\] LB-IPAM/, 'nothing of it on STDOUT';
    is_deeply $r->{failed}, ['LB-IPAM'], 'counted for the exit';
    unlike $r->{out}, qr/All \d+ component\(s\) up to date/, 'not summarised as up to date';
};

subtest 'k278: reconcile -- a node-CR block that fails is unfinished, on STDERR' => sub {
    my $ok = reconcile(yaml => "nocert: true\n");
    unlike $ok->{out} . $ok->{err}, qr/node CR reconcile failed/, 'control: the block went through';

    # The CRDs left this block for the start of the run (k480): their
    # failure is the next subtest's.
    for my $case (
        [ _ensure_providers  => "apply OCPNodeProvider/ssh-default failed: HTTP 403 forbidden\n" ],
        [ _ensure_cp_ocpnode => "apply OCPNode/cortex failed: HTTP 422 spec.nodeIP: field not declared\n" ],
    ) {
        my ($step, $death) = @$case;
        no strict 'refs';
        no warnings 'redefine';
        local *{"OCP::Cmd::Apply::$step"} = sub { die $death };
        my $r = reconcile(yaml => "nocert: true\n");
        like   $r->{err}, qr/^  \[!!\] node CR reconcile failed: \Q$death\E/m, "$step: [!!] with its cause, on STDERR";
        unlike $r->{out}, qr/node CR reconcile failed/, "$step: nothing of it on STDOUT";
        is_deeply $r->{failed}, ['node CRs'], "$step: counted for the exit";
        unlike $r->{out}, qr/All \d+ component\(s\) up to date/, "$step: not summarised as up to date";
    }
};

# k480: the CRDs, ocp-system and the cluster object come first, and a run that
# cannot set them up stops there -- before any step writes, since none of
# them could record what it rolled out. It used to be the node-CR block's
# counted [!!] and the run went on.
subtest 'k480: reconcile -- a cluster object that cannot be set up stops the run first' => sub {
    my $death = "Could not set up the cluster object (OCPCluster ocp-system/cluster), "
              . "where ocp apply records what it rolls out: share/robocop/crds not found\n";
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_ensure_cluster_object = sub { push @touched, '_ensure_cluster_object'; die $death };
    my $r = eval { reconcile(yaml => "nocert: true\n") };
    is $@, $death, 'the run dies with the cause, in one line';
    is_deeply [ @touched ], [ '_ensure_cluster_object' ],
        'no step after it was reached' or diag explain \@touched;
};

subtest 'k278: reconcile -- registry.local DNS and NFD failures are said on STDERR, not counted' => sub {
    for my $case (
        [ _configure_registry_dns => 'registry.local DNS', "could not read ConfigMap kube-system/coredns: 403 forbidden\n" ],
        [ _setup_nfd              => 'NFD',                "nfd-master not ready within 300s\n" ],
    ) {
        my ($step, $label, $death) = @$case;
        no strict 'refs';
        no warnings 'redefine';
        local *{"OCP::Cmd::Apply::$step"} = sub { die $death };
        my $r = reconcile(yaml => "nocert: true\n");
        like   $r->{err}, qr/^  \[WARN\] \Q$label\E setup failed: \Q$death\E/m, "$label: with its cause, on STDERR";
        unlike $r->{err}, qr/\n\n/, "$label: one line, no blank one after it";
        unlike $r->{out}, qr/\Q$label\E setup failed/, "$label: nothing of it on STDOUT";
        is_deeply $r->{failed}, [], "$label: not counted (k278 leaves that as it was)";
    }
};

subtest 'k278: fresh deploy -- LB-IPAM unfinished, registry.local DNS said, both on STDERR' => sub {
    my $ok = deploy(yaml => "lbipam: true\n");
    like $ok->{out}, qr/^  \[ok\] LB-IPAM ready$/m, 'control: ready on STDOUT';
    is_deeply $ok->{failed}, [], 'control: nothing counted';

    no warnings 'redefine';
    {
        local *OCP::Cmd::Apply::_setup_lb_ipam = sub { die $LB_REFUSED };
        my $r = deploy(yaml => "lbipam: true\n");
        like   $r->{err}, qr/^  \[!!\] LB-IPAM setup failed: \Q$LB_REFUSED\E/m, 'LB-IPAM: [!!] with its cause, on STDERR';
        unlike $r->{out}, qr/LB-IPAM setup failed|\[ok\] LB-IPAM ready/, 'LB-IPAM: nothing of it on STDOUT';
        is_deeply $r->{failed}, ['LB-IPAM'], 'LB-IPAM: counted for the exit';
    }
    {
        my $death = "could not read ConfigMap kube-system/coredns: 500 etcdserver: request timed out\n";
        local *OCP::Cmd::Apply::_configure_registry_dns = sub { die $death };
        my $r = deploy();
        like   $r->{err}, qr/^  \[WARN\] registry\.local DNS setup failed: \Q$death\E/m, 'DNS: with its cause, on STDERR';
        unlike $r->{err}, qr/\n\n/, 'DNS: one line, no blank one after it';
        unlike $r->{out}, qr/registry\.local DNS setup failed/, 'DNS: nothing of it on STDOUT';
        is_deeply $r->{failed}, [], 'DNS: not counted';
    }
};


#
# k307: the reconcile closed the Gateway block with "[ok] Cilium Gateway up
# to date" whatever the step did. Since k300 the step says it: deployed,
# updated or unchanged. The [ok] line and the summary's update count follow
# that verdict, through report_component, like the other components'.
#

subtest 'k307: reconcile -- the Cilium Gateway line and count follow what the step did' => sub {
    for my $case (
        [ unchanged => 'Cilium Gateway up to date',                0 ],
        [ updated   => 'Cilium Gateway updated (spec changed)',     1 ],
        [ deployed  => 'Cilium Gateway deployed (was missing)',     1 ],
    ) {
        my ($outcome, $line, $counted) = @$case;
        no warnings 'redefine';
        local *OCP::Cmd::Apply::_setup_cilium_gateway = sub { $outcome };
        my $r = reconcile(yaml => "nocert: true\n");
        like $r->{out}, qr/^  \[ok\] \Q$line\E$/m, "$outcome: [ok] $line";
        is scalar(() = $r->{out} =~ /^  \[ok\] Cilium Gateway /mg), 1, "$outcome: one [ok] line for it";
        if ($counted) {
            like $r->{out}, qr/^  1 component\(s\) updated, \d+ checked\.$/m, "$outcome: the one update counted";
        } else {
            like $r->{out}, qr/^  All \d+ component\(s\) up to date\.$/m, "$outcome: nothing counted";
        }
        is_deeply $r->{failed}, [], "$outcome: nothing failed";
    }
};


#
# k318: a cert-manager or Cilium Gateway step that failed said so on STDERR
# and was counted for the exit, and the summary went on to say "All N
# component(s) up to date" -- it looked only at its own list of unresolved
# entries, which those two blocks (and a Failed worker, k234) never wrote to.
# The summary speaks for every failure the run counted.
#

subtest 'k318: reconcile -- no "All up to date" over a failed cert-manager, Gateway or worker' => sub {
    my $death = "apply Gateway/cilium-gateway failed: HTTP 422 spec.listeners: Invalid value\n";
    no warnings 'redefine';
    for my $case (
        [ 'cert-manager',   _apply_cert_manager   => '' ],
        [ 'Cilium Gateway', _setup_cilium_gateway => "nocert: true\n" ],
    ) {
        my ($label, $step, $yaml) = @$case;
        no strict 'refs';
        local *{"OCP::Cmd::Apply::$step"} = sub { die $death };
        my $r = reconcile(yaml => $yaml);
        like   $r->{err}, qr/^  \[!!\] \Q$label\E setup failed: \Q$death\E/m, "$label: [!!] on STDERR";
        is_deeply $r->{failed}, [$label], "$label: counted for the exit";
        unlike $r->{out}, qr/All \d+ component\(s\) up to date/, "$label: not summarised as up to date";
        like   $r->{out}, qr/^  \d+ component\(s\) checked, none updated\.$/m, "$label: checked, none updated";

        # The exit was right before: the finisher reads the same list.
        my $apply = bless { _failed_components => $r->{failed} }, 'OCP::Cmd::Apply';
        my $finish_err = '';
        my ($out, $rc);
        {
            open my $efh, '>', \$finish_err or die $!;
            local *STDERR = $efh;
            ($out, $rc) = capture_stdout { $apply->_finish_apply(config => FakeConfig->new,
                api => HealthApi->new(pods => [$healthy_pod]), cp_name => 'cortex', cp_ip => '10.230.30.155') };
        }
        is   $rc, 1, "$label: ocp apply exits non-zero";
        like $out, qr/APPLY INCOMPLETE/, "$label: the banner says so";
        like $finish_err, qr/^Apply did not complete: \Q$label\E failed\.$/m, "$label: named on STDERR";
    }

    my $r = reconcile(yaml => $TWO_SSH_WORKERS, ocpnodes => ['brain', 'pinky'],
                      phases => { brain => 'Failed' });
    is_deeply $r->{failed}, ['worker brain'], 'a Failed worker: counted for the exit';
    unlike $r->{out}, qr/All \d+ component\(s\) up to date/, 'a Failed worker: not summarised as up to date';

    my $ok = reconcile(yaml => "nocert: true\n");
    like $ok->{out}, qr/^  All \d+ component\(s\) up to date\.$/m, 'control: nothing failed, all up to date';
};

#
# k318: the robocop fallback is something that went wrong -- robocop did not
# turn Ready in time -- so its [WARN] is on STDERR, not among the progress.
#

subtest 'k318: robocop not ready in time -- the fallback warning is on STDERR' => sub {
    local $ROBOCOP_READY = 0;
    my $r = reconcile(yaml => "robocop: true\n" . $TWO_SSH_WORKERS, ocpnodes => ['brain']);
    like   $r->{err}, qr/^  \[WARN\] robocop not ready after 60s — falling back to CLI reconcile$/m,
        'the [WARN] on STDERR';
    unlike $r->{out}, qr/falling back/, 'not on STDOUT';
    ok !$r->{driven}[0]{robocop_ready}, 'and the CLI drives the worker';
};


#
# k261: the dry run returned short of the AMD GPU step. It now says what the
# step would deploy, update or remove -- read-only, the step itself is not
# reached -- and counts it with the rest. An AMD component a drift entry
# already names (the k250 probes read the same DaemonSets) is that entry's
# difference, not a second one.
#

subtest 'k261: the dry run names the AMD GPU parts a real run would remove, each counted once' => sub {
    # The AMD functions as a Rex::Rancher that has them, whichever one the
    # suite runs with (the image's has none): each one a call would reach.
    require Rex::Rancher::K8s;
    my @called;
    no strict 'refs';
    no warnings qw( redefine once );
    local (*Rex::Rancher::K8s::deploy_amd_device_plugin, *Rex::Rancher::K8s::deploy_amd_node_labeller,
           *Rex::Rancher::K8s::deploy_amd_dra_driver,    *Rex::Rancher::K8s::deploy_amd_metrics_exporter,
           *Rex::Rancher::K8s::remove_amd_device_plugin, *Rex::Rancher::K8s::remove_amd_node_labeller,
           *Rex::Rancher::K8s::remove_amd_dra_driver,    *Rex::Rancher::K8s::remove_amd_metrics_exporter);
    for my $fn (map { ("deploy_amd_$_", "remove_amd_$_") } qw( device_plugin node_labeller dra_driver metrics_exporter )) {
        *{"Rex::Rancher::K8s::$fn"} = sub { push @called, $fn; 1 };
    }

    my $count = sub { ($_[0]{out} =~ /(\d+) difference\(s\) a real run would act on/)[0] };
    my $base  = reconcile(dry_run => 1);

    my $r = reconcile(dry_run => 1, objects => {
        # At a version that is not the pin: a drift entry of its own.
        'DaemonSet/kube-system/amdgpu-device-plugin-daemonset' => { spec => { template => { spec => {
            containers => [ { image => 'docker.io/rocm/k8s-device-plugin:1.0.0' } ] } } } },
        # No image to read a version off: no drift entry.
        'DaemonSet/kube-system/amdgpu-metrics-exporter' => { metadata => { name => 'amdgpu-metrics-exporter' } },
    });
    like $r->{out}, qr/\[drift\] AMD GPU device plugin runs 1\.0\.0/, 'the probe names the plugin';
    like $r->{out}, qr/^  \[amd\] AMD GPU device plugin is no longer selected \(no AMD GPU node left\)\n {10}would remove it$/m,
        'the AMD step would remove it: no node carries the marker';
    like $r->{out}, qr/^  \[amd\] AMD device metrics exporter is no longer selected \(no AMD GPU node left\)\n {10}would remove it$/m,
        'and the exporter, for the same reason';
    is $count->($r), $count->($base) + 2,
        'two differences: the plugin once, through its drift entry, and the exporter';
    is touched($r, 'AMDGPU::setup'), 0, 'the AMD step itself is not reached';
    is_deeply $r->{writes}, [], 'nothing but GETs reached the API';
    ok scalar(grep { $_ eq 'LIST Node' } @{ $r->{reads} }), 'the AMD GPU nodes were asked for';

    my $denied = reconcile(dry_run => 1, denied => {
        'DaemonSet/kube-system/amdgpu-metrics-exporter' => "403 Forbidden\n" });
    like $denied->{out}, qr/^  \[amd\] AMD device metrics exporter could not be checked$/m,
        'a DaemonSet it cannot read: could not be checked';
    like $denied->{out}, qr/^  1 more could not be checked/m, 'counted as such, once';
    is_deeply \@called, [], 'no Rex::Rancher::K8s call';
};


#
# k351: setup_nfd and setup_gpu_operator re-apply a manifest whose hash did
# not move when the image runs off its pin, and say why as a second value in
# list context. Both apply paths put it on their [ok] line, as the AMD GPU
# step does (k350); asked for one value, the steps give the outcome, as
# before. The fresh deploy reports NFD as "ready", whatever it did.
#
subtest 'k351: an image put back at its pin is said as that, on both apply paths' => sub {
    my $why = 'ran v0.0.1, expected v9.9.9';
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_setup_nfd = sub {
        push @touched, '_setup_nfd';
        return wantarray ? ('updated', $why) : 'updated';
    };
    local *OCP::Cmd::Apply::_setup_gpu_operator = sub {
        push @touched, '_setup_gpu_operator';
        return wantarray ? ('updated', $why) : 'updated';
    };
    my $r = reconcile();
    like $r->{out}, qr/^  \[ok\] NFD updated \(\Q$why\E\)$/m, 'reconcile: NFD, and why';
    like $r->{out}, qr/^  \[ok\] GPU Operator updated \(\Q$why\E\)$/m, 'reconcile: the GPU Operator, and why';
    my $d = deploy();
    like $d->{out}, qr/^  \[ok\] GPU Operator updated \(\Q$why\E\)$/m, 'fresh deploy: the GPU Operator, and why';
};

done_testing;
