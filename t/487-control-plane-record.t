#!/usr/bin/env perl
# karr k480 step 6 (k478): `ocp apply` and `ocp node add` record the control
# planes and the tls-san list a control-plane join carries in the cluster
# object -- status.controlPlanes and status.apiServer.tlsSans of OCPCluster
# ocp-system/cluster -- which robocop hands every control plane it joins.
#
# The claims:
#   1. the record: the first control plane at the address the run reaches it
#      at, under control_plane_node_name(0); every other control-plane OCPNode
#      in phase Ready at its status.publicIP (else spec.host), sorted; the list
#      is cp_tls_sans (the one rule, k446) with those addresses folded in
#   2. fresh deploy: written right after the cluster object exists, and again
#      once police2+ joined
#   3. reconcile: unchanged values write nothing (one read); a tls_san: entry
#      changed in ocp.yaml rewrites the list
#   4. ocp node add of a control plane: the new one is in both lists after the
#      join; a failed write is one [WARN] on STDERR and the command ends 0
#   5. a failed write in apply: one [WARN] on STDERR with the cause, counted
#      as an apply warning, nothing counted as failed, no death
#   6. end to end: the list stored is the list robocop's _cluster_join_args
#      hands a control-plane join
#
# Network-free: the real OCP::ClusterObject over an inline fake api that keeps
# the object the way the API server would, project dirs under File::Temp.

use strict;
use warnings;
use Test::More;

use File::Temp qw(tempdir);
use Path::Tiny qw(path);
use Storable ();
use YAML::XS ();

use lib 'lib';

# `ocp node add` waits 5 s before it polls robocop; not here.
BEGIN { *CORE::GLOBAL::sleep = sub { 0 } }

use OCP;
use OCP::ClusterObject;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Apply::Deploy;
use OCP::Cmd::Node::Add;
use OCP::Config;
use OCP::ErrorLine;
use OCP::Robocop::Controller;
use lib 't/lib';
use OCPTest::FakeClusterLock;   # k481: no Lease on the fake api

OCP::ErrorLine::set_cluster_endpoint(undef);

#### the fake api

package FakeResponse {
    sub new     { my ($c, $status, $content) = @_; bless { status => $status, content => $content }, $c }
    sub status  { $_[0]{status} }
    sub content { $_[0]{content} }
}

package FakeList { sub new { my ($c, @i) = @_; bless { items => \@i }, $c } sub items { $_[0]{items} } }

package FakeK8s { sub new { bless {}, shift } sub object_to_struct { $_[1] } }

# The OCPCluster as the API server keeps it: a Server-Side Apply writes spec,
# patch_status merge-patches status (undef removes a key, a list is replaced
# whole). OCPNodes are listed from {ocpnodes}. Options: patch_fail,
# list_fail, get_fail.
package FakeApi {
    sub new {
        my ($c, %a) = @_;
        return bless { calls => [], status_writes => [], object => undef, ocpnodes => [], %a }, $c;
    }
    sub k8s { FakeK8s->new }
    sub expand_class { undef }
    sub get {
        my ($self, $kind, $name, %a) = @_;
        push @{ $self->{calls} }, "get $kind";
        die $self->{get_fail} if $self->{get_fail};
        return Storable::dclone($self->{object}) if $kind eq 'OCPCluster' && $self->{object};
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub list {
        my ($self, $kind) = @_;
        push @{ $self->{calls} }, "list $kind";
        die $self->{list_fail} if $self->{list_fail};
        return FakeList->new(map { Storable::dclone($_) } @{ $self->{ocpnodes} });
    }
    sub ensure {
        my ($self, $obj) = @_;
        push @{ $self->{calls} }, "ensure $obj->{kind}";
        die "FakeApi: ensure of $obj->{kind} is not expected\n" unless $obj->{kind} eq 'Namespace';
        return $obj;
    }
    sub _request {
        my ($self, $method, $path, $body) = @_;
        push @{ $self->{calls} }, "apply $body->{kind}";
        $self->{object} = { %{ $self->{object} // {} },
            apiVersion => $body->{apiVersion}, kind => $body->{kind}, metadata => $body->{metadata},
            spec => Storable::dclone($body->{spec}) };
        return FakeResponse->new(200, '{}');
    }
    sub patch_status {
        my ($self, $kind, %a) = @_;
        push @{ $self->{calls} }, "patch_status $kind";
        push @{ $self->{status_writes} }, Storable::dclone($a{patch}{status});
        die $self->{patch_fail} if $self->{patch_fail};
        die "Kubernetes API error (patch_status $kind): 404 NotFound\n" unless $self->{object};
        merge($self->{object}{status} //= {}, $a{patch}{status});
        return 1;
    }
    sub merge {
        my ($into, $patch) = @_;
        for my $k (keys %$patch) {
            if    (!defined $patch->{$k})      { delete $into->{$k} }
            elsif (ref $patch->{$k} eq 'HASH') { merge($into->{$k} = ref $into->{$k} eq 'HASH' ? $into->{$k} : {}, $patch->{$k}) }
            else                               { $into->{$k} = $patch->{$k} }
        }
    }
    sub record { my $s = ($_[0]{object} // {})->{status} // {}; return ($s->{controlPlanes}, ($s->{apiServer} // {})->{tlsSans}) }
}

package BootOcp { sub new { bless {}, shift } sub verbose { 0 } }

package main;

sub capture (&) {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die $!;
    open my $efh, '>', \$err or die $!;
    my ($rv, $died);
    {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        $rv = eval { $code->() };
        $died = $@;
    }
    return { rv => $rv, out => $out, err => $err, died => $died };
}

sub config_for {
    my ($yaml) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8($yaml);
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

# Two control planes on ssh hosts, one tls_san: name. police1 is `otho` (the
# ssh host's short name, control_plane_node_name), police2 is `police2`.
sub ha_yaml {
    my (@sans) = @_;
    my $tls = @sans ? "    tls_san:\n".join('', map { "      - $_\n" } @sans) : '';
    return <<"YAML";
name: amdlab
nocert: true
kubernetes:
  dist: rke2
control_planes:
  - provider: ssh
    host: otho.lab
$tls  - provider: ssh
    host: crag.lab
YAML
}

sub ocpnode {
    my ($name, %o) = @_;
    return {
        apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
        metadata   => { name => $name, namespace => 'ocp-system' },
        spec       => { role => $o{role} // 'control-plane', providerRef => 'ssh-default',
                        ($o{host} ? (host => $o{host}) : ()) },
        status     => { phase => $o{phase} // 'Ready',
                        ($o{ip} ? (publicIP => $o{ip}) : ()) },
    };
}

sub object_with { { apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
                    metadata => { name => 'cluster', namespace => 'ocp-system' }, @_ } }

# The apply seen by record_control_planes: its cluster object on the fake api.
sub apply_on {
    my ($api) = @_;
    my $apply = OCP::Cmd::Apply->new(command_chain => [ BootOcp->new ]);
    $apply->{_k8s_api} = $api;
    return $apply;
}

my $CP_IP = '10.230.30.52';

#### 1. the record

subtest 'the record: the first control plane, then the Ready control-plane OCPNodes, sorted' => sub {
    my $config = config_for(ha_yaml('api.example'));
    my $api = FakeApi->new(ocpnodes => [
        ocpnode('otho', ip => '192.0.2.99'),                # police1's own OCPNode: $cp_ip wins
        ocpnode('police3', ip => '10.230.30.56'),
        ocpnode('police2', host => '10.230.30.54'),        # no publicIP yet: spec.host
        ocpnode('police4', ip => '10.230.30.58', phase => 'Installing'),   # not joined
        ocpnode('brain',   ip => '10.230.30.60', role => 'worker'),         # no control plane
    ]);
    my ($cps, $sans) = OCP::Cmd::Apply::CR::control_plane_record($api, $config, $CP_IP);
    is_deeply $cps, [
        { name => 'otho',    address => $CP_IP },
        { name => 'police2', address => '10.230.30.54' },
        { name => 'police3', address => '10.230.30.56' },
    ], 'police1 at the run\'s address, then the Ready control planes by name; no worker, none still joining';
    is_deeply $sans, [ OCP::Cmd::Apply::Bootstrap::cp_tls_sans($config, $CP_IP, '10.230.30.54', '10.230.30.56') ],
        'the list is cp_tls_sans with those addresses folded in';
    is_deeply $sans, [ sort $CP_IP, '10.230.30.54', '10.230.30.56', 'api.example', 'crag.lab', 'otho.lab' ],
        'entry by entry: every control-plane address, the ocp.yaml hosts and the tls_san: name';
};

subtest 'the record: no OCPNode CRD (404) is no other control plane' => sub {
    my $config = config_for(ha_yaml());
    my $api = FakeApi->new(list_fail => "Kubernetes API error (list OCPNode): 404 NotFound\n");
    my ($cps) = OCP::Cmd::Apply::CR::control_plane_record($api, $config, $CP_IP);
    is_deeply $cps, [ { name => 'otho', address => $CP_IP } ], 'police1 alone';
};

#### 2. fresh deploy

# Deploy::deploy with every step but the cluster object, the record and the
# control-plane joins stubbed; with $join, police2 is "joined" by the CLI
# reconcile and its OCPNode turns Ready on the fake api.
sub fresh_deploy {
    my (%o) = @_;
    my $config = config_for(ha_yaml('api.example'));
    my $api    = FakeApi->new(%{ $o{api} // {} });
    my $apply  = apply_on($api);
    my $done   = sub { 'unchanged' };
    my @record_at;
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_ensure_crds = sub { 1 };
    local *OCP::Cmd::Apply::_setup_registry = sub {
        push @record_at, [ 'registry', scalar @{ $api->{status_writes} } ];
        'unchanged';
    };
    local *OCP::Cmd::Apply::_configure_registry_dns               = $done;
    local *OCP::Cmd::Apply::_setup_nfd                            = $done;
    local *OCP::Cmd::Apply::_setup_gpu_operator                   = $done;
    local *OCP::Cmd::Apply::_report_component                     = $done;
    local *OCP::Cmd::Apply::_apply_cert_manager                   = $done;
    local *OCP::Cmd::Apply::_wait_cert_manager_and_create_issuers = $done;
    local *OCP::Cmd::Apply::_setup_cilium_gateway                 = $done;
    local *OCP::Cmd::Apply::_ensure_providers                     = $done;
    local *OCP::Cmd::Apply::_migrate_legacy_nodes                 = $done;
    local *OCP::Cmd::Apply::_ensure_cp_ocpnode                    = $done;
    local *OCP::Cmd::Apply::AMDGPU::step = sub { { failed => [] } };
    local *OCP::Cmd::Apply::_ensure_control_plane_ocpnodes = sub {
        push @{ $api->{ocpnodes} }, ocpnode('police2', host => 'crag.lab', phase => 'Pending');
        return ({ metadata => { name => 'police2' } });
    };
    local *OCP::Cmd::Apply::_cli_reconcile_workers = sub {
        $api->{ocpnodes}[-1] = ocpnode('police2', host => 'crag.lab', ip => '10.230.30.54');
        return ({ name => 'police2', phase => 'Ready', message => '' });
    };
    local *OCP::Cmd::Apply::_print_worker_status = sub { 1 };
    my $r = capture { OCP::Cmd::Apply::Deploy::deploy($apply, {
        config => $config, api => $api, cp_name => 'otho', cp_ip => $CP_IP,
        provider => 'ssh', ssh_key_path => '/nonexistent', deploy_step => 2,
    }) };
    return { %$r, api => $api, apply => $apply, config => $config, record_at => \@record_at };
}

subtest 'fresh deploy: both lists, right after the object, again once police2 joined' => sub {
    my $r = fresh_deploy();
    is $r->{died}, '', 'deploy ran through' or return diag $r->{died};

    my @record = grep { exists $_->{controlPlanes} } @{ $r->{api}{status_writes} };
    is scalar(@record), 2, 'two record writes: police1 up, then police2 joined';
    is_deeply $r->{record_at}, [ [ 'registry', 1 ] ], 'the first before the registry, the first step after the object';
    is_deeply $record[0]{controlPlanes}, [ { name => 'otho', address => $CP_IP } ], 'first: police1';
    is_deeply $record[0]{apiServer}{tlsSans}, [ sort $CP_IP, 'api.example', 'crag.lab', 'otho.lab' ],
        'first: the list police1 was handed, at the run\'s address';
    is $record[0]{reconciler}, 'cli', 'written as the cli';

    my ($cps, $sans) = $r->{api}->record;
    is_deeply $cps, [ { name => 'otho', address => $CP_IP }, { name => 'police2', address => '10.230.30.54' } ],
        'the object: both control planes';
    is_deeply $sans, [ sort $CP_IP, '10.230.30.54', 'api.example', 'crag.lab', 'otho.lab' ],
        'and police2\'s address in the list';
    like $r->{out}, qr/\[ok\] Recorded the control planes and their tls-san list in the cluster object/, 'said on STDOUT';
    is $r->{err}, '', 'nothing on STDERR';
    is_deeply $r->{apply}{_apply_warnings} // [], [], 'no warning counted';
};

subtest 'fresh deploy: a record that cannot be written changes nothing about the rollout' => sub {
    my $r = fresh_deploy(api => { patch_fail => "Kubernetes API error (patch_status OCPCluster): 422 Invalid\n" });
    is $r->{died}, '', 'deploy ran through all the same' or return diag $r->{died};
    my @warn = grep { /\[WARN\]/ } split /\n/, $r->{err};
    is scalar(@warn), 2, 'one [WARN] per record write' or diag $r->{err};
    like $warn[0], qr/\[WARN\] The control planes and their tls-san list were not recorded in the cluster object: .*422 Invalid/,
        'naming what was not recorded and the cause';
    like $r->{err}, qr/The cluster is up; only the record is missing/, 'and that the cluster is up';
    is_deeply $r->{apply}{_apply_warnings}, [ 'control-plane record', 'control-plane record' ], 'counted as warnings';
    is_deeply $r->{apply}{_failed_components} // [], [], 'nothing counted as failed: the exit code is the rollout\'s';
};

#### 3. reconcile

subtest 'reconcile: unchanged values write nothing' => sub {
    my $config = config_for(ha_yaml('api.example'));
    my $api = FakeApi->new(object => object_with(spec => {}),
                           ocpnodes => [ ocpnode('police2', ip => '10.230.30.54') ]);
    my $apply = apply_on($api);

    my $first = capture { OCP::Cmd::Apply::CR::record_control_planes($apply, $api, $config, $CP_IP) };
    is $first->{rv}, 1, 'the first run writes';
    is scalar(@{ $api->{status_writes} }), 1, 'one status write';

    @{ $api->{calls} } = ();
    my $again = capture { OCP::Cmd::Apply::CR::record_control_planes($apply, $api, $config, $CP_IP) };
    is $again->{rv}, 0, 'the second finds it recorded';
    is scalar(@{ $api->{status_writes} }), 1, 'and writes nothing';
    is_deeply $api->{calls}, [ 'list OCPNode', 'get OCPCluster' ], 'one list, one read, no write';
    like $again->{out}, qr/\[ok\] Control-plane record up to date/, 'said as up to date';
    is $again->{err}, '', 'nothing on STDERR';
};

subtest 'reconcile: a tls_san: entry changed in ocp.yaml rewrites the list' => sub {
    my $api = FakeApi->new(object => object_with(spec => {}));
    my $apply = apply_on($api);
    capture { OCP::Cmd::Apply::CR::record_control_planes($apply, $api, config_for(ha_yaml('api.example')), $CP_IP) };

    my $r = capture { OCP::Cmd::Apply::CR::record_control_planes($apply, $api, config_for(ha_yaml('k8s.example')), $CP_IP) };
    is $r->{rv}, 1, 'written';
    my (undef, $sans) = $api->record;
    ok( (grep { $_ eq 'k8s.example' } @$sans), 'the new name is in the list');
    ok !(grep { $_ eq 'api.example' } @$sans), 'the dropped one is gone: the list is replaced whole';
};

subtest 'reconcile path: the record is written after the node CRs, never counted as a component' => sub {
    my $src = path('lib/OCP/Cmd/Apply/Drift.pm')->slurp_utf8;
    my ($body) = $src =~ /^sub reconcile_components \{(.*?)^\}/ms;
    like $body, qr/_ensure_cp_ocpnode.*record_control_planes\(\$self, \$self->_k8s_api, \$config, \$cp_ip\)/s,
        'reconcile_components records with the cp_ip it reaches police1 at, after the node CRs';
    unlike $body, qr/record_control_planes[^;]*;\s*\$(?:updated|checked)\+\+/, 'and counts nothing for it';
};

#### 4. ocp node add

sub add_cmd {
    my (%o) = @_;
    my $add = OCP::Cmd::Node::Add->new(name => $o{name} // 'police5', role => $o{role} // 'control-plane');
    return $add;
}

subtest 'node add: the new control plane is in both lists after the join' => sub {
    my $config = config_for(ha_yaml('api.example'));
    my $api = FakeApi->new(object => object_with(spec => {}), ocpnodes => [ ocpnode('police2', ip => '10.230.30.54') ]);
    my $apply = apply_on($api);
    capture { OCP::Cmd::Apply::CR::record_control_planes($apply, $api, $config, $CP_IP) };

    push @{ $api->{ocpnodes} }, ocpnode('police5', ip => '10.230.30.70');
    my $add = add_cmd();
    my $r;
    {
        no warnings 'redefine';
        local *OCP::Config::cluster_status = sub { { name => 'otho', public_ip => $CP_IP } };
        $r = capture { $add->_record_control_plane($api, $config) };
    }
    is $r->{rv}, 1, 'written';
    my ($cps, $sans) = $api->record;
    is_deeply $cps->[-1], { name => 'police5', address => '10.230.30.70' }, 'police5 at the end of the control planes';
    is scalar(@$cps), 3, 'the ones before it kept';
    ok( (grep { $_ eq '10.230.30.70' } @$sans), 'its address in the tls-san list');
    ok( (grep { $_ eq '10.230.30.54' } @$sans), 'police2\'s still there');
    like $r->{out}, qr/\[ok\] Recorded control plane 'police5'/, 'said on STDOUT';
};

# execute, robocop path, with everything around the record stubbed.
sub add_execute {
    my (%o) = @_;
    my $config = config_for(ha_yaml());
    my $api = FakeApi->new(object => object_with(spec => {}), %{ $o{api} // {} },
                           ocpnodes => [ ocpnode('police5', ip => '10.230.30.70') ]);
    my $add = add_cmd(role => $o{role});
    no warnings 'redefine';
    local *OCP::Cmd::Node::Add::_k8s                     = sub { $api };
    local *OCP::Cmd::Node::Add::_say_failed_is_terminal  = sub { 0 };
    local *OCP::Cmd::Node::Add::_resolve_provider        = sub { { metadata => { name => 'hetzner-default' }, spec => { type => 'hetzner' } } };
    local *OCP::Cmd::Node::Add::_validate_flags          = sub { 1 };
    local *OCP::Cmd::Node::Add::_refuse_unstored_node_ip = sub { 1 };
    local *OCP::Cmd::Node::Add::_build_cr                = sub { { kind => 'OCPNode', metadata => { name => 'police5' } } };
    local *OCP::Cmd::Node::Add::_ssh_keys_note           = sub { '' };
    local *OCP::Cmd::Node::Add::_robocop_ready           = sub { 1 };
    local *OCP::Cmd::Node::Add::_poll_until_ready        = sub { 1 };
    local *OCP::Cmd::Node::Add::_check_node_ip           = sub { 1 };
    local *OCP::Cmd::Node::Add::_config                  = sub { $config };
    local *OCP::Config::cluster_status                   = sub { { name => 'otho', public_ip => $CP_IP } };
    local *FakeApi::ensure = sub { push @{ $_[0]{calls} }, "ensure $_[1]{kind}"; $_[1] };
    my $r = capture { $add->execute([], []) };
    return { %$r, api => $api };
}

subtest 'node add, control plane: execute records it once it is Ready' => sub {
    my $r = add_execute();
    is $r->{died}, '', 'ran' or return diag $r->{died};
    is $r->{rv}, 0, 'exit 0';
    my ($cps) = $r->{api}->record;
    is_deeply $cps, [ { name => 'otho', address => $CP_IP }, { name => 'police5', address => '10.230.30.70' } ],
        'police5 recorded';
};

subtest 'node add, worker: nothing recorded' => sub {
    my $r = add_execute(role => 'worker');
    is $r->{rv}, 0, 'exit 0';
    is_deeply $r->{api}{status_writes}, [], 'no status write';
    # k487: read once, before the first write, for the release it records --
    # and only that: nothing of the record is read or written for a worker.
    is_deeply [ grep { /OCPCluster/ } @{ $r->{api}{calls} } ], [ 'get OCPCluster' ],
        'the cluster object is read only for its release';
};

subtest 'node add: a failed write is a [WARN], the node is Ready and the exit stays 0' => sub {
    my $r = add_execute(api => { patch_fail => "Kubernetes API error (patch_status OCPCluster): 403 Forbidden\n" });
    is $r->{died}, '', 'no death' or return diag $r->{died};
    is $r->{rv}, 0, 'exit 0: the join succeeded';
    like $r->{out}, qr/Node 'police5' is Ready\./, 'Ready said as before';
    my @warn = grep { /\[WARN\]/ } split /\n/, $r->{err};
    is scalar(@warn), 1, 'one [WARN]' or diag $r->{err};
    like $warn[0], qr/Node 'police5' is Ready, but it was not recorded in the cluster object: .*403 Forbidden/,
        'what was not recorded, and the cause';
    like $r->{err}, qr/Until `ocp apply` records it/, 'and what fixes it';
};

#### 5. apply: a failed write

for my $case (
    [ 'the status write fails', { object => object_with(spec => {}), patch_fail => "Kubernetes API error (patch_status OCPCluster): 422 Invalid\n" }, qr/422 Invalid/ ],
    [ 'the OCPNode list fails', { object => object_with(spec => {}), list_fail => "Kubernetes API error (list OCPNode): 500 InternalError\n" }, qr/could not read OCPNodes: .*500/ ],
    [ 'the object is not there', {}, qr/no OCPCluster ocp-system\/cluster to record the control planes in/ ],
) {
    my ($what, $api_opt, $cause) = @$case;
    subtest "apply: $what -- one [WARN], counted, no death" => sub {
        my $api = FakeApi->new(%$api_opt);
        my $apply = apply_on($api);
        my $r = capture { OCP::Cmd::Apply::CR::record_control_planes($apply, $api, config_for(ha_yaml()), $CP_IP) };
        is $r->{died}, '', 'no death';
        is $r->{rv}, undef, 'undef: failed';
        my @warn = grep { /\[WARN\]/ } split /\n/, $r->{err};
        is scalar(@warn), 1, 'one [WARN] line' or diag $r->{err};
        like $warn[0], $cause, 'with the cause';
        unlike $r->{err}, qr/ at \S+ line \d+/, 'without a Perl source location';
        is_deeply $apply->{_apply_warnings}, [ 'control-plane record' ], 'counted as an apply warning';
        is_deeply $apply->{_failed_components} // [], [], 'not as a failed component';
        is $r->{out}, '', 'no [ok] on STDOUT';
    };
}

subtest 'apply: no address for the first control plane -- no record, a [WARN]' => sub {
    my $api = FakeApi->new(object => object_with(spec => {}));
    my $apply = apply_on($api);
    my $r = capture { OCP::Cmd::Apply::CR::record_control_planes($apply, $api, config_for(ha_yaml()), undef) };
    is $r->{rv}, undef, 'failed';
    like $r->{err}, qr/no address is known for the first control plane/, 'said why';
    is_deeply $api->{status_writes}, [], 'nothing written: a list without police1 would be wrong';
};

#### 6. end to end: what robocop hands the join

subtest 'end to end: robocop hands a control-plane join exactly the stored list' => sub {
    my $config = config_for(ha_yaml('api.example'));
    my $api = FakeApi->new(object => object_with(spec => {}), ocpnodes => [ ocpnode('police2', ip => '10.230.30.54') ]);
    capture { OCP::Cmd::Apply::CR::record_control_planes(apply_on($api), $api, $config, $CP_IP) };
    my (undef, $stored) = $api->record;
    ok scalar(@$stored), 'a list was stored';

    my $ctrl = OCP::Robocop::Controller->new(
        kube => $api, ssh_key => 'K', server_url => 'U', join_token => 'T',
        distribution => 'rke2', pod_cidr => '10.42.0.0/16', reconciler_id => 'robocop@pod-1');
    # The same read hands the registry settings (k508): an object without
    # spec.registry says so in a line of its own, which this claim leaves out.
    my $r = capture { $ctrl->_cluster_join_args(ocpnode('police3', phase => 'Pending')) };
    is $r->{died}, '', 'read' or return diag $r->{died};
    is_deeply $r->{rv}{tls_san}, $stored, 'tls_san is the stored list, entry by entry';
    is_deeply $r->{rv}{tls_san},
        [ OCP::Cmd::Apply::Bootstrap::cp_tls_sans($config, $CP_IP, '10.230.30.54') ],
        'which is the CLI\'s list for the same cluster';
    unlike $r->{err}, qr/tls-san/, 'and robocop says nothing about a missing list';
};

done_testing;
