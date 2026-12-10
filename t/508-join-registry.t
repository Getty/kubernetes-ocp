#!/usr/bin/env perl
# karr k508 (found in k137): a joined node's registries.yaml ignored ocp.yaml's
# registry: block. police1's install (OCP::Cmd::Apply::Bootstrap) hands the
# Rexfile registry_cache / registry_upstream / registry_name; OCP::Node built
# the join task's parameters without them (its registry_cfg attribute was
# never read), so every control plane and worker the CLI or robocop joined
# got the Rexfile's defaults -- docker.io through localhost:30500, the
# internal registry through localhost:30501, the name ocp.internal -- even
# where ocp.yaml named external endpoints.
#
# Claims:
#   1. OCP::Node puts registry_cfg's cache / upstream / name on the join task
#      as registry_cache / registry_upstream / registry_name, for a worker
#      and a control plane alike; no registry_cfg (or one without a value)
#      leaves the three out, so the task's parameters are those of before
#      and the Rexfile's defaults decide;
#   2. both CLI joins -- `ocp node add` and `ocp apply`'s -- hand OCP::Node
#      ocp.yaml's registry: block, and the join task gets the very values
#      police1's install gets (OCP::Config's accessors); without the block,
#      none;
#   3. the cluster object carries the three (spec.registry, written by
#      OCP::ClusterObject::spec_for from ocp.yaml);
#   4. robocop, which has no ocp.yaml, reads spec.registry off the cluster
#      object for a node it is about to install -- worker or control plane --
#      and hands it to OCP::Node; an older object without spec.registry, or
#      no object at all, joins with the defaults and says so in one line; a
#      read that fails joins nothing this time (never a guess at the mirrors,
#      which a Ready node keeps); a node past its install reads nothing.
#
# Network-free: FakeSSH/FakeRex for the machine, a recording transport under
# a real Kubernetes::REST for robocop (as t/478), never a live cluster.

use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON::MaybeXS ();
use Path::Tiny qw(path);

use lib 'lib';

use OCP;
use OCP::ClusterObject;
use OCP::Config;
use OCP::K8s;
use OCP::Node;
use OCP::Provider;
use OCP::Versions;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Node::Add;

no warnings 'once';

my %REGISTRY = (
    cache    => 'http://cache.example:5000',
    upstream => 'http://registry.example:5000',
    name     => 'registry.example',
);
my @KEYS = qw( registry_cache registry_upstream registry_name );

#### the machine, faked ----------------------------------------------------------

{
    package FakeRex;
    our @calls;
    sub new      { bless {}, shift }
    sub run_task { my ($s, $task, %p) = @_; push @calls, [ $task, \%p ]; 1 }
}
{
    package FakeSSH;
    sub new          { bless {}, shift }
    sub wait_for_ssh { 1 }
}
{
    package Anything;
    sub new { bless {}, shift }
}
{
    package FakeProvider;
    sub new              { bless {}, shift }
    sub create_server    { { id => 'S1', ip => '10.0.0.9' } }
    sub wait_for_running { $_[1] }
}

# The join task OCP::Node runs for an OCPNode of $role, with these from_cr
# arguments on top of the usual ones: [ task, params ].
sub join_task {
    my ($role, %deps) = @_;
    no warnings 'redefine';
    local *OCP::Versions::get_component_version = sub { 'v9.9.9' };
    local *OCP::K8s::patch_status = sub { return };
    local *OCP::Node::_seed_known_hosts = sub { '/dev/null' };
    local *OCP::Node::_pin_host_keys    = sub { 1 };
    @FakeRex::calls = ();
    my $node = OCP::Node->from_cr({
            metadata => { name => 'node-9', namespace => 'ocp-system', resourceVersion => '1' },
            spec     => { role => $role, host => '10.0.0.9' },
            status   => { phase => 'Installing', publicIP => '10.0.0.9' },
        },
        k8s => Anything->new, ssh_key => 'KEY',
        server_url => 'https://10.0.0.1:9345', join_token => 'TOKEN',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex',
        %deps,
    );
    $node->_install_kubernetes;
    return $FakeRex::calls[0];
}

#### 1. OCP::Node ---------------------------------------------------------------

subtest 'OCP::Node: registry_cfg reaches the join task, for a worker and a control plane' => sub {
    for my $case (
        [ worker          => 'rke2', 'install_rke2_agent' ],
        [ 'control-plane' => 'rke2', 'install_rke2_server' ],
        [ worker          => 'k3s',  'install_k3s_agent' ],
    ) {
        my ($role, $dist, $want_task) = @$case;
        my $what = "$role ($dist)";
        my $task = join_task($role, distribution => $dist, registry_cfg => { %REGISTRY });
        ok $task, "$what: the task ran" or next;
        is $task->[0], $want_task, "$what: $want_task";
        is $task->[1]{registry_cache},    $REGISTRY{cache},    "$what: registry_cache is registry.cache";
        is $task->[1]{registry_upstream}, $REGISTRY{upstream}, "$what: registry_upstream is registry.upstream";
        is $task->[1]{registry_name},     $REGISTRY{name},     "$what: registry_name is registry.name";
    }
};

subtest 'OCP::Node: no registry settings, no registry parameters -- the Rexfile defaults decide' => sub {
    for my $role (qw( worker control-plane )) {
        my $before = join_task($role);
        ok $before, "$role: the task ran" or next;
        ok !exists $before->[1]{$_}, "$role, no registry_cfg: no $_" for @KEYS;

        for my $cfg ({}, { cache => '', upstream => undef, name => '' }) {
            my $task = join_task($role, registry_cfg => $cfg);
            is_deeply $task, $before, "$role, registry_cfg without a value: the task's parameters are those of before";
        }

        my $one = join_task($role, registry_cfg => { cache => $REGISTRY{cache} });
        is $one->[1]{registry_cache}, $REGISTRY{cache}, "$role, only cache set: registry_cache";
        ok !exists $one->[1]{$_}, "$role, only cache set: no $_"
            for qw( registry_upstream registry_name );
    }
};

#### 2. the CLI joins (the harness of t/446) --------------------------------------

our $OCPNODE;

{
    package FakeApi;
    sub new  { bless {}, shift }
    sub k8s  { $_[0] }
    sub object_to_struct { $_[1] }
    sub patch_status { 1 }
    sub patch { 1 }
    sub get {
        my ($self, $kind) = @_;
        return $main::OCPNODE if $kind eq 'OCPNode';
        return {
            apiVersion => 'ocp.internal/v1', kind => 'OCPNodeProvider',
            metadata   => { name => 'ssh-default', namespace => 'ocp-system' },
            spec       => { type => 'ssh' },
        } if $kind eq 'OCPNodeProvider';
        return undef;
    }
}
{
    package FakeNode;
    sub reconcile_until_ready { 1 }
    sub phase { 'Ready' }
    sub name  { 'node-9' }
    sub cr    { { status => {} } }
    sub lease_conflict { undef }
    sub host_key_mismatch { undef }
}
{
    package FakeOcp;
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}
{
    package FakeSecrets;
    sub join_token      { undef }
    sub new             { bless {}, shift }
    sub read_kubeconfig { undef }
}
{
    package FakeKey;
    sub new            { bless {}, shift }
    sub path           { '/nonexistent' }
    sub content        { 'KEY' }
    sub label          { 'the test key' }
    sub origin         { 'bootstrap' }
    sub migration_hint { '' }
}

sub project {
    my ($registry) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8("name: k508\ncontrol_planes:\n  provider: ssh\n  host: 10.0.0.1\n"
        . ($registry ? "registry:\n" . join('', map { "  $_: $registry->{$_}\n" } sort keys %$registry) : ''));
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

# The arguments a caller handed OCP::Node->from_cr: [ cr, args ].
sub from_cr_call (&) {
    my ($run) = @_;
    my @calls;
    no warnings 'redefine';
    local *OCP::Node::from_cr     = sub { my ($c, $cr, %d) = @_; push @calls, [ $cr, \%d ]; bless {}, 'FakeNode' };
    local *OCP::Provider::from_cr = sub { FakeProvider->new };
    local *OCP::SSH::new = sub { bless {}, $_[0] };
    local *OCP::SSH::run = sub { { stdout => "K10::token\n", stderr => '', exit => 0 } };
    local *OCP::Cmd::Node::Add::cluster_ssh_key = sub { FakeKey->new };
    my ($out, $err) = ('', '');
    {
        open my $ofh, '>', \$out or die;
        open my $efh, '>', \$err or die;
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        $run->();
    }
    return $calls[0];
}

# Both CLI joins of one OCPNode of $role against this ocp.yaml.
sub cli_joins {
    my ($role, $config) = @_;
    my $add = OCP::Cmd::Node::Add->new(k8s => FakeApi->new, name => 'node-9',
                                       role => $role, host => '10.0.0.9');
    my $cr = $add->_build_cr('ssh-default');
    local $OCPNODE = { %$cr, status => { phase => 'Pending' } };
    return {
        'node add'  => from_cr_call {
            $add->_cli_reconcile($cr, FakeApi->new, $config, FakeSecrets->new);
        },
        'ocp apply' => from_cr_call {
            OCP::Cmd::Apply::CR::cli_reconcile_workers(
                OCP::Cmd::Apply->new(command_chain => [ FakeOcp->new ]), FakeApi->new, $config,
                [ 'node-9' ],
                { ssh_key_path => '/nonexistent', cp_ip => '10.0.0.1', secrets => FakeSecrets->new });
        },
    };
}

subtest 'the CLI joins: ocp.yaml\'s registry: reaches the join task as it reaches police1\'s install' => sub {
    my $config = project(\%REGISTRY);
    for my $role (qw( worker control-plane )) {
        my $calls = cli_joins($role, $config);
        for my $path (sort keys %$calls) {
            my $what = "$path, $role";
            my $call = $calls->{$path};
            ok $call, "$what: a node was built" or next;
            is_deeply $call->[1]{registry_cfg}, \%REGISTRY, "$what: registry_cfg is ocp.yaml's registry: block";

            my $task = join_task($role, registry_cfg => $call->[1]{registry_cfg});
            # What OCP::Cmd::Apply::Bootstrap hands police1's install_server.
            is $task->[1]{registry_cache},    $config->registry_cache,    "$what: registry_cache as police1's";
            is $task->[1]{registry_upstream}, $config->registry_upstream, "$what: registry_upstream as police1's";
            is $task->[1]{registry_name},     $config->registry_name,     "$what: registry_name as police1's";
        }
    }
};

subtest 'the CLI joins: no registry: block, no registry parameters (today\'s defaults)' => sub {
    my $config = project();
    for my $role (qw( worker control-plane )) {
        my $calls = cli_joins($role, $config);
        for my $path (sort keys %$calls) {
            my $what = "$path, $role";
            ok $calls->{$path}, "$what: a node was built" or next;
            my $cfg  = $calls->{$path}[1]{registry_cfg};
            my $task = join_task($role, (defined $cfg ? (registry_cfg => $cfg) : ()));
            ok !exists $task->[1]{$_}, "$what: no $_" for @KEYS;
        }
    }
};

#### 3. the cluster object --------------------------------------------------------

subtest 'the cluster object carries ocp.yaml\'s registry settings (spec.registry)' => sub {
    my $object = OCP::ClusterObject->new(api => Anything->new);
    is_deeply $object->spec_for(project(\%REGISTRY))->{registry}, \%REGISTRY,
        'set: cache, upstream and name from ocp.yaml';
    is_deeply $object->spec_for(project())->{registry},
        { cache => '', upstream => '', name => 'ocp.internal' },
        'unset: what police1\'s install is handed -- no endpoints, the name ocp.internal';
};

#### 4. robocop (the harness of t/478) ------------------------------------------

package MockResponse {
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub status  { $_[0]{status} }
    sub content { $_[0]{content} }
    sub headers { {} }
}

package MockTransport {
    my $JSON = JSON::MaybeXS->new(utf8 => 1, canonical => 1, convert_blessed => 1);

    sub new { my ($c, %a) = @_; bless {%a}, $c }

    sub call {
        my ($self, $req) = @_;
        my $api = $self->{api};
        my $path = $req->url;
        $path =~ s{^https?://[^/]+}{};
        $path =~ s{\?.*}{};
        push @{ $api->requests }, { method => $req->method, path => $path, body => $req->content };
        my ($status, $struct) = $self->_respond($api, $req->method, $path);
        return MockResponse->new(status => $status, content => $JSON->encode($struct));
    }

    sub _status_body {
        my ($code, $reason, $message) = @_;
        return { kind => 'Status', apiVersion => 'v1', status => 'Failure',
                 code => $code, reason => $reason, message => $message };
    }

    sub _respond {
        my ($self, $api, $method, $path) = @_;
        if ($method eq 'PATCH' && $path =~ m{/status$}) {
            my ($req) = grep { $_->{path} eq $path } reverse @{ $api->requests };
            return (200, JSON::MaybeXS::decode_json($req->{body}));
        }
        return (200, $api->cr)          if $path =~ m{/ocpnodes/([^/]+)$};
        return (200, $api->provider_cr) if $path =~ m{/ocpnodeproviders/([^/]+)$};
        if ($path =~ m{^/apis/ocp\.internal/v1/namespaces/ocp-system/ocpclusters/cluster$}) {
            if (my $code = $api->cluster_status) {
                return ($code, _status_body($code, 'InternalError', 'etcdserver: request timed out'));
            }
            my $c = $api->cluster;
            return $c ? (200, $c)
                      : (404, _status_body(404, 'NotFound', 'ocpclusters.ocp.internal "cluster" not found'));
        }
        return (404, _status_body(404, 'NotFound', "unexpected path $path"));
    }
}

package StrictK8s {
    use Moo;
    use OCP::K8s;
    extends 'Kubernetes::REST';
    use namespace::clean;

    has requests       => (is => 'ro', default => sub { [] });
    has cr             => (is => 'rw');
    has provider_cr    => (is => 'rw');
    has cluster        => (is => 'rw');
    has cluster_status => (is => 'rw');

    sub build {
        my (%args) = @_;
        my $transport = MockTransport->new;
        my $self = StrictK8s->new(
            server                    => { endpoint => 'https://cluster.invalid:6443' },
            credentials               => { token => 'fake-token' },
            resource_map_from_cluster => 0,
            io                        => $transport,
            %args,
        );
        $transport->{api} = $self;
        OCP::K8s->register($self);
        return $self;
    }

    sub cluster_gets {
        my ($self) = @_;
        return grep { $_->{method} eq 'GET' && $_->{path} =~ m{/ocpclusters/} } @{ $self->requests };
    }

    sub status_patches {
        my ($self) = @_;
        return map { JSON::MaybeXS::decode_json($_->{body})->{status} }
               grep { $_->{method} eq 'PATCH' && $_->{path} =~ m{/status$} } @{ $self->requests };
    }
}

package RobocopNode {
    sub new               { my ($c, %a) = @_; bless {%a}, $c }
    sub name              { $_[0]{name} }
    sub phase             { 'Pending' }
    sub reconcile         { 1 }
    sub lease_conflict    { undef }
    sub host_key_mismatch { undef }
}

package main;

use Future;
use OCP::Robocop::Controller;

{
    no warnings 'redefine';
    *OCP::Robocop::Controller::_spawn = sub {
        my ($self, $cr) = @_;
        $self->_reconcile_child($cr);
        return Future->done(0);
    };
}

sub ocpnode {
    my (%opt) = @_;
    return {
        apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
        metadata   => { name => $opt{name} // 'worker-1', namespace => 'ocp-system', resourceVersion => '1' },
        spec       => { role => $opt{role} // 'worker', providerRef => 'ssh-a' },
        status     => { phase => $opt{phase} // 'Pending' },
    };
}

sub cluster_object {
    my (%spec) = @_;
    return {
        apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
        metadata   => { name => 'cluster', namespace => 'ocp-system' },
        spec       => { clusterName => 'lab', tlsSans => [], %spec },
        status     => { apiServer => { tlsSans => ['10.0.0.1'] } },
    };
}

# One watch event through the controller; OCP::Node->from_cr records its
# arguments. Returns (from_cr called?, its args, STDERR, the api).
sub robocop_event {
    my (%opt) = @_;
    my $k = StrictK8s::build(
        cr          => ocpnode(%{ $opt{node} // {} }),
        provider_cr => {
            apiVersion => 'ocp.internal/v1', kind => 'OCPNodeProvider',
            metadata   => { name => 'ssh-a', namespace => 'ocp-system' },
            spec       => { type => 'ssh' },
        },
        (exists $opt{cluster} ? (cluster => $opt{cluster}) : ()),
        ($opt{cluster_status} ? (cluster_status => $opt{cluster_status}) : ()),
    );
    my $ctrl = OCP::Robocop::Controller->new(
        kube => $k, ssh_key => 'K', server_url => 'U', join_token => 'T',
        distribution => 'rke2', pod_cidr => '10.42.0.0/16', reconciler_id => 'robocop@pod-1');

    my ($called, %got);
    my ($out, $err) = ('', '');
    {
        no warnings 'redefine';
        local *OCP::Provider::from_cr = sub { bless {}, 'FakeProviderObj' };
        local *OCP::Node::from_cr = sub {
            my ($class, $cr, %args) = @_;
            $called = 1;
            %got = %args;
            return RobocopNode->new(name => $cr->{metadata}{name});
        };
        open my $o, '>', \$out or die $!;
        open my $e, '>', \$err or die $!;
        local *STDOUT = $o;
        local *STDERR = $e;
        $ctrl->_handle_watch_object($k->get('OCPNode', name => $k->cr->{metadata}{name},
            namespace => 'ocp-system'));
    }
    return ($called, \%got, $err, $k);
}

subtest 'robocop: spec.registry reaches the join of a worker and of a control plane' => sub {
    for my $node ({ name => 'worker-1', role => 'worker' }, { name => 'police2', role => 'control-plane' }) {
        my $what = $node->{role};
        my ($called, $got, $err, $k) = robocop_event(node => $node,
            cluster => cluster_object(registry => { %REGISTRY }));
        ok $called, "$what: OCP::Node is built";
        is_deeply $got->{registry_cfg}, \%REGISTRY, "$what: registry_cfg is the object's spec.registry";
        is scalar($k->cluster_gets), 1, "$what: the cluster object was read once";
        unlike $err, qr/registry/, "$what: nothing said about the registry";
    }
    my (undef, $got) = robocop_event(node => { name => 'police2', role => 'control-plane' },
        cluster => cluster_object(registry => { %REGISTRY }));
    is_deeply $got->{tls_san}, ['10.0.0.1'], 'control plane: the tls-san list from the same read';
};

subtest 'robocop: the defaults ocp apply writes reach the join as no endpoints' => sub {
    my ($called, $got) = robocop_event(
        cluster => cluster_object(registry => { cache => '', upstream => '', name => 'ocp.internal' }));
    ok $called, 'OCP::Node is built';
    my $task = join_task('worker', registry_cfg => $got->{registry_cfg});
    ok !exists $task->[1]{registry_cache},    'no registry_cache: the NodePort default';
    ok !exists $task->[1]{registry_upstream}, 'no registry_upstream: the NodePort default';
    is $task->[1]{registry_name}, 'ocp.internal', 'registry_name ocp.internal, the default anyway';
};

subtest 'robocop: an empty spec.registry is present -- the defaults, and nothing said' => sub {
    my ($called, $got, $err) = robocop_event(cluster => cluster_object(registry => {}));
    ok $called, 'OCP::Node is built';
    is_deeply $got->{registry_cfg}, {}, 'registry_cfg is the empty hash';
    unlike $err, qr/registry/, 'no line about an older ocp';
    my $task = join_task('worker', registry_cfg => $got->{registry_cfg});
    ok !exists $task->[1]{$_}, "no $_: the Rexfile default" for @KEYS;
};

subtest 'robocop: an older cluster object without spec.registry -- the defaults, said in one line' => sub {
    for my $case (
        [ 'no spec.registry',            cluster_object() ],
        [ 'a spec.registry that is none', cluster_object(registry => 'x') ],
        [ 'no cluster object (404)',     undef ],
    ) {
        my ($what, $object) = @$case;
        my ($called, $got, $err, $k) = robocop_event(cluster => $object);
        ok $called, "$what: OCP::Node is built, the join is not held back";
        ok !exists $got->{registry_cfg}, "$what: no registry_cfg -- the Rexfile defaults decide";
        my @lines = grep { /registry/ } split /\n/, $err;
        is scalar(@lines), 1, "$what: one line" or diag $err;
        like $lines[0], qr/worker-1: .*joins with the built-in registry mirrors/, "$what: naming the node and the defaults";
        like $lines[0], $object ? qr/no spec\.registry/ : qr/no cluster object/, "$what: and why";
        is_deeply [ grep { ($_->{phase} // '') eq 'Failed' } $k->status_patches ], [], "$what: not Failed";
    }
};

subtest 'robocop: a read that fails joins nothing this time, and is not Failed' => sub {
    for my $node ({ name => 'worker-1', role => 'worker' }, { name => 'police2', role => 'control-plane' }) {
        my $what = $node->{role};
        my ($called, undef, $err, $k) = robocop_event(node => $node, cluster_status => 500);
        ok !$called, "$what: OCP::Node is never built: no guess at the mirrors";
        is_deeply [ $k->status_patches ], [], "$what: nothing written, the resync looks again";
        my @lines = grep { /not joined this time/ } split /\n/, $err;
        is scalar(@lines), 1, "$what: one line" or diag $err;
        like $lines[0], qr/registry/, "$what: naming the registry settings among what could not be read";
        like $lines[0], qr/500.*the next resync tries again/, "$what: the cause and what happens next";
    }
};

subtest 'robocop: a node past its install reads nothing' => sub {
    for my $phase (qw( Joining Ready Failed )) {
        my ($called, $got, $err, $k) = robocop_event(node => { phase => $phase }, cluster_status => 500);
        is scalar($k->cluster_gets), 0, "$phase worker: the cluster object is not read";
        ok !exists $got->{registry_cfg}, "$phase worker: no registry_cfg";
        unlike $err, qr/registry/, "$phase worker: nothing said";
    }
};

done_testing;
