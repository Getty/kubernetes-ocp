#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;

use lib 'lib';

#
# k446: only `ocp apply` handed a control-plane join the cluster's tls-san list
# (OCP::Cmd::Apply::Bootstrap::cp_tls_sans, k137). `ocp node add NAME --role
# control-plane` built its OCP::Node without one, so the control plane it
# joined carried only its own address in its serving certificate: a client
# reaching it by another control plane's address, or by the operator's own
# name for the API (tls_san:, k453), was refused.
#
# This file holds node add's control-plane join to `ocp apply`'s for the same
# OCPNode CR (as node add writes it) and the same ocp.yaml: the same tls_san
# handed to OCP::Node, the same tls_san in the install task -- and that list
# is the cluster's, named here entry by entry, so two empty lists do not pass.
# A worker gets none on either path.
#

use OCP;
use OCP::Provider;
use OCP::Node;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Node::Add;
use OCP::Config;
use Path::Tiny qw(path);
use File::Temp qw(tempdir);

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
    sub name  { 'police3' }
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
    # k501: no join token in secrets.yaml -- the joins read it over SSH, as before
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
{
    package FakeProvider;
    sub new              { bless {}, shift }
    sub create_server    { { id => 'S1', ip => '10.0.0.9' } }
    sub wait_for_running { $_[1] }
}

# Two control planes in ocp.yaml, the first with a name of the operator's own
# for the API (tls_san:, k453). police1's address is what both paths join at.
sub project {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8(<<'YAML');
name: k446
control_planes:
  - name: police1
    provider: ssh
    host: 10.0.0.1
    tls_san:
      - api.example.com
  - name: police2
    provider: ssh
    host: 10.0.0.2
YAML
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

# The cluster's list, as cp_tls_sans sorts it.
my @CLUSTER_SANS = ('10.0.0.1', '10.0.0.2', 'api.example.com');

# The OCPNode CR a caller handed to OCP::Node->from_cr, and its deps.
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

# The install task's parameters for that CR and those deps, run through the
# real OCP::Node with the machine layers faked (as t/358).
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

sub install_params {
    my ($call) = @_;
    my ($cr, $deps) = @$call;
    no warnings 'redefine', 'once';
    local *OCP::Versions::get_component_version = sub { 'v9.9.9' };
    local *OCP::K8s::patch_status = sub { return };
    @FakeRex::calls = ();
    my $node = OCP::Node->from_cr({
            %$cr,
            metadata => { %{ $cr->{metadata} }, resourceVersion => '1' },
            status   => { phase => 'Installing', publicIP => '10.0.0.9' },
        },
        k8s => Anything->new, provider => FakeProvider->new,
        ssh_key => 'KEY', server_url => 'https://10.0.0.1:9345', join_token => 'TOKEN',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex',
        map { exists $deps->{$_} ? ($_ => $deps->{$_}) : () } qw( tls_san pod_cidr ),
    );
    $node->_install_kubernetes;
    return $FakeRex::calls[0];
}

# The two CLI joins of one OCPNode, as `ocp node add NAME --role $role` writes it.
sub joins {
    my ($role) = @_;
    my $add = OCP::Cmd::Node::Add->new(k8s => FakeApi->new, name => 'police3',
                                       role => $role, host => '10.0.0.9');
    my $cr = $add->_build_cr('ssh-default');
    local $OCPNODE = { %$cr, status => { phase => 'Pending' } };

    my %call;
    $call{'node add'} = from_cr_call {
        $add->_cli_reconcile($cr, FakeApi->new, project(), FakeSecrets->new);
    };
    $call{'ocp apply'} = from_cr_call {
        OCP::Cmd::Apply::CR::cli_reconcile_workers(
            OCP::Cmd::Apply->new(command_chain => [ FakeOcp->new ]), FakeApi->new, project(),
            [ 'police3' ],
            { ssh_key_path => '/nonexistent', cp_ip => '10.0.0.1', secrets => FakeSecrets->new });
    };
    return \%call;
}

subtest 'a control plane: node add hands OCP::Node the tls-san list ocp apply does' => sub {
    my $call = joins('control-plane');
    ok $call->{$_}, "$_: a node was built" or return for sort keys %$call;
    is $call->{$_}[0]{spec}{role}, 'control-plane', "$_: the OCPNode is a control plane"
        for sort keys %$call;

    is_deeply $call->{'ocp apply'}[1]{tls_san}, \@CLUSTER_SANS,
        'ocp apply: every control-plane address and the tls_san: name';
    is_deeply $call->{'node add'}[1]{tls_san}, \@CLUSTER_SANS,
        'node add: every control-plane address and the tls_san: name';
    is_deeply $call->{'node add'}[1]{tls_san}, $call->{'ocp apply'}[1]{tls_san},
        'the same list on both paths';
    is_deeply $call->{'node add'}[1]{tls_san},
        [ OCP::Cmd::Apply::Bootstrap::cp_tls_sans(project(), '10.0.0.1') ],
        'and it is cp_tls_sans\' for this ocp.yaml and police1\'s address';

    my %task = map { $_ => install_params($call->{$_}) } sort keys %$call;
    ok $task{$_}, "$_: the install task ran" or return for sort keys %task;
    is $task{'node add'}[0], $task{'ocp apply'}[0], 'the same install task';
    is_deeply $task{'node add'}[1]{tls_san}, [ @CLUSTER_SANS[0, 1], '10.0.0.9', $CLUSTER_SANS[2] ],
        'node add: the install task\'s tls_san is the cluster\'s list and the node\'s own address';
    is_deeply $task{'node add'}[1], $task{'ocp apply'}[1],
        'the install task\'s parameters are ocp apply\'s for the same CR';
};

subtest 'a worker: no tls-san on either path' => sub {
    my $call = joins('worker');
    ok $call->{$_}, "$_: a node was built" or return for sort keys %$call;
    ok !exists $call->{$_}[1]{tls_san}, "$_: no tls_san handed to OCP::Node"
        for sort keys %$call;

    my %task = map { $_ => install_params($call->{$_}) } sort keys %$call;
    ok $task{$_}, "$_: the install task ran" or return for sort keys %task;
    ok !exists $task{$_}[1]{tls_san}, "$_: no tls_san in the install task"
        for sort keys %task;
};

done_testing;
