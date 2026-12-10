#!/usr/bin/env perl
# karr k482 -- ocp node add, ocp node rm and ocp deploy-robocop, by where
# ocp.yaml says robocop runs.
#
# Claims:
#   1. node add's _robocop_ready: run cluster -> the Deployment's Ready
#      replica, as before; run external -> the liveness Lease
#      ocp-system/robocop-external is fresh (renewTime + leaseDurationSeconds
#      not past), never the Deployment; off -> 0 without a read; no block ->
#      the Deployment (a cluster an older OCP turned robocop on for).
#   2. node add's CLI path and node rm hand OCP::Provider->from_cr the local
#      hetzner token for hetzner-default, and none for a provider from `ocp
#      provider add` (k181); node rm opens no secrets for that one.
#   3. deploy-robocop refuses with no block, with robocop off and with run:
#      external, before the cluster is reached, naming the block to write;
#      robocop: true goes on.
#
# Network-free and cluster-free.

use strict;
use warnings;
use Test::More;

use Path::Tiny ();
use POSIX qw( strftime );

use lib 'lib';

use OCP;
use OCP::Cmd::DeployRobocop;
use OCP::Cmd::Node::Add;
use OCP::Cmd::Node::Rm;
use OCP::Config;
use OCP::Provider;
use OCP::Secrets;

my $TOKEN = 'hz-local-token';

package FakeApi {
    sub new { my ($c, %a) = @_; bless { objects => {}, calls => [], %a }, $c }
    sub k8s { $_[0] }
    sub object_to_struct { $_[1] }
    sub get {
        my ($s, $kind, @r) = @_;
        my %a = @r % 2 ? (name => @r) : @r;
        my $key = "$kind/$a{name}";
        push @{ $s->{calls} }, $key;
        return $s->{objects}{$key} // die "404 Not Found: $key\n";
    }
}

package FakeOcp { sub new { bless { config => $_[1] }, $_[0] } sub config { $_[0]{config} } sub verbose { 0 } }

package main;

sub project {
    my ($robocop) = @_;
    my $dir = Path::Tiny->tempdir;
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8("name: k482\ncontrol_planes:\n  provider: hetzner\n"
        . "  public_ip: 1.2.3.4\n" . (defined $robocop ? "robocop: $robocop\n" : ''));
    return $dir;
}

sub config_of { OCP::Config->new(file => $_[0]->child('ocp.yaml')->stringify) }

sub iso { strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($_[0])) }

my %DEPLOYMENT = ('Deployment/robocop' => { status => { readyReplicas => 1 } });
sub lease { my ($renewed, $duration) = @_;
    return ('Lease/robocop-external' => { spec => {
        (defined $renewed ? (renewTime => iso($renewed)) : ()),
        (defined $duration ? (leaseDurationSeconds => $duration) : ()) } }) }

sub ready {
    my ($robocop, %objects) = @_;
    my $dir = project($robocop);
    my $api = FakeApi->new(objects => \%objects);
    my $add = OCP::Cmd::Node::Add->new(k8s => $api, name => 'w1');
    no warnings 'redefine';
    local *OCP::Cmd::Node::Add::_config = sub { config_of($dir) };
    return ($add->_robocop_ready($api) ? 1 : 0, $api->{calls});
}

# --- 1. node add: who drives the node --------------------------------------

subtest 'node add, robocop: true: the Deployment, as before' => sub {
    my ($r, $calls) = ready('true', %DEPLOYMENT);
    is $r, 1, 'a Ready replica: robocop drives';
    is_deeply $calls, [ 'Deployment/robocop' ], 'the Deployment read';
    ($r) = ready('{ run: cluster }');
    is $r, 0, 'no Deployment: the CLI drives';
};

subtest 'node add, run: external: the liveness Lease, never the Deployment' => sub {
    my $now = time;
    my ($r, $calls) = ready('{ run: external }', %DEPLOYMENT, lease($now - 5, 30));
    is $r, 1, 'renewed 5 s ago for 30 s: fresh, robocop drives';
    is_deeply $calls, [ 'Lease/robocop-external' ], 'the Lease read, not the Deployment';
    ($r) = ready('{ run: external }', %DEPLOYMENT, lease($now - 120, 30));
    is $r, 0, 'renewed 120 s ago for 30 s: stale, the CLI drives';
    ($r) = ready('{ run: external }', %DEPLOYMENT);
    is $r, 0, 'no Lease: the CLI drives';
    ($r) = ready('{ run: external }', lease($now - 5, undef));
    is $r, 0, 'a Lease without leaseDurationSeconds: not fresh';
    ($r) = ready('{ run: external }', lease(undef, 30));
    is $r, 0, 'a Lease without renewTime: not fresh';
};

subtest 'node add, robocop off: the CLI drives, nothing read' => sub {
    for my $off ('false', '{ enabled: false }') {
        my ($r, $calls) = ready($off, %DEPLOYMENT, lease(time, 30));
        is $r, 0, "$off: the CLI drives";
        is_deeply $calls, [], "$off: nothing read";
    }
};

subtest 'node add, no robocop: block: the Deployment an older OCP may have left' => sub {
    my ($r, $calls) = ready(undef, %DEPLOYMENT);
    is $r, 1, 'a Ready replica: robocop drives';
    ($r) = ready(undef);
    is $r, 0, 'none: the CLI drives';
};

# --- 2. the local token into from_cr -----------------------------------------

my $DEFAULT = { metadata => { name => 'hetzner-default', namespace => 'ocp-system' },
                spec => { type => 'hetzner', hetzner => { tokenSecretRef => { name => 'hetzner-api-token-hetzner' } } } };
my $ADDED   = { metadata => { name => 'other', namespace => 'ocp-system' },
                spec => { type => 'hetzner', hetzner => { tokenSecretRef => { name => 'ocp-provider-other-token' } } } };

subtest 'node add CLI path: the local token for hetzner-default only' => sub {
    my %seen;
    no warnings 'redefine';
    local *OCP::Provider::from_cr = sub { my ($c, $cr, %o) = @_; $seen{ $cr->{metadata}{name} } = $o{token}; die "stop\n" };
    local *OCP::Secrets::hetzner_token = sub { $TOKEN };
    my $dir    = project('false');
    my $config = config_of($dir);
    my $secrets = OCP::Secrets->new(project_dir => $config->project_dir);
    for my $prov ($DEFAULT, $ADDED) {
        my $api = FakeApi->new(objects => { "OCPNodeProvider/$prov->{metadata}{name}" => $prov });
        my $add = OCP::Cmd::Node::Add->new(k8s => $api, name => 'w1');
        local *OCP::Config::cluster_status = sub { {} };
        eval { $add->_cli_reconcile({ spec => { providerRef => $prov->{metadata}{name} } }, $api, $config, $secrets) };
    }
    is $seen{'hetzner-default'}, $TOKEN, 'hetzner-default: the local token';
    ok exists $seen{other} && !defined $seen{other}, 'a provider from ocp provider add: none (k181)';
};

subtest 'node rm: the local token for hetzner-default only, no secrets opened otherwise' => sub {
    my %seen;
    my $opened = 0;
    no warnings 'redefine';
    local *OCP::Provider::from_cr = sub { my ($c, $cr, %o) = @_; $seen{ $cr->{metadata}{name} } = $o{token}; 'provider' };
    local *OCP::Secrets::hetzner_token = sub { $opened++; $TOKEN };
    my $config = config_of(project('false'));
    for my $prov ($ADDED, $DEFAULT) {
        my $api = FakeApi->new(objects => { "OCPNodeProvider/$prov->{metadata}{name}" => $prov });
        my $rm  = OCP::Cmd::Node::Rm->new(k8s => $api, name => 'w1', _config => $config);
        is $rm->_provider($api, 'ocp-system', $prov->{metadata}{name}, 'w1'), 'provider',
            "$prov->{metadata}{name}: built";
        is $opened, ($prov eq $DEFAULT ? 1 : 0), "$prov->{metadata}{name}: secrets "
            . ($prov eq $DEFAULT ? 'read once' : 'not read');
    }
    is $seen{'hetzner-default'}, $TOKEN, 'hetzner-default: the local token';
    ok exists $seen{other} && !defined $seen{other}, 'a provider from ocp provider add: none (k181)';
};

# --- 3. deploy-robocop -------------------------------------------------------

sub deploy_robocop {
    my ($robocop) = @_;
    my $dir = project($robocop);
    my $cmd = OCP::Cmd::DeployRobocop->new(command_chain => [ FakeOcp->new($dir->child('ocp.yaml')->stringify) ]);
    my $reached = 0;
    no warnings 'redefine';
    local *OCP::Cmd::DeployRobocop::cluster_api = sub { $reached++; die "reached the cluster\n" };
    my $rc = eval { $cmd->execute([], []) };
    return ($@, $reached);
}

subtest 'deploy-robocop refuses unless robocop runs in the cluster' => sub {
    my %why = (
        'no block'  => [ undef,                qr/ocp\.yaml has no robocop: block, and robocop is off by default/ ],
        off         => [ 'false',              qr/ocp\.yaml turns robocop off/ ],
        'enabled off' => [ '{ enabled: false }', qr/ocp\.yaml turns robocop off/ ],
        external    => [ '{ run: external }',  qr/robocop runs outside the cluster \(robocop\.run: external\)/ ],
    );
    for my $label (sort keys %why) {
        my ($robocop, $re) = @{ $why{$label} };
        my ($err, $reached) = deploy_robocop($robocop);
        like $err, $re, "$label: says why";
        like $err, qr/Nothing was deployed\. To run it in the cluster, write `robocop: true`/, "$label: names the block to write";
        unlike $err, qr/ at \S+ line \d+/, "$label: no Perl source location";
        is $reached, 0, "$label: the cluster is not reached";
    }
    my ($err, $reached) = deploy_robocop('true');
    is $reached, 1, 'robocop: true: goes on to the cluster';
    like $err, qr/reached the cluster/, 'and stops only there (the stub)';
};

done_testing;
