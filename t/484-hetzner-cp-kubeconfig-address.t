#!/usr/bin/env perl
# karr k480 step 5b -- a Hetzner control plane with no public_ip in ocp.yaml
# is found at the kubeconfig's API server address on every reconcile path.
#
# OCP::Config::cluster_status read .ocp/status.yaml's nodes: first, and that
# list has held no control plane since February 2026. So a Hetzner control
# plane whose ocp.yaml pins no public_ip had no address at all: registry DNS
# and LB-IPAM were skipped on reconcile, a drift remedy said "No control plane
# address known", robocop's credentials died "No control-plane address",
# `ocp update` died "No control plane IP found" and `ocp node add` joined
# without a join token. The fix (5a, state lane) lets cluster_status take the
# API handle and fall back to the host of its server URL -- the kubeconfig's,
# which bootstrap wrote from the very address it advertised. These paths hand
# it the handle they already hold (5b). The claims, one per path, each for a
# Hetzner control plane with nothing pinned and a kubeconfig server
# https://203.0.113.7:6443:
#
#   1. ocp apply (reconcile): the control-plane address it works with
#   2. ocp apply (reconcile): a Rex drift remedy runs against that host
#   3. ocp update: the Rex task runs against that host
#   4. ocp deploy-robocop / apply's robocop step: the join token is read there
#      and the credentials check finds it too
#   5. ocp node add: the join token is read there, and the host preflight
#      probes instead of skipping
#
# Every claim needs both halves: these paths passing the handle (5b) and
# cluster_status reading it (5a). Network-free: the downstream call (Rex, SSH,
# the token read) is replaced by one that records the host and stops.

use strict;
use warnings;
use Test::More;

use Path::Tiny qw(path);

BEGIN { $ENV{ANSI_COLORS_DISABLED} = 1 }

use lib 'lib';

use OCP;
use OCP::Config;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::Drift;
use OCP::Cmd::Update;
use OCP::Cmd::DeployRobocop;
use OCP::Cmd::Node::Add;
use OCP::Rex;
use OCP::SSH;
use OCP::Secrets;

my $ENDPOINT = 'https://203.0.113.7:6443';
my $KC_HOST  = '203.0.113.7';

#### fakes

# What cluster_status may ask of the handle: the API server URL, as
# Kubernetes::REST has it ($api->server->endpoint). Anything that reads the
# cluster gets nothing (a get that dies, as a 404 would).
package FakeServer { sub new { my ($c, %a) = @_; bless {%a}, $c } sub endpoint { $_[0]{endpoint} } }
package FakeK8s    { sub new { bless {}, shift } sub object_to_struct { $_[1] } }
package FakeApi {
    sub new    { my ($c, %a) = @_; bless {%a}, $c }
    sub server { FakeServer->new(endpoint => $_[0]{endpoint}) }
    sub k8s    { FakeK8s->new }
    sub get    {
        my ($self, $kind) = @_;
        return $self->{objects}{$kind} if $self->{objects} && $self->{objects}{$kind};
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
}

package FakeKey {
    sub new            { bless {}, shift }
    sub path           { '/nonexistent/key' }
    sub content        { "FAKE KEY\n" }
    sub label          { 'admin-ssh' }
    sub origin         { 'admin' }
    sub migration_hint { '' }
}

package FakeOcp {
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

package main;

# A Hetzner project with nothing pinned for the control plane: ocp.yaml and
# kubeconfig.yaml (its content is never read here), nothing under .ocp/.
sub hetzner_project {
    my $dir = Path::Tiny->tempdir;
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8(
        "name: kchost\ncontrol_planes:\n  provider: hetzner\n"
      . "  location: fsn1\n  server_type: cx32\n");
    $dir->child('kubeconfig.yaml')->spew_utf8("encrypted-placeholder\n");
    my $config = OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
    $config->spec;
    return ($dir, $config);
}

sub api { FakeApi->new(endpoint => $ENDPOINT, @_) }

# Runs $code with STDOUT/STDERR captured; returns (died, out, err).
sub quietly {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    my $died;
    {
        local *STDOUT;
        local *STDERR;
        open STDOUT, '>', \$out or die $!;
        open STDERR, '>', \$err or die $!;
        eval { $code->(); 1 } or $died = $@;
    }
    return ($died // '', $out, $err);
}

# The precondition every claim rests on: nothing under ocp.yaml names the
# control plane, so only the handle can.
subtest 'precondition: without the handle there is no address' => sub {
    my (undef, $config) = hetzner_project();
    is $config->cluster_status->{public_ip}, undef,
        'cluster_status without api finds no Hetzner control plane';
};

#### 1. ocp apply, reconcile: the control-plane address

subtest 'ocp apply (reconcile) works with the kubeconfig host' => sub {
    my ($dir, $config) = hetzner_project();
    my $api = api();
    my $cp_ip;

    no warnings 'redefine';
    local *OCP::Secrets::read_kubeconfig = sub { "apiVersion: v1\n" };
    local *OCP::Cmd::Apply::_k8s_api     = sub { $api };
    local *OCP::Cmd::Apply::Drift::dry_run_report = sub { $cp_ip = $_[2]; return 0 };

    my $cmd = OCP::Cmd::Apply->new(
        command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ],
        dry_run       => 1,
    );
    my ($died) = quietly(sub { OCP::Cmd::Apply::Drift::reconcile_components($cmd, $config) });

    is $died, '', 'the dry run returned' or diag $died;
    is $cp_ip, $KC_HOST, 'the control-plane address is the kubeconfig server host';
};

#### 2. ocp apply, reconcile: a Rex drift remedy

subtest 'a Rex drift remedy runs against the kubeconfig host' => sub {
    my ($dir, $config) = hetzner_project();
    my $api = api();
    my $host;

    no warnings 'redefine';
    local *OCP::Cmd::Apply::_k8s_api        = sub { $api };
    local *OCP::Cmd::Apply::cluster_ssh_key = sub { FakeKey->new };
    local *OCP::Rex::new = sub { my ($c, %a) = @_; $host = $a{host}; die "STOP\n" };

    my $cmd = OCP::Cmd::Apply->new(
        command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ],
    );
    my $entry = {
        label     => 'cert-manager',
        component => 'cert_manager',
        remedy    => { type => 'rex', task => 'upgrade_cert_manager' },
    };
    my ($died, undef, $err) = quietly(sub { OCP::Cmd::Apply::Drift::run_remedy($cmd, $config, $entry) });

    unlike $err, qr/No control plane address known/, 'no "no address" refusal';
    is $host, $KC_HOST, 'the Rex task was aimed at the kubeconfig server host';
};

#### 3. ocp update

subtest 'ocp update runs its Rex task against the kubeconfig host' => sub {
    my ($dir, $config) = hetzner_project();
    my $api = api();
    my $host;

    no warnings 'redefine';
    local *OCP::Cmd::Update::cluster_ssh_key = sub { FakeKey->new };
    local *OCP::Rex::new = sub { my ($c, %a) = @_; $host = $a{host}; die "STOP\n" };

    my $cmd = OCP::Cmd::Update->new(
        command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ],
    );
    # The handle the stamp read built, as _k8s_api caches it.
    $cmd->{_k8s_api} = $api;

    my ($died) = quietly(sub { $cmd->_update_via_rex($config, 'cilium', '1.0.0', 'upgrade_cilium') });

    unlike $died, qr/No control plane IP found/, 'no "No control plane IP found"';
    is $host, $KC_HOST, 'the Rex task was aimed at the kubeconfig server host';
};

#### 4. robocop credentials (ocp deploy-robocop, apply's robocop step)

subtest 'robocop credentials read the join token at the kubeconfig host' => sub {
    my ($dir, $config) = hetzner_project();
    my $api = api();
    my $host;

    no warnings 'redefine';
    local *OCP::Cmd::DeployRobocop::cluster_ssh_key  = sub { FakeKey->new };
    local *OCP::Cmd::DeployRobocop::_read_join_token = sub { $host = $_[2]; die "STOP\n" };

    my $cmd = OCP::Cmd::DeployRobocop->new(
        command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ],
    );
    my $secrets = bless {}, 'FakeSecrets';
    my ($died) = quietly(sub { $cmd->_apply_credentials_secret($api, $config, $secrets, 'secret') });

    unlike $died, qr/No control-plane address/, 'no "No control-plane address"';
    is $host, $KC_HOST, 'the token is read off the kubeconfig server host';
};

subtest 'the robocop credentials check finds the kubeconfig host too' => sub {
    my ($dir, $config) = hetzner_project();
    my $api = api(objects => { Secret => {
        metadata   => { name => 'robocop-credentials', namespace => 'ocp-system' },
        stringData => { 'server-url' => 'https://'.$KC_HOST.':9345' },
    } });
    my @hosts;

    no warnings 'redefine';
    my $orig = \&OCP::Cmd::DeployRobocop::_cp_host;
    local *OCP::Cmd::DeployRobocop::_cp_host = sub {
        my @r = eval { $orig->(@_) };
        push @hosts, $r[0];
        die $@ if $@;
        return @r;
    };

    my $cmd = OCP::Cmd::DeployRobocop->new(
        command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ],
    );
    my $secrets = bless {}, 'FakeSecrets';
    quietly(sub { $cmd->_robocop_credentials_state($api, $config, $secrets, 'secret') });

    is_deeply \@hosts, [ $KC_HOST ], 'the check resolved the kubeconfig server host';
};

#### 5. ocp node add

subtest 'ocp node add reads the join token at the kubeconfig host' => sub {
    my ($dir, $config) = hetzner_project();
    my $api = api();
    my @ssh;

    no warnings 'redefine';
    local *OCP::Cmd::Node::Add::cluster_ssh_key = sub { FakeKey->new };
    local *OCP::SSH::new = sub { my ($c, %a) = @_; push @ssh, $a{host}; die "STOP\n" };

    my $add = OCP::Cmd::Node::Add->new(k8s => $api, name => 'worker-t');
    my $cr  = {
        metadata => { name => 'worker-t', namespace => 'ocp-system' },
        spec     => { role => 'worker', providerRef => 'hetzner-a' },
    };
    my ($died) = quietly(sub { $add->_cli_reconcile($cr, $api, $config, undef) });

    is_deeply \@ssh, [ $KC_HOST ], 'the join token is read off the kubeconfig server host';
};

subtest 'ocp node add probes the new host instead of skipping' => sub {
    my ($dir, $config) = hetzner_project();
    my $api = api();
    my @ssh;

    no warnings 'redefine';
    local *OCP::Cmd::Node::Add::_config         = sub { $config };
    local *OCP::Cmd::Node::Add::cluster_ssh_key = sub { FakeKey->new };
    local *OCP::SSH::new = sub { my ($c, %a) = @_; push @ssh, $a{host}; die "STOP\n" };

    my $add = OCP::Cmd::Node::Add->new(k8s => $api, name => 'worker-t');
    my ($died) = quietly(sub { $add->_host_probe_ssh('worker.example') });

    is_deeply \@ssh, [ 'worker.example' ],
        'a control-plane address was known, so the preflight probed the new host';
};

package FakeSecrets {
    # k501: no join token in secrets.yaml -- the joins read it over SSH, as before
    sub join_token        { undef }
    sub ensure_age_key    { 1 }
    sub unlock_age_key    { 1 }
    sub sops_age_key_file { undef }
    sub age_key           { undef }
}

done_testing;
