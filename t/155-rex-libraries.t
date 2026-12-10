#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use Path::Tiny qw(path);
use YAML::XS ();

use Rex::Rancher::Node;
use Rex::Rancher::Server;
use Rex::Rancher::Agent;
use Rex::Rancher::Cilium;
use Rex::Rancher::Distribution;
use Rex::Rancher::Uninstall;
use Rex::GPU::Detect::Sysfs;
use Rex::GPU::NVIDIA;
use Rex::GPU::NVIDIA::Setup::UbuntuDrivers;

#
# k155: the RKE2/K3s install, Cilium with the Gateway API CRDs, node
# preparation and the NVIDIA driver moved out of share/Rexfile into
# Rex::Rancher and Rex::GPU. The rest of the suite runs the Rexfile against
# recorders (t/lib/OCPTest/Rexfile.pm) and holds what OCP hands the libraries.
# This file holds the other half: the guarantees OCP used to implement itself
# and now takes from the REAL libraries -- the ones the earlier tests
# (k150/k154, k156, k157, k160, k164, k178, k182, k185, k191, the multi-arch
# fix) were written for. When a library release moves one of them, this is
# where it shows.
#
# 0.003 took over what OCP still did itself on top of 0.002: NTP that leaves a
# synchronised clock alone, the /etc/hosts entry without a domain, locale-gen
# (rex-rancher k42), cluster_cidr (k41), the join address in the agent's error
# (k44), the running Cilium's IPAM mode, pool and API address, the readiness
# wait and the CRD-only Gateway API apply (k43), and the Ubuntu driver chosen
# through ubuntu-drivers (rex-gpu k69). With k196 part 2 also the Cilium
# leftover guard and the uninstall (rex-rancher k71), the removal of the bare
# containerd template before the start (k72), and the node's kubeconfig
# fetched, patched and saved (k73).
#
# Some claims reach into the libraries' private helpers: those are where the
# behaviour lives, and a renamed helper is exactly the moment to re-check
# the guarantee (0.003 moved the RKE2/K3s differences into
# Rex::Rancher::Distribution). Nothing here touches a host: every Rex command
# a helper would run is replaced in the library's own package.
#

no warnings 'redefine';

# The libraries narrate through Rex::Logger; collected, so warnings can be read.
my @LOG;
*Rex::Logger::info = sub { push @LOG, [ @_ ] };

cmp_ok $Rex::Rancher::Server::VERSION, '>=', 0.003, 'Rex::Rancher 0.003 or later';
# Rex::GPU 0.004: generate_cdi_specs writes only what does not resolve (rex-gpu
# k76), which install_nvidia relies on with gpu.toolkit: false (k223).
cmp_ok $Rex::GPU::NVIDIA::VERSION,     '>=', 0.004, 'Rex::GPU 0.004 or later';

subtest 'every entry point the Rexfile calls exists' => sub {
    for my $fq (qw(
        Rex::Rancher::Node::prepare_node
        Rex::Rancher::Server::preflight_server
        Rex::Rancher::Server::install_server
        Rex::Rancher::Server::fetch_kubeconfig
        Rex::Rancher::Agent::preflight_agent
        Rex::Rancher::Agent::install_agent
        Rex::Rancher::Cilium::install_cilium
        Rex::Rancher::Cilium::upgrade_cilium
        Rex::Rancher::Cilium::ensure_gateway_api_crds
        Rex::Rancher::K8s::wait_for_api
        Rex::Rancher::Distribution::distribution_classes
        Rex::Rancher::Distribution::remove_bare_containerd_template
        Rex::Rancher::Distribution::is_bare_template_output
        Rex::GPU::Detect::Sysfs::detect
        Rex::GPU::NVIDIA::install_driver
        Rex::GPU::NVIDIA::install_container_toolkit
        Rex::GPU::NVIDIA::generate_cdi_specs
        Rex::GPU::NVIDIA::verify_nvidia
    )) {
        no strict 'refs';
        ok defined &{$fq}, $fq;
    }
    ok 'Rex::GPU::NVIDIA::Setup::UbuntuDrivers'->isa(Rex::GPU::NVIDIA->setup_base_class),
        'the Ubuntu setup install_nvidia names is a Rex::GPU::NVIDIA::Setup';
};

# install_amd (k249) calls Rex::GPU::AMD only where Rex::GPU->can('amd_class')
# says the release carries it (rex-gpu k1); before that it installs nothing
# and says so (t/249-amd-gpu-host.t). Once the pin has it, its entry points
# are held here like the others.
subtest 'Rex::GPU::AMD entry points, once Rex::GPU carries them' => sub {
    require Rex::GPU;
    plan skip_all => "Rex::GPU $Rex::GPU::VERSION has no Rex::GPU::AMD yet (rex-gpu k1)"
        unless Rex::GPU->can('amd_class');
    require Rex::GPU::AMD;
    for my $fq (qw( Rex::GPU::AMD::install_driver Rex::GPU::AMD::verify_amd )) {
        no strict 'refs';
        ok defined &{$fq}, $fq;
    }
};

# node_ip (k254) goes to Rex::Rancher only where it has node_ip support,
# Rex::Rancher::Distribution->can('node_addresses') (rex-rancher k100); before
# that the Rexfile refuses one (t/254-node-ip-install.t). Once the
# pin has it, the two forms OCP hands over are held here against the
# library's own check, and the agent's config.yaml against what it writes.
subtest 'node_ip in the forms OCP hands over, once Rex::Rancher carries it' => sub {
    plan skip_all => "Rex::Rancher $Rex::Rancher::Distribution::VERSION has no node_ip support yet (rex-rancher k100)"
        unless Rex::Rancher::Distribution->can('node_addresses');
    require Rex::Rancher::Options;
    is_deeply(Rex::Rancher::Options->check_node_addresses(node_ip => '10.230.30.50'),
        ['10.230.30.50'], 'one IP');
    is_deeply(Rex::Rancher::Options->check_node_addresses(node_ip => '10.230.30.50,fd00:30::50'),
        ['10.230.30.50', 'fd00:30::50'], '"v4,v6" for dual-stack');
    ok !eval { Rex::Rancher::Options->check_node_addresses(node_ip => 'synapse.ai.citilan.de'); 1 },
        'a hostname is refused, before the host is touched';
    my $config = Rex::Rancher::Agent::_build_agent_config(
        server => 'https://203.0.113.1:9345', token => 't', node_ip => ['10.230.30.50']);
    is_deeply $config->{'node-ip'}, ['10.230.30.50'], "the agent's config.yaml carries it as node-ip";
};

subtest 'every library function OCP\'s own classes call exists' => sub {
    for my $fq (qw(
        Rex::Rancher::Server::patch_kubeconfig_server
        Rex::Rancher::Uninstall::uninstall_cmd
        Rex::Rancher::Uninstall::uninstall_warnings
        Rex::Rancher::Uninstall::uninstall_failure
    )) {
        no strict 'refs';
        ok defined &{$fq}, $fq;
    }
    # OCP::Rex::fetch_kubeconfig_ssh reads the admin kubeconfig from here.
    is dist('rke2')->kubeconfig, '/etc/rancher/rke2/rke2.yaml', 'the RKE2 admin kubeconfig';
    is dist('k3s')->kubeconfig,  '/etc/rancher/k3s/k3s.yaml',   'the k3s admin kubeconfig';
};

# The shipped Rexfile, loaded with the real libraries: it compiles, and its
# option builders can be fed to the libraries' own validation below.
my $SANDBOX = 'Rex155::Rexfile';
my $src = path(__FILE__)->parent->parent->child('share', 'Rexfile')->slurp_raw;
ok eval("package $SANDBOX;\n#line 1 share/Rexfile\n$src\n;1"),
    'share/Rexfile loads against the real Rex::Rancher and Rex::GPU'
    or BAIL_OUT("share/Rexfile does not load: $@");
my $cilium_opts = $SANDBOX->can('_cilium_opts');

sub dist { Rex::Rancher::Distribution->new_for(@_) }

# --- prepare_node (rex-rancher k42) -------------------------------------------

# Runs the real prepare_node against a host described by %h; returns the
# commands, packages and /etc/hosts entries it asked for.
sub prepare_node_on {
    my ($opts, %h) = @_;
    my (@cmds, @pkgs, @hosts);
    local *Rex::Rancher::Node::run = sub {
        my ($cmd) = @_;
        push @cmds, $cmd;
        $? = 0;
        return $h{synced} ? "yes\n" : "no\n" if $cmd =~ /NTPSynchronized/;
        return $h{timesyncd} ? "active\n" : "inactive\n" if $cmd =~ /is-active systemd-timesyncd/;
        return '';
    };
    local *Rex::Rancher::Node::pkg = sub {
        push @pkgs, @{ $_[0] };
        die "E: Unable to locate package chrony\n" if $h{chrony_fails} && grep { $_ eq 'chrony' } @{ $_[0] };
        1;
    };
    local *Rex::Rancher::Node::host_entry = sub { push @hosts, [ @_ ]; 1 };
    local *Rex::Rancher::Node::get_host   = sub { $h{named} ? { ip => '203.0.113.7' } : () };
    local *Rex::Rancher::Node::file       = sub { 1 };
    local *Rex::Rancher::Node::delete_lines_matching = sub { 1 };
    local *Rex::Rancher::Node::is_debian  = sub { 1 };
    local *Rex::Rancher::Node::can_run    = sub { $_[0] eq 'locale-gen' || $_[0] =~ /ctl$/ ? 1 : 0 };
    @LOG = ();
    Rex::Rancher::Node::prepare_node(%$opts);
    return { cmds => \@cmds, pkgs => \@pkgs, hosts => \@hosts };
}

subtest 'prepare_node: a synchronised clock is left alone' => sub {
    my $r = prepare_node_on({ ntp => 1 }, synced => 1);
    ok !(grep { $_ eq 'chrony' } @{ $r->{pkgs} }), 'no chrony install';
};

subtest 'prepare_node: an unsynchronised clock gets chrony' => sub {
    my $r = prepare_node_on({ ntp => 1 });
    ok((grep { $_ eq 'chrony' } @{ $r->{pkgs} }), 'chrony');
    ok((grep { /systemctl (?:enable|start) chronyd/ } @{ $r->{cmds} }), 'enabled and started');
};

subtest 'prepare_node: a failed chrony install is not fatal' => sub {
    my $r = eval { prepare_node_on({ ntp => 1 }, chrony_fails => 1, timesyncd => 1) };
    ok $r, 'goes on' or return diag $@;
    ok((grep { /enable --now systemd-timesyncd/ } @{ $r->{cmds} }), 'falls back to systemd-timesyncd');

    $r = eval { prepare_node_on({ ntp => 1 }, chrony_fails => 1) };
    ok $r, 'goes on with neither' or return diag $@;
    ok((grep { ($_->[1] // '') eq 'warn' && $_->[0] =~ /NO TIME SYNCHRONIZATION/ } @LOG),
        'with a warning that no time synchronisation is active');
};

subtest 'prepare_node: ntp => 0 skips it' => sub {
    my $r = prepare_node_on({ ntp => 0 });
    ok !(grep { /NTPSynchronized/ } @{ $r->{cmds} }), 'nothing asked';
    ok !(grep { $_ eq 'chrony' } @{ $r->{pkgs} }), 'nothing installed';
};

subtest 'prepare_node: /etc/hosts without a domain' => sub {
    my $r = prepare_node_on({ hostname => 'raichu' });
    is scalar @{ $r->{hosts} }, 1, 'one entry' or return;
    my ($name, %o) = @{ $r->{hosts}[0] };
    is $name, 'raichu', 'for the hostname';
    is $o{ip}, '127.0.1.1', 'on 127.0.1.1';

    $r = prepare_node_on({ hostname => 'raichu' }, named => 1);
    is scalar @{ $r->{hosts} }, 0, 'a line that names the host already is left alone';
};

subtest 'prepare_node: the locale is generated before it is set' => sub {
    my $r = prepare_node_on({ locale => 'de_DE.UTF-8' });
    my ($gen) = grep { $r->{cmds}[$_] =~ /^locale-gen de_DE\.UTF-8$/ } 0 .. $#{ $r->{cmds} };
    my ($set) = grep { $r->{cmds}[$_] =~ /localectl set-locale LANG=de_DE\.UTF-8/ } 0 .. $#{ $r->{cmds} };
    ok defined $gen, 'locale-gen';
    ok defined $set && $set > $gen, 'then set';
    ok((grep { m{/etc/locale\.gen} } @{ $r->{cmds} }), 'enabled in /etc/locale.gen first');
};

subtest 'prepare_node: OCP\'s defaults pass, garbage dies before the host is touched' => sub {
    ok eval { prepare_node_on({ timezone => 'UTC', locale => 'en_US.UTF-8' }); 1 }, 'UTC, en_US.UTF-8'
        or diag $@;
    ok eval { prepare_node_on({ timezone => 'Europe/Berlin', locale => 'de_DE.utf8' }); 1 },
        'Europe/Berlin, de_DE.utf8' or diag $@;
    for my $bad ([ locale => 'en_US.UTF-8; rm -rf /' ], [ timezone => "UTC'; reboot" ]) {
        my $r;
        ok !eval { $r = prepare_node_on({ @$bad }); 1 }, "$bad->[0] '$bad->[1]' dies";
        like $@, qr/^\Q$bad->[0]\E must look like/, 'saying what it must look like';
    }
};

# --- server config.yaml (k8, k137, k178, k182, rke2 ingress) -------------------

sub server_config { YAML::XS::Load(YAML::XS::Dump(Rex::Rancher::Server::_build_server_config(@_))) }

subtest 'rke2 server: Cilium-only, no bundled ingress, server only when joining' => sub {
    my $c = server_config(dist('rke2'), 'tok', undef, [ '10.0.0.1', 'cp.example.com' ], undef, 1, 'police1', undef);
    is $c->{cni}, 'none', 'cni: none';
    ok $c->{'disable-kube-proxy'}, 'disable-kube-proxy';
    is_deeply $c->{disable}, [qw( rke2-ingress-nginx rke2-traefik rke2-traefik-crd )],
        'no bundled ingress controller (RKE2 v1.36 ships Traefik)';
    is_deeply $c->{'tls-san'}, [ '10.0.0.1', 'cp.example.com' ], 'one tls-san per address (k137)';
    is $c->{'node-name'}, 'police1', 'node-name';
    is $c->{token}, 'tok', 'token';
    ok !exists $c->{server}, 'no server: -- cluster-init (k8)';

    $c = server_config(dist('rke2'), 'tok', 'https://10.0.0.1:9345', undef, undef, 1, undef, undef);
    is $c->{server}, 'https://10.0.0.1:9345', 'server: when joining';
};

subtest 'k3s server: Flannel, network policy and kube-proxy off (k178)' => sub {
    my $c = server_config(dist('k3s'), 'tok', undef, ['203.0.113.7'], undef, 1, 'police1', undef);
    is $c->{'flannel-backend'}, 'none', 'flannel-backend: none';
    ok $c->{'disable-network-policy'}, 'disable-network-policy';
    ok $c->{'disable-kube-proxy'}, 'disable-kube-proxy';
    is_deeply [ sort @{ $c->{disable} } ], [qw( servicelb traefik )], 'traefik, servicelb';
};

subtest 'cluster_cidr is config.yaml\'s cluster-cidr on both distributions (k182, rex-rancher k41)' => sub {
    for my $d (qw( rke2 k3s )) {
        my $c = server_config(dist($d), 'tok', undef, undef, undef, 1, undef, undef, '172.20.0.0/16');
        is $c->{'cluster-cidr'}, '172.20.0.0/16', "$d: the value passed";
    }
    ok !exists server_config(dist('rke2'), 'tok', undef, undef, undef, 1, undef, undef)->{'cluster-cidr'},
        'rke2 without it: none written (OCP always passes one)';

    is(Rex::Rancher::Distribution->check_cluster_cidr('10.42.0.0/16'), '10.42.0.0/16', 'a CIDR passes');
    ok !eval { Rex::Rancher::Distribution->check_cluster_cidr('10.42.0.0/16; rm -rf /'); 1 },
        'anything else dies';
    like $@, qr/cluster_cidr must be one IPv4 CIDR/, 'and says why';

    my @host;
    local *Rex::Rancher::Server::run  = sub { push @host, $_[0]; $? = 0; '' };
    local *Rex::Rancher::Server::file = sub { push @host, $_[0]; 1 };
    local *Rex::Commands::Run::run    = sub { push @host, $_[0]; $? = 0; '' };
    ok !eval { Rex::Rancher::Server::install_server(distribution => 'rke2', token => 't',
                   cluster_cidr => '10.42.0.0/16; rm -rf /'); 1 },
        'install_server refuses it';
    is_deeply \@host, [], 'before the host is touched: no pod CIDR that is no CIDR reaches a node';
};

# --- the token (k150/k154, k156) -----------------------------------------

subtest 'no token: the sealed one is reused, only a fresh server gets a new one' => sub {
    my ($existing, @runs);
    local *Rex::Rancher::Server::run = sub {
        my ($cmd) = @_;
        push @runs, $cmd;
        if ($cmd =~ m{^cat /var/lib/rancher/rke2/server/token}) {
            $? = defined $existing ? 0 : 1;
            return $existing;
        }
        $? = 0;
        return 'FRESHFRESHFRESHFRESHFRESHFRESHFRESHFRESH';
    };

    $existing = "sealed-token\n";
    is Rex::Rancher::Server::_resolve_token(dist('rke2'), undef), 'sealed-token',
        'the server/token the datastore is sealed with';
    ok !(grep { /urandom/ } @runs), 'and nothing is generated';

    $existing = undef;
    like Rex::Rancher::Server::_resolve_token(dist('rke2'), undef), qr/^FRESH/, 'a fresh server gets one';
    is Rex::Rancher::Server::_resolve_token(dist('rke2'), 'passed'), 'passed', 'a passed token wins';
    is dist('k3s')->server_token, '/var/lib/rancher/k3s/server/token', 'k3s reads its own server/token';
};

subtest 'no installer line carries the token' => sub {
    my $k3s = dist('k3s')->script_install_cmd(undef, 'v1.36.4+k3s1');
    unlike $k3s, qr/TOKEN/, 'k3s server';
    like   $k3s, qr/INSTALL_K3S_SKIP_START=true/, 'k3s server: the script does not start it';
    for my $d (qw( k3s rke2 )) {
        my $cmd = dist($d, role => 'agent')->script_install_cmd('https://10.0.0.1:9345', 'v1');
        unlike $cmd, qr/TOKEN/, "$d agent";
    }
    like dist('k3s', role => 'agent')->script_install_cmd('https://10.0.0.1:6443', 'v1'),
        qr/INSTALL_K3S_SKIP_START=true/, 'k3s agent: the script does not start it (k185)';
};

subtest 'config.yaml is written 0600 from the first byte' => sub {
    my @seen;
    local *Rex::Commands::File::get_tmp_file_name = sub { '/etc/rancher/k3s/.rex.tmp.config.yaml' };
    local *Rex::Commands::Run::run   = sub { push @seen, [ run => $_[0] ]; $? = 0; '' };
    local *Rex::Commands::File::file = sub { push @seen, [ file => $_[0] ]; 1 };
    dist('k3s')->write_secret_file('/etc/rancher/k3s/config.yaml', "token: t\n");
    like $seen[0][1], qr/^install -m 600 -o root -g root \/dev\/null \S*config\.yaml/,
        'the tmp file Rex writes through exists 0600 first';
    is $seen[1][0], 'file', 'then the content';
    like $seen[2][1], qr/chmod 600 \/etc\/rancher\/k3s\/config\.yaml/, 'then the mode is asserted';
};

# --- bounded service start (k185) -----------------------------------------

subtest 'a unit that never gets active dies with its state and journal' => sub {
    my @states = qw( activating activating );
    local *Rex::Commands::Run::run = sub {
        my ($cmd) = @_;
        $? = 0;
        return shift(@states) // 'activating' if $cmd =~ /is-active/;
        return 'level=error msg="failed to get CA certs"' if $cmd =~ /journalctl/;
        return '';
    };
    ok !eval { dist('k3s', role => 'agent')->wait_for_service(attempts => 2, interval => 0); 1 },
        'dies';
    like $@, qr/k3s-agent\.service/, 'names the unit';
    like $@, qr/activating/, 'the state';
    like $@, qr/failed to get CA certs/, 'the journal';
};

sub enable_agent {
    my ($d, $server, $state) = @_;
    my @cmds;
    # Agent's own `run` calls land here too: Rex::Exporter's imports resolve by name.
    local *Rex::Commands::Run::run = sub {
        my ($cmd) = @_;
        push @cmds, $cmd;
        $? = 0;
        return $state if $cmd =~ /is-active/;
        return 'level=error msg="failed to get CA certs"' if $cmd =~ /journalctl/;
        return '';
    };
    my $ok = eval { Rex::Rancher::Agent::_enable_service(dist($d, role => 'agent'), $server); 1 };
    return ($ok, $@, \@cmds);
}

subtest 'agents are started without blocking' => sub {
    for my $t ([ k3s => 'restart --no-block k3s-agent.service' ], [ rke2 => 'start --no-block rke2-agent.service' ]) {
        my ($d, $want) = @$t;
        my ($ok, $err, $cmds) = enable_agent($d, 'https://10.0.0.1:9345', 'active');
        ok $ok, "$d: started" or diag $err;
        ok((grep { $_ eq "systemctl $want" } @$cmds), "$d: systemctl $want");
    }
};

# OCP hands install_agent the cluster's kubeconfig from the CLI (k196); this is
# what it buys: the control plane's version, read through the API, stops an
# agent of a newer minor before the host is touched.
subtest 'with a kubeconfig, an agent newer than the control plane is refused (k196)' => sub {
    my @cmds;
    local *Rex::Commands::Run::run = sub { push @cmds, $_[0]; $? = 0; return '' };
    local *Rex::Rancher::K8s::control_plane_version = sub { 'v1.35.2+rke2r1' };
    ok !eval {
        Rex::Rancher::Agent::install_agent(distribution => 'rke2',
            server => 'https://10.0.0.1:9345', token => 't',
            version => 'v1.36.4+rke2r1', kubeconfig => '/tmp/ocp-kubeconfig-x.yaml');
        1;
    }, 'dies';
    like $@, qr/control plane runs v1\.35\.2\+rke2r1/, 'naming the control plane\'s version';
    like $@, qr/Nothing was installed/, 'before anything is installed';
    # The read-only probes: the Cilium leftover probe (rex-rancher k71, the
    # first read of the host), the running and the installed version.
    my $residue = Rex::Rancher::Uninstall->cilium_residue_probe_cmd;
    is_deeply [ grep { $_ ne $residue && !/^systemctl show -p MainPID |--version 2>&1$/ } @cmds ], [],
        'nothing but read-only probes ran on the host';
};

subtest 'a join that never comes up names the address it joins through (rex-rancher k44)' => sub {
    for my $d (qw( k3s rke2 )) {
        my ($ok, $err) = enable_agent($d, 'https://ocpt-cp.vm:6443', 'failed');
        ok !$ok, "$d: dies";
        like $err, qr/$d-agent\.service is failed/, 'names the unit and its state';
        like $err, qr{via https://ocpt-cp\.vm:6443 -- check that this node can reach that address},
            'names the join URL';
        like $err, qr/failed to get CA certs/, 'carries the journal';
    }
};

# --- Cilium leftovers (k190, rex-rancher k71) ---------------------------------

# The Rexfile asks Rex::Rancher::Uninstall->check_cilium_residue before
# prepare_node (t/190-cilium-leftovers.t); this is what it answers.
subtest 'check_cilium_residue refuses a host Cilium left state on, only reading it' => sub {
    my $probe = Rex::Rancher::Uninstall->cilium_residue_probe_cmd;
    my @cmds;
    my $out = "/sys/fs/bpf/cilium\ncilium_host\n";
    local *Rex::Commands::Run::run = sub { push @cmds, $_[0]; $? = 0; return $_[0] eq $probe ? $out : '' };

    ok !eval { Rex::Rancher::Uninstall->check_cilium_residue; 1 }, 'a host with Cilium state: dies';
    like $@, qr{Cilium datapath state from an earlier cluster \(/sys/fs/bpf/cilium, cilium_host\)},
        'naming what it found';
    like $@, qr/Nothing was written or installed\. Reboot the host/, 'and that a reboot is needed';
    is_deeply \@cmds, [ $probe ], 'the probe was the only thing run on the host';

    $out = '';
    ok eval { Rex::Rancher::Uninstall->check_cilium_residue; 1 }, 'a clean host passes' or diag $@;
};

# OCP::Role::Provider::ExistingHost runs the library's line through its own
# channel and says a failure with the host in front (t/29, t/190).
subtest 'uninstall_failure: nothing for success, the exit and stderr otherwise' => sub {
    ok !defined Rex::Rancher::Uninstall->uninstall_failure(0, ''), 'exit 0: no message';
    my $m = Rex::Rancher::Uninstall->uninstall_failure(255, "Permission denied (publickey).\n");
    like $m, qr/failed \(exit 255\): Permission denied \(publickey\)\.\n\z/, 'exit and stderr';
};

# The Rexfile asks check_cilium_residue itself again since k406 (so that its
# refusal names OCP's switch, t/406-cilium-residue-clean.t), and then runs
# the library's preflight_server / preflight_agent before prepare_node, with
# the options the install gets (t/190). This holds that the guard is in the
# preflight too, as the first read of the host, and that a refused host is
# only read.
subtest 'preflight_server and preflight_agent refuse a host Cilium left state on, only reading it' => sub {
    my $probe = Rex::Rancher::Uninstall->cilium_residue_probe_cmd;
    for my $t (
        [ server => sub { Rex::Rancher::Server::preflight_server(distribution => 'rke2',
                              version => 'v1.36.4+rke2r1', install_method => 'artifact',
                              cluster_cidr => '10.42.0.0/16', hold_running => 1) } ],
        [ agent  => sub { Rex::Rancher::Agent::preflight_agent(distribution => 'rke2',
                              server => 'https://10.0.0.1:9345', token => 't',
                              version => 'v1.36.4+rke2r1', hold_running => 1) } ],
    ) {
        my ($role, $call) = @$t;
        my @cmds;
        local *Rex::Commands::Run::run = sub {
            push @cmds, $_[0]; $? = 0;
            return $_[0] eq $probe ? "/sys/fs/bpf/cilium\n" : '';
        };
        ok !eval { $call->(); 1 }, "$role: dies";
        like $@, qr/Cilium datapath state from an earlier cluster/, "$role: with the guard's refusal";
        is_deeply \@cmds, [ $probe ], "$role: the probe was the first and only thing run on the host";
    }
};

# OCP::Role::Provider::ExistingHost says the warnings of the uninstall line on
# STDERR and uses uninstall_failure for a failure only (rex-rancher k79, t/29).
subtest 'uninstall_warnings: the marked lines only, and uninstall_failure leaves them out' => sub {
    my $stderr = "rex-rancher-uninstall-warning: tc is not installed: ... a reboot clears them\n"
               . "rke2-uninstall.sh: some noise\n"
               . "RKE2/K3s is still installed after the uninstall: /usr/local/bin/rke2\n";
    is_deeply [ Rex::Rancher::Uninstall->uninstall_warnings('', $stderr) ],
        [ 'tc is not installed: ... a reboot clears them' ], 'the marked line, without its marker';
    is_deeply [ Rex::Rancher::Uninstall->uninstall_warnings("banner\n", "noise\n") ], [],
        'nothing else is a warning';
    my $m = Rex::Rancher::Uninstall->uninstall_failure(1, $stderr);
    unlike $m, qr/tc is not installed/, 'the failure message carries no warning';
    like $m, qr/still installed/, 'but the reason';
    ok !defined Rex::Rancher::Uninstall->uninstall_failure(0, $stderr), 'warnings alone are no failure';
};

# --- the bare containerd template (k45, rex-rancher k72) ----------------------

# Up to k196 the Rexfile removed OCP's pre-k23 two-liner itself, before every
# install. Now install_server and install_agent remove a bare template right
# before the start, and OCP::Drift's remedy has the same function remove it
# (t/68): this holds that "bare" covers what OCP wrote.
subtest 'the template OCP wrote before k23 is removed before the start, any other stays' => sub {
    # Byte for byte what OCP wrote before k23 (k45).
    my $legacy = qq{imports = ["/etc/containerd/conf.d/*.toml"]\nversion = 2\n};
    for my $d (qw( rke2 k3s )) {
        my $tmpl = dist($d)->containerd_dir . '/config.toml.tmpl';
        for my $case (
            [ 'OCP\'s pre-k23 two-liner' => $legacy, 1 ],
            [ 'without its final newline' => $legacy =~ s/\n\z//r, 1 ],
            [ 'a real template (base included)' =>
                qq{{{ template "base" . }}\n$legacy}, 0 ],
        ) {
            my ($label, $content, $removed) = @$case;
            my @cmds;
            local *Rex::Commands::Run::run = sub {
                push @cmds, $_[0]; $? = 0;
                return $_[0] eq "cat $tmpl 2>/dev/null" ? $content : '';
            };
            is dist($d)->remove_bare_containerd_template, $removed, "$d, $label: "
                . ($removed ? 'removed' : 'kept');
            is scalar(grep { /^rm -f \Q$tmpl\E/ } @cmds), $removed, "$d, $label: "
                . ($removed ? 'rm -f of the template' : 'no rm');
        }
    }
};

# --- the node's kubeconfig (rex-rancher k73) -----------------------------------

# The Rexfile's tasks talk to the API through a kubeconfig
# Rex::Rancher::Server::fetch_kubeconfig saves on this machine, with the Rex
# host as server and no filter (t/196, t/178): since k500 the cluster CA stays,
# so the library verifies the API server. This is what the library makes of it.
subtest 'fetch_kubeconfig as OCP calls it: the file OCP\'s tasks use' => sub {
    my $node = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: QUJD\n"
             . "    server: https://127.0.0.1:6443\n  name: default\n";
    my @cmds;
    local *Rex::Rancher::Server::run = sub { push @cmds, $_[0]; $? = 0; return $node };
    my $dir  = Path::Tiny->tempdir;
    my $file = $dir->child('ocp-kubeconfig.yaml');
    Rex::Rancher::Server::fetch_kubeconfig(
        distribution => 'k3s',
        server       => '203.0.113.7',
        file         => "$file",
    );
    is_deeply \@cmds, [ 'cat /etc/rancher/k3s/k3s.yaml' ], 'read off the node, the k3s admin kubeconfig';
    ok -e $file, 'saved on this machine' or return;
    is +(stat $file)[2] & 07777, 0600, 'mode 0600';
    my $kc = $file->slurp;
    like $kc, qr{server: https://203\.0\.113\.7:6443}, 'server at the Rex host';
    like $kc, qr/certificate-authority-data: QUJD/, 'the cluster CA kept';
    unlike $kc, qr/insecure-skip-tls-verify|127\.0\.0\.1/, 'verification not skipped, no loopback address left';
};

# --- the NVIDIA runtime PATH for RKE2 ---------------------------------------

subtest 'the runtime PATH goes to /etc/default/rke2-*, never k3s' => sub {
    is dist('rke2')->env_file, '/etc/default/rke2-server', 'rke2 server';
    is dist('rke2', role => 'agent')->env_file, '/etc/default/rke2-agent', 'rke2 agent';
    ok !defined dist('k3s')->env_file, 'no env file for k3s';
    like dist('rke2')->env_with_runtime_path("FOO=1\n"), qr/^FOO=1\nPATH=\/usr\/local\/sbin:/m,
        'a PATH line, other lines kept';
};

# --- artifacts for the node's architecture ----------------------------------

subtest 'release artifacts are named by the node\'s GOARCH' => sub {
    my $D = 'Rex::Rancher::Distribution';
    is $D->goarch("x86_64\n"), 'amd64', 'x86_64 is amd64';
    is $D->goarch("aarch64\n"), 'arm64', 'aarch64 is arm64 -- the DGX Spark case';
    ok !eval { $D->goarch('riscv64'); 1 }, 'an unknown one dies instead of guessing';
    my $spec = dist('rke2')->artifact_spec('arm64', 'v1.36.4+rke2r1');
    is $spec->{asset}, 'rke2.linux-arm64.tar.gz', 'the RKE2 tarball';
    is $spec->{sums}, 'sha256sum-arm64.txt', 'its checksum file';
    like $spec->{asset_url}, qr/v1\.36\.4%2Brke2r1/, 'the + escaped in the URL';
};

# --- Cilium: OCP's options against the library (k157, k164, k178, k182) --------

# A Kubernetes::REST stand-in: objects by "Kind/name"; anything else is a 404,
# in the words Kubernetes::REST uses for one.
package Obj {
    our $AUTOLOAD;
    my %RAW = map { $_ => 1 } qw( data annotations labels );
    sub new { my ($c, $h) = @_; bless { %$h }, $c }
    sub AUTOLOAD {
        my ($s) = @_;
        (my $k = $AUTOLOAD) =~ s/.*:://;
        return if $k eq 'DESTROY';
        my $v = $s->{$k};
        return $v if $RAW{$k} || !ref $v;
        return ref $v eq 'HASH' ? Obj->new($v) : [ map { ref $_ eq 'HASH' ? Obj->new($_) : $_ } @$v ];
    }
}
package FakeApi {
    sub new { my ($c, %o) = @_; bless { objects => {}, patched => [], %o }, $c }
    sub list { Obj->new({ items => [] }) }
    sub get {
        my ($s, $kind, $name) = @_;
        my $o = $s->{objects}{"$kind/$name"}
            or die "Kubernetes API error (GET $kind/$name): 404 Not Found\n";
        return Obj->new($o);
    }
    sub patch { my ($s, @a) = @_; push @{ $s->{patched} }, [@a]; 1 }
}
package main;

my %pins = (version => '1.20.0', cli_version => 'v0.19.7', gateway_api_version => 'v1.6.1',
            kubeconfig => '/tmp/kc.yaml', wait_duration => 600);

# What the library makes of OCP's options on a cluster that runs $running
# (the shape _read_running returns; {} is no Cilium).
sub adopted {
    my ($running, %o) = @_;
    my $opts = Rex::Rancher::Cilium::_resolve_opts($cilium_opts->(%pins, %o));
    Rex::Rancher::Cilium::_adopt_running($opts, $running);
    Rex::Rancher::Cilium::_require_k8s_service_host($opts);
    return $opts;
}

subtest 'a fresh Cilium: cluster-pool on pod_cidr, on both distributions' => sub {
    my $o = adopted({}, distribution => 'rke2', cluster_cidr => '172.20.0.0/16');
    ok $o->{values}{kubeProxyReplacement}, 'kube-proxy replacement';
    is $o->{values}{k8sServiceHost}, '127.0.0.1', 'the API on 127.0.0.1:6443, served on every RKE2 node';
    is $o->{values}{ipam}{mode}, 'cluster-pool',
        'rke2: cluster-pool -- OCP overrides the library\'s rke2 default (kubernetes)';
    is_deeply $o->{values}{ipam}{operator}{clusterPoolIPv4PodCIDRList}, ['172.20.0.0/16'],
        'the pool is pod_cidr -- not Cilium\'s 10.0.0.0/8';
    ok $o->{values}{gatewayAPI}{enabled}, 'Gateway API';
    is $o->{gateway_api_channel}, 'standard', 'standard channel (k157)';
    is Rex::Rancher::Cilium::_gateway_api_url('v1.6.1', $o->{gateway_api_channel}),
        'https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml',
        'the standard bundle of the pin';
    ok $o->{wait}, 'waited on';
    is $o->{wait_duration}, 600, 'for the duration OCP asks';

    $o = adopted({}, distribution => 'k3s', cluster_cidr => '172.20.0.0/16', k8s_service_host => '203.0.113.7');
    is $o->{values}{ipam}{mode}, 'cluster-pool', 'k3s: cluster-pool';
    is_deeply $o->{values}{ipam}{operator}{clusterPoolIPv4PodCIDRList}, ['172.20.0.0/16'], 'k3s: pod_cidr';
};

subtest 'a running Cilium keeps its pool, whatever pod_cidr says (k182)' => sub {
    @LOG = ();
    my $o = adopted({ ipam_mode => 'cluster-pool', pool => ['10.0.0.0/8'] },
                    distribution => 'rke2', cluster_cidr => '10.42.0.0/16');
    is $o->{values}{ipam}{mode}, 'cluster-pool', 'the mode';
    is_deeply $o->{values}{ipam}{operator}{clusterPoolIPv4PodCIDRList}, ['10.0.0.0/8'],
        'the running pool, not pod_cidr';
    ok((grep { $_->[0] =~ /cluster_cidr 10\.42\.0\.0\/16 is not applied/ } @LOG), 'and says so');

    $o = adopted({ ipam_mode => 'cluster-pool', pool => ['10.0.0.0/8'] }, distribution => 'rke2');
    is_deeply $o->{values}{ipam}{operator}{clusterPoolIPv4PodCIDRList}, ['10.0.0.0/8'],
        'an upgrade (no cluster_cidr) keeps it too';
};

# OCP's cluster-pool is the mode of a fresh install (ipam_mode, rex-rancher
# k64), not a demand: a running Cilium in another mode keeps it and its
# pods their addresses, and `ocp apply` goes on -- as before 0.003, when OCP
# read the running mode itself. It used to be helm_values ipam.mode, which
# the library enforces: every apply against such a cluster died.
subtest 'a running Cilium in another IPAM mode keeps it, never switched' => sub {
    for my $dist (qw( rke2 k3s )) {
        @LOG = ();
        my $o = eval {
            adopted({ ipam_mode => 'kubernetes', k8s_service_host => '198.51.100.4' },
                    distribution => $dist, cluster_cidr => '10.42.0.0/16');
        };
        ok $o, "$dist: no refusal" or do { diag $@; next };
        is $o->{values}{ipam}{mode}, 'kubernetes', "$dist: the running mode, not cluster-pool";
        ok !exists $o->{values}{ipam}{operator}{clusterPoolIPv4PodCIDRList},
            "$dist: and no pool, which only cluster-pool uses";
        ok((grep { $_->[0] =~ /ipam_mode cluster-pool is not applied: Cilium already runs ipam\.mode kubernetes/ } @LOG),
            "$dist: and says so");
    }

    my $up = eval { adopted({ ipam_mode => 'kubernetes' }, distribution => 'rke2') };
    is $up && $up->{values}{ipam}{mode}, 'kubernetes',
        'an upgrade (no cluster_cidr, the same options otherwise) keeps it too';

    @LOG = ();
    my $o = adopted({ ipam_mode => 'cluster-pool', pool => ['10.42.0.0/16'] },
                    distribution => 'rke2', cluster_cidr => '10.42.0.0/16');
    is $o->{values}{ipam}{mode}, 'cluster-pool', 'a running cluster-pool stays cluster-pool';
    ok !(grep { $_->[0] =~ /ipam_mode .* is not applied/ } @LOG), 'without a word';
};

subtest 'k3s: the control plane address, never localhost (k178)' => sub {
    my $o = adopted({}, distribution => 'k3s', k8s_service_host => '203.0.113.7');
    is $o->{values}{k8sServiceHost}, '203.0.113.7', 'k8sServiceHost';
    is $o->{values}{k8sServicePort}, '6443', 'port 6443';

    $o = adopted({ k8s_service_host => '198.51.100.4' }, distribution => 'k3s');
    is $o->{values}{k8sServiceHost}, '198.51.100.4', 'none passed: the running agents\' address';

    ok !eval { adopted({}, distribution => 'k3s', k8s_service_host => '127.0.0.1'); 1 },
        'a loopback address is refused';
    ok !eval { adopted({}, distribution => 'k3s'); 1 }, 'none passed and none running: refused';
    like $@, qr/k8s_service_host/, 'naming the option';

    my ($o_rke2) = { $cilium_opts->(%pins, distribution => 'rke2', k8s_service_host => '203.0.113.7') };
    ok !exists $o_rke2->{k8s_service_host}, 'rke2: OCP::Rex\'s address is not passed (the library refuses it)';
};

subtest 'k3s without an address: install_cilium dies before the node is touched' => sub {
    my @host;
    local *Rex::Rancher::Cilium::_api = sub { FakeApi->new };
    local *Rex::Rancher::Cilium::run  = sub { push @host, $_[0]; $? = 0; '' };
    local *Rex::Rancher::Cilium::file = sub { push @host, $_[0]; 1 };
    ok !eval { Rex::Rancher::Cilium::install_cilium($cilium_opts->(%pins, distribution => 'k3s')); 1 },
        'dies';
    like $@, qr/k8s_service_host/, 'naming the option';
    is_deeply \@host, [], 'no command, no file on the node';
};

subtest 'upgrade_cilium needs the API, and gets it' => sub {
    ok !eval { Rex::Rancher::Cilium::upgrade_cilium(version => '1.20.0'); 1 }, 'without kubeconfig: dies';
    like $@, qr/upgrade_cilium needs kubeconfig/, 'saying why';
};

# OCP::Drift's remedy and `ocp update --component cilium` run upgrade_cilium;
# a Helm release it cannot upgrade dies in the library before the host is
# touched (rex-rancher k66, k70), and the task passes the message on (t/91,
# t/94). This holds which releases those are.
subtest 'upgrade_cilium: only a deployed revision is upgraded, a stuck one refused' => sub {
    my $require = \&Rex::Rancher::Cilium::_require_deployed_release;
    ok !eval { $require->(undef); 1 }, 'no release: dies';
    like $@, qr/no deployed revision of Helm release cilium.*Install Cilium with install_cilium/s,
        'and says so';
    ok !eval { $require->({ status => 'failed', revision => 1, has_deployed => 0 }); 1 },
        'a failed first install: dies';
    like $@, qr/latest revision 1 is failed/, 'naming the revision and its state';
    for my $stuck (qw( pending-upgrade pending-rollback )) {
        ok !eval { $require->({ status => $stuck, revision => 3, has_deployed => 1 }); 1 },
            "$stuck: dies, deployed revision or not";
    }
    ok eval { $require->({ status => 'deployed', revision => 3, has_deployed => 1 }); 1 },
        'a deployed release: upgraded' or diag $@;
    ok eval { $require->({ status => 'failed', revision => 4, has_deployed => 1 }); 1 },
        'a failed upgrade over a deployed revision: upgraded again' or diag $@;
};

subtest 'a Cilium that never gets ready fails, naming its state (k178)' => sub {
    my %ds = (metadata => { generation => 2 },
              status   => { desiredNumberScheduled => 5, numberReady => 0, updatedNumberScheduled => 5,
                            observedGeneration => 2 });
    my %op = (metadata => { generation => 1 }, spec => { replicas => 1 },
              status   => { readyReplicas => 1, updatedReplicas => 1, observedGeneration => 1 });
    my $api = FakeApi->new(objects => { 'DaemonSet/cilium' => \%ds, 'Deployment/cilium-operator' => \%op });
    local *Rex::Rancher::Cilium::_sleep = sub {};
    ok !eval { Rex::Rancher::Cilium::_wait_ready($api, 10); 1 }, 'dies';
    like $@, qr/Cilium was not ready within 10s: cilium 0\/5 ready/, 'with the duration and the state';

    $ds{status}{numberReady} = 5;
    ok eval { Rex::Rancher::Cilium::_wait_ready($api, 10); 1 }, 'ready: returns' or diag $@;

    my $err_api = FakeApi->new;
    no warnings 'once';
    local *FakeApi::get = sub { die "Kubernetes API error (GET x): 403 Forbidden\n" };
    ok !eval { Rex::Rancher::Cilium::_wait_ready($err_api, 600); 1 }, 'an API error dies at once';
    like $@, qr/403/, 'with it';
};

subtest 'the bundle is skipped only when version and channel match (k164)' => sub {
    my %ann = ('gateway.networking.k8s.io/bundle-version' => 'v1.6.1',
               'gateway.networking.k8s.io/channel'        => 'standard');
    ok !Rex::Rancher::Cilium::_gateway_api_needs_apply(\%ann, 'v1.6.1', 'standard'), 'same: skipped';
    ok Rex::Rancher::Cilium::_gateway_api_needs_apply(\%ann, 'v1.7.0', 'standard'), 'new pin: applied';
    ok Rex::Rancher::Cilium::_gateway_api_needs_apply({ %ann, 'gateway.networking.k8s.io/channel' => 'experimental' },
        'v1.6.1', 'standard'), 'experimental on the cluster: applied';
    ok Rex::Rancher::Cilium::_gateway_api_needs_apply(undef, 'v1.6.1', 'standard'), 'missing: applied';
};

subtest 'ensure_gateway_api_crds: the CRDs alone, the operator bounced when they changed' => sub {
    my $api = FakeApi->new(objects => { 'Deployment/cilium-operator' => { spec => { replicas => 1 } } });
    local *Rex::Rancher::Cilium::_api = sub { $api };
    my @seen;
    local *Rex::Rancher::Cilium::_ensure_gateway_api_crds = sub { push @seen, [ @_[1, 2] ]; $api->{apply} };
    local *Rex::Rancher::Cilium::run = sub { die "the node is not used\n" };

    $api->{apply} = 1;
    is Rex::Rancher::Cilium::ensure_gateway_api_crds(kubeconfig => '/k', version => 'v1.6.1', channel => 'standard'),
        1, 'applied';
    is_deeply $seen[0], [ 'v1.6.1', 'standard' ], 'the pin, standard channel';
    is scalar @{ $api->{patched} }, 1, 'cilium-operator restarted';
    is_deeply [ @{ $api->{patched}[0] }[0, 1] ], [ 'Deployment', 'cilium-operator' ], 'the operator Deployment';

    $api->{apply} = 0; $api->{patched} = [];
    is Rex::Rancher::Cilium::ensure_gateway_api_crds(kubeconfig => '/k', version => 'v1.6.1', channel => 'standard'),
        0, 'already current: nothing applied';
    is scalar @{ $api->{patched} }, 0, 'and no restart';

    ok !eval { Rex::Rancher::Cilium::ensure_gateway_api_crds(kubeconfig => '/k', channel => 'standard'); 1 },
        'no version: dies';
};

subtest 'a deployed release with an explicit other IPAM mode is refused' => sub {
    ok !eval {
        Rex::Rancher::Cilium::_release_action(
            { status => 'deployed', chart_version => '1.19.0', config => { ipam => { mode => 'kubernetes' } } },
            '1.20.0', { ipam => { mode => 'cluster-pool' } });
        1;
    }, 'dies before cilium upgrade';
    like $@, qr/ipam\.mode/, 'naming the IPAM mode';
};

# --- GPU detection from sysfs (rex-gpu k73) ------------------------------------

# The Rexfile's detect_gpu asks Rex::GPU::Detect::Sysfs and hands install_driver
# what _driver_gpus keeps (t/44). This is what the detection makes of a host's
# /sys/bus/pci/devices, and what the Rexfile's choice makes of that.
sub sysfs_detect {
    my ($out, $exit) = @_;
    my @cmds;
    local *Rex::GPU::Detect::Sysfs::run = sub { push @cmds, $_[0]; $? = ($exit // 0) << 8; $out };
    my $d = eval { Rex::GPU::Detect::Sysfs->detect };
    return ($d, $@, \@cmds);
}
my $driver_gpus = $SANDBOX->can('_driver_gpus');

subtest 'sysfs: what the detection finds, and which cards OCP drives' => sub {
    my ($d, $err, $cmds) = sysfs_detect(join '', map { "$_\n" }
        '0000:00:02.0 0x030000 0x1af4 0x1050 0x1af4 0x1100',   # virtio display
        '0000:01:00.0 0x030000 0x10de 0x2e12 0x10de 0x0000',   # GB10
        '0000:02:00.0 0x030000 0x10de 0x128b 0x1043 0x8576',   # GT 710 (Kepler)
        '0000:03:00.0 0x030000 0x10de 0x3000 0x10de 0x0000',   # no generation row
        '0000:04:00.0 0x030200 0x10de 0x2330 0x10de 0x16c1',   # H100
        '0000:05:00.0 0x068000 0x10de 0x22a3 0x10de 0x0000',   # NVSwitch
        '0000:06:00.0 0x060000 0x8086 0x1234 0x8086 0x0000',   # host bridge
    );
    ok $d, 'detected' or return diag $err;
    is scalar @$cmds, 1, 'one command on the host';

    my %by = map { $_->{device_id} => $_ } @{ $d->{nvidia} };
    is_deeply [ sort keys %by ], [qw( 128b 2330 2e12 3000 )],
        'every NVIDIA display and 3D controller, the virtio adapter next to them skipped';
    is $by{'2e12'}{compute}, 1, 'the GB10 is compute -- by its device ID, no name needed';
    is $by{'2330'}{compute}, 1, 'the H100 (3D controller) is compute';
    is $by{'128b'}{compute}, 0, 'the Kepler is not';
    ok !defined $by{'3000'}{compute}, 'a card no generation row covers is undecided (undef)';
    is $by{'2e12'}{vgpu}, 0, 'not a vGPU guest';
    is_deeply [ map { $_->{device_id} } @{ $d->{nvswitch} } ], ['22a3'], 'the NVSwitch';

    is_deeply [ sort map { $_->{device_id} } $driver_gpus->($d) ], [qw( 2330 2e12 3000 )],
        'OCP drives all but the Kepler (k194), the undecided one included';

    ($d) = sysfs_detect("0000:02:00.0 0x030000 0x10de 0x128b 0x1043 0x8576\n");
    is_deeply [ $driver_gpus->($d) ], [], 'a Kepler-only host: no GPU to drive';
};

subtest 'sysfs: a host that cannot be read is not reported GPU-less' => sub {
    my ($d, $err) = sysfs_detect('', 3);
    ok !$d, 'dies';
    like $err, qr/could not read \/sys\/bus\/pci\/devices/, 'saying what it could not read';
    like $err, qr/Nothing was changed on the host/, 'and that nothing changed';
};

# Why the Rexfile drops compute 0 and keeps compute undef: install_driver
# refuses a Kepler on every OS, before anything is installed, and takes a card
# the table does not know as one without a constraint.
subtest 'install_driver: a Kepler is refused, an unknown card is not' => sub {
    my $setup = sub {
        Rex::GPU::NVIDIA::Setup::UbuntuDrivers->new(gpus => [ @_ ], os => 'Ubuntu',
            release => '24.04', arch => 'amd64', kernel => '6.8.0-60-generic');
    };
    my @cmds;
    local *Rex::GPU::NVIDIA::Setup::run_cmd = sub { shift; push @cmds, $_[0]; $? = 0; '' };

    ok !eval { $setup->({ device_id => '128b', name => 'NVIDIA GPU [10de:128b]' })->plan; 1 },
        'a Kepler: plan dies';
    like $@, qr/Kepler or older/, 'naming its generation';
    is_deeply \@cmds, [], 'before anything was asked of the host';

    ok eval { $setup->({ device_id => '3000', name => 'NVIDIA GPU [10de:3000]', compute => undef })->plan; 1 },
        'a card the table does not know: planned' or diag $@;
};

# The toolkit: OCP always asks with binaries_suffice (t/44); a DGX's vendor
# image has the binaries outside the package manager.
subtest 'install_container_toolkit(binaries_suffice => 1): the binaries a host has suffice' => sub {
    for my $t ([ 'both binaries, nvidia-ctk runs' => 1, 0 ],
               [ 'no nvidia-container-runtime'    => 0, 1 ]) {
        my ($label, $present, $want_install) = @$t;
        my ($installed, @cmds) = (0);
        local *Rex::GPU::NVIDIA::run = sub {
            my ($cmd) = @_;
            push @cmds, $cmd;
            if ($cmd =~ /^command -v (\S+)/) {
                my $there = $1 eq 'nvidia-ctk' || $present;
                $? = $there ? 0 : 1 << 8;
                return $there ? "/usr/bin/$1\n" : '';
            }
            $? = 0;
            return $cmd =~ /nvidia-ctk --version/ ? "NVIDIA Container Toolkit CLI version 1.17.8\n" : '';
        };
        local *Rex::GPU::NVIDIA::operating_system = sub { 'Debian' };
        local *Rex::GPU::NVIDIA::is_debian        = sub { 1 };
        local *Rex::GPU::NVIDIA::_toolkit_present = sub { 0 };
        local *Rex::GPU::NVIDIA::_install_toolkit_debian = sub { $installed++ };
        Rex::GPU::NVIDIA::install_container_toolkit(binaries_suffice => 1);
        is $installed, $want_install, "$label: " . ($want_install ? 'installed' : 'left alone');
        ok !(grep { /dpkg|apt/ } @cmds), "$label: the package manager was not asked by the check";
    }
    ok !eval { Rex::GPU::NVIDIA::install_container_toolkit(binaries_suffices => 1); 1 },
        'a misspelt option dies instead of falling through to the repository';
};

# --- the Ubuntu driver (k191, rex-gpu k69) ------------------------------------

# Setup::UbuntuDrivers on a DGX-Spark-shaped Ubuntu host, every host command
# answered by %answer (first matching pattern wins; the value is [out, exit]).
sub ubuntu_setup {
    my (%answer) = @_;
    my @cmds;
    my $setup = Rex::GPU::NVIDIA::Setup::UbuntuDrivers->new(
        gpus    => [ { device_id => '2e12', name => 'NVIDIA GPU [10de:2e12]' } ],
        os      => 'Ubuntu',
        release => '24.04',
        arch    => 'arm64',
        kernel  => '6.17.0-1029-nvidia',
    );
    my $run = sub {
        my ($cmd) = @_;
        push @cmds, $cmd;
        for my $re (keys %answer) {
            next unless $cmd =~ $re;
            my ($out, $exit) = @{ $answer{$re} };
            $? = ($exit // 0) << 8;
            return $out;
        }
        $? = 0;
        return '';
    };
    return ($setup, \@cmds, $run);
}

subtest 'Ubuntu: headers for the running kernel only' => sub {
    my ($setup) = ubuntu_setup();
    is_deeply [ $setup->kernel_packages ], ['linux-headers-6.17.0-1029-nvidia'],
        'linux-headers-$(uname -r) -- never linux-headers-generic, a different kernel on a vendor kernel';
};

subtest 'Ubuntu: ubuntu-drivers names the package, of the flavour the GPU needs' => sub {
    my ($setup, $cmds, $run) = ubuntu_setup(
        qr/ubuntu-drivers list --gpgpu/ => [ "nvidia-driver-580-server, (kernel modules provided by linux-modules-nvidia-580-server-nvidia)\n"
                                           . "nvidia-driver-580-server-open\nnvidia-driver-590-server-open\n", 0 ],
    );
    local *Rex::GPU::NVIDIA::Setup::run_cmd = sub { shift; $run->(@_) };
    my $plan = $setup->plan;
    is $plan->{source}{kernel_module}, 'open', 'a GB10 gets the open kernel module (Rex::GPU\'s choice)';
    $setup->resolve_plan($plan);
    is_deeply $plan->{source}{packages}, ['nvidia-driver-590-server-open'],
        'the newest -open package ubuntu-drivers lists for it';
    ok((grep { /ubuntu-drivers list --gpgpu/ } @$cmds), 'read-only: ubuntu-drivers list');
    ok !(grep { /ubuntu-drivers install/ } @$cmds), 'ubuntu-drivers install is never run';
};

subtest 'Ubuntu: no package is guessed when ubuntu-drivers cannot name one' => sub {
    for my $case ([ 'fails' => [ '', 1 ] ], [ 'names nothing for the card' => [ "nvidia-driver-580-server\n", 0 ] ]) {
        my ($label, $answer) = @$case;
        my ($setup, $cmds, $run) = ubuntu_setup(
            qr/^nvidia-smi -L/                => [ 'NVIDIA-SMI has failed', 9 ],
            qr/ubuntu-drivers list --gpgpu/  => $answer,
        );
        local *Rex::GPU::NVIDIA::Setup::run_cmd = sub { shift; $run->(@_) };
        ok !eval { $setup->install; 1 }, "ubuntu-drivers $label: dies";
        like $@, qr/No driver package was installed/, 'and says nothing was installed';
        ok !(grep { /apt-get.* install .*(?:nvidia-driver|linux-headers)/ } @$cmds),
            'no driver package, no headers went in';
    }
};

subtest 'Ubuntu: a working driver is left alone' => sub {
    my ($setup, $cmds, $run) = ubuntu_setup(
        qr/^nvidia-smi -L/ => [ "GPU 0: NVIDIA GB10 (UUID: GPU-1)\n", 0 ],
    );
    local *Rex::GPU::NVIDIA::Setup::run_cmd = sub { shift; $run->(@_) };
    is $setup->install, 0, 'nothing installed';
    ok !(grep { /ubuntu-drivers|apt-get/ } @$cmds), 'not even asked';
};

done_testing;
