#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use Path::Tiny qw(path);
use File::Temp qw(tempdir);
use YAML::XS ();

use lib 'lib';
use lib 't/lib';
use OCPTest::Rexfile;
use OCP;
use OCP::Config;
use OCP::Drift;
use OCP::Rex;

no warnings 'once';   # the stub package is filled by a string eval

#
# k182: on RKE2, OCP let Cilium run its own default pod pool, 10.0.0.0/8
# (clusterPoolIPv4PodCIDRList). That overlaps most host LANs -- the lab this
# was found on is 10.5.8.0/22 -- so pods could not reach machines on it. k178
# had already given k3s 10.42.0.0/16, on both sides.
#
# The claims here:
#   1. one pod CIDR for both distributions: network.pod_cidr in ocp.yaml,
#      default 10.42.0.0/16 (the built-in cluster-cidr of RKE2 and k3s alike);
#      the Rexfile's fallback for hand-runs and robocop joins is the same value;
#   2. validation refuses a pod CIDR that is no CIDR, has host bits, leaves
#      Cilium no room for its per-node /24, or overlaps the service network,
#      a node address or the LB pool;
#   3. a server gets it as cluster-cidr (Rex::Rancher's cluster_cidr since
#      0.003; OCP's own config.yaml.d drop-in from before is removed where it
#      says the same, kept where it does not), on RKE2 as on k3s, and a fresh
#      Cilium gets it as its cluster pool, on RKE2 as on k3s;
#   4. an existing Cilium keeps the pool it runs: upgrade_cilium (the drift
#      remedy) passes no pool at all, install_cilium only the pool of a fresh
#      install, which a running Cilium does not take (Rex::Rancher reads the
#      live one, t/155-rex-libraries.t) -- a running cluster is never
#      reconfigured;
#   5. a pool that differs from ocp.yaml is reported as drift, with no remedy.
#
# Network-free: the Rexfile runs against recorders (t/lib/OCPTest/Rexfile.pm).
#

my $ocp    = OCP->new;
my $tmpdir = tempdir(CLEANUP => 1);

sub config_for {
    my ($spec) = @_;
    my $name = 'c' . int(rand(1_000_000));
    my $f = path($tmpdir)->child("$name.yaml");
    $ocp->dump_file($f->stringify, { name => $name, %$spec });
    return OCP::Config->new(file => $f->stringify, ocp => $ocp);
}

my $local = { control_planes => [{ provider => 'local' }] };

sub errors_for {
    my ($net, %extra) = @_;
    return grep { /pod_cidr/ } config_for({ %$local, network => $net, %extra })->validate;
}

# --- 1. one value, one default ------------------------------------------------

subtest 'network.pod_cidr defaults to 10.42.0.0/16' => sub {
    is config_for($local)->pod_cidr, '10.42.0.0/16', 'default';
    is $OCP::Config::DEFAULT_POD_CIDR, '10.42.0.0/16', 'exposed as $DEFAULT_POD_CIDR';
    is config_for({ %$local, network => { pod_cidr => '172.20.0.0/16' } })->pod_cidr,
        '172.20.0.0/16', 'set in ocp.yaml wins';
    ok !config_for($local)->pod_cidr_is_set, 'default is not "set"';
    ok config_for({ %$local, network => { pod_cidr => '172.20.0.0/16' } })->pod_cidr_is_set,
        'an ocp.yaml value is';
};

# --- 2. validation ------------------------------------------------------------

subtest 'a good pod CIDR passes' => sub {
    is_deeply [ errors_for({ pod_cidr => '172.20.0.0/16' }) ], [], '172.20.0.0/16';
    is_deeply [ errors_for({}) ], [], 'absent (default)';
    is_deeply [ errors_for({ pod_cidr => '10.0.0.0/12' }) ], [], '10.0.0.0/12 (clear of 10.43)';
};

subtest 'bad pod CIDRs are refused with a reason' => sub {
    my @e = errors_for({ pod_cidr => '10.42.0.0/40' });
    like "@e", qr/network\.pod_cidr: '10\.42\.0\.0\/40' is not an IPv4 CIDR/, 'no CIDR';

    @e = errors_for({ pod_cidr => [ '10.42.0.0/16' ] });
    like "@e", qr/network\.pod_cidr: .*IPv4 CIDR/, 'a list is no CIDR';

    @e = errors_for({ pod_cidr => '10.42.7.0/16' });
    like "@e", qr/host bits.*10\.42\.0\.0\/16/, 'host bits set: names the network address';

    @e = errors_for({ pod_cidr => '172.20.0.0/24' });
    like "@e", qr/\/24.*too small|too small.*\/24/, 'a /24 leaves one node';

    @e = errors_for({ pod_cidr => '10.43.0.0/16' });
    like "@e", qr/overlaps the service network 10\.43\.0\.0\/16/, 'service CIDR';

    # What an RKE2 cluster ran before k182 -- Cilium's default. It contains
    # the service network, so it cannot be a pod_cidr OCP installs with.
    @e = errors_for({ pod_cidr => '10.0.0.0/8' });
    like "@e", qr/'10\.0\.0\.0\/8' overlaps the service network/, 'Cilium\'s 10.0.0.0/8';

    @e = errors_for({ pod_cidr => '10.0.0.0/12' },
        control_planes => [{ provider => 'ssh', host => '10.5.10.9' }]);
    like "@e", qr/overlaps.*control_planes\[1\].*10\.5\.10\.9/, 'a control plane address';

    @e = errors_for({ pod_cidr => '10.0.0.0/12' },
        control_planes => [{ provider => 'hetzner', server_type => 'cx32',
                             location => 'fsn1', public_ip => '10.1.2.3' }]);
    like "@e", qr/overlaps.*10\.1\.2\.3/, 'a pinned public_ip';

    @e = errors_for({ pod_cidr => '10.0.0.0/12' },
        control_planes => [{ provider => 'ssh', host => 'pichu.cihq' }]);
    is_deeply \@e, [], 'a host name is not resolved, not guessed';

    @e = errors_for({ pod_cidr => '10.0.0.0/12' },
        workers => [{ name => 'w', provider => 'ssh', host => '10.5.10.20' }]);
    like "@e", qr/overlaps.*worker pool 'w'.*10\.5\.10\.20/, 'a worker pool address';

    @e = errors_for({ pod_cidr => '10.42.0.0/16', lb_pool => { cidr => '10.42.5.0/28' } });
    like "@e", qr/overlaps network\.lb_pool/, 'the LB pool (cidr)';

    @e = errors_for({ pod_cidr => '10.42.0.0/16',
                      lb_pool => { start => '10.42.9.1', stop => '10.42.9.9' } });
    like "@e", qr/overlaps network\.lb_pool/, 'the LB pool (start/stop)';

    @e = errors_for({}, control_planes => [{ provider => 'ssh', host => '10.42.0.5' }]);
    like "@e", qr/network\.pod_cidr \(default 10\.42\.0\.0\/16\) overlaps/,
        'the default is checked too, and the message says it is the default';
    like "@e", qr/set network\.pod_cidr/, 'and tells the human what to do';
};

# k279: control_planes[].node_ip (k254) is the address the node registers by,
# the one a pod CIDR must least of all contain. Every part of it is a node
# address; the IPv4 one is held against the IPv4 pod CIDR, an IPv6 one has no
# IPv6 pod CIDR to collide with.
subtest 'a control plane\'s node_ip is a node address too' => sub {
    my $ssh = sub { +{ provider => 'ssh', host => $_[0], @_[1 .. $#_] } };

    my @e = errors_for({}, control_planes => [ $ssh->('otho.lab', node_ip => '10.42.0.5') ]);
    is_deeply \@e, [ 'network.pod_cidr (default 10.42.0.0/16) overlaps control_planes[1].node_ip '
        . '10.42.0.5 -- set network.pod_cidr to a range nothing else uses' ],
        'IPv4, inside the default: named like host and public_ip are' or diag explain \@e;

    @e = errors_for({ pod_cidr => '10.0.0.0/12' }, control_planes => [
        $ssh->('otho.lab'),
        $ssh->('crag.lab', node_ip => '10.5.10.9,fd00::9'),
    ]);
    is_deeply \@e, [ "network.pod_cidr: '10.0.0.0/12' overlaps control_planes[2].node_ip 10.5.10.9" ],
        'dual-stack v4,v6: the IPv4 part, the right entry' or diag explain \@e;

    @e = errors_for({ pod_cidr => '10.0.0.0/12' },
        control_planes => [ $ssh->('crag.lab', node_ip => 'fd00::9,10.5.10.9') ]);
    is_deeply \@e, [ "network.pod_cidr: '10.0.0.0/12' overlaps control_planes[1].node_ip 10.5.10.9" ],
        'dual-stack v6,v4: the IPv4 part, wherever it stands' or diag explain \@e;

    @e = errors_for({}, control_planes => [ $ssh->('otho.lab', node_ip => 'fd00::42') ]);
    is_deeply \@e, [], 'IPv6 only: nothing to overlap' or diag explain \@e;

    @e = errors_for({}, control_planes => [ $ssh->('otho.lab', node_ip => '10.230.30.52,fd00::52') ]);
    is_deeply \@e, [], 'clear of the pod CIDR: nothing' or diag explain \@e;

    @e = errors_for({}, control_planes => [ $ssh->('otho.lab', node_ip => '10.42.0.5, fd00::1') ]);
    is_deeply \@e, [], 'an invalid node_ip is refused for its syntax, not counted here' or diag explain \@e;

    @e = errors_for({}, control_planes => { %{ $ssh->('otho.lab', node_ip => '10.42.0.5') }, nodes => 3 });
    is_deeply \@e, [], 'nodes: 3 sharing one node_ip: refused once for that, not three times here'
        or diag explain \@e;
};

# --- 3 + 4. the Rexfile -------------------------------------------------------
#
# Since k155 the Rexfile hands the install to Rex::Rancher; the claims hold
# against what the tasks hand the library and write themselves, with the
# Rexfile loaded against recorders (t/lib/OCPTest/Rexfile.pm). Since
# Rex::Rancher 0.003 the library writes cluster-cidr itself and keeps a
# running Cilium's pool itself; that it does is held against the real library
# in t/155-rex-libraries.t.

my $root = path(__FILE__)->parent->parent;

my $KUBECONFIG = "apiVersion: v1\nclusters:\n- cluster:\n    server: https://127.0.0.1:6443\n";

my %PINS = (version => '1.20.0', cli_version => 'v0.19.7', gateway_api_version => 'v1.6.1');

sub cilium_opts_after {
    my ($task, %params) = @_;
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::RUN = sub { $_[0] =~ /^cat \S+\.yaml$/ ? ($KUBECONFIG, 0) : ('', 0) };
    OCPTest::Rexfile->run_task($task, { %PINS, %params });
    my $fn = $task eq 'upgrade_cilium' ? 'upgrade_cilium' : 'install_cilium';
    return OCPTest::Rexfile->lib_opts("Rex::Rancher::Cilium::$fn");
}

my $DROPIN = '/etc/rancher/%s/config.yaml.d/50-ocp-cluster-cidr.yaml';

subtest 'the Rexfile fallback is OCP::Config\'s default' => sub {
    is(OCPTest::Rexfile->helper('_default_pod_cidr')->(), $OCP::Config::DEFAULT_POD_CIDR, 'one value');
};

# k199: a server that is already set up here keeps the cluster-cidr it runs
# with. Passing network.pod_cidr -- the Cilium pool of a pre-k182 cluster, which
# the drift advice names -- would make a re-bootstrap a cluster-cidr change.
subtest 'k199: an established server keeps its running cluster-cidr' => sub {
    for my $dist (qw( rke2 k3s )) {
        OCPTest::Rexfile->reset;
        local $OCPTest::Rexfile::ESTABLISHED_CIDR = '10.42.0.0/16';
        OCPTest::Rexfile->run_task("install_${dist}_server", { token => 't', pod_cidr => '10.0.0.0/8' });

        my $o = OCPTest::Rexfile->lib_opts('Rex::Rancher::Server::install_server');
        ok $o, "$dist: install_server called" or next;
        is $o->{cluster_cidr}, '10.42.0.0/16', "$dist: the running cidr, not pod_cidr";
    }

    OCPTest::Rexfile->reset;
    OCPTest::Rexfile->run_task('install_rke2_server', { token => 't', pod_cidr => '172.20.0.0/16' });
    is(OCPTest::Rexfile->lib_opts('Rex::Rancher::Server::install_server')->{cluster_cidr},
        '172.20.0.0/16', 'a fresh server (nothing established) gets pod_cidr');
};

subtest 'a server gets cluster-cidr from pod_cidr, on both distributions' => sub {
    for my $dist (qw( rke2 k3s )) {
        for my $case ([ '172.20.0.0/16', '172.20.0.0/16' ], [ undef, '10.42.0.0/16' ]) {
            my ($given, $want) = @$case;
            OCPTest::Rexfile->reset;
            OCPTest::Rexfile->run_task("install_${dist}_server",
                { token => 't', (defined $given ? (pod_cidr => $given) : ()) });

            my $o = OCPTest::Rexfile->lib_opts('Rex::Rancher::Server::install_server');
            ok $o, "$dist: install_server called" or next;
            is $o->{cluster_cidr}, $want,
                "$dist: cluster_cidr " . (defined $given ? 'is the passed value' : 'falls back to the default')
                . ' -- config.yaml\'s cluster-cidr (rex-rancher k41)';
            is scalar(OCPTest::Rexfile->calls('file')), 0, "$dist: no drop-in of OCP's own any more";
        }
    }
};

subtest 'a pod CIDR is handed over as it is -- the library refuses one that is no CIDR' => sub {
    OCPTest::Rexfile->reset;
    OCPTest::Rexfile->run_task('install_rke2_server', { token => 't', pod_cidr => '10.42.0.0/16; rm -rf /' });
    my $o = OCPTest::Rexfile->lib_opts('Rex::Rancher::Server::install_server');
    is $o->{cluster_cidr}, '10.42.0.0/16; rm -rf /',
        'unchanged, so Rex::Rancher\'s check sees it (t/155-rex-libraries.t: it dies before the host is touched)';
};

subtest 'the drop-in OCP wrote before 0.003 goes when it says what config.yaml says' => sub {
    for my $dist (qw( rke2 k3s )) {
        my $path = sprintf $DROPIN, $dist;
        OCPTest::Rexfile->reset;
        local $OCPTest::Rexfile::IS_FILE{$path} = 1;
        local $OCPTest::Rexfile::CAT{$path} = "cluster-cidr: 172.20.0.0/16\n";
        my $out = OCPTest::Rexfile->run_task("install_${dist}_server", { token => 't', pod_cidr => '172.20.0.0/16' });

        my @gone = map { $_->{args}[0] } OCPTest::Rexfile->calls('unlink');
        is_deeply \@gone, [$path], "$dist: removed";
        like $out, qr/Removed \Q$path\E/, "$dist: and said so";
        my $removed = OCPTest::Rexfile->index_of(sub { $_->{name} eq 'unlink' });
        my $install = OCPTest::Rexfile->index_of(sub { $_->{name} eq 'Rex::Rancher::Server::install_server' });
        ok $install >= 0 && $removed > $install,
            "$dist: after install_server, once config.yaml carries the same cluster-cidr";
    }
};

# install_server can die before it writes config.yaml -- its version-skew
# check comes first. A config.yaml from before 0.003 carries no cluster-cidr,
# so without the drop-in the server's next start (a reboot) would run the
# distribution's default instead of pod_cidr.
subtest 'a failed install_server leaves the drop-in where it is' => sub {
    for my $dist (qw( rke2 k3s )) {
        my $path = sprintf $DROPIN, $dist;
        OCPTest::Rexfile->reset;
        local $OCPTest::Rexfile::IS_FILE{$path} = 1;
        local $OCPTest::Rexfile::CAT{$path} = "cluster-cidr: 172.20.0.0/16\n";
        local $OCPTest::Rexfile::LIB_DIE{'Rex::Rancher::Server::install_server'} =
            "$dist v1.38.0 would be a jump of more than one minor from the running v1.36.4\n";
        ok !eval { OCPTest::Rexfile->run_task("install_${dist}_server",
                       { token => 't', pod_cidr => '172.20.0.0/16' }); 1 }, "$dist: the task dies";
        like $@, qr/jump of more than one minor/, "$dist: with install_server's error";
        is scalar(OCPTest::Rexfile->calls('unlink')), 0, "$dist: the drop-in stays";
    }
};

subtest 'a drop-in that says something else stays: the cluster runs on it' => sub {
    my $path = sprintf $DROPIN, 'rke2';
    for my $content ("cluster-cidr: 10.42.0.0/16\n", "cluster-cidr: 172.20.0.0/16\nnode-label: [x]\n", '') {
        OCPTest::Rexfile->reset;
        local $OCPTest::Rexfile::IS_FILE{$path} = 1;
        local $OCPTest::Rexfile::CAT{$path} = $content;
        my $out = OCPTest::Rexfile->run_task('install_rke2_server', { token => 't', pod_cidr => '172.20.0.0/16' });
        is scalar(OCPTest::Rexfile->calls('unlink')), 0, 'kept: ' . ($content =~ s/\n/\\n/gr || '(empty)');
        like $out, qr/Keeping \Q$path\E/, 'and says why';
    }

    OCPTest::Rexfile->reset;
    OCPTest::Rexfile->run_task('install_rke2_server', { token => 't' });
    is scalar(OCPTest::Rexfile->calls('unlink')), 0, 'no drop-in: nothing to remove';
};

subtest 'a fresh Cilium gets pod_cidr as its pool, cluster-pool stated' => sub {
    for my $dist (qw( rke2 k3s )) {
        my $o = cilium_opts_after('install_cilium', distribution => $dist,
            k8s_service_host => '203.0.113.7', pod_cidr => '172.20.0.0/16');
        is $o->{cluster_cidr}, '172.20.0.0/16', "$dist: cluster_cidr, the pool of a fresh install";
        is $o->{ipam_mode}, 'cluster-pool',
            "$dist: the mode of a fresh install -- not the library's rke2 default kubernetes (rex-rancher k64)";
        ok !exists(($o->{helm_values} // {})->{ipam}),
            "$dist: no IPAM in helm_values -- neither mode nor pool demanded, so a running Cilium keeps both";
    }

    my $hand = cilium_opts_after('install_cilium', distribution => 'rke2');
    is $hand->{cluster_cidr}, '10.42.0.0/16', 'fallback on a hand-run';
};

subtest 'an upgrade never moves the pool to ocp.yaml\'s value' => sub {
    my $o = cilium_opts_after('upgrade_cilium', distribution => 'rke2', pod_cidr => '172.20.0.0/16');
    ok $o, 'upgrade_cilium calls the library' or return;
    ok !exists $o->{cluster_cidr}, 'no cluster_cidr: the running pool stays (the library reads it)';
    is $o->{ipam_mode}, 'cluster-pool', 'ipam_mode as for an install: a running Cilium keeps its own mode';
    ok !exists(($o->{helm_values} // {})->{ipam}), 'and no IPAM in helm_values, so no pool of its own';
    ok !(grep { /cilium-config/ } OCPTest::Rexfile->commands),
        'nothing read on the node: the library reads the running Cilium through the API';
};

# --- OCP::Rex and the bootstrap thread the value through -----------------------

subtest 'OCP::Rex::install_server passes pod_cidr to the server and to Cilium' => sub {
    for my $dist (qw( rke2 k3s )) {
        my @calls;
        no warnings 'redefine';
        local *OCP::Rex::run_task = sub { my ($s, $task, %p) = @_; push @calls, [$task, \%p]; 1 };
        local *OCP::Rex::fetch_kubeconfig_ssh   = sub { "apiVersion: v1\n" };
        local *OCP::Rex::_existing_server_token = sub { undef };

        my $key = path($tmpdir)->child("id-$dist"); $key->spew('k'); path("$key.pub")->spew('k');
        OCP::Rex->new(host => '127.0.0.1', advertised_host => '203.0.113.7',
                      key_file => $key->stringify)
            ->install_server(distribution => $dist, version => 'v1', pod_cidr => '172.20.0.0/16');

        my ($server) = grep { $_->[0] =~ /^install_\w+_server$/ } @calls;
        is $server->[1]{pod_cidr}, '172.20.0.0/16', "$dist: server task";
        my ($cilium) = grep { $_->[0] eq 'install_cilium' } @calls;
        is $cilium->[1]{pod_cidr}, '172.20.0.0/16', "$dist: install_cilium";
    }
};

# Since k490 the bootstrap builds install_server's options in one place,
# server_install_opts (ocp update's K3s datastore conversion takes them from
# there too): the configured CIDR is in what it builds, and the bootstrap's
# install_server call is handed what it built.
subtest 'the bootstrap hands install_server the configured pod CIDR' => sub {
    require OCP::Cmd::Apply::Bootstrap;
    my $config = config_for({ %$local, network => { pod_cidr => '172.20.0.0/16' } });
    my %install = OCP::Cmd::Apply::Bootstrap::server_install_opts($config, advertised => '203.0.113.7');
    is $install{pod_cidr}, '172.20.0.0/16', 'server_install_opts: pod_cidr is network.pod_cidr';

    my $boot = $root->child('lib/OCP/Cmd/Apply/Bootstrap.pm')->slurp_utf8;
    like $boot, qr/my\s+%install\s*=\s*server_install_opts\(\$config\b/,
        'the bootstrap builds its options with server_install_opts';
    like $boot, qr/\$rex->install_server\(\s*%install\s*\)/, 'and hands install_server those';
};

# --- 5. drift -----------------------------------------------------------------

package FakeApi {
    sub new { my ($class, %o) = @_; bless { %o }, $class }
    sub get {
        my ($self, $kind, %a) = @_;
        my $obj = $self->{objects}{ join '/', $kind, $a{namespace} // '', $a{name} // '' };
        # A 404, as Kubernetes::REST answers an object that is not there
        # (k256: only that reads as absent to OCP::Drift).
        die "Kubernetes API error (get $kind): 404 $kind not found\n" unless $obj;
        return $obj;
    }
    sub list { +{ items => [] } }
    # The raw GET of the GPU Operator CRDs, which this cluster has none of:
    # a 404 response, as the apiserver answers (k268).
    sub _request { FakeResponse->new }
}

package FakeResponse {
    sub new     { bless {}, shift }
    sub status  { 404 }
    sub content { '{"kind":"Status","code":404}' }
}

sub pool_drift {
    my ($spec, $live) = @_;
    my $api = FakeApi->new(objects => defined $live
        ? { 'ConfigMap/kube-system/cilium-config' => { data => $live } } : {});
    return OCP::Drift->new(config => config_for($spec), api => $api)->pod_cidr_drift;
}

subtest 'pool matches: no drift' => sub {
    is_deeply [ pool_drift($local, { 'cluster-pool-ipv4-cidr' => '10.42.0.0/16' }) ], [], 'default';
    is_deeply [ pool_drift({ %$local, network => { pod_cidr => '172.16.0.0/12' } },
                           { 'cluster-pool-ipv4-cidr' => '172.16.0.0/12' }) ], [],
        'an existing cluster whose ocp.yaml states its pool';
};

subtest 'nothing to read: no drift' => sub {
    is_deeply [ pool_drift($local, undef) ], [], 'no cilium-config';
    is_deeply [ pool_drift($local, { ipam => 'kubernetes' }) ], [],
        'no cluster-pool key (another IPAM mode)';
};

subtest 'an RKE2 cluster on Cilium\'s 10.0.0.0/8: reported, never fixed' => sub {
    my @d = pool_drift($local, { 'cluster-pool-ipv4-cidr' => '10.0.0.0/8' });
    is scalar @d, 1, 'one entry' or return;
    my $e = $d[0];
    is $e->{component}, 'pod_cidr', 'component';
    is $e->{kind}, 'spec', 'spec kind: a human decides';
    ok !$e->{remedy}, 'no remedy -- no automatic migration';
    ok !$e->{self_healing}, 'and apply does not heal it either';
    is $e->{expected}, '10.42.0.0/16', 'expected';
    is $e->{actual},   '10.0.0.0/8',   'actual';
    like $e->{message}, qr/Cilium pod pool is 10\.0\.0\.0\/8/, 'says what runs';
    like $e->{message}, qr/10\.42\.0\.0\/16 \(default\)/, 'says what is expected and why';
    like $e->{message}, qr/not changed automatically/, 'says it is not auto-fixed';
    unlike $e->{manual_step}, qr/set network\.pod_cidr/,
        'does not suggest stating a pool validation would refuse';
    like $e->{manual_step}, qr/overlaps the service network 10\.43\.0\.0\/16/, 'says why';
    like $e->{manual_step}, qr/rebuild/i, 'and that a move means a rebuild';
};

subtest 'a running pool that ocp.yaml could state' => sub {
    my @d = pool_drift($local, { 'cluster-pool-ipv4-cidr' => '172.16.0.0/12' });
    is scalar @d, 1, 'reported' or return;
    like $d[0]{manual_step}, qr/set network\.pod_cidr: 172\.16\.0\.0\/12/,
        'tells how to accept the running pool';
    like $d[0]{manual_step}, qr/rebuild/i, 'or that a move means a rebuild';
};

subtest 'a changed network.pod_cidr on a running cluster' => sub {
    my @d = pool_drift({ %$local, network => { pod_cidr => '172.20.0.0/16' } },
                       { 'cluster-pool-ipv4-cidr' => '10.42.0.0/16' });
    is scalar @d, 1, 'reported';
    like $d[0]{message}, qr/172\.20\.0\.0\/16 \(network\.pod_cidr\)/, 'names the ocp.yaml key';
    ok !$d[0]{remedy}, 'still no remedy';
};

subtest 'detect includes the pool check' => sub {
    my $api = FakeApi->new(objects => {
        'ConfigMap/kube-system/cilium-config' => { data => { 'cluster-pool-ipv4-cidr' => '10.0.0.0/8' } } });
    my $d = OCP::Drift->new(config => config_for($local), api => $api)->detect;
    ok((grep { $_->{component} eq 'pod_cidr' } @$d), 'pod_cidr entry in detect()');
};

subtest q{status shows the manual step under the entry} => sub {
    my @l = OCP::Drift->format_lines([ { message => q{m}, manual_step => q{do x} } ]);
    is_deeply \@l, [ q{  [drift] m}, q{          do x} ], q{two lines};
};

subtest 'reconcile prints the manual step instead of pointing at ocp update' => sub {
    my $src = $root->child('lib/OCP/Cmd/Apply/Drift.pm')->slurp_utf8;
    like $src, qr/\$entry->\{manual_step\}/, 'Apply::Drift knows manual_step';
};

done_testing;
