#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use MIME::Base64 qw( encode_base64 );
use Path::Tiny qw( path );
use YAML::XS ();
use JSON::MaybeXS ();

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::APIEndpoint;
use OCP::ClusterObject;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::APIEndpoint;
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::KubeconfigCA;
use OCP::Config;
use OCP::Drift;
use OCP::Kubeconfig;
use OCP::Kubernetes;
use OCP::Secrets;
use OCPTest::Cli qw( run_ocp );

#
# k137: api_endpoint, the one name clients reach the API server of a cluster
# with several control planes at (a DNS name the operator keeps: round robin,
# an own load balancer). The maintainer's decisions: a top-level key, a host
# name or address, optional, allowed with one control plane too; first cut =
# certificate + kubeconfig; joins stay on police1.
#
# The claims:
#   1. validation: api_endpoint is one host name or address, as a tls_san
#      entry is, and no host:port or URL; spec_errors answers for it, and the
#      accessor refuses in validate()'s words; it is lower-cased
#   2. certificate: it joins extra_tls_sans, and so the tls-san list every
#      control plane is installed or joined with (cp_tls_sans) and the
#      cluster object's spec.tlsSans
#   3. kubeconfig: kubeconfig.yaml names https://<api_endpoint>:6443 and keeps
#      the control-plane server in the extension ocp.internal/control-plane;
#      the client OCP builds from it (OCP::Kubernetes) talks to the control
#      plane, the operator's copy (for_user) carries no extension; dropping
#      the key gives the control plane back; ocp apply on an existing cluster
#      writes it (align), once; ocp kubeconfig hands out the endpoint
#   4. [WARN] on STDERR when the name does not resolve, does not answer, or
#      answers with a certificate that lacks it; nothing when it is fine
#   5. drift: a control plane whose API server certificate lacks a recorded or
#      wanted name is a report-only spec entry naming the rotation step; one
#      that cannot be read is a [WARN] and no entry; no prober, no object:
#      nothing
#
# Network-free and cluster-free: the TLS and DNS probes are replaced, the API
# is a fake, projects are dev-mode temp dirs.
#

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{KUBECONFIG};
delete local $ENV{HETZNER_API_TOKEN};

my $ocp = OCP->new;
my $tmp = path(tempdir(CLEANUP => 1));

sub config_for {
    my ($spec) = @_;
    my $f = $tmp->child('c' . int(rand(1_000_000)) . '.yaml');
    {
        local $YAML::XS::Boolean = 'JSON::PP';
        $f->spew_utf8(YAML::XS::Dump({ name => 'k137', %$spec }));
    }
    return OCP::Config->new(file => "$f", ocp => $ocp);
}

my @THREE = map { +{ provider => 'ssh', host => "10.13.7.$_" } } 1 .. 3;

# --- 1. validation ----------------------------------------------------------------

subtest 'api_endpoint: a host name or address' => sub {
    for my $ok ('api.k137.example', 'API.K137.Example', '10.13.7.100', 'fd00::100', 'api') {
        my $c = config_for({ control_planes => [ @THREE ], api_endpoint => $ok });
        is_deeply [ $c->validate ], [], "'$ok' passes";
        is $c->api_endpoint, lc $ok, "'$ok': read lower-cased";
    }
    my $one = config_for({ control_planes => { provider => 'local' }, api_endpoint => 'api.k137.example' });
    is_deeply [ $one->validate ], [], 'one control plane: allowed too';
    is config_for({ control_planes => [ @THREE ] })->api_endpoint, undef, 'unset: undef';

    for my $case ([ 'api.k137.example:6443' => "'api.k137.example:6443'" ],
                  [ 'https://api.k137.example' => "'https://api.k137.example'" ],
                  [ 'two names' => "'two names'" ], [ 'a,b' => "'a,b'" ], [ '' => "''" ],
                  [ '[fd00::1]' => "'[fd00::1]'" ], [ 'fd00::zz' => "'fd00::zz'" ],
                  [ [ 'a' ] => 'a list' ], [ { a => 1 } => 'a mapping' ], [ JSON::MaybeXS::true() => 'true' ]) {
        my ($value, $shown) = @$case;
        my $c    = config_for({ control_planes => [ @THREE ], api_endpoint => $value });
        my $line = 'api_endpoint: must be a host name or IP address (what clients reach the API server at, '
                 . "without a port), not $shown";
        is_deeply [ $c->validate ], [ $line ], "$shown: validate()'s line";
        is_deeply [ $c->spec_errors('api_endpoint') ], [ $line ], "$shown: spec_errors('api_endpoint')";
        ok !eval { $c->api_endpoint; 1 }, "$shown: the accessor refuses";
        is $@, "$line\n", "$shown: in that line";
    }
};

# --- 2. certificate ---------------------------------------------------------------

subtest 'the name joins every tls-san list and spec.tlsSans' => sub {
    my $c = config_for({ control_planes => [ { %{ $THREE[0] }, tls_san => [ 'other.k137.example' ] },
                                             @THREE[1, 2] ],
                         api_endpoint => 'Api.K137.Example' });
    is_deeply [ $c->extra_tls_sans ], [ 'other.k137.example', 'api.k137.example' ],
        'extra_tls_sans: the tls_san: lists, then api_endpoint';
    is_deeply [ OCP::Cmd::Apply::Bootstrap::cp_tls_sans($c, '10.13.7.9') ],
        [ sort '10.13.7.1', '10.13.7.2', '10.13.7.3', '10.13.7.9', 'other.k137.example', 'api.k137.example' ],
        'cp_tls_sans: every address, the extra names and api_endpoint (bootstrap, joins, node add)';
    my $spec = OCP::ClusterObject->new(api => bless({}, 'NoApi'))->spec_for($c);
    is_deeply $spec->{tlsSans}, [ 'api.k137.example', 'other.k137.example' ], 'spec.tlsSans carries it';

    my $none = config_for({ control_planes => [ @THREE ] });
    ok !(grep { /api/ } OCP::Cmd::Apply::Bootstrap::cp_tls_sans($none)), 'without it: not there';
};

# --- 3. kubeconfig ----------------------------------------------------------------

my $PEM = "-----BEGIN CERTIFICATE-----\nTUlJQmszQ0NBVGFnQXdJQkFnSUJBREFLQmdncWhrak9QUVFEQWpBak1TRXdId1lEVlFRRERCaHkK\n-----END CERTIFICATE-----\n";
my $CA  = encode_base64($PEM, '');
my $KC  = <<"YAML";
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: $CA
    server: https://10.13.7.1:6443
  name: default
contexts:
- context:
    cluster: default
    user: default
  name: default
current-context: default
users:
- name: default
  user:
    client-certificate-data: QUFBQQ==
    client-key-data: QkJCQg==
YAML

sub cluster_of { OCP::Kubeconfig->parse($_[0])->{clusters}[0]{cluster} }

subtest 'kubeconfig.yaml names the endpoint, OCP keeps the control plane' => sub {
    my $stored = OCP::Kubeconfig->with_api_endpoint($KC, 'api.k137.example');
    my $cl = cluster_of($stored);
    is $cl->{server}, 'https://api.k137.example:6443', 'server: the endpoint, the port kept';
    is_deeply $cl->{extensions}, [ { name => 'ocp.internal/control-plane',
                                     extension => { server => 'https://10.13.7.1:6443' } } ],
        'the control plane\'s server in OCP\'s extension';
    is $cl->{'certificate-authority-data'}, $CA, 'the CA kept';

    is cluster_of(OCP::Kubeconfig->for_ocp($stored))->{server}, 'https://10.13.7.1:6443', 'for_ocp: the control plane';
    ok !exists cluster_of(OCP::Kubeconfig->for_ocp($stored))->{extensions}, 'for_ocp: no extension';
    my $user = cluster_of(OCP::Kubeconfig->for_user($stored));
    is $user->{server}, 'https://api.k137.example:6443', 'for_user: the endpoint';
    ok !exists $user->{extensions}, 'for_user: no extension';
    is(OCP::Kubeconfig->for_ocp($KC), $KC, 'for_ocp: a kubeconfig without one, unchanged');
    is(OCP::Kubeconfig->for_user($KC), $KC, 'for_user: likewise');
    is(OCP::Kubeconfig->for_ocp('not yaml: ['), 'not yaml: [', 'one that does not parse, unchanged');
    {
        my @w;
        local $SIG{__WARN__} = sub { push @w, @_ };
        is(OCP::Kubeconfig->for_ocp(undef), undef, 'none: none (node add without a kubeconfig.yaml)');
        is(OCP::Kubeconfig->for_user(''), '', 'empty: empty');
        is_deeply \@w, [], 'and no Perl warning';
    }

    my $again = OCP::Kubeconfig->with_api_endpoint($stored, 'api2.k137.example');
    is cluster_of($again)->{server}, 'https://api2.k137.example:6443', 'a changed endpoint';
    is scalar @{ cluster_of($again)->{extensions} }, 1, 'still one extension';
    is cluster_of($again)->{extensions}[0]{extension}{server}, 'https://10.13.7.1:6443', 'still the control plane';
    is cluster_of(OCP::Kubeconfig->with_api_endpoint($stored, undef))->{server}, 'https://10.13.7.1:6443',
        'dropped: the control plane again';
    is cluster_of(OCP::Kubeconfig->with_api_endpoint($KC, 'fd00::100'))->{server}, 'https://[fd00::100]:6443',
        'an IPv6 endpoint, bracketed';

    my $server = OCP::Kubernetes->new(kubeconfig => $stored)->api->server;
    is $server->endpoint, 'https://10.13.7.1:6443', 'OCP\'s client talks to the control plane, not the name';
    is $server->ssl_ca_pem, $PEM, 'and verifies it against the cluster CA';
};

{
    package FakeSecrets;
    sub new { bless { saved => [] }, $_[0] }
    sub save_kubeconfig { push @{ $_[0]{saved} }, $_[1]; 1 }
}

sub capture (&) {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    my @ret;
    {
        open my $o, '>', \$out or die; open my $e, '>', \$err or die;
        local *STDOUT = $o; local *STDERR = $e;
        @ret = $code->();
    }
    return ($out, $err, @ret);
}

subtest 'align: kubeconfig.yaml follows ocp.yaml, one line, once' => sub {
    my $with = config_for({ control_planes => [ @THREE ], api_endpoint => 'api.k137.example' });
    my $sec  = FakeSecrets->new;
    my ($out, $err, $ret) = capture { OCP::Cmd::Apply::APIEndpoint::align({}, $sec, $with, $KC) };
    is scalar @{ $sec->{saved} }, 1, 'set: saved once' or return;
    is cluster_of($sec->{saved}[0])->{server}, 'https://api.k137.example:6443', 'naming the endpoint';
    is $ret, $sec->{saved}[0], 'and returned';
    is $out, "  [ok] kubeconfig.yaml names the API endpoint api.k137.example\n", 'one STDOUT line';
    is $err, '', 'nothing on STDERR';

    my $sec2 = FakeSecrets->new;
    my ($out2) = capture { OCP::Cmd::Apply::APIEndpoint::align({}, $sec2, $with, $ret) };
    is_deeply $sec2->{saved}, [], 'the next apply: nothing saved';
    is $out2, '', 'nothing said';

    my $without = config_for({ control_planes => [ @THREE ] });
    my $sec3 = FakeSecrets->new;
    my ($out3) = capture { OCP::Cmd::Apply::APIEndpoint::align({}, $sec3, $without, $ret) };
    is cluster_of($sec3->{saved}[0])->{server}, 'https://10.13.7.1:6443', 'dropped: the control plane again';
    ok !exists cluster_of($sec3->{saved}[0])->{extensions}, 'without the extension';
    like $out3, qr/names the control plane again/, 'said';

    my $sec4 = FakeSecrets->new;
    capture { OCP::Cmd::Apply::APIEndpoint::align({}, $sec4, $without, 'not a kubeconfig') };
    is_deeply $sec4->{saved}, [], 'no key, no extension: the file is not even parsed';
};

# --- 4. [WARN] --------------------------------------------------------------------

{
    package FakeServer;
    sub new { bless {}, $_[0] }
    sub endpoint { 'https://10.13.7.1:6443' }
    package FakeAPI;
    sub new { bless {}, $_[0] }
    sub server { FakeServer->new }
}

subtest '[WARN] on STDERR when the name does not resolve or answer as it should' => sub {
    my $c = config_for({ control_planes => [ @THREE ], api_endpoint => 'api.k137.example' });
    my %asked;
    for my $case (
        [ 'does not resolve'  => { resolves => 0 },
          qr/\A  \[WARN\] api_endpoint api\.k137\.example does not resolve: kubectl with kubeconfig\.yaml cannot reach the cluster until it does \(OCP itself talks to https:\/\/10\.13\.7\.1:6443\)\.\n\z/ ],
        [ 'does not answer'   => { resolves => 1, probe => sub { die "no TLS connection to api.k137.example:6443: refused\n" } },
          qr/\A  \[WARN\] api_endpoint api\.k137\.example does not answer with TLS on port 6443: no TLS connection to api\.k137\.example:6443: refused \(OCP itself/ ],
        [ 'lacks the name'    => { resolves => 1, probe => sub { %asked = (host => $_[1], names => $_[3], @_[4 .. $#_]); ('api.k137.example') } },
          qr/\A  \[WARN\] api_endpoint api\.k137\.example answers with an API server certificate that does not carry the name/ ],
        [ 'carries it'        => { resolves => 1, probe => sub { () } }, qr/\A\z/ ],
    ) {
        my ($label, $how, $want) = @$case;
        no warnings 'redefine';
        local *OCP::APIEndpoint::resolves      = sub { $how->{resolves} };
        local *OCP::APIEndpoint::missing_names = $how->{probe} // sub { die "not asked\n" };
        my $cmd = {};
        my ($out, $err) = capture { OCP::Cmd::Apply::APIEndpoint::warn_unreachable($cmd, $c, FakeAPI->new) };
        like $err, $want, "$label: STDERR";
        is $out, '', "$label: nothing on STDOUT";
        is_deeply $cmd->{_apply_warnings} // [], ($label eq 'carries it' ? [] : [ 'api_endpoint' ]),
            "$label: counted as a warning or not";
    }
    is $asked{host}, 'api.k137.example', 'the probe goes to the name';
    is $asked{sni}, 'api.k137.example', 'asking for it in the handshake';
    is_deeply $asked{names}, [ 'api.k137.example' ], 'for the name';

    no warnings 'redefine';
    local *OCP::APIEndpoint::resolves = sub { die "not asked\n" };
    my ($o, $e) = capture { OCP::Cmd::Apply::APIEndpoint::warn_unreachable({}, config_for({ control_planes => [ @THREE ] }), FakeAPI->new) };
    is $o . $e, '', 'no api_endpoint: nothing probed, nothing said';
};

# --- 5. drift ---------------------------------------------------------------------

{
    package FakeIO;
    sub new              { bless {}, $_[0] }
    sub object_to_struct { $_[1] }
    package FakeK8s;
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub k8s { FakeIO->new }
    sub get {
        my ($s, $kind, $name, %o) = @_;
        die "unexpected get $kind\n" unless $kind eq 'OCPCluster';
        die $s->{die} if $s->{die};
        return $s->{cluster};
    }
    package FakeProber;
    sub new { my ($c, %a) = @_; bless { asked => [], %a }, $c }
    sub missing_names {
        my ($s, $host, $port, $names) = @_;
        push @{ $s->{asked} }, [ $host, $port, [ @$names ] ];
        die "no TLS connection to $host:$port: timed out\n" if $s->{down}{$host};
        my %has = map { $_ => 1 } @{ $s->{has}{$host} // [] };
        return grep { !$has{$_} } @$names;
    }
}

my $CLUSTER = { status => {
    controlPlanes => [ map { +{ name => "police$_", address => "10.13.7.$_" } } 1 .. 3 ],
    apiServer     => { tlsSans => [ '10.13.7.1', '10.13.7.2', '10.13.7.3' ] },
} };
my @ALL = ('10.13.7.1', '10.13.7.2', '10.13.7.3', 'api.k137.example');

sub cert_drift {
    my (%a) = @_;
    my $det = OCP::Drift->new(config => $a{config}, api => FakeK8s->new(cluster => $CLUSTER, %{ $a{api} // {} }),
                              ($a{prober} ? (cert_prober => $a{prober}) : ()));
    my ($out, $err, @entries) = capture { $det->api_server_cert_drift };
    return { out => $out, err => $err, entries => \@entries };
}

subtest 'drift: a certificate without a name it should carry' => sub {
    my $c = config_for({ control_planes => [ @THREE ], api_endpoint => 'api.k137.example' });
    my $prober = FakeProber->new(has => { '10.13.7.1' => [ @ALL[0 .. 2] ],     # police1: the addresses only
                                          '10.13.7.2' => [ @ALL ],
                                          '10.13.7.3' => [ @ALL ] });
    my $r = cert_drift(config => $c, prober => $prober);
    is_deeply [ map { $_->[0] } @{ $prober->{asked} } ], [ '10.13.7.1', '10.13.7.2', '10.13.7.3' ],
        'every recorded control plane asked, at its address';
    is $prober->{asked}[0][1], 6443, 'on 6443';
    is_deeply $prober->{asked}[0][2], \@ALL, 'for the recorded tls-sans and api_endpoint';
    is scalar @{ $r->{entries} }, 1, 'one entry: police1' or return;
    my $e = $r->{entries}[0];
    is $e->{kind}, 'spec', 'a spec entry';
    ok !$e->{remedy}, 'report only';
    ok !OCP::Drift->apply_closes($e), 'which apply does not close';
    is $e->{message}, 'police1: the API server certificate at 10.13.7.1 does not carry api.k137.example;'
        . ' a client reaching it by that name is refused', 'its message';
    is $e->{manual_step}, 'On police1: add api.k137.example under tls-san: in /etc/rancher/rke2/config.yaml, then'
        . ' systemctl stop rke2-server && rke2 certificate rotate && systemctl start rke2-server'
        . ' (one control plane at a time; the cluster CA and kubeconfig.yaml stay valid)', 'the step that regenerates it';
    is $r->{err}, '', 'nothing on STDERR';

    my $k3s = config_for({ kubernetes => { dist => 'k3s' }, control_planes => { provider => 'local' },
                           api_endpoint => 'api.k137.example' });
    my $r2 = cert_drift(config => $k3s, prober => FakeProber->new);
    like $r2->{entries}[0]{manual_step}, qr{/etc/rancher/k3s/config\.yaml, then systemctl stop k3s && k3s certificate rotate && systemctl start k3s},
        'k3s: its own file, service and command';
};

subtest 'drift: police1 of a fresh cluster lacks police2/3 (the fresh-Hetzner gap)' => sub {
    my $c = config_for({ control_planes => [ map { +{ provider => 'hetzner', location => 'fsn1', server_type => 'cx32' } } 1 .. 3 ] });
    my $prober = FakeProber->new(has => { '10.13.7.1' => [ '10.13.7.1' ], map { ("10.13.7.$_" => [ @ALL[0 .. 2] ]) } 2, 3 });
    my $r = cert_drift(config => $c, prober => $prober);
    is scalar @{ $r->{entries} }, 1, 'one entry' or return;
    like $r->{entries}[0]{message}, qr/\Apolice1: .* does not carry 10\.13\.7\.2, 10\.13\.7\.3;/, 'police1, without the others';
};

subtest 'drift: what is no drift' => sub {
    my $c = config_for({ control_planes => [ @THREE ], api_endpoint => 'api.k137.example' });
    my $r = cert_drift(config => $c, prober => FakeProber->new(down => { '10.13.7.2' => 1 },
                                                               has => { map { ("10.13.7.$_" => [ @ALL ]) } 1 .. 3 }));
    is_deeply $r->{entries}, [], 'all carry every name, one does not answer: no entry';
    is $r->{err}, "[WARN] API server certificate of police2 at 10.13.7.2 not checked: no TLS connection to 10.13.7.2:6443: timed out\n",
        'the one that does not answer: a [WARN] on STDERR';

    my $none = cert_drift(config => $c);
    is_deeply $none->{entries}, [], 'no prober: nothing checked';

    my $gone = cert_drift(config => $c, prober => FakeProber->new, api => { die => "404 not found\n" });
    is_deeply $gone->{entries}, [], 'no cluster object (404): nothing to compare';

    my $denied = cert_drift(config => $c, prober => FakeProber->new, api => { die => "403 forbidden\n" });
    is scalar @{ $denied->{entries} }, 1, 'a read that failed otherwise: one entry';
    is $denied->{entries}[0]{kind}, 'error', 'drift unknown';

    my $empty = cert_drift(config => $c, prober => FakeProber->new, api => { cluster => { status => {} } });
    is_deeply $empty->{entries}, [], 'no control plane recorded: nothing to compare';
};

subtest 'detect asks it' => sub {
    my $prober = FakeProber->new;
    no warnings 'redefine';
    local *OCP::Drift::spec_drift = sub { () };
    local *OCP::Drift::component_drift = sub { () };
    local *OCP::Drift::gpu_crd_drift = sub { () };
    local *OCP::Drift::ocp_crd_drift = sub { () };
    local *OCP::Drift::registry_dns_drift = sub { () };
    local *OCP::Drift::pod_cidr_drift = sub { () };
    local *OCP::Drift::gateway_mode_drift = sub { () };
    local *OCP::Drift::cert_manager_gateway_api_drift = sub { () };
    my $c = config_for({ control_planes => [ @THREE ], api_endpoint => 'api.k137.example' });
    my $d = OCP::Drift->new(config => $c, api => FakeK8s->new(cluster => $CLUSTER), cert_prober => $prober)->detect;
    is scalar @$d, 3, 'every control plane lacks the name: three entries';
    is(OCP::Role::Cmd::cert_prober(undef), 'OCP::APIEndpoint', 'what the commands hand in');
};

# --- 3b. through ocp apply and ocp kubeconfig --------------------------------------

my $STOP = 'k137 stop after the kubeconfig';

sub project {
    my (%a) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8("name: k137\nkubernetes:\n  dist: k3s\ncontrol_planes:\n  provider: ssh\n"
        . "  host: 10.13.7.1\n" . ($a{endpoint} ? "api_endpoint: $a{endpoint}\n" : ''));
    my $s = OCP::Secrets->new(project_dir => $dir, ocp => $ocp);
    $s->generate_age_key;
    $s->save_kubeconfig($a{kc} // $KC);
    return $dir;
}

sub stored_kc { OCP::Secrets->new(project_dir => $_[0], ocp => $ocp)->read_kubeconfig }

subtest 'ocp apply on an existing cluster: kubeconfig.yaml names the endpoint' => sub {
    my $dir = project(endpoint => 'api.k137.example');
    my $built;
    my $r = run_ocp($dir, sub {
        no warnings 'redefine';
        *OCP::Cmd::Apply::_k8s_api = sub { $built //= $_[1] if $_[1]; FakeAPI->new };
        *OCP::APIEndpoint::resolves = sub { 0 };
        *OCP::Cmd::Apply::_ensure_cluster_object = sub { die "$STOP\n" };
        *OCP::Cmd::Apply::_cluster_object = sub { die "$STOP\n" };
    }, 'apply');
    like $r->{out}, qr/^\[ok\] Cluster already exists/m, 'premise: the reconcile path';
    like $r->{err}, qr/\Q$STOP\E/, 'premise: stopped after the kubeconfig' or diag $r->{err};
    like $r->{out}, qr/^  \[ok\] kubeconfig\.yaml names the API endpoint api\.k137\.example$/m, 'said on STDOUT';
    like $r->{err}, qr/^  \[WARN\] api_endpoint api\.k137\.example does not resolve: .*OCP itself talks to https:\/\/10\.13\.7\.1:6443/m,
        'the name that does not resolve: [WARN] on STDERR';
    my $kc = stored_kc($dir);
    is cluster_of($kc)->{server}, 'https://api.k137.example:6443', 'kubeconfig.yaml names it';
    is cluster_of(OCP::Kubeconfig->for_ocp($kc))->{server}, 'https://10.13.7.1:6443', 'and keeps the control plane';

    my $r2 = run_ocp($dir, sub {
        no warnings 'redefine';
        *OCP::Cmd::Apply::_k8s_api = sub { FakeAPI->new };
        *OCP::APIEndpoint::resolves = sub { 1 };
        *OCP::APIEndpoint::missing_names = sub { () };
        *OCP::Cmd::Apply::_ensure_cluster_object = sub { die "$STOP\n" };
        *OCP::Cmd::Apply::_cluster_object = sub { die "$STOP\n" };
    }, 'apply');
    unlike $r2->{out}, qr/kubeconfig\.yaml names/, 'the second apply: nothing to write';
    unlike $r2->{err}, qr/\[WARN\] api_endpoint/, 'and a name that answers right: no [WARN]';

    my $out = run_ocp($dir, undef, 'kubeconfig');
    is $out->{exit}, 0, 'ocp kubeconfig exits 0' or diag $out->{err};
    my $handed = cluster_of($out->{out});
    is $handed->{server}, 'https://api.k137.example:6443', 'ocp kubeconfig: the endpoint';
    ok !exists $handed->{extensions}, 'without OCP\'s extension';
};

done_testing;
