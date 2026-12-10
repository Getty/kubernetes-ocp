#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use MIME::Base64 qw( decode_base64 );
use Path::Tiny qw( path );

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::KubeconfigCA;
use OCP::Cmd::Kubeconfig;
use OCP::Config;
use OCP::Kubeconfig;
use OCP::Kubernetes;
use OCP::Rex;
use OCP::Secrets;
use OCPTest::Cli qw( run_ocp );

#
# k500: the kubeconfig OCP keeps and hands out verifies the API server. Until
# k500 OCP::Rex::fetch_kubeconfig_ssh and the Rexfile's _kubeconfig_policy
# dropped certificate-authority-data for insecure-skip-tls-verify: true, so a
# client sent its admin certificate to whoever answered at the address.
#
# The claims:
#   1. no code under lib/, bin/ or share/ writes insecure-skip-tls-verify or
#      strips certificate-authority-data;
#   2. fetch_kubeconfig_ssh keeps the node's CA, points server at
#      advertised_host, and Kubernetes::REST builds a verifying client from
#      it, the CA being the node's;
#   3. the address the server line carries is in the certificate: the local
#      provider's routable IP (transport 127.0.0.1) is the tls-san install_server
#      hands the server, and bootstrap's cp_tls_sans holds it -- so no
#      tls-server-name is needed, and none is written;
#   4. ocp apply on an existing cluster whose kubeconfig.yaml skips
#      verification puts the cluster CA in (ConfigMap kube-root-ca.crt), saves
#      it encrypted, and says so in one STDOUT line; a dry run does not; a
#      kubeconfig that verifies already is left alone, silently; when the CA
#      cannot be put in, a [WARN] on STDERR and the old file stays;
#   5. ocp kubeconfig on an unmigrated project hands it out as before, with a
#      [WARN] on STDERR naming ocp apply; a migrated one gets no warning.
#
# Network-free and cluster-free: fake SSH, fake API, dev-mode projects in temp
# dirs.
#

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{KUBECONFIG};
delete local $ENV{HETZNER_API_TOKEN};

my $ocp = OCP->new;

my $PEM = "-----BEGIN CERTIFICATE-----\nTUlJQmszQ0NBVGFnQXdJQkFnSUJBREFLQmdncWhrak9QUVFEQWpBak1TRXdId1lEVlFRRERCaHkK\n-----END CERTIFICATE-----\n";
my $CA_B64 = MIME::Base64::encode_base64($PEM, '');

# What RKE2/K3s write to the node: server on loopback, the CA in.
my $NODE_KC = <<"YAML";
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: $CA_B64
    server: https://127.0.0.1:6443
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

# What an OCP before k500 saved.
my $OLD_KC = <<'YAML';
apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://10.5.10.5:6443
    insecure-skip-tls-verify: true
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

# --- 1. the source scan -------------------------------------------------------

subtest 'no code path writes insecure-skip-tls-verify or drops the CA' => sub {
    my @files = grep { $_->is_file }
        map { my $it = path($_)->iterator({ recurse => 1 }); my @f; while (my $p = $it->()) { push @f, $p } @f }
        qw( lib bin share );
    ok scalar(@files) > 50, 'lib/, bin/ and share/ scanned (' . scalar(@files) . ' files)';
    my $WRITES = qr{
        insecure-skip-tls-verify ['"]? \s* (?: : \s* (?:true|yes|1|"true") | => )   # as YAML or a Perl pair
      | s/ [^/\n]* certificate-authority-data                                    # a substitution taking it out
    }x;
    my @hits;
    for my $f (@files) {
        next if -B $f;
        my $n = 0;
        for my $line ($f->lines_raw({ chomp => 1 })) {
            $n++;
            push @hits, "$f:$n: $line" if $line =~ $WRITES;
        }
    }
    is_deeply \@hits, [], 'none' or diag join "\n", @hits;

    # The pattern bites on what OCP wrote before k500 (mutation control).
    ok "    \$kubeconfig =~ s/(server: https:\\/\\/[^\\n]+)/\$1\\n    insecure-skip-tls-verify: true/g;" =~ $WRITES,
        'control: the pre-k500 line would be caught';
    ok "    \$content =~ s/^\\s*certificate-authority-data:.*\\n//mg;" =~ $WRITES,
        'control: the pre-k500 CA strip would be caught';
};

# --- 2. fetch_kubeconfig_ssh keeps the CA -------------------------------------

{
    package FakeSSH;
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub run { my ($s, $cmd) = @_; push @{ $s->{cmds} }, $cmd; return { exit => 0, stdout => $s->{out}, stderr => '' } }
}

# The local provider's OCP::Rex: transport 127.0.0.1, advertised its routable IP.
sub local_rex {
    return OCP::Rex->new(host => '127.0.0.1', advertised_host => '10.5.10.5', key_file => '/nonexistent');
}

subtest 'fetch_kubeconfig_ssh: the CA stays, server at advertised_host, a verifying client' => sub {
    my $ssh = FakeSSH->new(out => $NODE_KC);
    no warnings 'redefine';
    local *OCP::Rex::_ssh = sub { $ssh };

    my $kc = local_rex()->fetch_kubeconfig_ssh('k3s');
    is_deeply $ssh->{cmds}, [ 'cat /etc/rancher/k3s/k3s.yaml' ], 'read off the node';

    my $cl = OCP::Kubeconfig->parse($kc)->{clusters}[0]{cluster};
    is $cl->{server}, 'https://10.5.10.5:6443', 'server: the advertised address, not the transport';
    is $cl->{'certificate-authority-data'}, $CA_B64, 'the node\'s CA, kept';
    ok !exists $cl->{'insecure-skip-tls-verify'}, 'no insecure-skip-tls-verify';
    ok !exists $cl->{'tls-server-name'}, 'no tls-server-name: the address is in the certificate (claim 3)';
    ok !OCP::Kubeconfig->skips_tls_verify($kc), 'skips_tls_verify: false';

    my $server = OCP::Kubernetes->new(kubeconfig => $kc)->api->server;
    ok $server->ssl_verify_server, 'Kubernetes::REST verifies the server';
    is $server->ssl_ca_pem, $PEM, 'against the cluster CA';
};

# --- 3. the server line's address is in the certificate -----------------------

subtest 'local provider: the advertised IP is the tls-san and the kubeconfig server' => sub {
    my $ssh = FakeSSH->new(out => $NODE_KC);
    my %tasks;
    no warnings 'redefine';
    local *OCP::Rex::_ssh = sub { $ssh };
    local *OCP::Rex::_existing_server_token = sub { 'tok' };
    local *OCP::Rex::run_task = sub { my ($s, $task, %p) = @_; $tasks{$task} = \%p; return {} };

    my $r = local_rex()->install_server(distribution => 'k3s');
    is $tasks{install_k3s_server}{tls_san}, '10.5.10.5', 'tls-san: the advertised IP';
    is(OCP::Kubeconfig->parse($r->{kubeconfig})->{clusters}[0]{cluster}{server},
        'https://10.5.10.5:6443', 'the kubeconfig server: the same address');

    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8("name: k500\ncontrol_planes:\n  provider: local\n");
    my $config = OCP::Config->new(file => $dir->child('ocp.yaml'));
    ok +(grep { $_ eq '10.5.10.5' } OCP::Cmd::Apply::Bootstrap::cp_tls_sans($config, '10.5.10.5')),
        'bootstrap\'s tls-san list holds the advertised address';
};

# --- 4. the migration ---------------------------------------------------------

{
    package FakeIO;
    sub new              { bless {}, $_[0] }
    sub object_to_struct { $_[1] }
}
{
    package FakeApi;
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub k8s { FakeIO->new }
    sub get {
        my ($s, $kind, $name, %o) = @_;
        push @{ $s->{gets} }, "$kind/" . ($o{namespace} // '') . "/$name";
        die "403 forbidden\n" if $s->{deny};
        return { data => { 'ca.crt' => $s->{ca} // $PEM } } if $kind eq 'ConfigMap';
        die "unexpected get $kind\n";
    }
}
{
    package FakeSecrets;
    sub new { bless { saved => [] }, $_[0] }
    sub save_kubeconfig { push @{ $_[0]{saved} }, $_[1]; 1 }
}
{
    package FakeCmd;
    sub new { my ($c, %a) = @_; bless { built => [], %a }, $c }
    sub _k8s_api { my ($s, $kc) = @_; push @{ $s->{built} }, $kc if $kc; $s->{api} }
}

sub migrate {
    my (%a) = @_;
    my $cmd = FakeCmd->new(api => FakeApi->new(%{ $a{api} // {} }));
    my $sec = FakeSecrets->new;
    my ($out, $err, $ret) = ('', '');
    {
        open my $o, '>', \$out or die; open my $e, '>', \$err or die;
        local *STDOUT = $o; local *STDERR = $e;
        no warnings 'redefine';
        local *OCP::Cmd::Apply::KubeconfigCA::verifies = $a{verifies} // sub { 1 };
        $ret = OCP::Cmd::Apply::KubeconfigCA::migrate($cmd, $sec, $a{kc});
    }
    return { out => $out, err => $err, ret => $ret, cmd => $cmd, secrets => $sec };
}

subtest 'migrate: an unverified kubeconfig gets the cluster CA, one line' => sub {
    my $verified_with;
    my $r = migrate(kc => $OLD_KC, verifies => sub { $verified_with = $_[0]; 1 });
    is_deeply $r->{cmd}{api}{gets}, [ 'ConfigMap/kube-system/kube-root-ca.crt' ], 'the CA from kube-root-ca.crt';
    is scalar @{ $r->{secrets}{saved} }, 1, 'saved once' or return;
    my $saved = $r->{secrets}{saved}[0];
    is $verified_with, $saved, 'what is saved is what was held against the API';
    my $cl = OCP::Kubeconfig->parse($saved)->{clusters}[0]{cluster};
    is decode_base64($cl->{'certificate-authority-data'}), $PEM, 'certificate-authority-data: the cluster CA';
    ok !exists $cl->{'insecure-skip-tls-verify'}, 'insecure-skip-tls-verify gone';
    is $cl->{server}, 'https://10.5.10.5:6443', 'server unchanged';
    is(OCP::Kubeconfig->parse($saved)->{users}[0]{user}{'client-key-data'}, 'QkJCQg==', 'credentials unchanged');
    is_deeply $r->{cmd}{built}, [ $saved ], 'the API rebuilt from it';
    is $r->{ret}, $saved, 'returned';
    is $r->{out}, "  [ok] kubeconfig.yaml now verifies the API server: cluster CA put in, insecure-skip-tls-verify dropped\n",
        'one STDOUT line';
    is $r->{err}, '', 'nothing on STDERR';
};

subtest 'migrate: a kubeconfig that verifies already is left alone, silently' => sub {
    my $kc = OCP::Kubeconfig->with_cluster_ca($OLD_KC, $PEM);
    my $r = migrate(kc => $kc, verifies => sub { die "not called\n" });
    is $r->{ret}, $kc, 'returned as it was';
    ok !$r->{cmd}{api}{gets}, 'no API read';
    is_deeply $r->{secrets}{saved}, [], 'nothing saved';
    is $r->{out} . $r->{err}, '', 'nothing said';
};

for my $case (
    [ 'the CA cannot be read'                   => { api => { deny => 1 } },                 qr/403 forbidden/ ],
    [ 'the ConfigMap holds no certificate'      => { api => { ca => 'garbage' } },           qr/CA certificate required/ ],
    [ 'the API server does not verify against it' => { verifies => sub { die "SSL connect attempt failed certificate verify failed\n" } },
                                                                                             qr/certificate verify failed/ ],
) {
    my ($label, $args, $cause) = @$case;
    subtest "migrate: $label -- [WARN], the old file stays" => sub {
        my $r = migrate(kc => $OLD_KC, %$args);
        is $r->{ret}, $OLD_KC, 'the old kubeconfig goes on';
        is_deeply $r->{secrets}{saved}, [], 'nothing saved';
        is_deeply $r->{cmd}{built}, [], 'the API not rebuilt';
        is $r->{out}, '', 'nothing on STDOUT';
        like $r->{err}, qr/\A  \[WARN\] kubeconfig\.yaml does not verify the API server \(insecure-skip-tls-verify\) and was left as it is: /,
            '[WARN] on STDERR';
        like $r->{err}, $cause, 'with the cause';
        is_deeply $r->{cmd}{_apply_warnings}, [ 'kubeconfig verification' ], 'counted as an apply warning';
    };
}

# --- 4b. through ocp apply ------------------------------------------------------

my $OCP_YAML = "name: k500\nkubernetes:\n  dist: k3s\ncontrol_planes:\n  provider: ssh\n  host: cp.k500.test\n";
my $STOP = 'k500 stop after the migration';

sub project {
    my ($kc) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8($OCP_YAML);
    my $s = OCP::Secrets->new(project_dir => $dir, ocp => $ocp);
    $s->generate_age_key;
    $s->save_kubeconfig($kc);
    return $dir;
}

sub saved_kc {
    my ($dir) = @_;
    return OCP::Secrets->new(project_dir => $dir, ocp => $ocp)->read_kubeconfig;
}

# In the child: a fake API instead of the cluster, the verifying request
# answered, and the run stopped at the first step after the migration.
sub fake_cluster {
    no warnings 'redefine';
    my $api = FakeApi->new;
    *OCP::Cmd::Apply::_k8s_api = sub { $api };
    *OCP::Cmd::Apply::KubeconfigCA::verifies = sub { 1 };
    *OCP::Cmd::Apply::_ensure_cluster_object = sub { die "$STOP\n" };
    *OCP::Cmd::Apply::_cluster_object = sub { die "$STOP\n" };
}

subtest 'ocp apply on an unmigrated project: kubeconfig.yaml gets the CA, one line' => sub {
    my $dir = project($OLD_KC);
    my $r = run_ocp($dir, \&fake_cluster, 'apply');
    like $r->{out}, qr/^\[ok\] Cluster already exists/m, 'premise: the reconcile path';
    like $r->{err}, qr/\Q$STOP\E/, 'premise: stopped right after the migration' or diag $r->{err};
    my @lines = grep { /kubeconfig\.yaml now verifies/ } split /\n/, $r->{out};
    is scalar @lines, 1, 'one STDOUT line';
    unlike $r->{err}, qr/\[WARN\]/, 'no [WARN]';
    my $kc = saved_kc($dir);
    ok !OCP::Kubeconfig->skips_tls_verify($kc), 'kubeconfig.yaml verifies now';
    is decode_base64(OCP::Kubeconfig->parse($kc)->{clusters}[0]{cluster}{'certificate-authority-data'}), $PEM,
        'with the cluster CA';
};

subtest 'ocp apply --dry-run on an unmigrated project: nothing written' => sub {
    my $dir = project($OLD_KC);
    my $r = run_ocp($dir, \&fake_cluster, 'apply', '--dry-run');
    unlike $r->{out}, qr/now verifies/, 'no migration line';
    ok(OCP::Kubeconfig->skips_tls_verify(saved_kc($dir)), 'kubeconfig.yaml as it was');
};

# --- 5. ocp kubeconfig --------------------------------------------------------

subtest 'ocp kubeconfig on an unmigrated project: handed out, [WARN] on STDERR' => sub {
    my $dir = project($OLD_KC);
    my $r = run_ocp($dir, undef, 'kubeconfig');
    is $r->{exit}, 0, 'exit 0';
    ok(OCP::Kubeconfig->skips_tls_verify($r->{out}), 'the kubeconfig on STDOUT, as it is');
    unlike $r->{out}, qr/WARN/, 'nothing else on STDOUT';
    like $r->{err}, qr/\A\[WARN\] kubeconfig\.yaml does not verify the API server/, '[WARN] on STDERR';
    like $r->{err}, qr/Run 'ocp apply' once/, 'naming the fix';
};

subtest 'ocp kubeconfig on a migrated project: no warning' => sub {
    my $dir = project(OCP::Kubeconfig->with_cluster_ca($OLD_KC, $PEM));
    my $r = run_ocp($dir, undef, 'kubeconfig');
    is $r->{exit}, 0, 'exit 0';
    is $r->{err}, '', 'nothing on STDERR';
    ok !OCP::Kubeconfig->skips_tls_verify($r->{out}), 'the verifying kubeconfig on STDOUT';
};

done_testing;
