#!/usr/bin/env perl
# k482 wave C: robocop started from a bundle (ROBOCOP_BUNDLE, robocop.run:
# external). This file pins how the bundle is read and what it turns into:
#
#   1. the frozen format (on k482): kind ocp-robocop-bundle, version 1, every
#      key required and named when missing, providers may be empty, unknown
#      extra keys ignored
#   2. a bundle readable by group or others is read, with a WARNING on STDERR
#   3. the in-cluster variables for the same values are refused next to it
#   4. identity: robocop-external@<hostname>, the prefix OCP::Node reads
#   5. the bundle's kubeconfig is the client's and the worker join's; its
#      provider tokens reach OCP::Provider->from_cr by CR name
#   6. bin/robocop: a refused bundle exits 1 with the reason on STDERR
#
# Startup against the cluster object (release, distribution, pod CIDR) and
# the liveness Lease are t/482-robocop-bundle-start.t. That OCP::Node judges a
# robocop-external@ holder by the liveness Lease is t/482-lease-holder-external.t.

use strict;
use warnings;
use Test::More;

use File::Temp ();
use JSON::MaybeXS ();
use Path::Tiny ();
use Sys::Hostname ();

use lib 'lib';

use OCP::Node;
use OCP::Provider;
use OCP::Robocop::Controller;

my $JSON = JSON::MaybeXS->new(utf8 => 1, canonical => 1);
my $KUBECONFIG = "apiVersion: v1\nkind: Config\nclusters: []\n";

sub bundle {
    my (%over) = @_;
    my %b = (
        kind       => 'ocp-robocop-bundle',
        version    => 1,
        cluster    => 'test',
        ocpRelease => '0.001',
        image      => 'raudssus/ocp:0.001',
        namespace  => 'ocp-system',
        kubeconfig => $KUBECONFIG,
        serverUrl  => 'https://police1:9345',
        rke2Token  => 'JOIN-TOKEN',
        roboSshKey => "ROBO-PRIVATE-KEY\n",
        providers  => { 'hetzner-default' => { token => 'HETZNER-TOKEN' } },
    );
    for my $k (keys %over) {
        if (defined $over{$k}) { $b{$k} = $over{$k} } else { delete $b{$k} }
    }
    return \%b;
}

my @KEEP;
sub bundle_file {
    my ($content, $mode) = @_;
    my $dir = Path::Tiny->tempdir;
    push @KEEP, $dir;
    my $file = $dir->child('robocop.json');
    $file->spew_raw(ref $content ? $JSON->encode($content) : $content);
    chmod $mode // 0600, "$file" or die "chmod: $!";
    return "$file";
}

# from_env with exactly %env set among the variables robocop reads; STDERR
# captured. Returns (controller, error, stderr).
sub from_env_with {
    my (%env) = @_;
    local %ENV = %ENV;
    delete @ENV{qw(
        ROBOCOP_BUNDLE ROBO_SSH_KEY ROBO_SSH_PUBLIC_KEY RKE2_SERVER_URL RKE2_TOKEN
        OCP_DISTRIBUTION OCP_POD_CIDR ROBOCOP_SECURITY_LEVEL NAMESPACE POD_NAME
        ROBOCOP_RESYNC_INTERVAL ROBOCOP_MAX_RECONCILES
    )};
    $ENV{$_} = $env{$_} for keys %env;
    my $stderr = '';
    open my $fh, '>', \$stderr or die $!;
    my ($ctrl, $err);
    {
        local *STDERR = $fh;
        $ctrl = eval { OCP::Robocop::Controller->from_env };
        $err  = $@;
        $ctrl->reconciler_id if $ctrl;   # lazy: built while %ENV is the test's
    }
    return ($ctrl, $err, $stderr);
}

# ---------------------------------------------------------------------------
# 1. the format
# ---------------------------------------------------------------------------

subtest 'a complete bundle builds an external controller from its values' => sub {
    my ($ctrl, $err, $stderr) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle()));
    ok $ctrl, 'built' or return diag $err;
    ok $ctrl->external,                         'external';
    is $ctrl->kubeconfig,  $KUBECONFIG,         'kubeconfig from the bundle';
    is $ctrl->ssh_key,     "ROBO-PRIVATE-KEY\n", 'robo key from roboSshKey';
    is $ctrl->server_url,  'https://police1:9345', 'server URL from serverUrl';
    is $ctrl->join_token,  'JOIN-TOKEN',        'join token from rke2Token';
    is $ctrl->namespace,   'ocp-system',        'namespace from the bundle';
    is $ctrl->security_level, 'secret',         'the key is held from the start, no inject';
    is_deeply $ctrl->provider_tokens, { 'hetzner-default' => 'HETZNER-TOKEN' },
        'provider tokens by CR name';
    ok !defined $ctrl->distribution && !defined $ctrl->pod_cidr,
        'distribution and pod CIDR not yet: they come from the cluster object at run()';
    is $stderr, '', 'a 0600 bundle: nothing on STDERR';
};

subtest 'the tuning knobs still come from the environment' => sub {
    my ($ctrl, $err) = from_env_with(
        ROBOCOP_BUNDLE          => bundle_file(bundle()),
        ROBOCOP_RESYNC_INTERVAL => 30,
        ROBOCOP_MAX_RECONCILES  => 4,
    );
    ok $ctrl, 'built' or return diag $err;
    is $ctrl->resync_interval, 30, 'ROBOCOP_RESYNC_INTERVAL';
    is $ctrl->max_reconciles,  4,  'ROBOCOP_MAX_RECONCILES';
};

subtest 'unknown extra keys are ignored, an empty providers object is fine' => sub {
    my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(
        bundle(comment => 'cut on a laptop', futureField => { x => 1 }, providers => {})));
    ok $ctrl, 'built' or return diag $err;
    is_deeply $ctrl->provider_tokens, {}, 'no provider tokens';
};

subtest 'kind and version it does not know are refused' => sub {
    for my $case (
        [ { kind => 'RobocopBundle' }, qr/kind 'RobocopBundle', not 'ocp-robocop-bundle'/ ],
        [ { kind => undef },           qr/has no 'kind'/ ],
        [ { version => 2 },            qr/version '2', this robocop reads version 1/ ],
        [ { version => '1.0' },        qr/version '1\.0'/ ],
        [ { version => undef },        qr/has no 'version'/ ],
    ) {
        my ($over, $want) = @$case;
        my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle(%$over)));
        ok !$ctrl, 'refused: ' . $JSON->encode($over);
        like $err, $want, '  and says why';
    }
    my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle(version => '1')));
    ok $ctrl, 'version "1" as a string is version 1' or diag $err;
};

subtest 'every required key is named when it is missing or no string' => sub {
    for my $key (qw( cluster ocpRelease image namespace kubeconfig serverUrl rke2Token roboSshKey )) {
        for my $bad (undef, '', [ 'x' ]) {
            my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle($key => $bad)));
            ok !$ctrl, "refused without a usable $key";
            like $err, qr/has no '\Q$key\E'/, "  naming $key";
        }
    }
};

subtest 'providers: missing, no object, an entry without a token' => sub {
    my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle(providers => undef)));
    like $err, qr/has no 'providers'/, 'missing providers named';
    ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle(providers => [ 'x' ])));
    like $err, qr/has no 'providers'/, 'providers as a list named';
    ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(
        bundle(providers => { 'hetzner-default' => { token => '' } })));
    like $err, qr/has no 'providers\.hetzner-default\.token'/, 'an empty token named by its path';
    ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(
        bundle(providers => { 'hetzner-default' => 'TOKEN' })));
    like $err, qr/'providers\.hetzner-default\.token'/, 'a bare string is no entry';
};

subtest 'no file, no JSON object' => sub {
    my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => '/nonexistent/robocop.json');
    like $err, qr{bundle /nonexistent/robocop\.json: no such file}, 'a missing file named';
    ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file('{ not json'));
    like $err, qr/is no JSON object/, 'not JSON';
    ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file('[1,2]'));
    like $err, qr/is no JSON object/, 'JSON, but no object';
};

subtest 'a refusal never quotes a secret out of the bundle' => sub {
    my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle(version => 7)));
    unlike $err, qr/JOIN-TOKEN|HETZNER-TOKEN|ROBO-PRIVATE-KEY/, 'no token, no key in the message';
};

# ---------------------------------------------------------------------------
# 2. file mode
# ---------------------------------------------------------------------------

subtest 'a bundle readable by group or others warns on STDERR and is read' => sub {
    for my $mode (0640, 0604, 0644) {
        my ($ctrl, $err, $stderr) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle(), $mode));
        ok $ctrl, sprintf('mode %04o: built', $mode) or diag $err;
        like $stderr, qr/WARNING: bundle \S+ is readable by group or others \(mode \Q${\ sprintf '%04o', $mode}\E\).*chmod 600/,
            sprintf('mode %04o: the warning names the mode and the fix', $mode);
    }
    for my $mode (0600, 0400, 0620) {
        my (undef, undef, $stderr) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle(), $mode));
        is $stderr, '', sprintf('mode %04o: no warning (nobody else can read it)', $mode);
    }
};

# ---------------------------------------------------------------------------
# 3. one source
# ---------------------------------------------------------------------------

subtest 'the in-cluster variables are refused next to a bundle' => sub {
    for my $var (qw( ROBO_SSH_KEY ROBO_SSH_PUBLIC_KEY RKE2_SERVER_URL RKE2_TOKEN
                     OCP_DISTRIBUTION OCP_POD_CIDR ROBOCOP_SECURITY_LEVEL NAMESPACE )) {
        my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle()), $var => 'x');
        ok !$ctrl, "refused with $var";
        like $err, qr/ROBOCOP_BUNDLE is set, and so is \Q$var\E -- .*unset it/, "  naming $var";
    }
    my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle()),
        RKE2_TOKEN => 'a', ROBO_SSH_KEY => 'b');
    like $err, qr/so is ROBO_SSH_KEY, RKE2_TOKEN -- .*unset them/, 'several named at once';
};

subtest 'without ROBOCOP_BUNDLE the in-cluster mode is unchanged' => sub {
    my ($ctrl, $err) = from_env_with(
        ROBO_SSH_KEY => "K\n", RKE2_SERVER_URL => 'https://p:9345', RKE2_TOKEN => 'T',
        OCP_DISTRIBUTION => 'rke2', OCP_POD_CIDR => '10.42.0.0/16', POD_NAME => 'robocop-abc');
    ok $ctrl, 'built' or return diag $err;
    ok !$ctrl->external, 'not external';
    is $ctrl->reconciler_id, 'robocop@robocop-abc', 'robocop@<pod> as before';
};

# ---------------------------------------------------------------------------
# 4. identity
# ---------------------------------------------------------------------------

subtest 'an external robocop is robocop-external@<hostname>, POD_NAME or not' => sub {
    my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle()), POD_NAME => 'robocop-abc');
    ok $ctrl, 'built' or return diag $err;
    is $ctrl->reconciler_id, $OCP::Node::EXTERNAL_HOLDER_PREFIX . '@' . Sys::Hostname::hostname(),
        'the OCP::Node prefix and the hostname';
    like $ctrl->reconciler_id, qr/^\Q$OCP::Node::EXTERNAL_HOLDER_PREFIX\E\@./,
        'the shape OCP::Node judges by the liveness Lease';
    unlike $ctrl->reconciler_id, qr/^robocop\@/, 'never the pod shape a Pod 404 would take over';
};

# ---------------------------------------------------------------------------
# 5. what the values are used for
# ---------------------------------------------------------------------------

sub external_ctrl {
    my ($ctrl, $err) = from_env_with(ROBOCOP_BUNDLE => bundle_file(bundle(@_)));
    die $err unless $ctrl;
    return $ctrl;
}

subtest 'the bundle kubeconfig is the API client source and the join kubeconfig' => sub {
    my $ctrl = external_ctrl();
    is_deeply { $ctrl->_kube_source }, { kubeconfig => $KUBECONFIG },
        'both clients authenticate with the bundle kubeconfig';
    is $ctrl->_join_kubeconfig, $KUBECONFIG,
        'a worker join gets the bundle kubeconfig for the skew check, not the in-cluster one';

    my $in = OCP::Robocop::Controller->new(ssh_key => 'K', server_url => 'U', join_token => 'T',
        distribution => 'rke2', pod_cidr => '10.42.0.0/16');
    no warnings 'redefine';
    local *OCP::Kubernetes::in_cluster_kubeconfig = sub { 'IN-CLUSTER' };
    is $in->_join_kubeconfig, 'IN-CLUSTER', 'in the cluster: the service account, as before';
};

subtest 'an external controller refuses inject and needs a kubeconfig' => sub {
    my $err = do { local $@; eval { OCP::Robocop::Controller->new(external => 1,
        security_level => 'inject', expected_public_key => 'P', kubeconfig => $KUBECONFIG,
        server_url => 'U', join_token => 'T') }; $@ };
    like $err, qr/security_level 'inject' runs only in the cluster/, 'inject refused';
    $err = do { local $@; eval { OCP::Robocop::Controller->new(external => 1, ssh_key => 'K',
        server_url => 'U', join_token => 'T') }; $@ };
    like $err, qr/external robocop needs a kubeconfig/, 'no kubeconfig refused';
};

package FakeKube {
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub get { my ($self, $kind, %a) = @_; return $self->{providers}{ $a{name} } }
    sub k8s { $_[0] }
    sub object_to_struct { $_[1] }
}

package main;

subtest 'provider tokens reach from_cr by the CR name, and only for that CR' => sub {
    my $ctrl = external_ctrl(providers => {
        'hetzner-default' => { token => 'HETZNER-TOKEN' },
    });
    my %provider_cr = map {
        ($_ => { metadata => { name => $_, namespace => 'ocp-system' },
                 spec => { type => 'hetzner', hetzner => { tokenSecretRef => { name => 's' } } } })
    } qw( hetzner-default hetzner-by-hand );
    $ctrl->{kube} = FakeKube->new(providers => \%provider_cr);

    my @seen;
    no warnings 'redefine';
    local *OCP::Provider::from_cr = sub {
        my ($class, $cr, %opt) = @_;
        push @seen, [ $cr->{metadata}{name}, $opt{token} ];
        return bless {}, 'FakeProvider';
    };

    for my $name (qw( hetzner-default hetzner-by-hand )) {
        my $loaded = $ctrl->_load_provider({ metadata => { name => 'w1', namespace => 'ocp-system' },
            spec => { role => 'worker', providerRef => $name } });
        ok $loaded && $loaded->{provider}, "$name: loaded";
    }
    is_deeply \@seen, [ [ 'hetzner-default', 'HETZNER-TOKEN' ], [ 'hetzner-by-hand', undef ] ],
        'the bundle token for hetzner-default; none for a CR the bundle does not name';

    my $in = OCP::Robocop::Controller->new(ssh_key => 'K', server_url => 'U', join_token => 'T',
        distribution => 'rke2', pod_cidr => '10.42.0.0/16');
    $in->{kube} = FakeKube->new(providers => \%provider_cr);
    @seen = ();
    $in->_load_provider({ metadata => { name => 'w1', namespace => 'ocp-system' },
        spec => { role => 'worker', providerRef => 'hetzner-default' } });
    is_deeply \@seen, [ [ 'hetzner-default', undef ] ], 'in the cluster: no token handed in, as before';
};

# ---------------------------------------------------------------------------
# 6. bin/robocop
# ---------------------------------------------------------------------------

sub run_robocop {
    my (%env) = @_;
    my $out = File::Temp->new;
    my $err = File::Temp->new;
    my $pid = fork // die "fork: $!";
    if ($pid == 0) {
        delete @ENV{qw( ROBO_SSH_KEY ROBO_SSH_PUBLIC_KEY RKE2_SERVER_URL RKE2_TOKEN
            OCP_DISTRIBUTION OCP_POD_CIDR ROBOCOP_SECURITY_LEVEL NAMESPACE ROBOCOP_BUNDLE )};
        $ENV{$_} = $env{$_} for keys %env;
        open STDOUT, '>', $out->filename or die $!;
        open STDERR, '>', $err->filename or die $!;
        exec $^X, '-Ilib', 'bin/robocop', 'controller';
        exit 127;
    }
    local $SIG{ALRM} = sub { kill 'KILL', $pid };
    alarm 60;
    waitpid $pid, 0;
    alarm 0;
    return ($? >> 8, Path::Tiny::path($out->filename)->slurp, Path::Tiny::path($err->filename)->slurp);
}

subtest 'bin/robocop: a refused bundle exits 1 with the reason on STDERR' => sub {
    my ($exit, $stdout, $stderr) = run_robocop(
        ROBOCOP_BUNDLE => bundle_file(bundle()), RKE2_TOKEN => 'old');
    is $exit, 1, 'env conflict: exit 1';
    like $stderr, qr/^robocop: fatal: .*so is RKE2_TOKEN/m, '  the reason on STDERR';
    unlike $stdout, qr/starting/, '  nothing started';

    ($exit, $stdout, $stderr) = run_robocop(
        ROBOCOP_BUNDLE => bundle_file(bundle(roboSshKey => undef), 0644));
    is $exit, 1, 'missing key in a world-readable bundle: exit 1';
    like $stderr, qr/WARNING: bundle .* readable by group or others/, '  the mode warning on STDERR';
    like $stderr, qr/^robocop: fatal: .*has no 'roboSshKey'/m, '  and the missing key named';
};

done_testing;
