#!/usr/bin/env perl
# Tests for OCP::Cmd::DeployImage -- the ocp deploy-image subcommand.
#
# Network-free: Kubernetes::REST is driven with an inline transport
# (passed via `io => $t`); no socket ever opens. Secrets are bypassed by
# stubbing _build_api.

use strict;
use warnings;
use Test::More;

use JSON::MaybeXS ();
use Path::Tiny   ();

use lib 'lib';
use lib 't/lib';

use Kubernetes::REST ();
use OCP::K8s ();
use OCP::Cmd::DeployImage ();
use OCP::Config ();
# deploy-image takes the cluster lock (k495); the lock is t/481's subject.
use OCPTest::FakeClusterLock;

# Centralised JSON encoder; matches the house rule (canonical, utf8).
our $JSON = JSON::MaybeXS->new(
    utf8            => 1,
    canonical       => 1,
    convert_blessed => 1,
);

# --- Helpers --------------------------------------------------------------

# Minimal stand-in for the OCP root singleton: only OCP::Role::Cmd's `ocp`
# method is exercised, and that reads ->command_chain->[0]->config.
package FakeOCP {
    sub new    { my ($c, %a) = @_; bless { %a }, $c }
    sub config  { $_[0]->{config} }
    sub verbose { 0 }
}

# A Kubernetes::REST-compatible transport. Records every call, returns
# whatever the `respond` callback says.
#
# A PATCH response must be a full Deployment (respond with deployment()), not an
# empty {}: Kubernetes::REST::patch inflates the response body into a typed
# object, and IO::K8s 1.108 makes Deployment.spec required, so {} dies on
# inflation (k132). A real cluster returns the patched object anyway.
package FakeTransport {
    sub new {
        my ($c, %a) = @_;
        bless { requests => [], respond => $a{respond} }, $c;
    }
    sub requests { $_[0]->{requests} }
    sub call {
        my ($self, $req) = @_;
        my $path = $req->url;
        $path =~ s{^https?://[^/]+}{};
        push @{ $self->{requests} }, {
            method => $req->method,
            path   => $path,
            body   => $req->content,
        };
        my ($status, $body) = $self->{respond}->($req->method, $path, $req->content);
        return FakeResp->new(
            status  => $status,
            content => $JSON->encode($body),
        );
    }
}

# Bare-bones HTTP response stand-in -- Kubernetes::REST only needs
# status + content for PATCH/GET.
package FakeResp {
    sub new    { my ($c, %a) = @_; bless { %a }, $c }
    sub status  { $_[0]{status} }
    sub content { $_[0]{content} }
    sub headers { {} }
}

package main;

# OCP_CLUSTER from the runner's environment would pick the cluster for every
# subtest below; the ones about it set it themselves.
delete $ENV{OCP_CLUSTER};

# Build a fake project dir + cluster name. Caller can add extra YAML
# (e.g. multi-cluster) via extra_yaml.
sub make_project {
    my (%opts) = @_;
    my $dir = Path::Tiny->tempdir;
    my $name = $opts{cluster_name} // 'mycluster';
    my $yaml = "name: $name\n";
    $yaml .= $opts{extra_yaml} if defined $opts{extra_yaml};
    $dir->child('ocp.yaml')->spew_utf8($yaml);
    return $dir;
}

# Build a Kubernetes::REST with the fake transport + registered CRDs.
sub make_api {
    my ($transport) = @_;
    my $api = Kubernetes::REST->new(
        server                    => { endpoint => 'https://cluster.invalid:6443' },
        credentials               => { token => 'fake-token' },
        io                        => $transport,
        resource_map_from_cluster => 0,
    );
    OCP::K8s->register($api);
    return $api;
}

# Run the command under controlled conditions. Returns a result hash with
# result (exit code), error (eval $@), transport (request log), output.
sub run_cmd {
    my (%opts) = @_;
    my $dir       = $opts{dir}       // make_project();
    my $respond   = $opts{respond}   // sub { (404, { message => 'unexpected' }) };
    my $transport = FakeTransport->new(respond => $respond);

    my $api = make_api($transport);
    my $fake_ocp = FakeOCP->new(config => "$dir/ocp.yaml");

    # MooX::Options attributes are constructor params; _poll_interval keeps
    # the wait-loop instant in tests.
    my %ctor = (
        _poll_interval => 0,
        command_chain  => [$fake_ocp],
    );
    $ctor{image}     = $opts{image}     if defined $opts{image};
    $ctor{tag}       = $opts{tag}       if defined $opts{tag};
    $ctor{cluster}   = $opts{cluster}   if defined $opts{cluster};
    $ctor{namespace} = $opts{namespace} if defined $opts{namespace};
    $ctor{repo}      = $opts{repo}      if defined $opts{repo};
    $ctor{wait}      = $opts{wait}      if $opts{wait};
    $ctor{timeout}   = $opts{timeout}   if defined $opts{timeout};
    $ctor{restart}   = $opts{restart}   if exists $opts{restart};

    my $cmd = OCP::Cmd::DeployImage->new(%ctor);

    # Bypass OCP::Secrets + kubeconfig loading.
    no warnings 'redefine';
    local *OCP::Cmd::DeployImage::_build_api = sub { return $api };

    my ($output, $errput) = ('', '');
    open my $out_fh, '>', \$output or die $!;
    open my $err_fh, '>', \$errput or die $!;
    local *STDOUT = $out_fh;
    local *STDERR = $err_fh;

    my $result = eval { $cmd->execute(undef, []) };

    return {
        cmd       => $cmd,
        transport => $transport,
        result    => $result,
        error     => $@,
        output    => $output,
        errput    => $errput,
    };
}

# A fully-formed Deployment object as the fake cluster would return it.
sub deployment {
    my (%over) = @_;
    return {
        apiVersion => 'apps/v1',
        kind       => 'Deployment',
        metadata   => {
            name       => 'robocop',
            namespace  => $over{namespace} // 'ocp-system',
            generation => $over{generation} // 1,
        },
        spec => {
            replicas => 1,
            selector => { matchLabels => { app => 'robocop' } },
            template => {
                metadata => { labels => { app => 'robocop' } },
                spec     => {
                    containers => [
                        { name => 'controller', image => 'raudssus/ocp:latest' },
                    ],
                },
            },
        },
        status => {
            availableReplicas  => $over{availableReplicas}  // 1,
            readyReplicas      => $over{readyReplicas}      // 1,
            replicas           => $over{replicas}           // 1,
            updatedReplicas    => $over{updatedReplicas}    // 1,
            observedGeneration => $over{observedGeneration} // $over{generation} // 1,
        },
        %over,
    };
}

sub deployment_path { "/apis/apps/v1/namespaces/$_[0]/deployments/robocop" }

# --- Tests ----------------------------------------------------------------

subtest 'an image other than the spec one is announced as an ad-hoc override (k227)' => sub {
    my $respond = sub {
        my ($m, $p) = @_;
        return (200, deployment()) if $m eq 'GET' || $m eq 'PATCH';
        return (404, { message => "unexpected $m $p" });
    };
    local $OCP::VERSION = '0.123';
    my $r = run_cmd(tag => 'v9', respond => $respond);
    like($r->{errput}, qr{ad-hoc override: ocp apply resets robocop to raudssus/ocp:0\.123.*robocop\.image},
        'says what apply will set back');
    like($r->{errput}, qr/^\[WARN\] ad-hoc override/m, 'a hint, so [WARN] (k234), on STDERR (k415)');
    unlike($r->{output}, qr/ad-hoc override/, 'not on STDOUT');
    unlike($r->{errput}, qr/\[!!\]/, 'not [!!]: a hint, not a failure');

    my $same = run_cmd(tag => '0.123', respond => $respond);
    unlike($same->{output} . $same->{errput}, qr/ad-hoc override/, 'silent when it is the spec image');

    my $dir = make_project(extra_yaml => "robocop:\n  image: reg.example/ocp:pinned\n");
    my $pinned = run_cmd(tag => 'v9', dir => $dir, respond => $respond);
    like($pinned->{errput}, qr{resets robocop to reg\.example/ocp:pinned}, 'robocop.image is the spec');
};

subtest 'happy path: --tag v1.2.3 patches image and triggers restart' => sub {
    my $r = run_cmd(
        tag => 'v1.2.3',
        respond => sub {
            my ($m, $p) = @_;
            return (200, deployment()) if $m eq 'GET' && $p eq deployment_path('ocp-system');
            return (200, deployment()) if $m eq 'PATCH';
            return (404, { message => "unexpected $m $p" });
        },
    );

    is($r->{error}, '', 'execute did not die');
    is($r->{result}, 0, 'returns 0 on success');

    my @patches = grep { $_->{method} eq 'PATCH' } @{ $r->{transport}->requests };
    is(scalar @patches, 2, 'two patches issued: image + restart');

    my ($img) = grep { $_->{body} =~ /raudssus\/ocp:v1\.2\.3/ } @patches;
    ok($img, 'image patch contains the new image tag');
    like($img->{body}, qr/"name"\s*:\s*"controller"/,
         'and addresses the controller container by name');
    like($img->{body}, qr/"image"\s*:\s*"raudssus\/ocp:v1\.2\.3"/,
         'and sets the image field');

    my ($restart) = grep { $_->{body} =~ /restartedAt/ } @patches;
    ok($restart, 'restart patch contains the restartedAt annotation');
    like($restart->{body}, qr/"kubectl\.kubernetes\.io\/restartedAt"/,
         'and addresses the canonical annotation key');
};

subtest '--no_restart skips the rollout restart' => sub {
    my $r = run_cmd(
        tag     => 'v1.2.3',
        restart => 0,
        respond => sub {
            my ($m, $p) = @_;
            return (200, deployment()) if $m eq 'GET' && $p eq deployment_path('ocp-system');
            return (200, deployment()) if $m eq 'PATCH';
            return (404, { message => "unexpected $m $p" });
        },
    );

    is($r->{error}, '', 'execute did not die');

    my @patches = grep { $_->{method} eq 'PATCH' } @{ $r->{transport}->requests };
    is(scalar @patches, 1, 'exactly one patch: image only');
    ok((grep { /raudssus\/ocp:v1\.2\.3/ } map { $_->{body} } @patches), 'and it is the image patch');
    ok(!(grep { /restartedAt/ } map { $_->{body} } @patches), 'no restart annotation was written');
};

subtest '--wait returns 0 once deployment reports Ready' => sub {
    my $polls = 0;
    my $r = run_cmd(
        tag     => 'v1.2.3',
        wait    => 1,
        timeout => 30,
        respond => sub {
            my ($m, $p) = @_;
            if ($m eq 'GET' && $p eq deployment_path('ocp-system')) {
                $polls++;
                # First poll: not yet ready. Second poll: caught up.
                if ($polls == 1) {
                    return (200, deployment(
                        availableReplicas  => 0,
                        observedGeneration => 1,
                        generation         => 1,
                    ));
                }
                return (200, deployment());
            }
            return (200, deployment()) if $m eq 'PATCH';
            return (404, { message => "unexpected $m $p" });
        },
    );

    is($r->{error}, '', 'execute did not die');
    is($r->{result}, 0, 'returns 0 when pods become Ready');
    ok($polls >= 2, 'polled the deployment status more than once');
    like($r->{output}, qr/Ready/, 'reports Ready in stdout');
};

subtest '--wait --timeout 1 times out when pods never become Ready' => sub {
    my $r = run_cmd(
        tag     => 'v1.2.3',
        wait    => 1,
        timeout => 1,
        respond => sub {
            my ($m, $p) = @_;
            if ($m eq 'GET' && $p eq deployment_path('ocp-system')) {
                # observedGeneration < generation: status is stale, never Ready.
                return (200, deployment(
                    availableReplicas  => 0,
                    observedGeneration => 1,
                    generation         => 2,
                ));
            }
            return (200, deployment()) if $m eq 'PATCH';
            return (404, { message => "unexpected $m $p" });
        },
    );

    is($r->{error}, '', 'execute did not die');
    is($r->{result}, 1, 'returns 1 on timeout');
};

subtest 'missing deployment: fail loud with hint to deploy-robocop' => sub {
    my $r = run_cmd(
        tag => 'v1.2.3',
        respond => sub {
            my ($m, $p) = @_;
            return (404, { message => 'not found' })
                if $m eq 'GET' && $p eq deployment_path('ocp-system');
            return (404, { message => "unexpected $m $p" });
        },
    );

    ok($r->{error}, 'execute dies when deployment is missing');
    like($r->{error}, qr/robocop Deployment not found/,
         'with a message naming the resource');
    like($r->{error}, qr/ocp-system/, 'and the namespace');
    like($r->{error}, qr/deploy-robocop/, 'and hints to run ocp deploy-robocop first');
};

subtest '--cluster mismatch with OCP_CLUSTER fails loud' => sub {
    local $ENV{OCP_CLUSTER} = 'production';

    my $r = run_cmd(
        tag     => 'v1.2.3',
        cluster => 'staging',
    );

    ok($r->{error}, 'execute dies on cluster mismatch');
    # The value, not the object: "$self->cluster" inside quotes printed
    # OCP::Cmd::DeployImage=HASH(0x...)->cluster (k293).
    like($r->{error}, qr/\A--cluster 'staging' contradicts OCP_CLUSTER='production'$/m,
         'names both clusters by value');
    unlike($r->{error}, qr/HASH\(|->cluster/, 'and not the command object');
    is(scalar @{ $r->{transport}->requests }, 0, 'nothing was sent');
};

# --cluster/OCP_CLUSTER select nothing -- the target is the project's
# kubeconfig -- so the name must be the project's own (k293).
subtest '--cluster or OCP_CLUSTER naming another cluster is refused' => sub {
    delete local $ENV{OCP_CLUSTER};
    my $r = run_cmd(tag => 'v1.2.3', cluster => 'staging',
                    respond => sub { (200, deployment()) });
    like($r->{error}, qr/\A--cluster 'staging' is not this project's cluster: ocp\.yaml names 'mycluster'/,
         '--cluster: says which name and which cluster the project has');
    like($r->{error}, qr/drop --cluster/, 'and the way out');
    is(scalar @{ $r->{transport}->requests }, 0, 'nothing was sent');
    unlike($r->{output}, qr/Cluster:/, 'and staging was not announced as the target');

    local $ENV{OCP_CLUSTER} = 'staging';
    $r = run_cmd(tag => 'v1.2.3', respond => sub { (200, deployment()) });
    like($r->{error}, qr/\AOCP_CLUSTER='staging' is not this project's cluster: ocp\.yaml names 'mycluster'/,
         'OCP_CLUSTER: the same, naming the variable');
    like($r->{error}, qr/unset OCP_CLUSTER/, 'and its way out');
    is(scalar @{ $r->{transport}->requests }, 0, 'nothing was sent');
};

subtest '--cluster or OCP_CLUSTER naming this project goes through' => sub {
    my $respond = sub {
        my ($m, $p) = @_;
        return (200, deployment()) if $m eq 'GET' || $m eq 'PATCH';
        return (404, { message => "unexpected $m $p" });
    };
    delete local $ENV{OCP_CLUSTER};
    my $r = run_cmd(tag => 'v1.2.3', cluster => 'mycluster', respond => $respond);
    is($r->{error}, '', '--cluster mycluster: no error');
    is($r->{result}, 0, 'exit 0');
    like($r->{output}, qr/^Cluster:\s+mycluster$/m, 'the target is announced');

    local $ENV{OCP_CLUSTER} = 'mycluster';
    $r = run_cmd(tag => 'v1.2.3', respond => $respond);
    is($r->{error}, '', 'OCP_CLUSTER=mycluster: no error');

    $r = run_cmd(tag => 'v1.2.3', cluster => 'mycluster', respond => $respond);
    is($r->{error}, '', 'both, agreeing: no error');
};

subtest 'multi-cluster spec without --cluster fails loud with names listed' => sub {
    my $dir = make_project(
        extra_yaml => "clusters:\n  - name: alpha\n  - name: beta\n",
    );
    my $r = run_cmd(tag => 'v1.2.3', dir => $dir);

    ok($r->{error}, 'execute dies with multi-cluster spec');
    like($r->{error}, qr/multiple clusters/i, 'mentions multi-cluster detection');
    like($r->{error}, qr/alpha/, 'lists alpha');
    like($r->{error}, qr/beta/,  'lists beta');
};

subtest '--repo overrides the default image repository' => sub {
    my $r = run_cmd(
        tag  => 'v1.2.3',
        repo => 'my-registry.example/ocp',
        respond => sub {
            my ($m, $p) = @_;
            return (200, deployment()) if $m eq 'GET' && $p eq deployment_path('ocp-system');
            return (200, deployment()) if $m eq 'PATCH';
            return (404, { message => "unexpected $m $p" });
        },
    );

    is($r->{error}, '', 'execute did not die');
    my @bodies = map { $_->{body} } grep { $_->{method} eq 'PATCH' } @{ $r->{transport}->requests };
    ok((grep { /my-registry\.example\/ocp:v1\.2\.3/ } @bodies),
       'image prefix is overridden by --repo');
    ok(!(grep { /raudssus\/ocp:v1\.2\.3/ } @bodies),
       'default prefix is not used');
};

subtest 'OCP_IMAGE_REPO env var overrides the default' => sub {
    local $ENV{OCP_IMAGE_REPO} = 'env-registry.example/ocp';

    my $r = run_cmd(
        tag => 'v1.2.3',
        respond => sub {
            my ($m, $p) = @_;
            return (200, deployment()) if $m eq 'GET' && $p eq deployment_path('ocp-system');
            return (200, deployment()) if $m eq 'PATCH';
            return (404, { message => "unexpected $m $p" });
        },
    );

    is($r->{error}, '', 'execute did not die');
    my @bodies = map { $_->{body} } grep { $_->{method} eq 'PATCH' } @{ $r->{transport}->requests };
    ok((grep { /env-registry\.example\/ocp:v1\.2\.3/ } @bodies),
       'env var is used for the image prefix');
};

subtest '--namespace is respected for every request' => sub {
    my $r = run_cmd(
        tag       => 'v1.2.3',
        namespace => 'custom-ns',
        respond   => sub {
            my ($m, $p) = @_;
            return (200, deployment(namespace => 'custom-ns'))
                if $m eq 'GET' && $p eq deployment_path('custom-ns');
            return (200, deployment()) if $m eq 'PATCH';
            return (404, { message => "unexpected $m $p" });
        },
    );

    is($r->{error}, '', 'execute did not die');
    my @reqs = @{ $r->{transport}->requests };
    ok((grep { $_->{path} eq deployment_path('custom-ns') } @reqs),
       'all requests address the custom namespace');
    # The OCPCluster read (k495) is the one request that stays in
    # ocp-system: the cluster object lives there, whatever --namespace says.
    is_deeply([ map { $_->{path} } grep { $_->{path} =~ /ocp-system/ } @reqs ],
       [ '/apis/ocp.internal/v1/namespaces/ocp-system/ocpclusters/cluster' ],
       'and none address the default namespace but the cluster object read');
};

subtest '--timeout without --wait fails loud' => sub {
    my $r = run_cmd(
        tag     => 'v1.2.3',
        timeout => 60,
        respond => sub { (200, deployment()) },
    );

    ok($r->{error}, 'execute dies');
    like($r->{error}, qr/--timeout.*--wait/i, 'mentions the constraint');
};

subtest 'missing ocp.yaml fails loud with init hint' => sub {
    my $dir = Path::Tiny->tempdir;   # no ocp.yaml
    my $r = run_cmd(dir => $dir);

    ok($r->{error}, 'execute dies');
    like($r->{error}, qr/init/i, 'mentions ocp init');
};

# --- --image shorthand -----------------------------------------------------
#
# _parse_image_ref is a pure function -- we call it as a class method so we
# don't need a full instance just to test the parser. The same sub feeds
# execute() at runtime via $self->_parse_image_ref($self->image), so the
# dispatch is symmetric and one definition covers both call sites.

subtest '_parse_image_ref: registry/repo:tag (tag form)' => sub {
    my $r = OCP::Cmd::DeployImage->_parse_image_ref('ghcr.io/foo/bar:v1.2.3');
    is($r->{repo}, 'ghcr.io/foo/bar', 'repo contains the registry prefix');
    is($r->{tag},  'v1.2.3',          'tag extracted exactly');
    ok(!exists $r->{digest}, 'no digest in the result');
};

subtest '_parse_image_ref: foo/bar:tag (Docker Hub implicit)' => sub {
    my $r = OCP::Cmd::DeployImage->_parse_image_ref('foo/bar:v1.2.3');
    is($r->{repo}, 'foo/bar', 'repo is bare two-segment path');
    is($r->{tag},  'v1.2.3',  'tag extracted');
};

subtest '_parse_image_ref: foo/bar@sha256:<64hex> (digest form)' => sub {
    my $digest = 'sha256:' . ('a' x 64);
    my $r      = OCP::Cmd::DeployImage->_parse_image_ref("foo/bar\@$digest");
    is($r->{repo},   'foo/bar', 'repo extracted');
    is($r->{digest}, $digest,   'digest preserved exactly');
    ok(!exists $r->{tag}, 'no tag in the result');
};

subtest '_parse_image_ref: no tag and no digest -> fail (no implicit latest)' => sub {
    eval { OCP::Cmd::DeployImage->_parse_image_ref('ghcr.io/foo/bar') };
    ok($@, 'dies loud on bare repo');
    like($@, qr/(?i)tag|latest/, 'message names the missing pin');
};

subtest '_parse_image_ref: empty digest after @ -> fail' => sub {
    eval { OCP::Cmd::DeployImage->_parse_image_ref('foo/bar@') };
    ok($@, 'dies loud on empty digest');
    like($@, qr/digest|invalid/i, 'message names the digest format');
};

subtest '_parse_image_ref: sha256 with wrong hex length -> fail' => sub {
    eval { OCP::Cmd::DeployImage->_parse_image_ref('foo/bar@sha256:abc') };
    ok($@, 'dies loud on short hex');
    like($@, qr/digest.*format/i, 'message names the digest format');
};

subtest '_parse_image_ref: empty string -> fail' => sub {
    eval { OCP::Cmd::DeployImage->_parse_image_ref('') };
    ok($@, 'dies loud on empty input');
    like($@, qr/empty/i, 'message names the empty input');
};

subtest '_parse_image_ref: tag with slashes + no registry -> fail with hint' => sub {
    eval { OCP::Cmd::DeployImage->_parse_image_ref('foo/bar:baz/qux') };
    ok($@, 'dies loud on tag-with-slashes + bare repo');
    like($@, qr/(?i)ambig|registry/, 'message hints at the registry prefix');
};

subtest '--image and --tag are mutually exclusive (fail loud)' => sub {
    my $r = run_cmd(
        image => 'ghcr.io/foo/bar:v1.2.3',
        tag   => 'v9.9.9',
    );
    ok($r->{error}, 'execute dies when both --image and --tag are given');
    like($r->{error}, qr/--image.*--tag/i, 'names both flags in the conflict');
    like($r->{error}, qr/mutually exclusive/i, 'explains the constraint');
};

subtest '--image and --repo are mutually exclusive (fail loud)' => sub {
    my $r = run_cmd(
        image => 'ghcr.io/foo/bar:v1.2.3',
        repo  => 'my-registry.example/ocp',
    );
    ok($r->{error}, 'execute dies when both --image and --repo are given');
    like($r->{error}, qr/--image.*--repo/i, 'names both flags in the conflict');
};

subtest '--image ghcr.io/foo/bar:v1.2.3 patches that exact string' => sub {
    my $r = run_cmd(
        image => 'ghcr.io/foo/bar:v1.2.3',
        respond => sub {
            my ($m, $p) = @_;
            return (200, deployment()) if $m eq 'GET' && $p eq deployment_path('ocp-system');
            return (200, deployment()) if $m eq 'PATCH';
            return (404, { message => "unexpected $m $p" });
        },
    );

    is($r->{error}, '', 'execute did not die');
    is($r->{result}, 0, 'returns 0 on success');

    my @bodies = map { $_->{body} } grep { $_->{method} eq 'PATCH' } @{ $r->{transport}->requests };
    ok((grep { /"image"\s*:\s*"ghcr\.io\/foo\/bar:v1\.2\.3"/ } @bodies),
       'image field set to the full reference');
    ok((grep { /"image"\s*:\s*"raudssus\/ocp:v1\.2\.3"/ } @bodies) == 0,
       'default repo is NOT used when --image is given');
};

# Both booleans were declared `is_bool => 1`, which MooX::Options does not
# know: the key went straight through to `has` and was ignored, so no `!`
# reached the option spec. `--no-wait` died with "Unknown option: no_wait",
# and --no_restart — the spelling the POD, the doc string and the runtime
# message all advertised — had no working form at all, leaving --restart
# with no way to be switched off from the command line. Every subtest above
# sets restart/wait on the constructor, which is why none of them noticed.
#
# new_with_options runs the real MooX::Options parse over the real spec
# without MooX::Cmd's execute, so this stays in-process and network-free.
subtest 'the boolean flags parse from the command line, both ways' => sub {
    my $parse = sub {
        local @ARGV = @_;
        return OCP::Cmd::DeployImage->new_with_options;
    };

    my $plain = $parse->(qw(--tag v1.2.3));
    ok(!$plain->wait,   'waiting is still off unless asked');
    is($plain->restart, 1, 'restarting is still on by default');

    is($parse->(qw(--tag v1.2.3 --wait))->wait, 1, '--wait turns waiting on');
    for my $spelling (qw(--no-wait --nowait)) {
        my $cmd = $parse->('--tag', 'v1.2.3', $spelling);
        is($cmd->wait, 0, "$spelling turns waiting off instead of dying");
    }

    is($parse->(qw(--tag v1.2.3 --restart))->restart, 1, '--restart keeps it on');
    for my $spelling (qw(--no-restart --norestart)) {
        my $cmd = $parse->('--tag', 'v1.2.3', $spelling);
        is($cmd->restart, 0, "$spelling actually reaches the attribute");
    }
};

# k187: since k186 robocop refuses to start without OCP_DISTRIBUTION and
# OCP_POD_CIDR, and only `ocp apply` / `ocp deploy-robocop` wrote them. A
# Deployment from before that took the new image through deploy-image and
# crash-looped until one of those ran. deploy-image now carries both values
# from ocp.yaml in the image patch itself: one write, one rollout, and the
# strategic merge on env (keyed by name) leaves every other variable alone.
sub image_patch_env {
    my ($r) = @_;
    my ($img) = grep { $_->{method} eq 'PATCH' && $_->{body} =~ /"image"/ }
        @{ $r->{transport}->requests };
    return unless $img;
    my $body = $JSON->decode($img->{body});
    my ($ctr) = grep { $_->{name} eq 'controller' }
        @{ $body->{spec}{template}{spec}{containers} // [] };
    return { map { $_->{name} => $_ } @{ $ctr->{env} // [] } };
}

my $ok_respond = sub {
    my ($m, $p) = @_;
    return (200, deployment()) if $m eq 'GET' && $p eq deployment_path('ocp-system');
    return (200, deployment()) if $m eq 'PATCH';
    return (404, { message => "unexpected $m $p" });
};

subtest 'the image patch carries the cluster settings from ocp.yaml (k187)' => sub {
    my $r = run_cmd(
        tag     => 'v1.2.3',
        restart => 0,
        dir     => make_project(extra_yaml =>
            "kubernetes:\n  dist: k3s\nnetwork:\n  pod_cidr: 10.44.0.0/16\n"),
        respond => $ok_respond,
    );

    is($r->{error}, '', 'execute did not die');
    my @patches = grep { $_->{method} eq 'PATCH' } @{ $r->{transport}->requests };
    is(scalar @patches, 1, 'still one write: image and env together');

    my $env = image_patch_env($r);
    is_deeply([ sort keys %$env ], [qw( OCP_DISTRIBUTION OCP_POD_CIDR )],
        'exactly the two cluster settings, nothing else of the env is touched');
    is($env->{OCP_DISTRIBUTION}{value}, 'k3s',          'distribution from kubernetes.dist');
    is($env->{OCP_POD_CIDR}{value},     '10.44.0.0/16', 'pod CIDR from network.pod_cidr');
};

subtest 'the image patch writes the config defaults when ocp.yaml sets nothing (k187)' => sub {
    my $dir = make_project();
    my $r   = run_cmd(tag => 'v1.2.3', restart => 0, dir => $dir, respond => $ok_respond);

    is($r->{error}, '', 'execute did not die');
    my $config = OCP::Config->new(file => "$dir/ocp.yaml");
    my $env    = image_patch_env($r);
    is($env->{OCP_DISTRIBUTION}{value}, $config->distribution, 'distribution: the config default');
    is($env->{OCP_POD_CIDR}{value},     $config->pod_cidr,     'pod CIDR: the config default');
};

# k227: `--wait` said "robocop is Ready (1/1)" about the OLD pod. The status had
# observed the new generation and still counted the old pod as the available
# replica; the new one started only afterwards. Ready is not rolled out --
# kubectl rollout status's checks are: updatedReplicas reaches spec.replicas,
# no old replica is left, the updated ones are available.

# The PATCH answers carry the generation our writes produced (2); polls are
# served from @states, the last one repeated.
sub rollout_respond {
    my ($polls, @states) = @_;
    return sub {
        my ($m, $p) = @_;
        if ($m eq 'GET' && $p eq deployment_path('ocp-system')) {
            $$polls++;
            my $state = $$polls <= @states ? $states[ $$polls - 1 ] : $states[-1];
            return (200, deployment(generation => 2, %$state));
        }
        return (200, deployment(generation => 2)) if $m eq 'PATCH';
        return (404, { message => "unexpected $m $p" });
    };
}

# Recreate, mid-rollout: generation observed, the old pod still the one
# available replica, nothing on the new template yet.
my %OLD_POD = (observedGeneration => 2, availableReplicas => 1, readyReplicas => 1,
               replicas => 1, updatedReplicas => 0);

subtest '--wait does not take the old pod for the rollout' => sub {
    my $polls = 0;
    my $r = run_cmd(
        tag     => 'v1.2.3',
        wait    => 1,
        timeout => 30,
        respond => rollout_respond(\$polls,
            \%OLD_POD, \%OLD_POD,
            # old pod gone, new one not available yet
            { observedGeneration => 2, availableReplicas => 0, readyReplicas => 0,
              replicas => 1, updatedReplicas => 1 },
            { observedGeneration => 2 }),   # rolled out
    );

    is($r->{error}, '', 'execute did not die');
    is($r->{result}, 0, 'returns 0 once the rollout is through');
    is($polls, 4, 'kept polling past the old pod and the unavailable new one');
    like($r->{output}, qr/robocop is Ready on raudssus\/ocp:latest, 1\/1 replica\(s\) rolled out/,
        'the success line names the image the Deployment runs');
};

subtest '--wait names the revision when the Deployment carries one' => sub {
    my $r = run_cmd(
        tag     => 'v1.2.3',
        wait    => 1,
        timeout => 30,
        respond => rollout_respond(\my $polls, { observedGeneration => 2,
            metadata => { name => 'robocop', namespace => 'ocp-system', generation => 2,
                annotations => { 'deployment.kubernetes.io/revision' => '7' } } }),
    );
    is($r->{result}, 0, 'rolled out');
    like($r->{output}, qr/\(revision 7\)/, 'and says which revision');
};

subtest '--wait times out on the old pod and says that is what it waited for' => sub {
    my $r = run_cmd(
        tag     => 'v1.2.3',
        wait    => 1,
        timeout => 1,
        respond => rollout_respond(\my $polls, \%OLD_POD),
    );

    is($r->{result}, 1, 'returns 1 on timeout');
    unlike($r->{output}, qr/Ready/, 'never claimed Ready');
    like($r->{errput},
        qr/Timed out after 1s waiting for robocop to roll out: 0 of 1 replica\(s\) updated, 1 old replica\(s\) still running/,
        'STDERR says what the rollout hung on');
};

subtest '--wait does not trust a poll that has not observed our generation' => sub {
    # The polled object says generation 1 and has observed it -- a stale read
    # from before our patches, which produced generation 2.
    my $r = run_cmd(
        tag     => 'v1.2.3',
        wait    => 1,
        timeout => 1,
        respond => rollout_respond(\my $polls, { generation => 1, observedGeneration => 1 }),
    );
    is($r->{result}, 1, 'not taken for the rollout');
    like($r->{errput}, qr/not observed yet \(generation 2, observed 1\)/,
        'the generation to wait for is the one the patch answered with');
};

subtest '_rollout_pending: kubectl rollout status, check by check' => sub {
    my $pending = sub { OCP::Cmd::DeployImage->_rollout_pending(deployment(@_), undef) };
    is($pending->(), undef, 'all updated, none old, all available: through');
    like($pending->(generation => 3, observedGeneration => 2), qr/not observed/, 'spec not observed');
    like($pending->(%OLD_POD, generation => 2), qr/^0 of 1 replica\(s\) updated, 1 old/,
        'old pod still the running one');
    like($pending->(replicas => 2, updatedReplicas => 1, availableReplicas => 1),
        qr/^1 old replica\(s\) still running$/, 'surge: new one up, old one not gone yet');
    like($pending->(availableReplicas => 0), qr/^0 of 1 updated replica\(s\) available$/,
        'new pod not available yet');
};

done_testing;
