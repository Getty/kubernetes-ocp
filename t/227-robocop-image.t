#!/usr/bin/env perl
# karr k227 point 3 -- `ocp apply` must not silently put robocop back on
# :latest. The image is a setting of ocp.yaml (robocop.image); without it,
# robocop runs the version of the CLI that applied it; `ocp deploy-image` is a
# one-off override and says so; apply says when it replaces a live image.

use strict;
use warnings;
use Test::More;
use Path::Tiny ();
use YAML::XS ();

use lib 'lib';

use OCP;
use OCP::Config;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::DeployRobocop;
use OCP::Robocop::Manifest;

local @ARGV = ();
my $ocp = OCP->new;
my @KEEP;

sub config_for {
    my (%opt) = @_;
    my $dir  = Path::Tiny->tempdir;
    my $spec = { name => 'test', control_planes => { provider => 'ssh', host => 'police1' } };
    $spec->{robocop} = { image => $opt{image} } if exists $opt{image};
    $dir->child('ocp.yaml')->spew_utf8(YAML::XS::Dump($spec));
    push @KEEP, $dir;
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

sub deployment_doc {
    my ($doc) = grep { ref $_ eq 'HASH' && ($_->{kind} // '') eq 'Deployment' }
        YAML::XS::LoadFile('share/robocop/deployment.yaml');
    return $doc;
}

sub image_of { $_[0]{spec}{template}{spec}{containers}[0]{image} }

sub quietly (&) {
    my ($code) = @_;
    my $sink = '';
    open my $fh, '>', \$sink or die $!;
    local *STDOUT = $fh;
    $code->();
    return $sink;
}

package FakeApi {
    sub new     { my ($c, %a) = @_; bless { ensured => [], %a }, $c }
    sub ensure  { push @{ $_[0]{ensured} }, $_[1]; $_[1] }
    sub get     { my $s = shift; die "404\n" unless $s->{live}; $s->{live} }
    sub list    { bless { items => [] }, 'FakeEmptyList' }
    sub k8s     { $_[0] }
    sub object_to_struct { $_[1] }
    # deploy-robocop reads each OCP CRD raw before it writes it (k311): this
    # cluster has none yet, which is a 404.
    sub _request { FakeNotFound->new }
}

package FakeNotFound {
    sub new     { bless {}, shift }
    sub status  { 404 }
    sub content { '{"kind":"Status","reason":"NotFound","code":404}' }
}
package FakeEmptyList { sub items { $_[0]{items} } }
package FakeShareCmd {
    sub new             { bless {}, shift }
    sub _find_share_dir { Path::Tiny::path('share') }
}
package main;

subtest 'Config: robocop.image is optional and validated' => sub {
    is config_for()->robocop_image, undef, 'unset';
    is config_for(image => 'reg.example:5000/ocp:1.2.3')->robocop_image,
        'reg.example:5000/ocp:1.2.3', 'repo:tag with a registry port';
    my $dg = 'ocp@sha256:' . ('a' x 64);
    is config_for(image => $dg)->robocop_image, $dg, 'digest form';

    for my $bad ('', 'raudssus/ocp', 'has space:1', 'ocp@sha256:abc', [ 'x' ]) {
        my $c = config_for(image => $bad);
        eval { $c->robocop_image };
        like $@, qr/^robocop\.image: /, 'accessor croaks on ' . (ref $bad ? 'a list' : "'$bad'");
        my @errs = grep { /^robocop\.image/ } $c->validate;
        is scalar @errs, 1, '...and validate reports it';
    }
};

subtest 'Manifest: image from ocp.yaml, else the version of the CLI' => sub {
    local $OCP::VERSION = '0.123';
    my $c = config_for();
    is image_of(OCP::Robocop::Manifest->for_config(deployment_doc(), $c)),
        'raudssus/ocp:0.123', 'no key: the version of the running CLI';

    my $set = config_for(image => 'reg.example/ocp:pinned');
    is image_of(OCP::Robocop::Manifest->for_config(deployment_doc(), $set)),
        'reg.example/ocp:pinned', 'robocop.image wins';

    # k496 replaced the claim "0.001 is a development checkout and runs
    # :latest with a [WARN]": a checkout carries the version of its coming
    # release, and that is the tag it deploys.
    local $OCP::VERSION = '0.001';
    is image_of(OCP::Robocop::Manifest->for_config(deployment_doc(), $c)),
        'raudssus/ocp:0.001', 'a checkout carrying 0.001 deploys :0.001';
    is image_of(OCP::Robocop::Manifest->for_config(deployment_doc(), $set)),
        'reg.example/ocp:pinned', 'and robocop.image still wins there';
};

# k496 regression: no version, the old placeholder included, falls back to
# :latest, and the dev notice that went with that fallback stays gone.
subtest 'k496: no :latest fallback for any version, no dev notice' => sub {
    my $c = config_for();
    for my $v ('0.001', '0.002', '1.000', '0.001_01') {
        local $OCP::VERSION = $v;
        is(OCP::Robocop::Manifest->image($c), "raudssus/ocp:$v", "$v -> raudssus/ocp:$v");
        unlike(OCP::Robocop::Manifest->image($c), qr/:latest\z/, "$v is never :latest");
    }
    ok !OCP::Robocop::Manifest->can('image_notice'), 'image_notice is gone';
    { no warnings 'once';
      ok !defined $OCP::Robocop::Manifest::DEV_VERSION, 'no $DEV_VERSION marker'; }
};

subtest 'apply says when it replaces a different live image, and prints no dev [WARN]' => sub {
    local $OCP::VERSION = '0.123';
    my $live = { kind => 'Deployment', metadata => { name => 'robocop' },
        spec => { template => { spec => { containers => [
            { name => 'controller', image => 'registry.local/ocp:lab-abc' } ] } } } };
    my $api = FakeApi->new(live => $live);
    my $out = quietly { OCP::Cmd::Apply::CR::ensure_robocop(FakeShareCmd->new, $api, config_for()) };
    like $out, qr{\[\.\.\] robocop image registry\.local/ocp:lab-abc -> raudssus/ocp:0\.123},
        'the replaced image is told';
    my ($dep) = grep { $_->{kind} eq 'Deployment' } @{ $api->{ensured} };
    is image_of($dep), 'raudssus/ocp:0.123', 'and the Deployment carries the spec image';

    my $same = FakeApi->new(live => { %$live, spec => { template => { spec => { containers => [
        { name => 'controller', image => 'raudssus/ocp:0.123' } ] } } } });
    unlike quietly { OCP::Cmd::Apply::CR::ensure_robocop(FakeShareCmd->new, $same, config_for()) },
        qr/robocop image .* -> /, 'nothing to tell when it is the same';

    # k496 replaced the claim "a dev checkout gets one [WARN] from apply and
    # from deploy-robocop": 0.001 is a version like any other now.
    local $OCP::VERSION = '0.001';
    my $fresh = FakeApi->new;
    my $out2 = quietly { OCP::Cmd::Apply::CR::ensure_robocop(FakeShareCmd->new, $fresh, config_for()) };
    unlike $out2, qr/\[WARN\]|:latest/, 'apply at 0.001: no [WARN], no :latest';
    my ($dep2) = grep { $_->{kind} eq 'Deployment' } @{ $fresh->{ensured} };
    is image_of($dep2), 'raudssus/ocp:0.001', 'and it deploys raudssus/ocp:0.001';

    my $dr = FakeApi->new;
    my $out3 = quietly { OCP::Cmd::DeployRobocop->new(command_chain => [ bless {}, 'FakeOCP' ])
        ->_apply_manifests($dr, config_for()) };
    unlike $out3, qr/\[WARN\]|:latest/, 'deploy-robocop at 0.001: no [WARN], no :latest';
    my ($dep3) = grep { ref $_ eq 'HASH' && ($_->{kind} // '') eq 'Deployment' } @{ $dr->{ensured} };
    is image_of($dep3), 'raudssus/ocp:0.001', 'and it deploys raudssus/ocp:0.001';
};

done_testing;
