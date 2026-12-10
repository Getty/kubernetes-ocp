#!/usr/bin/env perl
# karr k480 -- the OCPCluster Kind: its IO::K8s class, its registration, its CRD
# and the RBAC robocop gets on it.
#
# Four things have to say the same, and none of them is checked by the others:
#
#   * the IO::K8s class (lib/OCP/K8s/OCPCluster.pm) says where the object lives
#     (ocp.internal/v1, ocpclusters, namespaced), and OCP::K8s->register puts it
#     on a Kubernetes::REST client's `with` list;
#   * the CRD (share/robocop/crds/ocpcluster.yaml) names that same plural and
#     group, enables the status subresource, and declares every field
#     OCP::ClusterObject writes. The API server prunes what a CRD does not
#     declare and still answers 2xx, so a field written but not declared is a
#     value that silently never lands;
#   * the kustomization applies the CRD;
#   * robocop reads the object (get, list, watch) and has no write verb on it
#     and no ocpclusters/status: the ocp CLI is the one writer.
#
# Network-free and cluster-free: Kubernetes::REST is built against a closed
# port and never asked to talk; the ClusterObject writers run against an inline
# fake api that records what they send.

use strict;
use warnings;
use Test::More;

use JSON::MaybeXS ();
use Kubernetes::REST;
use Path::Tiny qw(path);
use YAML::XS ();

use lib 'lib';

use OCP;
use OCP::ClusterObject;
use OCP::Config;
use OCP::K8s;
use OCP::K8s::OCPCluster;
use OCP::Versions;
use File::Temp qw(tempdir);

#### 1. the class and the registration

subtest 'the class says where the object lives' => sub {
    is(OCP::K8s::OCPCluster->api_version,      'ocp.internal/v1', 'api_version');
    is(OCP::K8s::OCPCluster->resource_plural,  'ocpclusters',     'resource_plural');
    is(OCP::K8s::OCPCluster->kind,             'OCPCluster',      'kind derived from the class name');
    ok(OCP::K8s::OCPCluster->does('IO::K8s::Role::Namespaced'), 'namespaced');
};

my $api = Kubernetes::REST->new(
    server                    => { endpoint => 'https://127.0.0.1:1' },
    credentials               => { token => 'k480-not-a-token' },
    resource_map_from_cluster => 0,
);

subtest 'OCP::K8s->register puts OCPCluster on the list' => sub {
    # The control: without register, OCPCluster is nobody's class, so the
    # assertions below are not met by a built-in map.
    isnt scalar(eval { $api->expand_class('OCPCluster') }), 'OCP::K8s::OCPCluster',
        'control: before register, OCPCluster is no class of OCP';

    OCP::K8s->register($api);
    is scalar(@{ $api->with }), 1, 'one provider map on the with list';
    is_deeply [ sort keys %{ $api->with->[0] } ], [ qw(OCPCluster OCPNode OCPNodeProvider) ],
        'the map names the three Kinds';
    is $api->with->[0]{OCPCluster}, '+OCP::K8s::OCPCluster', 'OCPCluster maps to its class';

    is $api->expand_class('OCPCluster'), 'OCP::K8s::OCPCluster', 'OCPCluster resolves';
    is $api->expand_class('OCPNode'),    'OCP::K8s::OCPNode',    'OCPNode still resolves';

    OCP::K8s->register($api);
    is scalar(@{ $api->with }), 1, 'a second register adds nothing';
};

subtest 'the object is addressed in ocp-system under its plural' => sub {
    is $api->build_path('OCP::K8s::OCPCluster', name => 'cluster', namespace => 'ocp-system'),
        '/apis/ocp.internal/v1/namespaces/ocp-system/ocpclusters/cluster',
        'namespaced path';
};

subtest 'spec and status pass through as plain structs' => sub {
    my @warnings;
    local $SIG{__WARN__} = sub { push @warnings, @_ };
    my $json = JSON::MaybeXS->new(canonical => 1)->encode({
        apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
        metadata   => { name => 'cluster', namespace => 'ocp-system' },
        spec       => { clusterName => 'lab', release => { pins => { cilium => '1.20.0' } }, tlsSans => ['a.example'] },
        status     => { hashes => { registry => 'abc' }, release => { components => { cilium => '1.20.0' } },
                        controlPlanes => [ { name => 'police1', address => '10.0.0.1' } ] },
    });
    my $object = $api->k8s->json_to_object('OCPCluster', $json);
    isa_ok $object, 'OCP::K8s::OCPCluster';
    my $struct = $api->k8s->object_to_struct($object);
    is $struct->{spec}{release}{pins}{cilium},       '1.20.0',   'nested spec map kept';
    is $struct->{status}{hashes}{registry},          'abc',      'status.hashes kept';
    is $struct->{status}{controlPlanes}[0]{address}, '10.0.0.1', 'a list of maps kept';
    is_deeply \@warnings, [], 'no IO::K8s warning';
};

#### 2. the CRD

my @docs = YAML::XS::LoadFile('share/robocop/crds/ocpcluster.yaml');
is scalar(@docs), 1, 'the CRD file holds one document';
my $crd = $docs[0];
my ($v1) = grep { $_->{name} eq 'v1' } @{ $crd->{spec}{versions} };
my $schema = $v1->{schema}{openAPIV3Schema}{properties};

# The leaf paths a schema declares under $node: an object with properties is
# walked, a map (additionalProperties), a list and a scalar are leaves.
sub leaves {
    my ($node, @at) = @_;
    my $props = $node->{properties};
    return join('.', @at) unless $props;
    return map { leaves($props->{$_}, @at, $_) } sort keys %$props;
}

# Does the schema declare $path? A map takes any key under it.
sub declared {
    my ($node, @path) = @_;
    for my $key (@path) {
        if ($node->{properties} && $node->{properties}{$key}) { $node = $node->{properties}{$key}; next }
        return 0 unless $node->{additionalProperties};
        $node = $node->{additionalProperties};
    }
    return 1;
}

subtest 'the CRD names the Kind the class implements' => sub {
    is $crd->{metadata}{name}, OCP::K8s::OCPCluster->resource_plural.'.ocp.internal', 'name: plural.group';
    is $crd->{spec}{group},        'ocp.internal',   'group';
    is $crd->{spec}{names}{kind},  'OCPCluster',     'kind';
    is $crd->{spec}{names}{plural}, OCP::K8s::OCPCluster->resource_plural, 'plural';
    is $crd->{spec}{scope},        'Namespaced',     'namespaced';
    is $v1->{served}  ? 1 : 0, 1, 'v1 served';
    is $v1->{storage} ? 1 : 0, 1, 'v1 stored';
    ok exists $v1->{subresources}{status}, 'the status subresource is on (a status write has to go through /status)';
};

subtest 'the CRD declares exactly the fields ocp writes' => sub {
    # distribution and podCidr (k482): OCP::ClusterObject::spec_for writes
    # them, so the written-vs-declared check below covers them both ways;
    # registry (k508) too.
    is_deeply [ leaves($schema->{spec}, 'spec') ],
        [ qw(spec.clusterName spec.distribution spec.podCidr
             spec.registry.cache spec.registry.name spec.registry.upstream
             spec.release.ocpVersion spec.release.pins spec.tlsSans) ],
        'spec: clusterName, distribution, podCidr, registry.cache/name/upstream, release.ocpVersion, release.pins, tlsSans';
    is_deeply [ leaves($schema->{status}, 'status') ],
        [ qw(status.apiServer.tlsSans status.controlPlanes status.hashes status.lastApplyTime
             status.reconciler status.release.components status.release.ocpVersion) ],
        'status: release.ocpVersion, release.components, hashes, apiServer.tlsSans, controlPlanes, reconciler, lastApplyTime';
    is_deeply [ sort keys %$schema ], [ qw(spec status) ], 'and nothing else at the top';
};

subtest 'every field OCP::ClusterObject writes is declared (an undeclared one is pruned without a word)' => sub {
    my @written = written_paths();
    ok scalar(@written) >= 10, 'the writers were exercised: '.scalar(@written).' paths';
    for my $path (@written) {
        ok declared($schema->{ $path->[0] }, @{$path}[ 1 .. $#$path ]), 'declared: '.join('.', @$path);
    }
    # The control: an invented field is not declared, so the check can fail.
    ok !declared($schema->{status}, 'phase'), 'control: status.phase is not declared';
    ok !declared($schema->{spec},   'release', 'channel'), 'control: spec.release.channel is not declared';
};

subtest 'the one-per-cluster rule matches the name ClusterObject uses' => sub {
    my ($rule) = @{ $crd->{spec}{versions}[0]{schema}{openAPIV3Schema}{'x-kubernetes-validations'} // [] };
    ok $rule, 'a validation rule on the root';
    like $rule->{rule}, qr/\Aself\.metadata\.name == '\Q$OCP::ClusterObject::NAME\E'\z/,
        'it admits the name OCP::ClusterObject writes';
    is_deeply $v1->{schema}{openAPIV3Schema}{required}, ['spec'], 'spec is required, status is not';
};

subtest 'the kustomization applies the CRD' => sub {
    my $k = YAML::XS::LoadFile('share/robocop/kustomization.yaml');
    ok scalar(grep { $_ eq 'crds/ocpcluster.yaml' } @{ $k->{resources} }), 'crds/ocpcluster.yaml is a resource';
    my %index = map { $k->{resources}[$_] => $_ } 0 .. $#{ $k->{resources} };
    ok $index{'crds/ocpcluster.yaml'} < $index{'rbac.yaml'}, 'before rbac.yaml and the Deployment';
};

#### 3. RBAC

subtest 'robocop reads the OCPCluster and cannot write it' => sub {
    my ($role) = grep { ($_->{kind} // '') eq 'ClusterRole' && $_->{metadata}{name} eq 'robocop' }
        YAML::XS::LoadFile('share/robocop/rbac.yaml');
    ok $role, 'the robocop ClusterRole is there';

    # Every rule that can touch ocpclusters, directly or through a wildcard.
    my @touching = grep {
        my $r = $_;
        (grep { $_ eq 'ocp.internal' || $_ eq '*' } @{ $r->{apiGroups} // [] })
            && (grep { /\A(?:ocpclusters(?:\/.*)?|\*)\z/ } @{ $r->{resources} // [] })
    } @{ $role->{rules} };
    is scalar(@touching), 1, 'one rule names ocpclusters';
    is_deeply [ sort @{ $touching[0]{verbs} } ], [ qw(get list watch) ], 'get, list, watch';
    is_deeply $touching[0]{resources}, ['ocpclusters'], 'on the object only, no ocpclusters/status, no wildcard';

    my %verb = map { $_ => 1 } map { @{ $_->{verbs} } } @touching;
    ok !$verb{$_}, "no $_ verb" for qw(create update patch delete deletecollection *);
};

done_testing;

#### the writers, exercised against a recording fake

# Every path ClusterObject sends, as [ 'spec'|'status', key, key, ... ]: the
# spec from spec_for, the status from each status writer, through the one fake.
sub written_paths {
    my $fake = Local::Api->new;
    my $dir  = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(YAML::XS::Dump({
        name => 'lab', control_planes => [ { provider => 'ssh', tls_san => ['b.example', 'a.example'] } ],
    }));
    my $config = OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
    no warnings 'redefine';
    local *OCP::Versions::get_versions = sub { { components => { cilium => '1.20.0', registry => '3.0.0' } } };
    my $object = OCP::ClusterObject->new(api => $fake);

    my @sent = ({ spec => $object->spec_for($config) });
    $object->set_hash(registry => 'abc');
    $object->forget_hash('registry');
    $object->stamp_release;
    $object->set_component(cilium => '1.20.0');
    push @sent, { status => $_->{status} } for @{ $fake->{status_writes} };
    return map { my ($top, $body) = %$_; paths($top, $body) } @sent;
}

# Leaf paths of a struct; a map under a declared map keeps its keys in the path.
sub paths {
    my ($top, $node) = @_;
    my @out;
    my $walk; $walk = sub {
        my ($n, @at) = @_;
        if (ref $n eq 'HASH' && %$n) { $walk->($n->{$_}, @at, $_) for sort keys %$n }
        else                         { push @out, [ $top, @at ] }
    };
    $walk->($node);
    return @out;
}

package Local::Api;
sub new { bless { status_writes => [] }, shift }
sub patch_status {
    my ($self, $kind, %a) = @_;
    push @{ $self->{status_writes} }, { kind => $kind, status => $a{patch}{status} };
    return 1;
}
