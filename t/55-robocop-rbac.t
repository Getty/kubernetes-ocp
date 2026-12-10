#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use Path::Tiny qw(path);
use YAML::XS ();

#
# robocop's ClusterRole against the calls robocop actually makes.
#
# The role granted core `nodes` only get/list/watch/patch/update, while
# OCP::Node::teardown deletes the Node object. Under robocop that call came
# back 403 -- and because it sat in a bare eval whose result nobody looked at,
# teardown returned 1 anyway: the OCPNode CR gone, the Node object left behind
# as NotReady, nothing in the log. The same shape as the api-version defect in
# k21, one layer further out (k35).
#
# So this file is deliberately not a restatement of the YAML. The verbs
# required on core `nodes` are DERIVED from lib/OCP/Node.pm: every call whose
# argument 0 is 'Node' is mapped to the verb it needs, and an unknown call
# shape fails loudly rather than being skipped. Grant and code can only drift
# apart by making this test red.
#

my $root  = path(__FILE__)->parent->parent;
my $rbac  = $root->child('share/robocop/rbac.yaml');
my $nodes = $root->child('lib/OCP/Node.pm');

plan skip_all => 'share/robocop/rbac.yaml not found' unless -f $rbac;

# Parse it the way OCP::Cmd::DeployRobocop does: multi-document LoadFile, then
# ensure() per document. A manifest this test can read is a manifest deploy can
# apply.
my @docs = YAML::XS::LoadFile($rbac->stringify);

my ($role) = grep {
    ref $_ eq 'HASH'
        && ($_->{kind} // '') eq 'ClusterRole'
        && ($_->{metadata}{name} // '') eq 'robocop'
} @docs;

ok $role, 'share/robocop/rbac.yaml parses and carries a ClusterRole named robocop'
    or BAIL_OUT('no ClusterRole to check');

# rules -> { "apiGroup/resource" => { verb => 1 } }
my %granted;
for my $rule (@{ $role->{rules} // [] }) {
    for my $group (@{ $rule->{apiGroups} // [] }) {
        for my $res (@{ $rule->{resources} // [] }) {
            $granted{"$group/$res"}{$_} = 1 for @{ $rule->{verbs} // [] };
        }
    }
}

sub granted_ok {
    my ($key, $verb, $why) = @_;
    ok $granted{$key} && $granted{$key}{$verb}, "$key: $verb -- $why"
        or diag "granted verbs on $key: "
            . join(', ', sort keys %{ $granted{$key} // {} });
}

subtest 'the verbs OCP::Node needs on core nodes are all granted' => sub {
    # Which method needs which verb. _delete_object is in here because it is
    # the seam teardown deletes through -- the whole point of the ticket is
    # that this call needs a grant the role did not have.
    my %verb_for = (
        get           => 'get',
        list          => 'list',
        patch         => 'patch',
        update        => 'update',
        delete        => 'delete',
        _delete_object => 'delete',
    );

    my $src = $nodes->slurp_utf8;
    my %needed;
    for my $line (split /\n/, $src) {
        next if $line =~ /^\s*#/;
        while ($line =~ /->(\w+)\(\s*'Node'/g) {
            my $method = $1;
            my $verb   = $verb_for{$method};
            ok $verb, "OCP::Node calls ->$method('Node', ...) -- known verb mapping"
                or diag "unmapped call shape: ->$method('Node', ...) "
                      . "-- add it to \%verb_for and grant its verb";
            $needed{$verb} = $method if $verb;
        }
    }

    ok scalar(keys %needed), 'found calls against core Node in lib/OCP/Node.pm';

    for my $verb (sort keys %needed) {
        granted_ok('/nodes', $verb, "OCP::Node calls ->$needed{$verb}('Node', ...)");
    }

    # Stated separately as well: this is the grant the ticket is about, and it
    # must not be reachable only through the derivation above.
    granted_ok('/nodes', 'delete',
        'teardown deletes the Node object after the server is gone');
};

subtest 'the rest of the robocop call path is covered too' => sub {
    # One line per call site found in the robocop path
    # (OCP::Robocop::Controller -> OCP::Node -> OCP::Provider).
    my @required = (
        [ 'ocp.internal/ocpnodes', 'list',   'Controller::list_ocp_nodes' ],
        [ 'ocp.internal/ocpnodes', 'get',    'OCP::Node::_get_cr' ],
        [ 'ocp.internal/ocpnodes', 'update', 'OCP::Node::_put_cr (lease)' ],
        [ 'ocp.internal/ocpnodes', 'delete', 'OCP::Node::teardown' ],
        [ 'ocp.internal/ocpnodes/status', 'patch',
            'OCP::Node::_patch_status via OCP::K8s::patch_status' ],
        [ 'ocp.internal/ocpnodeproviders', 'get',
            'Controller::_on_node_event loads the provider CR' ],
        # k179: robocop runs OCP::Node::teardown on a deleted OCPNode.
        [ '/pods', 'list',
            'OCP::Node::_pods_to_drain lists the pods on the node' ],
        [ '/pods', 'get',
            'OCP::Node::_lease_holder_gone asks whether the lease holder\'s pod exists (k232)' ],
        [ '/pods/eviction', 'create',
            'OCP::Node::_drain evicts through OCP::K8s::evict' ],
        [ 'ocp.internal/ocpnodes', 'patch',
            'Controller::_ensure_finalizer adds the teardown finalizer' ],
        [ '/nodes', 'patch', 'OCP::Node::_cordon' ],
    );

    granted_ok(@$_) for @required;
};

subtest 'the role stays namespaced to what OCP owns' => sub {
    # A ClusterRole is cluster-wide by definition; the guard that matters is
    # that nobody widens it to a wildcard while fixing a missing verb.
    my @wild = grep { $granted{$_}{'*'} } sort keys %granted;
    is_deeply \@wild, [], 'no resource is granted the * verb'
        or diag "wildcard verbs on: @wild";

    my @all_res = grep { m{/\*$} } sort keys %granted;
    is_deeply \@all_res, [], 'no apiGroup is granted * as a resource'
        or diag "wildcard resources: @all_res";
};

#
# k497: Secrets are not the ClusterRole's. robocop's one Secret read is
# OCP::Provider::from_cr (the provider's token Secret, by name, in the
# provider CR's namespace -- ocp-system, where the controller watches), so the
# grant is a Role in ocp-system with get only, bound to the robocop
# ServiceAccount -- and it lives in a file the in-cluster deploy applies.
#
subtest 'in-cluster robocop: Secrets only in ocp-system, get only (k497)' => sub {
    my @cluster_secrets = grep { m{/secrets(?:/|$)} || m{/\*$} } keys %granted;
    is_deeply \@cluster_secrets, [], 'the ClusterRole names no secrets'
        or diag "cluster-wide: @cluster_secrets";

    my ($r) = grep {
        ref $_ eq 'HASH' && ($_->{kind} // '') eq 'Role'
            && ($_->{metadata}{name} // '') eq 'robocop'
    } @docs;
    ok $r, 'rbac.yaml carries a Role named robocop' or return;
    is $r->{metadata}{namespace}, 'ocp-system', 'the Role is in ocp-system';

    my %role_grants;
    for my $rule (@{ $r->{rules} // [] }) {
        for my $g (@{ $rule->{apiGroups} // [] }) {
            for my $res (@{ $rule->{resources} // [] }) {
                my $key = "$g/$res" . ($rule->{resourceNames} ? '@' . join(',', @{ $rule->{resourceNames} }) : '');
                ok !$role_grants{$key}, "$key is granted in one rule only";
                $role_grants{$key} = [ sort @{ $rule->{verbs} // [] } ];
            }
        }
    }
    is_deeply \%role_grants, { '/secrets' => ['get'] },
        'the Role grants exactly get on secrets: OCP::Provider::from_cr reads the token Secret'
        or diag explain \%role_grants;

    my ($b) = grep {
        ref $_ eq 'HASH' && ($_->{kind} // '') eq 'RoleBinding'
            && ($_->{metadata}{name} // '') eq 'robocop'
    } @docs;
    ok $b, 'rbac.yaml carries a RoleBinding named robocop' or return;
    is $b->{metadata}{namespace}, 'ocp-system', 'the RoleBinding is in ocp-system';
    is_deeply $b->{roleRef},
        { apiGroup => 'rbac.authorization.k8s.io', kind => 'Role', name => 'robocop' },
        'it binds Role/robocop';
    is_deeply $b->{subjects},
        [ { kind => 'ServiceAccount', name => 'robocop', namespace => 'ocp-system' } ],
        'to the robocop ServiceAccount, and only it';

    # The same file set OCP::Cmd::DeployRobocop::_apply_manifests and
    # OCP::Cmd::Apply::CR::ensure_robocop apply: the direct children of
    # share/robocop/, kustomization.yaml aside. A Role the deploy never
    # applies would leave robocop without its token read.
    my %deployed = map { ("$_->{kind}/" . ($_->{metadata}{namespace} // '') . "/$_->{metadata}{name}") => 1 }
        grep { ref $_ eq 'HASH' && $_->{kind} && $_->{metadata}{name} }
        map { YAML::XS::LoadFile($_->stringify) }
        grep { $_->basename ne 'kustomization.yaml' }
        $root->child('share/robocop')->children(qr/\.ya?ml$/);
    ok $deployed{$_}, "the in-cluster deploy applies $_"
        for 'Role/ocp-system/robocop', 'RoleBinding/ocp-system/robocop';

    my $k = YAML::XS::LoadFile($root->child('share/robocop/kustomization.yaml')->stringify);
    ok scalar(grep { $_ eq 'rbac.yaml' } @{ $k->{resources} // [] }),
        'kustomization.yaml lists rbac.yaml, where the Role lives';
};

#
# k482: the OCPCluster spec carries distribution and podCidr, so a robocop
# outside the cluster can read them where the in-cluster one gets
# OCP_DISTRIBUTION / OCP_POD_CIDR. Read through OCP::Drift->shipped_ocp_crds,
# the path apply and drift take, not by file name.
#
subtest 'OCPCluster spec declares distribution and podCidr (k482)' => sub {
    require OCP::Config;
    require OCP::Drift;
    local $ENV{OCP_SHARE_DIR} = $root->child('share')->stringify;

    my ($crd) = grep { ($_->{metadata}{name} // '') eq 'ocpclusters.ocp.internal' }
        OCP::Drift->shipped_ocp_crds;
    ok $crd, 'the shipped CRDs include ocpclusters.ocp.internal'
        or return;

    my $schema = $crd->{spec}{versions}[0]{schema}{openAPIV3Schema};
    my $spec   = $schema->{properties}{spec};

    is $spec->{properties}{distribution}{type}, 'string', 'spec.distribution is a string';
    is_deeply [ sort @{ $spec->{properties}{distribution}{enum} // [] } ],
        [ sort @OCP::Config::DISTRIBUTIONS ],
        'spec.distribution enum is exactly @OCP::Config::DISTRIBUTIONS';
    is $spec->{properties}{podCidr}{type}, 'string', 'spec.podCidr is a string';

    # Additive: an object written by an older ocp (neither field) stays valid.
    my %required = map { $_ => 1 } @{ $spec->{required} // [] };
    ok !$required{distribution}, 'spec.distribution is optional';
    ok !$required{podCidr},      'spec.podCidr is optional';
};

#
# k482: the RBAC an external robocop gets. Unlike the in-cluster role above,
# this file is held to exactly its verbs: everything it grants travels in a
# kubeconfig off the cluster, so a grant added here must be added to this
# list on purpose.
#
my $ext = $root->child('share/robocop/external/rbac.yaml');

subtest 'external robocop RBAC: parses, names its objects (k482)' => sub {
    ok -f $ext, 'share/robocop/external/rbac.yaml exists' or return;
    my @ext_docs = YAML::XS::LoadFile($ext->stringify);
    my %by = map { ("$_->{kind}/" . ($_->{metadata}{namespace} // '') . "/$_->{metadata}{name}") => $_ }
        grep { ref $_ eq 'HASH' && $_->{kind} } @ext_docs;

    is_deeply [ sort keys %by ], [ sort(
        'Namespace//ocp-system',
        'ServiceAccount/ocp-system/robocop-external',
        'ClusterRole//robocop-external',
        'ClusterRoleBinding//robocop-external',
        'Role/ocp-system/robocop-external',
        'RoleBinding/ocp-system/robocop-external',
        'Secret/ocp-system/robocop-external-token',
    ) ], 'exactly the expected objects';

    for my $b ('ClusterRoleBinding//robocop-external', 'RoleBinding/ocp-system/robocop-external') {
        my $kind = $b =~ /^Cluster/ ? 'ClusterRole' : 'Role';
        is_deeply $by{$b}{roleRef},
            { apiGroup => 'rbac.authorization.k8s.io', kind => $kind, name => 'robocop-external' },
            "$b binds $kind/robocop-external";
        is_deeply $by{$b}{subjects},
            [ { kind => 'ServiceAccount', name => 'robocop-external', namespace => 'ocp-system' } ],
            "$b binds the robocop-external ServiceAccount, and only it";
    }

    my $tok = $by{'Secret/ocp-system/robocop-external-token'};
    is $tok->{type}, 'kubernetes.io/service-account-token', 'token Secret is a service-account-token';
    is $tok->{metadata}{annotations}{'kubernetes.io/service-account.name'}, 'robocop-external',
        'token Secret names the ServiceAccount';

    # The in-cluster deploy (deploy-robocop, apply's ensure_robocop) reads
    # only the direct children of share/robocop/; the external objects must
    # not reach a cluster that runs robocop inside.
    # Same glob as OCP::Cmd::DeployRobocop::_apply_manifests and
    # OCP::Cmd::Apply::CR::ensure_robocop.
    my @in_cluster = grep { ref $_ eq 'HASH' }
        map { YAML::XS::LoadFile($_->stringify) }
        $root->child('share/robocop')->children(qr/\.ya?ml$/);
    my @leaked = grep { ($_->{metadata}{name} // '') =~ /^robocop-external/ } @in_cluster;
    is scalar(@leaked), 0,
        'no robocop-external object is among the files the in-cluster deploy applies';
};

subtest 'external robocop RBAC: exactly the listed verbs, no cluster-wide secrets (k482)' => sub {
    my @ext_docs = YAML::XS::LoadFile($ext->stringify);

    # "Kind: group/resource[@name,...]" => [ sorted verbs ]
    my %got;
    for my $doc (grep { ref $_ eq 'HASH' && ($_->{kind} // '') =~ /^(?:Cluster)?Role$/ } @ext_docs) {
        for my $rule (@{ $doc->{rules} // [] }) {
            my $names = $rule->{resourceNames} ? '@' . join(',', @{ $rule->{resourceNames} }) : '';
            for my $g (@{ $rule->{apiGroups} }) {
                for my $r (@{ $rule->{resources} }) {
                    my $key = "$doc->{kind}: $g/$r$names";
                    ok !$got{$key}, "$key is granted in one rule only";
                    $got{$key} = [ sort @{ $rule->{verbs} } ];
                }
            }
        }
    }

    my %want = (
        # k499: what bundle mode calls, nothing more -- no ocpnodes create,
        # no nodes watch/update, no list/watch on providers or the cluster
        # object.
        'ClusterRole: ocp.internal/ocpnodes'
            => [ sort qw(get list watch update patch delete) ],
        'ClusterRole: ocp.internal/ocpnodes/status'  => [ sort qw(get update patch) ],
        'ClusterRole: ocp.internal/ocpnodeproviders' => [ 'get' ],
        'ClusterRole: ocp.internal/ocpclusters'      => [ 'get' ],
        'ClusterRole: /nodes'
            => [ sort qw(get list patch delete) ],
        'ClusterRole: /pods'                         => [ sort qw(get list) ],
        'ClusterRole: /pods/eviction'                => [ 'create' ],
        'Role: /secrets'                             => [ 'get' ],
        'Role: coordination.k8s.io/leases@robocop-external' => [ sort qw(get update) ],
    );
    is_deeply \%got, \%want, 'external robocop gets exactly the listed grants'
        or diag explain \%got;

    # No create on leases, in any rule, named or not: RBAC cannot narrow
    # create to a name, so the token could make any Lease in ocp-system (the
    # ocp-run lock, k481). `ocp robocop bundle` creates robocop-external with
    # the admin kubeconfig.
    my @lease_create = grep {
        m{^(?:Cluster)?Role: coordination\.k8s\.io/leases(?:@|$)}
            && grep { $_ eq 'create' || $_ eq '*' } @{ $got{$_} }
    } keys %got;
    is_deeply \@lease_create, [], 'no create on leases (bundle creates the liveness Lease)';
    my @unnamed_leases = grep { m{^(?:Cluster)?Role: coordination\.k8s\.io/leases$} } keys %got;
    is_deeply \@unnamed_leases, [], 'every leases grant is held to resourceNames';

    # The point of the namespaced Role: no Secret outside ocp-system, and no
    # list/watch inside it -- the same shape the in-cluster role has since
    # k497.
    my @cluster_secrets = grep { /^ClusterRole: [^\/]*\/secrets/ } keys %got;
    is_deeply \@cluster_secrets, [], 'the ClusterRole names no secrets';

    my ($role) = grep { ref $_ eq 'HASH' && ($_->{kind} // '') eq 'Role' } @ext_docs;
    is $role->{metadata}{namespace}, 'ocp-system', 'the secrets grant is namespaced to ocp-system';

    my @wild = grep { grep { $_ eq '*' } @{ $got{$_} } } keys %got;
    is_deeply \@wild, [], 'no * verb';
    my @wild_res = grep { m{/\*} } keys %got;
    is_deeply \@wild_res, [], 'no * resource';
};

done_testing;
