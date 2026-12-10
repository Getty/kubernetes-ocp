#!/usr/bin/env perl
# karr k480 -- OCP::ClusterObject: the one reader and writer of the OCPCluster
# object (ocp-system/cluster), what the cluster became.
#
# The spec/status split is the architecture (ADR 0004, 0009): the spec is what a
# run aims for and goes out as a Server-Side Apply; the status is what was
# rolled out and may only go through the /status subresource, because the API
# server drops a status stanza in any other write and still answers 2xx. So the
# claims here are about which call carried which value:
#
#   1. read: only a 404 is "no object"; any other failure dies with its cause;
#      hashes is {} when there is no object (or no usable hashes)
#   2. ensure_spec: one Server-Side Apply (fieldManager ocp, force), the spec
#      from spec_for, no status key in the body; dies on the API's 404 (no CRD);
#      spec_for mirrors kubernetes.dist and network.pod_cidr (k482)
#   3. every status writer goes through OCP::K8s->patch_status, with
#      reconciler: cli, and through nothing else; and no other module of lib/
#      or bin/ writes the OCPCluster status
#   4. set_hash, forget_hash, stamp_release, set_component: what lands where,
#      the merge-patch semantics the object relies on, and a write without the
#      object dies
#   5. set_control_planes: status.controlPlanes and status.apiServer.tlsSans
#      in one write after a read, and no write when the object holds them
#      already (k480 step 6)
#
# The migration (adopt_local) is t/478-cluster-object-adopt-local.t.
#
# Network-free and cluster-free: an inline fake api that keeps the object and
# records every call.

use strict;
use warnings;
use Test::More;

use File::Temp qw(tempdir);
use JSON::MaybeXS ();
use Path::Tiny qw(path);
use POSIX ();
use Storable qw(dclone);
use Time::Piece ();
use YAML::XS ();

use lib 'lib';

use OCP;
use OCP::ClusterObject;
use OCP::Config;
use OCP::Versions;

# One-line causes carry no source location; keep the endpoint out of them.
use OCP::ErrorLine;
OCP::ErrorLine::set_cluster_endpoint(undef);

#### the fake api

package FakeResponse {
    sub new     { my ($c, $status, $content) = @_; bless { status => $status, content => $content }, $c }
    sub status  { $_[0]{status} }
    sub content { $_[0]{content} }
}

package FakeList { sub new { my ($c, @i) = @_; bless { items => \@i }, $c } sub items { $_[0]{items} } }

package FakeK8s { sub new { bless {}, shift } sub object_to_struct { $_[1] } }

# Keeps the OCPCluster the way the API server would: a Server-Side Apply
# writes spec (and drops status), patch_status merge-patches status (undef
# removes a key, a list is replaced whole) and nothing else writes it.
# Options: object (what is there), get_fail / apply_status / patch_fail (what
# the API answers), drop_status (a write the API accepted and discarded).
package FakeApi {
    sub new {
        my ($c, %a) = @_;
        return bless { calls => [], status_writes => [], applies => [], object => undef, %a }, $c;
    }
    sub k8s { FakeK8s->new }
    sub expand_class { undef }
    sub get {
        my ($self, $kind, $name, %a) = @_;
        push @{ $self->{calls} }, [ 'get', $kind, $name, \%a ];
        die $self->{get_fail} if $self->{get_fail};
        return Storable::dclone($self->{object}) if $kind eq 'OCPCluster' && $self->{object};
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub list {
        my ($self, $kind, %a) = @_;
        push @{ $self->{calls} }, [ 'list', $kind, \%a ];
        die $self->{list_fail} if $self->{list_fail};
        return FakeList->new(@{ $self->{ocpnodes} // [] });
    }
    sub _request {
        my ($self, $method, $path, $body, %opts) = @_;
        push @{ $self->{calls} }, [ 'request', $method, $path ];
        push @{ $self->{applies} }, { method => $method, path => $path, body => $body, opts => \%opts };
        my $status = $self->{apply_status} // 200;
        return FakeResponse->new($status, '{"kind":"Status","reason":"NotFound"}') if $status >= 400;
        $self->{object} = { %{ $self->{object} // {} },
            apiVersion => $body->{apiVersion}, kind => $body->{kind}, metadata => $body->{metadata},
            spec => Storable::dclone($body->{spec}) };
        return FakeResponse->new($status, '{}');
    }
    # Kubernetes::REST 1.107's signature, unpacked strictly: Kind positional,
    # payload under 'patch'.
    sub patch_status {
        my ($self, $kind, @rest) = @_;
        die "patch_status: argument 0 must be a Kind\n" if ref $kind || !defined $kind || $kind !~ /\A[A-Z]\w+\z/;
        die "patch_status: odd number of named arguments after the Kind\n" if @rest % 2;
        my %a = @rest;
        die "patch_status requires 'patch' parameter\n" unless ref $a{patch} eq 'HASH';
        push @{ $self->{calls} }, [ 'patch_status', $kind, $a{name} ];
        push @{ $self->{status_writes} }, { kind => $kind, name => $a{name}, namespace => $a{namespace},
                                            status => Storable::dclone($a{patch}{status}) };
        die $self->{patch_fail} if $self->{patch_fail};
        die "Kubernetes API error (patch_status $kind): 404 NotFound\n" unless $self->{object};
        return 1 if $self->{drop_status};
        merge($self->{object}{status} //= {}, $a{patch}{status});
        return 1;
    }
    # The writes this fake must never see: any of them would carry a status
    # the API server drops (ADR 0009).
    for my $m (qw(ensure update patch create)) {
        no strict 'refs';
        *{$m} = sub { push @{ $_[0]{calls} }, [ $m ]; die "FakeApi: $m is not a status writer\n" };
    }
    sub merge {
        my ($into, $patch) = @_;
        for my $k (keys %$patch) {
            if    (!defined $patch->{$k})                         { delete $into->{$k} }
            elsif (ref $patch->{$k} eq 'HASH')                    { merge($into->{$k} = ref $into->{$k} eq 'HASH' ? $into->{$k} : {}, $patch->{$k}) }
            else                                                  { $into->{$k} = $patch->{$k} }
        }
    }
}

package main;

# A project dir with an ocp.yaml, as OCP::Config reads it.
sub config_for {
    my (%spec) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(YAML::XS::Dump({ name => 'lab', %spec }));
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

sub object_with { { apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
                    metadata => { name => 'cluster', namespace => 'ocp-system' }, @_ } }

sub cluster { my $api = FakeApi->new(@_); return ($api, OCP::ClusterObject->new(api => $api)) }

# The pins of a made-up release, with one non-scalar entry: spec_for keeps
# scalars only.
no warnings 'redefine';
local *OCP::Versions::get_versions = sub {
    return { components => { cilium => '1.20.0', registry => '3.0.0', nested => { not => 'a pin' } } };
};
use warnings 'redefine';

#### 1. read

subtest 'read: a 404 is no object, nothing more' => sub {
    my ($api, $object) = cluster();
    is $object->read, undef, 'no object: nothing';
    is_deeply $api->{calls}, [ [ 'get', 'OCPCluster', 'cluster', { namespace => 'ocp-system' } ] ],
        'one typed get of OCPCluster cluster in ocp-system';
};

subtest 'read: the object as a plain struct' => sub {
    my ($api, $object) = cluster(object => object_with(status => { hashes => { registry => 'abc' } }));
    is_deeply $object->read->{status}, { hashes => { registry => 'abc' } }, 'status as stored';
};

for my $case (
    [ '403', "Kubernetes API error (get OCPCluster): 403 Forbidden: forbidden\n", qr/403/ ],
    [ '500', "Kubernetes API error (get OCPCluster): 500 InternalError\n",        qr/500/ ],
    [ 'a transport failure', "connect: Connection refused\n",                      qr/Connection refused/ ],
) {
    my ($what, $fail, $cause) = @$case;
    subtest "read: $what dies with its cause, it is not 'no object'" => sub {
        my ($api, $object) = cluster(get_fail => $fail);
        my $got = eval { $object->read; 1 } ? undef : "$@";
        like $got, qr/\Acould not read OCPCluster ocp-system\/cluster: /, 'says what it could not read';
        like $got, $cause, 'with the cause';
        my $h = eval { $object->hashes; 1 } ? undef : "$@";
        like $h, qr/\Acould not read OCPCluster ocp-system\/cluster: .*$cause/, 'hashes dies the same way, it is not {}';
    };
}

subtest 'hashes' => sub {
    my ($api, $object) = cluster();
    is_deeply $object->hashes, {}, 'no object: {}';

    ($api, $object) = cluster(object => object_with());
    is_deeply $object->hashes, {}, 'an object without status: {}';

    ($api, $object) = cluster(object => object_with(status => { hashes => 'garbage' }));
    is_deeply $object->hashes, {}, 'hashes that is no map: {}';

    ($api, $object) = cluster(object => object_with(status => { hashes => { registry => 'abc', cilium => '1.20.0' } }));
    is_deeply $object->hashes, { registry => 'abc', cilium => '1.20.0' }, 'the recorded hashes by component';
};

#### 2. ensure_spec

subtest 'spec_for: what this run aims for' => sub {
    my (undef, $object) = cluster();
    my $config = config_for(control_planes => [
        { provider => 'ssh', tls_san => [ 'b.example', 'a.example', 'b.example' ] },
        { provider => 'ssh', tls_san => [ 'c.example', 'a.example', '' ] },
    ]);
    is_deeply $object->spec_for($config), {
        clusterName  => 'lab',
        distribution => 'rke2',
        podCidr      => $OCP::Config::DEFAULT_POD_CIDR,
        registry     => { cache => '', upstream => '', name => 'ocp.internal' },
        release      => { ocpVersion => ''.OCP->VERSION, pins => { cilium => '1.20.0', registry => '3.0.0' } },
        tlsSans      => [ qw(a.example b.example c.example) ],
    }, 'clusterName, distribution, podCidr and registry (defaults), release.ocpVersion, release.pins (scalars only), tlsSans sorted and de-duplicated';

    is_deeply $object->spec_for(config_for())->{tlsSans}, [], 'no tls_san: an empty list, not absent';

    # k482: an external robocop reads distribution and podCidr from the object,
    # so they mirror ocp.yaml, not the defaults.
    my $set = $object->spec_for(config_for(
        kubernetes => { dist => 'k3s' }, network => { pod_cidr => '10.100.0.0/16' },
    ));
    is $set->{distribution}, 'k3s',           'distribution: kubernetes.dist from ocp.yaml';
    is $set->{podCidr},      '10.100.0.0/16', 'podCidr: network.pod_cidr from ocp.yaml';

    # Both refuse what validate() refuses, as their accessors do: no spec
    # written from an ocp.yaml that would not validate.
    ok !eval { $object->spec_for(config_for(kubernetes => { dist => 'rke3' })); 1 }, 'an unknown dist: refused';
    ok !eval { $object->spec_for(config_for(network => { pod_cidr => 'nope' })); 1 }, 'a pod_cidr that is no CIDR: refused';
};

subtest 'ensure_spec: one Server-Side Apply, spec only' => sub {
    my ($api, $object) = cluster();
    my $config = config_for(control_planes => [ { provider => 'ssh', tls_san => ['z.example', 'y.example'] } ]);
    is $object->ensure_spec($config), undef, 'returns nothing';

    is scalar(@{ $api->{applies} }), 1, 'one write';
    my ($w) = @{ $api->{applies} };
    is $w->{method}, 'PATCH', 'PATCH';
    is $w->{path}, '/apis/ocp.internal/v1/namespaces/ocp-system/ocpclusters/cluster', 'the object path';
    is $w->{opts}{content_type}, 'application/apply-patch+yaml', 'Server-Side Apply';
    is_deeply $w->{opts}{parameters}, { fieldManager => 'ocp', force => 'true' }, 'fieldManager ocp, forced';
    is_deeply [ sort keys %{ $w->{body} } ], [ qw(apiVersion kind metadata spec) ],
        'the body names no status: the API server would drop it without a word';
    is_deeply $w->{body}{metadata}, { name => 'cluster', namespace => 'ocp-system' }, 'metadata';
    is $w->{body}{apiVersion}.' '.$w->{body}{kind}, 'ocp.internal/v1 OCPCluster', 'apiVersion and kind';
    is_deeply $w->{body}{spec}, $object->spec_for($config), 'the spec is spec_for';
    is_deeply $w->{body}{spec}{tlsSans}, [ qw(y.example z.example) ], 'sorted tlsSans on the wire';
    is_deeply $api->{status_writes}, [], 'and no status write: ensure_spec writes no status';
};

subtest 'ensure_spec dies on the API 404 (no CRD)' => sub {
    my ($api, $object) = cluster(apply_status => 404);
    my $err = eval { $object->ensure_spec(config_for()); 1 } ? '' : "$@";
    like $err, qr/\Aapply OCPCluster\/cluster failed: HTTP 404/, 'dies with the API answer';
    is $api->{object}, undef, 'nothing was created';
};

#### 3. the one status path

my @WRITERS = (
    [ set_hash       => sub { $_[0]->set_hash(registry => 'abc') } ],
    [ forget_hash    => sub { $_[0]->forget_hash('registry') } ],
    [ stamp_release  => sub { $_[0]->stamp_release('9.9.9') } ],
    [ set_component  => sub { $_[0]->set_component(cilium => '1.20.0') } ],
    [ patch_status   => sub { $_[0]->patch_status(apiServer => { tlsSans => ['a'] }) } ],
);

for my $w (@WRITERS) {
    my ($name, $run) = @$w;
    subtest "$name: through OCP::K8s->patch_status, as the cli, and nothing else" => sub {
        my ($api, $object) = cluster(object => object_with(status => { hashes => { registry => 'old' } }));
        $run->($object);
        is scalar(@{ $api->{status_writes} }), 1, 'one status write';
        my ($s) = @{ $api->{status_writes} };
        is_deeply [ @$s{qw(kind name namespace)} ], [ qw(OCPCluster cluster ocp-system) ], 'OCPCluster ocp-system/cluster';
        is $s->{status}{reconciler}, 'cli', 'reconciler: cli';
        is_deeply [ grep { $_->[0] ne 'patch_status' } @{ $api->{calls} } ], [],
            'no get, apply, ensure, update or patch: the /status subresource only';
        is_deeply $api->{applies}, [], 'no write to the main resource endpoint';
    };
}

subtest 'patch_status: nothing to write is an error, not an empty write' => sub {
    my ($api, $object) = cluster(object => object_with());
    my $err = eval { $object->patch_status; 1 } ? '' : "$@";
    like $err, qr/nothing to write/, 'dies';
    is_deeply $api->{status_writes}, [], 'and sent nothing';
};

subtest 'a failed status write dies; it is not swallowed' => sub {
    my ($api, $object) = cluster(object => object_with(), patch_fail => "Kubernetes API error (patch_status OCPCluster): 422 Invalid\n");
    my $err = eval { $object->set_hash(registry => 'abc'); 1 } ? '' : "$@";
    like $err, qr/422 Invalid/, 'the API answer reaches the caller';
};

# The invariant behind the one path (ADR 0009): nothing outside OCP::ClusterObject
# writes the OCPCluster status. Code is scanned with POD and comments removed.
subtest 'source scan: nothing else in lib/ or bin/ writes OCPCluster status' => sub {
    my %own = map { $_ => 1 } qw(lib/OCP/ClusterObject.pm lib/OCP/K8s/OCPCluster.pm lib/OCP/K8s.pm);
    my @pm = sort grep { /\.pm\z/ } keys %{ path('lib')->visit(sub { $_[1]{"$_[0]"} = 1 if $_[0]->is_file }, { recurse => 1 }) };
    my @files = ( (grep { $_->is_file } path('bin')->children), map { path($_) } @pm );
    ok scalar(@files) > 30, 'scanning '.scalar(@files).' files (the scan is not empty)';

    my @mentions;
    for my $f (@files) {
        my $code = code_of($f->slurp_utf8);
        push @mentions, "$f" if $code =~ /OCPCluster/ && !$own{"$f"};
    }
    is_deeply \@mentions, [], 'no other module names OCPCluster in code: ClusterObject is the one reader and writer';

    my $own = code_of(path('lib/OCP/ClusterObject.pm')->slurp_utf8);
    my @status_calls = $own =~ /(OCP::K8s->patch_status\b)/g;
    is scalar(@status_calls), 1, 'ClusterObject has exactly one status write';
    unlike $own, qr/(?:->|\b)(?:ensure|update|create)\s*\(/, 'and no ensure/update/create';
    unlike $own, qr/_request\(\s*'(?:PATCH|PUT|POST)'/, 'and no raw write of its own';
    my @requests = $own =~ /(server_side_apply\()/g;
    is scalar(@requests), 1, 'the only other write is the one Server-Side Apply of ensure_spec';

    # The control: a file that did write it would be found.
    like code_of("sub x { OCP::K8s->patch_status(\$api, kind => 'OCPCluster') } # OCPCluster\n=pod\n\nOCPCluster\n\n=cut\n"),
        qr/OCPCluster/, 'control: the scan sees OCPCluster in code';
    unlike code_of("# OCPCluster only in a comment\n=head1 X\n\nOCPCluster in POD\n\n=cut\n1;\n"), qr/OCPCluster/,
        'control: and ignores comments and POD';
};

sub code_of {
    my ($src) = @_;
    $src =~ s/^__END__.*//ms;
    $src =~ s/^=\w+.*?^=cut\s*$//gms;
    $src =~ s/^\s*#.*$//gm;
    return $src;
}

#### 4. the status writers

subtest 'set_hash: status.hashes.<component>' => sub {
    my ($api, $object) = cluster(object => object_with(status => { hashes => { cilium => '1.19.0' } }));
    $object->set_hash(registry => 'abc123');
    is_deeply $api->{status_writes}[0]{status}, { hashes => { registry => 'abc123' }, reconciler => 'cli' },
        'the one hash, as a string, and the reconciler';
    is_deeply $api->{object}{status}{hashes}, { cilium => '1.19.0', registry => 'abc123' },
        'merged: the other components keep their hash';
    ok !exists $api->{object}{spec}, 'a hash is status, not spec';

    $object->set_hash(registry => 7);
    is $api->{status_writes}[1]{status}{hashes}{registry}, '7', 'a number is sent as a string';

    for my $bad ([ undef, 'x' ], [ '', 'x' ], [ 'registry', undef ], [ 'registry', '' ]) {
        my $err = eval { $object->set_hash(@$bad); 1 } ? '' : "$@";
        like $err, qr/set_hash: component and hash required/, 'dies for ('.join(', ', map { defined $_ ? "'$_'" : 'undef' } @$bad).')';
    }
    is scalar(@{ $api->{status_writes} }), 2, 'and the bad calls wrote nothing';
};

subtest 'forget_hash: the key is gone, an unknown key is harmless' => sub {
    my ($api, $object) = cluster(object => object_with(status => { hashes => { registry => 'abc', cilium => '1.20.0' } }));
    $object->forget_hash('registry');
    ok exists $api->{status_writes}[0]{status}{hashes}{registry} && !defined $api->{status_writes}[0]{status}{hashes}{registry},
        'sent as undef (null in a merge patch removes the key)';
    is_deeply $api->{object}{status}{hashes}, { cilium => '1.20.0' }, 'registry is gone, cilium stays';

    my $before = dclone($api->{object});
    ok eval { $object->forget_hash('never-recorded'); 1 }, 'forgetting an unknown key does not die' or diag $@;
    is_deeply $api->{object}{status}{hashes}, $before->{status}{hashes}, 'and changes nothing';

    like(eval { $object->forget_hash(''); 1 } ? '' : "$@", qr/forget_hash: component required/, 'no component: dies');
    like(eval { $object->forget_hash(undef); 1 } ? '' : "$@", qr/forget_hash: component required/, 'undef component: dies');
};

subtest 'stamp_release: the release this ocp rolled out, and when' => sub {
    my ($api, $object) = cluster(object => object_with());
    $object->stamp_release;
    my $s = $api->{status_writes}[0]{status};
    is $s->{release}{ocpVersion}, ''.OCP->VERSION, 'the default version is this OCP';
    like $s->{lastApplyTime}, qr/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/, 'lastApplyTime is RFC 3339, UTC, to the second';
    is_deeply [ sort keys %$s ], [ qw(lastApplyTime reconciler release) ], 'and nothing else';
    is_deeply [ keys %{ $s->{release} } ], ['ocpVersion'], 'under release only ocpVersion: the components are not touched';

    $object->stamp_release('1.2.3');
    is $api->{status_writes}[1]{status}{release}{ocpVersion}, '1.2.3', 'an explicit version wins';
    is $api->{object}{status}{release}{ocpVersion}, '1.2.3', 'and is what the object holds';
};

subtest 'stamp_release: lastApplyTime is UTC whatever the local zone' => sub {
    # Five hours off UTC: a stamp taken from localtime, still ending in Z, would
    # be five hours away from the true time.
    my $tz = $ENV{TZ};
    $ENV{TZ} = 'XXX-5';
    POSIX::tzset();
    my ($api, $object) = cluster(object => object_with());
    my $t0 = time;
    $object->stamp_release;
    my $t1 = time;
    defined $tz ? ($ENV{TZ} = $tz) : delete $ENV{TZ};
    POSIX::tzset();
    my $stamp = $api->{status_writes}[0]{status}{lastApplyTime};
    my $at = Time::Piece->strptime($stamp, '%Y-%m-%dT%H:%M:%SZ')->epoch;
    cmp_ok $at, '>=', $t0 - 2, 'not before the call';
    cmp_ok $at, '<=', $t1 + 2, 'not after it';
};

subtest 'set_component: status.release.components.<component>' => sub {
    my ($api, $object) = cluster(object => object_with(status => { release => { ocpVersion => '0.9', components => { registry => '3.0.0' } } }));
    $object->set_component(cilium => '1.20.0');
    is_deeply $api->{status_writes}[0]{status}, { release => { components => { cilium => '1.20.0' } }, reconciler => 'cli' },
        'only that component, under release.components';
    is_deeply $api->{object}{status}{release}, { ocpVersion => '0.9', components => { registry => '3.0.0', cilium => '1.20.0' } },
        'merged: ocpVersion and the other components stay';

    for my $bad ([ undef, '1' ], [ '', '1' ], [ 'cilium', undef ], [ 'cilium', '' ]) {
        my $err = eval { $object->set_component(@$bad); 1 } ? '' : "$@";
        like $err, qr/set_component: component and version required/, 'dies for ('.join(', ', map { defined $_ ? "'$_'" : 'undef' } @$bad).')';
    }
    is scalar(@{ $api->{status_writes} }), 1, 'and the bad calls wrote nothing';
};

#### set_control_planes (k480 step 6): both lists, one write, none when unchanged

my @CPS  = ({ name => 'police1', address => '10.0.0.1' }, { name => 'police2', address => '10.0.0.2' });
my @SANS = ('10.0.0.2', 'api.example', '10.0.0.1', 'api.example', '');

subtest 'set_control_planes: status.controlPlanes and status.apiServer.tlsSans in one write' => sub {
    my ($api, $object) = cluster(object => object_with(status => { hashes => { registry => 'abc' } }));
    is $object->set_control_planes([@CPS], [@SANS]), 1, 'returns 1: written';
    is scalar(@{ $api->{status_writes} }), 1, 'one status write';
    is_deeply $api->{status_writes}[0]{status}, {
        controlPlanes => [ @CPS ],
        apiServer     => { tlsSans => [ '10.0.0.1', '10.0.0.2', 'api.example' ] },
        reconciler    => 'cli',
    }, 'the control planes in the order given, the list sorted, de-duplicated, without empty entries';
    is_deeply [ map { $_->[0] } @{ $api->{calls} } ], [ 'get', 'patch_status' ], 'read first, then the /status write';
    is_deeply $api->{object}{status}{hashes}, { registry => 'abc' }, 'the rest of the status stays';
    is_deeply $api->{applies}, [], 'nothing through the main resource';
};

subtest 'set_control_planes: the same lists again write nothing' => sub {
    my ($api, $object) = cluster(object => object_with());
    $object->set_control_planes([@CPS], [@SANS]);
    is $object->set_control_planes([ map { +{%$_} } @CPS ], [ reverse @SANS ]), 0, 'returns 0: unchanged';
    is scalar(@{ $api->{status_writes} }), 1, 'no second write';

    is $object->set_control_planes([ @CPS, { name => 'police3', address => '10.0.0.3' } ], [@SANS]), 1,
        'a control plane more: written';
    is $object->set_control_planes([ @CPS, { name => 'police3', address => '10.0.0.3' } ], [ @SANS, 'k8s.example' ]), 1,
        'a name more in the list: written';
    is_deeply $api->{object}{status}{apiServer}{tlsSans}, [ '10.0.0.1', '10.0.0.2', 'api.example', 'k8s.example' ],
        'the stored list is the last one';
    is $object->set_control_planes([@CPS], [ '10.0.0.1' ]), 1, 'shorter lists: written';
    is_deeply [ $api->{object}{status}{controlPlanes}, $api->{object}{status}{apiServer}{tlsSans} ],
        [ [@CPS], ['10.0.0.1'] ], 'and replace the longer ones whole';
};

subtest 'set_control_planes: a control plane without an address is kept by name' => sub {
    my ($api, $object) = cluster(object => object_with());
    $object->set_control_planes([ { name => 'police1', address => '' }, { name => 'police2', address => 7 } ], []);
    is_deeply $api->{object}{status}{controlPlanes}, [ { name => 'police1' }, { name => 'police2', address => '7' } ],
        'no empty address sent; a number as a string';
};

subtest 'set_control_planes: refused input writes nothing' => sub {
    my ($api, $object) = cluster(object => object_with());
    for my $bad ([ undef, [] ], [ [], undef ], [ {}, [] ], [ [ { address => '10.0.0.1' } ], [] ], [ [ 'police1' ], [] ]) {
        my $err = eval { $object->set_control_planes(@$bad); 1 } ? '' : "$@";
        like $err, qr/set_control_planes: /, 'dies';
    }
    is_deeply $api->{calls}, [], 'and asked the API nothing';
};

subtest 'set_control_planes: no object dies and creates none; a failed read or write dies with its cause' => sub {
    my ($api, $object) = cluster();
    like(eval { $object->set_control_planes([@CPS], [@SANS]); 1 } ? '' : "$@",
        qr/no OCPCluster ocp-system\/cluster to record the control planes in/, 'no object: dies');
    is_deeply $api->{status_writes}, [], 'nothing written';

    ($api, $object) = cluster(get_fail => "Kubernetes API error (get OCPCluster): 500 InternalError\n");
    like(eval { $object->set_control_planes([@CPS], [@SANS]); 1 } ? '' : "$@",
        qr/could not read OCPCluster ocp-system\/cluster: .*500/, 'a failed read dies with it');
    is_deeply $api->{status_writes}, [], 'and writes nothing blind';

    ($api, $object) = cluster(object => object_with(), patch_fail => "Kubernetes API error (patch_status OCPCluster): 422 Invalid\n");
    like(eval { $object->set_control_planes([@CPS], [@SANS]); 1 } ? '' : "$@", qr/422 Invalid/, 'a failed write dies with it');
};

subtest 'a list in a status write replaces the list whole' => sub {
    my ($api, $object) = cluster(object => object_with(status => { apiServer => { tlsSans => [ 'old1', 'old2' ] } }));
    $object->patch_status(apiServer => { tlsSans => ['new'] });
    is_deeply $api->{object}{status}{apiServer}{tlsSans}, ['new'], 'replaced, not appended';
};

subtest 'a status write without the object dies, and creates none' => sub {
    for my $w (@WRITERS) {
        my ($name, $run) = @$w;
        my ($api, $object) = cluster();
        my $err = eval { $run->($object); 1 } ? '' : "$@";
        like $err, qr/404/, "$name: dies with the API's 404";
        is $api->{object}, undef, "$name: and the object was not created by a status write";
    }
};

done_testing;
