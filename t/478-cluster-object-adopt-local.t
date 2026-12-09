#!/usr/bin/env perl
# karr k480 -- OCP::ClusterObject->adopt_local: the migration of a cluster
# deployed before the cluster object existed, whose state lived in
# .ocp/status.yaml and .ocp/deployed.yaml, into the OCPCluster status.
#
# The files are one checkout's copy of the cluster's state, and for a machine
# they can be the only record there is (`ocp destroy` needs a providerId that no
# OCPNode carries). So the claims are about what is deleted and when:
#
#   * dry_run and "no files" touch nothing and ask the cluster nothing
#   * only what the object does not record yet is adopted; what it records
#     stays (a second operator's stale checkout must not win)
#   * what was written is read back before any file goes: a status write the
#     API accepted and dropped (ADR 0009) leaves both files in place, and dies
#   * no object dies, files kept
#   * status.yaml stays, with a warning, while a providerId in its nodes: has
#     no OCPNode (also with no OCPNode CRD at all); an OCPNode list that fails
#     for any other reason dies; deployed.yaml is judged on its own; a file that
#     is no mapping is kept
#   * no file goes before every read, the write and the read-back succeeded: a
#     failing OCPNode list keeps deployed.yaml too, and adopts nothing
#   * adopt_local prints nothing; lines and warnings go back to the caller
#
# Network-free and cluster-free: the same inline fake api as
# t/477-cluster-object.t, project dirs under File::Temp.

use strict;
use warnings;
use Test::More;

use File::Temp qw(tempdir);
use Path::Tiny qw(path);
use Storable qw(dclone);
use YAML::XS ();

use lib 'lib';

use OCP;
use OCP::ClusterObject;
use OCP::Config;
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
# Options: object (what is there), mangle (a coderef run on the stored status after a write), get_fail / apply_status / patch_fail (what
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
        $self->{mangle}->($self->{object}{status}) if $self->{mangle};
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

sub object_with { { apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
                    metadata => { name => 'cluster', namespace => 'ocp-system' }, @_ } }

# A project dir (ocp.yaml, and .ocp/<file> for each of %files: a struct is
# dumped as YAML, a plain string is written as it is).
sub project {
    my (%files) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(YAML::XS::Dump({ name => 'lab' }));
    $dir->child('.ocp')->mkpath;
    for my $f (keys %files) {
        $dir->child('.ocp', $f)->spew_utf8(ref $files{$f} ? YAML::XS::Dump($files{$f}) : $files{$f});
    }
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

sub status_file   { $_[0]->project_dir->child('.ocp', 'status.yaml') }
sub deployed_file { $_[0]->project_dir->child('.ocp', 'deployed.yaml') }

sub adopt {
    my ($api, $config, %opt) = @_;
    my $object = OCP::ClusterObject->new(api => $api);
    my $r = eval { $object->adopt_local($config, %opt) };
    return ($r, $@ ? "$@" : '');
}

my $NO_CRD = "Kubernetes API error (list OCPNode): 404 NotFound\n";

#### nothing to do

subtest 'dry_run: no API call, files stay, nothing reported' => sub {
    my $config = project('status.yaml' => { ocpVersion => '0.001' }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new(object => object_with());
    my ($r, $err) = adopt($api, $config, dry_run => 1);
    is $err, '', 'no error';
    is_deeply $r, { adopted => [], removed => [], kept => [], lines => [], warnings => [] }, 'an empty result';
    is_deeply $api->{calls}, [], 'the cluster was not asked anything';
    ok -f status_file($config) && -f deployed_file($config), 'both files stay';
    is_deeply YAML::XS::LoadFile(''.deployed_file($config)), { registry => 'abc' }, 'and are not touched';
};

subtest 'no files: no API call' => sub {
    my $config = project();
    my $api = FakeApi->new(object => object_with());
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    is_deeply $r, { adopted => [], removed => [], kept => [], lines => [], warnings => [] }, 'an empty result';
    is_deeply $api->{calls}, [], 'the cluster was not asked anything';

    # A project with no .ocp/ at all.
    my $bare = path(tempdir(CLEANUP => 1));
    $bare->child('ocp.yaml')->spew_utf8("name: lab\n");
    $api = FakeApi->new();
    ($r, $err) = adopt($api, OCP::Config->new(file => $bare->child('ocp.yaml')->stringify));
    is $err, '', 'no .ocp directory: no error';
    is_deeply $api->{calls}, [], 'and no API call, not even for the object (there may be none yet)';
};

#### adopting

subtest 'what the object does not record is adopted, in one status write, and the files go' => sub {
    my $config = project(
        'status.yaml'   => { ocpVersion => '0.001', components => { cilium => '1.19.0', registry => '3.0.0' }, phase => 'Running' },
        'deployed.yaml' => { registry => 'hash-r', 'gpu-operator' => 'hash-g' },
    );
    my $api = FakeApi->new(object => object_with(status => {}));
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';

    is scalar(@{ $api->{status_writes} }), 1, 'one status write for all of it';
    is_deeply $api->{status_writes}[0]{status}, {
        release    => { ocpVersion => '0.001', components => { cilium => '1.19.0', registry => '3.0.0' } },
        hashes     => { registry => 'hash-r', 'gpu-operator' => 'hash-g' },
        reconciler => 'cli',
    }, 'ocpVersion, components and hashes, as the cli; the phase of the old file is not carried over';
    is_deeply $api->{applies}, [], 'and no write to the main resource';
    is_deeply $api->{object}{status}{hashes}, { registry => 'hash-r', 'gpu-operator' => 'hash-g' }, 'the object holds them';

    is_deeply $r->{adopted}, [
        'the OCP version 0.001', 'the version of cilium', 'the version of registry',
        'the hash of gpu-operator', 'the hash of registry',
    ], 'adopted, in a stable order';
    is_deeply [ sort @{ $r->{removed} } ], [ sort ''.deployed_file($config), ''.status_file($config) ], 'both files removed';
    is_deeply $r->{kept},     [], 'none kept';
    is_deeply $r->{warnings}, [], 'no warnings';
    ok !-e status_file($config) && !-e deployed_file($config), 'and gone from disk';
    like $r->{lines}[0], qr/\AAdopted into the cluster object \(OCPCluster ocp-system\/cluster\): the OCP version 0\.001, .*the hash of registry\.\z/,
        'the first line says what was adopted';
    is_deeply [ grep { /\ARemoved / } @{ $r->{lines} } ], [
        'Removed .ocp/deployed.yaml: the cluster object holds the cluster\'s state now.',
        'Removed .ocp/status.yaml: the cluster object holds the cluster\'s state now.',
    ], 'and one line per removed file';
};

subtest 'a value the object already records is never replaced' => sub {
    my $config = project(
        'status.yaml'   => { ocpVersion => '0.001', components => { cilium => '1.19.0', registry => '2.0.0' } },
        'deployed.yaml' => { registry => 'stale', cilium => 'new-hash' },
    );
    my $api = FakeApi->new(object => object_with(status => {
        release => { ocpVersion => '0.9.0', components => { registry => '3.0.0' } },
        hashes  => { registry => 'current' },
    }));
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    is_deeply $api->{status_writes}[0]{status}, {
        release    => { components => { cilium => '1.19.0' } },
        hashes     => { cilium => 'new-hash' },
        reconciler => 'cli',
    }, 'the patch carries only what was missing';
    is_deeply $api->{object}{status}, {
        release => { ocpVersion => '0.9.0', components => { registry => '3.0.0', cilium => '1.19.0' } },
        hashes  => { registry => 'current', cilium => 'new-hash' },
        reconciler => 'cli',
    }, 'the object keeps its own ocpVersion, registry version and registry hash, and gains the missing ones';
    is_deeply $r->{adopted}, [ 'the version of cilium', 'the hash of cilium' ], 'only those are reported';
    is_deeply $r->{removed} ? [ sort @{ $r->{removed} } ] : [], [ sort ''.deployed_file($config), ''.status_file($config) ],
        'the files go: the object holds all of it now';
};

subtest 'everything is in the object already: no write, the files go' => sub {
    my $config = project('status.yaml' => { ocpVersion => '0.001' }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new(object => object_with(status => { release => { ocpVersion => '0.9' }, hashes => { registry => 'zzz' } }));
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    is_deeply $api->{status_writes}, [], 'nothing written';
    is_deeply $r->{adopted}, [], 'nothing adopted';
    is scalar(@{ $r->{removed} }), 2, 'both files removed';
    is_deeply $api->{object}{status}{hashes}, { registry => 'zzz' }, 'and the object is as it was';
};

subtest 'empty and structured values in a file are not adopted' => sub {
    my $config = project(
        'status.yaml'   => { ocpVersion => '', components => { cilium => '', registry => { nested => 1 }, gpu => '1.0' } },
        'deployed.yaml' => { registry => '', cilium => [ 'x' ] },
    );
    my $api = FakeApi->new(object => object_with());
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    is_deeply $api->{status_writes}[0]{status}, { release => { components => { gpu => '1.0' } }, reconciler => 'cli' },
        'only the one scalar worth recording';
};

#### the read-back

subtest 'a dropped write dies and both files stay' => sub {
    my $config = project('status.yaml' => { ocpVersion => '0.001' }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new(object => object_with(), drop_status => 1);
    my ($r, $err) = adopt($api, $config);
    like $err, qr/OCPCluster ocp-system\/cluster does not hold (?:the OCP version 0\.001|the hash of registry) after it was written there; the files in \.ocp\/ are kept/,
        'dies and says what is missing';
    is scalar(@{ $api->{status_writes} }), 1, 'the write was made';
    ok -f status_file($config), 'status.yaml stays';
    ok -f deployed_file($config), 'deployed.yaml stays';
    is_deeply YAML::XS::LoadFile(''.status_file($config)), { ocpVersion => '0.001' }, 'unchanged';
};

subtest 'a write that stored something else dies and both files stay' => sub {
    my $config = project('deployed.yaml' => { registry => 'abc' }, 'status.yaml' => { ocpVersion => '0.001' });
    my $api = FakeApi->new(object => object_with(), mangle => sub { $_[0]{hashes}{registry} = 'other' if $_[0]{hashes} });
    my ($r, $err) = adopt($api, $config);
    like $err, qr/does not hold the hash of registry after it was written/, 'a different value is as missing as none';
    ok -f status_file($config) && -f deployed_file($config), 'both files stay';
};

subtest 'a failed write dies and both files stay' => sub {
    my $config = project('status.yaml' => { ocpVersion => '0.001' }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new(object => object_with(), patch_fail => "Kubernetes API error (patch_status OCPCluster): 422 Invalid\n");
    my ($r, $err) = adopt($api, $config);
    like $err, qr/422 Invalid/, 'the API answer reaches the caller';
    ok -f status_file($config) && -f deployed_file($config), 'both files stay';
};

subtest 'no object: dies, files stay, nothing written' => sub {
    my $config = project('status.yaml' => { ocpVersion => '0.001' }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new();
    my ($r, $err) = adopt($api, $config);
    like $err, qr/adopt_local: no OCPCluster ocp-system\/cluster to adopt into \(ensure_spec first\)/, 'says so';
    is_deeply $api->{status_writes}, [], 'nothing written (a status write would not create it)';
    ok -f status_file($config) && -f deployed_file($config), 'both files stay';
};

subtest 'a failed read of the object dies and files stay' => sub {
    my $config = project('status.yaml' => { ocpVersion => '0.001' });
    my $api = FakeApi->new(get_fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n");
    my ($r, $err) = adopt($api, $config);
    like $err, qr/\Acould not read OCPCluster ocp-system\/cluster: .*403/, 'dies with the cause: not "no object"';
    ok -f status_file($config), 'status.yaml stays';
};

#### status.yaml and the machines

my $NODES = [ { name => 'police1', providerId => '123' }, { name => 'police2', providerId => '456' } ];

subtest 'status.yaml stays, with a warning, while a providerId has no OCPNode' => sub {
    my $config = project('status.yaml' => { ocpVersion => '0.001', nodes => $NODES }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new(object => object_with(), ocpnodes => []);
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    ok -f status_file($config), 'status.yaml stays';
    ok !-e deployed_file($config), 'deployed.yaml goes: it holds no machine';
    is_deeply $r->{kept}, [ ''.status_file($config) ], 'kept is status.yaml';
    is_deeply $r->{removed}, [ ''.deployed_file($config) ], 'removed is deployed.yaml';
    is scalar(@{ $r->{warnings} }), 1, 'one warning';
    like $r->{warnings}[0], qr/\A\.ocp\/status\.yaml is kept: it is the only record of police1 \(provider id 123\), police2 \(provider id 456\), which no OCPNode carries\.\z/,
        'it names the machines and their provider ids';
    ok scalar(grep { $_->[0] eq 'list' && $_->[1] eq 'OCPNode' && $_->[2]{namespace} eq 'ocp-system' } @{ $api->{calls} }),
        'the OCPNodes of ocp-system were listed';
    ok exists $api->{object}{status}{release}, 'and the status was adopted all the same';
};

subtest 'no OCPNode CRD (a 404) is no OCPNode: the file is kept with a warning' => sub {
    my $config = project('status.yaml' => { nodes => $NODES });
    my $api = FakeApi->new(object => object_with(), list_fail => $NO_CRD);
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    ok -f status_file($config), 'status.yaml stays';
    like $r->{warnings}[0], qr/status\.yaml is kept: it is the only record of police1 \(provider id 123\)/, 'with the warning';
};

subtest 'every machine carried by an OCPNode: status.yaml goes' => sub {
    my $config = project('status.yaml' => { nodes => $NODES });
    # The OCPNodes as the API hands them back: providerId a number in one.
    my $api = FakeApi->new(object => object_with(), ocpnodes => [
        { metadata => { name => 'police1' }, status => { providerId => 123 } },
        { metadata => { name => 'police2' }, status => { providerId => '456' } },
        { metadata => { name => 'w1' } },
    ]);
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    ok !-e status_file($config), 'status.yaml removed';
    is_deeply $r->{kept}, [], 'nothing kept';
    is_deeply $r->{warnings}, [], 'no warning';
};

subtest 'one machine uncarried keeps the file, and only that one is named' => sub {
    my $config = project('status.yaml' => { nodes => $NODES });
    my $api = FakeApi->new(object => object_with(), ocpnodes => [ { metadata => { name => 'police1' }, status => { providerId => '123' } } ]);
    my ($r, $err) = adopt($api, $config);
    ok -f status_file($config), 'status.yaml stays';
    like $r->{warnings}[0], qr/only record of police2 \(provider id 456\), which/, 'names police2';
    unlike $r->{warnings}[0], qr/police1/, 'and not police1';
};

subtest 'a control plane is carried by the control-plane OCPNode of its name (Q6)' => sub {
    # A checkout from before February 2026 recorded police1 with its Hetzner
    # providerId; apply's control-plane OCPNode never writes one. Without this
    # the file was kept, with a counted warning, on every apply -- and destroy
    # finds that server by its labels, not by this file.
    my $config = project('status.yaml' => { nodes => [
        { name => 'police1', role => 'control-plane', providerId => '123' },
        { name => 'police2', providerId => '456' },
    ] });
    my $api = FakeApi->new(object => object_with(), ocpnodes => [
        { metadata => { name => 'police1' }, spec => { role => 'control-plane' }, status => { publicIP => '1.2.3.4' } },
        { metadata => { name => 'police2' }, spec => { role => 'control-plane' } },
    ]);
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    ok !-e status_file($config), 'status.yaml removed';
    is_deeply $r->{warnings}, [], 'no warning';
};

subtest 'an OCPNode of that name but another role carries nothing' => sub {
    my $config = project('status.yaml' => { nodes => [ { name => 'police1', providerId => '123' } ] });
    my $api = FakeApi->new(object => object_with(), ocpnodes => [
        { metadata => { name => 'police1' }, spec => { role => 'worker' } },
    ]);
    my ($r, $err) = adopt($api, $config);
    ok -f status_file($config), 'status.yaml stays';
    like $r->{warnings}[0], qr/only record of police1 \(provider id 123\)/, 'police1 named';
};

subtest 'a worker entry is not carried by a control-plane OCPNode of its name' => sub {
    my $config = project('status.yaml' => { nodes => [ { name => 'w1', role => 'worker', providerId => '789' } ] });
    my $api = FakeApi->new(object => object_with(), ocpnodes => [
        { metadata => { name => 'w1' }, spec => { role => 'control-plane' } },
    ]);
    my ($r, $err) = adopt($api, $config);
    ok -f status_file($config), 'status.yaml stays';
    like $r->{warnings}[0], qr/only record of w1 \(provider id 789\)/, 'w1 named';
};

subtest 'nodes without a providerId are no record of a machine' => sub {
    my $config = project('status.yaml' => { nodes => [ { name => 'a' }, { name => 'b', providerId => '' }, 'junk', { name => 'c', providerId => [1] } ] });
    my $api = FakeApi->new(object => object_with(), list_fail => "must not be asked\n");
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error: the OCPNodes were not even listed';
    ok !-e status_file($config), 'status.yaml removed';
    is scalar(grep { $_->[0] eq 'list' } @{ $api->{calls} }), 0, 'no list call';
};

subtest 'an OCPNode list that fails for another reason dies, status.yaml stays' => sub {
    my $config = project('status.yaml' => { nodes => $NODES });
    my $api = FakeApi->new(object => object_with(), list_fail => "Kubernetes API error (list OCPNode): 403 Forbidden\n");
    my ($r, $err) = adopt($api, $config);
    like $err, qr/\Acould not read OCPNodes in ocp-system: .*403/, 'dies with the cause: not "no OCPNode"';
    ok -f status_file($config), 'status.yaml stays';

    $api = FakeApi->new(object => object_with(), list_fail => "connect: Connection refused\n");
    ($r, $err) = adopt($api, project('status.yaml' => { nodes => $NODES }));
    like $err, qr/could not read OCPNodes in ocp-system: .*Connection refused/, 'a transport failure the same';
};

subtest 'a failing OCPNode list leaves deployed.yaml in place too, and writes nothing' => sub {
    # deployed.yaml sorts before status.yaml: removing files as they are judged
    # deleted it before the list that decides about status.yaml failed.
    my $config = project('status.yaml' => { ocpVersion => '0.001', nodes => $NODES }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new(object => object_with(), list_fail => "Kubernetes API error (list OCPNode): 403 Forbidden\n");
    my ($r, $err) = adopt($api, $config);
    like $err, qr/\Acould not read OCPNodes in ocp-system: .*403/, 'the list failure reaches the caller';
    ok -f status_file($config), 'status.yaml stays';
    ok -f deployed_file($config), 'deployed.yaml stays';
    is_deeply -f deployed_file($config) ? YAML::XS::LoadFile(''.deployed_file($config)) : undef,
        { registry => 'abc' }, 'unchanged';
    is_deeply $api->{status_writes}, [], 'nothing adopted: every read comes before the write';
};

subtest 'nothing is removed before the read-back, whichever file sorts first' => sub {
    my $config = project('status.yaml' => { nodes => $NODES }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new(object => object_with(), drop_status => 1, ocpnodes => [
        { status => { providerId => '123' } }, { status => { providerId => '456' } },
    ]);
    my ($r, $err) = adopt($api, $config);
    like $err, qr/does not hold the hash of registry/, 'the read-back fails';
    ok -f status_file($config) && -f deployed_file($config), 'both files stay';
};

#### the caller prints

subtest 'adopt_local prints nothing: lines and warnings are the caller\'s to print' => sub {
    # apply puts lines on STDOUT and warnings on STDERR; a print in here would
    # bypass that split. A run that adopts, removes a file and keeps one.
    my $config = project('status.yaml' => { ocpVersion => '0.001', nodes => $NODES }, 'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new(object => object_with(), ocpnodes => []);
    my ($out, $errout, $r, $err) = ('', '');
    {
        local *STDOUT; local *STDERR;
        open STDOUT, '>', \$out    or die $!;
        open STDERR, '>', \$errout or die $!;
        ($r, $err) = adopt($api, $config);
    }
    is $err, '', 'no error';
    ok scalar(@{ $r->{lines} }) && scalar(@{ $r->{warnings} }), 'it had lines and warnings to hand back';
    is $out,    '', 'nothing on STDOUT';
    is $errout, '', 'nothing on STDERR';
};

#### files that are no mappings

subtest 'a file that is no mapping is kept, with a warning, and read for nothing' => sub {
    my $config = project('status.yaml' => "- a\n- b\n", 'deployed.yaml' => "just a string\n");
    my $api = FakeApi->new(object => object_with());
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    ok -f status_file($config) && -f deployed_file($config), 'both stay';
    is_deeply [ sort @{ $r->{kept} } ], [ sort ''.deployed_file($config), ''.status_file($config) ], 'both kept';
    is_deeply [ sort @{ $r->{warnings} } ], [
        '.ocp/deployed.yaml is kept: it is not a mapping, so nothing in it was read.',
        '.ocp/status.yaml is kept: it is not a mapping, so nothing in it was read.',
    ], 'each says why';
    is_deeply $api->{status_writes}, [], 'nothing was adopted';
};

subtest 'deployed.yaml is removed on its own, whatever status.yaml does' => sub {
    # status.yaml kept for a machine, deployed.yaml removed: shown above. The
    # other way round: deployed.yaml no mapping and kept, status.yaml removed.
    my $config = project('status.yaml' => { ocpVersion => '0.001' }, 'deployed.yaml' => "- x\n");
    my $api = FakeApi->new(object => object_with());
    my ($r, $err) = adopt($api, $config);
    is $err, '', 'no error';
    ok !-e status_file($config), 'status.yaml removed';
    ok -f deployed_file($config), 'deployed.yaml kept';
    is_deeply $r->{kept}, [ ''.deployed_file($config) ], 'kept is deployed.yaml only';

    # Only deployed.yaml there.
    $config = project('deployed.yaml' => { registry => 'abc' });
    $api = FakeApi->new(object => object_with());
    ($r, $err) = adopt($api, $config);
    ok !-e deployed_file($config), 'deployed.yaml alone: adopted and removed';
    is_deeply $api->{object}{status}{hashes}, { registry => 'abc' }, 'into the object';
    is scalar(grep { $_->[0] eq 'list' } @{ $api->{calls} }), 0, 'with no OCPNode list: only status.yaml names machines';
};

done_testing;
