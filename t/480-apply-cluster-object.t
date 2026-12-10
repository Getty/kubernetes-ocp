#!/usr/bin/env perl
# karr k480 step 3 -- `ocp apply` keeps its state in the cluster object
# (OCPCluster ocp-system/cluster), not in .ocp/status.yaml and .ocp/deployed.yaml.
#
# The claims:
#   * the hash record (OCP::Cmd::Apply::DeployedHash load/save/forget, the
#     apply's _load_deployed_hashes/_save_deployed_hash) reads and writes the
#     object's status.hashes through its /status subresource, and writes no
#     .ocp/deployed.yaml;
#   * the release stamp (_stamp_ocp_version) writes status.release.ocpVersion
#     and status.lastApplyTime, and no .ocp/status.yaml;
#   * ensure_cluster_object, the first step of both apply paths, ensures
#     ocp-system, takes the cluster lock (k481), applies the CRDs, then the
#     object's spec, then adopts the legacy
#     files: what it adopted and removed on STDOUT, a file it kept and why on
#     STDERR (counted as an apply warning); a failure in any of the first
#     three stops it with its cause, in one line, before anything is adopted;
#   * on the fresh-deploy path (fresh => 1, right after a bootstrap) the
#     legacy files belong to a cluster that is gone: removed, one STDOUT line
#     each, nothing of them in the object -- but a status.yaml naming a
#     providerId is kept with a counted [WARN]; a dry run removes nothing;
#   * a dry run adopts nothing, and its hash reads see what .ocp/deployed.yaml
#     still records under what the object records -- what the real run would
#     see after the adoption;
#   * a release stamp that cannot be written is an [!!] on STDERR, counted, and
#     the apply ends non-zero.
#
# Network-free: the real OCP::ClusterObject over an inline fake api (the one
# of t/478, plus a Namespace ensure), project dirs under File::Temp.

use strict;
use warnings;
use Test::More;

use File::Temp qw(tempdir);
use Path::Tiny qw(path);
use Storable ();
use YAML::XS ();

use lib 'lib';

use OCP;
use OCP::ClusterObject;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Apply::DeployedHash;
use OCP::Cmd::Apply::Health;
use OCP::Cmd::Apply::Registry;
use lib 't/lib';
use OCPTest::FakeClusterLock;   # k481: no Lease on the fake api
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

# The OCPCluster as the API server keeps it: a Server-Side Apply writes spec,
# patch_status merge-patches status (undef removes a key). `ensure` takes a
# Namespace only. Every call is logged in order.
package FakeApi {
    sub new {
        my ($c, %a) = @_;
        return bless { calls => [], object => undef, %a }, $c;
    }
    sub k8s { FakeK8s->new }
    sub expand_class { undef }
    sub get {
        my ($self, $kind, $name, %a) = @_;
        push @{ $self->{calls} }, "get $kind";
        return Storable::dclone($self->{object}) if $kind eq 'OCPCluster' && $self->{object};
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub list {
        my ($self, $kind) = @_;
        push @{ $self->{calls} }, "list $kind";
        return FakeList->new;
    }
    sub ensure {
        my ($self, $obj) = @_;
        push @{ $self->{calls} }, "ensure $obj->{kind}/$obj->{metadata}{name}";
        die "FakeApi: ensure of $obj->{kind} is not expected\n" unless $obj->{kind} eq 'Namespace';
        die $self->{ns_fail} if $self->{ns_fail};
        return $obj;
    }
    sub _request {
        my ($self, $method, $path, $body) = @_;
        push @{ $self->{calls} }, "apply $body->{kind}";
        return FakeResponse->new(403, '{"kind":"Status","message":"forbidden"}') if $self->{apply_fail};
        $self->{object} = { %{ $self->{object} // {} },
            apiVersion => $body->{apiVersion}, kind => $body->{kind}, metadata => $body->{metadata},
            spec => Storable::dclone($body->{spec}) };
        return FakeResponse->new(200, '{}');
    }
    sub patch_status {
        my ($self, $kind, %a) = @_;
        push @{ $self->{calls} }, "patch_status $kind";
        die $self->{patch_fail} if $self->{patch_fail};
        die "Kubernetes API error (patch_status $kind): 404 NotFound\n" unless $self->{object};
        merge($self->{object}{status} //= {}, $a{patch}{status});
        return 1;
    }
    sub merge {
        my ($into, $patch) = @_;
        for my $k (keys %$patch) {
            if    (!defined $patch->{$k})      { delete $into->{$k} }
            elsif (ref $patch->{$k} eq 'HASH') { merge($into->{$k} = ref $into->{$k} eq 'HASH' ? $into->{$k} : {}, $patch->{$k}) }
            else                               { $into->{$k} = $patch->{$k} }
        }
    }
}

package FakeOcp {
    sub new       { bless {}, shift }
    sub verbose   { 0 }
    sub load_file { my $d = eval { YAML::XS::LoadFile("$_[1]") }; $d }
}

package main;

sub object_with { { apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
                    metadata => { name => 'cluster', namespace => 'ocp-system' }, @_ } }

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

sub legacy { $_[0]->project_dir->child('.ocp', $_[1]) }

# An apply on the fake api, --dry-run as asked.
sub apply_on {
    my ($api, %o) = @_;
    my $apply = OCP::Cmd::Apply->new(command_chain => [ FakeOcp->new ], $o{dry_run} ? (dry_run => 1) : ());
    $apply->{_k8s_api} = $api;
    return $apply;
}

sub capture (&) {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die $!;
    open my $efh, '>', \$err or die $!;
    my $rv;
    my $died = do {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        $rv = eval { $code->() };
        $@;
    };
    return { rv => $rv, out => $out, err => $err, died => $died };
}

#### the hash record

subtest 'hashes are written to and read from the object, not .ocp/deployed.yaml' => sub {
    my $config = project();
    my $api    = FakeApi->new(object => object_with(spec => {}));
    my $apply  = apply_on($api);

    $apply->_save_deployed_hash($config, registry => 'abc');
    $apply->_save_deployed_hash($config, nfd      => 'def');
    is_deeply $api->{object}{status}{hashes}, { registry => 'abc', nfd => 'def' },
        'status.hashes holds both';
    is $api->{object}{status}{reconciler}, 'cli', 'written as the cli';
    is_deeply $apply->_load_deployed_hashes($config), { registry => 'abc', nfd => 'def' },
        'read back from the object';
    ok !-e legacy($config, 'deployed.yaml'), 'no .ocp/deployed.yaml written';

    OCP::Cmd::Apply::DeployedHash::forget($apply, $config, 'nfd');
    is_deeply $api->{object}{status}{hashes}, { registry => 'abc' }, 'forget drops one';
    my $writes = grep { /^patch_status/ } @{ $api->{calls} };
    OCP::Cmd::Apply::DeployedHash::forget($apply, $config, 'nfd');
    is scalar(grep { /^patch_status/ } @{ $api->{calls} }), $writes, 'nothing to forget writes nothing';
};

subtest 'a real run ignores a .ocp/deployed.yaml still there' => sub {
    my $config = project('deployed.yaml' => { registry => 'stale', nfd => 'old' });
    my $api    = FakeApi->new(object => object_with(spec => {}, status => { hashes => { registry => 'abc' } }));
    is_deeply apply_on($api)->_load_deployed_hashes($config), { registry => 'abc' }, 'only the object';
};

subtest 'a dry run reads the file under the object' => sub {
    my $config = project('deployed.yaml' => { registry => 'stale', nfd => 'old', bad => [], empty => '' });
    my $api    = FakeApi->new(object => object_with(spec => {}, status => { hashes => { registry => 'abc' } }));
    is_deeply apply_on($api, dry_run => 1)->_load_deployed_hashes($config),
        { registry => 'abc', nfd => 'old' },
        'the object wins; what it does not record comes from the file, as adopt_local would';
    ok -e legacy($config, 'deployed.yaml'), 'the file is not touched';
    ok !grep({ /^patch_status|^apply/ } @{ $api->{calls} }), 'nothing written';
};

subtest 'a dry run with no object and no file reads nothing' => sub {
    my $config = project();
    is_deeply apply_on(FakeApi->new, dry_run => 1)->_load_deployed_hashes($config), {}, 'empty';
};

#### the release stamp

subtest 'the stamp goes to status.release, not .ocp/status.yaml' => sub {
    my $config = project();
    my $api    = FakeApi->new(object => object_with(spec => {}));
    apply_on($api)->_stamp_ocp_version($config);
    is $api->{object}{status}{release}{ocpVersion}, ''.OCP->VERSION, 'this OCP';
    like $api->{object}{status}{lastApplyTime}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'and when';
    ok !-e legacy($config, 'status.yaml'), 'no .ocp/status.yaml written';
};

subtest 'a stamp that cannot be written: [!!], counted, exit 1' => sub {
    my $config = project();
    my $api    = FakeApi->new(object => object_with(spec => {}), patch_fail => "Kubernetes API error (patch_status OCPCluster): 500 boom\n");
    my $apply  = apply_on($api);
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_check_cluster_health = sub { { critical => [], warnings => [], starting => [] } };
    local *OCP::Cmd::Apply::Health::robocop_arch_warning = sub { undef };
    my $r = capture { OCP::Cmd::Apply::Health::finish($apply, config => $config, api => $api) };
    is $r->{died}, '', 'finish ran' or diag $r->{died};
    is $r->{rv}, 1, 'non-zero';
    like $r->{err}, qr/^  \[!!\] Could not record the OCP release in the cluster object: .*500 boom$/m,
        'said on STDERR with the cause';
    like $r->{err}, qr/^Apply did not complete: OCP release record failed\.$/m, 'named as what did not complete';
    unlike $r->{out}, qr/Could not record/, 'not on STDOUT';
};

#### ensure_cluster_object

sub ensure_on {
    my ($api, $config, %o) = @_;
    my $apply = apply_on($api, dry_run => $o{dry_run});
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_ensure_crds = sub {
        push @{ $api->{calls} }, 'crds';
        die $o{crds_fail} if $o{crds_fail};
    };
    # k481: where the cluster lock is taken, in the same sequence.
    my $take = \&OCP::Cmd::Apply::_take_cluster_lock;
    local *OCP::Cmd::Apply::_take_cluster_lock = sub {
        push @{ $api->{calls} }, 'lock '.$_[2];
        return $take->(@_);
    };
    my $r = capture { OCP::Cmd::Apply::CR::ensure_cluster_object($apply, $api, $config,
        $o{fresh} ? (fresh => 1) : ()) };
    $r->{apply} = $apply;
    return $r;
}

subtest 'namespace, cluster lock, CRDs, spec, then the adoption' => sub {
    my $config = project('status.yaml'   => { ocpVersion => '0.001' },
                         'deployed.yaml' => { registry => 'abc' });
    my $api = FakeApi->new;
    my $r = ensure_on($api, $config);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    # k481: ocp-system first (the Lease lives there), then the lock, then
    # every write that is this run's own.
    my @first = grep { /^(crds|ensure|apply|patch_status|lock)/ } @{ $api->{calls} };
    is_deeply [ @first[0 .. 4] ],
        [ 'ensure Namespace/ocp-system', 'lock apply', 'crds', 'apply OCPCluster', 'patch_status OCPCluster' ],
        'in this order' or diag explain $api->{calls};
    is $api->{object}{spec}{clusterName}, 'lab', 'the spec is there';
    is $api->{object}{status}{release}{ocpVersion}, '0.001', 'the stamp adopted';
    is $api->{object}{status}{hashes}{registry}, 'abc', 'the hash adopted';
    ok !-e legacy($config, $_), "$_ removed" for qw(status.yaml deployed.yaml);
    like $r->{out}, qr{^  \[ok\] ensured OCPCluster/cluster$}m, 'the object said';
    like $r->{out}, qr{^  \[ok\] Adopted into the cluster object \(OCPCluster ocp-system/cluster\): }m,
        'the adoption on STDOUT';
    like $r->{out}, qr{^  \[ok\] Removed \.ocp/deployed\.yaml: }m, 'the removal on STDOUT';
    is $r->{err}, '', 'STDERR empty';
};

subtest 'a file kept: why on STDERR, counted as a warning' => sub {
    my $config = project('deployed.yaml' => "- not\n- a mapping\n");
    my $api = FakeApi->new;
    my $r = ensure_on($api, $config);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    like $r->{err}, qr{^  \[WARN\] \.ocp/deployed\.yaml is kept: it is not a mapping}m, 'STDERR';
    unlike $r->{out}, qr/is kept/, 'not on STDOUT';
    ok -e legacy($config, 'deployed.yaml'), 'kept';
    is_deeply $r->{apply}{_apply_warnings}, [ 'local state kept' ], 'counted';
};

subtest 'no files: nothing adopted, nothing said beyond the object' => sub {
    my $config = project();
    my $r = ensure_on(FakeApi->new, $config);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    unlike $r->{out}, qr/Adopted|Removed/, 'no adoption line';
    is $r->{err}, '', 'STDERR empty';
};

# The deploy path, right after a bootstrap: no cluster existed before the
# run, so the files are an earlier cluster's. Adopted, their hashes would make
# apply skip components this cluster never had (k43).
subtest 'fresh deploy: leftover files are dropped, nothing of them adopted' => sub {
    my $config = project('status.yaml'   => { ocpVersion => '0.001', components => { cilium => '1.0' } },
                         'deployed.yaml' => { registry => 'stale', nfd => 'old' });
    my $api = FakeApi->new;
    my $r = ensure_on($api, $config, fresh => 1);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    is $api->{object}{spec}{clusterName}, 'lab', 'the spec is there';
    ok !grep({ /^patch_status/ } @{ $api->{calls} }), 'no status written: no hash, no stamp';
    ok !exists $api->{object}{status}, 'the object has no status from the files';
    ok !-e legacy($config, $_), "$_ removed" for qw(status.yaml deployed.yaml);
    like $r->{out}, qr{^  \[ok\] Dropped \.ocp/$_: left over from an earlier cluster, not this one$}m,
        "$_ dropped, said on STDOUT" for qw(status.yaml deployed.yaml);
    unlike $r->{out}, qr/Adopted/, 'nothing said as adopted';
    is $r->{err}, '', 'STDERR empty';
};

subtest 'fresh deploy: a status.yaml naming a providerId is kept, warned, not adopted' => sub {
    my $config = project('status.yaml'   => { ocpVersion => '0.001',
                                              nodes => [ { name => 'police1', providerId => '4711' },
                                                         { name => 'w1' } ] },
                         'deployed.yaml' => { registry => 'stale' });
    my $api = FakeApi->new;
    my $r = ensure_on($api, $config, fresh => 1);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    ok -e legacy($config, 'status.yaml'), 'status.yaml kept';
    ok !-e legacy($config, 'deployed.yaml'), 'deployed.yaml still dropped';
    is $r->{err}, "  [WARN] .ocp/status.yaml is kept: it names provider id(s) 4711 of an earlier cluster; "
                . "a machine may still exist at the provider, and this file is its only record\n",
        'why, on STDERR, and nothing else';
    unlike $r->{out}, qr{Dropped \.ocp/status\.yaml|is kept}, 'not dropped, nothing of it on STDOUT';
    like $r->{out}, qr{^  \[ok\] Dropped \.ocp/deployed\.yaml: }m, 'the dropped one said';
    is_deeply $r->{apply}{_apply_warnings}, [ 'local state kept' ], 'counted';
    ok !grep({ /^patch_status/ } @{ $api->{calls} }), 'nothing adopted: no status written';
};

subtest 'fresh deploy, dry run: nothing removed' => sub {
    my $config = project('deployed.yaml' => { registry => 'stale' });
    my $r = ensure_on(FakeApi->new, $config, fresh => 1, dry_run => 1);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    ok -e legacy($config, 'deployed.yaml'), 'kept';
    unlike $r->{out}, qr/Dropped/, 'nothing said as dropped';
};

subtest 'fresh deploy without files: nothing said' => sub {
    my $r = ensure_on(FakeApi->new, project(), fresh => 1);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    unlike $r->{out}, qr/Dropped|Adopted/, 'no line';
};

for my $case (
    [ 'the CRD apply',  crds => "server-side apply of CustomResourceDefinition failed: 403\n", qr/failed: 403/ ],
    [ 'the namespace',  ns   => "Kubernetes API error (ensure Namespace): 500 boom\n",           qr/500 boom/ ],
    [ 'the spec apply', spec => 1,                                                                 qr/forbidden|403/ ],
) {
    my ($what, $which, $err, $cause) = @$case;
    subtest "$what fails: stops with the cause, adopts nothing" => sub {
        my $config = project('deployed.yaml' => { registry => 'abc' });
        my $api = FakeApi->new($which eq 'ns' ? (ns_fail => $err) : $which eq 'spec' ? (apply_fail => 1) : ());
        my $r = ensure_on($api, $config, $which eq 'crds' ? (crds_fail => $err) : ());
        like $r->{died}, qr{\ACould not set up the cluster object \(OCPCluster ocp-system/cluster\), where ocp apply records what it rolls out: [^\n]*\n\z},
            'one line' or diag $r->{died};
        like $r->{died}, $cause, 'with the cause';
        ok !grep({ /^patch_status/ } @{ $api->{calls} }), 'no status written';
        ok -e legacy($config, 'deployed.yaml'), 'the file stays';
    };
}

done_testing;
