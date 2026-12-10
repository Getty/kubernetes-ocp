#!/usr/bin/env perl
# karr k487 -- `ocp destroy` reads the release the cluster records
# (OCPCluster ocp-system/cluster, status.release.ocpVersion) once the
# cluster lock is held, and refuses a cluster it would misread.
#
# The claims, with the real OCP::ClusterObject and OCP::ClusterLock over a
# fake API, this ocp pinned to 0.005:
#
#   1. a newer cluster (0.006) is refused, --force or not, before anything:
#      nothing deleted, robocop left alone, nothing listed, no question
#      asked, exit 1, the image of its release (raudssus/ocp:0.006) named on
#      STDERR; the read comes after the lock is taken, and the lock is
#      released on the way out
#   2. a stamp that is no release ('0.2.0') is refused the same way, naming it
#   3. an older (0.004) or the same (0.005, and 0.0050 as the same) release,
#      no object (404) and an object without a stamp: torn down as before,
#      nothing said about the release
#   4. a read that fails otherwise: one line on STDERR saying the release
#      could not be checked, and the teardown goes on
#   5. an API that does not answer: nothing read, nothing said about the
#      release, the teardown goes on

use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON::MaybeXS ();
use Path::Tiny qw(path);

use OCP;
use OCP::Cmd::Destroy;
use OCP::ClusterLock;
use OCP::Config;

my $JSON = JSON::MaybeXS->new(canonical => 1);
sub copy { defined $_[0] ? $JSON->decode($JSON->encode($_[0])) : undef }

# One event log for every fake, so the ORDER is assertable.
my @events;

{
    package FakeOcp;
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

{
    package FakeProvider;
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub list_servers_by_cluster { [] }
    sub delete_server {
        my ($self, $id, %opts) = @_;
        push @events, [ delete => $self->{type}, $opts{host} ];
        return { stdout => '', stderr => '', exit => 0 };
    }
    sub resolve_host { my ($self, %o) = @_; $o{host} }
}

{
    package FakeKey;
    sub new            { bless {}, shift }
    sub path           { '/nonexistent/admin-key' }
    sub migration_hint { "hint\n" }
}

{
    package FakeList;
    sub new   { my ($c, @i) = @_; bless { items => [@i] }, $c }
    sub items { $_[0]{items} }
}

# Kubernetes::REST stand-in: the Lease kept as the API server keeps it, the
# cluster object as given -- {cluster} the object, none for a 404,
# {cluster_error} a read that fails otherwise.
{
    package FakeK8s;
    sub new { my ($c, %a) = @_; bless { rv => 0, %a }, $c }
    sub k8s              { $_[0] }
    sub object_to_struct { $_[1] }
    sub struct_to_object { $_[2] }
    sub expand_class     { 'IO::K8s::Api::Coordination::V1::Lease' }
    sub list {
        my ($self, $kind) = @_;
        return FakeList->new(@{ $self->{$kind} // [] });
    }
    sub patch {
        my ($self, $kind, $name) = @_;
        push @events, [ patch => $kind, $name ];
        return 1;
    }
    sub get {
        my ($self, $kind, $name) = @_;
        if ($kind eq 'OCPCluster') {
            push @events, [ cluster => 'get' ];
            die $self->{cluster_error} if $self->{cluster_error};
            return main::copy($self->{cluster} // die "404 Not Found\n");
        }
        push @events, [ lease => 'get' ];
        return main::copy($self->{lease} // die "404 Not Found\n");
    }
    sub create {
        my ($self, $obj) = @_;
        push @events, [ lease => 'create' ];
        die "409 Conflict\n" if $self->{lease};
        $obj->{metadata}{resourceVersion} = ++$self->{rv};
        $self->{lease} = main::copy($obj);
        return $obj;
    }
    sub update {
        my ($self, $obj) = @_;
        push @events, [ lease => 'update', $obj->{spec}{holderIdentity} ];
        $obj->{metadata}{resourceVersion} = ++$self->{rv};
        $self->{lease} = main::copy($obj);
        return $obj;
    }
}

sub ocpnode {
    my ($name, %a) = @_;
    return {
        metadata => { name => $name, namespace => 'ocp-system' },
        spec     => { role => $a{role} // 'worker', providerRef => 'ssh-default', host => $a{host} },
        status   => { phase => 'Ready' },
    };
}

sub project {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8(<<'YAML');
name: ocpt
control_planes:
  provider: ssh
  host: ocpt.lan
YAML
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

# The cluster object, stamped with $release unless it is undef.
sub stamped {
    my ($release) = @_;
    return {
        metadata => { name => 'cluster', namespace => 'ocp-system' },
        status   => { release => { defined $release ? (ocpVersion => $release) : () } },
    };
}

# A worker and the control plane, both ssh, both from their OCPNodes.
sub cluster {
    my (%a) = @_;
    return FakeK8s->new(
        OCPNodeProvider => [ { metadata => { name => 'ssh-default' }, spec => { type => 'ssh' } } ],
        OCPNode => [
            ocpnode('ocpt-w', host => 'ocpt-w.lan'),
            ocpnode('ocpt', role => 'control-plane', host => 'ocpt.lan'),
        ],
        %a,
    );
}

sub run_destroy {
    my (%a) = @_;
    @events = ();
    my $config = project();

    my $cmd = OCP::Cmd::Destroy->new(
        command_chain => [ FakeOcp->new(config => $config->file) ],
        force         => $a{force} // 1,
        ($a{k8s} ? (k8s => $a{k8s}) : ()),
    );

    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die;
    open my $efh, '>', \$err or die;
    my @ret = do {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        local $OCP::VERSION = '0.005';
        local $ENV{OCP_LOCK_HOLDER} = 'carol@test';
        local $OCP::ClusterLock::RENEW_INTERVAL = 0;
        no warnings 'redefine';
        local *OCP::Provider::for_spec = sub { FakeProvider->new(type => $_[1]{provider}) };
        local *OCP::Secrets::hetzner_token = sub { undef };
        local *OCP::Cmd::Destroy::cluster_ssh_key = sub { FakeKey->new };
        local *OCP::Cmd::Destroy::cluster_api = $a{cluster_api} if $a{cluster_api};
        # A yes, recorded: a run that asks has gone past the check.
        local *OCP::Cmd::Destroy::confirmed = sub { push @events, [ 'asked' ]; 1 };
        eval { $cmd->execute([], []) };
    };
    return { out => $out, err => $err, ex => $@, ret => $ret[0], events => [@events] };
}

sub deletes { map { $_->[2] } grep { $_->[0] eq 'delete' } @{ $_[0]{events} } }

sub at {
    my ($r, $test) = @_;
    my $events = $r->{events};
    for my $i (0 .. $#$events) { return $i if $test->($events->[$i]) }
    return -1;
}

sub refused_ok {
    my ($r, $k8s, $label) = @_;
    is $r->{ex}, '', "$label: no die, the refusal is said and returned" or diag $r->{ex};
    is $r->{ret}, 1, "$label: exit 1";
    is_deeply [ deletes($r) ], [], "$label: nothing deleted";
    is at($r, sub { $_[0][0] eq 'patch' }), -1, "$label: robocop left alone";
    is at($r, sub { $_[0][0] eq 'asked' }), -1, "$label: no question asked";
    unlike $r->{out}, qr/Nodes to destroy|Deleting|Cluster destroyed/, "$label: nothing listed on STDOUT";
    like $r->{err}, qr/^     Nothing was changed\.$/m, "$label: says nothing was changed";
    my $take = at($r, sub { $_[0][0] eq 'lease' && $_[0][1] eq 'create' });
    my $read = at($r, sub { $_[0][0] eq 'cluster' });
    ok $take >= 0 && $take < $read, "$label: the stamp is read after the lock is taken";
    ok !defined $k8s->{lease}{spec}{holderIdentity}, "$label: the lock is released on the way out";
}

sub torn_down_ok {
    my ($r, $label) = @_;
    is $r->{ex}, '', "$label: ran without dying" or diag $r->{ex};
    is $r->{ret}, 0, "$label: exit 0" or diag $r->{err};
    is_deeply [ deletes($r) ], [ 'ocpt-w.lan', 'ocpt.lan' ], "$label: worker, then control plane";
    like $r->{out}, qr/Cluster destroyed\./, "$label: a clean teardown";
}

# ------------------------------------------------------------------ claims

for my $force (1, 0) {
    subtest 'a newer cluster is refused, '.($force ? 'with' : 'without').' --force' => sub {
        my $k8s = cluster(cluster => stamped('0.006'));
        my $r = run_destroy(k8s => $k8s, force => $force);
        refused_ok($r, $k8s, 'newer');
        like $r->{err}, qr/\A\[!!\] This cluster records OCP 0\.006, newer than this ocp \(0\.005\)\.\n/,
            'STDERR says the cluster is newer';
        like $r->{err}, qr{^     An older ocp would misread it\. Use raudssus/ocp:0\.006\.$}m,
            'and names the image of its release';
    };
}

subtest 'a stamp that is no release is refused' => sub {
    my $k8s = cluster(cluster => stamped('0.2.0'));
    my $r = run_destroy(k8s => $k8s);
    refused_ok($r, $k8s, 'invalid');
    like $r->{err}, qr/\A\[!!\] The cluster object records OCP release '0\.2\.0', which is no release/,
        'STDERR names the value';
};

for my $case (
    [ 'an older cluster'            => stamped('0.004') ],
    [ 'the same release'            => stamped('0.005') ],
    [ 'the same release, 0.0050'    => stamped('0.0050') ],
    [ 'an object without a stamp'   => stamped(undef) ],
    [ 'no object (404)'             => undef ],
) {
    my ($label, $object) = @$case;
    subtest "$label: torn down" => sub {
        my $r = run_destroy(k8s => cluster(cluster => $object));
        torn_down_ok($r, $label);
        is $r->{err}, '', 'nothing on STDERR';
        ok at($r, sub { $_[0][0] eq 'cluster' }) >= 0, 'the stamp was read';
    };
}

subtest 'a read that fails: said once, and the teardown goes on' => sub {
    my $k8s = cluster(cluster_error => "500 Internal Server Error\n");
    my $r = run_destroy(k8s => $k8s);
    torn_down_ok($r, 'read failure');
    is $r->{err},
        "[WARN] Could not check which OCP release this cluster records (could not read"
      . " OCPCluster ocp-system/cluster: 500 Internal Server Error); the teardown goes on.\n",
        'one line on STDERR, with the cause';
};

subtest 'an API that does not answer: nothing read, nothing said about the release' => sub {
    my $config_status = <<'YAML';
nodes:
  - name: ocpt
    provider: ssh
    role: control-plane
    public_ip: ocpt.lan
YAML
    no warnings 'redefine';
    my $project = \&project;
    local *main::project = sub {
        my $config = $project->();
        $config->project_dir->child('.ocp', 'status.yaml')->spew_utf8($config_status);
        return $config;
    };
    my $r = run_destroy(cluster_api => sub { (undef, 'connection refused') });
    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is at($r, sub { $_[0][0] eq 'cluster' }), -1, 'no read';
    unlike $r->{err}, qr/OCP release|records OCP/, 'nothing said about the release';
    like $r->{err}, qr/No cluster lock taken/, 'the lock says it is not taken, as before';
    is_deeply [ deletes($r) ], [ 'ocpt.lan' ], 'the control plane is torn down';
};

done_testing;
