#!/usr/bin/env perl
# karr k481 -- `ocp destroy` takes the cluster lock (OCP::ClusterLock, the
# Lease ocp-system/ocp-run) before it changes anything.
#
# The claims, against the real OCP::ClusterLock over a fake API that keeps
# the Lease:
#
#   1. a lock another run holds stops the teardown -- --force or not:
#      nothing deleted, robocop left alone, the holder named on STDERR,
#      exit 1, the other run's Lease untouched
#   2. a free lock is taken before robocop is stopped and before the first
#      delete, and still held -- by this run, in the Lease -- while the
#      control plane is deleted; it is renewed once (renewTime fresh, on a
#      fake clock) and abandoned, not released: no call to the Lease from
#      the first control plane on (its deletion takes the API, and the
#      Lease, along)
#   2b. a renewal that fails (the API already gone) still abandons: nothing
#      on STDERR, no call to the Lease after it
#   2a. an ocp apply that comes while the control plane is being deleted is
#      refused, by type (OCP::ClusterLock->is_refusal)
#   3. with workers only on the list, it is released after the last one
#   4. the API going away with the control plane says nothing about the
#      lock: no [WARN], no call to the Lease after it
#   5. an API that does not answer at the start: no lock, one [WARN] on
#      STDERR saying so, and the teardown goes on
#   6. a Lease the API cannot serve (an error other than a held lock):
#      said the same way, and the teardown goes on
#   7. a SIGINT while the lock is held ends the run at once, exit 130, and
#      releases the lock on the way out (OCP::Role::Cmd::ClusterLock's
#      handler, run in a forked child here: it exits)

use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON::MaybeXS ();
use Path::Tiny qw(path);
use POSIX ();
use Time::Piece ();

use OCP;
use OCP::Cmd::Destroy;
use OCP::ClusterLock;
use OCP::Config;

my $JSON = JSON::MaybeXS->new(canonical => 1);
sub copy { defined $_[0] ? $JSON->decode($JSON->encode($_[0])) : undef }

# One event log for every fake, so the ORDER is assertable.
my @events;

# The lock's clock (OCP::ClusterLock::_now) while it is set; real time else.
our $CLOCK;

{
    package FakeOcp;
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

{
    package FakeProvider;
    our $ON_DELETE;
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub list_servers_by_cluster { [] }
    sub delete_server {
        my ($self, $id, %opts) = @_;
        push @events, [ delete => $self->{type}, $opts{host} ];
        $ON_DELETE->($opts{host}) if $ON_DELETE;
        return { stdout => '', stderr => '', exit => 0 };
    }
    sub resolve_host { my ($self, %o) = @_; $self->{type} eq 'local' ? '127.0.0.1' : $o{host} }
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

# Kubernetes::REST stand-in. Objects are plain structs (object_to_struct and
# struct_to_object are the identity); the Lease is kept as the API server
# keeps it -- a 404 before it exists, a 409 for a create of an existing one
# or an update from a stale read. {gone} makes every call fail as a dead API
# does; {lease_error} makes the Lease calls fail with it.
{
    package FakeK8s;
    sub new { my ($c, %a) = @_; bless { rv => 0, %a }, $c }
    sub k8s              { $_[0] }
    sub object_to_struct { $_[1] }
    sub struct_to_object { $_[2] }
    sub expand_class     { 'IO::K8s::Api::Coordination::V1::Lease' }
    sub _alive {
        my ($self, $what) = @_;
        die "connection refused\n" if $self->{gone};
        die $self->{lease_error} if $what eq 'Lease' && $self->{lease_error};
    }
    sub list {
        my ($self, $kind) = @_;
        $self->_alive($kind);
        return FakeList->new(@{ $self->{$kind} // [] });
    }
    sub patch {
        my ($self, $kind, $name, %a) = @_;
        $self->_alive($kind);
        push @events, [ patch => $kind, $name ];
        return 1;
    }
    # The Lease in memory, or in {lease_file} when a forked run keeps it.
    sub lease {
        my ($self, @set) = @_;
        my $file = $self->{lease_file};
        if (@set) {
            $self->{lease} = main::copy($set[0]);
            Path::Tiny::path($file)->spew_utf8($JSON->encode($set[0])) if $file;
        }
        return $file && -s $file ? $JSON->decode(Path::Tiny::path($file)->slurp_utf8)
                                 : $self->{lease};
    }
    sub get {
        my ($self, $kind, $name) = @_;
        push @events, [ lease => 'get' ];
        $self->_alive($kind);
        my $lease = $self->lease or die "404 Not Found\n";
        return main::copy($lease);
    }
    sub create {
        my ($self, $obj) = @_;
        push @events, [ lease => 'create', $obj->{spec}{holderIdentity} ];
        $self->_alive('Lease');
        die "409 Conflict\n" if $self->lease;
        $obj->{metadata}{resourceVersion} = ++$self->{rv};
        $self->lease($obj);
        return $obj;
    }
    sub update {
        my ($self, $obj) = @_;
        push @events, [ lease => 'update', $obj->{spec}{holderIdentity} ];
        $self->_alive('Lease');
        die "409 Conflict\n"
            if ($obj->{metadata}{resourceVersion} // '') ne ($self->lease->{metadata}{resourceVersion} // '');
        $obj->{metadata}{resourceVersion} = ++$self->{rv};
        $self->lease($obj);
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

# A worker and the control plane, both ssh, both from their OCPNodes.
sub cluster {
    my (%a) = @_;
    return FakeK8s->new(
        OCPNodeProvider => [ { metadata => { name => 'ssh-default' }, spec => { type => 'ssh' } } ],
        OCPNode => [
            ocpnode('ocpt-w', host => 'ocpt-w.lan'),
            ($a{workers_only} ? () : ocpnode('ocpt', role => 'control-plane', host => 'ocpt.lan')),
        ],
        %a,
    );
}

sub run_destroy {
    my ($config, %a) = @_;
    @events = ();

    my $cmd = OCP::Cmd::Destroy->new(
        command_chain => [ FakeOcp->new(config => $config->file) ],
        force         => 1,
        ($a{k8s} ? (k8s => $a{k8s}) : ()),
    );

    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die;
    open my $efh, '>', \$err or die;
    my @ret = do {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        local $ENV{OCP_LOCK_HOLDER} = 'carol@test';
        local $OCP::ClusterLock::RENEW_INTERVAL = 0;
        local $FakeProvider::ON_DELETE = $a{on_delete};
        no warnings 'redefine';
        my $now = \&OCP::ClusterLock::_now;
        local *OCP::ClusterLock::_now = sub { $CLOCK // $now->(@_) };
        local *OCP::Provider::for_spec = sub { FakeProvider->new(type => $_[1]{provider}) };
        local *OCP::Secrets::hetzner_token = sub { undef };
        local *OCP::Cmd::Destroy::cluster_ssh_key = sub { FakeKey->new };
        local *OCP::Cmd::Destroy::cluster_api = $a{cluster_api} if $a{cluster_api};
        eval { $cmd->execute([], []) };
    };
    return { out => $out, err => $err, ex => $@, ret => $ret[0], events => [@events] };
}

sub deletes { map { $_->[2] } grep { $_->[0] eq 'delete' } @{ $_[0]{events} } }

# The index of the first event matching $test, or -1.
sub at {
    my ($r, $test) = @_;
    my $events = $r->{events};
    for my $i (0 .. $#$events) { return $i if $test->($events->[$i]) }
    return -1;
}

sub now_micro { Time::Piece::gmtime()->strftime('%Y-%m-%dT%H:%M:%S').'.000000Z' }

# ------------------------------------------------------------------ claims

subtest 'a lock another run holds stops the teardown, --force or not' => sub {
    my $held = {
        apiVersion => 'coordination.k8s.io/v1',
        kind       => 'Lease',
        metadata   => {
            name => 'ocp-run', namespace => 'ocp-system', resourceVersion => '7',
            annotations => { 'ocp.internal/command' => 'apply' },
        },
        spec => {
            holderIdentity       => 'bob@desk run 0000beef',
            leaseDurationSeconds => 120,
            acquireTime          => now_micro(),
            renewTime            => now_micro(),
        },
    };
    my $k8s = cluster(lease => copy($held));
    my $r = run_destroy(project(), k8s => $k8s);

    is $r->{ex}, '', 'no die: the refusal is said and returned' or diag $r->{ex};
    is $r->{ret}, 1, 'exit 1';
    is_deeply [ deletes($r) ], [], 'nothing deleted';
    is at($r, sub { $_[0][0] eq 'patch' }), -1, 'robocop left alone';
    like $r->{err}, qr/\A\[!!\] the cluster is locked by bob\@desk run 0000beef \(ocp apply\), held for \d+s; the lock expires in /,
        'STDERR names the holder and its command';
    like $r->{err}, qr/Nothing was deleted\. Run `ocp destroy` again once that run is done\./,
        'and says nothing was deleted';
    unlike $r->{out}, qr/Deleting|Nodes to destroy/, 'nothing listed or deleted on STDOUT';
    is $k8s->{lease}{spec}{holderIdentity}, 'bob@desk run 0000beef', "the other run's lock untouched";
    is_deeply [ grep { $_->[0] eq 'lease' && $_->[1] ne 'get' } @{ $r->{events} } ], [],
        'no write to the Lease';
};

subtest 'a free lock is taken first and held through the control plane, abandoned' => sub {
    my $k8s = cluster();
    my %at_cp;
    my $t0 = time - 100;
    local $CLOCK = $t0;
    my $r = run_destroy(project(), k8s => $k8s, on_delete => sub {
        # The worker takes 100 s; the renewal before the control plane
        # happens at its end.
        $CLOCK = $t0 + 100 if $_[0] eq 'ocpt-w.lan';
        return unless $_[0] eq 'ocpt.lan';
        %at_cp = (holder => $k8s->lease->{spec}{holderIdentity},
                  renew  => $k8s->lease->{spec}{renewTime},
                  events => scalar @events);
    });

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is $r->{ret}, 0, 'exit 0';
    like $r->{out}, qr/Cluster destroyed\./, 'a clean teardown';
    is $r->{err}, '', 'nothing on STDERR';
    is_deeply [ deletes($r) ], [ 'ocpt-w.lan', 'ocpt.lan' ], 'worker, then control plane';

    my $take    = at($r, sub { $_[0][0] eq 'lease' && $_[0][1] eq 'create' });
    my $robocop = at($r, sub { $_[0][0] eq 'patch' });
    my $worker  = at($r, sub { $_[0][0] eq 'delete' && $_[0][2] eq 'ocpt-w.lan' });
    my $cp      = at($r, sub { $_[0][0] eq 'delete' && $_[0][2] eq 'ocpt.lan' });
    ok $take >= 0, 'the lock was taken';
    my $me = $r->{events}[$take][2];
    like $me, qr/\Acarol\@test run [0-9a-f]{8}\z/, 'by this run';
    ok $take < $robocop && $robocop < $worker, 'taken before robocop is stopped and before the first delete';
    is $at_cp{holder}, $me, 'the Lease is held by this run while the control plane is deleted';
    is $at_cp{renew}, OCP::ClusterLock->_microtime($t0 + 100),
        'renewed right before the abandon: renewTime is the moment the worker was done';
    isnt $at_cp{renew}, $k8s->lease->{spec}{acquireTime}, 'not the time it was taken';
    is_deeply [ map { [ @$_[0, 1] ] } grep { $_->[0] eq 'lease' } @{ $r->{events} }[$worker .. $#{ $r->{events} }] ],
        [ [ lease => 'get' ], [ lease => 'update' ] ],
        'from the worker on: the one renewal (read, write), nothing else';
    is $r->{events}[ at($r, sub { $_[0][0] eq 'lease' && $_[0][1] eq 'update' }) ][2], $me,
        'a renewal, not a release: it keeps this run as holder';
    is_deeply [ grep { $_->[0] eq 'lease' } @{ $r->{events} }[$cp .. $#{ $r->{events} }] ], [],
        'abandoned: no call to the Lease from the control plane on';
    is $k8s->{lease}{metadata}{annotations}{'ocp.internal/command'}, 'destroy', 'the Lease says ocp destroy';
    is $k8s->{lease}{spec}{holderIdentity}, $me, 'and is left held: it goes with the cluster';
};

subtest 'a renewal that fails before the abandon: abandoned all the same, quietly' => sub {
    my $k8s = cluster();
    my $r = run_destroy(project(), k8s => $k8s,
        on_delete => sub { $k8s->{gone} = 1 if $_[0] eq 'ocpt-w.lan' });

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is $r->{ret}, 0, 'exit 0';
    is $r->{err}, '', 'nothing on STDERR';
    is_deeply [ deletes($r) ], [ 'ocpt-w.lan', 'ocpt.lan' ], 'the control plane is torn down';
    my $worker = at($r, sub { $_[0][0] eq 'delete' && $_[0][2] eq 'ocpt-w.lan' });
    is_deeply [ grep { $_->[0] eq 'lease' } @{ $r->{events} }[$worker .. $#{ $r->{events} }] ],
        [ [ lease => 'get' ] ], 'the one renewal tried (its read failed), no call to the Lease after it';
    like $k8s->{lease}{spec}{holderIdentity}, qr/\Acarol\@test run /, 'the Lease is left as it was: held';
};

subtest 'an ocp apply during the control-plane deletes is refused' => sub {
    my $k8s = cluster();
    my ($ok, $err);
    my $r = run_destroy(project(), k8s => $k8s, on_delete => sub {
        return unless $_[0] eq 'ocpt.lan';
        local $OCP::ClusterLock::RENEW_INTERVAL = 0;
        my $apply = OCP::ClusterLock->new(api => $k8s, command => 'apply', holder => 'dave@other');
        $ok  = eval { $apply->acquire; 1 };
        $err = $@;
    });

    is $r->{ret}, 0, 'the teardown ran through' or diag $r->{err}, $r->{ex};
    ok !$ok, 'the apply did not get the lock';
    ok(OCP::ClusterLock->is_refusal($err), 'refused because the teardown holds it, by type')
        or diag $err;
    like "$err", qr/\Athe cluster is locked by carol\@test run [0-9a-f]{8} \(ocp destroy\), held for /,
        'naming the teardown';
};

subtest 'workers only: released after the last one' => sub {
    my $k8s = cluster(workers_only => 1);
    my $r = run_destroy(project(), k8s => $k8s);

    is $r->{ret}, 0, 'exit 0' or diag $r->{err}, $r->{ex};
    is_deeply [ deletes($r) ], [ 'ocpt-w.lan' ], 'the worker deleted';
    my $release = at($r, sub { $_[0][0] eq 'lease' && $_[0][1] eq 'update' && !defined $_[0][2] });
    ok $release > at($r, sub { $_[0][0] eq 'delete' }), 'released after it';
    ok !defined $k8s->{lease}{spec}{holderIdentity}, 'the lock is free';
};

subtest 'the API gone with the control plane: nothing said about the lock' => sub {
    my $k8s = cluster();
    my $r = run_destroy(project(), k8s => $k8s,
        on_delete => sub { $k8s->{gone} = 1 if $_[0] eq 'ocpt.lan' });

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is $r->{ret}, 0, 'exit 0';
    is $r->{err}, '', 'nothing on STDERR: no [WARN] about a lock that went with the cluster';
    my $cp = at($r, sub { $_[0][0] eq 'delete' && $_[0][2] eq 'ocpt.lan' });
    is_deeply [ grep { $_->[0] eq 'lease' } @{ $r->{events} }[$cp .. $#{ $r->{events} }] ], [],
        'no call to the Lease after the control plane went';
};

subtest 'the API does not answer at the start: said, and the teardown goes on' => sub {
    my $config = project();
    $config->project_dir->child('.ocp', 'status.yaml')->spew_utf8(<<'YAML');
nodes:
  - name: ocpt
    provider: ssh
    role: control-plane
    public_ip: ocpt.lan
YAML
    my $r = run_destroy($config, cluster_api => sub { (undef, 'connection refused') });

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    like $r->{err}, qr/^\[WARN\] No cluster lock taken \(the cluster API does not answer\): no other ocp command that takes$/m,
        'no lock, said on STDERR';
    my $said = () = $r->{err} =~ /No cluster lock taken/g;
    is $said, 1, 'once';
    is_deeply [ deletes($r) ], [ 'ocpt.lan' ], 'the control plane is torn down all the same';
};

subtest 'a Lease the API cannot serve: said, and the teardown goes on' => sub {
    my $k8s = cluster(lease_error => "403 Forbidden: leases.coordination.k8s.io is forbidden\n");
    my $r = run_destroy(project(), k8s => $k8s);

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is $r->{ret}, 0, 'exit 0: no lock is no failure of the teardown';
    like $r->{err}, qr/\A\[WARN\] No cluster lock taken \(could not read Lease ocp-system\/ocp-run: 403 Forbidden[^\n]*\): no other ocp command/,
        'the cause on STDERR';
    is_deeply [ deletes($r) ], [ 'ocpt-w.lan', 'ocpt.lan' ], 'everything torn down';
};

subtest 'SIGINT while the lock is held: the run ends, the lock is released' => sub {
    my $dir     = path(tempdir(CLEANUP => 1));
    my $deleted = $dir->child('deleted');
    my $k8s     = cluster(lease_file => $dir->child('lease.json')->stringify);
    my $config  = project();

    my $pid = fork // die "fork: $!";
    if ($pid == 0) {
        run_destroy($config, k8s => $k8s, on_delete => sub {
            $deleted->append_utf8($_[0]."\n");
            kill 'INT', $$ if $_[0] eq 'ocpt-w.lan';
        });
        POSIX::_exit(0);   # not reached: the handler exits
    }
    waitpid $pid, 0;

    is $? >> 8, 130, 'exit 130 (128 + SIGINT)';
    is $deleted->exists ? $deleted->slurp_utf8 : '', "ocpt-w.lan\n", 'the control plane is not gone on to';
    my $lease = $k8s->lease;
    ok $lease, 'the lock had been taken';
    ok !defined $lease->{spec}{holderIdentity}, 'and is released on the way out';
};

done_testing;
