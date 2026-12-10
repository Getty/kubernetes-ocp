#!/usr/bin/env perl
# karr k481 -- ocp apply and ocp update take the cluster lock
# (OCP::ClusterLock, the Lease ocp-system/ocp-run) through
# OCP::Role::Cmd::ClusterLock. The lock itself is t/481-cluster-lock.t's.
#
# The claims:
#
#   1. both commands consume the role
#   2. ocp apply, from OCP->run_cli as bin/ocp runs it, against a cluster
#      whose lock another run holds: exit 1, STDERR the lock's refusal and
#      nothing else, naming the holder and its command; the only write before
#      it is ocp-system (where the Lease lives), and nothing after it --
#      no CRDs, no cluster object, no adoption
#   3. ocp update the same way: the plan is printed, then the refusal; no
#      component updated, nothing recorded
#   4. ocp update --dry-run takes no lock (the Lease is not even read), and
#      neither does an apply whose dry_run is set
#   5. apply takes the lock in ensure_cluster_object and releases it when
#      execute ends -- after the single exit, whose release stamp is the last
#      write -- and when a die unwinds out of execute
#   6. update takes it after the plan and before the first change, and
#      releases it when execute ends, also when a component failed
#   7. leaving execute restores the INT/TERM handlers that were there before
#   8. Ctrl-C (SIGINT) and SIGTERM while the lock is held release it and end
#      the run 128 + the signal's number, even inside an eval that would
#      swallow a die; a process forked from the run (no exec) that takes the
#      signal releases nothing and dies of it
#
# Network-free and cluster-free: dev-mode projects in temp dirs, a fake api
# that keeps a held Lease for the real OCP::ClusterLock (claims 2-4), a
# recording lock class for the rest. The signal claims fork.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use JSON::MaybeXS ();
use POSIX ();
use Path::Tiny qw( path );
use Time::Piece ();

BEGIN { $ENV{ANSI_COLORS_DISABLED} = 1 }

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Update;
use OCP::ClusterLock;
use OCP::ClusterObject;
use OCP::ErrorLine;
use OCP::Secrets;
use OCP::Versions;
use OCPTest::Cli qw( run_ocp );

OCP::ErrorLine::set_cluster_endpoint(undef);

local @ARGV = ();
my $ocp = OCP->new;

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{KUBECONFIG};
delete local $ENV{HETZNER_API_TOKEN};

my $JSON    = JSON::MaybeXS->new(utf8 => 1, canonical => 1);
my $HOLDER  = 'bob@desk run 1234abcd';
my $CURRENT = $OCP::VERSION;
my %PINS    = %{ OCP::Versions->get_versions($CURRENT)->{components} };

#### fakes

# What the real OCP::ClusterLock reads through: get answers the Lease
# ocp-system/ocp-run (held by $HOLDER since 3m12s, renewed now) and the
# stamped cluster object update reads; every other get is a 404. ensure is
# recorded (ocp-system); every other write is recorded and dies. Calls go to
# a file, so a run in a child process is seen by the test.
package LockApi {
    sub new { my ($c, %a) = @_; bless { %a }, $c }
    sub k8s { bless {}, 'LockApi::K8s' }
    sub note { my ($self, @w) = @_; Path::Tiny::path($self->{log})->append(join(' ', @w)."\n") }
    sub get {
        my ($self, $kind, $name) = @_;
        $self->note('get', $kind, $name);
        return main::held_lease() if $kind eq 'Lease' && $name eq 'ocp-run';
        return main::stamped_object() if $kind eq 'OCPCluster';
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub ensure {
        my ($self, $obj) = @_;
        $self->note('ensure', $obj->{kind}.'/'.$obj->{metadata}{name});
        return $obj;
    }
    for my $m (qw( create update patch patch_status apply delete _request )) {
        no strict 'refs';
        *{$m} = sub { $_[0]->note($m); die "LockApi: unexpected $m\n" };
    }
}
package LockApi::K8s { sub object_to_struct { $_[1] } }

# A lock that records [ acquire|release => command ] in @RecLock::EVENTS (and
# prints "released COMMAND" on STDOUT when $RecLock::PRINT is set, for a
# forked child); release only once, and on its way out as the real one.
package RecLock {
    our (@EVENTS, $PRINT);
    sub new { my ($c, %a) = @_; bless { %a }, $c }
    sub acquire { my ($s) = @_; push @EVENTS, [ acquire => $s->{command} ]; $s->{held} = 1; $s }
    sub release {
        my ($s) = @_;
        return 0 unless delete $s->{held};
        push @EVENTS, [ release => $s->{command} ];
        print "released $s->{command}\n" if $PRINT;
        return 1;
    }
    sub DESTROY { local ($@, $!, $?); $_[0]->release unless ${^GLOBAL_PHASE} eq 'DESTRUCT' }
}

# A command with nothing but the role, for the signal claims.
package SigCmd {
    use Moo;
    has dry_run => (is => 'ro');
    has body    => (is => 'ro');
    sub execute { my ($self) = @_; $self->_take_cluster_lock(undef, 'sig'); return $self->body->($self) }
    with 'OCP::Role::Cmd::ClusterLock';
    sub _cluster_lock_class { 'RecLock' }
}

package FakeOcp {
    sub new     { my ($c, %a) = @_; bless { %a }, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

package main;

sub micro { Time::Piece::gmtime(int $_[0])->strftime('%Y-%m-%dT%H:%M:%S').'.000000Z' }

sub held_lease {
    return {
        apiVersion => 'coordination.k8s.io/v1', kind => 'Lease',
        metadata   => { name => 'ocp-run', namespace => 'ocp-system', resourceVersion => '7',
                        annotations => { 'ocp.internal/command' => 'destroy' } },
        spec       => { holderIdentity => $HOLDER, leaseDurationSeconds => 120,
                        acquireTime => micro(time - 192), renewTime => micro(time) },
    };
}

sub stamped_object {
    return {
        apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
        metadata   => { name => 'cluster', namespace => 'ocp-system' },
        spec       => { clusterName => 'k481' },
        status     => { release => { ocpVersion => '0.000' } },
    };
}

my $REFUSAL = qr/\AError: the cluster is locked by \Q$HOLDER\E \(ocp destroy\), held for 3m1[2-4]s; the lock expires in (?:1m5\d|2m00)s unless its holder renews it\n\z/;

# A dev-mode project whose cluster is up (t/444's): ocp.yaml with an ssh
# control plane, the age key in .ocp/, kubeconfig.yaml encrypted to it.
sub deployed_project {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(
        "name: k481\nkubernetes:\n  dist: k3s\ncontrol_planes:\n  provider: ssh\n  host: cp.k481.test\n");
    my $s = OCP::Secrets->new(project_dir => $dir, ocp => $ocp);
    $s->generate_age_key;
    $s->save_kubeconfig("apiVersion: v1\nkind: Config\nclusters: []\n");
    return $dir;
}

sub calls { my ($log) = @_; return -e $log ? [ path($log)->lines_utf8({ chomp => 1 }) ] : [] }

# In the child: the cluster API is the fake; ocp update plans from '0.000',
# whose cert-manager pin is older, and the upgrade itself is a note.
sub on_fake_api {
    my ($log) = @_;
    return sub {
        no warnings 'redefine';
        my $api = LockApi->new(log => $log);
        *OCP::Cmd::Apply::_k8s_api  = sub { $api };
        *OCP::Cmd::Update::_k8s_api = sub { $api };
        *OCP::Cmd::Update::_update_via_api = sub { $api->note('upgraded', $_[2]); 1 };
        $OCP::Versions::VERSIONS = { %$OCP::Versions::VERSIONS,
            '0.000' => { components => { %PINS, cert_manager => '0.0.1' } } };
    };
}

#### 1. both commands

subtest 'ocp apply and ocp update consume the role' => sub {
    ok(OCP::Cmd::Apply->does('OCP::Role::Cmd::ClusterLock'), 'apply');
    ok(OCP::Cmd::Update->does('OCP::Role::Cmd::ClusterLock'), 'update');
    is(OCP::Cmd::Apply->_cluster_lock_class, 'OCP::ClusterLock', 'the real lock, apply');
    is(OCP::Cmd::Update->_cluster_lock_class, 'OCP::ClusterLock', 'the real lock, update');
};

#### 2. ocp apply refused

subtest 'ocp apply while another run holds the lock: refused before any write but ocp-system' => sub {
    my $dir = deployed_project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, on_fake_api($log), 'apply');
    is $r->{signal}, 0, 'no signal';
    is $r->{exit}, 1, 'exit 1';
    like $r->{err}, $REFUSAL, 'STDERR: the refusal, naming the holder and its command, and nothing else'
        or diag $r->{err};
    like $r->{out}, qr/^\[ok\] Cluster already exists/m, 'premise: the reconcile path';
    unlike $r->{out}, qr/ensured OCPCluster|Adopted|Checking for drift/, 'nothing after the lock on STDOUT';
    unlike $r->{out}, qr/locked by/, 'the refusal is not on STDOUT';
    is_deeply calls($log), [ 'ensure Namespace/ocp-system', 'get Lease ocp-run' ],
        'ocp-system, then the Lease read -- no CRDs, no cluster object, no other write'
        or diag explain calls($log);
};

#### 3. ocp update refused

subtest 'ocp update while another run holds the lock: refused after the plan, nothing changed' => sub {
    my $dir = deployed_project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, on_fake_api($log), 'update', '--component', 'cert_manager');
    is $r->{signal}, 0, 'no signal';
    is $r->{exit}, 1, 'exit 1';
    like $r->{err}, $REFUSAL, 'STDERR: the refusal, and nothing else' or diag $r->{err};
    like $r->{out}, qr/^Updates planned:$/m, 'the plan was printed';
    unlike $r->{out}, qr/Starting updates/, 'no update started';
    is_deeply calls($log), [ 'get OCPCluster cluster', 'get Lease ocp-run' ],
        'the stamp read, the Lease read; nothing upgraded, nothing written'
        or diag explain calls($log);
};

#### 4. dry runs take none

subtest 'ocp update --dry-run takes no lock' => sub {
    my $dir = deployed_project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, on_fake_api($log), 'update', '--component', 'cert_manager', '--dry-run');
    is $r->{exit}, 0, 'exit 0' or diag $r->{err};
    like $r->{out}, qr/Dry-run mode\. No changes made\./, 'the dry run';
    is_deeply calls($log), [ 'get OCPCluster cluster' ], 'the Lease is not even read';
};

subtest 'an apply with dry_run takes no lock' => sub {
    local @RecLock::EVENTS;
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_cluster_lock_class = sub { 'RecLock' };
    my $apply = OCP::Cmd::Apply->new(command_chain => [ FakeOcp->new ], dry_run => 1);
    is $apply->_take_cluster_lock(LockApi->new(log => '/dev/null'), 'apply'), undef, 'nothing taken';
    is_deeply \@RecLock::EVENTS, [], 'no lock built';
};

#### 5. apply: held until execute ends

sub apply_on {
    my ($dir) = @_;
    return OCP::Cmd::Apply->new(
        command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ]);
}

sub quietly {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    local *STDOUT;
    local *STDERR;
    open STDOUT, '>', \$out or die $!;
    open STDERR, '>', \$err or die $!;
    my $rv = eval { $code->() };
    return { rv => $rv, died => $@, out => $out, err => $err };
}

subtest 'apply: taken in ensure_cluster_object, released after the single exit' => sub {
    local @RecLock::EVENTS;
    my $dir = deployed_project();
    my $api = LockApi->new(log => $dir->child('calls')->stringify);
    my $apply = apply_on($dir);
    no warnings qw( redefine once );
    local *OCP::Cmd::Apply::_cluster_lock_class = sub { 'RecLock' };
    local *OCP::Cmd::Apply::_k8s_api = sub { $api };
    local *OCP::Cmd::Apply::_ensure_crds = sub { 1 };
    local *OCP::Cmd::Apply::_cluster_object = sub { bless {}, 'NoObject' };
    local *NoObject::ensure_spec = sub { push @RecLock::EVENTS, [ 'spec' ] };
    local *NoObject::adopt_local = sub { { lines => [], warnings => [] } };
    # k487: the release read after the lock; this cluster's is this ocp's.
    local *NoObject::recorded_release = sub { { state => 'recorded', version => $CURRENT } };
    local *OCP::Cmd::Apply::_reconcile_components = sub {
        my ($self, $config) = @_;
        OCP::Cmd::Apply::CR::ensure_cluster_object($self, $api, $config);
        return { cp_name => 'cp', cp_ip => '1.2.3.4' };
    };
    local *OCP::Cmd::Apply::_finish_apply = sub {
        push @RecLock::EVENTS, [ finish => ($_[0]{_cluster_lock} ? 'held' : 'free') ];
        return 0;
    };
    my $r = quietly(sub { $apply->execute([], []) });
    is $r->{died}, '', 'ran' or diag $r->{died};
    is_deeply \@RecLock::EVENTS,
        [ [ acquire => 'apply' ], [ 'spec' ], [ finish => 'held' ], [ release => 'apply' ] ],
        'acquired before the spec, held through the single exit, released after it'
        or diag explain \@RecLock::EVENTS;
    ok !$apply->{_cluster_lock}, 'nothing left on the command';
};

subtest 'apply: a die out of execute releases the lock' => sub {
    local @RecLock::EVENTS;
    my $dir = deployed_project();
    my $api = LockApi->new(log => $dir->child('calls')->stringify);
    my $apply = apply_on($dir);
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_cluster_lock_class = sub { 'RecLock' };
    local *OCP::Cmd::Apply::_reconcile_components = sub {
        $_[0]->_take_cluster_lock($api, 'apply');
        die "k481 boom\n";
    };
    my $r = quietly(sub { $apply->execute([], []) });
    is $r->{died}, "k481 boom\n", 'died';
    is_deeply \@RecLock::EVENTS, [ [ acquire => 'apply' ], [ release => 'apply' ] ], 'released'
        or diag explain \@RecLock::EVENTS;
};

#### 6. update: after the plan, before the first change

sub run_update {
    my ($dir, %o) = @_;
    my $api = LockApi->new(log => $dir->child('calls')->stringify);
    local $OCP::Versions::VERSIONS = { %$OCP::Versions::VERSIONS,
        '0.000' => { components => { %PINS, cert_manager => '0.0.1' } } };
    no warnings qw( redefine once );
    local *OCP::Cmd::Update::_cluster_lock_class = sub { 'RecLock' };
    local *OCP::Cmd::Update::_k8s_api = sub { $api };
    local *OCP::Cmd::Update::_cluster_object = sub { bless {}, 'UpdObject' };
    local *UpdObject::read = sub { stamped_object() };
    # k487: the stamp as OCP::ClusterObject reads it, over the read above.
    local *UpdObject::recorded_release = sub { OCP::ClusterObject::recorded_release($_[0]) };
    local *UpdObject::set_component = sub { push @RecLock::EVENTS, [ 'record' ]; 1 };
    local *UpdObject::stamp_release = sub { push @RecLock::EVENTS, [ 'stamp' ]; 1 };
    local *OCP::Cmd::Update::_update_via_api = sub {
        push @RecLock::EVENTS, [ upgrade => ($_[0]{_cluster_lock} ? 'held' : 'free') ];
        die "k481 upgrade failed\n" if $o{fail};
        1;
    };
    my $cmd = OCP::Cmd::Update->new(
        command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ],
        component     => 'cert_manager');
    my $r = quietly(sub { $cmd->execute([], []) });
    $r->{cmd} = $cmd;
    return $r;
}

subtest 'update: taken before the first change, released at the end' => sub {
    local @RecLock::EVENTS;
    my $r = run_update(deployed_project());
    is $r->{died}, '', 'ran' or diag $r->{died};
    is $r->{rv}, 0, 'exit 0' or diag $r->{err};
    is_deeply \@RecLock::EVENTS,
        [ [ acquire => 'update' ], [ upgrade => 'held' ], [ 'record' ], [ 'stamp' ], [ release => 'update' ] ],
        'acquired, held through the upgrade and the records, released'
        or diag explain \@RecLock::EVENTS;
    ok !$r->{cmd}{_cluster_lock}, 'nothing left on the command';
};

subtest 'update: a failed component still releases' => sub {
    local @RecLock::EVENTS;
    my $r = run_update(deployed_project(), fail => 1);
    is $r->{rv}, 1, 'exit 1';
    is_deeply \@RecLock::EVENTS,
        [ [ acquire => 'update' ], [ upgrade => 'held' ], [ release => 'update' ] ], 'released'
        or diag explain \@RecLock::EVENTS;
};

#### 7. the handlers come back

subtest 'leaving execute restores the INT and TERM handlers' => sub {
    local @RecLock::EVENTS;
    my $int  = sub { 'int' };
    local $SIG{INT}  = $int;
    local $SIG{TERM} = 'IGNORE';
    my $inside;
    SigCmd->new(body => sub { $inside = [ $SIG{INT}, $SIG{TERM} ]; 0 })->execute;
    ok ref $inside->[0] eq 'CODE' && $inside->[0] != $int, 'inside: the lock\'s INT handler';
    ok ref $inside->[1] eq 'CODE', 'inside: the lock\'s TERM handler';
    is $SIG{INT}, $int, 'INT restored';
    is $SIG{TERM}, 'IGNORE', 'TERM restored';
    is_deeply \@RecLock::EVENTS, [ [ acquire => 'sig' ], [ release => 'sig' ] ], 'taken and released';
};

#### 8. signals

# $body runs in a child inside SigCmd->execute, the lock held; STDOUT and
# STDERR to files. Returns exit code, signal and both outputs.
sub in_child {
    my ($body) = @_;
    my $io = path(tempdir(CLEANUP => 1));
    my ($out, $err) = map { $io->child($_)->stringify } qw( out err );
    my $pid = fork // die "fork: $!";
    unless ($pid) {
        eval q{ END { close STDOUT; close STDERR; POSIX::_exit($?) } 1 } or POSIX::_exit(96);
        open STDOUT, '>', $out or POSIX::_exit(95);
        open STDERR, '>', $err or POSIX::_exit(95);
        STDOUT->autoflush(1);
        $RecLock::PRINT = 1;
        alarm 30;
        my $rc = eval { SigCmd->new(body => $body)->execute } // 97;
        print "returned $rc\n";
        exit 0;
    }
    waitpid $pid, 0;
    return { exit => $? >> 8, signal => $? & 127,
             out => path($out)->slurp_utf8, err => path($err)->slurp_utf8 };
}

for my $sig (qw( INT TERM )) {
    my $number = $sig eq 'INT' ? POSIX::SIGINT() : POSIX::SIGTERM();
    subtest "SIG$sig while the lock is held: released, exit ".(128 + $number) => sub {
        my $r = in_child(sub {
            # An eval that turns a die into a warning and goes on, as the
            # apply steps do: a die from the handler would end here.
            eval { kill $sig, $$; sleep 5; 1 };
            print "went on\n";
            return 0;
        });
        is $r->{signal}, 0, 'no signal death: the handler ended it';
        is $r->{exit}, 128 + $number, 'exit 128 + '.$number;
        is $r->{out}, "released sig\n", 'released, and nothing after it ran' or diag $r->{out};
        is $r->{err}, "\nInterrupted (SIG$sig); releasing the cluster lock\n", 'one line on STDERR'
            or diag $r->{err};
    };
}

subtest 'a process forked from the run takes the signal as it is, releases nothing' => sub {
    my $r = in_child(sub {
        my $pid = fork // die "fork: $!";
        unless ($pid) {
            kill 'INT', $$;
            sleep 5;
            POSIX::_exit(0);
        }
        waitpid $pid, 0;
        print 'grandchild signal '.($? & 127)."\n";
        return 0;
    });
    is $r->{exit}, 0, 'the run went on';
    is $r->{out}, "grandchild signal 2\nreleased sig\nreturned 0\n",
        'the forked process died of SIGINT; the run released at its own end'
        or diag $r->{out};
    is $r->{err}, '', 'nothing on STDERR';
};

done_testing;
