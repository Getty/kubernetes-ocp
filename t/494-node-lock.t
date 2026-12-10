#!/usr/bin/env perl
# karr k494 -- ocp node add and ocp node rm take the cluster lock (k481,
# OCP::ClusterLock, the Lease ocp-system/ocp-run) through
# OCP::Role::Cmd::ClusterLock, as apply, update, destroy and robocop bundle
# do. The lock itself is t/481-cluster-lock.t's.
#
# The claims:
#
#   1. both commands consume the role, with the real lock class
#   2. a node add / node rm while another run holds the lock, from
#      OCP->run_cli as bin/ocp runs it: exit 1, STDERR the lock's refusal
#      naming the holder and its command, nothing on STDOUT, and nothing
#      written, probed or torn down -- the only calls are reads, the Lease
#      read last
#   3. the same refusal from execute: the error is the lock's Refused object
#      (OCP::ClusterLock->is_refusal), and node add asks no PIN2 / probes no
#      host, node rm builds no provider (no key, no PIN2), before it
#   4. node add takes the lock after its reads and before the host preflight
#      and the OCPNode write, holds it through the drive of the node -- its
#      own (CLI) or the wait for robocop -- and releases it when execute
#      ends; with --nowait right after the write
#   5. node add: a die out of the drive releases the lock; a node that does
#      not reach Ready (exit 1) releases it too
#   6. node rm takes the lock once the OCPNode is found, before the provider
#      and the teardown, and releases it when execute ends -- also with
#      --keep_machine, and also when the teardown dies
#   7. what needs no lock takes none: a node add refused for a Failed OCPNode
#      (k448), a node rm of a name that is no OCPNode
#
# Network-free and cluster-free: a fake api that records every call (and
# holds a Lease for the real OCP::ClusterLock, claims 2-3), the recording
# lock of OCPTest::FakeClusterLock for the rest.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use Time::Piece ();

BEGIN { $ENV{ANSI_COLORS_DISABLED} = 1 }

# node add waits 5 seconds before it polls for robocop; not here.
BEGIN { *CORE::GLOBAL::sleep = sub { 0 } }

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::ClusterLock;
use OCP::Cmd::Node::Add;
use OCP::Cmd::Node::Rm;
use OCP::ErrorLine;
use OCP::Node;
use OCPTest::Cli qw( run_ocp );
use OCPTest::FakeClusterLock;

OCP::ErrorLine::set_cluster_endpoint(undef);

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{KUBECONFIG};
delete local $ENV{HETZNER_API_TOKEN};

my $HOLDER = 'bob@desk run 1234abcd';

#### fakes

# The cluster as both commands read it: one ssh provider, the OCPNodes
# given, a Lease ocp-run held by $HOLDER when held => 1; every other get a
# 404. Every call is recorded -- in a file when log => is given, so a run in
# a child is seen by the test -- and every write also goes into
# @OCPTest::FakeClusterLock::EVENTS, so its place against acquire and
# release shows.
package FakeApi {
    sub new { my ($c, %a) = @_; bless { nodes => {}, calls => [], %a }, $c }
    sub k8s { bless {}, 'FakeApi::IO' }
    sub note {
        my ($s, @w) = @_;
        push @{ $s->{calls} }, join ' ', @w;
        Path::Tiny::path($s->{log})->append(join(' ', @w)."\n") if $s->{log};
    }
    sub get {
        my ($s, $kind, @r) = @_;
        my %a = @r % 2 ? (name => @r) : @r;
        $s->note('get', $kind, $a{name});
        return main::held_lease() if $kind eq 'Lease' && $a{name} eq 'ocp-run' && $s->{held};
        return main::provider() if $kind eq 'OCPNodeProvider' && $a{name} eq 'ssh-default';
        return $s->{nodes}{ $a{name} } if $kind eq 'OCPNode' && $s->{nodes}{ $a{name} };
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub list {
        my ($s, $kind) = @_;
        $s->note('list', $kind);
        return FakeApi::List->new($kind eq 'OCPNodeProvider' ? [ main::provider() ]
            : $kind eq 'OCPNode' ? [ values %{ $s->{nodes} } ] : []);
    }
    for my $m (qw( ensure create update patch patch_status delete _request )) {
        no strict 'refs';
        *{$m} = sub {
            my ($s, @a) = @_;
            $s->note('write', $m);
            push @OCPTest::FakeClusterLock::EVENTS, [ $m ];
            die "FakeApi: refused $m\n" if $s->{held};
            return $a[0];
        };
    }
}
package FakeApi::IO   { sub object_to_struct { $_[1] } }
package FakeApi::List { sub new { bless { items => $_[1] }, $_[0] } sub items { $_[0]{items} } }

package NoRobocopConfig {
    sub new                { bless {}, shift }
    sub robocop_in_cluster { 0 }
    sub robocop_external   { 0 }
    sub spec               { { robocop => 0 } }
    sub project_dir        { Path::Tiny->tempdir }   # the CLI drive builds OCP::Secrets on it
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

sub provider {
    return { apiVersion => 'ocp.internal/v1', kind => 'OCPNodeProvider',
             metadata   => { name => 'ssh-default', namespace => 'ocp-system', annotations => {} },
             spec       => { type => 'ssh' } };
}

sub ocpnode {
    my ($name, %o) = @_;
    return { apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
             metadata   => { name => $name, namespace => 'ocp-system' },
             spec       => { role => 'worker', providerRef => 'ssh-default', host => '10.0.0.9' },
             status     => { phase => $o{phase} // 'Ready', ($o{message} ? (message => $o{message}) : ()) } };
}

my $REFUSAL = qr/the cluster is locked by \Q$HOLDER\E \(ocp destroy\), held for 3m1[2-4]s; the lock expires in (?:1m5\d|2m00)s unless its holder renews it\n\z/;

sub events { [ map { join ' ', @$_ } @OCPTest::FakeClusterLock::EVENTS ] }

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

# node add NAME --provider ssh-default --host 10.0.0.9 on $api, robocop off:
# the host preflight and the CLI's drive of the node are stubs that put
# themselves into the events -- the drive also says whether the lock is held
# while it runs -- and %o picks what the drive answers (ok => 0, die => msg)
# or that robocop drives it (robocop => 1: _poll_until_ready instead).
sub node_add {
    my ($api, %o) = @_;
    my $add = OCP::Cmd::Node::Add->new(k8s => $api, name => $o{name} // 'worker-9',
        provider => 'ssh-default', host => '10.0.0.9', ($o{nowait} ? (nowait => 1) : ()));
    no warnings 'redefine';
    local *OCP::Cmd::Node::Add::_config = sub { NoRobocopConfig->new };
    local *OCP::Cmd::Node::Add::_ssh_keys_note = sub { '' };
    local *OCP::Cmd::Node::Add::_robocop_ready = sub { $o{robocop} ? 1 : 0 };
    local *OCP::Cmd::Node::Add::_preflight_host = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ 'preflight' ];
    };
    my $drive = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ drive => ($add->{_cluster_lock} ? 'held' : 'free') ];
        die $o{die} if defined $o{die};
        return $o{ok} // 1;
    };
    local *OCP::Cmd::Node::Add::_cli_reconcile    = $drive;
    local *OCP::Cmd::Node::Add::_poll_until_ready = $drive;
    my $r = quietly(sub { $add->execute([], []) });
    $r->{cmd} = $add;
    return $r;
}

# node rm NAME on $api: the provider and OCP::Node's teardown are stubs that
# put themselves into the events, the teardown with whether the lock is
# held; die => msg makes the teardown die.
sub node_rm {
    my ($api, %o) = @_;
    my $rm = OCP::Cmd::Node::Rm->new(k8s => $api, ($o{keep_machine} ? (keep_machine => 1) : ()));
    no warnings 'redefine';
    local *OCP::Cmd::Node::Rm::_provider = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ 'provider' ];
        return;
    };
    local *OCP::Cmd::Node::Rm::_machine_left = sub { "nothing\n" };
    local *OCP::Node::teardown = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ teardown => ($rm->{_cluster_lock} ? 'held' : 'free') ];
        die $o{die} if defined $o{die};
        return 1;
    };
    my $r = quietly(sub { $rm->execute([ $o{name} // 'worker-9' ], []) });
    $r->{cmd} = $rm;
    return $r;
}

#### 1. both commands

subtest 'ocp node add and ocp node rm consume the role, with the real lock' => sub {
    for my $class (qw( OCP::Cmd::Node::Add OCP::Cmd::Node::Rm )) {
        ok $class->does('OCP::Role::Cmd::ClusterLock'), $class;
        # OCPTest::FakeClusterLock replaced the method in this file; the
        # role's own answer is what the command runs with.
        is(OCP::Role::Cmd::ClusterLock->can('_cluster_lock_class')->($class),
            'OCP::ClusterLock', "$class: OCP::ClusterLock by default");
    }
};

#### 2. refused, as bin/ocp runs it

sub project {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(
        "name: k494\nkubernetes:\n  dist: k3s\ncontrol_planes:\n  provider: ssh\n  host: cp.k494.test\n");
    return $dir;
}

sub calls { my ($log) = @_; return -e $log ? [ path($log)->lines_utf8({ chomp => 1 }) ] : [] }

# In the child: the cluster is the fake, with the Lease held; the real
# OCP::ClusterLock reads it. Whatever would reach a machine or a PIN is
# logged as a call.
sub on_held_api {
    my ($log, %nodes) = @_;
    return sub {
        no warnings 'redefine';
        my $api = FakeApi->new(log => $log, held => 1, nodes => \%nodes);
        *OCP::Cmd::Node::Add::_cluster_lock_class = sub { 'OCP::ClusterLock' };
        *OCP::Cmd::Node::Rm::_cluster_lock_class  = sub { 'OCP::ClusterLock' };
        *OCP::Cmd::Node::Add::_k8s = sub { $api };
        *OCP::Cmd::Node::Rm::_k8s  = sub { $api };
        *OCP::Cmd::Node::Add::_preflight_host = sub { $api->note('preflight') };
        *OCP::Cmd::Node::Rm::_provider        = sub { $api->note('provider'); return };
        *OCP::Node::teardown                  = sub { $api->note('teardown'); 1 };
    };
}

subtest 'ocp node add while another run holds the lock: refused before any write or probe' => sub {
    my $dir = project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, on_held_api($log), 'node', 'add', 'worker-9',
        '--provider', 'ssh-default', '--host', '10.0.0.9');
    is $r->{signal}, 0, 'no signal';
    is $r->{exit}, 1, 'exit 1';
    like $r->{err}, qr/\AError: $REFUSAL/, 'STDERR: the refusal, naming the holder and its command, and nothing else'
        or diag $r->{err};
    is $r->{out}, '', 'nothing on STDOUT';
    my $calls = calls($log);
    is $calls->[-1], 'get Lease ocp-run', 'the Lease read is the last call' or diag explain $calls;
    is_deeply [ grep { !/^(?:get|list) / } @$calls ], [], 'only reads: no write, no preflight'
        or diag explain $calls;
};

subtest 'ocp node rm while another run holds the lock: refused before any teardown' => sub {
    my $dir = project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, on_held_api($log, 'worker-9' => ocpnode('worker-9')),
        'node', 'rm', 'worker-9');
    is $r->{signal}, 0, 'no signal';
    is $r->{exit}, 1, 'exit 1';
    like $r->{err}, qr/\AError: $REFUSAL/, 'STDERR: the refusal, and nothing else' or diag $r->{err};
    is $r->{out}, '', 'nothing on STDOUT';
    is_deeply calls($log), [ 'get OCPNode worker-9', 'get Lease ocp-run' ],
        'the OCPNode read, the Lease read; no provider, no teardown, no write'
        or diag explain calls($log);
};

#### 3. refused, from execute

subtest 'the refusal is the lock\'s Refused object, for both commands' => sub {
    no warnings 'redefine';
    local *OCP::Cmd::Node::Add::_cluster_lock_class = sub { 'OCP::ClusterLock' };
    local *OCP::Cmd::Node::Rm::_cluster_lock_class  = sub { 'OCP::ClusterLock' };
    local @OCPTest::FakeClusterLock::EVENTS;

    my $add = node_add(FakeApi->new(held => 1));
    ok(OCP::ClusterLock->is_refusal($add->{died}), 'node add: a refusal') or diag $add->{died};
    like "$add->{died}", qr/\A$REFUSAL/, 'node add: its line';

    my $rm = node_rm(FakeApi->new(held => 1, nodes => { 'worker-9' => ocpnode('worker-9') }));
    ok(OCP::ClusterLock->is_refusal($rm->{died}), 'node rm: a refusal') or diag $rm->{died};
    like "$rm->{died}", qr/\A$REFUSAL/, 'node rm: its line';

    is_deeply events(), [], 'no preflight, no write, no provider, no teardown'
        or diag explain events();
};

subtest 'a refusing lock: node add and node rm stop at the acquire' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    local $OCPTest::FakeClusterLock::REFUSE = "k494 refused\n";
    my $add = node_add(FakeApi->new);
    is $add->{died}, "k494 refused\n", 'node add dies with it';
    my $rm = node_rm(FakeApi->new(nodes => { 'worker-9' => ocpnode('worker-9') }));
    is $rm->{died}, "k494 refused\n", 'node rm dies with it';
    is_deeply events(), [ 'acquire node add', 'acquire node rm' ], 'nothing after either acquire'
        or diag explain events();
};

#### 4. node add: held through the drive, released at the end

subtest 'node add, the CLI drives: acquired before the preflight, held through the drive, released' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_add(FakeApi->new);
    is $r->{died}, '', 'ran' or diag $r->{died};
    is $r->{rv}, 0, 'exit 0' or diag $r->{err};
    is_deeply events(),
        [ 'acquire node add', 'preflight', 'ensure', 'drive held', 'release node add' ],
        'acquire, preflight, write, drive under the lock, release'
        or diag explain events();
    ok !$r->{cmd}{_cluster_lock}, 'nothing left on the command';
};

subtest 'node add, robocop drives: held through the wait for Ready' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_add(FakeApi->new, robocop => 1);
    is $r->{rv}, 0, 'exit 0' or diag $r->{died}.$r->{err};
    is_deeply events(), [ 'acquire node add', 'ensure', 'drive held', 'release node add' ],
        'acquire, write, the wait under the lock, release'
        or diag explain events();
};

subtest 'node add --nowait: released once the OCPNode is written' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_add(FakeApi->new, nowait => 1);
    is $r->{rv}, 0, 'exit 0' or diag $r->{died}.$r->{err};
    is_deeply events(), [ 'acquire node add', 'preflight', 'ensure', 'release node add' ],
        'acquire, preflight, write, release' or diag explain events();
};

#### 5. node add: released on die and on a node that is not Ready

subtest 'node add: a die out of the drive releases the lock' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_add(FakeApi->new, die => "k494 boom\n");
    is $r->{died}, "k494 boom\n", 'died';
    is_deeply events(),
        [ 'acquire node add', 'preflight', 'ensure', 'drive held', 'release node add' ], 'released'
        or diag explain events();
};

subtest 'node add: a node that does not reach Ready releases the lock' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_add(FakeApi->new, ok => 0);
    is $r->{rv}, 1, 'exit 1';
    is_deeply events(),
        [ 'acquire node add', 'preflight', 'ensure', 'drive held', 'release node add' ], 'released'
        or diag explain events();
};

#### 6. node rm

subtest 'node rm: acquired before the provider, held through the teardown, released' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_rm(FakeApi->new(nodes => { 'worker-9' => ocpnode('worker-9') }));
    is $r->{died}, '', 'ran' or diag $r->{died};
    is $r->{rv}, 0, 'exit 0';
    is_deeply events(), [ 'acquire node rm', 'provider', 'teardown held', 'release node rm' ],
        'acquire, provider, teardown under the lock, release' or diag explain events();
    ok !$r->{cmd}{_cluster_lock}, 'nothing left on the command';
};

subtest 'node rm --keep_machine: under the lock too' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_rm(FakeApi->new(nodes => { 'worker-9' => ocpnode('worker-9') }), keep_machine => 1);
    is $r->{rv}, 0, 'exit 0' or diag $r->{died};
    is_deeply events(), [ 'acquire node rm', 'teardown held', 'release node rm' ],
        'acquire, teardown under the lock, release' or diag explain events();
};

subtest 'node rm: a teardown that dies releases the lock' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_rm(FakeApi->new(nodes => { 'worker-9' => ocpnode('worker-9') }), die => "k494 boom\n");
    is $r->{died}, "k494 boom\n", 'died';
    is_deeply events(), [ 'acquire node rm', 'provider', 'teardown held', 'release node rm' ], 'released'
        or diag explain events();
};

#### 7. no lock where nothing is written

subtest 'node add of a Failed OCPNode (k448) takes no lock' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_add(FakeApi->new(nodes => {
        'worker-9' => ocpnode('worker-9', phase => 'Failed', message => 'k494 old failure') }));
    is $r->{rv}, 1, 'exit 1' or diag $r->{died};
    is_deeply events(), [], 'no lock, nothing else' or diag explain events();
};

subtest 'node rm of a name that is no OCPNode takes no lock' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $r = node_rm(FakeApi->new, name => 'nope');
    like $r->{died}, qr/nope/, 'refused as unknown';
    is_deeply events(), [], 'no lock, nothing else' or diag explain events();
};

done_testing;
