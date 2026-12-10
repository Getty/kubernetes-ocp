#!/usr/bin/env perl
# karr k481 -- OCP::ClusterLock: one coordination.k8s.io Lease,
# ocp-system/ocp-run, that ocp apply, update and destroy take before they
# change the cluster.
#
# The claims, against a real Kubernetes::REST client over a canned transport
# that keeps the Lease the way the API server does (resourceVersion bumped on
# every write, a write with a stale one refused 409, a create of an existing
# one refused 409):
#
#   1. the first run creates the Lease and holds it: holderIdentity, TTL,
#      the command annotation, the typed Lease path
#   2. a second run is refused, in one line naming the holder, its command,
#      how long it has held the lock and when it expires; nothing is written
#   3. release after success frees it (holderIdentity gone), and the next
#      run takes it
#   4. a die unwinding past the lock releases it (the guard)
#   5. a stale lock (renewTime older than its TTL) is taken over, and the
#      old holder's release then leaves the new holder's lock alone
#   6. a race -- two runs read the same state, both write -- lets exactly one
#      win, on create and on update; the loser is refused with the winner
#   7. read keeps three states apart: present, 404, unreachable (dies with
#      the cause); a failed write dies with its cause
#   8. renew moves renewTime, and dies once the lock is someone else's
#   9. the forked renewer renews while the run lives and is reaped by
#      release
#  10. the holder name: OCP_LOCK_HOLDER, cleaned, else user@host
#  11. release never dies: a failing API is one [WARN] line on STDERR
#  12. the refusal is typed: an OCP::ClusterLock::Refused that stringifies
#      to exactly the refusal line; is_refusal tells it from every other
#      failure (a read that failed, a plain string)
#  13. abandon stops and reaps the renewer and makes no call to the API;
#      the Lease stays held, and release and the guard do nothing after it
#
# Network-free and cluster-free. The transport's store is a file, so the
# forked renewer's writes are seen by the test.

use strict;
use warnings;
use Test::More;

use File::Temp qw(tempdir);
use JSON::MaybeXS ();
use Path::Tiny qw(path);
use Time::HiRes ();
use Time::Piece ();

use Kubernetes::REST;
use Kubernetes::REST::HTTPResponse;

use lib 'lib';

use OCP;
use OCP::ClusterLock;
use OCP::ErrorLine;

OCP::ErrorLine::set_cluster_endpoint(undef);

my $JSON = JSON::MaybeXS->new(utf8 => 1, canonical => 1);
my $PATH = '/apis/coordination.k8s.io/v1/namespaces/ocp-system/leases';

{
    # The API server's side of one Lease, kept in a file. {fail}{GET|POST|PUT}
    # = [ status, body ] answers that method; {before} runs before a write
    # and may itself write (another run moving in between read and write).
    package Local::IO;
    sub new { my ($c, %a) = @_; bless { calls => [], fail => {}, %a }, $c }
    sub load {
        my ($self) = @_;
        my $f = Path::Tiny::path($self->{file});
        return $f->exists ? $JSON->decode($f->slurp_raw) : undef;
    }
    sub save {
        my ($self, $lease) = @_;
        Path::Tiny::path($self->{file})->spew_raw(defined $lease ? $JSON->encode($lease) : '');
        unlink $self->{file} unless defined $lease;
    }
    sub res {
        my ($status, $body) = @_;
        return Kubernetes::REST::HTTPResponse->new(status => $status,
            content => ref $body ? $JSON->encode($body) : $body);
    }
    sub status { my ($code, $reason) = @_;
        res($code, { kind => 'Status', apiVersion => 'v1', status => 'Failure', reason => $reason, code => $code }) }
    sub call {
        my ($self, $req) = @_;
        my $method = $req->method;
        my $url    = $req->url;
        push @{ $self->{calls} }, [ $method, $url ];
        if (my $f = $self->{fail}{$method}) { return res(@$f) }
        if ($method ne 'GET' && (my $before = delete $self->{before})) { $before->() }
        my $lease = $self->load;
        if ($method eq 'GET') {
            return status(404, 'NotFound') unless $lease && $url =~ m{/leases/ocp-run\z};
            return res(200, $lease);
        }
        my $body = $JSON->decode($req->content);
        if ($method eq 'POST') {
            return status(409, 'AlreadyExists') if $lease;
            $body->{metadata}{resourceVersion} = '1';
            $body->{metadata}{uid} = 'k481-uid';
            $self->save($body);
            return res(201, $body);
        }
        if ($method eq 'PUT') {
            return status(404, 'NotFound') unless $lease;
            # As the API server: a write without a resourceVersion is
            # unconditional, one with a stale one is a 409.
            my $rv = $body->{metadata}{resourceVersion};
            return status(409, 'Conflict')
                if defined $rv && length $rv && $rv ne $lease->{metadata}{resourceVersion};
            $body->{metadata}{resourceVersion} = '' . ($lease->{metadata}{resourceVersion} + 1);
            $self->save($body);
            return res(200, $body);
        }
        return status(405, 'MethodNotAllowed');
    }
}

my $DIR = tempdir(CLEANUP => 1);
my $n = 0;
sub store { path($DIR)->child('lease-' . ++$n . '.json')->stringify }

sub client {
    my ($file, %io) = @_;
    my $io = Local::IO->new(file => $file, %io);
    my $api = Kubernetes::REST->new(
        server                    => { endpoint => 'https://10.9.8.7:6443' },
        credentials               => { token => 'k481-not-a-token' },
        resource_map_from_cluster => 0,
        io                        => $io,
    );
    return ($api, $io);
}

sub lock_for {
    my ($api, %a) = @_;
    return OCP::ClusterLock->new(api => $api, command => 'apply', renew_interval => 0,
        holder => 'alice@laptop', %a);
}

sub stderr_of {
    my ($code) = @_;
    my $buf = '';
    open my $fh, '>', \$buf or die $!;
    local *STDERR = $fh;
    $code->();
    close $fh;
    return $buf;
}

sub stamp { Time::Piece::gmtime(int $_[0])->strftime('%Y-%m-%dT%H:%M:%S') . '.000000Z' }

#### 1. the first run takes it

subtest 'the first run creates the Lease and holds it' => sub {
    my $file = store();
    my ($api, $io) = client($file);
    my $lock = lock_for($api)->acquire;
    my $lease = $io->load;
    is $lease->{metadata}{name}, 'ocp-run', 'Lease ocp-run';
    is $lease->{metadata}{namespace}, 'ocp-system', 'in ocp-system';
    is $lease->{kind}, 'Lease', 'a Lease';
    is $lease->{apiVersion}, 'coordination.k8s.io/v1', 'coordination.k8s.io/v1';
    like $lease->{spec}{holderIdentity}, qr/\Aalice\@laptop run [0-9a-f]{8}\z/, 'holder plus run token';
    is $lease->{spec}{holderIdentity}, $lock->identity, 'the identity of this lock';
    is $lease->{spec}{leaseDurationSeconds}, 120, 'TTL 120s';
    like $lease->{spec}{renewTime}, qr/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z\z/, 'renewTime a MicroTime';
    is $lease->{spec}{acquireTime}, $lease->{spec}{renewTime}, 'acquired now';
    is $lease->{spec}{leaseTransitions}, 0, 'no transition yet';
    is $lease->{metadata}{annotations}{'ocp.internal/command'}, 'apply', 'the command annotated';
    is_deeply [ map { $_->[0] } @{ $io->{calls} } ], [ 'GET', 'POST' ], 'a read, then a create';
    like $io->{calls}[0][1], qr{\Q$PATH\E/ocp-run\z}, 'the typed Lease path';
    is $lock->release, 1, 'released';
};

#### 2. the second run is refused

subtest 'a second run is refused with the holder named' => sub {
    my $file = store();
    my ($api_a) = client($file);
    my ($api_b, $io_b) = client($file);
    my $a = lock_for($api_a, command => 'destroy')->acquire;
    my $before = path($file)->slurp_raw;

    my $b = lock_for($api_b, holder => 'bob@desk');
    my $ok = eval { $b->acquire; 1 };
    my $err = $@;
    ok !$ok, 'refused';
    my $id = $a->identity;
    like $err, qr/\Athe cluster is locked by \Q$id\E \(ocp destroy\), held for \d+s; the lock expires in (?:1m5\d|2m00)s unless its holder renews it\n\z/,
        'one line: holder, command, age, remaining TTL';
    is( ($err =~ tr/\n//), 1, 'exactly one line' );
    is path($file)->slurp_raw, $before, 'nothing written';
    is_deeply [ map { $_->[0] } @{ $io_b->{calls} } ], [ 'GET' ], 'only a read';
    ok !$b->_held, 'not held';
    is stderr_of(sub { undef $b }), '', 'the refused lock releases nothing on its way out';
    like $io_b->load->{spec}{holderIdentity}, qr/\Q$id\E/, 'still the first run\'s';
};

subtest 'the age and the remaining TTL are measured from the Lease' => sub {
    my $file = store();
    my ($api_a, $io) = client($file);
    lock_for($api_a)->acquire;    # dropped at once -- released; rewrite it held
    my $lease = $io->load;
    my $now = time;
    $lease->{spec}{holderIdentity} = 'carol@ci run 0000beef';
    $lease->{spec}{acquireTime}    = stamp($now - 192);
    $lease->{spec}{renewTime}      = stamp($now - 12);
    $io->save($lease);
    my ($api_b) = client($file);
    eval { lock_for($api_b)->acquire };
    like $@, qr/locked by carol\@ci run 0000beef \(ocp apply\), held for 3m1[23]s; the lock expires in 1m4[78]s/,
        'held for 3m12s, expires in 1m48s';
};

#### 3. release after success

subtest 'release after success frees the lock for the next run' => sub {
    my $file = store();
    my ($api_a, $io) = client($file);
    my $a = lock_for($api_a)->acquire;
    is $a->release, 1, 'release says it released';
    my $lease = $io->load;
    ok $lease, 'the Lease stays';
    ok !exists $lease->{spec}{holderIdentity}, 'without a holder';
    is $a->release, 0, 'a second release is harmless';

    my ($api_b) = client($file);
    my $b = lock_for($api_b, holder => 'bob@desk')->acquire;
    my $now = $io->load;
    is $now->{spec}{holderIdentity}, $b->identity, 'the next run takes it at once';
    is $now->{spec}{leaseTransitions}, 1, 'one transition';
    $b->release;
};

#### 4. release in the die guard

subtest 'a die unwinding past the lock releases it' => sub {
    my $file = store();
    my ($api, $io) = client($file);
    my $ok = eval {
        my $lock = lock_for($api)->acquire;
        ok $io->load->{spec}{holderIdentity}, 'held inside the run';
        die "the run failed\n";
    };
    is $@, "the run failed\n", 'the run\'s error is kept, not clobbered by the release';
    ok !exists $io->load->{spec}{holderIdentity}, 'released on the way out';
};

#### 5. a stale lock

subtest 'a stale lock is taken over after its TTL' => sub {
    my $file = store();
    my ($api_a, $io) = client($file);
    my $a = lock_for($api_a)->acquire;
    my $lease = $io->load;
    $lease->{spec}{renewTime} = stamp(time - 121);
    $io->save($lease);

    my ($api_b) = client($file);
    my $b = lock_for($api_b, holder => 'bob@desk', command => 'update')->acquire;
    my $now = $io->load;
    is $now->{spec}{holderIdentity}, $b->identity, 'taken over';
    is $now->{spec}{leaseTransitions}, 1, 'counted as a transition';
    is $now->{metadata}{annotations}{'ocp.internal/command'}, 'update', 'the new command';

    my $warn = stderr_of(sub { is $a->release, 0, 'the old holder releases nothing' });
    my $bid = $b->identity;
    like $warn, qr/\A\[WARN\] the cluster lock was taken over by \Q$bid\E while this run held it/,
        'and says so on STDERR';
    is $io->load->{spec}{holderIdentity}, $bid, 'the new holder keeps it';
    eval { $a->renew };
    like $@, qr/\Athe cluster lock was taken over by \Q$bid\E/, 'renew of the old holder dies';
    $b->release;
};

subtest 'a lock without a readable renewTime counts as expired' => sub {
    my $file = store();
    my ($api_a, $io) = client($file);
    lock_for($api_a)->acquire->release;
    my $lease = $io->load;
    $lease->{spec}{holderIdentity} = 'dave@old run 00000001';
    delete @{ $lease->{spec} }{qw(renewTime acquireTime)};
    $io->save($lease);
    my ($api_b) = client($file);
    my $b = lock_for($api_b)->acquire;
    is $io->load->{spec}{holderIdentity}, $b->identity, 'taken';
    $b->release;
};

#### 6. races

subtest 'race on create: exactly one wins' => sub {
    my $file = store();
    my ($api_a) = client($file);
    my $a;
    my ($api_b, $io_b) = client($file,
        before => sub { $a = lock_for($api_a, holder => 'alice@laptop')->acquire });
    my $b = lock_for($api_b, holder => 'bob@desk');
    my $ok = eval { $b->acquire; 1 };
    my $err = $@;
    ok $a && $a->_held, 'the run that wrote first holds it';
    ok !$ok, 'the other is refused';
    my $aid = $a->identity;
    like $err, qr/\Athe cluster is locked by \Q$aid\E/, 'naming the winner';
    is_deeply [ map { $_->[0] } @{ $io_b->{calls} } ], [ 'GET', 'POST', 'GET' ],
        'read 404, create 409, read again';
    is $io_b->load->{spec}{holderIdentity}, $aid, 'one holder';
    $a->release;
};

subtest 'race on update of an expired lock: exactly one wins' => sub {
    my $file = store();
    my ($api_0, $io) = client($file);
    lock_for($api_0)->acquire;    # released at once
    my $lease = $io->load;
    $lease->{spec}{holderIdentity} = 'gone@away run 00000002';
    $lease->{spec}{renewTime} = stamp(time - 600);
    $io->save($lease);

    my ($api_a) = client($file);
    my $a;
    my ($api_b, $io_b) = client($file,
        before => sub { $a = lock_for($api_a)->acquire });
    my $b = lock_for($api_b, holder => 'bob@desk');
    my $ok = eval { $b->acquire; 1 };
    my $err = $@;
    ok $a && $a->_held, 'the first writer holds it';
    ok !$ok, 'the other is refused';
    my $aid = $a->identity;
    like $err, qr/\Athe cluster is locked by \Q$aid\E/, 'naming the winner';
    is_deeply [ map { $_->[0] } @{ $io_b->{calls} } ], [ 'GET', 'PUT', 'GET' ],
        'read, update 409 (stale resourceVersion), read again';
    is $io->load->{spec}{holderIdentity}, $aid, 'one holder';
    $a->release;
};

subtest 'release does not clear a lock taken over between its read and its write' => sub {
    my $file = store();
    my ($api_a, $io) = client($file);
    my $a = lock_for($api_a)->acquire;
    my ($api_b) = client($file);
    my $b;
    # Between the release's read and its write the lock expires and bob takes it.
    $io->{before} = sub {
        my $l = $io->load;
        $l->{spec}{renewTime} = stamp(time - 300);
        $io->save($l);
        $b = lock_for($api_b, holder => 'bob@desk')->acquire;
    };
    my $warn = stderr_of(sub { is $a->release, 0, 'nothing released' });
    my $bid = $b->identity;
    is $io->load->{spec}{holderIdentity}, $bid, 'bob keeps the lock';
    like $warn, qr/taken over by \Q$bid\E/, 'the 409, read again: someone else\'s now';
    $b->release;
};

#### 7. three states

subtest 'read: present, absent, unreachable' => sub {
    my $file = store();
    my ($api, $io) = client($file);
    my $lock = lock_for($api);
    is $lock->read, undef, '404: nothing';
    $lock->acquire;
    is $lock->read->{metadata}{name}, 'ocp-run', 'present: the struct';
    $lock->release;

    my ($api_x, $io_x) = client(store(), fail => { GET => [ 500, '{"kind":"Status","message":"etcd is down","code":500}' ] });
    my $x = lock_for($api_x);
    eval { $x->read };
    like $@, qr/\Acould not read Lease ocp-system\/ocp-run: .*500/, 'unreachable: dies with the cause';
    eval { $x->acquire };
    like $@, qr/\Acould not read Lease ocp-system\/ocp-run:/, 'acquire dies the same way';
    is_deeply [ grep { $_->[0] ne 'GET' } @{ $io_x->{calls} } ], [], 'and writes nothing';
    ok !$x->_held, 'not held';
};

subtest 'a write the API refuses dies with its cause' => sub {
    my ($api, $io) = client(store(), fail => { POST => [ 403, '{"kind":"Status","message":"leases is forbidden","code":403}' ] });
    my $lock = lock_for($api);
    eval { $lock->acquire };
    like $@, qr/\Acould not take the cluster lock \(Lease ocp-system\/ocp-run\): .*403/, 'the cause';
    is( ($@ =~ tr/\n//), 1, 'one line' );
    ok !$lock->_held, 'not held';
};

#### 8. renew

subtest 'renew moves renewTime and keeps acquireTime' => sub {
    my $file = store();
    my ($api, $io) = client($file);
    my $lock = lock_for($api)->acquire;
    my $lease = $io->load;
    $lease->{spec}{renewTime} = stamp(time - 60);
    $io->save($lease);
    is $lock->renew, 1, 'renewed';
    my $now = $io->load;
    cmp_ok abs(Time::Piece->strptime(substr($now->{spec}{renewTime}, 0, 19), '%Y-%m-%dT%H:%M:%S')->epoch - time),
        '<=', 2, 'renewTime is now';
    is $now->{spec}{acquireTime}, $lease->{spec}{acquireTime}, 'acquireTime kept';
    is $now->{spec}{holderIdentity}, $lock->identity, 'same holder';

    $io->save(undef);
    eval { $lock->renew };
    like $@, qr/\Athe cluster lock is gone/, 'a deleted Lease is said';
    is stderr_of(sub { is $lock->release, 0, 'nothing to release' }), '', 'quietly';
};

#### 9. the forked renewer

subtest 'the forked renewer renews while the run lives and goes with release' => sub {
    my $file = store();
    my ($api, $io) = client($file);
    my $lock = lock_for($api, renew_interval => 0.2)->acquire;
    my $pid = $lock->_renewer_pid;
    ok $pid, 'a renewer was forked';
    ok kill(0, $pid), 'and runs';
    my $first = $io->load->{metadata}{resourceVersion};
    Time::HiRes::sleep(0.9);
    cmp_ok $io->load->{metadata}{resourceVersion}, '>', $first + 1, 'it renewed, more than once';
    is $io->load->{spec}{holderIdentity}, $lock->identity, 'as this run';
    is $lock->release, 1, 'released';
    ok !kill(0, $pid), 'the renewer is gone and reaped';
    ok !exists $io->load->{spec}{holderIdentity}, 'the lock is free';
    is $lock->_renewer_pid, undef, 'no renewer left';
};

subtest 'the renewer stops once the lock is someone else\'s' => sub {
    my $file = store();
    my ($api, $io) = client($file);
    my $lock = lock_for($api);
    $lock->acquire;
    my $lease = $io->load;
    $lease->{spec}{holderIdentity} = 'bob@desk run 0000cafe';
    $io->save($lease);
    # The loop the renewer child runs, here in this process with a short
    # interval and this run's identity; its "parent" is ours, which lives.
    my $short = lock_for($api, renew_interval => 0.01);
    $short->{identity} = $lock->identity;
    my $out = stderr_of(sub { is $short->_renew_loop(getppid()), 0, 'the loop ends' });
    like $out, qr/\A\[!!\] the cluster lock was taken over by bob\@desk run 0000cafe/, 'and says so once';
    $lock->_held(0);
};

#### 10. the holder name

subtest 'the holder name' => sub {
    my ($api) = client(store());
    {
        local $ENV{OCP_LOCK_HOLDER} = "  ops\tstation\n#1  ";
        is(OCP::ClusterLock->new(api => $api, command => 'apply')->holder, 'ops station #1',
            'OCP_LOCK_HOLDER, control characters folded, trimmed');
    }
    {
        local $ENV{OCP_LOCK_HOLDER} = 'x' x 300;
        is length(OCP::ClusterLock->new(api => $api, command => 'apply')->holder), 128, 'at most 128';
    }
    {
        local $ENV{OCP_LOCK_HOLDER} = " \n ";
        local $ENV{USER} = 'erin';
        like(OCP::ClusterLock->new(api => $api, command => 'apply')->holder, qr/\Aerin\@\S+\z/,
            'blank: $USER@hostname');
    }
    {
        local $ENV{OCP_LOCK_HOLDER};
        delete $ENV{OCP_LOCK_HOLDER};
        local $ENV{USER} = 'erin';
        like(OCP::ClusterLock->new(api => $api, command => 'apply')->holder, qr/\Aerin\@\S+\z/,
            'unset: $USER@hostname');
    }
    my $one = OCP::ClusterLock->new(api => $api, command => 'apply', holder => 'same@host');
    my $two = OCP::ClusterLock->new(api => $api, command => 'apply', holder => 'same@host');
    isnt $one->identity, $two->identity, 'two runs of one holder are two identities';
};

#### 11. release never dies

subtest 'release never dies; a failing API is one [WARN] line' => sub {
    my $file = store();
    my ($api, $io) = client($file);
    my $lock = lock_for($api)->acquire;
    $io->{fail}{GET} = [ 503, '{"kind":"Status","message":"apiserver is shutting down","code":503}' ];
    my $ret;
    my $warn = stderr_of(sub { $ret = eval { $lock->release }; ok !$@, 'no die' });
    is $ret, 0, 'returns 0';
    like $warn, qr/\A\[WARN\] could not release the cluster lock: .+; it expires by itself within 2m00s\n\z/,
        'one line, with the cause and the TTL';
};

#### 12. the refusal is typed

subtest 'the refusal is an object that stringifies to the refusal line' => sub {
    my $file = store();
    my ($api_a) = client($file);
    my ($api_b, $io_b) = client($file);
    my $a = lock_for($api_a, command => 'destroy')->acquire;
    my $now = Time::HiRes::time() + 7;
    no warnings 'redefine';
    local *OCP::ClusterLock::_now = sub { $now };

    my $b = lock_for($api_b, holder => 'bob@desk');
    my $ok = eval { $b->acquire; 1 };
    my $err = $@;
    ok !$ok, 'refused';
    isa_ok $err, 'OCP::ClusterLock::Refused';
    ok(OCP::ClusterLock->is_refusal($err), 'is_refusal, as a class method');
    ok($b->is_refusal($err), 'and on an object');
    is "$err", $b->refusal($io_b->load), 'stringifies to exactly the refusal line';
    is $err->text, "$err", 'text is that line';
    is $err->lease->{spec}{holderIdentity}, $a->identity, 'and it carries the Lease it was refused by';
    ok "$err" eq $b->refusal($io_b->load), 'eq against the line holds too';

    ok(!OCP::ClusterLock->is_refusal("$err"), 'the line as a plain string is no refusal');
    ok(!OCP::ClusterLock->is_refusal(undef), 'nothing is no refusal');
    $io_b->{fail}{GET} = [ 503, '{"kind":"Status","message":"apiserver is shutting down","code":503}' ];
    my $c = lock_for($api_b, holder => 'carol@ci');
    eval { $c->acquire };
    like $@, qr/\Acould not read Lease/, 'a Lease that cannot be read dies';
    ok(!OCP::ClusterLock->is_refusal($@), 'and is no refusal');
    delete $io_b->{fail}{GET};
};

#### 13. abandon

subtest 'abandon: the renewer stops, no API call, the Lease stays held' => sub {
    my $file = store();
    my ($api, $io) = client($file);
    my $lock = lock_for($api, renew_interval => 0.2)->acquire;
    my $pid = $lock->_renewer_pid;
    ok $pid && kill(0, $pid), 'a renewer runs';

    my $calls = @{ $io->{calls} };
    my $out = stderr_of(sub { $lock->abandon });
    is $out, '', 'abandon says nothing';
    ok !kill(0, $pid), 'the renewer is gone and reaped';
    is $lock->_renewer_pid, undef, 'no renewer left';
    ok !$lock->_held, 'not held by this run any more';

    my $rv = $io->load->{metadata}{resourceVersion};
    Time::HiRes::sleep(0.6);
    is $io->load->{metadata}{resourceVersion}, $rv, 'no renewal after it';
    is $io->load->{spec}{holderIdentity}, $lock->identity, 'the Lease is left held by this run';

    is $lock->release, 0, 'release after it does nothing';
    is stderr_of(sub { undef $lock }), '', 'nor does the guard going out of scope';
    is @{ $io->{calls} }, $calls, 'and not one call to the API since abandon';
    like $io->load->{spec}{holderIdentity}, qr/\Aalice\@laptop run /, 'still held: it expires by its TTL';
};

done_testing;
