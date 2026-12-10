#!/usr/bin/env perl
# karr k495 -- ocp deploy-robocop takes the cluster lock (k481,
# OCP::Role::Cmd::ClusterLock) and refuses a cluster a newer OCP release
# stamped (k487, OCP::Cmd::Apply::CR::refuse_newer_release).
#
# The claims:
#
#   1. deploy-robocop consumes the role, with the real lock class
#   2. a cluster stamped newer than this ocp, or with a stamp that is no
#      release: refused with the words ocp apply uses, naming the image of
#      the cluster's release -- no PIN (credentials), no manifests, no write
#      but the ocp-system namespace the Lease lives in
#   3. an older stamp, this release, an object with no stamp, no object
#      (404): it goes on, the credentials and the manifests under the lock
#   4. a read of the object that fails: stopped with the cause, nothing
#      deployed
#   5. as bin/ocp runs it: newer -> exit 1, the refusal on STDERR, STDOUT
#      empty; the lock held by another run -> exit 1, the lock's line naming
#      the holder, only reads after the namespace
#   6. the robocop-mode refusal (k482) still comes first: no lock, no read
#
# Network-free: a fake api; the credentials Secret (PIN1/PIN2) and the
# manifests are stubs that record themselves and whether the lock is held.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use Time::Piece ();

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::ClusterLock;
use OCP::Cmd::DeployRobocop;
use OCP::ErrorLine;
use OCP::Robocop::Manifest ();
use OCP::Versions;
use OCPTest::Cli qw( run_ocp );
use OCPTest::FakeClusterLock;

OCP::ErrorLine::set_cluster_endpoint(undef);

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{KUBECONFIG};

# A release of this ocp with one on either side of it, whatever lib/OCP.pm says.
{ no warnings 'once'; $OCP::VERSION = '0.005' }
my $REPO   = $OCP::Robocop::Manifest::IMAGE_REPO;
my $HOLDER = 'bob@desk run 1234abcd';

#### fakes

# The OCPCluster with {stamp} (no status.release without one), a 404 with
# absent, or get_fail; a Lease ocp-run held by $HOLDER with held. Every
# call is recorded, in a file too when log => is given (a run in a child);
# every write also goes into the lock's events. With held, every write but
# the ocp-system namespace is refused.
package FakeApi {
    sub new { my ($c, %a) = @_; bless { calls => [], %a }, $c }
    sub k8s { bless {}, 'FakeApi::IO' }
    sub note {
        my ($s, @w) = @_;
        push @{ $s->{calls} }, join ' ', @w;
        Path::Tiny::path($s->{log})->append(join(' ', @w)."\n") if $s->{log};
    }
    sub get {
        my ($s, $kind, @r) = @_;
        my %a = @r % 2 ? (name => @r) : @r;
        $s->note('get', $kind);
        return main::held_lease() if $kind eq 'Lease' && $s->{held};
        if ($kind eq 'OCPCluster') {
            die $s->{get_fail} if $s->{get_fail};
            die "Kubernetes API error (get $kind): 404 NotFound\n" if $s->{absent};
            return { apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
                     metadata => { name => 'cluster', namespace => 'ocp-system' },
                     status => { defined $s->{stamp} ? (release => { ocpVersion => $s->{stamp} }) : () } };
        }
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    for my $m (qw( ensure create update patch patch_status delete _request )) {
        no strict 'refs';
        *{$m} = sub {
            my ($s, $obj) = @_;
            my $what = ref $obj eq 'HASH' && $obj->{kind} ? " $obj->{kind}/$obj->{metadata}{name}" : '';
            $s->note("write $m$what");
            push @OCPTest::FakeClusterLock::EVENTS, [ "$m$what" ];
            die "FakeApi: refused $m\n" if $s->{held} && $what ne ' Namespace/ocp-system';
            return $obj;
        };
    }
}
package FakeApi::IO { sub object_to_struct { $_[1] } }

package FakeOCP {
    sub new     { my ($c, %a) = @_; bless { %a }, $c }
    sub config  { $_[0]{config} }
    sub verbose { 0 }
}

package main;

sub micro { Time::Piece::gmtime(int $_[0])->strftime('%Y-%m-%dT%H:%M:%S').'.000000Z' }

sub held_lease {
    return {
        apiVersion => 'coordination.k8s.io/v1', kind => 'Lease',
        metadata   => { name => 'ocp-run', namespace => 'ocp-system', resourceVersion => '7',
                        annotations => { 'ocp.internal/command' => 'apply' } },
        spec       => { holderIdentity => $HOLDER, leaseDurationSeconds => 120,
                        acquireTime => micro(time - 192), renewTime => micro(time) },
    };
}

my $SPEC = "name: k495\nkubernetes:\n  dist: k3s\n"
         . "control_planes:\n  provider: ssh\n  host: cp.k495.test\n";

sub project {
    my ($robocop) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8($SPEC.($robocop // "robocop: true\n"));
    return $dir;
}

sub events { [ map { join ' ', @$_ } @OCPTest::FakeClusterLock::EVENTS ] }

# What runs after the check, as stubs: the credentials Secret (the PIN1, the
# first write of the command's own) and the manifests, each with whether the
# lock is held.
sub stub_steps {
    my ($cmd) = @_;
    no warnings 'redefine';
    *OCP::Cmd::DeployRobocop::_apply_credentials_secret = sub {
        push @OCPTest::FakeClusterLock::EVENTS,
            [ credentials => (!$cmd || $_[0]{_cluster_lock} ? 'held' : 'free') ];
    };
    *OCP::Cmd::DeployRobocop::_apply_manifests = sub {
        push @OCPTest::FakeClusterLock::EVENTS,
            [ manifests => (!$cmd || $_[0]{_cluster_lock} ? 'held' : 'free') ];
    };
}

# `ocp deploy-robocop` from execute, on $api.
sub deploy {
    my ($api, %o) = @_;
    my $dir = project($o{robocop});
    my $cmd = OCP::Cmd::DeployRobocop->new(
        command_chain => [ FakeOCP->new(config => $dir->child('ocp.yaml')->stringify) ]);
    no warnings 'redefine';
    local *OCP::Cmd::DeployRobocop::cluster_api = sub { $api->note('api handle'); $api };
    local *OCP::Cmd::DeployRobocop::_apply_credentials_secret;
    local *OCP::Cmd::DeployRobocop::_apply_manifests;
    stub_steps($cmd);
    my ($out, $err) = ('', '');
    my ($rv, $died);
    {
        local *STDOUT;
        local *STDERR;
        open STDOUT, '>', \$out or die $!;
        open STDERR, '>', \$err or die $!;
        $rv = eval { $cmd->execute([], []) };
        $died = $@;
    }
    return { rv => $rv, died => $died, out => $out, err => $err, cmd => $cmd };
}

#### 1. the role

subtest 'deploy-robocop consumes the role, with the real lock' => sub {
    ok(OCP::Cmd::DeployRobocop->does('OCP::Role::Cmd::ClusterLock'), 'does the role');
    is(OCP::Role::Cmd::ClusterLock->can('_cluster_lock_class')->('OCP::Cmd::DeployRobocop'),
        'OCP::ClusterLock', 'OCP::ClusterLock by default');
};

#### 2. refused

for my $case (
    [ 'newer',                   '0.006', OCP::Versions->newer_cluster_refusal('0.006'),   qr/Use \Q$REPO:0.006\E\./ ],
    [ 'stamped with no release', '0.2.0', OCP::Versions->invalid_release_refusal('0.2.0'), qr/'0\.2\.0'/ ],
) {
    my ($what, $stamp, $refusal, $names) = @$case;
    subtest "cluster $what ($stamp): refused, nothing deployed" => sub {
        local @OCPTest::FakeClusterLock::EVENTS;
        my $api = FakeApi->new(stamp => $stamp);
        my $r = deploy($api);
        is $r->{died}, $refusal, 'the refusal ocp apply gives';
        like $r->{died}, $names, 'naming what to use';
        is_deeply $api->{calls},
            [ 'api handle', 'write ensure Namespace/ocp-system', 'get OCPCluster' ],
            'the namespace the Lease lives in, the object read; nothing after it';
        is_deeply events(),
            [ 'ensure Namespace/ocp-system', 'acquire deploy-robocop', 'release deploy-robocop' ],
            'read under the lock, released on the way out; no credentials (PIN), no manifests'
            or diag explain events();
        is $r->{out}, '', 'nothing on STDOUT';
        ok !$r->{cmd}{_cluster_lock}, 'nothing left on the command';
    };
}

#### 3. goes on

for my $case (
    [ 'an older release (0.004)'      => stamp  => '0.004' ],
    [ 'this release'                  => stamp  => '0.005' ],
    [ 'this release, written longer'  => stamp  => '0.0050' ],
    [ 'an object with no stamp'       => stamp  => undef ],
    [ 'no cluster object (404)'       => absent => 1 ],
) {
    my ($what, %api) = @$case;
    subtest "$what: deployed, under the lock" => sub {
        local @OCPTest::FakeClusterLock::EVENTS;
        my $api = FakeApi->new(%api);
        my $r = deploy($api);
        is $r->{died}, '', 'ran' or diag $r->{died};
        is $r->{rv}, 0, 'exit 0';
        is_deeply events(),
            [ 'ensure Namespace/ocp-system', 'acquire deploy-robocop',
              'credentials held', 'manifests held', 'release deploy-robocop' ],
            'namespace, lock, then credentials and manifests under it, released at the end'
            or diag explain events();
        like $r->{out}, qr/^Robocop deployed\.$/m, 'says so';
        is $r->{err}, '', 'nothing on STDERR';
    };
}

#### 4. a read that fails

subtest 'the object cannot be read: stopped with the cause, nothing deployed' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $api = FakeApi->new(get_fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n");
    my $r = deploy($api);
    like $r->{died}, qr/\ACould not read the OCP release this cluster records: [^\n]*403 Forbidden[^\n]*\nNothing was changed\.\n\z/,
        'what it could not read, with the cause' or diag $r->{died};
    is_deeply events(),
        [ 'ensure Namespace/ocp-system', 'acquire deploy-robocop', 'release deploy-robocop' ],
        'no credentials, no manifests' or diag explain events();
};

#### 5. as bin/ocp runs it

sub calls { my ($log) = @_; return -e $log ? [ path($log)->lines_utf8({ chomp => 1 }) ] : [] }

subtest 'ocp deploy-robocop on a newer cluster: exit 1, the refusal on STDERR, STDOUT empty' => sub {
    my $dir = project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, sub {
        no warnings 'redefine';
        my $api = FakeApi->new(log => $log, stamp => '0.006');
        *OCP::Cmd::DeployRobocop::cluster_api = sub { $api };
        stub_steps();
    }, 'deploy-robocop');
    is $r->{exit}, 1, 'exit 1';
    is $r->{err}, 'Error: '.OCP::Versions->newer_cluster_refusal('0.006'), 'STDERR: the refusal'
        or diag $r->{err};
    is $r->{out}, '', 'STDOUT empty';
    is_deeply calls($log), [ 'write ensure Namespace/ocp-system', 'get OCPCluster' ],
        'the namespace and the read, nothing else' or diag explain calls($log);
};

my $REFUSAL = qr/the cluster is locked by \Q$HOLDER\E \(ocp apply\), held for 3m1[2-4]s; the lock expires in (?:1m5\d|2m00)s unless its holder renews it\n\z/;

subtest 'ocp deploy-robocop while another run holds the lock: refused, nothing deployed' => sub {
    my $dir = project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, sub {
        no warnings 'redefine';
        my $api = FakeApi->new(log => $log, held => 1, stamp => '0.005');
        *OCP::Cmd::DeployRobocop::_cluster_lock_class = sub { 'OCP::ClusterLock' };
        *OCP::Cmd::DeployRobocop::cluster_api = sub { $api };
        *OCP::Cmd::DeployRobocop::_apply_credentials_secret = sub { $api->note('credentials') };
        *OCP::Cmd::DeployRobocop::_apply_manifests          = sub { $api->note('manifests') };
    }, 'deploy-robocop');
    is $r->{signal}, 0, 'no signal';
    is $r->{exit}, 1, 'exit 1';
    like $r->{err}, qr/\AError: $REFUSAL/, 'STDERR: the lock\'s line, naming the holder and its command'
        or diag $r->{err};
    is $r->{out}, '', 'nothing on STDOUT';
    is_deeply calls($log), [ 'write ensure Namespace/ocp-system', 'get Lease' ],
        'the namespace, the Lease read; no release read, no credentials, no manifests'
        or diag explain calls($log);
};

subtest 'a refusing lock from execute: nothing after the acquire' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    local $OCPTest::FakeClusterLock::REFUSE = "k495 refused\n";
    my $api = FakeApi->new(stamp => '0.005');
    my $r = deploy($api);
    is $r->{died}, "k495 refused\n", 'dies with the lock\'s line';
    is_deeply events(), [ 'ensure Namespace/ocp-system', 'acquire deploy-robocop' ],
        'no release read, no credentials, no manifests' or diag explain events();
    is_deeply $api->{calls}, [ 'api handle', 'write ensure Namespace/ocp-system' ], 'no object read';
};

#### 6. the robocop-mode refusal first

subtest 'robocop not in the cluster: refused before the lock and the read' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $api = FakeApi->new(stamp => '0.006');
    my $r = deploy($api, robocop => "robocop: false\n");
    like $r->{died}, qr/\Aocp deploy-robocop installs robocop in the cluster, but ocp\.yaml turns robocop off\./,
        'the k482 refusal' or diag $r->{died};
    is_deeply $api->{calls}, [], 'the API is not even asked';
    is_deeply events(), [], 'no lock';
};

done_testing;
