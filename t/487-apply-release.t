#!/usr/bin/env perl
# karr k487 step 2 -- ocp apply holds the release the cluster object records
# against its own before it writes anything of its own.
#
# The claims:
#
#   1. reconcile path (ensure_cluster_object): right after the cluster lock and
#      before the CRDs, the spec and the adoption, the stamp is read
#        * same release (also written 0.0010 for 0.001) -> goes on
#        * older -> dies with the older refusal: names 'ocp update', the number
#          of breaking changes between, the cluster's own image
#        * newer -> dies with the newer refusal, naming its image
#        * a stamp that is no release -> dies naming the value
#        * no object (404) or no stamp -> goes on, and the run's stamp lands
#        * a read that fails -> dies with the cause
#      every refusal writes nothing after the lock: no CRD, no spec, no status
#   2. the fresh path (fresh => 1, right after a bootstrap) reads no release
#   3. through execute: the refusal releases the lock, and the single exit
#      (which stamps) is never reached
#   4. ocp apply, as bin/ocp runs it: exit 1, the refusal on STDERR; and
#      --dry-run gives the same refusal, exit 1, takes no lock and writes
#      nothing; a dry run on a cluster of this release goes on to the drift
#      check
#
# Network-free: a fake api in-process (claims 1-3) and in a forked bin/ocp
# run that logs its calls to a file (claim 4); dev-mode projects in temp dirs.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use Storable ();
use YAML::XS ();

BEGIN { $ENV{ANSI_COLORS_DISABLED} = 1 }

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::ClusterObject;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::CR;
use OCP::Config;
use OCP::ErrorLine;
use OCP::Robocop::Manifest ();
use OCP::Secrets;
use OCP::Versions;
use OCPTest::Cli qw( run_ocp );

OCP::ErrorLine::set_cluster_endpoint(undef);

local @ARGV = ();
my $ocp = OCP->new;

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{KUBECONFIG};
delete local $ENV{HETZNER_API_TOKEN};

my $CURRENT = $OCP::VERSION;
my $REPO    = $OCP::Robocop::Manifest::IMAGE_REPO;
my $OLDER   = '0.000';
my $NEWER   = '0.002';
die "this test assumes OCP $CURRENT sits between $OLDER and $NEWER\n"
    unless OCP::Versions->release_relation($OLDER) eq 'older'
        && OCP::Versions->release_relation($NEWER) eq 'newer';

#### fakes

package FakeResponse {
    sub new     { my ($c, $status, $content) = @_; bless { status => $status, content => $content }, $c }
    sub status  { $_[0]{status} }
    sub content { $_[0]{content} }
}

package FakeK8s { sub new { bless {}, shift } sub object_to_struct { $_[1] } }

# The OCPCluster as the API server keeps it (t/480's): get answers it or a
# 404, get_fail fails every get; ensure takes a Namespace; a Server-Side
# Apply writes spec, patch_status merges status. Every call is logged, to
# {calls} and, with log => FILE, to that file (a forked bin/ocp run).
package FakeApi {
    sub new { my ($c, %a) = @_; return bless { calls => [], object => undef, %a }, $c }
    sub note {
        my ($self, $call) = @_;
        push @{ $self->{calls} }, $call;
        Path::Tiny::path($self->{log})->append("$call\n") if $self->{log};
    }
    sub k8s { FakeK8s->new }
    sub expand_class { undef }
    sub get {
        my ($self, $kind) = @_;
        $self->note("get $kind");
        die $self->{get_fail} if $self->{get_fail} && $kind eq 'OCPCluster';
        return Storable::dclone($self->{object}) if $kind eq 'OCPCluster' && $self->{object};
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub list { my ($self, $kind) = @_; $self->note("list $kind"); return bless { items => [] }, 'FakeList' }
    sub ensure {
        my ($self, $obj) = @_;
        $self->note("ensure $obj->{kind}");
        die "FakeApi: ensure of $obj->{kind} is not expected\n" unless $obj->{kind} eq 'Namespace';
        return $obj;
    }
    sub _request {
        my ($self, $method, $path, $body) = @_;
        $self->note("apply $body->{kind}");
        $self->{object} = { %{ $self->{object} // {} },
            apiVersion => $body->{apiVersion}, kind => $body->{kind}, metadata => $body->{metadata},
            spec => Storable::dclone($body->{spec}) };
        return FakeResponse->new(200, '{}');
    }
    sub patch_status {
        my ($self, $kind, %a) = @_;
        $self->note("patch_status $kind");
        die "Kubernetes API error (patch_status $kind): 404 NotFound\n" unless $self->{object};
        my $status = $self->{object}{status} //= {};
        for my $k (keys %{ $a{patch}{status} }) {
            my $v = $a{patch}{status}{$k};
            $status->{$k} = ref $v eq 'HASH' && ref $status->{$k} eq 'HASH' ? { %{ $status->{$k} }, %$v } : $v;
        }
        return 1;
    }
    for my $m (qw( create update patch delete )) {
        no strict 'refs';
        *{$m} = sub { $_[0]->note($m); die "FakeApi: unexpected $m\n" };
    }
}
package FakeList { sub items { $_[0]{items} } }

# A lock that records acquire/release in @RecLock::EVENTS, in the call log
# of the fake api that was $RecLock::API when it was built (so the order of
# lock and reads shows; a lock released late, when a test's command is freed,
# lands in its own test's log), and in a file with $RecLock::LOG (a forked run).
package RecLock {
    our (@EVENTS, $LOG, $API);
    sub new { my ($c, %a) = @_; bless { api => $API, %a }, $c }
    sub _event {
        my ($s, $what) = @_;
        push @EVENTS, [ $what => $s->{command} ];
        $s->{api}->note("$what $s->{command}") if $s->{api};
        Path::Tiny::path($LOG)->append("$what $s->{command}\n") if $LOG && !$s->{api};
    }
    sub acquire { my ($s) = @_; $s->_event('acquire'); $s->{held} = 1; $s }
    sub release { my ($s) = @_; return 0 unless delete $s->{held}; $s->_event('release'); 1 }
    sub DESTROY { local ($@, $!, $?); $_[0]->release unless ${^GLOBAL_PHASE} eq 'DESTRUCT' }
}

package FakeOcp {
    sub new     { my ($c, %a) = @_; bless { %a }, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
    sub load_file { my $d = eval { YAML::XS::LoadFile("$_[1]") }; $d }
}

package main;

sub object_stamped {
    my ($version) = @_;
    return {
        apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
        metadata   => { name => 'cluster', namespace => 'ocp-system' },
        spec       => { clusterName => 'k487' },
        status     => { hashes => {}, (defined $version ? (release => { ocpVersion => $version }) : ()) },
    };
}

# A dev-mode project whose cluster is up (t/481's): ocp.yaml with an ssh
# control plane, the age key in .ocp/, kubeconfig.yaml encrypted to it.
sub deployed_project {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(
        "name: k487\nkubernetes:\n  dist: k3s\ncontrol_planes:\n  provider: ssh\n  host: cp.k487.test\n");
    my $s = OCP::Secrets->new(project_dir => $dir, ocp => $ocp);
    $s->generate_age_key;
    $s->save_kubeconfig("apiVersion: v1\nkind: Config\nclusters: []\n");
    return $dir;
}

sub config_of { OCP::Config->new(file => $_[0]->child('ocp.yaml')->stringify) }

sub apply_on {
    my ($dir, %o) = @_;
    return OCP::Cmd::Apply->new(
        command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ],
        ($o{dry_run} ? (dry_run => 1) : ()));
}

sub capture (&) {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die $!;
    open my $efh, '>', \$err or die $!;
    my ($rv, $died);
    {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        $rv = eval { $code->() };
        $died = $@;
    }
    return { rv => $rv, out => $out, err => $err, died => $died };
}

# ensure_cluster_object on the fake api, in a lock that records; the CRDs
# step is a note.
sub ensure_on {
    my ($api, %o) = @_;
    my $dir   = deployed_project();
    my $apply = apply_on($dir);
    no warnings qw( redefine once );
    local *OCP::Cmd::Apply::_cluster_lock_class = sub { 'RecLock' };
    local $RecLock::API = $api;
    local *OCP::Cmd::Apply::_k8s_api      = sub { $api };
    local *OCP::Cmd::Apply::_ensure_crds  = sub { $api->note('crds'); 1 };
    my $r = capture { OCP::Cmd::Apply::CR::ensure_cluster_object($apply, $api, config_of($dir),
        $o{fresh} ? (fresh => 1) : ()) };
    @$r{qw( apply dir )} = ($apply, $dir);
    return $r;
}

# Everything this run wrote of its own: the CRDs, the object's spec and status.
sub writes { grep { /^(crds|apply |patch_status )/ } @{ $_[0]{calls} } }

#### 1. the reconcile path

for my $case ([ 'the same release' => $CURRENT ], [ 'the same release, written longer' => $CURRENT.'0' ]) {
    my ($what, $stamp) = @$case;
    subtest "$what ($stamp): goes on to the CRDs, the spec, the adoption" => sub {
        my $api = FakeApi->new(object => object_stamped($stamp));
        my $r = ensure_on($api);
        is $r->{died}, '', 'ran' or return diag $r->{died};
        my @calls = grep { !/^get CustomResourceDefinition/ } @{ $api->{calls} };
        is_deeply [ @calls[0 .. 4] ], [ 'ensure Namespace', 'acquire apply', 'get OCPCluster', 'crds', 'apply OCPCluster' ],
            'ocp-system, the lock, the release read, then the run\'s own writes' or diag explain $api->{calls};
        is $r->{err}, '', 'nothing on STDERR';
    };
}

subtest 'older cluster: refused, naming ocp update and its own image; nothing written' => sub {
    local @RecLock::EVENTS;
    my $api = FakeApi->new(object => object_stamped($OLDER));
    my $r = ensure_on($api);
    is $r->{died}, OCP::Versions->older_cluster_refusal($OLDER), 'the refusal OCP::Versions words';
    like $r->{died}, qr/^This cluster records OCP \Q$OLDER\E; this ocp is \Q$CURRENT\E\.$/m, 'both releases';
    like $r->{died}, qr/Run 'ocp update' first/, 'names ocp update';
    like $r->{died}, qr/\Q$REPO:$OLDER\E\./, 'and the image of its release';
    is_deeply [ writes($api) ], [], 'no CRD, no spec, no status written';
    is_deeply [ grep { /OCPCluster/ } @{ $api->{calls} } ], [ 'get OCPCluster' ], 'the object only read';
    is_deeply [ grep { !/^get CustomResourceDefinition/ } @{ $api->{calls} } ],
        [ 'ensure Namespace', 'acquire apply', 'get OCPCluster' ], 'read under the lock, and the last call'
        or diag explain $api->{calls};
    unlike $r->{out}, qr/ensured OCPCluster/, 'nothing said as ensured';
};

subtest 'older cluster with breaking changes between: the refusal counts them' => sub {
    local $OCP::Versions::VERSIONS = Storable::dclone($OCP::Versions::VERSIONS);
    $OCP::Versions::VERSIONS->{$CURRENT}{breaks} = [
        { what => 'k487 break one', steps => [ 'do one' ] },
        { what => 'k487 break two', steps => [] },
    ];
    my $r = ensure_on(FakeApi->new(object => object_stamped($OLDER)));
    like $r->{died}, qr/lists the 2 breaking changes between the two, with their manual steps\./,
        'two breaks named by count';
};

subtest 'newer cluster: refused, naming the image of its release; nothing written' => sub {
    my $api = FakeApi->new(object => object_stamped($NEWER));
    my $r = ensure_on($api);
    is $r->{died}, OCP::Versions->newer_cluster_refusal($NEWER), 'the refusal OCP::Versions words';
    like $r->{died}, qr/\Q$REPO:$NEWER\E\./, 'names the image';
    unlike $r->{died}, qr/ocp update/, 'no ocp update: it cannot go back';
    is_deeply [ writes($api) ], [], 'nothing written';
};

subtest 'a stamp that is no release: refused, naming the value; nothing written' => sub {
    my $api = FakeApi->new(object => object_stamped('0.2.0'));
    my $r = ensure_on($api);
    is $r->{died}, OCP::Versions->invalid_release_refusal('0.2.0'), 'the refusal OCP::Versions words';
    like $r->{died}, qr/'0\.2\.0'/, 'the value, quoted';
    is_deeply [ writes($api) ], [], 'nothing written';
};

for my $case ([ 'no cluster object (404)' => undef ], [ 'an object with no stamp' => object_stamped(undef) ]) {
    my ($what, $object) = @$case;
    subtest "$what: goes on, and the run stamps this release" => sub {
        my $api = FakeApi->new(object => $object);
        my $r = ensure_on($api);
        is $r->{died}, '', 'ran' or return diag $r->{died};
        ok scalar(grep { $_ eq 'crds' } @{ $api->{calls} }), 'the CRDs written';
        ok scalar(grep { $_ eq 'apply OCPCluster' } @{ $api->{calls} }), 'the spec written';
        no warnings 'redefine';
        local *OCP::Cmd::Apply::_k8s_api = sub { $api };
        $r->{apply}->_stamp_ocp_version(config_of($r->{dir}));
        is $api->{object}{status}{release}{ocpVersion}, $CURRENT, 'stamped at the end, as before';
    };
}

subtest 'the object cannot be read: dies with the cause, nothing written' => sub {
    my $api = FakeApi->new(object => object_stamped($CURRENT),
                           get_fail => "Kubernetes API error (get OCPCluster): 503 Service Unavailable\n");
    my $r = ensure_on($api);
    like $r->{died}, qr/\ACould not read the OCP release this cluster records: [^\n]*503 Service Unavailable[^\n]*\nNothing was changed\.\n\z/,
        'says what it could not read, with the cause, in one line' or diag $r->{died};
    unlike $r->{died}, qr/ at \S+ line \d+/, 'no Perl source location';
    is_deeply [ writes($api) ], [], 'nothing written';
};

#### 2. the fresh path

subtest 'fresh => 1: no release read, whatever the object says' => sub {
    my $api = FakeApi->new(object => object_stamped($NEWER));
    my $r = ensure_on($api, fresh => 1);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    is_deeply [ grep { /^get OCPCluster/ } @{ $api->{calls} } ], [], 'the stamp is not read';
};

#### 3. through execute: the lock is released, the stamp never written

for my $case ([ older => $OLDER ], [ newer => $NEWER ]) {
    my ($what, $stamp) = @$case;
    subtest "execute, cluster $what: refused, the lock released, the single exit not reached" => sub {
        local @RecLock::EVENTS;
        my $dir = deployed_project();
        my $api = FakeApi->new(object => object_stamped($stamp));
        my $apply = apply_on($dir);
        my $finished = 0;
        no warnings qw( redefine once );
        local *OCP::Cmd::Apply::_cluster_lock_class = sub { 'RecLock' };
        local $RecLock::API = $api;
        local *OCP::Cmd::Apply::_k8s_api = sub { $api };
        local *OCP::Cmd::Apply::_ensure_crds = sub { $api->note('crds'); 1 };
        local *OCP::Cmd::Apply::_reconcile_components = sub {
            my ($self, $config) = @_;
            OCP::Cmd::Apply::CR::ensure_cluster_object($self, $api, $config);
            return { cp_name => 'cp', cp_ip => '1.2.3.4' };
        };
        local *OCP::Cmd::Apply::_finish_apply = sub { $finished++; 0 };
        my $r = capture { $apply->execute([], []) };
        like $r->{died}, qr/^This cluster records OCP \Q$stamp\E/, 'the refusal';
        is_deeply [ grep { /^(acquire|release|get OCPCluster)/ } @{ $api->{calls} } ],
            [ 'acquire apply', 'get OCPCluster', 'release apply' ], 'lock released after the read'
            or diag explain $api->{calls};
        ok !$apply->{_cluster_lock}, 'nothing left on the command';
        is $finished, 0, 'the single exit (health gate, stamp) not reached';
        is $api->{object}{status}{release}{ocpVersion}, $stamp, 'the stamp is as it was';
        is_deeply [ writes($api) ], [], 'nothing written';
    };
}

#### 4. as bin/ocp runs it

sub on_fake_api {
    my ($log, $object) = @_;
    return sub {
        no warnings qw( redefine once );
        my $api = FakeApi->new(log => $log, object => $object);
        $RecLock::LOG = $log;
        *OCP::Cmd::Apply::_k8s_api = sub { $api };
        *OCP::Cmd::Apply::_cluster_lock_class = sub { 'RecLock' };
    };
}

sub calls { my ($log) = @_; return -e $log ? [ path($log)->lines_utf8({ chomp => 1 }) ] : [] }

subtest 'ocp apply on an older cluster: exit 1, the refusal on STDERR, the lock released' => sub {
    my $dir = deployed_project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, on_fake_api($log, object_stamped($OLDER)), 'apply');
    is $r->{exit}, 1, 'exit 1';
    is $r->{err}, 'Error: '.OCP::Versions->older_cluster_refusal($OLDER), 'STDERR: the refusal and nothing else';
    unlike $r->{out}, qr/This cluster records/, 'not on STDOUT';
    is_deeply calls($log), [ 'ensure Namespace', 'acquire apply', 'get OCPCluster', 'release apply' ],
        'ocp-system, the lock, the read, the release -- nothing else' or diag explain calls($log);
};

for my $case ([ older => $OLDER, 'older_cluster_refusal' ], [ newer => $NEWER, 'newer_cluster_refusal' ],
              [ invalid => 'v1', 'invalid_release_refusal' ]) {
    my ($what, $stamp, $refusal) = @$case;
    subtest "ocp apply --dry-run, cluster $what: the same refusal, exit 1, no lock, no write" => sub {
        my $dir = deployed_project();
        my $log = $dir->child('calls')->stringify;
        my $r = run_ocp($dir, on_fake_api($log, object_stamped($stamp)), 'apply', '--dry-run');
        is $r->{exit}, 1, 'exit 1';
        is $r->{err}, 'Error: '.OCP::Versions->$refusal($stamp), 'STDERR: the refusal a real run gives';
        unlike $r->{out}, qr/Checking for drift/, 'no drift check after it';
        is_deeply calls($log), [ 'get OCPCluster' ], 'only the read: no lock, no write'
            or diag explain calls($log);
    };
}

subtest 'ocp apply --dry-run on a cluster of this release: goes on to the drift check' => sub {
    my $dir = deployed_project();
    my $log = $dir->child('calls')->stringify;
    my $r = run_ocp($dir, on_fake_api($log, object_stamped($CURRENT)), 'apply', '--dry-run');
    like $r->{out}, qr/Checking for drift \(read-only\)/, 'the drift check runs';
    unlike $r->{err}, qr/This cluster records|no release this ocp/, 'no refusal';
    is calls($log)->[0], 'get OCPCluster', 'the release read first';
    ok !(grep { /^(acquire|ensure|apply |patch_status|crds)/ } @{ calls($log) }), 'no lock, no write';
};

done_testing;
