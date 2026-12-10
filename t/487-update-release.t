#!/usr/bin/env perl
# karr k487 step 3 -- ocp update and the release the cluster object records.
#
# The claims:
#
#   1. a cluster newer than this ocp is refused before the plan -- also with
#      --force -- naming the image of its release: no plan, no lock, no
#      component run, nothing recorded (before, update rolled the older pins
#      out and stamped the older release over it)
#   2. a stamp that is no release is refused the same way, naming the value
#   3. an older cluster is planned as before (update is the one bridge), and
#      the breaking changes of every release between are printed grouped per
#      release, oldest first, each break's manual steps under it
#   4. the stamp is read once more right after the cluster lock: moved since
#      the plan, the run stops there -- nothing run, nothing recorded, the lock
#      released; unmoved, the update goes on
#   5. releases are compared as releases: a cluster that records 0.01 is up to
#      date for an ocp at 0.010
#
# Network-free: the real OCP::ClusterObject over an inline fake api (t/480's
# shape), handed in through Update's _k8s_api; the lock is
# OCPTest::FakeClusterLock.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use Storable ();

BEGIN { $ENV{ANSI_COLORS_DISABLED} = 1 }

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::Cmd::Update;
use OCP::ErrorLine;
use OCP::Robocop::Manifest ();
use OCP::Versions;
use OCPTest::FakeClusterLock;   # k481: no Lease on the fake api

OCP::ErrorLine::set_cluster_endpoint(undef);

my $CURRENT = $OCP::VERSION;
my $REPO    = $OCP::Robocop::Manifest::IMAGE_REPO;
my %PINS    = %{ OCP::Versions->get_versions($CURRENT)->{components} };

#### the fake api

package FakeK8s { sub new { bless {}, shift } sub object_to_struct { $_[1] } }

# Keeps the OCPCluster. Its stamp is the next of {stamps} on every get, the
# last one staying (another run moving it between two reads); patch_status
# merge-patches status. Nothing else writes.
package FakeApi {
    sub new { my ($c, %a) = @_; bless { calls => [], status_writes => [], stamps => [], %a }, $c }
    sub k8s { FakeK8s->new }
    sub get {
        my ($self, $kind) = @_;
        push @{ $self->{calls} }, "get $kind";
        die "Kubernetes API error (get $kind): 404 NotFound\n" unless $kind eq 'OCPCluster';
        my $stamp = @{ $self->{stamps} } > 1 ? shift @{ $self->{stamps} } : $self->{stamps}[0];
        $self->{object}{status}{release}{ocpVersion} = $stamp;
        return Storable::dclone($self->{object});
    }
    sub patch_status {
        my ($self, $kind, %a) = @_;
        push @{ $self->{calls} }, "patch_status $kind";
        push @{ $self->{status_writes} }, Storable::dclone($a{patch}{status});
        return 1;
    }
    for my $m (qw( ensure update patch create _request )) {
        no strict 'refs';
        *{$m} = sub { push @{ $_[0]{calls} }, $m; die "FakeApi: update does not $m\n" };
    }
}

package FakeOcp {
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

package main;

sub checkout {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(
        "name: updatetest\ncontrol_planes:\n  provider: hetzner\n  public_ip: 1.2.3.4\n");
    $dir->child('kubeconfig.yaml')->spew_utf8("encrypted-placeholder\n");
    return $dir;
}

sub api_with {
    my (@stamps) = @_;
    return FakeApi->new(stamps => \@stamps, object => {
        apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
        metadata   => { name => 'cluster', namespace => 'ocp-system' },
        spec       => { clusterName => 'updatetest' },
        status     => {},
    });
}

# `ocp update --component cert_manager` against $api. The manifest is this
# one plus '0.000', whose cert-manager pin is older; {versions} adds more and
# {ocp} sets this ocp's release. The upgrade itself is recorded, not run.
sub run_update {
    my ($api, %o) = @_;
    my @ran;
    my ($out, $err, $rc, $died) = ('', '');
    local @OCPTest::FakeClusterLock::EVENTS;
    local $OCP::VERSION = $o{ocp} // $CURRENT;
    local $OCP::Versions::VERSIONS = {
        %$OCP::Versions::VERSIONS,
        '0.000' => { components => { %PINS, cert_manager => '0.0.1' }, breaks => [] },
        %{ $o{versions} // {} },
    };
    {
        no warnings 'redefine';
        local *OCP::Cmd::Update::_k8s_api = sub { $api };
        local *OCP::Cmd::Update::_update_via_api = sub { push @ran, $_[4]; return 1 };
        my $cmd = OCP::Cmd::Update->new(
            command_chain => [ FakeOcp->new(config => checkout()->child('ocp.yaml')->stringify) ],
            component     => 'cert_manager',
            %{ $o{opt} // {} },
        );
        local *STDOUT;
        local *STDERR;
        open STDOUT, '>', \$out or die $!;
        open STDERR, '>', \$err or die $!;
        $rc = eval { $cmd->execute([], []) };
        $died = $@;
    }
    return { rc => $rc, out => $out, err => $err, died => $died, ran => \@ran,
             lock => [ @OCPTest::FakeClusterLock::EVENTS ] };
}

sub nothing_done {
    my ($r, $api) = @_;
    is $r->{out}, '', 'no plan, nothing on STDOUT';
    is_deeply $r->{ran}, [], 'no component run';
    is_deeply $api->{status_writes}, [], 'nothing recorded';
    is_deeply $r->{lock}, [], 'no lock taken';
}

#### 1. newer

for my $force (0, 1) {
    subtest 'a newer cluster: refused before the plan'.($force ? ', also with --force' : '') => sub {
        my $api = api_with('0.002');
        my $r = run_update($api, $force ? (opt => { force => 1 }) : ());
        is $r->{died}, OCP::Versions->newer_cluster_refusal('0.002', $CURRENT), 'the newer refusal';
        like $r->{died}, qr/\Q$REPO:0.002\E\./, 'naming the image of its release';
        nothing_done($r, $api);
    };
}

#### 2. invalid

subtest 'a stamp that is no release: refused before the plan, naming it' => sub {
    my $api = api_with('0.2.0');
    my $r = run_update($api);
    is $r->{died}, OCP::Versions->invalid_release_refusal('0.2.0'), 'the invalid refusal';
    like $r->{died}, qr/'0\.2\.0'/, 'the value, quoted';
    nothing_done($r, $api);
};

#### 3. older: planned, the breaks of every release between, grouped

subtest 'an older cluster: planned, the breaks of each release between, oldest first' => sub {
    my $api = api_with('0.001');
    my $r = run_update($api, ocp => '0.003', opt => { dry_run => 1 }, versions => {
        '0.001' => { components => { %PINS, cert_manager => '0.0.1' }, breaks => [
            { what => 'one: not between', steps => [ 'never shown' ] } ] },
        '0.002' => { components => \%PINS, breaks => [
            { what => 'two-a', steps => [ 'step 2a' ] },
            { what => 'two-b', steps => [] },
        ] },
        '0.003' => { components => \%PINS, breaks => [
            { what => 'three', steps => [ 'step 3a', 'step 3b' ] } ] },
    });
    is $r->{died}, '', 'no refusal' or return diag $r->{died};
    is $r->{rc}, 0, 'exit 0' or diag $r->{err};
    like $r->{out}, qr/^Current OCP Version: 0\.001$/m, 'from the object';
    like $r->{out}, qr/^Updates planned:$/m, 'the plan';
    like $r->{out}, qr/
        ^⚠️\ \ BREAKING\ CHANGES:\n
        ^\ \ OCP\ 0\.002:\n
        ^\ \ \ \ -\ two-a\n
        ^\ {8}manual\ step:\ step\ 2a\n
        ^\ \ \ \ -\ two-b\n
        ^\ \ OCP\ 0\.003:\n
        ^\ \ \ \ -\ three\n
        ^\ {8}manual\ step:\ step\ 3a\n
        ^\ {8}manual\ step:\ step\ 3b\n
    /mx, 'grouped per release, steps under their break' or diag $r->{out};
    unlike $r->{out}, qr/not between|never shown/, 'the cluster\'s own release is not between';
    like $r->{out}, qr/MANUAL STEPS REQUIRED: 3, listed above\./, 'the steps counted';
    like $r->{out}, qr/Dry-run mode/, 'a dry run';
    is_deeply $api->{status_writes}, [], 'nothing recorded';
};

subtest 'an older cluster without breaks between: no BREAKING CHANGES block' => sub {
    my $r = run_update(api_with('0.000'), opt => { dry_run => 1 });
    is $r->{rc}, 0, 'exit 0' or diag $r->{died}.$r->{err};
    like $r->{out}, qr/^Updates planned:$/m, 'planned';
    unlike $r->{out}, qr/BREAKING|MANUAL STEPS/, 'no block';
};

#### 4. the re-read under the lock

subtest 'the stamp moved between the plan and the lock: stopped, nothing done, lock released' => sub {
    my $api = api_with('0.000', $CURRENT);
    my $r = run_update($api);
    like $r->{died}, qr/\AAnother run changed the cluster's release while this one planned: it records OCP \Q$CURRENT\E now, the plan was made from 0\.000\.\nRun 'ocp update' again\. Nothing was changed\.\n\z/,
        'says so, and what to do' or diag $r->{died};
    like $r->{out}, qr/^Updates planned:$/m, 'after the plan';
    unlike $r->{out}, qr/Starting updates/, 'before the first update';
    is_deeply $r->{ran}, [], 'no component run';
    is_deeply $api->{status_writes}, [], 'nothing recorded';
    is_deeply $r->{lock}, [ [ acquire => 'update' ], [ release => 'update' ] ], 'the lock taken and released';
    is_deeply [ grep { /OCPCluster/ } @{ $api->{calls} } ], [ 'get OCPCluster', 'get OCPCluster' ],
        'two reads: the plan\'s and the one under the lock';
};

subtest 'the stamp unmoved under the lock: the update goes on' => sub {
    my $api = api_with('0.000');
    my $r = run_update($api);
    is $r->{died}, '', 'no refusal' or return diag $r->{died};
    is $r->{rc}, 0, 'exit 0' or diag $r->{err};
    is_deeply $r->{ran}, [ 'upgrade_cert_manager' ], 'the component ran';
    is $api->{status_writes}[-1]{release}{ocpVersion}, $CURRENT, 'stamped';
    my @order = grep { /^(get OCPCluster|patch_status)/ } @{ $api->{calls} };
    is_deeply [ @order[0, 1] ], [ 'get OCPCluster', 'get OCPCluster' ], 'read twice before the first write';
};

#### 5. compared as releases

subtest 'a cluster at 0.01 is up to date for an ocp at 0.010' => sub {
    my $api = api_with('0.01');
    my $r = run_update($api, ocp => '0.010');
    is $r->{died}, '', 'no refusal' or return diag $r->{died};
    is $r->{rc}, 0, 'exit 0';
    like $r->{out}, qr/Already up to date\./, 'already up to date';
    unlike $r->{out}, qr/Updates planned/, 'no plan';
    is_deeply $api->{status_writes}, [], 'nothing recorded';
};

subtest 'a cluster stamped 0.0010 is planned from 0.001\'s manifest' => sub {
    my $api = api_with('0.0010');
    my $r = run_update($api, ocp => '0.002', opt => { dry_run => 1 }, versions => {
        '0.001' => { components => { %PINS, cert_manager => '0.0.1' }, breaks => [] },
        '0.002' => { components => \%PINS, breaks => [] },
    });
    is $r->{died}, '', 'no refusal' or return diag $r->{died};
    is $r->{rc}, 0, 'exit 0' or diag $r->{err};
    like $r->{out}, qr/^\s+cert_manager\s+0\.0\.1 -> \Q$PINS{cert_manager}\E\s/m,
        'planned from the pin 0.001 recorded' or diag $r->{out};
    unlike $r->{out}, qr/not installed/, 'no component planned as not installed';
    is_deeply $api->{status_writes}, [], 'nothing recorded';
};

done_testing;
