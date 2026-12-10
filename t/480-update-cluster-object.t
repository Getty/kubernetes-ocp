#!/usr/bin/env perl
# karr k480 step 4 -- `ocp update` reads the OCP release the cluster runs from
# the cluster object (OCPCluster ocp-system/cluster) and records what it rolled
# out there, not in .ocp/status.yaml.
#
# Before, update read the stamp from .ocp/status.yaml, a gitignored file: a
# second operator with the keys had none and was refused, and since step 3
# apply no longer writes it (and moves an older checkout's into the object),
# so every migrated checkout was refused. The claims:
#
#   1. a checkout with only the object -- no .ocp/status.yaml, no
#      .ocp/deployed.yaml -- runs update; the component version and the stamp
#      land in the object's status through the /status subresource, and no
#      file is written
#   2. no object (a 404, also the answer of a cluster without the CRD) and an
#      object without a stamp: the refusal "Run 'ocp apply' once to stamp it",
#      before the plan, nothing written
#   3. a read that fails otherwise: its cause, and no refusal that blames a
#      stamp -- "could not look" is no "not stamped"
#   4. a failed stamp write after the components ran is a failure on STDERR,
#      not "completed successfully"
#   5. a --dry-run reads the stamp and writes nothing
#
# Network-free and cluster-free: the real OCP::ClusterObject over an inline
# fake api (t/477's shape), handed in through Update's _k8s_api.

use strict;
use warnings;
use Test::More;

use File::Temp qw(tempdir);
use Path::Tiny qw(path);
use Storable ();

BEGIN { $ENV{ANSI_COLORS_DISABLED} = 1 }

use lib 'lib';

use OCP;
use OCP::Cmd::Update;
use lib 't/lib';
use OCPTest::FakeClusterLock;   # k481: no Lease on the fake api
use OCP::Versions;

use OCP::ErrorLine;
OCP::ErrorLine::set_cluster_endpoint(undef);

my $CURRENT = $OCP::VERSION;
my %PINS    = %{ OCP::Versions->get_versions($CURRENT)->{components} };

#### the fake api

package FakeK8s { sub new { bless {}, shift } sub object_to_struct { $_[1] } }

# Keeps the OCPCluster: get answers it or a 404 (or get_fail), patch_status
# merge-patches its status (or dies with patch_fail). Nothing else writes.
package FakeApi {
    sub new { my ($c, %a) = @_; bless { calls => [], status_writes => [], object => undef, %a }, $c }
    sub k8s { FakeK8s->new }
    sub get {
        my ($self, $kind, $name, %a) = @_;
        push @{ $self->{calls} }, [ 'get', $kind, $name ];
        die $self->{get_fail} if $self->{get_fail};
        return Storable::dclone($self->{object}) if $kind eq 'OCPCluster' && $self->{object};
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub patch_status {
        my ($self, $kind, %a) = @_;
        push @{ $self->{calls} }, [ 'patch_status', $kind, $a{name} ];
        push @{ $self->{status_writes} }, Storable::dclone($a{patch}{status});
        die $self->{patch_fail} if $self->{patch_fail};
        die "Kubernetes API error (patch_status $kind): 404 NotFound\n" unless $self->{object};
        merge($self->{object}{status} //= {}, $a{patch}{status});
        return 1;
    }
    for my $m (qw(ensure update patch create _request)) {
        no strict 'refs';
        *{$m} = sub { push @{ $_[0]{calls} }, [ $m ]; die "FakeApi: update does not $m\n" };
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
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

package main;

# A checkout as a second operator clones it: ocp.yaml and kubeconfig.yaml,
# nothing in .ocp/.
sub checkout {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(
        "name: updatetest\ncontrol_planes:\n  provider: hetzner\n  public_ip: 1.2.3.4\n");
    $dir->child('kubeconfig.yaml')->spew_utf8("encrypted-placeholder\n");
    return $dir;
}

sub object_stamped {
    my ($version) = @_;
    return {
        apiVersion => 'ocp.internal/v1', kind => 'OCPCluster',
        metadata   => { name => 'cluster', namespace => 'ocp-system' },
        spec       => { clusterName => 'updatetest' },
        status     => { defined $version ? (release => { ocpVersion => $version }) : () },
    };
}

# `ocp update --component cert_manager` against $api, the cluster on '0.000'
# whose cert-manager pin is older than this OCP's. The cert-manager upgrade
# itself is recorded, not run: what is under test is the read and the records.
sub run_update {
    my ($dir, $api, %opt) = @_;
    my @ran;
    my ($out, $err, $rc, $died) = ('', '');
    local $OCP::Versions::VERSIONS = {
        %$OCP::Versions::VERSIONS,
        '0.000' => { components => { %PINS, cert_manager => '0.0.1' } },
    };
    {
        no warnings 'redefine';
        local *OCP::Cmd::Update::_k8s_api = sub { $api };
        local *OCP::Cmd::Update::_update_via_api = sub { push @ran, $_[4]; return 1 };
        my $cmd = OCP::Cmd::Update->new(
            command_chain => [ FakeOcp->new(config => $dir->child('ocp.yaml')->stringify) ],
            component     => 'cert_manager',
            %opt,
        );
        local *STDOUT;
        local *STDERR;
        open STDOUT, '>', \$out or die $!;
        open STDERR, '>', \$err or die $!;
        $rc = eval { $cmd->execute([], []) };
        $died = $@;
    }
    return { rc => $rc, out => $out, err => $err, died => $died, ran => \@ran };
}

sub no_local_state {
    my ($dir) = @_;
    ok !-e $dir->child('.ocp', 'status.yaml'),   'no .ocp/status.yaml written';
    ok !-e $dir->child('.ocp', 'deployed.yaml'), 'no .ocp/deployed.yaml written';
}

# ---------------------------------------------------------------- 1. runs

subtest 'a checkout with only the object runs update and records in the object' => sub {
    my $dir = checkout();
    my $api = FakeApi->new(object => object_stamped('0.000'));
    my $r   = run_update($dir, $api);

    is $r->{died}, '', 'no refusal' or diag $r->{died};
    is $r->{rc}, 0, 'exit 0' or diag $r->{err};
    like $r->{out}, qr/^Current OCP Version: 0\.000$/m, 'the stamp came from the object';
    is_deeply $r->{ran}, [ 'upgrade_cert_manager' ], 'cert-manager was updated';

    my $status = $api->{object}{status};
    is $status->{release}{components}{cert_manager}, $PINS{cert_manager},
        'the component version is in status.release.components';
    is $status->{release}{ocpVersion}, $CURRENT, 'the new stamp is in status.release.ocpVersion';
    is $status->{reconciler}, 'cli', 'written as the CLI';
    ok !(grep { $_->[0] ne 'get' && $_->[0] ne 'patch_status' } @{ $api->{calls} }),
        'every write went through the /status subresource';

    my @writes = @{ $api->{status_writes} };
    is scalar(@writes), 2, 'two status writes';
    ok $writes[0]{release}{components} && !exists $writes[0]{release}{ocpVersion},
        'the component first';
    is $writes[1]{release}{ocpVersion}, $CURRENT, 'the stamp last, once every component is done';

    no_local_state($dir);
};

subtest 'a --dry-run reads the stamp and writes nothing' => sub {
    my $dir = checkout();
    my $api = FakeApi->new(object => object_stamped('0.000'));
    my $r   = run_update($dir, $api, dry_run => 1);

    is $r->{rc}, 0, 'exit 0' or diag $r->{died}.$r->{err};
    like $r->{out}, qr/Dry-run mode/, 'a dry run';
    is_deeply $api->{status_writes}, [], 'no status write';
    is $api->{object}{status}{release}{ocpVersion}, '0.000', 'the stamp is unchanged';
    no_local_state($dir);
};

# ---------------------------------------------------- 2. no object, no stamp

for my $case (
    [ 'no object (404)',        undef,                 qr/has no cluster object \(OCPCluster ocp-system\/cluster\)/ ],
    [ 'an object with no stamp', object_stamped(undef), qr/records no OCP version/ ],
) {
    my ($name, $object, $why) = @$case;
    subtest "$name: refused, run ocp apply once" => sub {
        my $dir = checkout();
        my $api = FakeApi->new(object => $object);
        my $r   = run_update($dir, $api);

        like $r->{died}, $why, 'says what the cluster lacks';
        like $r->{died}, qr/Run 'ocp apply' once to stamp it, then 'ocp update'\./,
            'and what fixes it';
        unlike $r->{died}, qr/not yet deployed/, 'the cluster is not called undeployed';
        is $r->{out}, '', 'no plan on STDOUT';
        is_deeply $r->{ran}, [], 'nothing ran';
        is_deeply $api->{status_writes}, [], 'nothing written';
        no_local_state($dir);
    };
}

# ------------------------------------------------------------ 3. unreachable

subtest 'the object cannot be read: the cause, no stamp blamed' => sub {
    my $dir = checkout();
    my $api = FakeApi->new(object => object_stamped('0.000'),
        get_fail => "Kubernetes API error (get OCPCluster): 503 Service Unavailable\n");
    my $r = run_update($dir, $api);

    ok length $r->{died}, 'refused';
    like $r->{died}, qr/Could not read the OCP version this cluster records/, 'says what it could not do';
    like $r->{died}, qr/503 Service Unavailable/, 'with the cause';
    like $r->{died}, qr/Nothing was changed/, 'and that nothing changed';
    unlike $r->{died}, qr/stamp|records no OCP version|has no cluster object|ocp apply/,
        'no refusal that blames the stamp';
    unlike $r->{died}, qr/ at \S+ line \d+/, 'no Perl source location';
    is $r->{out}, '', 'no plan on STDOUT';
    is_deeply $r->{ran}, [], 'nothing ran';
    is_deeply $api->{status_writes}, [], 'nothing written';
};

# ------------------------------------------------------ 4. a failed record

subtest 'the stamp write fails after the components ran' => sub {
    my $dir = checkout();
    my $api = FakeApi->new(object => object_stamped('0.000'));
    my $real = \&FakeApi::patch_status;
    my $r = do {
        no warnings 'redefine';
        # The component record lands; the stamp is refused.
        local *FakeApi::patch_status = sub {
            my ($self, $kind, %a) = @_;
            local $self->{patch_fail} = "Kubernetes API error (patch_status OCPCluster): 403 Forbidden\n"
                if exists $a{patch}{status}{release}{ocpVersion};
            return $real->(@_);
        };
        run_update($dir, $api);
    };

    is $r->{died}, '', 'no die' or diag $r->{died};
    is $r->{rc}, 1, 'exit 1';
    like $r->{err}, qr/recording OCP version \Q$CURRENT\E in the cluster object failed: .*403 Forbidden/,
        'STDERR says the record failed, and why';
    like $r->{err}, qr/Run 'ocp update' again/, 'and what to do';
    unlike $r->{out}, qr/completed successfully/, 'no success on STDOUT';
    is $api->{object}{status}{release}{ocpVersion}, '0.000', 'the old stamp stands';
    no_local_state($dir);
};

subtest 'the component record fails: the update stops, saying which' => sub {
    my $dir = checkout();
    my $api = FakeApi->new(object => object_stamped('0.000'),
        patch_fail => "Kubernetes API error (patch_status OCPCluster): 403 Forbidden\n");
    my $r = run_update($dir, $api);

    is $r->{rc}, 1, 'exit 1' or diag $r->{died};
    like $r->{err}, qr/cert_manager is at \Q$PINS{cert_manager}\E, but recording that in the cluster object failed: .*403 Forbidden/,
        'STDERR: the component is updated, the record failed';
    is $api->{object}{status}{release}{ocpVersion}, '0.000', 'no new stamp';
};

done_testing;
