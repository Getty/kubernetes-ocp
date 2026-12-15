#!/usr/bin/env perl
# karr k480 step 4, the read side -- `ocp version` and `ocp status` read the
# OCP release from the cluster object (OCPCluster ocp-system/cluster,
# status.release), not from .ocp/status.yaml, which a second operator with
# the keys does not have.
#
# The claims:
#   * ocp version on a fresh checkout (ocp.yaml and kubeconfig.yaml, no .ocp/)
#     shows the release and components the object records, writes no file;
#   * its spec_paths decide by kubeconfig.yaml and never reach the cluster
#     (trap b of the design note): the check runs before anything else;
#   * three answers, never merged: the object -> shown; a 404 -> "no record
#     yet, run 'ocp apply' once", exit 0; no answer (the API, a failed read)
#     -> dies in one line, STDOUT ends at the CLI version. An object without
#     a stamp is said as an apply that did not finish;
#   * ocp status shows "OCP release: ..." in the same states, --json adds an
#     ocp_release object { state, version } (k487: and relation); a read that fails is one WARNING
#     on STDERR and leaves the exit code alone.
#
# Network-free: the real OCP::ClusterObject over an inline fake api.

use strict;
use warnings;
use Test::More;

use File::Temp qw(tempdir);
use JSON::MaybeXS qw( decode_json );
use Path::Tiny qw(path);

use lib 'lib';

use OCP;
use OCP::Cmd::Status;
use OCP::Cmd::Version;
use OCP::Config;
use OCP::Drift;
use OCP::ErrorLine;
use OCP::Kubernetes;

OCP::ErrorLine::set_cluster_endpoint(undef);

#### fakes

package Local::FakeOCP {
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub config  { $_[0]{config} }
    sub verbose { 0 }
}

package Local::FakeSecrets {
    sub new             { bless {}, shift }
    sub has_kubeconfig  { 1 }
    sub read_kubeconfig { "apiVersion: v1\nkind: Config\n" }
}

package Local::FakeK8sStruct { sub new { bless {}, shift } sub object_to_struct { $_[1] } }

# The API as OCP::ClusterObject->read sees it: get on OCPCluster answers the
# object, a 404, or another failure. Every get is counted.
package Local::FakeApi {
    sub new { my ($c, %a) = @_; bless { gets => 0, %a }, $c }
    sub k8s { Local::FakeK8sStruct->new }
    sub get {
        my ($self, $kind, $name, %a) = @_;
        $self->{gets}++;
        die $self->{fail} if $self->{fail};
        return $self->{object} if $self->{object};
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
}

package Local::FakeK8s {
    sub new              { my ($c, $api) = @_; bless { api => $api }, $c }
    sub api              { $_[0]{api} }
    sub list_nodes       { [ { metadata => { name => 'police1' } } ] }
    sub node_name        { $_[1]{metadata}{name} }
    sub node_ready       { 1 }
    sub node_roles       { 'control-plane' }
    sub node_version     { 'v1.32.1+rke2r1' }
    sub node_internal_ip { '10.0.0.10' }
    sub gpu_nodes        { [] }
    sub node_gpu_count   { 0 }
    sub node_gpu_capacity { undef }
}

package main;

our ($API, $UNREACHABLE);

no warnings 'redefine';
local *OCP::Secrets::new          = sub { Local::FakeSecrets->new };
local *OCP::Kubernetes::new       = sub { Local::FakeK8s->new($API) };
# A role's method is copied into each class that consumes it: both replaced.
my $reach = sub {
    die "The cluster API at https://10.0.0.1:6443 could not be reached: Connection refused\n"
        if $UNREACHABLE;
    return $_[1];
};
local *OCP::Cmd::Version::reach_cluster_api = $reach;
local *OCP::Cmd::Status::reach_cluster_api  = $reach;
local *OCP::Drift::detect               = sub { [] };
local *OCP::Cmd::Status::rex_prober     = sub { undef };
# The missing-server check (k486) is t/486-status-missing-server.t's claim.
local *OCP::Cmd::Status::_missing_servers = sub { ([], []) };
use warnings 'redefine';

my $ocp = OCP->new;
my $tmp = tempdir(CLEANUP => 1);

sub project {
    my ($name, %opt) = @_;
    my $dir = path($tmp)->child($name);
    $dir->mkpath;
    my $file = $dir->child('ocp.yaml');
    $ocp->dump_file("$file", {
        name           => $name,
        control_planes => [{ provider => 'hetzner', server_type => 'cx32' }],
    });
    $dir->child('kubeconfig.yaml')->spew("encrypted-placeholder\n") unless $opt{undeployed};
    return $file;
}

sub object {
    my (%release) = @_;
    return {
        apiVersion => 'ocp.internal/v1',
        kind       => 'OCPCluster',
        metadata   => { name => 'cluster', namespace => 'ocp-system' },
        spec       => { clusterName => 'x' },
        status     => %release ? { release => {%release} } : {},
    };
}

# Runs a command the way MooX::Cmd does: the before-execute spec check
# included (command_chain set). Returns (rc, stdout, stderr, died).
sub run_cmd {
    my ($class, $file, %opt) = @_;
    my $cmd = $class->new(%opt, command_chain => [ Local::FakeOCP->new(config => "$file") ]);
    my ($out, $err) = ('', '');
    open my $o, '>', \$out or die;
    open my $e, '>', \$err or die;
    my $rc;
    my $ok = do { local *STDOUT = $o; local *STDERR = $e; eval { $rc = $cmd->execute([], []); 1 } };
    return ($rc, $out, $err, $ok ? undef : $@);
}

#### ocp version

subtest 'version: spec_paths decide by kubeconfig.yaml, without the cluster' => sub {
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.001'));
    my $called = 0;
    no warnings 'redefine';
    local *OCP::Cmd::Version::cluster_api = sub { $called++; die "spec_paths reached the cluster\n" };

    my $cmd = OCP::Cmd::Version->new;
    my $deployed   = OCP::Config->new(file => ''.project('sp-deployed'));
    my $undeployed = OCP::Config->new(file => ''.project('sp-undeployed', undeployed => 1));
    is_deeply [ $cmd->spec_paths($deployed) ], ['name'], 'a deployed cluster declares its name';
    is_deeply [ $cmd->spec_paths($undeployed) ], [], 'an undeployed project declares nothing';
    is $called, 0, 'no cluster_api call';
    is $API->{gets}, 0, 'no API read';
};

subtest 'version: a fresh checkout reads the release from the object' => sub {
    local $API = Local::FakeApi->new(object => object(
        ocpVersion => $OCP::VERSION,
        components => { cilium => '1.20.0', rke2 => 'v1.32.1+rke2r1' },
    ));
    my $file = project('fresh');
    ok !-e $file->parent->child('.ocp'), 'no .ocp/ in this checkout';

    my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', $file);
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    like $out, qr/^Deployed OCP Version: \Q$OCP::VERSION\E\nCluster: fresh\n/m, 'the release and the cluster';
    like $out, qr/^  cilium\s+1\.20\.0$/m, 'components from status.release.components';
    like $out, qr/^  rke2\s+v1\.32\.1\+rke2r1$/m, '... every one';
    unlike $out, qr/Update available/, 'no update hint at this OCP';
    ok !-e $file->parent->child('.ocp', 'status.yaml'), 'no .ocp/status.yaml written';
    # k487: the release through recorded_release, the components in a
    # second read (OCP::Cmd::Version::_components).
    is $API->{gets}, 2, 'the release and the components, one read each';
};

subtest 'version: an older release recorded shows the update hint' => sub {
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.000001'));
    my ($rc, $out) = run_cmd('OCP::Cmd::Version', project('older'));
    is $rc, 0, 'exit 0';
    like $out, qr/Update available: 0\.000001 -> \Q$OCP::VERSION\E/, 'update hint';
    like $out, qr/No component versions tracked yet/, 'no components recorded';
};

subtest 'version: 404 is no record yet, not an error' => sub {
    local $API = Local::FakeApi->new;
    my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', project('absent'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    like $out, qr/^Cluster: absent$/m, 'names the cluster';
    like $out, qr{no record of the OCP release it runs yet: it has no OCPCluster ocp-system/cluster},
        'says there is no record';
    like $out, qr/^Run 'ocp apply' once to create it\.$/m, 'and that one apply creates it';
    unlike $out, qr/not yet deployed|Deployed OCP Version/, 'neither undeployed nor a version';
};

subtest 'version: an object without a stamp is an unfinished apply' => sub {
    local $API = Local::FakeApi->new(object => object());
    my ($rc, $out, $err) = run_cmd('OCP::Cmd::Version', project('unstamped'));
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    like $out, qr/records no OCP release yet: the last 'ocp apply' did not finish/, 'says so';
    unlike $out, qr/no record of the OCP release|Deployed OCP Version/, 'not the 404 answer, no version';
};

subtest 'version: an unreachable API dies in one line' => sub {
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.001'));
    local $UNREACHABLE = 1;
    my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', project('down'));
    like $died, qr/\AThe cluster API at https:\/\/10\.0\.0\.1:6443 could not be reached: Connection refused\n\z/,
        'dies with the cause, one line';
    is $out, "OCP CLI Version: $OCP::VERSION\n\n", 'STDOUT ends at the CLI version';
    unlike $out, qr/no record|not yet deployed/, 'not said as no record';
    is $API->{gets}, 0, 'the object is not read';
};

subtest 'version: a read that fails otherwise dies with its cause' => sub {
    local $API = Local::FakeApi->new(fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n");
    my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', project('forbidden'));
    like $died, qr{\ACannot read the OCP release this cluster runs: could not read OCPCluster ocp-system/cluster: .*403}s,
        'dies naming what and why';
    unlike $died, qr/ at \S+ line \d+/, 'without a source location';
    is $out, "OCP CLI Version: $OCP::VERSION\n\n", 'STDOUT ends at the CLI version';
};

subtest 'version: an undeployed project reads nothing' => sub {
    local $API = Local::FakeApi->new;
    my ($rc, $out, $err) = run_cmd('OCP::Cmd::Version', project('new', undeployed => 1));
    is $rc, 0, 'exit 0';
    like $out, qr/Cluster not yet deployed\. Run 'ocp apply'\./, 'not deployed';
    is $API->{gets}, 0, 'no API read';
};

#### ocp status

my %STATUS_CASES = (
    recorded  => [ object(ocpVersion => '0.001'), "OCP release: 0.001\n",
                   { state => 'recorded', version => '0.001', relation => 'same' } ],
    absent    => [ undef, "OCP release: not recorded yet: the cluster has no OCPCluster ocp-system/cluster, which the next 'ocp apply' creates\n",
                   { state => 'absent', version => undef, relation => undef } ],
    unstamped => [ object(), "OCP release: not recorded yet: the last 'ocp apply' did not finish, or is still running\n",
                   { state => 'unstamped', version => undef, relation => undef } ],
);

for my $state (sort keys %STATUS_CASES) {
    my ($obj, $line, $json) = @{ $STATUS_CASES{$state} };

    subtest "status: release $state" => sub {
        local $API = Local::FakeApi->new($obj ? (object => $obj) : ());
        my $file = project("st-$state");

        my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Status', $file);
        is $died, undef, 'text: does not die';
        is $rc, 0, 'text: exit 0';
        is $err, '', 'text: nothing on STDERR';
        like $out, qr/^\Q$line\E/m, 'text: the release line';
        like $out, qr/Cluster exists \(kubeconfig\.yaml found\)\n\n\Q$line\E\n/, 'text: right below the status head';

        ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Status', $file, json => 1);
        is $rc, 0, 'json: exit 0';
        is $err, '', 'json: nothing on STDERR';
        my $d = decode_json($out);
        is_deeply $d->{ocp_release}, $json, 'json: ocp_release';
        ok !exists $d->{error}, 'json: no error';
    };
}

subtest 'status: a release read that fails is said on STDERR, exit unchanged' => sub {
    local $API = Local::FakeApi->new(fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n");
    my $file = project('st-unknown');

    my ($rc, $out, $err) = run_cmd('OCP::Cmd::Status', $file);
    is $rc, 0, 'text: exit 0';
    like $out, qr/^OCP release: unknown \(read failed, see STDERR\)$/m, 'text: unknown';
    like $err, qr{\AWARNING: Cannot read the OCP release: could not read OCPCluster ocp-system/cluster: .*403[^\n]*\n\z},
        'text: one WARNING line with the cause';
    unlike $out, qr/not recorded yet/, 'text: not said as no record';

    ($rc, $out, $err) = run_cmd('OCP::Cmd::Status', $file, json => 1);
    is $rc, 0, 'json: exit 0';
    like $err, qr/\AWARNING: Cannot read the OCP release: .*403[^\n]*\n\z/, 'json: the same line on STDERR';
    is_deeply decode_json($out)->{ocp_release}, { state => 'unknown', version => undef, relation => undef }, 'json: unknown';
};

subtest 'status --json: no ocp_release before the cluster is deployed' => sub {
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.001'));
    my ($rc, $out) = run_cmd('OCP::Cmd::Status', project('st-new', undeployed => 1), json => 1);
    is $rc, 0, 'exit 0';
    ok !exists decode_json($out)->{ocp_release}, 'the key set of an undeployed project is unchanged';
    is $API->{gets}, 0, 'no API read';
};

done_testing;
