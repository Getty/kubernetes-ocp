#!/usr/bin/env perl
# karr k487 step 5 -- `ocp status` and `ocp version` say how the release the
# cluster records stands to this ocp's, and never refuse on it.
#
# The claims:
#   * status, text: the OCP release line carries the relation -- the same
#     release is the version alone (as before), an older one names
#     'ocp update', a newer one names the image of its release
#     (raudssus/ocp:<release>, the repository from OCP::Robocop::Manifest),
#     a stamp that is no release is named as recorded;
#   * status, --json: ocp_release gains relation (same|older|newer|invalid),
#     null when no release is recorded (absent, unstamped, unknown); state
#     and version as before;
#   * version: same -> no hint; older -> the update hint, plus the breaking
#     changes line when a release between records one; newer -> the image to
#     use, no update offered (earlier builds offered a "downgrade" update);
#     invalid -> the value named, no update offered;
#   * every relation exits 0 with nothing on STDERR: status and version say
#     it, apply and update decide on it.
#
# This ocp is pinned to 0.002 here, so the cluster can be older (0.001) and
# newer (0.003) with real numbers. Network-free: the real OCP::ClusterObject
# over an inline fake api, as t/482.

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
use OCP::Robocop::Manifest;
use OCP::Versions;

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

# get on OCPCluster: the object, a 404, or another failure.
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

our $API;

no warnings 'redefine';
local *OCP::Secrets::new                    = sub { Local::FakeSecrets->new };
local *OCP::Kubernetes::new                 = sub { Local::FakeK8s->new($API) };
local *OCP::Cmd::Version::reach_cluster_api = sub { $_[1] };
local *OCP::Cmd::Status::reach_cluster_api  = sub { $_[1] };
local *OCP::Drift::detect                   = sub { [] };
local *OCP::Cmd::Status::rex_prober         = sub { undef };
# The missing-server check (k486) is t/486-status-missing-server.t's claim.
local *OCP::Cmd::Status::_missing_servers   = sub { ([], []) };
use warnings 'redefine';

# This ocp, for the whole file: OCP::Versions reads it through OCP->VERSION.
$OCP::VERSION = '0.002';
is +OCP->VERSION, '0.002', 'this ocp is 0.002 here';

my $REPO = $OCP::Robocop::Manifest::IMAGE_REPO;
is $REPO, 'raudssus/ocp', 'the image repository the lines name';

my $ocp = OCP->new;
my $tmp = tempdir(CLEANUP => 1);

sub project {
    my ($name) = @_;
    my $dir = path($tmp)->child($name);
    $dir->mkpath;
    my $file = $dir->child('ocp.yaml');
    $ocp->dump_file("$file", {
        name           => $name,
        control_planes => [{ provider => 'hetzner', server_type => 'cx32' }],
    });
    $dir->child('kubeconfig.yaml')->spew("encrypted-placeholder\n");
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

# Runs a command the way MooX::Cmd does. Returns (rc, stdout, stderr, died).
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

#### ocp status

# state => [ object, the text line, ocp_release in --json ]
my %STATUS = (
    same => [
        object(ocpVersion => '0.002'),
        "OCP release: 0.002\n",
        { state => 'recorded', version => '0.002', relation => 'same' },
    ],
    # The same release written another way: compared as a version, shown as
    # recorded.
    same_written_long => [
        object(ocpVersion => '0.0020'),
        "OCP release: 0.0020\n",
        { state => 'recorded', version => '0.0020', relation => 'same' },
    ],
    older => [
        object(ocpVersion => '0.001'),
        "OCP release: 0.001, older than this ocp (0.002): run 'ocp update'\n",
        { state => 'recorded', version => '0.001', relation => 'older' },
    ],
    newer => [
        object(ocpVersion => '0.003'),
        "OCP release: 0.003, newer than this ocp (0.002): use raudssus/ocp:0.003\n",
        { state => 'recorded', version => '0.003', relation => 'newer' },
    ],
    invalid => [
        object(ocpVersion => '0.2.0'),
        "OCP release: '0.2.0', not a release this ocp can compare (this ocp: 0.002)\n",
        { state => 'recorded', version => '0.2.0', relation => 'invalid' },
    ],
    absent => [
        undef,
        "OCP release: not recorded yet: the cluster has no OCPCluster ocp-system/cluster, which the next 'ocp apply' creates\n",
        { state => 'absent', version => undef, relation => undef },
    ],
    unstamped => [
        object(),
        "OCP release: not recorded yet: the last 'ocp apply' did not finish, or is still running\n",
        { state => 'unstamped', version => undef, relation => undef },
    ],
);

for my $case (sort keys %STATUS) {
    my ($obj, $line, $json) = @{ $STATUS{$case} };

    subtest "status: $case" => sub {
        local $API = Local::FakeApi->new($obj ? (object => $obj) : ());
        my $file = project("st-$case");

        my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Status', $file);
        is $died, undef, 'text: does not die';
        is $rc, 0, 'text: exit 0';
        is $err, '', 'text: nothing on STDERR';
        like $out, qr/Cluster exists \(kubeconfig\.yaml found\)\n\n\Q$line\E\n/,
            'text: the release line, right below the status head';
        is $API->{gets}, 1, 'text: one read of the object';

        ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Status', $file, json => 1);
        is $died, undef, 'json: does not die';
        is $rc, 0, 'json: exit 0';
        is $err, '', 'json: nothing on STDERR';
        my $d = decode_json($out);
        is_deeply $d->{ocp_release}, $json, 'json: ocp_release with its relation';
        ok exists $d->{ocp_release}{relation}, 'json: relation is there, null or not';
        ok !exists $d->{error}, 'json: no error';
    };
}

subtest 'status: a read that fails has no relation, exit unchanged' => sub {
    local $API = Local::FakeApi->new(fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n");
    my $file = project('st-unknown');

    my ($rc, $out, $err) = run_cmd('OCP::Cmd::Status', $file);
    is $rc, 0, 'text: exit 0';
    like $out, qr/^OCP release: unknown \(read failed, see STDERR\)$/m, 'text: unknown';
    like $err, qr/\AWARNING: Cannot read the OCP release: .*403[^\n]*\n\z/, 'text: one WARNING line';

    ($rc, $out, $err) = run_cmd('OCP::Cmd::Status', $file, json => 1);
    is $rc, 0, 'json: exit 0';
    is_deeply decode_json($out)->{ocp_release},
        { state => 'unknown', version => undef, relation => undef }, 'json: unknown, relation null';
};

#### ocp version

subtest 'version: the same release, no hint' => sub {
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.002'));
    my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', project('v-same'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    like $out, qr/^Deployed OCP Version: 0\.002$/m, 'the release';
    unlike $out, qr/Update available|newer than|not a release|BREAKING/, 'nothing more';
};

subtest 'version: an older release offers ocp update' => sub {
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.001'));
    my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', project('v-older'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    like $out, qr/Update available: 0\.001 -> 0\.002\nRun 'ocp update' to upgrade components\.\n/,
        'the update hint';
    unlike $out, qr/BREAKING/, 'no break recorded between: no breaking line';
    unlike $out, qr/newer than|\Q$REPO\E:/, 'no image named';
};

subtest 'version: an older release with a break between says so' => sub {
    local $OCP::Versions::VERSIONS->{'0.002'} = {
        components => {},
        breaks     => [ { what => 'ocp.yaml: workers: is no longer read', steps => [] } ],
    };
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.001'));
    my ($rc, $out) = run_cmd('OCP::Cmd::Version', project('v-older-break'));
    is $rc, 0, 'exit 0';
    like $out, qr/Update available: 0\.001 -> 0\.002/, 'the update hint';
    like $out, qr/This update contains BREAKING CHANGES!\nRun 'ocp update --dry-run' to see details\./,
        'and the breaking changes line';
};

subtest 'version: a newer release names its image, offers no update' => sub {
    local $OCP::Versions::VERSIONS->{'0.003'} = {
        components => {},
        breaks     => [ { what => 'anything', steps => [] } ],
    };
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.003'));
    my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', project('v-newer'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    like $out, qr/^Deployed OCP Version: 0\.003$/m, 'the release';
    like $out, qr/This cluster records OCP 0\.003, newer than this ocp \(0\.002\)\.\nUse raudssus\/ocp:0\.003 to work on it\.\n/,
        'newer, and the image of its release';
    unlike $out, qr/Update available|ocp update|BREAKING/, 'no update offered, no breaks';
};

subtest 'version: a stamp that is no release is named, no update offered' => sub {
    local $API = Local::FakeApi->new(object => object(ocpVersion => '0.2.0'));
    my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', project('v-invalid'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    like $out, qr/The cluster records OCP release '0\.2\.0', which is not a release this ocp can compare \(a decimal such as 0\.002\)\./,
        'names the value as recorded';
    unlike $out, qr/Update available|ocp update|\Q$REPO\E:/, 'no update offered, no image';
};

subtest 'version: the components still come from the object' => sub {
    local $API = Local::FakeApi->new(object => object(
        ocpVersion => '0.003',
        components => { cilium => '1.20.0' },
    ));
    my ($rc, $out) = run_cmd('OCP::Cmd::Version', project('v-components'));
    is $rc, 0, 'exit 0';
    like $out, qr/^  cilium\s+1\.20\.0$/m, 'the recorded components';
};

subtest 'version: not recorded stays as before' => sub {
    {
        local $API = Local::FakeApi->new;
        my ($rc, $out, $err) = run_cmd('OCP::Cmd::Version', project('v-absent'));
        is $rc, 0, 'absent: exit 0';
        like $out, qr/^Run 'ocp apply' once to create it\.$/m, 'absent: one apply creates it';
        unlike $out, qr/Deployed OCP Version|Update available|newer than/, 'absent: no release, no relation';
        is $API->{gets}, 1, 'absent: one read';
    }
    {
        local $API = Local::FakeApi->new(object => object());
        my ($rc, $out, $err) = run_cmd('OCP::Cmd::Version', project('v-unstamped'));
        is $rc, 0, 'unstamped: exit 0';
        like $out, qr/records no OCP release yet/, 'unstamped: said so';
        unlike $out, qr/Deployed OCP Version|Update available|newer than/, 'unstamped: no release, no relation';
    }
    {
        local $API = Local::FakeApi->new(fail => "Kubernetes API error (get OCPCluster): 403 Forbidden\n");
        my ($rc, $out, $err, $died) = run_cmd('OCP::Cmd::Version', project('v-forbidden'));
        like $died, qr{\ACannot read the OCP release this cluster runs: could not read OCPCluster ocp-system/cluster: .*403}s,
            'read failure: dies with its cause, as before';
    }
};

done_testing;
