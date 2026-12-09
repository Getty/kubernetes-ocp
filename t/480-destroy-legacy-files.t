#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Path::Tiny qw(path);

use OCP;
use OCP::Config;
use OCP::ClusterObject ();
use OCP::Cmd::Destroy;

#
# k480 step 5d: `ocp apply` keeps what a cluster became in its cluster object
# and writes neither .ocp/status.yaml nor .ocp/deployed.yaml any more. A
# checkout from before the object may still hold them; apply keeps status.yaml
# while it names a machine no OCPNode carries. For this one release destroy:
#
#   * reads the nodes: list of such a leftover status.yaml itself, at the path
#     OCP::ClusterObject->legacy_files names -- not through OCP::Config, whose
#     nodes_status/status_file/deployed_file go away (step 5e) -- so a machine
#     only that file records is still found and deleted;
#   * removes both leftovers on a clean run, each said on STDOUT;
#   * keeps them under --keep_status, and says on STDERR that the option goes
#     away in the next release.
#

sub capture (&) {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die "capture stdout: $!";
    open my $efh, '>', \$err or die "capture stderr: $!";
    local *STDOUT = $ofh;
    local *STDERR = $efh;
    my @ret = eval { $code->() };
    my $ex  = $@;
    close $ofh;
    close $efh;
    return { out => $out, err => $err, ex => $ex, ret => $ret[0] };
}

{
    package FakeOcp;
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

# The label search finds nothing: the leftover status.yaml is the only record.
{
    package FakeHetzner;
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub list_servers_by_cluster { [] }
    sub delete_server { push @{ $_[0]{deleted} }, $_[1]; 1 }
}

sub legacy_file {
    my ($config, $which) = @_;
    my %f = OCP::ClusterObject->legacy_files($config);
    return "$f{$which}";
}

sub project {
    my ($status) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8("name: prod\n");
    $dir->child('.ocp', 'status.yaml')->spew_utf8($status);
    $dir->child('.ocp', 'deployed.yaml')->spew_utf8("registry: deadbeef\n");
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

my $STATUS = <<'YAML';
ocpVersion: '0.001'
nodes:
  - name: police1
    provider: hetzner
    providerId: "4711"
    public_ip: 1.2.3.4
YAML

my $NOTE = "[WARN] --keep_status goes away in the next release. This run still keeps a\n"
         . "       leftover .ocp/status.yaml and .ocp/deployed.yaml; ocp apply writes\n"
         . "       neither any more: the cluster's state is in its cluster object\n"
         . "       (OCPCluster ocp-system/cluster), which goes with the cluster.\n";

sub run_destroy {
    my ($config, %opt) = @_;
    my $fake = FakeHetzner->new(deleted => []);
    my $cmd  = OCP::Cmd::Destroy->new(
        command_chain => [ FakeOcp->new(config => $config->file) ],
        force         => 1,
        ($opt{keep_status} ? (keep_status => 1) : ()),
    );
    my $r = capture {
        no warnings 'redefine';
        local *OCP::Secrets::hetzner_token = sub { 'tok' };
        local *OCP::Provider::for_spec     = sub { $fake };
        # Step 5e deletes these from OCP::Config: destroy must not need them.
        local *OCP::Config::nodes_status  = sub { die "destroy asked OCP::Config for nodes_status\n" };
        local *OCP::Config::status_file   = sub { die "destroy asked OCP::Config for status_file\n" };
        local *OCP::Config::deployed_file = sub { die "destroy asked OCP::Config for deployed_file\n" };
        $cmd->execute([], []);
    };
    $r->{deleted} = $fake->{deleted};
    return $r;
}

subtest 'a machine only a leftover status.yaml records is found and deleted' => sub {
    my $config = project($STATUS);
    my $r = run_destroy($config);

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is_deeply $r->{deleted}, ['4711'], 'the server the leftover file names is deleted';
    like $r->{out}, qr/^  - police1 \(hetzner, 1\.2\.3\.4\)$/m, 'listed under Nodes to destroy';
    is $r->{ret}, 0, 'exit 0';
    like $r->{out}, qr/\nCluster destroyed\.\n\z/, 'Cluster destroyed.';
    unlike $r->{err}, qr/keep_status/, 'no --keep_status note unasked';
};

subtest 'without --keep_status the leftovers go, said on STDOUT' => sub {
    my $config = project($STATUS);
    my $r = run_destroy($config);

    ok !-e legacy_file($config, 'status'),   'status.yaml removed';
    ok !-e legacy_file($config, 'deployed'), 'deployed.yaml removed';
    like $r->{out}, qr/^Removed status\.yaml\.\nRemoved deployed\.yaml\.\n/m, 'each said on STDOUT';
};

subtest '--keep_status keeps the leftovers this release and says it goes away' => sub {
    my $config = project($STATUS);
    my $r = run_destroy($config, keep_status => 1);

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is_deeply $r->{deleted}, ['4711'], 'the teardown itself is unchanged';
    ok -f legacy_file($config, 'status'),   'status.yaml kept';
    ok -f legacy_file($config, 'deployed'), 'deployed.yaml kept';
    unlike $r->{out}, qr/Removed /, 'no removal announced';
    is $r->{err}, $NOTE, 'on STDERR exactly the note, once';
    unlike $r->{out}, qr/keep_status/, 'and nothing of it on STDOUT';
    is $r->{ret}, 0, 'exit 0: the option changes what is removed, not the exit code';
};

subtest 'a leftover with no nodes: list, or entries that are no mapping' => sub {
    for my $case ([ "ocpVersion: '0.001'\n", 'no nodes: key' ],
                  [ "nodes: police1\n",       'nodes: no list' ],
                  [ "nodes:\n  - police1\n  - [ 1.2.3.4 ]\n", 'entries no mapping' ],
                  [ "--- just a string\n",    'no mapping at all' ]) {
        my ($yaml, $what) = @$case;
        my $config = project($yaml);
        my $r = run_destroy($config);
        is $r->{ex}, '', "$what: ran without dying" or diag $r->{ex};
        is_deeply $r->{deleted}, [], "$what: nothing deleted";
        like $r->{out}, qr/^No nodes to destroy\.$/m, "$what: no nodes";
        ok !-e legacy_file($config, 'status'), "$what: the leftover still goes";
    }
};

done_testing;
