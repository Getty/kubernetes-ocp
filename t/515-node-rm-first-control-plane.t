#!/usr/bin/env perl
# karr k515 -- ocp node rm refuses the first control plane (maintainer
# decision 2026-12-15): every node joins the cluster through it, ocp reaches
# the cluster API at its address, and no ocp command can build it again yet.
#
# The claims:
#
#   1. the control-plane OCPNode named as OCP::Config's
#      control_plane_node_name(0) names the first one -- police1 on hetzner
#      (RKE2 and K3s) and local, an ssh host's node name for an ssh first
#      control plane (its first label for a FQDN, the dashed address for an
#      IP) -- is refused with the three reasons, naming no card, and nothing
#      is done after the OCPNode read: no lock, no release read, no provider
#      (key, PIN2), no teardown, no write; --keep-machine too, which says it
#      changes nothing
#   2. every other node goes on as before: a further control plane
#      (police2), a control-plane OCPNode called police1 in a cluster whose
#      first control plane is an ssh host, a worker that carries the first
#      control plane's name; --keep-machine on police2 as well
#   3. as bin/ocp runs it: exit 1, the refusal on STDERR, STDOUT empty, the
#      OCPNode read the only call
#
# Network-free: a fake api; the provider and OCP::Node's teardown are stubs
# that record themselves.

use strict;
use warnings;
use Test::More;

use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use YAML::XS ();

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::Cmd::Node::Rm;
use OCP::Config;
use OCP::ErrorLine;
use OCP::Node;
use OCPTest::Cli qw( run_ocp );
use OCPTest::FakeClusterLock;

OCP::ErrorLine::set_cluster_endpoint(undef);

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{KUBECONFIG};
delete local $ENV{HETZNER_API_TOKEN};

#### fakes

# The OCPNodes in {nodes}, name => CR; no OCPCluster (a 404: the release
# check goes on). Every call is recorded, in a file too when log => is given
# (a run in a child); every write is refused.
package FakeApi {
    sub new { my ($c, %a) = @_; bless { calls => [], nodes => {}, %a }, $c }
    sub k8s { bless {}, 'FakeApi::IO' }
    sub note {
        my ($s, @w) = @_;
        push @{ $s->{calls} }, join ' ', @w;
        Path::Tiny::path($s->{log})->append(join(' ', @w)."\n") if $s->{log};
    }
    sub get {
        my ($s, $kind, @r) = @_;
        my %a = @r % 2 ? (name => @r) : @r;
        $s->note('get', $kind, $a{name} // '');
        return $s->{nodes}{ $a{name} } if $kind eq 'OCPNode' && $s->{nodes}{ $a{name} };
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub list { $_[0]->note('list', $_[1]); die "FakeApi: unexpected list\n" }
    for my $m (qw( ensure create update patch patch_status delete _request )) {
        no strict 'refs';
        *{$m} = sub { $_[0]->note("write $m"); die "FakeApi: unexpected $m\n" };
    }
}
package FakeApi::IO { sub object_to_struct { $_[1] } }

package main;

sub ocpnode {
    my ($name, $role) = @_;
    return { apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
             metadata   => { name => $name, namespace => 'ocp-system' },
             spec       => { role => $role, providerRef => 'hetzner-default' },
             status     => { phase => 'Ready' } };
}

sub project {
    my ($spec) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew_utf8(YAML::XS::Dump({ name => 'k515', %$spec }));
    return $dir;
}

sub config_of { OCP::Config->new(file => $_[0]->child('ocp.yaml')->stringify) }

sub events { [ map { join ' ', @$_ } @OCPTest::FakeClusterLock::EVENTS ] }

# `ocp node rm NAME [--keep-machine]` on $api with $config: the provider and
# the teardown are stubs that put themselves into the events.
sub node_rm {
    my ($api, $config, $name, %o) = @_;
    my $rm = OCP::Cmd::Node::Rm->new(k8s => $api, _config => $config,
        ($o{keep_machine} ? (keep_machine => 1) : ()));
    no warnings 'redefine';
    local *OCP::Cmd::Node::Rm::_provider = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ 'provider' ];
        return;
    };
    local *OCP::Cmd::Node::Rm::_machine_left = sub { "nothing\n" };
    local *OCP::Node::teardown = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ 'teardown' ];
        return 1;
    };
    my ($out, $err) = ('', '');
    my ($rv, $died);
    {
        local *STDOUT;
        local *STDERR;
        open STDOUT, '>', \$out or die $!;
        open STDERR, '>', \$err or die $!;
        $rv = eval { $rm->execute([ $name ], []) };
        $died = $@;
    }
    return { rv => $rv, died => $died, out => $out, err => $err };
}

# The refusal, written out here rather than asked of the code.
sub refusal {
    my ($name, $keep) = @_;
    return "Node $name is the first control plane; ocp node rm does not remove it:\n"
         . "  - every node joins the cluster through it, control planes included;\n"
         . "  - ocp reaches the cluster API at its address;\n"
         . "  - no ocp command can build it again yet.\n"
         . ($keep ? "--keep-machine does not change that: its Kubernetes Node would go all the same.\n" : '')
         . "Nothing was changed.\n";
}

# [ what, ocp.yaml beyond name:, the first control plane's node name ].
my @FIRST = (
    [ 'RKE2 on hetzner, three control planes',
      { control_planes => { provider => 'hetzner', nodes => 3 } },                    'police1' ],
    [ 'K3s on hetzner',
      { kubernetes => { dist => 'k3s' }, control_planes => { provider => 'hetzner' } }, 'police1' ],
    [ 'a local first control plane',
      { control_planes => { provider => 'local' } },                                  'police1' ],
    [ 'an ssh first control plane on a FQDN',
      { control_planes => { provider => 'ssh', host => 'cp1.k515.test' } },           'cp1' ],
    [ 'an ssh first control plane on an IP, K3s',
      { kubernetes => { dist => 'k3s' },
        control_planes => { provider => 'ssh', host => '10.0.0.5' } },                '10-0-0-5' ],
);

#### 1. refused

for my $case (@FIRST) {
    my ($what, $spec, $name) = @$case;
    my $config = config_of(project($spec));
    is $config->control_plane_node_name(0), $name, "$what: the first control plane is $name";
    for my $keep (0, 1) {
        my $how = $keep ? ', --keep-machine' : '';
        subtest "$what: ocp node rm $name$how is refused, nothing done" => sub {
            local @OCPTest::FakeClusterLock::EVENTS;
            my $api = FakeApi->new(nodes => { $name => ocpnode($name, 'control-plane') });
            my $r = node_rm($api, $config, $name, keep_machine => $keep);
            is $r->{died}, refusal($name, $keep), 'the refusal, with its three reasons'
                or diag $r->{died};
            unlike $r->{died}, qr/\bk\d+\b|#\d+/, 'naming no card';
            is_deeply $api->{calls}, [ "get OCPNode $name" ],
                'the OCPNode read and nothing after it: no release read, no write'
                or diag explain $api->{calls};
            is_deeply events(), [], 'no lock, no provider (key, PIN2), no teardown'
                or diag explain events();
            is $r->{out}, '', 'nothing on STDOUT';
            is $r->{err}, '', 'nothing printed beside the refusal';
        };
    }
}

#### 2. goes on

my $THREE = config_of(project({ control_planes => { provider => 'hetzner', nodes => 3 } }));
my $SSH   = config_of(project({ control_planes => { provider => 'ssh', host => 'cp1.k515.test' } }));

for my $case (
    [ 'a further control plane, police2',                     $THREE, 'police2', 'control-plane' ],
    [ 'a control plane called police1 beside an ssh first one', $SSH,  'police1', 'control-plane' ],
    [ 'a worker that carries the first control plane\'s name',  $THREE, 'police1', 'worker' ],
) {
    my ($what, $config, $name, $role) = @$case;
    subtest "$what: torn down, as before" => sub {
        local @OCPTest::FakeClusterLock::EVENTS;
        my $api = FakeApi->new(nodes => { $name => ocpnode($name, $role) });
        my $r = node_rm($api, $config, $name);
        is $r->{died}, '', 'ran' or diag $r->{died};
        is $r->{rv}, 0, 'exit 0';
        is_deeply events(), [ 'acquire node rm', 'provider', 'teardown', 'release node rm' ],
            'lock, provider, teardown' or diag explain events();
        is $r->{out}, "Node '$name' removed.\n", 'the line it always said';
    };
}

subtest 'a further control plane, police2, --keep-machine: removed as before' => sub {
    local @OCPTest::FakeClusterLock::EVENTS;
    my $api = FakeApi->new(nodes => { police2 => ocpnode('police2', 'control-plane') });
    my $r = node_rm($api, $THREE, 'police2', keep_machine => 1);
    is $r->{rv}, 0, 'exit 0' or diag $r->{died};
    is_deeply events(), [ 'acquire node rm', 'teardown', 'release node rm' ], 'teardown, no provider'
        or diag explain events();
    like $r->{out}, qr/\ANode 'police2' removed\. Its machine was not touched:\n/, 'what it always said';
};

#### 3. as bin/ocp runs it

sub calls { my ($log) = @_; return -e $log ? [ path($log)->lines_utf8({ chomp => 1 }) ] : [] }

for my $keep (0, 1) {
    my @flag = $keep ? ('--keep-machine') : ();
    subtest "ocp node rm police1 @flag: exit 1, the refusal on STDERR, STDOUT empty" => sub {
        my $dir = project({ control_planes => { provider => 'hetzner' } });
        my $log = $dir->child('calls')->stringify;
        my $r = run_ocp($dir, sub {
            no warnings 'redefine';
            my $api = FakeApi->new(log => $log, nodes => { police1 => ocpnode('police1', 'control-plane') });
            *OCP::Cmd::Node::Rm::_k8s      = sub { $api };
            *OCP::Cmd::Node::Rm::_provider = sub { $api->note('provider'); return };
            *OCP::Node::teardown           = sub { $api->note('teardown'); 1 };
        }, 'node', 'rm', 'police1', @flag);
        is $r->{signal}, 0, 'no signal';
        is $r->{exit}, 1, 'exit 1';
        is $r->{err}, 'Error: '.refusal('police1', $keep), 'STDERR: the refusal' or diag $r->{err};
        is $r->{out}, '', 'STDOUT empty';
        is_deeply calls($log), [ 'get OCPNode police1' ], 'the OCPNode read only: no lock, no provider, no teardown'
            or diag explain calls($log);
    };
}

done_testing;
