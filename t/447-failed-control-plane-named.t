#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;

use lib 'lib';

use OCP::Cmd::Apply::CR;
use OCP::Config;

#
# k447: on the reconcile path check_worker_phases covers workers only and
# warn_unlisted_failed_ocpnodes skips every other role, so a control plane
# whose join was refused (police2, for Cilium leftovers, k445) stayed Failed
# and every later `ocp apply` said nothing about it. check_control_plane_phases
# names each Failed control-plane OCPNode on STDERR with its message and the
# way back -- ocp node rm NAME --keep_machine, then ocp node add NAME --role
# control-plane -- and counts it the way a Failed worker is counted: in
# {_failed_components}, so the run ends incomplete and non-zero.
# The wiring into reconcile_components is held by t/445 (section 3).
#
# k486: since ocp node rebuild exists, the way back is `ocp node rebuild NAME`
# where rebuild takes the node. The rm + add way stays where it is the only
# one: an observational OCPNode (rebuild refuses it) and a join refused for
# Cilium leftovers, whose message names --clean_cilium_residue (rebuild has no
# such switch). Until k486 every Failed control plane got rm + add; police3
# below claimed that, and now claims rebuild. The first control plane claimed
# rm + add too, and now gets no way back at all: rebuild refuses it (k511),
# ocp node add would join it through itself, and ocp apply on a cluster that
# exists builds no control plane.
#

package FakeList { sub new { bless { items => $_[1] }, $_[0] } sub items { $_[0]{items} } }
package FakeK8s  { sub new { bless {}, shift } sub object_to_struct { $_[1] } }
package FakeApi  {
    sub new  { my ($c, @n) = @_; bless { nodes => \@n }, $c }
    sub k8s  { FakeK8s->new }
    sub list { die $_[0]{die} if $_[0]{die}; FakeList->new($_[0]{nodes}) }
}
package main;

sub capture_both {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $o, '>', \$out or die;
    open my $e, '>', \$err or die;
    {
        local *STDOUT = $o;
        local *STDERR = $e;
        $code->();
    }
    return ($out, $err);
}

sub ocpnode {
    my ($name, $role, $phase, %more) = @_;
    return { metadata => { name => $name },
             spec     => { role => $role, providerRef => $more{provider} // 'ssh-default',
                           ($more{host} ? (host => $more{host}) : ()) },
             status   => { phase => $phase, (defined $more{message} ? (message => $more{message}) : ()) } };
}

# The Cilium-leftover refusal as the Rexfile words it for a joining node
# (_cilium_residue_switch_text): the library's words, then OCP's switch.
my $MSG = 'Rex task failed: Cilium state from an earlier cluster is on this machine. '
        . 'In OCP that clearing is --clean_cilium_residue, and running the install again '
        . 'takes a new OCPNode, as this one stays Failed';

# ocp.yaml's first control plane is police1, the join target.
my $CONFIG = OCP::Config->new(file => '/nonexistent/ocp.yaml', spec => {
    name => 'demo', control_planes => [ { provider => 'hetzner' } ] });

subtest 'a Failed control plane: named on STDERR with its message and the way back, counted' => sub {
    my $api = FakeApi->new(
        ocpnode('10-230-30-51', 'control-plane', 'Ready'),
        ocpnode('police2', 'control-plane', 'Failed', message => $MSG),
        ocpnode('police3', 'control-plane', 'Failed', provider => 'hetzner-default'),
        ocpnode('police4', 'control-plane', 'Installing'),
        ocpnode('w-1', 'worker', 'Failed', message => 'a worker'),
    );
    my $apply = bless {}, 'OCP::Cmd::Apply';
    my @named;
    my ($out, $err) = capture_both(sub {
        @named = OCP::Cmd::Apply::CR::check_control_plane_phases($apply, $api, $CONFIG);
    });
    is_deeply \@named, [ 'police2', 'police3' ], 'the Failed control planes, and only those';
    like $err, qr/^  \[!!\] control plane police2 is Failed: \Q$MSG\E$/m, 'police2 with its message';
    like $err, qr/^  \[!!\] control plane police3 is Failed$/m, 'police3, which has none';
    like $err, qr/^\s+the way back: ocp node rm police2 --keep_machine, then ocp node add police2 --role control-plane --provider ssh-default$/m,
        'police2, refused for Cilium leftovers: rm keeping the machine, then add -- rebuild has no --clean_cilium_residue';
    unlike $err, qr/ocp node rebuild police2/, 'police2: no rebuild';
    like $err, qr/^\s+the way back: ocp node rebuild police3$/m,
        'police3, Failed for another reason: ocp node rebuild (k486)';
    unlike $err, qr/ocp node (?:rm|add) police3/, 'police3: no rm + add';
    unlike $err, qr/w-1|police4|10-230-30-51/, 'a worker, a control plane on its way, a Ready one: not here';
    is $out, '', 'nothing on STDOUT';
    is_deeply $apply->{_failed_components}, [ 'control plane police2', 'control plane police3' ],
        'counted like a Failed worker: the run does not complete';
};

subtest 'the first control plane: no way back; an observational one: rm + add' => sub {
    my $observed = ocpnode('seen', 'control-plane', 'Failed', provider => 'legacy');
    $observed->{metadata}{annotations} = { 'ocp.internal/synthetic' => 'true' };
    my $api = FakeApi->new(
        ocpnode('police1', 'control-plane', 'Failed', provider => 'hetzner-default', message => 'boom'),
        $observed,
    );
    my $apply = bless {}, 'OCP::Cmd::Apply';
    my (undef, $err) = capture_both(sub { OCP::Cmd::Apply::CR::check_control_plane_phases($apply, $api, $CONFIG) });
    like $err, qr/^  \[!!\] control plane police1 is Failed: boom\n\s+ocp cannot build the first control plane again yet$/m,
        'the first control plane, every node\'s join target: named, and no way back offered';
    unlike $err, qr/ocp node (?:rm|add) police1/, 'police1: no rm + add (node add would join it through itself)';
    like $err, qr/^\s+the way back: ocp node rm seen --keep_machine, then ocp node add seen --role control-plane --provider legacy$/m,
        'an observational control plane: rm + add (rebuild refuses it)';
    unlike $err, qr/rebuild/, 'no rebuild named for either';
};

subtest 'the first control plane is ocp.yaml\'s: an ssh host names it' => sub {
    my $ssh = OCP::Config->new(file => '/nonexistent/ocp.yaml', spec => {
        name => 'demo', control_planes => [ { provider => 'ssh', host => 'cp1.lab.example' } ] });
    my $api = FakeApi->new(
        ocpnode('cp1',     'control-plane', 'Failed', host => 'cp1.lab.example'),
        ocpnode('police1', 'control-plane', 'Failed', provider => 'hetzner-default'),
    );
    my $apply = bless {}, 'OCP::Cmd::Apply';
    my (undef, $err) = capture_both(sub { OCP::Cmd::Apply::CR::check_control_plane_phases($apply, $api, $ssh) });
    like $err, qr/^\s+ocp cannot build the first control plane again yet$/m, 'cp1, the first: no way back';
    unlike $err, qr/ocp node (?:rm|add|rebuild) cp1/, 'cp1: neither rm + add nor rebuild';
    like $err, qr/^\s+the way back: ocp node rebuild police1$/m, 'police1 is no join target here: rebuild';
};

subtest 'an ssh control plane: the add names its host too' => sub {
    my $api = FakeApi->new(ocpnode('police5', 'control-plane', 'Failed', host => '10.0.0.5', message => $MSG));
    my $apply = bless {}, 'OCP::Cmd::Apply';
    my (undef, $err) = capture_both(sub { OCP::Cmd::Apply::CR::check_control_plane_phases($apply, $api, $CONFIG) });
    like $err, qr/then ocp node add police5 --role control-plane --provider ssh-default --host 10\.0\.0\.5$/m,
        '--host from its spec';
};

subtest 'no Failed control plane: nothing said, nothing counted' => sub {
    my $api = FakeApi->new(ocpnode('police1', 'control-plane', 'Ready'), ocpnode('w-1', 'worker', 'Failed'));
    my $apply = bless {}, 'OCP::Cmd::Apply';
    my ($out, $err) = capture_both(sub { OCP::Cmd::Apply::CR::check_control_plane_phases($apply, $api, $CONFIG) });
    is $out . $err, '', 'silent';
    ok !$apply->{_failed_components}, 'nothing counted';
};

subtest 'a list that fails dies, for the caller to report' => sub {
    my $api = FakeApi->new;
    $api->{die} = "connection refused\n";
    my $apply = bless {}, 'OCP::Cmd::Apply';
    eval { OCP::Cmd::Apply::CR::check_control_plane_phases($apply, $api, $CONFIG) };
    is $@, "connection refused\n", 'dies with the cause';
};

done_testing;
