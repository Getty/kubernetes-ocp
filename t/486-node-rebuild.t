#!/usr/bin/env perl
# karr k486 -- ocp node rebuild NAME, and the OCP::Node transition under it.
#
# The claims:
#
#   1. OCP::Node->rebuild puts a Ready or a Failed node back to Pending under
#      the node lease: the Kubernetes Node object (status.kubernetesNodeName,
#      else the OCPNode's name) is deleted, the old machine's status fields
#      are cleared -- providerId publicIP address privateIP nodeIP
#      kubernetesNodeName hostKeys conditions joinedAt, and no other -- and
#      the message says what it was; the spec stays; the lease is released.
#   2. every other phase, and an observational (synthetic) OCPNode, is refused
#      with nothing written; so is a node whose phase changed under the lease
#      (the lease is given back); a lease another holds refuses before any
#      write. A Node delete that fails (not a 404) stops it with the status
#      as it was; a 404 is fine. delete_server => ID deletes that server first,
#      before the Node object; a failed server delete changes nothing else.
#   3. ocp node rebuild: refuses before the cluster lock what OCP::Node
#      refuses, an unknown name (with the names there are), the first control
#      plane, and a control plane while no other control-plane Node is
#      Ready=True; takes the lock as 'node rebuild', refuses a cluster of
#      another release under it, and holds it while the node is built.
#   4. who builds it, by robocop mode: robocop in the cluster (a Ready
#      replica) and run: external with a fresh liveness Lease -> the command
#      waits for robocop; robocop off and a stale Lease -> the command builds
#      it itself (DriveNode::_cli_build, from the Pending OCPNode).
#   5. a Hetzner server that still stands is deleted only after a yes:
#      --yes, or y on a terminal; n on a terminal, or no terminal and no
#      --yes, ends with exit 1 and nothing changed, STDIN unread without a
#      terminal. A server that is gone asks nothing. A lookup that fails
#      changes nothing. ssh nodes build no provider here.
#   6. a rebuilt control plane goes into the cluster object's record.
#
# Network-free and cluster-free: a fake API holding OCPNodes, Nodes and the
# robocop objects; OCPTest::FakeClusterLock for the lock.

use strict;
use warnings;
use Test::More;

use Path::Tiny ();
use POSIX qw( strftime );
use Storable ();

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::Cmd::Node::Rebuild;
use OCP::ErrorLine;
use OCP::Node;
use OCP::Provider;
use OCPTest::FakeClusterLock;

OCP::ErrorLine::set_cluster_endpoint(undef);

#### fakes

# The cluster: OCPNodes (stored as structs, handed out as copies, as an API
# does), Nodes for the control-plane list, OCPNodeProviders and the robocop
# objects by "Kind/name". Every call is recorded in {calls}.
package FakeApi {
    sub new {
        my ($c, %a) = @_;
        bless { crs => {}, nodes => [], objects => {}, calls => [], rv => 1, %a }, $c;
    }
    sub k8s              { $_[0] }
    sub object_to_struct { Storable::dclone($_[1]) }
    sub struct_to_object { $_[2] }
    sub expand_class     { "IO::K8s::$_[1]" }
    sub call             { my ($s, $c) = @_; push @{ $s->{calls} }, $c; return }
    sub writes           { [ grep { !/^(?:get|list|server_exists) / } @{ $_[0]{calls} } ] }

    sub get {
        my ($s, $kind, @r) = @_;
        my %a = @r % 2 ? (name => @r) : @r;
        $s->call("get $kind/$a{name}");
        if ($kind eq 'OCPNode') {
            my $cr = $s->{crs}{ $a{name} };
            return Storable::dclone($cr) if $cr;
        }
        return Storable::dclone($s->{objects}{"$kind/$a{name}"})
            if $s->{objects}{"$kind/$a{name}"};
        die "Kubernetes API error (get $kind): 404 NotFound\n";
    }
    sub list {
        my ($s, $kind, %a) = @_;
        $s->call("list $kind" . ($a{labelSelector} ? " $a{labelSelector}" : ''));
        die $s->{list_fail}{$kind} if $s->{list_fail}{$kind};
        return FakeApi::List->new([
            $kind eq 'OCPNode' ? (map { Storable::dclone($_) } values %{ $s->{crs} })
          : $kind eq 'Node'    ? (map { Storable::dclone($_) } @{ $s->{nodes} })
          : () ]);
    }
    sub update {
        my ($s, $obj) = @_;
        my $name = $obj->{metadata}{name};
        $s->call("update OCPNode/$name");
        $obj = Storable::dclone($obj);
        $obj->{metadata}{resourceVersion} = ++$s->{rv};
        $s->{crs}{$name} = $obj;
        return Storable::dclone($obj);
    }
    sub delete {
        my ($s, $kind, $name) = @_;
        $s->call("delete $kind/$name");
        die $s->{delete_fail}{$kind} if $s->{delete_fail}{$kind};
        return 1;
    }
    sub patch_status {
        my ($s, $kind, %a) = @_;
        $s->call("patch_status $kind/$a{name}");
        my $status = $s->{crs}{ $a{name} }{status} //= {};
        while (my ($k, $v) = each %{ $a{patch}{status} }) {
            if (defined $v) { $status->{$k} = $v } else { delete $status->{$k} }
        }
        return 1;
    }
}
package FakeApi::List { sub new { bless { items => $_[1] }, $_[0] } sub items { $_[0]{items} } }

# A Hetzner adapter: server_exists answers $server (or dies with $fail),
# delete_server is recorded on the api's call list, where its place against
# the Node delete shows.
package FakeHetzner {
    sub new { my ($c, %a) = @_; bless { %a }, $c }
    sub server_exists {
        my ($s, $name) = @_;
        $s->{api}->call("server_exists $name");
        die $s->{fail} if $s->{fail};
        return $s->{server};
    }
    sub delete_server {
        my ($s, $id, %o) = @_;
        $s->{api}->call("delete_server $id name=$o{name} host=" . ($o{host} // ''));
        die $s->{delete_fail} if $s->{delete_fail};
        return;
    }
}
package FakeServer { sub new { bless { id => $_[1] }, $_[0] } sub id { $_[0]{id} } }

package FakeConfig {
    sub new                     { my ($c, %a) = @_; bless { robocop => 0, %a }, $c }
    sub control_plane_node_name { $_[1] ? 'police' . ($_[1] + 1) : 'police1' }
    sub robocop_in_cluster      { ($_[0]{robocop} // '') eq 'cluster' ? 1 : 0 }
    sub robocop_external        { ($_[0]{robocop} // '') eq 'external' ? 1 : 0 }
    sub spec                    { { robocop => $_[0]{robocop} } }
    sub project_dir             { Path::Tiny->tempdir }
}

package FakeRelease {
    sub new { bless { version => $_[1] }, $_[0] }
    sub recorded_release {
        my ($s) = @_;
        return defined $s->{version}
            ? { state => 'recorded', version => $s->{version} }
            : { state => 'absent', version => undef };
    }
}

package main;

sub iso { strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($_[0])) }

# An OCPNode that was built: every status field a built node carries.
sub ocpnode {
    my ($name, %o) = @_;
    return {
        apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
        metadata   => {
            name => $name, namespace => 'ocp-system', resourceVersion => '1',
            ($o{finalizer} ? (finalizers => [ OCP::Node::TEARDOWN_FINALIZER ]) : ()),
            annotations => {
                ($o{synthetic} ? ('ocp.internal/synthetic' => 'true') : ()),
                ($o{lease} ? ('ocp.internal/reconciler-lease' => $o{lease}) : ()),
            },
        },
        spec   => { role => $o{role} // 'worker', providerRef => $o{provider} // 'ssh-default',
                    host => '10.0.0.9', nodeIP => '10.0.0.9' },
        status => {
            phase              => $o{phase} // 'Ready',
            message            => 'whatever it said last',
            providerId         => $o{provider_id} // '4711',
            publicIP           => '10.0.0.9',
            address            => '10.0.0.9',
            privateIP          => '10.1.0.9',
            nodeIP             => '10.0.0.9',
            kubernetesNodeName => $o{k8s_name} // "$name-k8s",
            hostKeys           => [ { type => 'ssh-ed25519', fingerprint => 'SHA256:old', key => 'AAAA' } ],
            conditions         => [ { type => 'Ready', status => 'True' } ],
            createdAt          => '2026-12-01T00:00:00Z',
            joinedAt           => '2026-12-01T00:10:00Z',
            lastReconcileTime  => '2026-12-14T00:00:00Z',
            reconciler         => 'robocop@pod-1',
        },
    };
}

sub k8s_node {
    my ($name, $ready, %labels) = @_;
    return { metadata => { name => $name, labels => { 'node-role.kubernetes.io/control-plane' => 'true', %labels } },
             status   => { conditions => [ { type => 'Ready', status => $ready ? 'True' : 'False' } ] } };
}

sub provider_cr {
    my ($name, $type) = @_;
    return { apiVersion => 'ocp.internal/v1', kind => 'OCPNodeProvider',
             metadata => { name => $name, namespace => 'ocp-system' }, spec => { type => $type } };
}

my %PROVIDERS = (
    'OCPNodeProvider/ssh-default'  => provider_cr('ssh-default', 'ssh'),
    'OCPNodeProvider/hetzner-fsn1' => provider_cr('hetzner-fsn1', 'hetzner'),
);

sub quietly {
    my ($code, $stdin) = @_;
    my ($out, $err) = ('', '');
    local *STDOUT;
    local *STDERR;
    local *STDIN;
    open STDOUT, '>', \$out or die $!;
    open STDERR, '>', \$err or die $!;
    open STDIN, '<', \($stdin // '') or die $!;
    my $rv = eval { $code->() };
    my $died = $@;
    my $rest = do { local $/; <STDIN> };
    return { rv => $rv, died => $died, out => $out, err => $err, stdin_left => $rest // '' };
}

sub events { [ map { join ' ', @$_ } @OCPTest::FakeClusterLock::EVENTS ] }

# The status keys a rebuild leaves, of a node built as ocpnode() builds it.
my @KEPT = qw( createdAt lastReconcileTime message phase reconciler );

#### 1-2. OCP::Node->rebuild

sub node_of {
    my ($api, $name, %deps) = @_;
    return OCP::Node->from_cr(Storable::dclone($api->{crs}{$name}), k8s => $api, %deps);
}

subtest 'rebuild_refusal: Ready and Failed pass, every other phase and a synthetic node do not' => sub {
    for my $phase (qw( Ready Failed )) {
        is(OCP::Node->rebuild_refusal(ocpnode('w1', phase => $phase)), undef, "$phase: rebuilt");
    }
    for my $phase (qw( Pending Provisioning Installing Joining Terminating )) {
        like(OCP::Node->rebuild_refusal(ocpnode('w1', phase => $phase)),
            qr/\ANode w1 is $phase: only a Ready or a Failed node is rebuilt\..*Nothing was changed\.\n\z/,
            "$phase: refused, in one line");
    }
    my $none = ocpnode('w1');
    delete $none->{status}{phase};
    like(OCP::Node->rebuild_refusal($none), qr/is Pending: only/, 'no phase yet is Pending: refused');
    like(OCP::Node->rebuild_refusal(ocpnode('w1', synthetic => 1)),
        qr/\ANode w1 is observational: it joined the cluster outside OCP/, 'synthetic: refused');
    like(OCP::Node->rebuild_refusal(ocpnode('w1', synthetic => 1, phase => 'Failed')),
        qr/observational/, 'synthetic and Failed: still refused');
};

for my $phase (qw( Ready Failed )) {
    subtest "rebuild from $phase: back to Pending, the old machine's traces gone" => sub {
        my $api = FakeApi->new(crs => { w1 => ocpnode('w1', phase => $phase, finalizer => 1) });
        my $spec = Storable::dclone($api->{crs}{w1}{spec});
        is node_of($api, 'w1')->rebuild, 1, 'returns 1';

        my $cr = $api->{crs}{w1};
        is $cr->{status}{phase}, 'Pending', 'phase Pending';
        is $cr->{status}{message}, "Rebuild requested; it was $phase", 'the message says what it was';
        is_deeply [ sort keys %{ $cr->{status} } ], \@KEPT,
            'exactly the old machine\'s fields are cleared: hostKeys among them, createdAt kept';
        is $cr->{status}{reconciler}, 'cli', 'the reconciler is who rebuilt it';
        is_deeply $cr->{spec}, $spec, 'the spec is untouched';
        is_deeply $cr->{metadata}{finalizers}, [ OCP::Node::TEARDOWN_FINALIZER ], 'the finalizer stays';
        ok !exists $cr->{metadata}{annotations}{'ocp.internal/reconciler-lease'}, 'the lease is released';
        is_deeply $api->writes, [
            'update OCPNode/w1', 'delete Node/w1-k8s', 'patch_status OCPNode/w1', 'update OCPNode/w1',
        ], 'lease, the Node object by its Kubernetes name, the status, the lease back';
    };
}

subtest 'rebuild: the Node object by the OCPNode name when none is recorded' => sub {
    my $cr = ocpnode('w1', phase => 'Failed');
    delete $cr->{status}{kubernetesNodeName};
    my $api = FakeApi->new(crs => { w1 => $cr });
    node_of($api, 'w1')->rebuild;
    ok grep({ $_ eq 'delete Node/w1' } @{ $api->{calls} }), 'Node/w1 deleted';
};

subtest 'rebuild refuses every other phase and a synthetic node, writing nothing' => sub {
    for my $o ([ phase => 'Joining' ], [ phase => 'Installing' ], [ phase => 'Pending' ],
               [ phase => 'Terminating' ], [ synthetic => 1 ]) {
        my $api = FakeApi->new(crs => { w1 => ocpnode('w1', @$o) });
        my $before = Storable::dclone($api->{crs}{w1});
        eval { node_of($api, 'w1')->rebuild };
        like $@, qr/Nothing was changed/, "@$o: dies";
        is_deeply $api->writes, [], "@$o: nothing written";
        is_deeply $api->{crs}{w1}, $before, "@$o: the OCPNode as it was";
    }
};

subtest 'rebuild asks again under the lease: a node that moved on is left alone' => sub {
    my $api = FakeApi->new(crs => { w1 => ocpnode('w1', phase => 'Joining') });
    my $node = OCP::Node->from_cr(ocpnode('w1', phase => 'Ready'), k8s => $api);   # read before it moved
    eval { $node->rebuild };
    like $@, qr/\ANode w1 is Joining: only a Ready or a Failed node/, 'refused with the phase as stored';
    is_deeply $api->writes, [ 'update OCPNode/w1', 'update OCPNode/w1' ], 'the lease taken and given back, nothing else';
    is $api->{crs}{w1}{status}{phase}, 'Joining', 'phase as it was';
    ok !exists $api->{crs}{w1}{metadata}{annotations}{'ocp.internal/reconciler-lease'}, 'lease released';
};

subtest 'rebuild: a lease another holds refuses before any write' => sub {
    my $api = FakeApi->new(crs => { w1 => ocpnode('w1', lease => 'other-cli@' . iso(time) . '@300') });
    eval { node_of($api, 'w1')->rebuild };
    like $@, qr/\ARebuild of node w1 not started, nothing was changed: lease held by another reconciler/,
        'says who holds it';
    is_deeply $api->writes, [], 'nothing written';
};

subtest 'rebuild: a Node delete that fails stops it, a 404 does not' => sub {
    my $api = FakeApi->new(crs => { w1 => ocpnode('w1') },
        delete_fail => { Node => "Kubernetes API error (delete Node): 403 Forbidden\n" });
    my $before = Storable::dclone($api->{crs}{w1}{status});
    eval { node_of($api, 'w1')->rebuild };
    like $@, qr/\ARebuild of node w1 stopped, the node stays Ready: the Node object w1-k8s could not be deleted: .*403/,
        'dies naming the Node and the cause';
    is_deeply $api->{crs}{w1}{status}, $before, 'status as it was';
    ok !exists $api->{crs}{w1}{metadata}{annotations}{'ocp.internal/reconciler-lease'}, 'lease released';

    $api = FakeApi->new(crs => { w1 => ocpnode('w1') },
        delete_fail => { Node => "Kubernetes API error (delete Node): 404 NotFound\n" });
    is node_of($api, 'w1')->rebuild, 1, 'a Node already gone: rebuilt';
    is $api->{crs}{w1}{status}{phase}, 'Pending', 'Pending';
};

subtest 'rebuild delete_server: the server first, then the Node object' => sub {
    my $api  = FakeApi->new(crs => { w1 => ocpnode('w1', provider => 'hetzner-fsn1') });
    my $prov = FakeHetzner->new(api => $api);
    is node_of($api, 'w1', provider => $prov)->rebuild(delete_server => '4711'), 1, 'returns 1';
    is_deeply $api->writes, [
        'update OCPNode/w1', 'delete_server 4711 name=w1 host=10.0.0.9', 'delete Node/w1-k8s',
        'patch_status OCPNode/w1', 'update OCPNode/w1',
    ], 'under the lease: server, Node object, status';
    is $api->{crs}{w1}{status}{message}, 'Rebuild requested; it was Ready, and its server 4711 was deleted',
        'the message names the server';

    $api  = FakeApi->new(crs => { w1 => ocpnode('w1', provider => 'hetzner-fsn1') });
    $prov = FakeHetzner->new(api => $api, delete_fail => "Hetzner API error: 503\n");
    my $before = Storable::dclone($api->{crs}{w1}{status});
    eval { node_of($api, 'w1', provider => $prov)->rebuild(delete_server => '4711') };
    like $@, qr/\ARebuild of node w1 stopped, the node stays Ready: Hetzner API error: 503/, 'a failed delete dies';
    ok !grep({ /^delete Node/ } @{ $api->{calls} }), 'no Node delete after it';
    is_deeply $api->{crs}{w1}{status}, $before, 'status as it was';

    eval { node_of($api, 'w1')->rebuild(delete_server => '4711') };
    like $@, qr/delete_server needs the node's provider/, 'no provider: refused';
};

#### 3-6. ocp node rebuild

# ocp node rebuild NAME on $api. %o: robocop (off|cluster|external), yes,
# tty (and stdin), release (the recorded stamp), ok (what the build
# answers), server / lookup_fail (the Hetzner lookup).
sub rebuild_cmd {
    my ($api, $name, %o) = @_;
    @OCPTest::FakeClusterLock::EVENTS = ();
    local $OCPTest::FakeClusterLock::REFUSE = $o{refuse};
    $api->{objects}{$_} //= $PROVIDERS{$_} for keys %PROVIDERS;

    my $cmd = OCP::Cmd::Node::Rebuild->new(k8s => $api, name => $name,
        ($o{yes} ? (yes => 1) : ()), _interactive => $o{tty} ? 1 : 0);
    my $prov = FakeHetzner->new(api => $api, server => $o{server}, fail => $o{lookup_fail});
    my %built;

    no warnings 'redefine';
    local *OCP::Cmd::Node::Rebuild::_config         = sub { FakeConfig->new(robocop => $o{robocop} // 'off') };
    local *OCP::Cmd::Node::Rebuild::_cluster_object = sub { FakeRelease->new($o{release}) };
    local *OCP::Provider::from_cr = sub { $built{provider} = $_[1]{metadata}{name}; $prov };
    my $drive = sub {
        my ($kind) = @_;
        return sub {
            my ($self, @args) = @_;
            push @OCPTest::FakeClusterLock::EVENTS,
                [ $kind => ($self->{_cluster_lock} ? 'held' : 'free') ];
            $built{$kind} = \@args;
            return $o{ok} // 1;
        };
    };
    local *OCP::Cmd::Node::Rebuild::_cli_build         = $drive->('cli_build');
    local *OCP::Cmd::Node::Rebuild::_poll_until_ready  = $drive->('poll');
    local *OCP::Cmd::Node::Rebuild::_record_control_plane = sub {
        push @OCPTest::FakeClusterLock::EVENTS, [ 'record' ];
        return 1;
    };
    my $r = quietly(sub { $cmd->execute([], []) }, $o{stdin});
    $r->{built} = \%built;
    return $r;
}

subtest 'ocp node rebuild, robocop off: Pending, then the command builds it under the lock' => sub {
    for my $phase (qw( Ready Failed )) {
        my $api = FakeApi->new(crs => { w1 => ocpnode('w1', phase => $phase) });
        my $r = rebuild_cmd($api, 'w1');
        is $r->{died}, '', "$phase: no error" or diag $r->{died};
        is $r->{rv}, 0, "$phase: exit 0";
        is_deeply events(), [ 'acquire node rebuild', 'cli_build held', 'release node rebuild' ],
            "$phase: the lock taken as 'node rebuild', held while it builds, released";
        my ($cr, $api_arg, $config, $secrets, %opt) = @{ $r->{built}{cli_build} };
        is $cr->{status}{phase}, 'Pending', "$phase: built from the Pending OCPNode";
        ok !exists $cr->{status}{hostKeys}, "$phase: without the pinned host keys";
        is $opt{reason}, 'ocp node rebuild', "$phase: the key is asked for by ocp node rebuild";
        is $api->{crs}{w1}{status}{phase}, 'Pending', "$phase: stored Pending";
        ok !exists $api->{crs}{w1}{status}{hostKeys}, "$phase: stored without host keys";
        ok grep({ $_ eq 'delete Node/w1-k8s' } @{ $api->{calls} }), "$phase: the Node object deleted";
        ok !exists $r->{built}{provider}, "$phase: ssh: no provider built here";
        is $r->{out}, "Node 'w1' is Pending again.\nNode 'w1' is Ready.\n", "$phase: STDOUT";
        is $r->{err}, '', "$phase: nothing on STDERR";
    }
};

subtest 'ocp node rebuild: a build that does not reach Ready is exit 1' => sub {
    my $api = FakeApi->new(crs => { w1 => ocpnode('w1') });
    my $r = rebuild_cmd($api, 'w1', ok => 0);
    is $r->{rv}, 1, 'exit 1';
    is $r->{err}, "Node 'w1' did not reach Ready state.\n", 'said on STDERR';
    is_deeply events(), [ 'acquire node rebuild', 'cli_build held', 'release node rebuild' ], 'lock released';
};

subtest 'ocp node rebuild: who builds it, by robocop mode' => sub {
    my $now = time;
    my @cases = (
        [ 'in the cluster, a Ready replica', 'cluster',
          { 'Deployment/robocop' => { status => { readyReplicas => 1 } } }, 'poll' ],
        [ 'in the cluster, no Ready replica', 'cluster',
          { 'Deployment/robocop' => { status => { readyReplicas => 0 } } }, 'cli_build' ],
        [ 'external, a fresh liveness Lease', 'external',
          { 'Lease/robocop-external' => { spec => { renewTime => iso($now - 5), leaseDurationSeconds => 30 } } }, 'poll' ],
        [ 'external, a stale liveness Lease', 'external',
          { 'Lease/robocop-external' => { spec => { renewTime => iso($now - 120), leaseDurationSeconds => 30 } } }, 'cli_build' ],
        [ 'off, a Deployment left standing', 'off',
          { 'Deployment/robocop' => { status => { readyReplicas => 1 } } }, 'cli_build' ],
    );
    for my $case (@cases) {
        my ($what, $mode, $objects, $who) = @$case;
        my $api = FakeApi->new(crs => { w1 => ocpnode('w1') }, objects => { %$objects });
        my $r = rebuild_cmd($api, 'w1', robocop => $mode);
        is $r->{rv}, 0, "$what: exit 0" or diag $r->{died};
        is_deeply events(), [ 'acquire node rebuild', "$who held", 'release node rebuild' ], "$what: $who";
        if ($who eq 'poll') { like $r->{out}, qr/^  \[\.\.\] robocop builds it$/m, "$what: says robocop builds it" }
        is $api->{crs}{w1}{status}{phase}, 'Pending', "$what: Pending for whoever builds it";
    }
};

subtest 'ocp node rebuild refuses before the lock, writing nothing' => sub {
    my @cases = (
        [ 'Joining',      { w1 => ocpnode('w1', phase => 'Joining') }, 'w1', qr/\ANode w1 is Joining: only a Ready or a Failed node/ ],
        [ 'Terminating',  { w1 => ocpnode('w1', phase => 'Terminating') }, 'w1', qr/It is being removed/ ],
        [ 'synthetic',    { w1 => ocpnode('w1', synthetic => 1) }, 'w1', qr/\ANode w1 is observational/ ],
        [ 'unknown name', { w1 => ocpnode('w1'), w2 => ocpnode('w2') }, 'wx', qr/\AUnknown node 'wx'\.\nAvailable: w1, w2/ ],
        [ 'police1',      { police1 => ocpnode('police1', role => 'control-plane') }, 'police1',
          qr/\ANode police1 is the first control plane: every node joins the cluster through it/ ],
    );
    for my $case (@cases) {
        my ($what, $crs, $name, $re) = @$case;
        my $api = FakeApi->new(crs => $crs);
        my $r = rebuild_cmd($api, $name);
        like $r->{died}, $re, "$what: refused" or diag $r->{died};
        like $r->{died}, qr/Nothing was changed\.\n\z|Available/, "$what: says nothing changed";
        is_deeply events(), [], "$what: no lock taken";
        is_deeply $api->writes, [], "$what: nothing written";
    }
};

subtest 'ocp node rebuild, a control plane: only while another control plane is Ready' => sub {
    my $crs = sub { { police2 => ocpnode('police2', role => 'control-plane', k8s_name => 'police2') } };

    # Only itself Ready, and police1 NotReady: no control plane to join.
    my $api = FakeApi->new(crs => $crs->(),
        nodes => [ k8s_node('police2', 1), k8s_node('police1', 0) ]);
    my $r = rebuild_cmd($api, 'police2');
    like $r->{died}, qr/\ANode police2 is a control plane, and the cluster has no other control plane that is Ready/,
        'no other Ready control plane: refused';
    is_deeply $api->writes, [], 'nothing written';
    is_deeply events(), [], 'no lock';
    ok grep({ $_ eq 'list Node node-role.kubernetes.io/control-plane' } @{ $api->{calls} }),
        'the Nodes read by the control-plane label';

    # The cluster's Nodes cannot be read: refused with the cause.
    $api = FakeApi->new(crs => $crs->(), list_fail => { Node => "Kubernetes API error (list Node): 403 Forbidden\n" });
    $r = rebuild_cmd($api, 'police2');
    like $r->{died}, qr/\ACould not read the cluster's control-plane Nodes: .*403.*\nNothing was changed\.\n\z/s,
        'a list that fails: refused, the cause said';
    is_deeply $api->writes, [], 'nothing written';

    # police1 Ready: a rejoin; once Ready, recorded.
    $api = FakeApi->new(crs => $crs->(),
        nodes => [ k8s_node('police2', 0), k8s_node('police1', 1) ]);
    $r = rebuild_cmd($api, 'police2');
    is $r->{rv}, 0, 'another Ready control plane: rebuilt' or diag $r->{died};
    is_deeply events(), [ 'acquire node rebuild', 'cli_build held', 'record', 'release node rebuild' ],
        'built, then recorded in the cluster object, under the lock';
    is $api->{crs}{police2}{status}{phase}, 'Pending', 'police2 Pending for the build';

    # A worker is never recorded.
    $api = FakeApi->new(crs => { w1 => ocpnode('w1') });
    $r = rebuild_cmd($api, 'w1');
    ok !grep({ $_ eq 'record' } @{ events() }), 'a worker: no record';
};

subtest 'ocp node rebuild: the lock and the release' => sub {
    my $api = FakeApi->new(crs => { w1 => ocpnode('w1') });
    my $r = rebuild_cmd($api, 'w1', refuse => "the cluster is locked by bob (ocp apply)\n");
    like $r->{died}, qr/\Athe cluster is locked by bob/, 'a held lock: its refusal';
    is_deeply $api->writes, [], 'nothing written';
    is $api->{crs}{w1}{status}{phase}, 'Ready', 'still Ready';

    for my $case ([ older => '0.000', qr/Run 'ocp update' first/ ],
                  [ newer => '99.000', qr/newer than this ocp/ ]) {
        my ($what, $stamp, $re) = @$case;
        $api = FakeApi->new(crs => { w1 => ocpnode('w1') });
        $r = rebuild_cmd($api, 'w1', release => $stamp);
        like $r->{died}, $re, "$what release: refused";
        is_deeply $api->writes, [], "$what release: nothing written";
        is_deeply events(), [ 'acquire node rebuild', 'release node rebuild' ], "$what release: under the lock, released";
    }

    $api = FakeApi->new(crs => { w1 => ocpnode('w1') });
    $r = rebuild_cmd($api, 'w1', release => $OCP::VERSION);
    is $r->{rv}, 0, 'this release: rebuilt' or diag $r->{died};
};

subtest 'ocp node rebuild, hetzner: a server that still stands is deleted after a yes only' => sub {
    my $hz = sub { FakeApi->new(crs => { w1 => ocpnode('w1', provider => 'hetzner-fsn1') }) };
    my $server = FakeServer->new('4711');

    # --yes
    my $api = $hz->();
    my $r = rebuild_cmd($api, 'w1', yes => 1, server => $server);
    is $r->{rv}, 0, '--yes: exit 0' or diag $r->{died};
    is $r->{built}{provider}, 'hetzner-fsn1', 'the node\'s provider built';
    my @w = @{ $api->writes };
    is_deeply [ grep { /^delete/ } @w ], [ 'delete_server 4711 name=w1 host=10.0.0.9', 'delete Node/w1-k8s' ],
        'the server deleted, then the Node object';
    like $r->{out}, qr/^Node 'w1' is Pending again; its server 4711 was deleted\.$/m, 'said on STDOUT';
    unlike $r->{err}, qr/\[y\/N\]/, 'nothing asked';

    # y on a terminal
    $api = $hz->();
    $r = rebuild_cmd($api, 'w1', tty => 1, stdin => "y\n", server => $server);
    is $r->{rv}, 0, 'y on a terminal: exit 0' or diag $r->{died};
    like $r->{err}, qr/Node 'w1' still has its Hetzner server 4711 \(10\.0\.0\.9\)\.\nDelete it, with everything on it, and create a new one\? \[y\/N\] /,
        'asked on STDERR, naming the server';
    ok grep({ /^delete_server 4711/ } @{ $api->{calls} }), 'deleted';

    # n on a terminal
    $api = $hz->();
    $r = rebuild_cmd($api, 'w1', tty => 1, stdin => "n\n", server => $server);
    is $r->{rv}, 1, 'n: exit 1';
    like $r->{err}, qr/Aborted; node 'w1' and its server stay as they are\.\n\z/, 'says nothing changed';
    is_deeply $api->writes, [], 'nothing written, nothing deleted';
    is $api->{crs}{w1}{status}{phase}, 'Ready', 'still Ready';

    # no terminal, no --yes
    $api = $hz->();
    $r = rebuild_cmd($api, 'w1', tty => 0, stdin => "y\n", server => $server);
    is $r->{rv}, 1, 'no terminal: exit 1';
    like $r->{err}, qr/\ANo terminal to confirm on: deleting the Hetzner server of node 'w1' needs a person at a terminal, or --yes\.\n/,
        'says why, and the way out';
    unlike $r->{err}, qr/\[y\/N\]/, 'no question nobody can answer';
    is $r->{stdin_left}, "y\n", 'STDIN not read: a piped y is no answer';
    is_deeply $api->writes, [], 'nothing written, nothing deleted';
    is $r->{out}, '', 'nothing on STDOUT';
    is_deeply events(), [ 'acquire node rebuild', 'release node rebuild' ], 'the lock released';

    # the server is gone: nothing to ask
    $api = $hz->();
    $r = rebuild_cmd($api, 'w1', tty => 0, server => undef);
    is $r->{rv}, 0, 'no server: exit 0, without a terminal' or diag $r->{died};
    ok !grep({ /^delete_server/ } @{ $api->{calls} }), 'nothing deleted';
    is $r->{err}, '', 'nothing asked, nothing said';
    is $api->{crs}{w1}{status}{phase}, 'Pending', 'Pending';

    # the lookup fails
    $api = $hz->();
    $r = rebuild_cmd($api, 'w1', yes => 1, lookup_fail => "Hetzner API error: 401 unauthorized\n");
    like $r->{died}, qr/\ACould not ask Hetzner whether node w1 still has a server: .*401.*\nNothing was changed\.\n\z/s,
        'a failed lookup: refused, the cause said';
    is_deeply $api->writes, [], 'nothing written';
};

subtest 'ocp node rebuild: the node\'s provider cannot be read' => sub {
    my $api = FakeApi->new(crs => { w1 => ocpnode('w1', provider => 'gone') });
    my $r = rebuild_cmd($api, 'w1');
    like $r->{died}, qr/\ACannot load OCPNodeProvider\/gone, which node w1 is built through: .*\nNothing was changed\./s,
        'refused';
    is_deeply $api->writes, [], 'nothing written';
};

subtest 'the command and its documentation' => sub {
    ok(OCP::Cmd::Node::Rebuild->does($_), "consumes $_")
        for qw( OCP::Role::Cmd::ClusterLock OCP::Role::Cmd::Confirm OCP::Role::Cmd::DriveNode );
    ok(OCP::Cmd::Node::Add->does('OCP::Role::Cmd::DriveNode'), 'node add drives its node through the same role');
    my $src = Path::Tiny::path('lib/OCP/Cmd/Node/Add.pm')->slurp_utf8;
    like $src, qr/"  ocp node rebuild \$name\\n"/, 'node add names rebuild as the way back from Failed';
};

done_testing;
