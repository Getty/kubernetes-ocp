#!/usr/bin/env perl
# karr k422 -- a node robocop joins gets the Cilium leftover cleanup (k406)
# through its OCPNode: spec.cleanCiliumResidue.
#
# Decision (maintainer 2026-11-08): a per-node OCPNode spec field. `ocp node
# add --clean_cilium_residue` writes it when robocop does the join; the
# install robocop runs passes it on; it is removed once the node is Ready, so
# it cannot fire again. No cluster-wide OCPNodeProvider flag.
#
# Claims:
#   1. the CRD declares spec.cleanCiliumResidue, a boolean without a default,
#      and every spec key node add writes is declared (a key the CRD lacks is
#      pruned by the API server, 2xx and all);
#   2. node add writes it, as a JSON boolean, when robocop joins the node --
#      robocop: true with a Ready Deployment, run: external with a fresh
#      liveness Lease -- and not when the CLI joins it (robocop off, or a
#      robocop not running), which hands OCP::Node its switch as before; none
#      without the switch; the old refusal is gone;
#   3. node add refuses the switch, before anything is written, when robocop
#      joins and the cluster's CRD does not store the field;
#   4. robocop's install of an OCPNode carrying the field hands the install
#      task clean_cilium_residue => 1, through the controller's own from_cr
#      call; an OCPNode without it gets none;
#   5. once the node is Ready the field is removed, by a merge patch under the
#      node lease, and a later pass writes nothing more: one install got it;
#   6. a pass over a Ready node that still carries it (a reconciler that
#      stopped between the Ready write and the removal) removes it; a lease
#      held by another reconciler leaves it, silently, to a later pass; a
#      failed patch is a warning, never a failed node.
#
# Network-free: a stateful fake API, FakeSSH/FakeRex, no cluster.

use strict;
use warnings;

BEGIN { *CORE::GLOBAL::sleep = sub { 0 } }

use Test::More;
use File::Temp qw(tempdir);
use JSON::MaybeXS ();
use Path::Tiny qw(path);
use Storable qw(dclone);
use Time::Piece ();
use YAML::XS ();

use lib 'lib';
use lib 't/lib';
use OCPTest::FakeClusterLock;

use OCP;
use OCP::Config;
use OCP::K8s;
use OCP::KnownHosts;
use OCP::Kubernetes;
use OCP::Node;
use OCP::Provider;
use OCP::Versions;
use OCP::Cmd::Node::Add;
use OCP::Robocop::Controller;

no warnings 'once';

my $CRD     = YAML::XS::LoadFile('share/robocop/crds/ocpnode.yaml');
my $OLD_CRD = dclone($CRD);
delete $OLD_CRD->{spec}{versions}[0]{schema}{openAPIV3Schema}{properties}{spec}{properties}{cleanCiliumResidue};

#### the fake API ------------------------------------------------------------

{
  package FakeKube;
  use Storable qw(dclone);

  sub new {
    my ($class, %o) = @_;
    return bless { store => {}, rv => 1, calls => [], ensured => [], %o }, $class;
  }
  sub k8s              { $_[0] }
  sub object_to_struct { $_[1] }
  sub expand_class     { 'OCP::K8s::OCPNode' }
  sub struct_to_object { $_[2] }

  sub _name { my @r = @_; return @r % 2 ? $r[0] : {@r}->{name} }

  sub get {
    my ($self, $kind, @rest) = @_;
    my $name = _name(@rest);
    push @{ $self->{calls} }, [ get => $kind, $name ];
    if ($kind eq 'OCPNode') {
      my $cr = $self->{store}{$name} or die "Kubernetes API error (get OCPNode): 404 NotFound\n";
      return dclone($cr);
    }
    return $self->{node} if $kind eq 'Node' && $self->{node};
    return $self->{provider} if $kind eq 'OCPNodeProvider' && $self->{provider};
    return $self->{crd} if $kind eq 'CustomResourceDefinition' && $self->{crd};
    return $self->{deployment} if $kind eq 'Deployment' && $self->{deployment};
    return $self->{lease} if $kind eq 'Lease' && $self->{lease};
    die "Kubernetes API error (get $kind): 404 NotFound\n";
  }

  sub update {
    my ($self, $struct) = @_;
    my $name = $struct->{metadata}{name};
    die "Kubernetes API error (update): 409 Conflict\n" if $self->{update_dies};
    push @{ $self->{calls} }, [ update => 'OCPNode', $name ];
    $struct->{metadata}{resourceVersion} = ++$self->{rv};
    $self->{store}{$name} = dclone($struct);
    return dclone($struct);
  }

  sub patch {
    my ($self, $kind, %a) = @_;
    push @{ $self->{calls} }, [ patch => $kind, $a{name}, $a{patch}, $a{type} ];
    die $self->{patch_dies} if $self->{patch_dies} && $kind eq 'OCPNode';
    if ($kind eq 'OCPNode') {
      my $cr = $self->{store}{ $a{name} } or die "404 NotFound\n";
      merge($cr, $a{patch});
      $cr->{metadata}{resourceVersion} = ++$self->{rv};
      return dclone($cr);
    }
    return 1;
  }

  sub patch_status {
    my ($self, $kind, %a) = @_;
    push @{ $self->{calls} }, [ patch_status => $kind, $a{name}, $a{patch} ];
    my $cr = $self->{store}{ $a{name} } or return 1;
    merge($cr, $a{patch});
    return dclone($cr);
  }

  sub ensure {
    my ($self, $cr) = @_;
    push @{ $self->{ensured} }, dclone($cr);
    return $cr;
  }

  # JSON merge patch: undef deletes.
  sub merge {
    my ($into, $patch) = @_;
    for my $k (keys %$patch) {
      if (!defined $patch->{$k})            { delete $into->{$k} }
      elsif (ref $patch->{$k} eq 'HASH')    { merge($into->{$k} //= {}, $patch->{$k}) }
      else                                  { $into->{$k} = $patch->{$k} }
    }
  }

  sub spec_patches {
    my ($self) = @_;
    return grep { $_->[0] eq 'patch' && $_->[1] eq 'OCPNode' } @{ $self->{calls} };
  }
}

{
  package FakeRex;
  our @calls;
  sub new      { bless {}, shift }
  sub run_task { my ($s, $task, %p) = @_; push @calls, [ $task, \%p ]; 1 }
}
{ package FakeSSH; sub new { bless {}, shift } sub wait_for_ssh { 1 } }
{ package FakeProvider; sub new { bless {}, shift } }

my $READY_NODE = {
  metadata => { name => 'worker-9' },
  status   => {
    conditions => [ { type => 'Ready', status => 'True' } ],
    addresses  => [ { type => 'InternalIP', address => '10.0.0.9' } ],
  },
};

my $PROVIDER = {
  apiVersion => 'ocp.internal/v1', kind => 'OCPNodeProvider',
  metadata   => { name => 'ssh-default', namespace => 'ocp-system' },
  spec       => { type => 'ssh' },
};

sub ocpnode {
  my (%o) = @_;
  return {
    apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
    metadata   => { name => 'worker-9', namespace => 'ocp-system', resourceVersion => '1',
                    finalizers => [ OCP::Node::TEARDOWN_FINALIZER ] },
    spec       => { role => 'worker', providerRef => 'ssh-default', host => '10.0.0.9',
                    ($o{clean} ? (cleanCiliumResidue => $o{clean}) : ()) },
    status     => { phase => $o{phase} // 'Installing', publicIP => '10.0.0.9',
                    ($o{status} ? %{ $o{status} } : ()) },
  };
}

# Output of the block, both channels, kept off the TAP stream.
sub captured (&) {
  my ($code) = @_;
  my ($out, $err) = ('', '');
  my @r;
  {
    local *STDOUT; local *STDERR;
    open STDOUT, '>', \$out or die;
    open STDERR, '>', \$err or die;
    @r = eval { $code->() };
  }
  die $@ if $@;
  return ($out, $err, @r);
}

#### 1. the CRD ---------------------------------------------------------------

subtest 'the CRD declares spec.cleanCiliumResidue, and every spec key node add writes' => sub {
  my $spec = $CRD->{spec}{versions}[0]{schema}{openAPIV3Schema}{properties}{spec}{properties};
  my $f = $spec->{cleanCiliumResidue};
  ok $f, 'declared' or return;
  is $f->{type}, 'boolean', 'a boolean';
  ok !exists $f->{default}, 'no default: the API server would stamp one into every CR';

  my $add = OCP::Cmd::Node::Add->new(name => 'worker-9', host => '10.0.0.9', gpu => 1,
    server_type => 'cx23', location => 'fsn1', image => 'debian-13', node_ip => '10.0.0.9',
    label => [ 'a=b' ], taint => [ 'k=v:NoSchedule' ]);
  my $cr = $add->_build_cr('ssh-default', clean_cilium_residue => 1);
  my @undeclared = grep { !$spec->{$_} } sort keys %{ $cr->{spec} };
  is_deeply \@undeclared, [], 'every spec key of a CR with every flag set is declared';
  ok exists $cr->{spec}{cleanCiliumResidue}, 'the field among them';
};

#### 2./3. ocp node add --------------------------------------------------------

sub project {
  my ($robocop) = @_;
  my $dir = path(tempdir(CLEANUP => 1));
  $dir->child('.ocp')->mkpath;
  $dir->child('ocp.yaml')->spew_utf8("name: k422\ncontrol_planes:\n  provider: ssh\n  host: 1.2.3.4\n"
    . (defined $robocop ? "robocop: $robocop\n" : ''));
  return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

sub fresh_lease {
  my $now = Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ');
  return { spec => { renewTime => $now, leaseDurationSeconds => 60 } };
}

# execute against FakeKube, ocp.yaml's robocop: line as given; what reached
# the API (the CR ensured), whether the CLI join ran and with which switch.
sub add_execute {
  my (%o) = @_;
  my $api = FakeKube->new(
    crd => $o{crd} // $CRD,
    ($o{deployment} ? (deployment => { status => { readyReplicas => 1 } }) : ()),
    ($o{lease}      ? (lease => fresh_lease()) : ()),
  );
  my $config = project($o{robocop});
  my ($cli, $cli_clean);
  no warnings 'redefine';
  local *OCP::Cmd::Node::Add::_k8s              = sub { $api };
  local *OCP::Cmd::Node::Add::_config           = sub { $config };
  local *OCP::Cmd::Node::Add::_resolve_provider = sub {
    +{ metadata => { name => 'ssh-default' }, spec => { type => 'ssh' } } };
  local *OCP::Cmd::Node::Add::_preflight_host   = sub { 1 };
  local *OCP::Cmd::Node::Add::_poll_until_ready = sub { 0 };
  local *OCP::Cmd::Node::Add::_cli_reconcile    = sub {
    $cli = 1; $cli_clean = $_[0]->clean_cilium_residue; 0 };
  my $add = OCP::Cmd::Node::Add->new(name => 'worker-9', host => '10.0.0.9',
    provider => 'ssh-default', ($o{switch} ? (clean_cilium_residue => 1) : ()));
  my ($out, $err) = ('', '');
  my $died = '';
  eval { ($out, $err) = captured { $add->execute([], []) }; 1 } or $died = $@;
  return { died => $died, err => $err, ensured => $api->{ensured}, cli => $cli, cli_clean => $cli_clean };
}

subtest 'node add writes spec.cleanCiliumResidue when robocop joins the node' => sub {
  for my $case (
    [ 'robocop: true, Deployment Ready', robocop => 'true', deployment => 1 ],
    [ 'robocop: { run: external }, liveness Lease fresh', robocop => '{ run: external }', lease => 1 ],
  ) {
    my ($what, %o) = @$case;
    my $r = add_execute(%o, switch => 1);
    is $r->{died}, '', "$what: not refused";
    unlike $r->{err}, qr/takes no such switch/, "$what: the old refusal is gone";
    is scalar @{ $r->{ensured} }, 1, "$what: the OCPNode written" or next;
    my $v = $r->{ensured}[0]{spec}{cleanCiliumResidue};
    ok JSON::MaybeXS::is_bool($v) && $v, "$what: spec.cleanCiliumResidue is JSON true";
    ok !$r->{cli}, "$what: robocop joins, the CLI does not";

    $r = add_execute(%o);
    ok !exists $r->{ensured}[0]{spec}{cleanCiliumResidue}, "$what: without the switch, no field";
  }
};

subtest 'node add leaves the field out when the CLI joins the node' => sub {
  for my $case (
    [ 'robocop: false', robocop => 'false' ],
    [ 'no robocop: block, no Deployment', ],
    [ 'robocop: true, no Ready Deployment', robocop => 'true' ],
    [ 'run: external, no liveness Lease', robocop => '{ run: external }' ],
  ) {
    my ($what, %o) = @$case;
    my $r = add_execute(%o, switch => 1);
    is $r->{died}, '', "$what: not refused";
    ok !exists $r->{ensured}[0]{spec}{cleanCiliumResidue}, "$what: no field";
    ok $r->{cli} && $r->{cli_clean}, "$what: the CLI's join gets the switch (k406)";
  }
};

subtest 'node add refuses the field into a CRD that does not store it' => sub {
  my $r = add_execute(robocop => 'true', deployment => 1, switch => 1, crd => $OLD_CRD);
  like $r->{died}, qr/\A--clean_cilium_residue: robocop joins this node and reads the switch off its\n  OCPNode, but this cluster's OCPNode CRD \(ocpnodes\.ocp\.internal\) has no spec\.cleanCiliumResidue/,
    'refused, naming the field';
  like $r->{died}, qr/Run `ocp apply` first: it updates the CRD\. Then run this command again\.\n  Nothing was written\.\n\z/,
    'and the way out';
  is scalar @{ $r->{ensured} }, 0, 'nothing written';

  $r = add_execute(robocop => 'false', switch => 1, crd => $OLD_CRD);
  is $r->{died}, '', 'the CLI joins: the CRD is not asked, nothing goes into it';
};

#### 4./5./6. OCP::Node, driven by robocop --------------------------------------

my $CTRL_API;

# One robocop event for the stored OCPNode, through the controller's own
# from_cr call; the OCP::Node it builds only swaps SSH and Rex for fakes.
sub robocop_event {
  my ($api) = @_;
  my $ctrl = OCP::Robocop::Controller->new(
    ssh_key => 'K', server_url => 'https://10.0.0.1:9345', join_token => 'T',
    distribution => 'rke2', pod_cidr => '10.42.0.0/16', kube => $api,
  );
  my $orig = \&OCP::Node::from_cr;
  no warnings 'redefine';
  local *OCP::Node::from_cr = sub {
    my ($class, $cr, %d) = @_;
    ok !exists $d{clean_cilium_residue}, 'robocop hands OCP::Node no switch of its own: the CR carries it';
    return $orig->($class, $cr, %d, ssh_class => 'FakeSSH', rex_class => 'FakeRex');
  };
  local *OCP::Provider::from_cr = sub { FakeProvider->new };
  local *OCP::Kubernetes::in_cluster_kubeconfig = sub { undef };
  local *OCP::KnownHosts::scan = sub { () };
  local *OCP::Versions::get_component_version = sub { 'v9.9.9' };
  my ($out, $err) = captured { $ctrl->_on_node_event(dclone($api->{store}{'worker-9'})) };
  return $err . $out;
}

sub robocop_api {
  my (%o) = @_;
  my $api = FakeKube->new(provider => $PROVIDER, node => $READY_NODE, %o);
  return $api;
}

subtest 'robocop: the field reaches the install, once, and is removed after Ready' => sub {
  my $api = robocop_api();
  $api->{store}{'worker-9'} = ocpnode(clean => JSON::MaybeXS::true);
  @FakeRex::calls = ();

  robocop_event($api);
  is scalar @FakeRex::calls, 1, 'one install' or return;
  is $FakeRex::calls[0][1]{clean_cilium_residue}, 1, 'with clean_cilium_residue => 1';
  is $api->{store}{'worker-9'}{status}{phase}, 'Joining', 'Joining';
  ok $api->{store}{'worker-9'}{spec}{cleanCiliumResidue}, 'the field stays until Ready';
  is scalar($api->spec_patches), 0, 'no spec patch yet';

  my $log = robocop_event($api);
  is $api->{store}{'worker-9'}{status}{phase}, 'Ready', 'Ready';
  ok !exists $api->{store}{'worker-9'}{spec}{cleanCiliumResidue}, 'the field is gone';
  my @p = $api->spec_patches;
  is scalar @p, 1, 'one spec patch' or return;
  is_deeply $p[0][3], { spec => { cleanCiliumResidue => undef } }, 'a null for the field';
  is $p[0][4], 'merge', 'as a merge patch';
  like $log, qr/worker-9: spec\.cleanCiliumResidue removed, the node is Ready/, 'said in robocop\'s log';

  # Under the node lease: taken (an update carrying robocop's lease) before the
  # patch, released after.
  my @seq = map { $_->[0] } grep { $_->[0] =~ /^(?:update|patch)$/ && $_->[1] eq 'OCPNode' } @{ $api->{calls} };
  is_deeply [ @seq[-3 .. -1] ], [ qw(update patch update) ], 'lease taken, patched, lease released';
  ok !exists $api->{store}{'worker-9'}{metadata}{annotations}{'ocp.internal/reconciler-lease'},
    'no lease left behind';

  robocop_event($api);
  is scalar($api->spec_patches), 1, 'a later pass over the Ready node writes nothing more';
  is scalar @FakeRex::calls, 1, 'and installs nothing: one install got it';
};

subtest 'robocop: an OCPNode without the field gets no clean, and no spec patch' => sub {
  for my $clean (undef, JSON::MaybeXS::false) {
    my $api = robocop_api();
    $api->{store}{'worker-9'} = ocpnode(defined $clean ? (clean => $clean) : ());
    @FakeRex::calls = ();
    robocop_event($api);
    robocop_event($api);
    my $what = defined $clean ? 'false' : 'absent';
    is scalar @FakeRex::calls, 1, "$what: the install ran" or next;
    ok !exists $FakeRex::calls[0][1]{clean_cilium_residue}, "$what: no clean_cilium_residue";
    is $api->{store}{'worker-9'}{status}{phase}, 'Ready', "$what: Ready";
    is scalar($api->spec_patches), 0, "$what: no spec patch";
  }
};

subtest 'a Ready node that still carries the field: removed on the next pass' => sub {
  # A reconciler that stopped between the Ready write and the removal.
  my $api = robocop_api();
  $api->{store}{'worker-9'} = ocpnode(phase => 'Ready', clean => JSON::MaybeXS::true,
    status => { kubernetesNodeName => 'worker-9', hostKeys => [] });
  @FakeRex::calls = ();
  robocop_event($api);
  ok !exists $api->{store}{'worker-9'}{spec}{cleanCiliumResidue}, 'gone';
  is scalar @FakeRex::calls, 0, 'nothing installed';
  is $api->{store}{'worker-9'}{status}{phase}, 'Ready', 'still Ready';
};

subtest 'the removal never fails the node' => sub {
  # Another reconciler's live lease: left to a later pass, silently.
  my $api = robocop_api();
  my $now = Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ');
  my $cr = ocpnode(phase => 'Ready', clean => JSON::MaybeXS::true,
    status => { kubernetesNodeName => 'worker-9', hostKeys => [] });
  $cr->{metadata}{annotations}{'ocp.internal/reconciler-lease'} = "cli\@$now\@300";
  $api->{store}{'worker-9'} = $cr;
  my $log = robocop_event($api);
  ok $api->{store}{'worker-9'}{spec}{cleanCiliumResidue}, 'a held lease: the field stays';
  is scalar($api->spec_patches), 0, 'no patch';
  unlike $log, qr/cleanCiliumResidue/, 'and nothing said';
  is $api->{store}{'worker-9'}{status}{phase}, 'Ready', 'Ready';

  # A patch the API server refuses: a warning, the node stays Ready.
  $api = robocop_api(patch_dies => "Kubernetes API error (patch OCPNode): 403 Forbidden\n");
  $api->{store}{'worker-9'} = ocpnode(phase => 'Ready', clean => JSON::MaybeXS::true,
    status => { kubernetesNodeName => 'worker-9', hostKeys => [] });
  $log = robocop_event($api);
  like $log, qr/worker-9: spec\.cleanCiliumResidue not removed, the next reconcile tries again: .*403 Forbidden/,
    'a warning with the cause';
  is $api->{store}{'worker-9'}{status}{phase}, 'Ready', 'still Ready, not Failed';
  ok !exists $api->{store}{'worker-9'}{metadata}{annotations}{'ocp.internal/reconciler-lease'},
    'the lease released all the same';
};

#### a source location is no API status -----------------------------------------

# The lines this card added moved _put_cr's update() call to line 409 of
# OCP::Node, and a fake API without update() died "... line 409." -- read as
# the lease's 409 conflict, so `ocp node add`'s CLI join stepped aside on every
# pass and waited out the ready budget (t/482 hung). The status is the API's
# answer, never a number in the Perl location a die appends.
subtest 'the lease reads a 409 off the answer, not off a source location' => sub {
  my $api0 = FakeKube->new;
  my $node = OCP::Node->from_cr(ocpnode(), k8s => $api0);
  ok !$node->_api_status_is("Can't locate object method \"update\" via package \"X\" at lib/OCP/Node.pm line 409.\n", 409),
    'line 409: no 409';
  ok !$node->_api_status_is("boom at lib/OCP/Node.pm line 404.\n", 404), 'line 404: no 404';
  ok $node->_api_status_is("Kubernetes API error (update OCPNode): 409 Conflict\n", 409), 'a 409 in the message';
  ok $node->_api_status_is("409 Conflict at t/x.t line 3.\n", 409), 'and with a location after it';
  { package FakeAPIError; sub new { bless { code => $_[1] }, $_[0] } sub code { $_[0]{code} } }
  ok $node->_api_status_is(FakeAPIError->new(409), 409), 'an error object\'s code';
  ok !$node->_api_status_is(FakeAPIError->new(500), 409), 'another code: no';

  $api0->{store}{"worker-9"} = ocpnode();
  no warnings "redefine";
  local *FakeKube::update = sub { die "no update() at lib/OCP/Node.pm line 409.\n" };
  ok !eval { $node->_acquire_lease; 1 }, 'the lease is not taken';
  unlike $@, qr/lease held by another reconciler/, 'and not called held';
};

#### the old refusal ------------------------------------------------------------

subtest 'the old refusal texts are gone' => sub {
  for my $file (qw( share/Rexfile lib/OCP/Cmd/Node/Add.pm lib/OCP/Node.pm lib/OCP/Cmd/Apply.pm )) {
    my $text = path($file)->slurp_utf8;
    unlike $text, qr/takes\s+no\s+such\s+switch/, "$file: no \"takes no such switch\"";
    unlike $text, qr/reboot a host robocop joins/, "$file: no \"reboot a host robocop joins\"";
  }
};

done_testing;
