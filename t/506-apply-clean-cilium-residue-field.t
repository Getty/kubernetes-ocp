#!/usr/bin/env perl
# karr k506 -- `ocp apply --clean_cilium_residue` reaches the workers robocop
# brings up from ocp.yaml: their OCPNodes carry spec.cleanCiliumResidue, as
# `ocp node add --clean_cilium_residue` writes it for a node robocop joins
# (k422). Before, apply wrote the field nowhere, and robocop's install refused
# a machine with Cilium leftovers as if the switch had not been given.
#
# Claims:
#   1. the predicate is one, shared: OCP::Cmd::Apply::K8s::crd_declares_spec_field
#      says whether a CRD declares spec.<field> in its served v1, and node
#      add's _crd_declares_spec_field gives its answers;
#   2. worker_step with robocop driving the workers (Ready, or pending and
#      Ready within the wait) and the switch writes spec.cleanCiliumResidue,
#      a JSON boolean true, on every OCPNode it creates -- and only after it
#      knows robocop drives them: the wait comes before the write, since
#      robocop starts on a Pending OCPNode at once;
#   3. without the switch, and whenever the CLI brings the workers up
#      (robocop absent, failed, pending under security_level inject, not
#      Ready within the wait), no OCPNode carries the field and the CRD is
#      not read: the CLI's install gets the switch as OCP::Node's, unchanged
#      (cli_reconcile_workers hands it on);
#   4. the reconcile path's call -- names given, the workers without an
#      OCPNode -- writes the field on those and on no other;
#   5. robocop driving, the switch, and a CRD that does not store the field
#      (one another ocp installed and the run left as it is), no CRD, or one
#      that cannot be read: no OCPNode is written, an [!!] on STDERR names the
#      workers and the cause, each worker comes back Failed and nothing is
#      driven.
#
# Network-free: a fake API that records what is ensured, no cluster.

use strict;
use warnings;
use Test::More;

use lib 'lib';

# Rex before anything that puts lib/ in @INC on its own (OCP::Node loads it).
use Rex ();
use JSON::MaybeXS ();
use Path::Tiny qw( path );
use Storable qw( dclone );
use YAML::XS ();

use OCP;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Apply::Deploy;
use OCP::Cmd::Apply::K8s;
use OCP::Cmd::Node::Add;
use OCP::Config;

no warnings 'once';

my $CRD     = YAML::XS::LoadFile('share/robocop/crds/ocpnode.yaml');
my $OLD_CRD = dclone($CRD);
delete $OLD_CRD->{spec}{versions}[0]{schema}{openAPIV3Schema}{properties}{spec}{properties}{cleanCiliumResidue};

#### the fake API ------------------------------------------------------------

{
  package FakeKube;
  use Storable qw( dclone );
  sub new              { my ($c, %o) = @_; bless { ensured => [], events => [], %o }, $c }
  sub k8s              { $_[0] }
  sub object_to_struct { $_[1] }
  sub ensure {
    my ($self, $cr) = @_;
    push @{ $self->{events} }, 'ensure ' . $cr->{metadata}{name};
    push @{ $self->{ensured} }, dclone($cr);
    return $cr;
  }
  sub get {
    my ($self, $kind, %a) = @_;
    die "unexpected get $kind\n" unless $kind eq 'CustomResourceDefinition';
    push @{ $self->{events} }, "get CRD $a{name}";
    die $self->{crd_dies} if $self->{crd_dies};
    return dclone($self->{crd}) if $self->{crd};
    die "Kubernetes API error (get CustomResourceDefinition): 404 NotFound\n";
  }
}

sub config {
  return OCP::Config->new(file => '/nonexistent/ocp.yaml', spec => {
    name           => 'k506',
    control_planes => { provider => 'hetzner' },
    workers        => [ { name => 'pool', provider => 'hetzner', nodes => 2 },
                        { name => 'lab',  provider => 'ssh', host => 'crag' } ],
    @_,
  });
}

# One worker_step, its output kept off the TAP stream. %o: clean (the
# switch), robocop (the robocop_step state), ready_after_wait, crd,
# crd_dies, names, config.
sub step {
  my (%o) = @_;
  my $api   = FakeKube->new(
    (exists $o{crd} ? (crd => $o{crd}) : (crd => $CRD)),
    ($o{crd_dies} ? (crd_dies => $o{crd_dies}) : ()),
  );
  my $apply = bless { ($o{clean} ? (clean_cilium_residue => 1) : ()) }, 'OCP::Cmd::Apply';
  my %r = (api => $api, apply => $apply);

  no warnings 'redefine';
  local *OCP::Cmd::Apply::wait_seconds        = sub { };
  local *OCP::Cmd::Apply::_wait_robocop_ready = sub {
    push @{ $api->{events} }, 'wait robocop';
    return $o{ready_after_wait} ? 1 : 0;
  };
  local *OCP::Cmd::Apply::_drive_workers = sub {
    my (undef, undef, undef, $deps) = @_;
    $r{drive} = $deps;
    push @{ $api->{events} }, 'drive';
    return map { { name => $_->{metadata}{name}, phase => 'Ready' } } @{ $api->{ensured} };
  };

  my ($out, $err) = ('', '');
  {
    local *STDOUT; local *STDERR;
    open STDOUT, '>', \$out or die;
    open STDERR, '>', \$err or die;
    $r{results} = [ eval {
      OCP::Cmd::Apply::Deploy::worker_step($apply, $api, $o{config} // config(), {
        robocop      => { state => $o{robocop} // 'ready' },
        ssh_key_path => '/nonexistent/k506.key',
        ($o{names} ? (names => $o{names}) : ()),
      });
    } ];
    $r{died} = $@;
  }
  @r{qw( out err )} = ($out, $err);
  return \%r;
}

sub fields {
  my ($r) = @_;
  return { map { $_->{metadata}{name} => $_->{spec}{cleanCiliumResidue} } @{ $r->{api}{ensured} } };
}

sub crd_reads { scalar grep { /^get CRD/ } @{ $_[0]{api}{events} } }

#### 1. one predicate ---------------------------------------------------------

subtest 'crd_declares_spec_field: one predicate, node add asks it' => sub {
  my $not_served = dclone($CRD);
  $_->{served} = JSON::MaybeXS::false for @{ $not_served->{spec}{versions} };
  my $no_v1 = dclone($CRD);
  $_->{name} = 'v2' for @{ $no_v1->{spec}{versions} };

  my @cases = (
    [ 'the shipped CRD, cleanCiliumResidue', $CRD,        'cleanCiliumResidue', 1 ],
    [ 'the shipped CRD, nodeIP',             $CRD,        'nodeIP',             1 ],
    [ 'the shipped CRD, a field it lacks',   $CRD,        'noSuchField',        0 ],
    [ 'an older CRD without the field',      $OLD_CRD,    'cleanCiliumResidue', 0 ],
    [ 'v1 not served',                       $not_served, 'cleanCiliumResidue', 0 ],
    [ 'no v1',                               $no_v1,      'cleanCiliumResidue', 0 ],
    [ 'undef',                               undef,       'cleanCiliumResidue', 0 ],
    [ 'a string',                            'crd',       'cleanCiliumResidue', 0 ],
    [ 'no versions',                         { spec => {} }, 'cleanCiliumResidue', 0 ],
  );
  my $add = bless {}, 'OCP::Cmd::Node::Add';
  for my $c (@cases) {
    my ($what, $crd, $field, $want) = @$c;
    is OCP::Cmd::Apply::K8s::crd_declares_spec_field($crd, $field), $want, "$what: $want";
    is $add->_crd_declares_spec_field($crd, $field), $want, "$what: node add says the same";
  }
};

#### 2. robocop drives: the field --------------------------------------------

subtest 'robocop Ready, the switch: every OCPNode carries the field' => sub {
  my $r = step(clean => 1, robocop => 'ready');
  is $r->{died}, '', 'no death';
  is_deeply [ sort keys %{ fields($r) } ], [ qw( crag pool-1 pool-2 ) ], 'every worker ensured';
  for my $name (sort keys %{ fields($r) }) {
    my $v = fields($r)->{$name};
    ok JSON::MaybeXS::is_bool($v) && $v, "$name: spec.cleanCiliumResidue is a JSON true";
  }
  like $r->{out}, qr{^  \[ok\] ensured OCPNode/pool-1 \(worker, Pending, cleanCiliumResidue\)$}m,
    'the [ok] line says so';
  is $r->{drive}{robocop_ready}, 1, 'robocop drives them';
  is crd_reads($r), 1, 'the CRD was read once';
  is $r->{err}, '', 'nothing on STDERR';
};

subtest 'robocop pending, Ready within the wait: the wait comes before the write' => sub {
  my $r = step(clean => 1, robocop => 'pending', ready_after_wait => 1);
  is $r->{died}, '', 'no death';
  ok fields($r)->{'pool-1'}, 'the field is written';
  my @events = grep { !/^get CRD/ } @{ $r->{api}{events} };
  is $events[0], 'wait robocop', 'robocop was waited for first';
  is $events[1], 'ensure pool-1', 'and only then the OCPNodes written';
  is $events[-1], 'drive', 'then driven';
};

#### 3. the CLI drives, or no switch: no field -------------------------------

for my $c (
  [ 'robocop Ready, no switch',              clean => 0, robocop => 'ready' ],
  [ 'no robocop step (robocop off)',         clean => 1, robocop => 'absent' ],
  [ 'robocop failed',                        clean => 1, robocop => 'failed' ],
  [ 'robocop pending, not Ready in the wait', clean => 1, robocop => 'pending', ready_after_wait => 0 ],
) {
  my ($what, %o) = @$c;
  subtest "$what: no OCPNode carries the field, the CRD is not read" => sub {
    my $r = step(%o, crd => $OLD_CRD);
    is $r->{died}, '', 'no death';
    is_deeply fields($r), { map { $_ => undef } qw( crag pool-1 pool-2 ) },
      'every worker ensured, none with the field';
    unlike $r->{out}, qr/cleanCiliumResidue/, 'the [ok] lines name no field';
    is crd_reads($r), 0, 'the CRD was not read, an older one holds nothing up';
    is $r->{drive}{robocop_ready}, ($o{robocop} eq 'ready' ? 1 : 0),
      $o{robocop} eq 'ready' ? 'robocop drives them' : 'the CLI drives them';
  };
}

subtest 'robocop pending under security_level inject: the CLI drives, no field' => sub {
  my $config = config(robocop => { enabled => JSON::MaybeXS::true, security_level => 'inject' });
  is $config->robocop_security_level, 'inject', 'harness: the level is inject';
  my $r = step(clean => 1, robocop => 'pending', ready_after_wait => 1, config => $config);
  is $r->{died}, '', 'no death';
  ok !grep({ defined } values %{ fields($r) }), 'no OCPNode carries the field';
  is $r->{drive}{robocop_ready}, 0, 'the CLI drives them';
};

subtest 'the CLI install still gets the switch as OCP::Node\'s' => sub {
  my $src = path('lib/OCP/Cmd/Apply/CR.pm')->slurp_utf8;
  my ($cli) = $src =~ /^(sub cli_reconcile_workers \{.*?^\})/ms;
  like $cli, qr/OCP::Node->from_cr\(.*?clean_cilium_residue => \$self->clean_cilium_residue \? 1 : 0,/s,
    'cli_reconcile_workers hands --clean_cilium_residue to OCP::Node';
};

#### 4. the reconcile path: only the workers it creates ----------------------

subtest 'names given (the reconcile path): only those get the field' => sub {
  my $r = step(clean => 1, robocop => 'ready', names => [ 'pool-2' ]);
  is $r->{died}, '', 'no death';
  is_deeply [ keys %{ fields($r) } ], [ 'pool-2' ], 'only the missing worker ensured';
  ok fields($r)->{'pool-2'}, 'with the field';
  is_deeply $r->{drive}{names}, [ 'pool-2' ], 'and only it driven';
};

#### 5. a CRD that does not store it -----------------------------------------

for my $c (
  [ 'an older CRD',          crd => $OLD_CRD,
    qr/has no spec\.cleanCiliumResidue: this run\n\s+left it as it is/ ],
  [ 'no CRD',                crd => undef,
    qr/has no OCPNode CRD \(ocpnodes\.ocp\.internal\)/ ],
  [ 'a CRD read that fails', crd_dies => "Kubernetes API error (get CustomResourceDefinition): 500 Internal Server Error\n",
    qr/could not check that this cluster stores spec\.cleanCiliumResidue: .*500/ ],
) {
  my ($what, $k, $v, $cause) = @$c;
  subtest "robocop Ready, the switch, $what: nothing written, each worker Failed" => sub {
    my $r = step(clean => 1, robocop => 'ready', $k => $v);
    is $r->{died}, '', 'no death: the run goes on to its banner';
    is_deeply $r->{api}{ensured}, [], 'no OCPNode written';
    ok !$r->{drive}, 'nothing driven';
    like $r->{err}, qr/^  \[!!\] --clean_cilium_residue: robocop brings up worker\(s\) pool-1, pool-2, crag$/m,
      'the [!!] names the workers';
    like $r->{err}, $cause, 'and the cause';
    like $r->{err}, qr/Their OCPNodes are NOT written, the machines are NOT set up\./,
      'and that nothing was written';
    unlike $r->{out}, qr/\[!!\]/, 'nothing of it on STDOUT';
    is_deeply [ map { "$_->{name} $_->{phase}" } @{ $r->{results} } ],
      [ 'pool-1 Failed', 'pool-2 Failed', 'crag Failed' ], 'each worker Failed';
    is_deeply [ OCP::Cmd::Apply::CR::unready_nodes($r->{apply}, $r->{results}) ],
      [ 'worker pool-1', 'worker pool-2', 'worker crag' ], 'and counted: the apply does not complete';
  };
}

done_testing;
