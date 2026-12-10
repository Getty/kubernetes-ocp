#!/usr/bin/env perl
# karr k482 -- ocp apply --dry-run says what the robocop step would do, by
# where ocp.yaml says robocop runs. remove_robocop(dry_run => 1) is
# t/482-apply-robocop-modes.t's; this is its call site in
# OCP::Cmd::Apply::Drift::dry_run_report, and robocop_dry_run's entry for a
# Deployment that could not be read.
#
# Claims:
#   1. run: external (or robocop: false) over an in-cluster robocop: one
#      "would remove" per object that is there, each counted as a difference a
#      real run would act on; nothing deleted.
#   2. robocop: false with nothing there: nothing said, nothing counted.
#   3. --only control-planes: the removal is not even read (the real run's
#      worker gate).
#   4. A removal object that could not be read: said on STDERR, counted as
#      one that could not be checked, the others still said.
#   5. No robocop: block and a Deployment that could not be read: the robocop
#      check's error entry -- STDERR with the cause, counted as could not be
#      checked, no difference.
#
# Network-free and cluster-free: the drift detector, the GPU and AMD halves
# and the host probes are stubbed; the API is a fake that keeps objects by
# kind/name and records every call.

use strict;
use warnings;
use Test::More;

use Path::Tiny ();

use lib 'lib';

use OCP;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::AMDGPU;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Apply::Drift;
use OCP::Config;
use OCP::Drift;
use OCP::ErrorLine;

OCP::ErrorLine::set_cluster_endpoint(undef);

package FakeApi {
    sub new { my ($c, %a) = @_; bless { objects => {}, fail => {}, calls => [], %a }, $c }
    sub k8s { $_[0] }
    sub object_to_struct { $_[1] }
    sub get {
        my ($s, $kind, @r) = @_;
        my %a = @r % 2 ? (name => @r) : @r;
        my $key = "$kind/$a{name}";
        push @{ $s->{calls} }, [ get => $key ];
        die $s->{fail}{$key} if $s->{fail}{$key};
        return $s->{objects}{$key} // die "404 Not Found: $key\n";
    }
    sub delete { my ($s, $kind, %a) = @_; push @{ $s->{calls} }, [ delete => "$kind/$a{name}" ]; 1 }
    sub ensure { my ($s, $o) = @_; push @{ $s->{calls} }, [ ensure => "$o->{kind}/$o->{metadata}{name}" ]; $o }
    sub calls  { my ($s, $what) = @_; [ map { $_->[1] } grep { $_->[0] eq $what } @{ $s->{calls} } ] }
}

package FakeDetector { sub detect { [] } }
package FakeOcp      { sub new { bless {}, shift } sub verbose { 0 } }

package main;

my @KEEP;
sub config_with {
    my ($robocop) = @_;
    my $dir = Path::Tiny->tempdir;
    push @KEEP, $dir;
    $dir->child('ocp.yaml')->spew_utf8("name: k482\ncontrol_planes:\n  provider: hetzner\n"
        . "  public_ip: 1.2.3.4\n" . (defined $robocop ? "robocop: $robocop\n" : ''));
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

my @IN_CLUSTER = qw( Deployment/robocop Secret/robocop-credentials Secret/hetzner-api-token-hetzner );

sub with_objects {
    my (@keys) = @_;
    return { map { my ($k, $n) = split m{/}; ($_ => { kind => $k, metadata => { name => $n } }) } @keys };
}

sub dry_run {
    my ($config, $api, %o) = @_;
    my $apply = bless { command_chain => [ FakeOcp->new ], dry_run => 1, _k8s_api => $api,
                        ($o{only} ? (only => $o{only}) : ()) }, 'OCP::Cmd::Apply';
    my ($out, $err) = ('', '');
    {
        no warnings 'redefine';
        local *OCP::Drift::new                          = sub { bless {}, 'FakeDetector' };
        local *OCP::Cmd::Apply::rex_prober              = sub { undef };
        local *OCP::Cmd::Apply::host_probe_warning      = sub { '' };
        local *OCP::Cmd::Apply::Drift::gpu_dry_run      = sub { () };
        local *OCP::Cmd::Apply::AMDGPU::dry_run         = sub { () };
        open my $o, '>', \$out or die;
        open my $e, '>', \$err or die;
        local *STDOUT = $o;
        local *STDERR = $e;
        eval { OCP::Cmd::Apply::Drift::dry_run_report($apply, $config, '1.2.3.4'); 1 }
            or $err .= "died: $@";
    }
    return { out => $out, err => $err };
}

sub would_remove { [ $_[0] =~ m{^  \[robocop\] (\S+) is there\n          would remove it: }mg ] }
sub count        { my ($out) = @_; my ($n) = $out =~ /^  (\d+) difference\(s\) a real run would act on\.$/m; $n }
sub unchecked    { my ($out) = @_; my ($n) = $out =~ /^  (\d+) more could not be checked/m; $n // 0 }

subtest 'external / off over an in-cluster robocop: would remove each, counted, nothing deleted' => sub {
    for my $robocop ('{ run: external }', 'false') {
        my $api = FakeApi->new(objects => with_objects(@IN_CLUSTER));
        my $r = dry_run(config_with($robocop), $api);
        is_deeply would_remove($r->{out}), \@IN_CLUSTER, "$robocop: would remove all three, in order";
        is count($r->{out}), 3, "$robocop: three differences a real run would act on";
        is unchecked($r->{out}), 0, "$robocop: none unchecked";
        is_deeply $api->calls('delete'), [], "$robocop: nothing deleted";
        is $r->{err}, '', "$robocop: nothing on STDERR";
        like $r->{out}, qr/^\[Dry run - no changes made\]$/m, "$robocop: the dry run ran to its end";
    }
};

subtest 'off with nothing there: nothing said, nothing counted' => sub {
    my $r = dry_run(config_with('false'), FakeApi->new);
    is_deeply would_remove($r->{out}), [], 'no would-remove';
    is count($r->{out}), 0, 'no difference';
};

subtest '--only control-planes: the removal is not read' => sub {
    my $api = FakeApi->new(objects => with_objects(@IN_CLUSTER));
    my $r = dry_run(config_with('{ run: external }'), $api, only => 'control-planes');
    is_deeply would_remove($r->{out}), [], 'no would-remove';
    is_deeply [ grep { m{robocop|hetzner-api-token} } @{ $api->calls('get') } ], [], 'none of the objects read';
    is count($r->{out}), 0, 'no difference';
};

subtest 'a removal object that could not be read: unchecked, the others still said' => sub {
    my $api = FakeApi->new(objects => with_objects(@IN_CLUSTER),
                           fail    => { 'Secret/robocop-credentials' => "500 Internal Server Error: etcd\n" });
    my $r = dry_run(config_with('{ run: external }'), $api);
    is_deeply would_remove($r->{out}), [ 'Deployment/robocop', 'Secret/hetzner-api-token-hetzner' ],
        'the two it could read';
    like $r->{err}, qr{^  \[!!\] Secret/robocop-credentials not checked: .*500}m, 'the cause on STDERR';
    is count($r->{out}), 2, 'two differences';
    is unchecked($r->{out}), 1, 'one could not be checked';
};

subtest 'no block, Deployment unreadable: the robocop check\'s error entry' => sub {
    my $api = FakeApi->new(fail => { 'Deployment/robocop' => "500 Internal Server Error: etcd\n" });
    my $r = dry_run(config_with(undef), $api);
    like $r->{out}, qr{^  \[robocop\] Deployment/robocop could not be checked$}m, 'said on STDOUT';
    like $r->{err}, qr{^  \[!!\] Deployment/robocop not checked: .*500}m, 'the cause on STDERR';
    is unchecked($r->{out}), 1, 'counted as could not be checked';
    is count($r->{out}), 0, 'no difference';
    is_deeply would_remove($r->{out}), [], 'no removal: no block is not off';
};

done_testing;
