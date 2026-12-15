#!/usr/bin/env perl
# karr k482 -- ocp apply, by where ocp.yaml says robocop runs.
#
# Claims:
#   1. robocop_mode: robocop: true / run: cluster is 'cluster', run: external
#      'external', false / enabled: false 'off' -- none of them reads the
#      cluster. No robocop: block reads Deployment ocp-system/robocop once:
#      404 'off'; there 'legacy', with ONE [WARN] on STDERR naming the block to
#      write, counted in {_apply_warnings}; any other failure 'unknown' with
#      the cause kept, no [WARN].
#   2. The provider token Secret hetzner-api-token-hetzner is written only for
#      cluster and legacy. The OCPNodeProvider is written in every mode.
#   3. The reconcile: off and external run no robocop step and write no token
#      Secret; cluster runs it as today; legacy runs it and warns; external and
#      off remove the in-cluster robocop (maintainer decision on k482), legacy
#      and no block without a Deployment remove nothing.
#   4. robocop_step on 'unknown': fails with the cause on STDERR, writes and
#      removes nothing.
#   5. remove_robocop: Deployment, robocop-credentials, token Secret in that
#      order, one STDOUT line each; 404 silent; another failure an [!!] with
#      the cause, counted in {_failed_components}, the next still tried; dry
#      run reads only and says "would remove".
#   6. OCP::Provider->local_token, as apply calls it: the local token for
#      hetzner-default only; Apply::CR keeps no forwarder of it (k486).
#
# Network-free and cluster-free: the API is a fake that keeps objects by
# kind/name and records every call.

use strict;
use warnings;
use Test::More;

use Path::Tiny ();

use lib 'lib';

use OCP;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Apply::Deploy;
use OCP::Cmd::Apply::Drift;
use OCP::Cmd::Apply::Health;
use OCP::Config;
use OCP::Secrets;

my $TOKEN = 'hz-local-token';

# --- Fakes ----------------------------------------------------------------

package FakeList { sub new { bless { items => $_[1] }, $_[0] } sub items { $_[0]{items} } }

# Objects by "Kind/name"; {fail}{"Kind/name"} is what a read or delete of
# that object dies with. A missing object dies the API's 404.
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
    sub delete {
        my ($s, $kind, %a) = @_;
        my $key = "$kind/$a{name}";
        push @{ $s->{calls} }, [ delete => $key ];
        die $s->{fail}{$key} if $s->{fail}{$key};
        delete $s->{objects}{$key} // die "404 Not Found: $key\n";
        return 1;
    }
    sub ensure {
        my ($s, $obj) = @_;
        my $key = "$obj->{kind}/$obj->{metadata}{name}";
        push @{ $s->{calls} }, [ ensure => $key ];
        $s->{objects}{$key} = $obj;
        return $obj;
    }
    sub list { push @{ $_[0]{calls} }, [ list => $_[1] ]; FakeList->new([]) }
    sub patch_status { 1 }
    sub calls { my ($s, $what) = @_; [ map { $_->[1] } grep { $_->[0] eq $what } @{ $s->{calls} } ] }
}

package FakeSecrets { sub new { bless {}, shift } sub hetzner_token { $TOKEN } sub read_kubeconfig { "apiVersion: v1\n" }
    sub join_token { undef } }    # k501: none stored, the joins read it over SSH

package FakeOcp { sub new { bless {}, shift } sub verbose { 0 } }

package main;

# A hetzner project; $robocop is the robocop: line, or undef for none.
sub config_with {
    my ($robocop) = @_;
    my $dir = Path::Tiny->tempdir;
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8("name: k482\ncontrol_planes:\n  provider: hetzner\n"
        . "  public_ip: 1.2.3.4\n" . (defined $robocop ? "robocop: $robocop\n" : ''));
    my $config = OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
    $config->{_k482_dir} = $dir;    # keep the tempdir alive with the config
    return $config;
}

my %MODE = (
    cluster       => 'true',
    'run cluster' => '{ run: cluster }',
    external      => '{ run: external }',
    off           => 'false',
    'enabled off' => '{ enabled: false }',
);

my $DEPLOYMENT = { kind => 'Deployment', metadata => { name => 'robocop', namespace => 'ocp-system' },
                   status => { readyReplicas => 1 } };

sub in_cluster_robocop {
    return (
        'Deployment/robocop'               => $DEPLOYMENT,
        'Secret/robocop-credentials'       => { kind => 'Secret', metadata => { name => 'robocop-credentials' } },
        'Secret/hetzner-api-token-hetzner' => { kind => 'Secret', metadata => { name => 'hetzner-api-token-hetzner' } },
    );
}

sub capture {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $o, '>', \$out or die;
    open my $e, '>', \$err or die;
    my @r;
    {
        local *STDOUT = $o;
        local *STDERR = $e;
        @r = eval { $code->() };
        $err .= "died: $@" if $@;
    }
    return ($out, $err, @r);
}

sub new_apply { bless { command_chain => [ FakeOcp->new ] }, 'OCP::Cmd::Apply' }

my $WARN = qr/^  \[WARN\] robocop runs in this cluster because older OCP turned it on for a\n.*`robocop: true` \(or `robocop: \{ run: external \}`\)\n.*into ocp\.yaml — nothing was switched off\.\n/m;

# --- 1. robocop_mode -------------------------------------------------------

subtest 'robocop_mode: a robocop: block decides, without reading the cluster' => sub {
    my %want = (cluster => 'cluster', 'run cluster' => 'cluster', external => 'external',
                off => 'off', 'enabled off' => 'off');
    for my $m (sort keys %MODE) {
        my $api   = FakeApi->new(objects => { in_cluster_robocop() });
        my $apply = new_apply();
        my ($out, $err, $mode) = capture(sub {
            OCP::Cmd::Apply::CR::robocop_mode($apply, $api, config_with($MODE{$m})) });
        is $mode, $want{$m}, "$m: $want{$m}";
        is_deeply $api->calls('get'), [], "$m: nothing read";
        is $err, '', "$m: nothing on STDERR";
        is_deeply $apply->{_apply_warnings} // [], [], "$m: nothing counted";
    }
};

subtest 'robocop_mode: no block, no Deployment -- off, silently' => sub {
    my $api   = FakeApi->new;
    my $apply = new_apply();
    my ($out, $err, $mode) = capture(sub {
        OCP::Cmd::Apply::CR::robocop_mode($apply, $api, config_with(undef)) });
    is $mode, 'off', 'off';
    is_deeply $api->calls('get'), [ 'Deployment/robocop' ], 'the Deployment read, once';
    is "$out$err", '', 'nothing said';
    is_deeply $apply->{_apply_warnings} // [], [], 'nothing counted';
};

subtest 'robocop_mode: no block, a Deployment -- legacy, one counted [WARN], read once' => sub {
    my $api    = FakeApi->new(objects => { in_cluster_robocop() });
    my $apply  = new_apply();
    my $config = config_with(undef);
    my ($out, $err, @modes) = capture(sub {
        map { OCP::Cmd::Apply::CR::robocop_mode($apply, $api, $config) } 1 .. 3 });
    is_deeply \@modes, [ ('legacy') x 3 ], 'legacy, every time it is asked';
    is_deeply $api->calls('get'), [ 'Deployment/robocop' ], 'read once for the run';
    like $err, $WARN, 'the [WARN] on STDERR names the block to write and says nothing was switched off';
    is scalar(() = $err =~ /\[WARN\]/g), 1, 'said once';
    is $out, '', 'nothing on STDOUT';
    is_deeply $apply->{_apply_warnings}, [ 'robocop block' ], 'counted for the banner';
};

subtest 'robocop_mode: no block, a Deployment read that fails -- unknown, the cause kept' => sub {
    my $api   = FakeApi->new(fail => { 'Deployment/robocop' => "403 Forbidden: deployments is forbidden\n" });
    my $apply = new_apply();
    my ($out, $err, $mode) = capture(sub {
        OCP::Cmd::Apply::CR::robocop_mode($apply, $api, config_with(undef)) });
    is $mode, 'unknown', 'unknown';
    like $apply->{_robocop_mode_error}, qr/403 Forbidden/, 'the cause kept for the step';
    is "$out$err", '', 'nothing said here: the step says it';
    is_deeply $apply->{_apply_warnings} // [], [], 'no [WARN] counted';
};

# --- 2. the token Secret ---------------------------------------------------

subtest 'ensure_provider_cr: the token Secret only for a robocop in the cluster' => sub {
    my @cases = (
        [ cluster       => $MODE{cluster},       {},                     1 ],
        [ 'run cluster' => $MODE{'run cluster'}, {},                     1 ],
        [ legacy        => undef,                { in_cluster_robocop() }, 1 ],
        [ external      => $MODE{external},      {},                     0 ],
        [ off           => $MODE{off},           {},                     0 ],
        [ 'enabled off' => $MODE{'enabled off'}, {},                     0 ],
        [ 'no block'    => undef,                {},                     0 ],
    );
    for my $c (@cases) {
        my ($label, $robocop, $objects, $want) = @$c;
        my $api = FakeApi->new(objects => $objects);
        capture(sub { OCP::Cmd::Apply::CR::ensure_provider_cr(new_apply(), $api, 'hetzner',
            'ocp-system', config_with($robocop), FakeSecrets->new) });
        my @secret = grep { $_ eq 'Secret/hetzner-api-token-hetzner' } @{ $api->calls('ensure') };
        is scalar(@secret), $want, "$label: token Secret " . ($want ? 'written' : 'not written');
        ok((grep { $_ eq 'OCPNodeProvider/hetzner-default' } @{ $api->calls('ensure') }),
            "$label: the OCPNodeProvider written");
        is $api->{objects}{'OCPNodeProvider/hetzner-default'}{spec}{hetzner}{tokenSecretRef}{name},
            'hetzner-api-token-hetzner', "$label: tokenSecretRef kept (k482 Q11)";
    }
};

# --- 3. the reconcile ------------------------------------------------------

# reconcile_components with every component step but the CR block and the
# robocop step stubbed; the robocop step itself is recorded, not run.
sub reconcile {
    my ($robocop, %o) = @_;
    my $config = config_with($robocop);
    my $api    = FakeApi->new(objects => $o{objects} // {});
    my $apply  = OCP::Cmd::Apply->new(command_chain => [ FakeOcp->new ]);
    $apply->{_k8s_api} = $api;
    my @steps;
    my ($out, $err) = capture(sub {
        no strict 'refs';
        no warnings qw( redefine once );
        local *OCP::Cmd::Apply::_k8s_api = sub { $_[0]{_k8s_api} };
        local *OCP::Secrets::read_kubeconfig = sub { "apiVersion: v1\n" };
        local *OCP::Secrets::hetzner_token   = sub { $TOKEN };
        local *OCP::Drift::new = sub { bless {}, 'K482Drift' };
        local *K482Drift::detect = sub { [] };
        local *K482Drift::probe_targets = sub { () };
        local *OCP::Cmd::Apply::CR::check_control_plane_ready = sub { () };
        local *OCP::Cmd::Apply::CR::warn_install_time_changes = sub { () };
        local *OCP::Cmd::Apply::CR::record_control_planes     = sub { () };
        local *OCP::Cmd::Apply::AMDGPU::setup = sub { () };
        local *OCP::Cmd::Apply::Deploy::robocop_step = sub {
            push @steps, 'robocop_step';
            return { state => 'ready', changed => 0 };
        };
        my @stubs = qw(
            _setup_registry _configure_registry_dns _setup_nfd _setup_gpu_operator
            _apply_cert_manager _wait_cert_manager_and_create_issuers
            _save_deployed_hash _setup_cilium_gateway _setup_lb_ipam _ensure_crds
            _migrate_legacy_nodes _ensure_cp_ocpnode _ensure_cluster_object
            _load_deployed_hashes _resource_exists _report_component
        );
        my %saved = map { $_ => \&{"OCP::Cmd::Apply::$_"} } @stubs;
        *{"OCP::Cmd::Apply::$_"} = sub { 0 } for @stubs;
        eval { OCP::Cmd::Apply::Drift::reconcile_components($apply, $config) };
        my $died = $@;
        *{"OCP::Cmd::Apply::$_"} = $saved{$_} for @stubs;
        die $died if $died;
    });
    return { out => $out, err => $err, api => $api, apply => $apply, steps => \@steps };
}

sub secret_written { scalar grep { $_ eq 'Secret/hetzner-api-token-hetzner' } @{ $_[0]->calls('ensure') } }

subtest 'reconcile, robocop off: no robocop step, no token Secret, an old robocop removed' => sub {
    for my $m ('off', 'enabled off') {
        my $r = reconcile($MODE{$m}, objects => { in_cluster_robocop() });
        unlike $r->{err}, qr/died:/, "$m: ran" or diag $r->{err};
        is_deeply $r->{steps}, [], "$m: no robocop step";
        is secret_written($r->{api}), 0, "$m: no token Secret written";
        is_deeply $r->{api}->calls('delete'),
            [ 'Deployment/robocop', 'Secret/robocop-credentials', 'Secret/hetzner-api-token-hetzner' ],
            "$m: Deployment, credentials and token Secret removed, in that order";
        like $r->{out}, qr/^  \[ok\] Removed Deployment\/robocop: robocop does not run in this cluster \(ocp\.yaml\); the token stays in secrets\.yaml$/m,
            "$m: said on STDOUT";
        unlike $r->{err}, qr/\[WARN\] robocop runs/, "$m: no legacy [WARN]";
    }
};

subtest 'reconcile, robocop external: no Deployment, no token Secret, an old robocop removed' => sub {
    my $r = reconcile($MODE{external}, objects => { in_cluster_robocop() });
    unlike $r->{err}, qr/died:/, 'ran' or diag $r->{err};
    is_deeply $r->{steps}, [], 'no robocop step: nothing rolled out';
    is secret_written($r->{api}), 0, 'no token Secret written';
    ok !(grep { $_ eq 'Deployment/robocop' } @{ $r->{api}->calls('ensure') }), 'no Deployment written';
    is_deeply $r->{api}->calls('delete'),
        [ 'Deployment/robocop', 'Secret/robocop-credentials', 'Secret/hetzner-api-token-hetzner' ],
        'the in-cluster robocop removed';
    is scalar(() = $r->{out} =~ /^  \[ok\] Removed /mg), 3, 'one line each';
};

subtest 'reconcile, robocop external on a cluster that never had one: nothing to remove, nothing said' => sub {
    my $r = reconcile($MODE{external});
    unlike $r->{err}, qr/died:|\[!!\].*remove/i, 'ran, no removal failure';
    is scalar @{ $r->{api}->calls('delete') }, 3, 'each asked for';
    unlike $r->{out}, qr/Removed/, 'a 404 says nothing';
    is_deeply [ grep { /^remove / } @{ $r->{apply}{_failed_components} // [] } ], [], 'nothing counted';
};

subtest 'reconcile, robocop: true: the robocop step and the token Secret, as before' => sub {
    my $r = reconcile($MODE{cluster});
    unlike $r->{err}, qr/died:/, 'ran' or diag $r->{err};
    is_deeply $r->{steps}, [ 'robocop_step' ], 'the robocop step ran';
    is secret_written($r->{api}), 1, 'the token Secret written';
    is_deeply $r->{api}->calls('delete'), [], 'nothing removed';
};

subtest 'reconcile, no block + an old robocop: kept as cluster, the [WARN], nothing removed' => sub {
    my $r = reconcile(undef, objects => { in_cluster_robocop() });
    unlike $r->{err}, qr/died:/, 'ran' or diag $r->{err};
    is_deeply $r->{steps}, [ 'robocop_step' ], 'the robocop step ran';
    is secret_written($r->{api}), 1, 'the token Secret written';
    is_deeply $r->{api}->calls('delete'), [], 'nothing removed';
    like $r->{err}, $WARN, 'the [WARN] on STDERR';
    is scalar(() = $r->{err} =~ /\[WARN\] robocop runs/g), 1, 'once';
    ok((grep { $_ eq 'robocop block' } @{ $r->{apply}{_apply_warnings} }), 'counted');
};

subtest 'reconcile, no block + no robocop: off, nothing written, nothing removed, nothing said' => sub {
    my $r = reconcile(undef);
    unlike $r->{err}, qr/died:|\[WARN\] robocop/, 'ran, no [WARN]';
    is_deeply $r->{steps}, [], 'no robocop step';
    is secret_written($r->{api}), 0, 'no token Secret';
    is_deeply $r->{api}->calls('delete'), [], 'nothing removed: no block is not "off"';
};

# The fresh deploy, after the bootstrap: the same gate, the same removal.
sub deploy {
    my ($robocop, %o) = @_;
    my $config = config_with($robocop);
    my $api    = FakeApi->new(objects => $o{objects} // {});
    my $apply  = OCP::Cmd::Apply->new(command_chain => [ FakeOcp->new ]);
    my @steps;
    my ($out, $err) = capture(sub {
        no strict 'refs';
        no warnings qw( redefine once );
        local *OCP::Cmd::Apply::CR::record_control_planes = sub { () };
        local *OCP::Cmd::Apply::AMDGPU::step = sub { { failed => [] } };
        local *OCP::Cmd::Apply::_k8s_api     = sub { $api };
        local *OCP::Cmd::Apply::Deploy::robocop_step = sub {
            push @steps, 'robocop_step';
            return { state => 'ready', changed => 0 };
        };
        my @stubs = qw(
            _ensure_cluster_object _setup_registry _configure_registry_dns _setup_nfd
            _setup_gpu_operator _report_component _apply_cert_manager
            _wait_cert_manager_and_create_issuers _setup_cilium_gateway _setup_lb_ipam
            _migrate_legacy_nodes _ensure_cp_ocpnode
        );
        local *OCP::Cmd::Apply::_ensure_control_plane_ocpnodes = sub { () };
        my %saved = map { $_ => \&{"OCP::Cmd::Apply::$_"} } @stubs;
        *{"OCP::Cmd::Apply::$_"} = sub { 0 } for @stubs;
        eval { OCP::Cmd::Apply::Deploy::deploy($apply, { config => $config, api => $api,
            secrets => FakeSecrets->new, cp_name => 'police1', cp_ip => '1.2.3.4',
            provider => 'hetzner', ssh_key_path => '/nonexistent' }) };
        my $died = $@;
        *{"OCP::Cmd::Apply::$_"} = $saved{$_} for @stubs;
        die $died if $died;
    });
    return { out => $out, err => $err, api => $api, apply => $apply, steps => \@steps };
}

subtest 'fresh deploy: the robocop step and token Secret only in the cluster, removal when off/external' => sub {
    my %want = (                     # step, Secret, removed
        cluster  => [ $MODE{cluster},  1, 1, 0 ],
        external => [ $MODE{external}, 0, 0, 1 ],
        off      => [ $MODE{off},      0, 0, 1 ],
        'no block, old robocop' => [ undef, 1, 1, 0, 1 ],
        'no block, none'        => [ undef, 0, 0, 0 ],
    );
    for my $label (sort keys %want) {
        my ($robocop, $step, $secret, $removed, $old) = @{ $want{$label} };
        my $r = deploy($robocop, objects => { $old || $removed ? in_cluster_robocop() : () });
        unlike $r->{err}, qr/died:/, "$label: ran" or diag $r->{err};
        is scalar @{ $r->{steps} }, $step, "$label: robocop step " . ($step ? 'ran' : 'did not run');
        is secret_written($r->{api}), $secret, "$label: token Secret " . ($secret ? 'written' : 'not written');
        is scalar(() = $r->{out} =~ /^  \[ok\] Removed /mg), $removed ? 3 : 0,
            "$label: " . ($removed ? 'the in-cluster robocop removed' : 'nothing removed');
    }
};

# --- 4. robocop_step on unknown --------------------------------------------

subtest 'robocop_step: a Deployment that cannot be read with no block fails the step, writes nothing' => sub {
    my $api   = FakeApi->new(fail => { 'Deployment/robocop' => "403 Forbidden: deployments is forbidden\n" });
    my $apply = new_apply();
    my ($out, $err, $r) = capture(sub {
        OCP::Cmd::Apply::Deploy::robocop_step($apply, $api, config_with(undef), { secrets => FakeSecrets->new }) });
    is $r->{state}, 'failed', 'failed -- which the callers count';
    like $err, qr/^  \[!!\] robocop not checked: .*403 Forbidden.*\n       ocp\.yaml has no robocop: block; nothing was written or removed for robocop\n/m,
        'the cause on STDERR, and that nothing was touched';
    is_deeply $api->calls('ensure'), [], 'nothing written';
    is_deeply $api->calls('delete'), [], 'nothing removed';
    is $out, '', 'nothing on STDOUT';
};

subtest 'robocop_step_wanted / robocop_removal_wanted per mode' => sub {
    my @cases = (
        [ cluster       => $MODE{cluster},       {},                       1, 0 ],
        [ external      => $MODE{external},      {},                       0, 1 ],
        [ off           => $MODE{off},           {},                       0, 1 ],
        [ 'enabled off' => $MODE{'enabled off'}, {},                       0, 1 ],
        [ legacy        => undef,                { in_cluster_robocop() }, 1, 0 ],
        [ 'no block'    => undef,                {},                       0, 0 ],
        [ unreadable    => undef,                'fail',                   1, 0 ],
    );
    for my $c (@cases) {
        my ($label, $robocop, $objects, $step, $remove) = @$c;
        my $config = config_with($robocop);
        my $apply  = new_apply();
        my $api    = ref $objects ? FakeApi->new(objects => $objects)
                   : FakeApi->new(fail => { 'Deployment/robocop' => "500 Internal Server Error\n" });
        my ($o, $e, $got_step) = capture(sub {
            OCP::Cmd::Apply::Deploy::robocop_step_wanted($apply, $api, $config) });
        is $got_step, $step, "$label: robocop step " . ($step ? 'wanted' : 'not wanted');
        is OCP::Cmd::Apply::CR::robocop_removal_wanted($apply, $config), $remove,
            "$label: removal " . ($remove ? 'wanted' : 'not wanted');
    }
};

# --- 5. remove_robocop -----------------------------------------------------

subtest 'remove_robocop: a delete that fails is counted, the next is still tried' => sub {
    my $api = FakeApi->new(objects => { in_cluster_robocop() },
        fail => { 'Secret/robocop-credentials' => "403 Forbidden: secrets is forbidden\n" });
    my $apply = new_apply();
    my ($out, $err) = capture(sub { OCP::Cmd::Apply::CR::remove_robocop($apply, $api, config_with('false')) });
    is_deeply $api->calls('delete'),
        [ 'Deployment/robocop', 'Secret/robocop-credentials', 'Secret/hetzner-api-token-hetzner' ],
        'all three tried';
    like $err, qr/^  \[!!\] Could not remove Secret\/robocop-credentials: .*403 Forbidden.*$/m, 'the [!!] with the cause';
    unlike $err, qr/ at \S+ line \d+/, 'no Perl source location';
    is_deeply $apply->{_failed_components}, [ 'remove Secret/robocop-credentials' ], 'counted';
    like $out, qr/Removed Deployment\/robocop:/, 'the Deployment removed';
    like $out, qr/Removed Secret\/hetzner-api-token-hetzner:/, 'the token Secret removed after it';
    unlike $out, qr/Removed Secret\/robocop-credentials/, 'not claimed for the one that failed';
};

subtest 'remove_robocop, dry run: reads only, says "would remove"' => sub {
    my %objects = in_cluster_robocop();
    delete $objects{'Secret/robocop-credentials'};
    my $api = FakeApi->new(objects => \%objects,
        fail => { 'Secret/hetzner-api-token-hetzner' => "500 Internal Server Error\n" });
    my $apply = new_apply();
    my ($out, $err, @found) = capture(sub {
        OCP::Cmd::Apply::CR::remove_robocop($apply, $api, config_with('false'), dry_run => 1) });
    is_deeply $api->calls('delete'), [], 'nothing deleted';
    is_deeply $api->calls('get'),
        [ 'Deployment/robocop', 'Secret/robocop-credentials', 'Secret/hetzner-api-token-hetzner' ], 'each read';
    like $out, qr/^  \[robocop\] Deployment\/robocop is there\n          would remove it: robocop does not run in this cluster/m,
        'would remove the Deployment';
    unlike $out, qr/robocop-credentials/, 'an absent one says nothing';
    like $err, qr/^  \[!!\] Secret\/hetzner-api-token-hetzner not checked: .*500/m, 'a failed read is said';
    is $found[0], 'remove Deployment/robocop', 'one action';
    is $found[1]{kind}, 'error', 'one read that could not be checked';
    is scalar @found, 2, 'and nothing else';
    is_deeply $apply->{_failed_components} // [], [], 'a dry run counts no failure';
};

# --- 6. local_token ---------------------------------------------------------

subtest 'OCP::Provider->local_token: hetzner-default only' => sub {
    my $default = { metadata => { name => 'hetzner-default' }, spec => { type => 'hetzner' } };
    my $added   = { metadata => { name => 'other-project' },   spec => { type => 'hetzner' } };
    my $ssh     = { metadata => { name => 'hetzner-default' }, spec => { type => 'ssh' } };
    is_deeply [ OCP::Provider->local_token($default, FakeSecrets->new) ],
        [ token => $TOKEN ], 'hetzner-default: the local token';
    my $asked = 0;
    is_deeply [ OCP::Provider->local_token($added,
        sub { $asked++; FakeSecrets->new }) ], [], 'a provider from ocp provider add: none (k181)';
    is $asked, 0, 'and the secrets were not even opened';
    is_deeply [ OCP::Provider->local_token($ssh, FakeSecrets->new) ], [], 'not hetzner: none';
    is_deeply [ OCP::Provider->local_token($default, sub { FakeSecrets->new }) ],
        [ token => $TOKEN ], 'a code ref for the secrets: called for hetzner-default';
    is_deeply [ OCP::Provider->local_token($default, sub { die "no secrets.yaml\n" }) ],
        [], 'no token to read: none, no death';
    ok !OCP::Cmd::Apply::CR->can('local_provider_token'),
        'Apply::CR forwards no local_provider_token: the rule has one home (k486)';
};

subtest 'cli_reconcile_workers hands from_cr the local token for hetzner-default only' => sub {
    my %seen;
    my $api = FakeApi->new(objects => {
        'OCPNode/w1' => { metadata => { name => 'w1' }, spec => { role => 'worker', providerRef => 'hetzner-default' } },
        'OCPNode/w2' => { metadata => { name => 'w2' }, spec => { role => 'worker', providerRef => 'added' } },
        'OCPNodeProvider/hetzner-default' => { metadata => { name => 'hetzner-default' }, spec => { type => 'hetzner' } },
        'OCPNodeProvider/added'           => { metadata => { name => 'added' },           spec => { type => 'hetzner' } },
    });
    no warnings 'redefine';
    local *OCP::Provider::from_cr = sub {
        my ($class, $cr, %o) = @_;
        $seen{ $cr->{metadata}{name} } = $o{token};
        die "stop here\n";
    };
    local *OCP::SSH::new = sub { bless {}, 'OCP::SSH' };
    local *OCP::SSH::run = sub { { stdout => "K10token\n" } };
    my $config = config_with('false');
    capture(sub { OCP::Cmd::Apply::CR::cli_reconcile_workers(new_apply(), $api, $config, [ 'w1', 'w2' ],
        { ssh_key_path => '/nonexistent', cp_ip => undef, secrets => FakeSecrets->new }) });
    is $seen{'hetzner-default'}, $TOKEN, 'hetzner-default: the local token';
    ok exists $seen{added} && !defined $seen{added}, 'a provider from ocp provider add: none';
};

# --- 7. the amd64 warning -----------------------------------------------------

subtest 'robocop_arch_warning: only for a robocop in the cluster' => sub {
    my $arm_cp = { metadata => { name => 'police1', labels => {
        'kubernetes.io/arch' => 'arm64', 'node-role.kubernetes.io/control-plane' => 'true' } } };
    no warnings 'redefine';
    local *FakeApi::list = sub { FakeList->new([ $arm_cp ]) };
    my $warn = sub {
        my ($robocop, $mode) = @_;
        my $apply = new_apply();
        $apply->{_robocop_mode} = $mode if $mode;
        return OCP::Cmd::Apply::Health::robocop_arch_warning($apply, FakeApi->new, config_with($robocop));
    };
    like $warn->('true'), qr/amd64 only/, 'robocop: true on an arm64 control plane: warned';
    is $warn->('{ run: external }'), undef, 'external: no pod to schedule, no warning';
    is $warn->('false'), undef, 'off: none';
    is $warn->(undef), undef, 'no block, no old robocop: none';
    like $warn->(undef, 'legacy'), qr/amd64 only/, 'no block, the old robocop kept: warned';
};

done_testing;
