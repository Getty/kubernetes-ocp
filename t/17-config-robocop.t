use strict; use warnings; use Test::More;
use Path::Tiny;
use OCP;
use OCP::Config;

local @ARGV = ();
my $ocp = OCP->new;

my $tmp = Path::Tiny->tempdir;

subtest 'explicit robocop: true' => sub {
    my $f = $tmp->child('ocp1.yaml');
    $ocp->dump_file($f->stringify, {
        name     => 'test',
        robocop  => 1,
        control_planes => { provider => 'ssh', host => '1.2.3.4' },
    });
    my $cfg = OCP::Config->new(file => $f->stringify, ocp => $ocp);
    ok $cfg->robocop_enabled, 'explicit true';
};

subtest 'explicit robocop: false' => sub {
    my $f = $tmp->child('ocp2.yaml');
    $ocp->dump_file($f->stringify, {
        name     => 'test',
        robocop  => 0,
        control_planes => { provider => 'hetzner', location => 'fsn1', server_type => 'cx32' },
    });
    my $cfg = OCP::Config->new(file => $f->stringify, ocp => $ocp);
    ok !$cfg->robocop_enabled, 'explicit false with a hetzner provider: off';
};

# k482 REPLACES the claim "a hetzner provider turns robocop on" (ADR
# 0001's auto-on): robocop runs only where ocp.yaml asks for it, so a hetzner
# ocp.yaml without a robocop: block keeps it off.
subtest 'hetzner provider without a robocop: block stays off' => sub {
    my $f = $tmp->child('ocp3.yaml');
    $ocp->dump_file($f->stringify, {
        name          => 'test',
        control_planes => { provider => 'hetzner', location => 'fsn1', server_type => 'cx32' },
    });
    my $cfg = OCP::Config->new(file => $f->stringify, ocp => $ocp);
    ok !$cfg->robocop_enabled, 'hetzner alone does not turn robocop on';
    is $cfg->robocop_run, undef, 'robocop_run: undef';
};

subtest 'default off for ssh-only' => sub {
    my $f = $tmp->child('ocp4.yaml');
    $ocp->dump_file($f->stringify, {
        name          => 'test',
        control_planes => { provider => 'ssh', host => '1.2.3.4' },
    });
    my $cfg = OCP::Config->new(file => $f->stringify, ocp => $ocp);
    ok !$cfg->robocop_enabled, 'ssh-only stays off';
};

done_testing;
