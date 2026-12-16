#!/usr/bin/env perl
# karr k482 -- ocp init asks where robocop runs.
#
# Claims:
#   1. --robocop none|cluster|external writes the robocop: block of a new
#      ocp.yaml: none writes no block (off, as an ocp.yaml without one means),
#      cluster `robocop: true`, external `robocop: { run: external }`; without
#      the flag and without the question there is no block.
#   2. --robocop with another value is refused naming the three, before
#      anything is written; with an ocp.yaml that init keeps (no --force) it is
#      refused as well -- init never changes a kept ocp.yaml -- and the file is
#      left as it was; with --force the new file gets the block.
#   3. The --hetzner question: at a terminal, the list none/cluster/external
#      with none the default -- Enter, a closed STDIN or an answer not on the
#      list keep it; a number or the value picks. No terminal, nothing asked.
#      In a full `ocp init --hetzner` the answer lands in ocp.yaml; --robocop
#      given, nothing is asked.
#
# Network-free: --nopassword, the token from HETZNER_API_TOKEN, the Hetzner
# catalogue step stubbed.

use strict;
use warnings;
use Test::More;

use Cwd qw( getcwd );
use File::Temp qw( tempdir );
use FindBin;
use Path::Tiny qw( path );
use YAML::XS ();
use JSON::MaybeXS ();

use lib 'lib';

use OCP;
use OCP::Cmd::Init;
use OCP::Config;

local @ARGV = ();
my $ocp = OCP->new;

my $BIN = "$FindBin::Bin/../bin/ocp";
my $LIB = "$FindBin::Bin/../lib";

sub _have { my ($cmd) = @_; return !system("command -v $cmd >/dev/null 2>&1") }

# bin/ocp init --nopassword --nogit @args in $dir (a fresh one by default).
sub run_init {
    my ($dir, @args) = @_;
    $dir //= path(tempdir(CLEANUP => 1));
    my $cwd = getcwd();
    local $ENV{HETZNER_API_TOKEN} = '';
    chdir $dir or die "chdir: $!";
    my $out = `$^X -I'$LIB' '$BIN' init --nopassword --nogit @args 2>&1 </dev/null`;
    my $rc  = $? >> 8;
    chdir $cwd or die "chdir back: $!";
    return ($rc, $out, $dir);
}

sub spec_of { YAML::XS::LoadFile($_[0]->child('ocp.yaml')->stringify) }

subtest '--robocop writes the block of a new ocp.yaml' => sub {
    plan skip_all => 'needs ssh-keygen' unless _have('ssh-keygen');

    my ($rc, $out, $dir) = run_init(undef, '--name', 'k482');
    is $rc, 0, 'no flag: exit 0' or diag $out;
    ok !exists spec_of($dir)->{robocop}, 'no flag: no robocop block';

    ($rc, $out, $dir) = run_init(undef, '--robocop', 'none');
    is $rc, 0, 'none: exit 0' or diag $out;
    ok !exists spec_of($dir)->{robocop}, 'none: no robocop block';

    ($rc, $out, $dir) = run_init(undef, '--robocop', 'cluster');
    is $rc, 0, 'cluster: exit 0' or diag $out;
    my $spec = spec_of($dir);
    ok JSON::MaybeXS::is_bool($spec->{robocop}) && $spec->{robocop}, 'cluster: robocop: true';
    like $dir->child('ocp.yaml')->slurp, qr/^robocop: true$/m, 'cluster: written as true';
    ok(OCP::Config->new(file => $dir->child('ocp.yaml')->stringify)->robocop_in_cluster,
        'cluster: Config reads it as in the cluster');

    ($rc, $out, $dir) = run_init(undef, '--robocop', 'external');
    is $rc, 0, 'external: exit 0' or diag $out;
    is_deeply spec_of($dir)->{robocop}, { run => 'external' }, 'external: robocop: { run: external }';
    ok(OCP::Config->new(file => $dir->child('ocp.yaml')->stringify)->robocop_external,
        'external: Config reads it as external');
    is spec_of($dir)->{name}, path($dir)->realpath->basename, 'the rest of the spec is as write_spec wrote it';
};

subtest '--robocop refused: another value, or an ocp.yaml init keeps' => sub {
    plan skip_all => 'needs ssh-keygen' unless _have('ssh-keygen');

    my ($rc, $out, $dir) = run_init(undef, '--robocop', 'yes');
    is $rc, 1, 'another value: exit 1';
    like $out, qr/Unknown robocop place 'yes'/, 'names the value';
    like $out, qr/none.*cluster.*external/s, 'and the three';
    ok !-e $dir->child('ocp.yaml'), 'nothing written';

    $dir = path(tempdir(CLEANUP => 1));
    $dir->child('ocp.yaml')->spew("name: kept\ncontrol_planes:\n  provider: hetzner\n");
    ($rc, $out) = run_init($dir, '--robocop', 'external');
    is $rc, 1, 'kept ocp.yaml: exit 1';
    like $out, qr/--robocop: ocp\.yaml exists and init keeps it, so the flag would be\nignored\. Nothing was done\./,
        'refused, saying why';
    is $dir->child('ocp.yaml')->slurp, "name: kept\ncontrol_planes:\n  provider: hetzner\n", 'the file as it was';
    ok !-e $dir->child('.gitignore'), 'nothing else done either';

    ($rc, $out) = run_init($dir, '--force', '--robocop', 'external');
    is $rc, 0, '--force: exit 0' or diag $out;
    is_deeply spec_of($dir)->{robocop}, { run => 'external' }, '--force: the new file has the block';
};

# The question alone, against a scripted STDIN.
sub ask {
    my ($input, %o) = @_;
    my $init = OCP::Cmd::Init->new(_interactive => $o{interactive} // 1);
    my ($out, $err) = ('', '');
    {
        open my $in, '<', \$input or die;
        open my $o, '>', \$out or die;
        open my $e, '>', \$err or die;
        local *STDIN  = $in;
        local *STDOUT = $o;
        local *STDERR = $e;
        $init->_prompt_robocop;
    }
    return ($init->_robocop_place, $out, $err);
}

subtest 'the question: none by default, a number or the value picks' => sub {
    my ($place, $out, $err) = ask("\n");
    is $place, 'none', 'Enter keeps none';
    like $out, qr/Recommended with Hetzner/, 'says robocop is recommended with Hetzner';
    is_deeply [ $out =~ /^\s+\d+\) (\S+)/mg ], [qw( none cluster external )], 'offers the three, none first';
    like $out, qr/^\s+1\) none .*\[default\]$/m, 'none is the default';
    like $out, qr/^Choice \[none\]: /m, 'the prompt shows it';
    is $err, '', 'nothing on STDERR';

    is +(ask("2\n"))[0],        'cluster',  '2 picks cluster';
    is +(ask("external\n"))[0], 'external', 'the value picks external';
    is +(ask("bogus\n"))[0],    'none',     'an answer not on the list keeps none';
    is +(ask(''))[0],           'none',     'a closed STDIN keeps none';

    ($place, $out) = ask("external\n", interactive => 0);
    is $place, undef, 'no terminal: nothing chosen';
    is $out, '', 'and nothing asked';
};

subtest 'ocp init --hetzner: the answer lands in ocp.yaml; --robocop asks nothing' => sub {
    plan skip_all => 'needs ssh-keygen' unless _have('ssh-keygen');

    my $full = sub {
        my ($input, %opt) = @_;
        my $dir = path(tempdir(CLEANUP => 1));
        my $cwd = getcwd();
        local $ENV{HETZNER_API_TOKEN} = 'hz-token-k482-init';
        my $init = OCP::Cmd::Init->new(
            hetzner => 1, nopassword => 1, nogit => 1, _interactive => 1, %opt,
            command_chain => [ $ocp ],
        );
        my ($out, $err) = ('', '');
        my $ok;
        {
            no warnings 'redefine';
            local *OCP::Cmd::Init::_prompt_hetzner_control_plane = sub { };
            open my $in, '<', \$input or die;
            open my $o, '>', \$out or die;
            open my $e, '>', \$err or die;
            local *STDIN  = $in;
            local *STDOUT = $o;
            local *STDERR = $e;
            chdir $dir or die;
            $ok = eval { $init->execute([], []); 1 };
            chdir $cwd or die;
        }
        diag $@ unless $ok;
        return ($dir, $out);
    };

    my ($dir, $out) = $full->("3\n");
    is_deeply spec_of($dir)->{robocop}, { run => 'external' }, 'answer 3: robocop: { run: external }';
    like $out, qr/\[ok\] robocop: external$/m, 'said so';

    ($dir, $out) = $full->("\n");
    ok !exists spec_of($dir)->{robocop}, 'Enter: no block';

    ($dir, $out) = $full->("3\n", robocop => 'cluster');
    unlike $out, qr/Where should robocop run/, '--robocop given: not asked';
    ok spec_of($dir)->{robocop}, '--robocop cluster: robocop: true';
};

done_testing;
