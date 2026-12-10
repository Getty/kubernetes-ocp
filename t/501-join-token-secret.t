#!/usr/bin/env perl
# karr k501 -- the RKE2/K3s join token in secrets.yaml, so a cluster survives
# the loss of its first control plane.
#
# The claims:
#
#   * join_token / set_join_token round-trip the token through secrets.yaml,
#     encrypted: the file never carries it in plain text, a second
#     OCP::Secrets on the same directory reads it back
#   * no secrets.yaml, or one without the key: join_token is undef
#   * set_join_token keeps every other entry (the Hetzner token), creates
#     secrets.yaml when there is none, replaces a different stored token, and
#     leaves the file byte for byte alone when it holds this token already
#     (returns 0 then, 1 when it wrote)
#   * an undefined, empty, multi-line or reference value is refused, nothing
#     written
#   * the token is masked in what OCP prints once the process holds it
#     (OCP::ErrorLine, k398)
#   * the commands that decrypt and rewrite secrets.yaml -- ocp keys
#     recipients add / ls / rm -- never put it on STDOUT or STDERR; rm's
#     rotation hint names the key join_token, not its value
#
# Network-free and cluster-free; age keys and SOPS files are real.

use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Path::Tiny qw(path);
use Cwd qw(getcwd);
use FindBin;

use Crypt::Age;
use File::SOPS;
use OCP;
use OCP::ErrorLine ();
use OCP::Keys;
use OCP::Secrets;

local @ARGV = ();
my $ocp = OCP->new;

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{HETZNER_API_TOKEN};

my $BIN = "$FindBin::Bin/../bin/ocp";
my $LIB = "$FindBin::Bin/../lib";

# The shape RKE2 writes to server/token, and OCP's own 48-character form.
my $TOKEN = 'K10' . ('3f9a' x 16) . '::server:' . ('c0de' x 8);
my $SHORT = 'Jt0kenAbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef';

sub project {
    my $dir = path(tempdir(CLEANUP => 1));
    my $secrets = OCP::Secrets->new(project_dir => $dir, ocp => $ocp);
    $secrets->generate_age_key;
    $dir->child('ocp.yaml')->spew("name: t\ncontrol_planes:\n  provider: local\n");
    return ($dir, $secrets);
}

subtest 'no secrets.yaml: undef, then the first set creates it' => sub {
    my ($dir, $secrets) = project();
    ok !$secrets->has_secrets_file, 'no secrets.yaml yet';
    is $secrets->join_token, undef, 'join_token is undef';

    is $secrets->set_join_token($TOKEN), 1, 'set_join_token writes (1)';
    ok $secrets->has_secrets_file, 'secrets.yaml created';

    my $raw = $secrets->secrets_file->slurp;
    like $raw, qr/^sops:/m, 'SOPS-encrypted';
    unlike $raw, qr/\Q$TOKEN\E/, 'the token is not in it in plain text';
    like $raw, qr/^join_token: ENC\[/m, 'stored under join_token, encrypted';

    is $secrets->join_token, $TOKEN, 'round trip';
    is(OCP::Secrets->new(project_dir => $dir, ocp => $ocp)->join_token, $TOKEN,
        'a second OCP::Secrets reads it back from the file');
    is_deeply $secrets->read_all_secrets, { join_token => $TOKEN }, 'nothing else added';
};

subtest 'an existing secrets.yaml: other entries kept, same token not rewritten' => sub {
    my ($dir, $secrets) = project();
    $secrets->create_secrets(hetzner_token => 'hz-token-0123456789');
    is $secrets->join_token, undef, 'a secrets.yaml without the key: undef';

    is $secrets->set_join_token($SHORT), 1, 'stored';
    is_deeply $secrets->read_all_secrets,
        { hetzner_token => 'hz-token-0123456789', join_token => $SHORT },
        'the Hetzner token is still there';

    my $before = $secrets->secrets_file->slurp_raw;
    is $secrets->set_join_token($SHORT), 0, 'the same token again: 0';
    is $secrets->secrets_file->slurp_raw, $before, 'and secrets.yaml is byte for byte the same';

    is $secrets->set_join_token($TOKEN), 1, 'a different token: written';
    is $secrets->join_token, $TOKEN, 'and replaces the old one';
    is $secrets->hetzner_token, 'hz-token-0123456789', 'Hetzner token untouched';
};

subtest 'bad values are refused, nothing written' => sub {
    my ($dir, $secrets) = project();
    $secrets->set_join_token($SHORT);
    my $before = $secrets->secrets_file->slurp_raw;

    for my $case (
        [ undef,            'undef'      ],
        [ '',               'empty'      ],
        [ "   ",            'blank'      ],
        [ "$SHORT\n",       'a newline'  ],
        [ "a\rb-0123456789", 'a CR'      ],
        [ [ $SHORT ],       'a reference' ],
    ) {
        my ($value, $what) = @$case;
        ok !eval { $secrets->set_join_token($value); 1 }, "$what is refused";
        like $@, qr/set_join_token/, '... naming the method';
    }
    is $secrets->secrets_file->slurp_raw, $before, 'secrets.yaml untouched';
    is $secrets->join_token, $SHORT, 'the stored token stands';
};

subtest 'the token read from secrets.yaml is masked in what OCP prints' => sub {
    # Written behind the API's back, so only the read can register it.
    my $unread = 'NeverSeenBefore-' . ('9b' x 20);
    my ($dir, $secrets) = project();
    $secrets->create_secrets(join_token => $unread);

    like OCP::ErrorLine::mask_secrets("token=$unread"), qr/\Q$unread\E/,
        'not masked before the process read it';
    is $secrets->join_token, $unread, 'read';
    is OCP::ErrorLine::mask_secrets("token=$unread"), 'token=********',
        'masked once join_token returned it';
};

# --- the commands that decrypt and rewrite secrets.yaml -------------------------

sub ocp_in {
    my ($dir, @args) = @_;
    my $cwd = getcwd();
    chdir $dir or die $!;
    my $err = path(tempdir(CLEANUP => 1))->child('err');
    my $out = `$^X -I'$LIB' '$BIN' @args 2>'$err' </dev/null`;
    my $rc  = $? >> 8;
    chdir $cwd or die $!;
    return ($rc, $out, $err->slurp);
}

subtest 'ocp keys recipients add / ls / rm never print the token' => sub {
    my ($dir, $secrets) = project();
    $secrets->create_secrets(hetzner_token => 'hz-token-0123456789');
    $secrets->set_join_token($TOKEN);
    $secrets->save_kubeconfig("apiVersion: v1\nkind: Config\n");
    OCP::Keys->new(project_dir => $dir, ocp => $ocp)->add_key(
        name => 'admin-ssh', type => 'ssh_ed25519', purpose => 'admin',
        private => "PRIVATE\n", public => 'ssh-ed25519 AAAA admin', pin2 => '1234');

    my ($leit_pub, $leit_sec) = Crypt::Age->generate_keypair;

    for my $args ([ qw(keys recipients add), $leit_pub ],
                  [ qw(keys recipients ls) ],
                  [ qw(keys recipients rm), $leit_pub ]) {
        my ($rc, $out, $err) = ocp_in($dir, @$args);
        my $cmd = join ' ', @$args[0 .. 2];
        is $rc, 0, "$cmd exits 0" or diag $err;
        unlike $out, qr/\Q$TOKEN\E/, "$cmd: not on STDOUT";
        unlike $err, qr/\Q$TOKEN\E/, "$cmd: not on STDERR";
        if ($args->[2] eq 'rm') {
            like $err, qr/secrets\.yaml:.*\bjoin_token\b/, 'rm: the rotation hint names join_token';
            like $err, qr/join_token: lets any machine join the cluster/,
                'and says what it opens';
        }
    }

    is(OCP::Secrets->new(project_dir => $dir, ocp => $ocp)->join_token, $TOKEN,
        'the token survived both re-encryptions');
};

done_testing;
