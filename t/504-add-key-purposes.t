#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use Path::Tiny qw( path );

use OCP;
use OCP::Secrets;
use OCP::Keys;

# k504: OCP::Keys::add_key and the readers/writers after it (decrypt_key,
# update_key) agree on how a key's private half is layered, for every
# purpose add_key takes. decrypt_key and update_key layer by purpose:
# automation age only, every other purpose age + PIN2. Before k504 add_key
# layered by whether a pin2 was passed instead: a purpose 'general' key
# (the default) went in age-only and then could not be opened, and an
# automation key given a pin2 went in under a PIN2 layer decrypt_key never
# peels. add_key now takes admin (with a PIN2) and automation (age only, a
# pin2 ignored) and refuses every other purpose, writing nothing.

delete local $ENV{SOPS_AGE_KEY_FILE};

local @ARGV = ();
my $ocp = OCP->new;

my $PIN2 = 'pin2-k504';
my $PEM  = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAk504\n-----END OPENSSH PRIVATE KEY-----\n";
my $PEM2 = "-----BEGIN OPENSSH PRIVATE KEY-----\nBBBBk504\n-----END OPENSSH PRIVATE KEY-----\n";

sub project {
    my $dir = path(tempdir(CLEANUP => 1));
    OCP::Secrets->new(project_dir => $dir, ocp => $ocp)->generate_age_key;
    return ($dir, OCP::Keys->new(project_dir => $dir, ocp => $ocp));
}

# [ label, purpose, pin2 add_key gets, pin2 the readers need ]
for my $case (
    [ 'automation, no pin2',   'automation', undef, undef ],
    [ 'automation, with pin2', 'automation', $PIN2, undef ],
    [ 'admin, with pin2',      'admin',      $PIN2, $PIN2 ],
) {
    my ($label, $purpose, $add_pin, $read_pin) = @$case;

    subtest "$label: decrypt_key and update_key open what add_key stored" => sub {
        my ($dir, $keys) = project();
        ok(eval {
            $keys->add_key(name => 'k504', type => 'ssh_ed25519', purpose => $purpose,
                private => $PEM, public => 'ssh-ed25519 AAAAk504',
                (defined $add_pin ? (pin2 => $add_pin) : ()));
            1
        }, 'add_key takes it') or diag $@;

        my $got = eval { $keys->decrypt_key('k504', $read_pin) };
        is($got && $got->{private}, $PEM, 'decrypt_key opens it as stored') or diag $@;

        ok(eval {
            $keys->update_key('k504', private => $PEM2,
                (defined $read_pin ? (pin2 => $read_pin) : ()));
            1
        }, 'update_key rewrites the private half') or diag $@;
        my $again = eval { $keys->decrypt_key('k504', $read_pin) };
        is($again && $again->{private}, $PEM2, 'decrypt_key opens the update') or diag $@;
    };
}

for my $case (
    [ 'no purpose',          () ],
    [ "purpose 'general'",   purpose => 'general' ],
    [ "purpose 'operator'",  purpose => 'operator' ],
    [ "purpose 'dev'",       purpose => 'dev' ],
    [ 'empty purpose',       purpose => '' ],
) {
    my ($label, @purpose) = @$case;

    for my $pin ([ 'without pin2' ], [ 'with pin2', pin2 => $PIN2 ]) {
        my ($pin_label, @pin) = @$pin;

        subtest "$label, $pin_label: refused, nothing written" => sub {
            my ($dir, $keys) = project();
            ok(!eval {
                $keys->add_key(name => 'k504', type => 'ssh_ed25519', @purpose,
                    private => $PEM, public => 'ssh-ed25519 AAAAk504', @pin);
                1
            }, 'add_key croaks');
            like($@, qr/\AOCP::Keys->add_key: purpose must be admin or automation, not /,
                'naming the purposes it takes');
            ok(!-e $dir->child('keys.yaml'), 'no keys.yaml written');
        };
    }
}

subtest 'a refused purpose leaves an existing keys.yaml untouched' => sub {
    my ($dir, $keys) = project();
    $keys->add_key(name => 'robo-k504', type => 'ssh_ed25519', purpose => 'automation',
        private => "ROBO k504\n", public => 'ssh-ed25519 AAAArobo k504');
    my $before = $dir->child('keys.yaml')->slurp_raw;

    ok(!eval {
        $keys->add_key(name => 'k504', type => 'ssh_ed25519', purpose => 'general',
            private => $PEM, pin2 => $PIN2);
        1
    }, 'add_key croaks');
    is($dir->child('keys.yaml')->slurp_raw, $before, 'keys.yaml byte for byte as before');
    is($keys->get_key('k504'), undef, 'no entry');
};

done_testing;
