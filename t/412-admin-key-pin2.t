#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use Path::Tiny qw( path );

use OCP;
use OCP::Secrets;
use OCP::Keys;

# k412: OCP::Keys::add_key refuses an admin key without a PIN2, so no caller
# can store one under the age layer alone while its purpose says admin (the
# shape the PIN2 "0" bug left behind, k390). Before k412 only
# OCP::Password::prompt_new_pin stood in the way; add_key itself took it.
# Automation keys stay age-only.

delete local $ENV{SOPS_AGE_KEY_FILE};

local @ARGV = ();
my $ocp = OCP->new;

my $PIN2 = 'pin2-k412';
my $PEM  = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAk412\n-----END OPENSSH PRIVATE KEY-----\n";

sub project {
    my $dir = path(tempdir(CLEANUP => 1));
    OCP::Secrets->new(project_dir => $dir, ocp => $ocp)->generate_age_key;
    return ($dir, OCP::Keys->new(project_dir => $dir, ocp => $ocp));
}

sub admin {
    my ($keys, %o) = @_;
    return $keys->add_key(name => 'admin-k412', type => 'ssh_ed25519', purpose => 'admin',
        private => $PEM, public => 'ssh-ed25519 AAAAadmin k412', %o);
}

for my $case ([ 'no pin2', () ], [ 'pin2 undef', pin2 => undef ], [ 'pin2 empty', pin2 => '' ]) {
    my ($label, @pin) = @$case;

    subtest "admin key, $label, no keys.yaml yet: refused, nothing written" => sub {
        my ($dir, $keys) = project();
        my $ok = eval { admin($keys, @pin); 1 };
        ok(!$ok, 'add_key croaks');
        like($@, qr/\Aadmin key needs a PIN2 at /, 'with "admin key needs a PIN2"');
        ok(!-e $dir->child('keys.yaml'), 'no keys.yaml written');
    };

    subtest "admin key, $label, keys.yaml present: refused, file untouched" => sub {
        my ($dir, $keys) = project();
        $keys->add_key(name => 'robo-k412', type => 'ssh_ed25519', purpose => 'automation',
            private => "ROBO k412\n", public => 'ssh-ed25519 AAAArobo k412');
        my $before = $dir->child('keys.yaml')->slurp_raw;

        ok(!eval { admin($keys, @pin); 1 }, 'add_key croaks');
        like($@, qr/\Aadmin key needs a PIN2 at /, 'with "admin key needs a PIN2"');
        is($dir->child('keys.yaml')->slurp_raw, $before, 'keys.yaml byte for byte as before');
        is($keys->get_key('admin-k412'), undef, 'no admin entry');
    };
}

subtest 'admin key with a PIN2: stored under age + PIN2' => sub {
    my ($dir, $keys) = project();
    ok(admin($keys, pin2 => $PIN2), 'add_key returns true');
    is($keys->get_key('admin-k412')->{purpose}, 'admin', 'stored as admin');
    is($keys->has_pin2_layer('admin-k412'), 1, 'private half carries the PIN2 layer');
    is($keys->decrypt_key('admin-k412', $PIN2)->{private}, $PEM, 'opens with the PIN2');
};

subtest 'admin key with PIN2 "0": a PIN2, stored (k390)' => sub {
    my ($dir, $keys) = project();
    ok(admin($keys, pin2 => '0'), 'add_key returns true');
    is($keys->has_pin2_layer('admin-k412'), 1, 'private half carries the PIN2 layer');
};

subtest 'automation key without a PIN2: stored age-only' => sub {
    my ($dir, $keys) = project();
    ok($keys->add_key(name => 'robo-k412', type => 'ssh_ed25519', purpose => 'automation',
        private => $PEM, public => 'ssh-ed25519 AAAArobo k412'), 'add_key returns true');
    is($keys->get_key('robo-k412')->{purpose}, 'automation', 'stored as automation');
    is($keys->has_pin2_layer('robo-k412'), 0, 'age layer only');
    is($keys->decrypt_key('robo-k412')->{private}, $PEM, 'opens without a PIN2');
};

done_testing;
