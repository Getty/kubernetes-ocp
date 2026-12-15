#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;

use lib 'lib';

#
# OCP::Provider->local_token -- the one home of the k482/k181 token rule.
#
# The token from the local secrets.yaml stands in for the token Secret of the
# hetzner-default OCPNodeProvider only -- the CR ocp apply derives from that
# same secrets.yaml -- never for a CR from `ocp provider add`, which may hold
# another project's token (k181). ocp apply, ocp node add|rm and ocp status
# all take it from here (k486), and ocp status must not load Rex for it.
#

use OCP::Provider;

package FakeSecrets {
    sub new           { my ( $c, %a ) = @_; bless {%a}, $c }
    sub hetzner_token { $_[0]{token} }
}

my $TOKEN = 'tok-local';

sub cr {
    my ( $name, $type ) = @_;
    return {
        metadata => { name => $name },
        spec     => { defined $type ? ( type => $type ) : () },
    };
}

my $default = cr( 'hetzner-default', 'hetzner' );

is_deeply [ OCP::Provider->local_token( $default, FakeSecrets->new( token => $TOKEN ) ) ],
    [ token => $TOKEN ], 'hetzner-default, an OCP::Secrets: the local token';

{
    my $asked = 0;
    is_deeply [ OCP::Provider->local_token( $default,
        sub { $asked++; FakeSecrets->new( token => $TOKEN ) } ) ],
        [ token => $TOKEN ], 'hetzner-default, a code ref: the local token';
    is $asked, 1, 'the code ref is called once';
}

for my $case (
    [ cr( 'other-project',   'hetzner' ), 'a hetzner CR from ocp provider add (k181)' ],
    [ cr( 'hetzner-default', 'ssh' ),     'named hetzner-default, but not hetzner' ],
    [ cr( 'ssh-default',     'ssh' ),     'an ssh provider' ],
    [ cr( 'hetzner-default', undef ),     'no spec.type' ],
    [ {},                                  'no metadata, no spec' ],
) {
    my ( $cr, $what ) = @$case;
    my $asked = 0;
    is_deeply [ OCP::Provider->local_token( $cr,
        sub { $asked++; FakeSecrets->new( token => $TOKEN ) } ) ], [], $what.': none';
    is $asked, 0, $what.': secrets.yaml not even opened';
}

is_deeply [ OCP::Provider->local_token( $default, undef ) ], [], 'no secrets handed in: none';
is_deeply [ OCP::Provider->local_token( $default, FakeSecrets->new( token => '' ) ) ], [],
    'an empty token: none';
is_deeply [ OCP::Provider->local_token( $default, FakeSecrets->new ) ], [], 'no token: none';
is_deeply [ OCP::Provider->local_token( $default, sub { die "no secrets.yaml\n" } ) ], [],
    'building the secrets dies: none, no death';

# The factory takes the Secrets from its caller and loads none of the CLI's
# Rex side: ocp status calls it (t/391, t/395).
ok !exists $INC{'Rex.pm'},         'OCP::Provider loaded no Rex';
ok !exists $INC{'OCP/Rex.pm'},     'nor OCP::Rex';
ok !exists $INC{'OCP/Secrets.pm'}, 'nor OCP::Secrets';

done_testing;
