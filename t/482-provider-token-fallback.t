#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use JSON::MaybeXS ();
use MIME::Base64 qw( encode_base64 );
use Scalar::Util qw( blessed );

use lib 'lib';

#
# OCP::Provider->from_cr's token fallback -- k482.
#
# The token Secret a hetzner OCPNodeProvider references is in the cluster only
# while robocop runs there. Otherwise the CLI hands in the token it decrypted
# from secrets.yaml. The rule this file holds from_cr to:
#
#   * a Secret that is there always wins over a handed-in token;
#   * only a 404 on the Secret read lets the handed-in token stand in;
#   * a 404 without a token dies as before, with the API's own error;
#   * any other failed read (a 500 here) dies with its cause, token or not --
#     it says nothing about whether the Secret exists.
#
# The client is a REAL Kubernetes::REST with only the HTTP call faked (the
# reason is at the top of t/16-node.t), so the 404 is the APIError the real
# client throws, not a string a double made up.
#

package MockResponse {
    sub new     { my ( $c, %a ) = @_; bless {%a}, $c }
    sub status  { $_[0]{status} }
    sub content { $_[0]{content} }
    sub headers { {} }
}

package MockTransport {
    my $JSON = JSON::MaybeXS->new( utf8 => 1, canonical => 1, convert_blessed => 1 );

    sub new { my ( $c, %a ) = @_; bless {%a}, $c }

    sub call {
        my ( $self, $req ) = @_;
        my $api = $self->{api};
        ( my $path = $req->url ) =~ s{^https?://[^/]+}{};
        push @{ $api->requests }, $req->method.' '.$path;

        my ( $status, $struct ) =
            $path =~ m{^/api/v1/namespaces/[^/]+/secrets/([^/]+)$}
          ? $api->secret_answer->($1)
          : ( 404, { kind => 'Status', message => 'unexpected path '.$path } );
        return MockResponse->new( status => $status, content => $JSON->encode($struct) );
    }
}

package StrictK8s {
    use Moo;
    use OCP::K8s;
    extends 'Kubernetes::REST';
    # Moo's own `with` keyword shadows Kubernetes::REST's accessor (k132).
    use namespace::clean;

    has requests      => ( is => 'ro', default => sub { [] } );
    has secret_answer => ( is => 'rw' );

    sub build {
        my (%args) = @_;
        my $transport = MockTransport->new;
        my $self = StrictK8s->new(
            server                    => { endpoint => 'https://cluster.invalid:6443' },
            credentials               => { token => 'fake-token' },
            resource_map_from_cluster => 0,
            io                        => $transport,
            %args,
        );
        $transport->{api} = $self;
        OCP::K8s->register($self);
        return $self;
    }
}

package main;

use OCP::Provider;

my $SECRET = 'hetzner-api-token-hetzner';

my $cr = {
    apiVersion => 'ocp.internal/v1',
    kind       => 'OCPNodeProvider',
    metadata   => { name => 'hetzner-default', namespace => 'ocp-system' },
    spec       => {
        type        => 'hetzner',
        clusterName => 'cortex',
        hetzner     => {
            tokenSecretRef => { name => $SECRET, key => 'token' },
            sshKeyName     => 'ocp-cortex',
            location       => 'fsn1',
            serverType     => 'cx32',
            image          => 'debian-13',
        },
    },
};

sub secret_present {
    my ($token) = @_;
    return sub {
        my ($name) = @_;
        return ( 200, {
            apiVersion => 'v1',
            kind       => 'Secret',
            metadata   => { name => $name, namespace => 'ocp-system' },
            type       => 'Opaque',
            data       => { token => encode_base64( $token, '' ) },
        } );
    };
}

sub secret_status {
    my ( $code, $reason ) = @_;
    return sub {
        my ($name) = @_;
        return ( $code, {
            kind    => 'Status',
            status  => 'Failure',
            reason  => $reason,
            code    => $code,
            message => $code == 404
                ? 'secrets "'.$name.'" not found'
                : 'etcdserver: request timed out',
        } );
    };
}

#### Secret present: its token, a handed-in one changes nothing

{
    my $k8s = StrictK8s::build();
    $k8s->secret_answer( secret_present('tok-from-secret') );

    my $prov = OCP::Provider->from_cr( $cr, k8s => $k8s );
    is $prov->token, 'tok-from-secret', 'Secret present, no token: the Secret';

    $prov = OCP::Provider->from_cr( $cr, k8s => $k8s, token => 'tok-local' );
    is $prov->token, 'tok-from-secret',
        'Secret present and a token handed in: the Secret still wins';
    is_deeply [ grep { /secrets/ } @{ $k8s->requests } ],
        [ ( 'GET /api/v1/namespaces/ocp-system/secrets/'.$SECRET ) x 2 ],
        'both read the referenced Secret';
}

#### 404 + token: the handed-in token, and the rest of the CR still read

{
    my $k8s = StrictK8s::build();
    $k8s->secret_answer( secret_status( 404, 'NotFound' ) );

    my $prov = OCP::Provider->from_cr( $cr, k8s => $k8s, token => 'tok-local' );
    isa_ok $prov, 'OCP::Provider::Hetzner';
    is $prov->token,               'tok-local',  '404 + token: the handed-in token';
    is $prov->cluster_name,        'cortex',     'clusterName still read off the CR';
    is $prov->ssh_key_name,        'ocp-cortex', 'sshKeyName still read off the CR';
    is $prov->default_server_type, 'cx32',       'serverType still read off the CR';
    is $prov->default_location,    'fsn1',       'location still read off the CR';
    is $prov->default_image,       'debian-13',  'image still read off the CR';
}

#### 404 without a token: today's error

{
    my $k8s = StrictK8s::build();
    $k8s->secret_answer( secret_status( 404, 'NotFound' ) );

    for my $case ( [ 'no token', () ], [ 'empty token', token => '' ], [ 'undef token', token => undef ] ) {
        my ( $label, @opts ) = @$case;
        my $prov = eval { OCP::Provider->from_cr( $cr, k8s => $k8s, @opts ) };
        my $err = $@;
        ok !$prov, '404, '.$label.': no adapter';
        ok blessed($err) && $err->isa('Kubernetes::REST::APIError') && $err->code == 404,
            '404, '.$label.': the API error itself, as before k482'
            or diag "got: $err";
        like "$err", qr/\Q$SECRET\E/, '404, '.$label.': it names the Secret';
    }
}

#### 500: dies with its cause, even with a token

{
    my $k8s = StrictK8s::build();
    $k8s->secret_answer( secret_status( 500, 'InternalError' ) );

    for my $case ( [ 'with token', token => 'tok-local' ], [ 'without token' ] ) {
        my ( $label, @opts ) = @$case;
        my $prov = eval { OCP::Provider->from_cr( $cr, k8s => $k8s, @opts ) };
        my $err = $@;
        ok !$prov, '500, '.$label.': no adapter -- the token does not stand in';
        ok blessed($err) && $err->isa('Kubernetes::REST::APIError') && $err->code == 500,
            '500, '.$label.': the API error itself'
            or diag "got: $err";
        like "$err", qr/request timed out/, '500, '.$label.': with its cause';
    }
}

#### a 500 that quotes "404" is still no absent Secret

{
    my $k8s = StrictK8s::build();
    $k8s->secret_answer( sub {
        return ( 500, { kind => 'Status', code => 500, reason => 'InternalError',
                        message => 'upstream answered 404 for the lease' } );
    } );
    my $prov = eval { OCP::Provider->from_cr( $cr, k8s => $k8s, token => 'tok-local' ) };
    ok !$prov, 'a 500 whose text mentions 404 is not taken for an absent Secret';
    like "$@", qr/upstream answered 404/, 'and dies with its own cause';
}

#### Secret present without the key: still dies, token or not

{
    my $k8s = StrictK8s::build();
    $k8s->secret_answer( sub {
        return ( 200, { apiVersion => 'v1', kind => 'Secret',
                        metadata => { name => $SECRET, namespace => 'ocp-system' },
                        data => { other => encode_base64( 'x', '' ) } } );
    } );
    my $prov = eval { OCP::Provider->from_cr( $cr, k8s => $k8s, token => 'tok-local' ) };
    ok !$prov, 'a present Secret without the key is not replaced by the token';
    like $@, qr/Secret '\Q$SECRET\E' has no key 'token'/, 'and says which key is missing';
}

done_testing;
