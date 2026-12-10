package OCP::APIEndpoint;
# ABSTRACT: Probe the names an API server certificate carries and where api_endpoint answers

use strict;
use warnings;

use IO::Socket::SSL ();
use Socket qw( AF_UNSPEC SOCK_STREAM );

use OCP::ErrorLine ();

# How long one probe waits for a connection and a handshake. A control plane
# that does not answer in that time is said as such; the run goes on.
our $TIMEOUT = 5;

# The port the API server answers on: what OCP::Config::api_url and the
# kubeconfig name.
our $PORT = 6443;

# The names of @names the certificate $host:$port presents does not carry, in
# their order: matched as a client matches them (IO::Socket::SSL's http
# scheme: a DNS name, a wildcard, an IP address as an IP entry). $sni, when
# given, is the name the handshake asks for. Only the names are read, the
# chain is not verified: what is asked is which names the certificate carries.
# Dies with the cause when there is no TLS connection.
sub missing_names {
    my ( $self, $host, $port, $names, %opt ) = @_;
    my $sock = IO::Socket::SSL->new(
        PeerHost        => $host,
        PeerPort        => $port // $self->port,
        Timeout         => $self->timeout,
        SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
        ( defined $opt{sni} ? ( SSL_hostname => $opt{sni} ) : () ),
    ) or die 'no TLS connection to '.$self->host_port( $host, $port ).': '
            .( IO::Socket::SSL::errstr() || $! || 'no answer' )."\n";
    my @missing = grep { !$sock->verify_hostname( $_, 'http' ) } @$names;
    $sock->close( SSL_ctx_free => 1 );
    return @missing;
}

sub timeout { $TIMEOUT }
sub port    { $PORT }

sub host_port {
    my ( $self, $host, $port ) = @_;
    return ( $host =~ /:/ ? '['.$host.']' : $host ).':'.( $port // $self->port );
}

# Whether $name resolves to an address here (an address resolves to itself).
sub resolves {
    my ( $self, $name ) = @_;
    my ( $err, @res ) = Socket::getaddrinfo( $name, undef, { family => AF_UNSPEC, socktype => SOCK_STREAM } );
    return !$err && @res ? 1 : 0;
}

# The [WARN] lines for api_endpoint $endpoint, each ending in a newline, or
# none when it resolves and answers with a certificate that carries it.
# $cp_server is the control-plane server OCP itself talks to, named so the
# operator knows OCP is not held up by the name.
sub warnings {
    my ( $self, $endpoint, %opt ) = @_;
    return () unless defined $endpoint && length $endpoint;
    my $own = defined $opt{cp_server} ? ' (OCP itself talks to '.$opt{cp_server}.')' : '';

    return '[WARN] api_endpoint '.$endpoint.' does not resolve: kubectl with kubeconfig.yaml cannot reach'
        .' the cluster until it does'.$own.".\n"
        unless $self->resolves( $endpoint );

    my @missing = eval { $self->missing_names( $endpoint, $self->port, [ $endpoint ], sni => $endpoint ) };
    if ( my $err = $@ ) {
        return '[WARN] api_endpoint '.$endpoint.' does not answer with TLS on port '.$self->port.': '
            .OCP::ErrorLine::cause_line( $err ).$own."\n";
    }
    return '[WARN] api_endpoint '.$endpoint.' answers with an API server certificate that does not carry'
        .' the name: kubectl with kubeconfig.yaml refuses it. See the API server certificate drift'
        .' ocp apply reports'.$own.".\n"
        if @missing;
    return ();
}

1;

__END__

=head1 SYNOPSIS

        my @lacking = OCP::APIEndpoint->missing_names('10.0.0.1', 6443, [ 'api.example.com' ]);
        print STDERR OCP::APIEndpoint->warnings('api.example.com', cp_server => 'https://10.0.0.1:6443');

=head1 DESCRIPTION

The network probes behind C<api_endpoint> (k137). L<OCP::Drift> asks
C<missing_names> which names a control plane's API server certificate lacks;
C<ocp apply> prints C<warnings> on STDERR for an endpoint that does not
resolve, does not answer, or answers with a certificate without the name.
Class methods, called through the invocant, so a test replaces them.

=method missing_names

        my @lacking = OCP::APIEndpoint->missing_names($host, $port, \@names, sni => $name);

The names of C<@names> the certificate C<$host:$port> presents does not carry,
matched as an HTTPS client matches them. The chain is not verified. Dies with
the cause when no TLS connection comes up within C<timeout> seconds.

=method resolves

True when the name resolves here; an address resolves to itself.

=method warnings

        print STDERR OCP::APIEndpoint->warnings($endpoint, cp_server => $url);

C<[WARN]> lines for C<$endpoint>, each with its newline, or none.

=method timeout

Seconds one probe waits for its connection and handshake (C<$TIMEOUT>, 5).

=method port

The API server port, 6443 (C<$PORT>).

=method host_port

C<HOST:PORT> for a message, an IPv6 address bracketed.

=cut
