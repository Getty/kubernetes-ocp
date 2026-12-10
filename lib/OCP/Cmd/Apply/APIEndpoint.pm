package OCP::Cmd::Apply::APIEndpoint;
# ABSTRACT: Name ocp.yaml's api_endpoint in kubeconfig.yaml and warn where it does not answer

use strict;
use warnings;

use JSON::MaybeXS ();

use OCP::APIEndpoint;
use OCP::Kubeconfig;

# The kubeconfig as kubeconfig.yaml keeps it for $config: the server
# api_endpoint names when it sets one, the control plane's kept beside it for
# OCP (OCP::Kubeconfig->with_api_endpoint); without one, the control plane's.
sub stored {
    my ($config, $kubeconfig) = @_;
    return OCP::Kubeconfig->with_api_endpoint($kubeconfig, $config->api_endpoint);
}

# On the reconcile path: kubeconfig.yaml brought to what stored() says, saved
# and said in one line when that differs from $kubeconfig (as read), which is
# returned untouched otherwise. An api_endpoint set, changed or dropped in
# ocp.yaml reaches the file on the next apply.
sub align {
    my ($self, $secrets, $config, $kubeconfig) = @_;
    my $endpoint = $config->api_endpoint;
    my $want = stored($config, $kubeconfig);
    return $kubeconfig if $want eq $kubeconfig;
    my $json = JSON::MaybeXS->new(canonical => 1);
    return $kubeconfig
        if $json->encode(OCP::Kubeconfig->parse($want)) eq $json->encode(OCP::Kubeconfig->parse($kubeconfig));

    $secrets->save_kubeconfig($want);
    print defined $endpoint
        ? "  [ok] kubeconfig.yaml names the API endpoint $endpoint\n"
        : "  [ok] kubeconfig.yaml names the control plane again (no api_endpoint in ocp.yaml)\n";
    return $want;
}

# The [WARN] lines for api_endpoint on STDERR (OCP::APIEndpoint->warnings),
# each counted as a warning of the run. The server OCP talks to is the one
# its client was built for.
sub warn_unreachable {
    my ($self, $config, $api) = @_;
    my $endpoint = $config->api_endpoint;
    return unless defined $endpoint;
    my $server = $api && $api->can('server') ? $api->server->endpoint : undef;
    my @lines = OCP::APIEndpoint->warnings($endpoint, (defined $server ? (cp_server => $server) : ()));
    print STDERR "  $_" for @lines;
    push @{ $self->{_apply_warnings} }, 'api_endpoint' if @lines;
    return scalar @lines;
}

1;

__END__

=head1 DESCRIPTION

C<api_endpoint> in F<ocp.yaml> (k137) is the name clients reach the API
server at. Bootstrap saves F<kubeconfig.yaml> through C<stored>; every
C<ocp apply> against an existing cluster runs C<align>, so setting, changing
or removing the key reaches the file. OCP's own client keeps talking to the
control plane (L<OCP::Kubeconfig/for_ocp>). C<warn_unreachable> says on
STDERR when the name does not resolve, does not answer, or answers with a
certificate that lacks it.

=func stored

    $secrets->save_kubeconfig(OCP::Cmd::Apply::APIEndpoint::stored($config, $kubeconfig));

=func align

    $kubeconfig = OCP::Cmd::Apply::APIEndpoint::align($apply, $secrets, $config, $kubeconfig);

=func warn_unreachable

    OCP::Cmd::Apply::APIEndpoint::warn_unreachable($apply, $config, $api);

=head1 SEE ALSO

L<OCP::APIEndpoint>, L<OCP::Kubeconfig/with_api_endpoint>.

=cut
