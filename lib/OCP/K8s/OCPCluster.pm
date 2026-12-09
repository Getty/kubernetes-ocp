package OCP::K8s::OCPCluster;
# ABSTRACT: IO::K8s class for the OCPCluster CRD

use IO::K8s::APIObject
    api_version     => 'ocp.internal/v1',
    resource_plural => 'ocpclusters';

with 'IO::K8s::Role::Namespaced';
k8s spec   => Opaque;
k8s status => Opaque;
1;

__END__

=head1 SYNOPSIS

    # Registered automatically via OCP::K8s->register($api)
    my $c = $api->get('OCPCluster', 'cluster', namespace => 'ocp-system');
    my $h = $api->k8s->object_to_struct($c);
    print $h->{status}{release}{ocpVersion};

=head1 DESCRIPTION

IO::K8s typed class for C<ocp.internal/v1 OCPCluster>, the one object per
cluster (C<ocp-system/cluster>) that holds what the cluster became: the OCP
release rolled out, the manifest hashes of its components, and the API
server's tls-san list.  Spec and status fields are passed through as plain
hash structures.  Register this class via L<OCP::K8s> before issuing API
calls.

Nothing reads or writes the object through this class directly:
L<OCP::ClusterObject> is the one reader and writer.

=head1 SEE ALSO

L<OCP::K8s>, L<OCP::ClusterObject>, L<OCP::K8s::OCPNode>

=cut
