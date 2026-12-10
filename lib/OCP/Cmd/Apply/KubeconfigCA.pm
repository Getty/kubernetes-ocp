package OCP::Cmd::Apply::KubeconfigCA;
# ABSTRACT: Give an older project's kubeconfig.yaml the cluster CA on ocp apply

use strict;
use warnings;

use OCP::ErrorLine ();
use OCP::Kubeconfig;
use OCP::Kubernetes;

# Where the cluster publishes the CA that signed the API server certificate:
# kube-controller-manager's root-ca-file, which RKE2 and K3s point at their
# server CA -- the one their admin kubeconfig carries.
my $CA_NAMESPACE = 'kube-system';
my $CA_CONFIGMAP = 'kube-root-ca.crt';

# An OCP before k500 kept kubeconfig.yaml without the cluster CA and with
# insecure-skip-tls-verify. Given the kubeconfig apply has just read and the
# API built from it ($self->_k8s_api), this puts the CA in: read from the
# cluster, held against the API server by one request that verifies it, and
# only then saved and the API rebuilt from it. Returns the kubeconfig apply
# goes on with: the new one, or $kubeconfig untouched when it verified
# already or the CA could not be put in -- then a [WARN] on STDERR says why,
# and the run is not stopped for it.
#
# The CA comes over the API, not off police1 over SSH as at bootstrap: the
# reconcile path holds no key for the control plane without PIN2, which it
# does not ask for. The read goes over the unverified link the project
# trusted until now; it is not trusted further than the request that
# verifies against it.
sub migrate {
    my ($self, $secrets, $kubeconfig) = @_;
    return $kubeconfig unless OCP::Kubeconfig->skips_tls_verify($kubeconfig);

    my $verified = eval {
        my $new = OCP::Kubeconfig->with_cluster_ca($kubeconfig, cluster_ca($self->_k8s_api));
        verifies($new);
        $new;
    };
    unless ($verified) {
        print STDERR "  [WARN] kubeconfig.yaml does not verify the API server (insecure-skip-tls-verify)"
            . " and was left as it is: " . OCP::ErrorLine::cause_line($@) . "\n";
        push @{ $self->{_apply_warnings} }, 'kubeconfig verification';
        return $kubeconfig;
    }

    $secrets->save_kubeconfig($verified);
    $self->_k8s_api($verified);
    print "  [ok] kubeconfig.yaml now verifies the API server: cluster CA put in, insecure-skip-tls-verify dropped\n";
    return $verified;
}

# The cluster CA, PEM, from the ConfigMap every namespace gets.
sub cluster_ca {
    my ($api) = @_;
    my $cm = $api->get('ConfigMap', $CA_CONFIGMAP, namespace => $CA_NAMESPACE);
    my $s  = ref $cm eq 'HASH' ? $cm : $api->k8s->object_to_struct($cm);
    my $ca = ($s->{data} // {})->{'ca.crt'};
    die "ConfigMap $CA_NAMESPACE/$CA_CONFIGMAP holds no ca.crt\n"
        unless defined $ca && length $ca;
    return $ca;
}

# Dies unless a client built from $kubeconfig -- verifying the server against
# its CA -- gets an answer from the API.
sub verifies {
    my ($kubeconfig) = @_;
    OCP::Kubernetes->new(kubeconfig => $kubeconfig)->api->get('Namespace', $CA_NAMESPACE);
    return 1;
}

1;

__END__

=head1 DESCRIPTION

Called by L<OCP::Cmd::Apply::Drift/reconcile_components> on every C<ocp
apply> against an existing cluster. A F<kubeconfig.yaml> an OCP before k500
wrote skips verifying the API server (C<insecure-skip-tls-verify>, no
C<certificate-authority-data>). C<migrate> reads the cluster CA from the
ConfigMap C<kube-system/kube-root-ca.crt>, checks that a client verifying
against it reaches the API, saves the kubeconfig with it (SOPS-encrypted, as
before) and says so in one line on STDOUT. When any of that fails, a
C<[WARN]> on STDERR names the cause, the old file stays, and the run goes on.
A kubeconfig that verifies already is left alone, without a line.

No PIN beyond what C<ocp apply> asks already: the kubeconfig is open, and the
CA comes over the API, not off the control plane over SSH.

=func migrate

    $kubeconfig = OCP::Cmd::Apply::KubeconfigCA::migrate($self, $secrets, $kubeconfig);

=func cluster_ca

    my $pem = OCP::Cmd::Apply::KubeconfigCA::cluster_ca($api);

=func verifies

    OCP::Cmd::Apply::KubeconfigCA::verifies($kubeconfig);   # dies unless verified

=head1 SEE ALSO

L<OCP::Kubeconfig/with_cluster_ca>, L<OCP::Cmd::Kubeconfig>.

=cut
