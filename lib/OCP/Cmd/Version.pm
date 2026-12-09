package OCP::Cmd::Version;
# ABSTRACT: Show OCP and component versions

use Moo;
use MooX::Cmd;
use MooX::Options;
use OCP::ClusterObject;
use OCP::Config;
use OCP::ErrorLine ();
use OCP::Versions;
use OCP;

with 'OCP::Role::Cmd';

# What version reads of ocp.yaml, declared as its spec_paths: the cluster's
# name, shown for a deployed cluster only. OCP::Role::Cmd refuses its line
# before anything is printed (k400); an undeployed project's name is not read
# and holds nothing up.
#
# Deployed is kubeconfig.yaml (cluster_exists), the committed file that is the
# only way to the cluster. The release stamp lives in the cluster object since
# k480, and this runs before anything else: no PIN, no API call here.
sub spec_paths {
    my ($self, $config) = @_;
    return $config->cluster_exists ? ('name') : ();
}

# The cluster object's reader, a seam for the tests.
sub _cluster_object {
    my ($self, $api) = @_;
    return OCP::ClusterObject->new(api => $api);
}

sub execute {
    my ($self, $args_ref, $chain_ref) = @_;

    print "OCP CLI Version: $OCP::VERSION\n\n";

    # Try to load config and status
    my $config_file = -f $self->ocp->config ? $self->ocp->config : undef;

    unless ($config_file) {
        print "No ocp.yaml found. Run 'ocp init' to create a cluster.\n";
        print "\nBundled component versions for OCP $OCP::VERSION:\n";
        $self->_show_bundled_versions();
        return 0;
    }

    my $config = OCP::Config->new(file => $config_file);

    unless ($config->cluster_exists) {
        print "Cluster not yet deployed. Run 'ocp apply'.\n\n";
        print "Will install component versions for OCP $OCP::VERSION:\n";
        $self->_show_bundled_versions();
        return 0;
    }

    # What the cluster runs is recorded in the cluster itself, OCPCluster
    # ocp-system/cluster (k480), so a fresh checkout with the keys reads the
    # same as the checkout that deployed it. Three answers, never merged: the
    # object (its release), no object (a 404: a cluster no ocp apply has
    # recorded itself in yet), and no answer -- a key problem, an API that
    # does not answer, a read that fails otherwise -- which dies in one line
    # and leaves STDOUT as far as it got.
    my $api     = $self->cluster_api;
    my $cluster = eval { $self->_cluster_object($api)->read };
    if (my $err = $@) {
        die 'Cannot read the OCP release this cluster runs: '
            .OCP::ErrorLine::cause_line($err)."\n";
    }

    unless ($cluster) {
        print "Cluster: " . $config->name . "\n\n";
        print "This cluster has no record of the OCP release it runs yet: it has no "
            ."$OCP::ClusterObject::KIND $OCP::ClusterObject::NAMESPACE/$OCP::ClusterObject::NAME, "
            ."which OCP $OCP::VERSION keeps it in.\n";
        print "Run 'ocp apply' once to create it.\n";
        return 0;
    }

    my $release     = ($cluster->{status} // {})->{release};
    $release        = {} unless ref $release eq 'HASH';
    my $ocp_version = $release->{ocpVersion};
    my $components  = ref $release->{components} eq 'HASH' ? $release->{components} : {};

    unless (defined $ocp_version && length $ocp_version) {
        print "Cluster: " . $config->name . "\n\n";
        print "The cluster object records no OCP release yet: the last 'ocp apply' did not "
            ."finish, or is still running.\n";
        print "Run 'ocp apply' to complete it.\n";
        return 0;
    }

    print "Deployed OCP Version: $ocp_version\n";
    print "Cluster: " . $config->name . "\n\n";

    if (keys %$components) {
        print "Installed Components:\n";
        for my $comp (sort keys %$components) {
            printf("  %-20s %s\n", $comp, $components->{$comp});
        }
    } else {
        print "No component versions tracked yet.\n";
    }

    # Show if update available
    if ($ocp_version ne $OCP::VERSION) {
        print "\n";
        print "⚠️  Update available: $ocp_version -> $OCP::VERSION\n";
        print "Run 'ocp update' to upgrade components.\n";

        # Check for breaking changes
        if (OCP::Versions->has_breaking_changes($ocp_version, $OCP::VERSION)) {
            print "\n⚠️  This update contains BREAKING CHANGES!\n";
            print "Run 'ocp update --dry-run' to see details.\n";
        }
    }

    return 0;
}

sub _show_bundled_versions {
    my ($self) = @_;

    my $versions = OCP::Versions->get_versions($OCP::VERSION);
    return unless $versions && $versions->{components};

    my $comps = $versions->{components};
    for my $comp (sort keys %$comps) {
        printf("  %-20s %s\n", $comp, $comps->{$comp});
    }

    if ($versions->{notes}) {
        print "\nNotes: $versions->{notes}\n";
    }
}

1;

__END__

=head1 SYNOPSIS

    ocp version

=head1 DESCRIPTION

Shows:
- OCP CLI version
- Deployed cluster version (if any)
- Installed component versions
- Update availability

For a deployed cluster it shows the cluster's name from F<ocp.yaml>, and a
name L<OCP::Config/validate> refuses stops it with that line before anything
is printed (L<OCP::Role::Cmd/refuse_spec_errors>). Deployed means the project
has a F<kubeconfig.yaml>.

The deployed release and its components are read from the cluster, from the
cluster object C<OCPCluster> C<ocp-system/cluster> (L<OCP::ClusterObject>),
not from a local file: a fresh checkout with the keys shows the same as the
one that deployed the cluster. Reading it needs the kubeconfig, so the key
(PIN1 where it is encrypted) and an API that answers. Earlier builds read
F<.ocp/status.yaml>. The answers:

=over 4

=item * The object records a release: it is shown, with the components and
an update hint as below.

=item * The cluster has no object (a 404; a cluster deployed before the
object existed, or before its CRD was installed): C<ocp version> says the
cluster has no record of its release yet and that one C<ocp apply> creates
it. Exit 0.

=item * The object records no release: the last C<ocp apply> did not finish,
or is still running. Exit 0.

=item * The cluster cannot be asked -- a key problem, an API that does not
answer, a read that fails otherwise: the cause on STDERR in one line, exit
1, and STDOUT ends after the CLI version.

=back

=head1 EXAMPLES

    # Show versions
    ocp version

    # Output:
    # OCP CLI Version: 0.2.0
    #
    # Deployed OCP Version: 0.1.0
    # Cluster: mycluster
    #
    # Installed Components:
    #   cilium               1.17.0
    #   cert_manager         v1.14.0
    #
    # ⚠️  Update available: 0.1.0 -> 0.2.0
    # Run 'ocp update' to upgrade components.

=cut
