package OCP::Cmd::Version;
# ABSTRACT: Show OCP and component versions

use Moo;
use MooX::Cmd;
use MooX::Options;
use OCP::ClusterObject;
use OCP::Config;
use OCP::ErrorLine ();
use OCP::Robocop::Manifest ();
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
    # same as the checkout that deployed it. Three answers, never merged
    # (OCP::ClusterObject->recorded_release, k487): a release, no object (a
    # 404: a cluster no ocp apply has recorded itself in yet), an object
    # without a stamp. No answer -- a key problem, an API that does not
    # answer, a read that fails otherwise -- dies in one line and leaves
    # STDOUT as far as it got.
    my $api     = $self->cluster_api;
    my $object  = $self->_cluster_object($api);
    my $release = eval { $object->recorded_release };
    if (my $err = $@) {
        die 'Cannot read the OCP release this cluster runs: '
            .OCP::ErrorLine::cause_line($err)."\n";
    }

    if ($release->{state} eq 'absent') {
        print "Cluster: " . $config->name . "\n\n";
        print "This cluster has no record of the OCP release it runs yet: it has no "
            ."$OCP::ClusterObject::KIND $OCP::ClusterObject::NAMESPACE/$OCP::ClusterObject::NAME, "
            ."which OCP $OCP::VERSION keeps it in.\n";
        print "Run 'ocp apply' once to create it.\n";
        return 0;
    }

    if ($release->{state} eq 'unstamped') {
        print "Cluster: " . $config->name . "\n\n";
        print "The cluster object records no OCP release yet: the last 'ocp apply' did not "
            ."finish, or is still running.\n";
        print "Run 'ocp apply' to complete it.\n";
        return 0;
    }

    my $ocp_version = $release->{version};
    my $components  = $self->_components($object);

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

    # How the cluster's release stands to this ocp's (k487): said, never
    # refused -- the exit code stays 0 for every relation.
    my $relation = OCP::Versions->release_relation($ocp_version);
    if ($relation eq 'older') {
        print "\n";
        print "⚠️  Update available: $ocp_version -> $OCP::VERSION\n";
        print "Run 'ocp update' to upgrade components.\n";

        # Only a cluster behind this release has releases between.
        if (OCP::Versions->breaks_between($ocp_version, $OCP::VERSION)) {
            print "\n⚠️  This update contains BREAKING CHANGES!\n";
            print "Run 'ocp update --dry-run' to see details.\n";
        }
    }
    elsif ($relation eq 'newer') {
        print "\n";
        print "⚠️  This cluster records OCP $ocp_version, newer than this ocp ($OCP::VERSION).\n";
        print "Use $OCP::Robocop::Manifest::IMAGE_REPO:$ocp_version to work on it.\n";
    }
    elsif ($relation eq 'invalid') {
        print "\n";
        print "⚠️  The cluster records OCP release '$ocp_version', which is not a release this ocp "
            ."can compare (a decimal such as $OCP::VERSION).\n";
    }

    return 0;
}

# The components the cluster object records (status.release.components),
# {} when there are none. A second read of the object, after recorded_release
# found a release: the release's state and version have one reader, and this
# one only lists. A read that fails dies as the first does.
sub _components {
    my ($self, $object) = @_;
    my $cluster = eval { $object->read };
    if (my $err = $@) {
        die 'Cannot read the OCP release this cluster runs: '
            .OCP::ErrorLine::cause_line($err)."\n";
    }
    my $release = (($cluster // {})->{status} // {})->{release};
    my $components = ref $release eq 'HASH' ? $release->{components} : undef;
    return ref $components eq 'HASH' ? $components : {};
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
how it stands to this ocp's release (k487, L<OCP::Versions/release_relation>):
nothing more for the same release; for an older one the update hint below,
with a line on breaking changes when a release between records any
(L<OCP::Versions/breaks_between>); for a newer one the image of the cluster's
release to use instead (C<raudssus/ocp:E<lt>releaseE<gt>>, the repository
from L<OCP::Robocop::Manifest>); for a stamp that is no release this ocp can
compare, the value as recorded.  Exit 0 in every case: C<ocp version> says
it, C<ocp apply> and C<ocp update> decide on it.  Earlier builds offered an
update for every release that was not this one, a newer one included.  The
components are a second read of the object.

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
