package OCP::Versions;
# ABSTRACT: OCP version manifest and component versions

use strict;
use warnings;

use Carp qw( croak );
use version ();
use OCP::Robocop::Manifest ();

# Version manifest: OCP version -> component versions
# Add new components here, standard updates = just bump version numbers
our $VERSIONS = {
    '0.001' => {
        components => {
            # Kubernetes distributions
            rke2 => 'v1.36.4+rke2r1',
            k3s  => 'v1.36.4+k3s1',

            # CNI and networking
            cilium     => '1.20.0',
            cilium_cli => 'v0.19.7',
            # Version-locked to cilium — bump both together. Cilium refuses to
            # start its Gateway controller unless the CRD bundle matches what
            # its docs name for that release.
            gateway_api => 'v1.6.1',

            # Ingress and SSL (ingress is Cilium Gateway API, versioned with cilium)
            cert_manager => 'v1.21.2',

            # GPU stack (versions kept in sync with gpu-operator's bundled
            # values.yaml). No validator pin: the standalone
            # gpu-operator-validator image was retired after v25.3.4, the
            # operator image ships the validator since v25.10 and upstream
            # tags it with the operator's own version.
            gpu_operator         => 'v26.3.3',
            nvidia_toolkit       => 'v1.19.1',
            # Only used when gpu.driver is 'operator'. The default is 'host',
            # where Rex installs the driver and the operator's driver DaemonSet
            # stays off — but an enabled component without a pin is an
            # ImagePullBackOff, because OCP's hand-rolled operator Deployment
            # carries none of the *_IMAGE env the Helm chart sets.
            nvidia_driver        => '580.126.20',
            # Floor: v0.17.4. Below that, the device plugin treats GB10/DGX
            # Spark's "Not Supported" nvmlDeviceGetMemoryInfo answer (no
            # dedicated framebuffer, Unified Memory) as fatal, crashes, and
            # the node silently reports 0 GPUs. Fixed upstream in v0.17.4
            # (NVIDIA/gpu-operator#1794). Do not downgrade below it — see
            # k25 and t/65-gpu-device-plugin-floor.t.
            nvidia_device_plugin => 'v0.19.3',
            dcgm_exporter        => '4.5.3-4.8.2-distroless',
            nvidia_dcgm          => '4.5.2-1-ubuntu22.04',
            nfd                  => 'v0.18.3',

            # AMD GPU stack (k248). Every image below is amd64-only upstream.
            # Upstream's manifests and charts use moving tags (latest) or tags
            # older than their own releases; OCP pins the release tags.
            #
            # rocm/k8s-device-plugin, github.com/ROCm/k8s-device-plugin
            # release 1.31.0.11 (2026-09-14): the device plugin (amd.com/gpu)
            # and, as rocm/k8s-device-plugin:labeller-<this>, the node
            # labeller of the same release. The one path AMD names for gfx1151
            # (Ryzen AI Max) clusters.
            amd_device_plugin    => '1.31.0.11',
            # rocm/k8s-gpu-dra-driver, github.com/ROCm/k8s-gpu-dra-driver
            # release v1.0.1 (2026-07-22): the DRA kubelet plugin
            # (resource.k8s.io/v1, DeviceClass gpu.amd.com). This pins the
            # plugin's image only. Its init container, which waits for
            # /sys/class/kfd and /sys/module/amdgpu/drivers, runs
            # docker.io/busybox:1.36 as upstream has it, a moving tag that
            # Rex::Rancher writes and takes no image for (rex-rancher k108).
            amd_dra_driver       => 'v1.0.1',
            # rocm/device-metrics-exporter, github.com/ROCm/device-metrics-exporter
            # release v1.5.3 (2026-10-07). Instinct and Radeon AI only: AMD
            # does not support Ryzen APUs with it.
            amd_metrics_exporter => 'v1.5.3',

            # registry.local and the docker.io pull-through cache ocp-cache.
            # Pinned, not the moving registry:2 tag (k224: measured in the lab,
            # the cache is not what limits a cold pull -- Docker Hub's CDN is).
            registry             => '2.8.3',
        },
        notes => 'Initial release with RKE2/K3s, Cilium CNI + Gateway API, cert-manager, GPU stack',
        # What a cluster of the release before has to go through to reach
        # this one: one entry per break, each with the steps a person takes
        # (none when `ocp update` migrates it on its own). The first release
        # breaks nothing that was released: the "Breaking:" bullets in its
        # Changes section are against the unreleased tree.
        #   breaks => [ { what => 'ocp.yaml: workers: is no longer read',
        #                 steps => [ 'ocp node add NAME --role worker for each entry' ] } ],
        breaks => [],
    },
};

# The Cilium minors a cluster is walked through to reach the pin (k195): Cilium
# upgrades one minor at a time, so a cluster more than one minor behind needs
# the ones between. One entry per minor, ascending; the pin's own minor ends
# the list. The patch of a station is the one OCP has pinned for that minor
# (1.17.0, 1.19.2 and 1.20.0 are former pins, 1.18.0 the one the first
# manifest carried); a cluster already on a later patch of the minor goes on
# from there -- the library takes it as that minor. A new pin adds its minor
# here (t/236 holds the list gapless up to the pin).
our @CILIUM_STATIONS = qw( 1.17.0 1.18.0 1.19.2 1.20.0 );

sub cilium_stations { return @CILIUM_STATIONS }

=head1 METHODS

=method cilium_stations

    my @stations = OCP::Versions->cilium_stations;   # 1.17.0 1.18.0 1.19.2 1.20.0

The Cilium minors a cluster is walked through to reach the pin, ascending, one
per minor, the pin's own minor last.  Cilium upgrades one minor at a time, so a
cluster more than one minor behind needs the ones between.  The patch of a
station is the one OCP pinned for that minor; a cluster already on a later
patch of the minor goes on from there.  The Cilium probe of L<OCP::Drift> hands
the list to its upgrade task.

=cut

# No local $VERSION here — OCP.pm is the single source of truth. Loaded
# lazily (not via `use`) so this stays safe whether OCP.pm is already loaded
# (bin/ocp loads it before any OCP::Cmd::* pulls this module in) or not
# (t/06-versions.t and friends `use OCP::Versions;` standalone).
sub _ocp_version {
    require OCP;
    return OCP->VERSION;
}

# Every OCP version this manifest carries, oldest first.
#
# Derived from $VERSIONS itself rather than written out beside it, so a
# rejection can never offer a version the manifest does not have (k103).
# Sorted as versions, not as text: 0.010 comes after 0.009 (k487).
sub known_versions {
    my ($self) = @_;
    return sort { $self->_release($a) <=> $self->_release($b) } keys %$VERSIONS;
}

=method known_versions

    my @versions = OCP::Versions->known_versions;

Every OCP version the manifest carries, oldest first, compared as versions
(C<0.010> after C<0.009>).  Derived from the manifest itself, so a rejection
that lists them (C<ocp update> on an OCP whose own version has no manifest
entry) cannot offer a version that is not there.

=cut

# An OCP release as a version object, or undef when it is none. OCP releases
# are decimals ('0.001', set in lib/OCP.pm, stamped by dzil); a dotted
# '0.2.0', a 'v' prefix, an underscore, whitespace or anything else a hand
# may have written into the cluster object is no release (k487).
sub _release {
    my ($self, $value) = @_;
    return unless defined $value && !ref $value;
    return unless $value =~ /\A(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\z/;
    return version->parse($value);
}

sub release_relation {
    my ($self, $cluster, $image) = @_;
    $image //= _ocp_version();
    my $have = $self->_release($cluster);
    my $want = $self->_release($image);
    # defined, not true: version objects overload bool, and 0.000 is false.
    return 'invalid' unless defined $have && defined $want;
    my $cmp = $have <=> $want;
    return $cmp == 0 ? 'same' : $cmp < 0 ? 'older' : 'newer';
}

=method release_relation

    my $relation = OCP::Versions->release_relation($cluster_release);
    my $relation = OCP::Versions->release_relation($cluster_release, $image_release);

How the release a cluster records stands to the release of this ocp (or
C<$image_release>): C<same>, C<older> (the cluster is behind),
C<newer> (the cluster is ahead) or C<invalid> (either side is no OCP
release).  Releases are decimals and compared as versions: C<0.01> is the
same as C<0.010>, and C<0.010> is newer than C<0.009>.  A dotted C<0.2.0>,
a C<v> prefix, an underscore, surrounding whitespace, an empty string,
C<undef> and a reference are C<invalid>.

=cut

sub breaks_between {
    my ($self, $from, $to) = @_;
    my $low  = $self->_release($from);
    my $high = $self->_release($to);
    croak __PACKAGE__."->breaks_between: '".($from // 'undef')."' is no OCP release" unless defined $low;
    croak __PACKAGE__."->breaks_between: '".($to // 'undef')."' is no OCP release"   unless defined $high;

    my @between;
    for my $release ($self->known_versions) {
        my $v = $self->_release($release);
        next unless $v > $low && $v <= $high;
        my @breaks = map {
            +{ what => $_->{what}, steps => [ @{ $_->{steps} // [] } ] }
        } @{ $VERSIONS->{$release}{breaks} // [] };
        push @between, { release => $release, breaks => \@breaks } if @breaks;
    }
    return @between;
}

=method breaks_between

    for my $r (OCP::Versions->breaks_between('0.001', '0.003')) {
        print "$r->{release}:\n";
        for my $break (@{ $r->{breaks} }) {
            print "  $break->{what}\n";
            print "    $_\n" for @{ $break->{steps} };
        }
    }

The breaking changes between two releases: every release the manifest
carries after C<$from> up to and including C<$to> that records at least one
break, oldest first, each as

    { release => '0.002',
      breaks  => [ { what => '...', steps => [ '...', ... ] }, ... ] }

C<steps> is what a person has to do for that break, empty when C<ocp update>
does it on its own.  A release that breaks nothing is not in the list, so an
empty list means nothing breaks between the two; so does C<$from> at or
after C<$to>.  The entries are copies: changing them leaves the manifest
alone.  Dies when either argument is no OCP release (see
L</release_relation>).

=cut

sub older_cluster_refusal {
    my ($self, $cluster, $image) = @_;
    $image //= _ocp_version();
    my $breaks = 0;
    $breaks += @{ $_->{breaks} } for $self->breaks_between($cluster, $image);
    return "This cluster records OCP $cluster; this ocp is $image.\n"
         . "Run 'ocp update' first: it moves the cluster to $image"
         . ($breaks ? ' and lists the '.($breaks == 1 ? 'breaking change' : "$breaks breaking changes")
                      .' between the two, with their manual steps.'
                    : '.')
         . "\n"
         . "Or keep working on it at its release with "
         . $OCP::Robocop::Manifest::IMAGE_REPO.":$cluster.\n"
         . "Nothing was changed.\n";
}

=method older_cluster_refusal

    die OCP::Versions->older_cluster_refusal($recorded);

The refusal for a cluster that records an older release than this ocp (or
C<$image>, the second argument): it names C<ocp update>, which moves the
cluster to this release, the number of breaking changes between the two when
there are any, and the image of the cluster's own release
(C<raudssus/ocp:E<lt>releaseE<gt>>, the repository from
L<OCP::Robocop::Manifest>).  Lines ending in a newline, the last
C<Nothing was changed.>.  Both arguments have to be releases
(L</release_relation> C<older>).

=cut

sub newer_cluster_refusal {
    my ($self, $cluster, $image) = @_;
    $image //= _ocp_version();
    return "This cluster records OCP $cluster, newer than this ocp ($image).\n"
         . "An older ocp would misread it. Use "
         . $OCP::Robocop::Manifest::IMAGE_REPO.":$cluster.\n"
         . "Nothing was changed.\n";
}

=method newer_cluster_refusal

    die OCP::Versions->newer_cluster_refusal($recorded);

The refusal for a cluster that records a newer release than this ocp (or
C<$image>): it names the image of the cluster's release
(C<raudssus/ocp:E<lt>releaseE<gt>>).  Lines ending in a newline, the last
C<Nothing was changed.>.

=cut

sub invalid_release_refusal {
    my ($self, $value) = @_;
    return "The cluster object records OCP release '".($value // '')."',"
         . " which is no release this ocp can compare (a decimal such as "._ocp_version().").\n"
         . "Its status.release.ocpVersion was not written by ocp; set it to the release the cluster runs.\n"
         . "Nothing was changed.\n";
}

=method invalid_release_refusal

    die OCP::Versions->invalid_release_refusal($recorded);

The refusal for a release stamp that is no OCP release
(L</release_relation> C<invalid>): it names the value as recorded, quoted.
Lines ending in a newline, the last C<Nothing was changed.>.

=cut

# Get component versions for a specific OCP version. The release is found by
# version equality, not by the key's text: a cluster stamped '0.0010' is
# release 0.001 (k487). Something that is no release finds nothing.
sub get_versions {
    my ($class, $version) = @_;
    $version //= _ocp_version();  # Default to current version
    my $wanted = $class->_release($version);
    return unless defined $wanted;
    my ($key) = grep { $class->_release($_) == $wanted } keys %$VERSIONS;
    return unless defined $key;
    return $VERSIONS->{$key};
}

=method get_versions

    my $versions = OCP::Versions->get_versions('0.001');

Returns the complete version manifest for a specific OCP version, or nothing
when the manifest carries no such release.  The release is matched as a
version (L</release_relation>), not as text: C<0.0010> finds the manifest of
C<0.001>.  A value that is no release (C<0.2.0>, C<v0.001>) finds nothing.

=cut

# Get component version
sub get_component_version {
    my ($class, $component, $ocp_version) = @_;
    $ocp_version //= _ocp_version();
    my $versions = $class->get_versions($ocp_version);
    return unless $versions && $versions->{components};
    return $versions->{components}{$component};
}

=method get_component_version

    my $version = OCP::Versions->get_component_version('cilium', '0.001');

Returns the version string for a specific component.

=cut

# List all components
sub list_components {
    my ($class, $ocp_version) = @_;
    $ocp_version //= _ocp_version();
    my $versions = $class->get_versions($ocp_version);
    return unless $versions && $versions->{components};
    return keys %{$versions->{components}};
}

=method list_components

    my @components = OCP::Versions->list_components('0.001');

Returns list of all components for a specific OCP version.

=cut

1;

__END__

=head1 SYNOPSIS

    use OCP::Versions;

    # Get current OCP version's component versions
    my $versions = OCP::Versions->get_versions('0.001');
    my $cilium_version = $versions->{components}{cilium};

    # Get specific component version
    my $cert_manager = OCP::Versions->get_component_version('cert_manager', '0.001');

    # List all components
    my @components = OCP::Versions->list_components('0.001');

    # How the cluster's release stands to this ocp's, and what lies between
    my $relation = OCP::Versions->release_relation($recorded);   # same|older|newer|invalid
    my @breaks   = OCP::Versions->breaks_between($recorded, $OCP::VERSION);

=head1 DESCRIPTION

OCP::Versions maintains the version manifest that defines which component
versions are bundled with each OCP release.

=head2 Adding New Components

To add a new component, add it to the C<components> hash of the release:

    '0.002' => {
        components => {
            ...
            my_new_component => 'v1.0.0',
        },
        breaks => [],
    }

=head2 Standard Updates

For a version bump that breaks nothing, update the version numbers:

    '0.002' => {
        components => {
            cilium => '1.21.0',  # bumped from 1.20.0
        },
        notes  => 'Updated Cilium to 1.21.0',
        breaks => [],
    }

=head2 Breaking Changes

A release that breaks something a cluster of the release before relies on
lists each break in C<breaks>, with the steps a person takes for it (none
when C<ocp update> migrates it on its own):

    '0.002' => {
        components => { ... },
        breaks => [
            { what  => 'ocp.yaml: workers: is no longer read',
              steps => [ 'ocp node add NAME --role worker for each entry,'
                       . ' then remove workers: from ocp.yaml' ] },
            { what  => 'The cluster object moves to ocp.internal/v2',
              steps => [] },
        ],
    }

L</breaks_between> collects them across every release between two, and
C<ocp update> prints them.  Releases are decimals (C<0.002>), compared as
versions (L</release_relation>).
