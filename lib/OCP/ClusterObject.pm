package OCP::ClusterObject;
# ABSTRACT: The one reader and writer of the OCPCluster object, what the cluster became

use Moo;
use Carp qw(croak);
use JSON::MaybeXS ();
use Path::Tiny qw(path);
use Time::Piece ();
use OCP;
use OCP::Cmd::Apply::K8s ();
use OCP::K8s;
use OCP::Versions;

use namespace::clean;

# One object per cluster. The CRD (share/robocop/crds/ocpcluster.yaml) refuses
# any other name.
our $KIND      = 'OCPCluster';
our $NAME      = 'cluster';
our $NAMESPACE = 'ocp-system';

has api => (is => 'ro', required => 1);

=head1 ATTRIBUTES

=attr api

A L<Kubernetes::REST> API object with OCP's Kinds registered
(L<OCP::K8s/register>; the api L<OCP::Kubernetes> builds has them). Required.

=cut

#
# Read
#

# undef for a 404 -- and only for one: no object yet, or no CRD yet. Any other
# failure says nothing about the object and dies with its cause
# (OCP::Cmd::Apply::K8s::read_or_absent, k277): "could not look" is no "not
# there", and `ocp update` answers the two differently.
sub read {
    my ($self) = @_;
    my $api = $self->api;
    my $object = OCP::Cmd::Apply::K8s::read_or_absent("$KIND $NAMESPACE/$NAME",
        sub { $api->get($KIND, $NAME, namespace => $NAMESPACE) }) or return;
    return $api->k8s->object_to_struct($object);
}

=method read

    my $cluster = $object->read;
    print $cluster->{status}{release}{ocpVersion} if $cluster;

The object as a plain struct, or nothing when the cluster has none: a 404,
which is also the answer of a cluster without the CRD. Any other failed read
dies C<could not read OCPCluster ocp-system/cluster: E<lt>causeE<gt>>.

=cut

# The four answers to "which release does this cluster record" (k487), never
# merged: a stamp; no object (a 404: deployed before k480, or no CRD yet);
# an object without a stamp (an apply that did not finish, or still runs);
# and no answer at all, which dies in read with its cause.
sub recorded_release {
    my ($self) = @_;
    my $cluster = $self->read or return { state => 'absent', version => undef };
    my $release = ($cluster->{status} // {})->{release};
    my $version = ref $release eq 'HASH' ? $release->{ocpVersion} : undef;
    return defined $version && !ref $version && length $version
        ? { state => 'recorded',  version => "$version" }
        : { state => 'unstamped', version => undef };
}

=method recorded_release

    my $r = $object->recorded_release;    # { state => ..., version => ... }
    if ($r->{state} eq 'recorded') {
        my $relation = OCP::Versions->release_relation($r->{version});
    }

The OCP release the object records (C<status.release.ocpVersion>), as one
of three states: C<recorded> with C<version> the stamp as a string, taken as
written (whether it is a release is L<OCP::Versions/release_relation>'s
call); C<absent>, a 404, so no object or no CRD; C<unstamped>, an object
whose stamp is missing, empty or not a scalar.  C<version> is C<undef>
unless C<recorded>.  The fourth answer, a read that fails otherwise, dies
as L</read> does: C<could not read OCPCluster ocp-system/cluster:
E<lt>causeE<gt>>.

=cut

sub hashes {
    my ($self) = @_;
    my $cluster = $self->read or return {};
    my $hashes = ($cluster->{status} // {})->{hashes};
    return ref $hashes eq 'HASH' ? $hashes : {};
}

=method hashes

    my $recorded = $object->hashes->{registry};

The manifest hashes of the components OCP last rolled out, by component key
(C<status.hashes>); an empty hash when there is no object or it records none.
A hash says what OCP last rolled out, never that the component is still on
the cluster: whoever reads one also asks the cluster for its witness (ADR
0008). A read that fails dies, as L</read> does.

=cut

#
# Spec: what this run aims for
#

sub spec_for {
    my ($self, $config) = @_;

    my $pins = (OCP::Versions->get_versions // {})->{components} // {};
    my %seen;
    return {
        clusterName  => $config->name,
        distribution => $config->distribution,
        podCidr      => $config->pod_cidr,
        registry     => {
            cache    => $config->registry_cache,
            upstream => $config->registry_upstream,
            name     => $config->registry_name,
        },
        release      => {
            ocpVersion => ''.OCP->VERSION,
            pins       => { map { ($_ => ''.$pins->{$_}) } grep { !ref $pins->{$_} } keys %$pins },
        },
        tlsSans      => [ sort grep { defined && !ref && length && !$seen{$_}++ } $config->extra_tls_sans ],
    };
}

=method spec_for

    my $spec = $object->spec_for($config);

The spec L</ensure_spec> writes, for an L<OCP::Config>: C<clusterName>,
C<distribution> and C<podCidr> (L<OCP::Config/distribution> and
L<OCP::Config/pod_cidr>, the default when ocp.yaml sets none),
C<registry> (C<cache>, C<upstream> and C<name>, as L<OCP::Config/registry_cache>,
L<OCP::Config/registry_upstream> and L<OCP::Config/registry_name> answer them:
what police1's install is handed), C<release.ocpVersion> and C<release.pins> (this OCP and its
L<OCP::Versions> pins), and C<tlsSans>, the names the control planes'
C<tls_san:> lists and C<api_endpoint> add (L<OCP::Config/extra_tls_sans>),
sorted. All of it something the operator chose:
F<ocp.yaml>, and the OCP release they run (ADR 0004). C<distribution> and
C<podCidr> are what a control-plane join needs and an external robocop has
no other source for (k482); the in-cluster one also gets them as
C<OCP_DISTRIBUTION> / C<OCP_POD_CIDR>. C<registry> is robocop's one source
for the registry mirrors of a node it joins, in the cluster and outside
(k508). Both refuse an ocp.yaml validate()
refuses, as their accessors do.

=cut

# Server-Side Apply, fieldManager ocp, force (ADR 0008), through the one
# helper that checks the answer. The CRD enables the status subresource, so a
# status stanza here would be dropped without a word (ADR 0009): none is sent.
sub ensure_spec {
    my ($self, $config) = @_;
    OCP::Cmd::Apply::K8s::server_side_apply($self, $self->api, {
        apiVersion => 'ocp.internal/v1',
        kind       => $KIND,
        metadata   => { name => $NAME, namespace => $NAMESPACE },
        spec       => $self->spec_for($config),
    });
    return;
}

=method ensure_spec

    $object->ensure_spec($config);

Creates the object, or brings its spec to L</spec_for>, with a Server-Side
Apply. The CRD and the C<ocp-system> namespace have to be there: without
them this dies with the API's answer. Writes no status.

=cut

#
# Status: what was rolled out
#

# The only status writer (ADR 0009): everything below goes through here, and
# this goes through OCP::K8s->patch_status, the /status subresource. A merge
# patch, so a key not named keeps its value, a key set to undef is removed, and
# a list is replaced whole. `reconciler: cli` on every write: the ocp CLI is
# the object's only writer, robocop reads it.
sub patch_status {
    my ($self, %fields) = @_;
    croak __PACKAGE__.'->patch_status: nothing to write' unless %fields;
    OCP::K8s->patch_status($self->api,
        kind      => $KIND,
        name      => $NAME,
        namespace => $NAMESPACE,
        status    => { %fields, reconciler => 'cli' },
    );
    return;
}

=method patch_status

    $object->patch_status(apiServer => { tlsSans => \@sans });

Merge-patches the given fields into the object's status through its
C</status> subresource (L<OCP::K8s/patch_status>), stamped
C<reconciler: cli>. The only method that writes the status; the object has
to exist (L</ensure_spec>). A field not named keeps its value, one set to
C<undef> is removed, a list is replaced whole. Dies when the write fails.

=cut

sub set_hash {
    my ($self, $component, $hash) = @_;
    croak __PACKAGE__.'->set_hash: component and hash required'
        unless defined $component && length $component && defined $hash && length $hash;
    return $self->patch_status(hashes => { $component => ''.$hash });
}

=method set_hash

    $object->set_hash(registry => $md5);

Records the manifest hash of a component OCP just rolled out
(C<status.hashes>).

=cut

# undef in a merge patch removes the key; one that is not there stays gone.
sub forget_hash {
    my ($self, $component) = @_;
    croak __PACKAGE__.'->forget_hash: component required'
        unless defined $component && length $component;
    return $self->patch_status(hashes => { $component => undef });
}

=method forget_hash

    $object->forget_hash('amd-gpu-device-plugin');

Drops the record of a component OCP removed from the cluster, so the next
run does not read it as rolled out.

=cut

sub stamp_release {
    my ($self, $version) = @_;
    $version //= OCP->VERSION;
    return $self->patch_status(
        release       => { ocpVersion => ''.$version },
        lastApplyTime => Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ'),
    );
}

=method stamp_release

    $object->stamp_release;              # this OCP
    $object->stamp_release($version);

Records the OCP release rolled out (C<status.release.ocpVersion>, this OCP's
without an argument) and when (C<status.lastApplyTime>). What C<ocp update>
and C<ocp version> read; the difference to C<spec.release.ocpVersion> is a
run that did not finish.

=cut

sub set_component {
    my ($self, $component, $version) = @_;
    croak __PACKAGE__.'->set_component: component and version required'
        unless defined $component && length $component && defined $version && length $version;
    return $self->patch_status(release => { components => { $component => ''.$version } });
}

=method set_component

    $object->set_component(cilium => '1.20.0');

Records the version C<ocp update> rolled a component out at
(C<status.release.components>). A record of what was rolled out, not of what
runs: that is read from the cluster.

=cut

# Both lists in one write: the tls-san list is derived from the addresses, and
# a reader must never see one without the other. Read first, so an unchanged
# record is no write -- apply runs this on every reconcile.
sub set_control_planes {
    my ($self, $control_planes, $tls_sans) = @_;
    croak __PACKAGE__.'->set_control_planes: control planes and tls-sans required as lists'
        unless ref $control_planes eq 'ARRAY' && ref $tls_sans eq 'ARRAY';

    my @cps;
    for my $cp (@$control_planes) {
        croak __PACKAGE__.'->set_control_planes: every control plane needs a name'
            unless ref $cp eq 'HASH' && $self->_value($cp->{name});
        push @cps, { name => ''.$cp->{name},
                     ($self->_value($cp->{address}) ? (address => ''.$cp->{address}) : ()) };
    }
    my %seen;
    my @sans = sort grep { $self->_value($_) && !$seen{$_}++ } @$tls_sans;

    my $cluster = $self->read
        or croak "no $KIND $NAMESPACE/$NAME to record the control planes in (ensure_spec first)";
    my $have = $cluster->{status} // {};
    my $have_sans = ref $have->{apiServer} eq 'HASH' ? $have->{apiServer}{tlsSans} : undef;

    my $json = JSON::MaybeXS->new(canonical => 1);
    return 0 if $json->encode([ $have->{controlPlanes}, $have_sans ]) eq $json->encode([ \@cps, \@sans ]);

    $self->patch_status(apiServer => { tlsSans => \@sans }, controlPlanes => \@cps);
    return 1;
}

=method set_control_planes

    my $written = $object->set_control_planes(
        [ { name => 'police1', address => '10.0.0.1' }, ... ],
        [ '10.0.0.1', 'api.example' ],
    );

Records the control planes and the addresses OCP reaches them at
(C<status.controlPlanes>, in the order given) and the tls-san list a
control-plane join carries (C<status.apiServer.tlsSans>, sorted, without
duplicates or empty entries), in one status write. robocop hands that list to
every control plane it joins (k478). Both lists replace what the object held.

Reads the object first and writes nothing when it already holds exactly
these: returns 1 for a write, 0 for none. Dies without the object, when the
read or the write fails, and for a control plane without a name.

=cut

#
# Migration: .ocp/status.yaml and .ocp/deployed.yaml into the object (k480)
#

# The two files a cluster deployed before k480 kept its state in. Named here
# and not through OCP::Config, which loses them with the last reader.
sub legacy_files {
    my ($self, $config) = @_;
    my $dir = path($config->project_dir)->child('.ocp');
    return (status => $dir->child('status.yaml'), deployed => $dir->child('deployed.yaml'));
}

=method legacy_files

    my %file = $object->legacy_files($config);    # status => ..., deployed => ...

The two local files a cluster deployed before the object existed kept its
state in, F<.ocp/status.yaml> and F<.ocp/deployed.yaml>, as L<Path::Tiny>
objects, whether they exist or not.

=cut

# What a legacy file holds, or undef when it is no mapping: nothing to adopt
# from, and nothing this may delete either.
sub _legacy_content {
    my ($self, $config, $file) = @_;
    my $data = $config->ocp->load_file($file);
    return ref $data eq 'HASH' ? $data : undef;
}

# A scalar worth recording.
sub _value { defined $_[1] && !ref $_[1] && length $_[1] }

# The nodes of a legacy status.yaml whose providerId no OCPNode carries: that
# file is then the only record of the machine `ocp destroy` has to delete.
# No OCPNode CRD (a 404) is no OCPNode; a list that fails otherwise dies.
#
# A control-plane entry (no role, as the old file mostly wrote it, counts as
# one) is also carried by a control-plane OCPNode of its name: apply's
# control-plane OCPNode never records a providerId, so a checkout from before
# February 2026 kept its status.yaml, with a warning, on every apply. Destroy
# finds that server by its labels, not by this file (k480 Q6).
sub _unrecorded_legacy_nodes {
    my ($self, $status) = @_;
    my @nodes = grep { ref $_ eq 'HASH' && $self->_value($_->{providerId}) }
                @{ ref $status->{nodes} eq 'ARRAY' ? $status->{nodes} : [] };
    return unless @nodes;

    my $api  = $self->api;
    my $list = OCP::Cmd::Apply::K8s::read_or_absent("OCPNodes in $NAMESPACE",
        sub { $api->list('OCPNode', namespace => $NAMESPACE) });
    my (%carried, %cp_node);
    for my $item (@{ $list ? $list->items // [] : [] }) {
        my $h  = $api->k8s->object_to_struct($item);
        my $id = ($h->{status} // {})->{providerId};
        $carried{"$id"} = 1 if defined $id;
        my $name = ($h->{metadata} // {})->{name};
        $cp_node{$name} = 1
            if defined $name && (($h->{spec} // {})->{role} // '') eq 'control-plane';
    }

    return grep {
        !$carried{ $_->{providerId} }
            && !( ($_->{role} // 'control-plane') eq 'control-plane'
                  && defined $_->{name} && !ref $_->{name} && $cp_node{ $_->{name} } )
    } @nodes;
}

sub adopt_local {
    my ($self, $config, %opt) = @_;

    my %result = (adopted => [], removed => [], kept => [], lines => [], warnings => []);
    return \%result if $opt{dry_run};

    my %file    = $self->legacy_files($config);
    my @present = grep { -f $file{$_} } sort keys %file;
    return \%result unless @present;

    my $cluster = $self->read
        or croak __PACKAGE__."->adopt_local: no $KIND $NAMESPACE/$NAME to adopt into (ensure_spec first)";
    my $have = $cluster->{status} // {};

    my %local = map { $_ => $self->_legacy_content($config, $file{$_}) } @present;

    # Only what the object does not record yet: it is the cluster's state, the
    # files are one checkout's copy of it, and a second operator's stale copy
    # must not win.
    my (%patch, @expect);
    my $want = sub {
        my ($label, $value, @at) = @_;
        my $node = $have;
        $node = ref $node eq 'HASH' ? $node->{$_} : undef for @at;
        return if $self->_value($node) || !$self->_value($value);
        my $slot = \%patch;
        $slot = $slot->{$_} //= {} for @at[0 .. $#at - 1];
        $slot->{ $at[-1] } = ''.$value;
        push @expect, [ $label, ''.$value, @at ];
    };

    if (my $status = $local{status}) {
        $want->('the OCP version '.$status->{ocpVersion}, $status->{ocpVersion}, qw(release ocpVersion))
            if $self->_value($status->{ocpVersion});
        my $components = ref $status->{components} eq 'HASH' ? $status->{components} : {};
        $want->("the version of $_", $components->{$_}, 'release', 'components', $_)
            for sort keys %$components;
    }
    if (my $deployed = $local{deployed}) {
        $want->("the hash of $_", $deployed->{$_}, 'hashes', $_) for sort keys %$deployed;
    }

    # Judge every file before anything is written or removed: the OCPNode list
    # can fail, and a file removed before it did would be lost with the run.
    my (@remove, @keep);
    for my $which (@present) {
        my $why;
        if (!$local{$which}) {
            $why = 'it is not a mapping, so nothing in it was read';
        }
        elsif ($which eq 'status') {
            my @left = $self->_unrecorded_legacy_nodes($local{status});
            $why = 'it is the only record of '
                 . join(', ', map { ($_->{name} // 'a node').' (provider id '.$_->{providerId}.')' } @left)
                 . ', which no OCPNode carries'
                if @left;
        }
        defined $why ? push(@keep, [ $file{$which}, $why ]) : push(@remove, $file{$which});
    }

    if (@expect) {
        $self->patch_status(%patch);

        # Read back before anything is deleted: a status write that was
        # dropped answers 2xx (ADR 0009), and the files are then the only copy.
        my $stored = ($self->read // {})->{status} // {};
        for my $e (@expect) {
            my ($label, $value, @at) = @$e;
            my $node = $stored;
            $node = ref $node eq 'HASH' ? $node->{$_} : undef for @at;
            croak "$KIND $NAMESPACE/$NAME does not hold $label after it was written there; "
                . 'the files in .ocp/ are kept'
                unless defined $node && !ref $node && $node eq $value;
        }
        push @{ $result{adopted} }, map { $_->[0] } @expect;
        push @{ $result{lines} }, 'Adopted into the cluster object ('."$KIND $NAMESPACE/$NAME".'): '
            . join(', ', @{ $result{adopted} }).'.';
    }

    # Every read and the read-back succeeded: only now does a file go.
    for my $k (@keep) {
        my ($path, $why) = @$k;
        push @{ $result{kept} }, "$path";
        push @{ $result{warnings} }, '.ocp/'.$path->basename." is kept: $why.";
    }
    for my $path (@remove) {
        $path->remove;
        push @{ $result{removed} }, "$path";
        push @{ $result{lines} }, 'Removed .ocp/'.$path->basename.": the cluster object holds the cluster's state now.";
    }

    return \%result;
}

=method adopt_local

    my $r = $object->adopt_local($config, dry_run => $dry_run);
    print "$_\n"        for @{ $r->{lines} };
    print STDERR "$_\n" for @{ $r->{warnings} };

Moves what a cluster deployed before the object existed kept in
F<.ocp/status.yaml> and F<.ocp/deployed.yaml> into the object's status, and
removes the files. To be called after L</ensure_spec> and before the first
L</hashes>, or every component is rolled out once more. Prints nothing: it
returns

    {
        adopted  => [ 'the OCP version 0.001', 'the hash of registry', ... ],
        removed  => [ $path, ... ],
        kept     => [ $path, ... ],
        lines    => [ ... ],    # for STDOUT: what was adopted, what was removed
        warnings => [ ... ],    # for STDERR: each file kept, and why
    }

The rules:

=over 4

=item * With C<dry_run> nothing is read, written or removed.

=item * Neither file there: nothing to do, and the cluster is not asked.

=item * A value the object already records is never replaced: the object is
the cluster's state, a file one checkout's copy of it. Adopted are C<ocpVersion>
(C<status.release.ocpVersion>), C<components> (C<status.release.components>)
and the hashes (C<status.hashes>), each where the object has none. The
C<nodes:> list is not adopted; the OCPNodes hold the nodes.

=item * What was written is read back, and a value that is not there is an
error with both files kept: a dropped status write answers 2xx (ADR 0009).

=item * No file is removed before every read (the object, the files, the
OCPNode list), the write and the read-back have succeeded; a failure in any
of them leaves both files where they were. A failed OCPNode list also comes
before the write, so then nothing is adopted either.

=item * F<.ocp/status.yaml> is kept, with a warning, while its C<nodes:> list
names a C<providerId> no OCPNode carries: the file is then the only record
of that machine, and C<ocp destroy> needs it. A control-plane entry (one
without a C<role> counts as one) is carried as well by an OCPNode of its name
whose C<spec.role> is C<control-plane>: OCP never records a providerId on
that OCPNode, and C<ocp destroy> finds the server by its labels. A file that
is no mapping is kept too.

=back

Dies when the object is not there, when a read or the write fails, and when
the read-back does not show what was written.

=cut

1;

__END__

=head1 SYNOPSIS

    use OCP::ClusterObject;

    my $object = OCP::ClusterObject->new(api => $api);

    $object->ensure_spec($config);             # what this run aims for
    $object->adopt_local($config);             # once, for an older cluster

    my $recorded = $object->hashes->{registry};
    $object->set_hash(registry => $hash);

    $object->set_control_planes(\@cps, \@sans);  # what robocop's joins carry
    $object->stamp_release;                    # at the end of an apply

    my $cluster = $object->read
        or die "This cluster has no cluster object yet.\n";

=head1 DESCRIPTION

The chain is F<ocp.yaml> E<rarr> cluster E<rarr> cluster object. F<ocp.yaml>
is what the operator wants. What only comes into being in the cluster lives
in one custom resource in it, C<OCPCluster> C<ocp-system/cluster>, so that
everyone with the keys and a checkout has the same state (k480). This module
is the only code that reads or writes that object.

The B<spec> is what a run aims for and what the operator could have set
(ADR 0004): the cluster's name, the OCP release and its pins, the extra
tls-san names. It is written with a Server-Side Apply (ADR 0008).

The B<status> is what was rolled out: the release stamp
(C<release.ocpVersion>, C<release.components>), the manifest hashes
(C<hashes>), the API server's effective tls-san list (C<apiServer.tlsSans>),
the control planes' addresses (C<controlPlanes>), C<reconciler> and
C<lastApplyTime>. It is written through the C</status> subresource only, by
L</patch_status> only (ADR 0009).

The C<ocp> CLI is the object's one writer. robocop reads it and writes
OCPNode status only. The versions actually running are not stored here: they
are read from the cluster, and the difference to the object is what
C<ocp update> has to do.

The object cannot exist before the API and its CRD do. Until then L</read>
answers nothing, and the writers die with the API's answer.

=head1 SEE ALSO

L<OCP::K8s::OCPCluster>, L<OCP::K8s/patch_status>, L<OCP::Config>,
L<OCP::Versions>

=cut
