package OCP::Cmd::Apply::CR;
# ABSTRACT: CR-first worker/CP reconciliation (OCPNode / OCPNodeProvider)

use strict;
use warnings;

use JSON::PP ();
use MIME::Base64 ();
use Path::Tiny qw(path);
use YAML::XS ();

use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::K8s ();
use OCP::ClusterObject ();
use OCP::Config ();
use OCP::Drift ();
use OCP::ErrorLine ();
use OCP::K8s;
use OCP::Kubeconfig ();
use OCP::Node;
use OCP::NodeMeta;
use OCP::Provider;
use OCP::Robocop::Manifest;
use OCP::Versions ();

=head1 SYNOPSIS

    OCP::Cmd::Apply::CR::ensure_cluster_object($apply, $api, $config);
    OCP::Cmd::Apply::CR::refuse_other_release($object);
    OCP::Cmd::Apply::CR::refuse_newer_release($object);
    OCP::Cmd::Apply::CR::ensure_crds($apply, $api);
    OCP::Cmd::Apply::CR::ensure_system_namespace($apply, $api);
    my $left    = OCP::Cmd::Apply::CR::skip_newer_crd($cmd, $api, $crd_doc);
    OCP::Cmd::Apply::CR::ensure_providers($apply, $api, $config, $secrets);
    OCP::Cmd::Apply::CR::ensure_cp_ocpnode($apply, $api, $cp_info);
    OCP::Cmd::Apply::CR::record_control_planes($apply, $api, $config, $cp_ip);
    my ($cps, $sans) = OCP::Cmd::Apply::CR::control_plane_record($api, $config, $cp_ip);
    OCP::Cmd::Apply::CR::write_control_plane_record($object, $api, $config, $cp_ip);
    my @not_ready = OCP::Cmd::Apply::CR::check_control_plane_ready($apply, $api, $config);
    OCP::Cmd::Apply::CR::ensure_worker_ocpnodes($apply, $api, $config, \@names);
    my @crs     = OCP::Cmd::Apply::CR::worker_ocpnodes($config);
    my @missing = OCP::Cmd::Apply::CR::missing_worker_ocpnodes($apply, $api, $config);
    my $meta    = OCP::Cmd::Apply::CR::sync_worker_meta($apply, $api, $config);
    OCP::Cmd::Apply::CR::migrate_legacy_nodes($apply, $api);
    my $mode    = OCP::Cmd::Apply::CR::robocop_mode($apply, $api, $config);
    my %token   = OCP::Cmd::Apply::CR::local_provider_token($cmd, $provider_cr, $secrets);
    OCP::Cmd::Apply::CR::remove_robocop($apply, $api, $config)
        if OCP::Cmd::Apply::CR::robocop_removal_wanted($apply, $config);
    OCP::Cmd::Apply::CR::ensure_robocop($apply, $api, $config);
    OCP::Cmd::Apply::CR::wait_robocop_ready($apply, $api, $timeout);
    OCP::Cmd::Apply::CR::drive_workers($apply, $api, $config, $deps);
    OCP::Cmd::Apply::CR::print_worker_status($apply, $results);

=head1 DESCRIPTION

The whole CR layer that surrounds the bootstrap: OCPNode/OCPNodeProvider
schemas, provider credentials, per-pool Pending OCPNode writes, the
legacy-k8s-node migration, robocop deployment, and the worker reconcile
loop. Apply.pm calls these helpers in two places — the deploy path and the
reconcile path — so this module is the single source of truth for what
"CR-first" means here.

Worker reconcile has two modes. When robocop is the loop owner (the typical
cluster), C<drive_workers> just polls each OCPNode's status phase until it
reaches Ready/Failed or times out. When robocop is disabled or not yet
ready, it falls back to C<OCP::Node->reconcile_until_ready> per worker —
that's the CLI path, and it is what t/38-reconcile-path.t exercises.

On that fallback path a worker that never reaches Ready is explained with
L<OCP::ClusterKey/migration_hint>, once per run however many machines are
unreachable. That belongs here and not in L<OCP::Node>: the same class runs
inside Robocop, which joins with the robo key and has no C<ocp keys show> to
point anybody at. The hint changes nothing about the result rows — a worker
that did not come up is still C<Failed>.

C<ensure_crds> writes the OCPNode and OCPNodeProvider CRDs from
F<share/robocop/crds> over the cluster's, and dies naming that directory when
it is not there. It leaves a cluster CRD as it is, with a C<[skip]>
line, when that CRD declares fields this ocp's does not -- one a newer ocp
installed, whose fields the API server would otherwise drop from every
object; L<OCP::Drift/ocp_crd_drift> reports it, and both judge by
L<OCP::Drift/crd_schema_diff>. A CRD it cannot read is not written over
blind: it dies with the cause. C<skip_newer_crd> is that judgement for one
CRD document, and C<ocp deploy-robocop> (L<OCP::Cmd::DeployRobocop>) makes it
too.

C<ensure_cluster_object> is the first write of both apply paths, right
after the API handle exists (k480): the C<ocp-system> namespace
(C<ensure_system_namespace>), the cluster lock
(L<OCP::Role::Cmd::ClusterLock>, k481: a run that finds it held dies with the
lock's refusal before it writes anything else), C<ensure_crds> and the cluster
object's spec (L<OCP::ClusterObject/ensure_spec>), then
L<OCP::ClusterObject/adopt_local> -- what it adopted and removed as C<[ok]>
lines on STDOUT, a legacy file it kept and why as a C<[WARN]> on STDERR,
counted in C<{_apply_warnings}>. Every hash-gated step after it reads and
records what it rolled out in that object. A failure of the CRDs, the
namespace or the spec dies C<Could not set up the cluster object (OCPCluster
ocp-system/cluster), where ocp apply records what it rolls out: CAUSE>, one
line, before anything is adopted; a failed adoption dies with its cause too.
With C<fresh =E<gt> 1> (the deploy path, right after a bootstrap) nothing is
adopted: no cluster existed before the run, so the legacy files belong to
one that is gone, and C<drop_legacy_files> removes them, one STDOUT line
each (none in a dry run) -- except a F<status.yaml> whose C<nodes:> list
names a C<providerId>: kept, with a C<[WARN]> on STDERR counted in
C<{_apply_warnings}>, since a machine of that cluster may still exist and
the file is its only record. Nothing of it is adopted either way.

On the reconcile path C<ensure_cluster_object> reads the release the
cluster object records right after the lock, before the CRDs
(C<refuse_other_release>, k487). Another release than this ocp's stops the
run before it writes anything of its own, with the refusal
L<OCP::Versions> words: an older cluster names C<ocp update>, the one
command that moves a cluster between releases; a newer one names the image
of its release; a stamp that is no release is named as recorded. No object or
no stamp yet goes on, as before: the run stamps it at its end. A read that
fails dies C<Could not read the OCP release this cluster records: CAUSE>.
The die unwinds past the lock, which releases it. With C<fresh =E<gt> 1> no
release is read: the bootstrap made that cluster. C<ocp apply --dry-run>
makes the same read and the same refusal (L<OCP::Cmd::Apply::Drift>), and
C<ocp node add> the same before its first write (L<OCP::Cmd::Node::Add>).

C<refuse_newer_release> is its half for the commands that may work on a
cluster of an older release but must not write over a newer one
(C<ocp deploy-robocop>, C<ocp deploy-image>, C<ocp node rm>; k495): a newer
stamp, or one that is no release, dies with the same refusal; an older stamp,
the same release, no object and no stamp pass. A read that fails dies the
same way. Both return the L<OCP::ClusterObject/recorded_release> answer.

C<record_control_planes> records the control planes and the tls-san list a
control-plane join carries in the cluster object
(L<OCP::ClusterObject/set_control_planes>; k480, k478: robocop joins a
control plane with that list). C<control_plane_record> computes both: the
first control plane at the address the run reaches it at, under
L<OCP::Config/control_plane_node_name>, then every control-plane OCPNode in
phase C<Ready> at its C<status.publicIP> (else C<spec.host>), sorted by name;
the list is L<OCP::Cmd::Apply::Bootstrap/cp_tls_sans> with those addresses
folded in. Nothing is written when the object holds that already, and an
C<[ok]> line says which. A record that cannot be written changes nothing
about the rollout: one C<[WARN]> on STDERR with the cause, counted in
C<{_apply_warnings}>. C<write_control_plane_record> is the write without the
messages, for C<ocp node add>.

C<ensure_cp_ocpnode> writes the first control plane's OCPNode with the phase
its Node has at that moment: C<Ready> when the Node named after the control
plane is Ready, C<Joining> with a C<status.message> saying why when it is not
or cannot be read (k417). C<check_control_plane_ready> is the reconcile
path's judgement of every control plane F<ocp.yaml> asks for, with the proof
the first deploy's wait uses (L<OCP::Cmd::Apply::Bootstrap/wait_nodes_ready>):
one not seen Ready within 600 s is an C<[!!]> on STDERR, counted as
C<control plane NAME> in C<{_failed_components}>. A control plane whose
OCPNode is C<Failed> is left to C<check_control_plane_phases>.

Every read here takes only a 404 for "not there"; any other failure
is named with its cause, through L<OCP::Cmd::Apply::K8s>. C<migrate_legacy_nodes>
dies with it, for its step to report. C<ensure_cp_ocpnode> keeps the address
the OCPNode has, and C<ensure_robocop> writes the Deployment without saying
which image it replaces -- each with a C<[WARN]> on STDERR. The waits,
C<wait_robocop_ready> and C<poll_nodes_until_terminal>, read again and name
the last read's why when they run out; C<cli_reconcile_workers> fails the
worker with it instead of reporting its CR as not found.

Those two C<[WARN]>s, and the ones for an OCPNode status left unwritten
(C<ensure_cp_ocpnode>, C<migrate_legacy_nodes>) and a robocop pod that could
not be listed or deleted (C<retire_unannotated_robocop_pods>), and a Failed
OCPNode that F<ocp.yaml> does not list (C<warn_unlisted_failed_ocpnodes>), are counted in
the apply's C<{_apply_warnings}>, as a worker not Ready yet is: the closing
banner reads WITH WARNINGS, and the exit code stays as it was
(L<OCP::Cmd::Apply::Health>). So is robocop not seen Ready, once, however many
of its two C<[WARN]>s a run prints -- C<wait_robocop_ready>'s, for a wait that
ended on a failed read, and the fallback to the CLI in
L<OCP::Cmd::Apply::Deploy/worker_step>: C<note_robocop_not_ready>.

C<robocop_mode> says where robocop runs for this apply (k482), read once
and kept on the apply: C<cluster> or C<external> as C<robocop.run> says,
C<off> for C<robocop: false> or C<enabled: false>. With no C<robocop:> block
it reads Deployment C<ocp-system/robocop>: a 404 is C<off>; one that is there
is C<legacy> -- an older OCP turned robocop on for a Hetzner provider, and
this run keeps it as C<cluster> would, with one C<[WARN]> on STDERR counted in
C<{_apply_warnings}> on every apply until the block is written; any other
failure is C<unknown>, and the robocop step fails with the cause in
C<{_robocop_mode_error}>, writing and removing nothing. C<ensure_provider_cr>
writes Secret C<hetzner-api-token-hetzner> only for C<cluster> and C<legacy>;
a Secret an earlier apply wrote is not removed there.

C<remove_robocop> takes the in-cluster robocop out when F<ocp.yaml> says it
does not run there -- C<robocop: false>, C<enabled: false> or C<run:
external> (C<robocop_removal_wanted>); no C<robocop:> block at all is not
saying so. In that order: Deployment C<robocop>, Secret
C<robocop-credentials>, Secret C<hetzner-api-token-hetzner>, each in
C<ocp-system>, one STDOUT line C<[ok] Removed KIND/NAME: robocop does not run
in this cluster (ocp.yaml); the token stays in secrets.yaml> each. A 404 is
silent; any other failure is an C<[!!]> on STDERR with the cause, counted in
C<{_failed_components}>, and the next object is still tried. With
C<< dry_run =E<gt> 1 >> it only reads and says C<would remove>.

C<local_provider_token> is the token for L<OCP::Provider/from_cr> to stand in
for that Secret when it is absent: C<< (token => $t) >> from the local
L<OCP::Secrets/hetzner_token>, only for the C<hetzner-default> CR, never for
a CR from C<ocp provider add> (k181); an empty list otherwise. C<$secrets>
may be a code ref returning the L<OCP::Secrets>, called only for that CR.
C<cli_reconcile_workers>, C<ocp node add> and C<ocp node rm> hand it in.

L<OCP::Cmd::Apply> re-exports the helpers called through it as thin
C<_method> forwarders — the existing test surface (t/20-apply-refactor.t,
t/36-ocpnode-status.t, t/38-reconcile-path.t) keeps working.

=cut

sub ensure_crds {
    my ($self, $api) = @_;
    my $share_dir = $self->_find_share_dir;
    my $crd_dir   = $share_dir->child('robocop', 'crds');
    # A share directory without them is a broken package, not a cluster that
    # needs none: returning quietly installed no CRD and said nothing (k291).
    die "OCP's CRDs not found: $crd_dir is not a directory\n" unless -d $crd_dir;

    # Server-side apply the CRDs as raw manifests instead of ensure().
    #
    # ensure() inflates the hashref into a typed CustomResourceDefinition, and a
    # CRD schema is full of union-typed fields — `default: false`, `enum:`,
    # `items:`, `additionalProperties:`. IO::K8s ships no classes for those
    # unions (JSON, JSONSchemaPropsOr{Array,Bool,StringArray}), so the inflate
    # dies outright. Even once those classes exist, a union arm that is a bare
    # scalar has nowhere to go in an attribute-based inflate, and the CRD would
    # be written back missing its defaults — silent damage instead of a crash.
    #
    # Nothing here needs a typed round-trip; the NFD and GPU CRDs already go the
    # same way via _apply_yaml_file.
    #
    # A CRD in the cluster that is newer than this ocp is left as it is
    # (k291, skip_newer_crd).
    for my $file_path (sort $crd_dir->children(qr/\.ya?ml$/)) {
        my @docs = YAML::XS::LoadFile($file_path->stringify);
        for my $doc (@docs) {
            next unless ref $doc eq 'HASH' && $doc->{kind} && $doc->{metadata}{name};
            next if skip_newer_crd($self, $api, $doc);
            $self->_server_side_apply($api, $doc);
            print "  [ok] ensured $doc->{kind}/$doc->{metadata}{name}\n";
        }
    }
}

# Whether $doc, one of OCP's CRDs, is to be left as the cluster has it: true,
# with a [skip] line on STDOUT, when the cluster's declares fields $doc does
# not -- a newer ocp installed it, and written over, the API server would drop
# those fields from every OCPNode a newer ocp or robocop wrote (k291; the
# nodeIP k291 lost, the other way round). OCP::Drift reports it, with the way
# out, and judges it by the same crd_schema_diff. False otherwise, and for a
# document that is no CRD. Only a 404 is "not there"; a CRD that cannot be
# read is not written over blind ($self->_crd_read dies with the cause, k269).
#
# The one judgement both writers of OCP's CRDs make: ensure_crds (`ocp
# apply`) and OCP::Cmd::DeployRobocop (`ocp deploy-robocop`, k311).
sub skip_newer_crd {
    my ($self, $api, $doc) = @_;
    return 0 unless $doc->{kind} eq 'CustomResourceDefinition';

    my $live = $self->_crd_read($api, $doc->{metadata}{name});
    my (undef, $extra) = $live ? OCP::Drift->crd_schema_diff($live, $doc) : ();
    return 0 unless $extra && @$extra;

    print "  [skip] $doc->{kind}/$doc->{metadata}{name} is newer than this ocp"
        . ' (it declares ' . join(', ', @$extra) . "); left as it is\n";
    return 1;
}

# The ocp-system namespace OCP's own objects live in (idempotent via ensure).
sub ensure_system_namespace {
    my ($self, $api) = @_;
    $api->ensure({
        apiVersion => 'v1',
        kind       => 'Namespace',
        metadata   => { name => 'ocp-system' },
    });
    return;
}

# The first writes of both apply paths, right after the API handle exists
# (k480): ocp-system, the cluster lock (k481), OCP's CRDs and the cluster
# object's spec, then what an older cluster kept in .ocp/ adopted into it.
# Every hash-gated step after this reads and records what it rolled out in that object, so it has to be there
# first -- the hashes used to be saved long before the CRDs were applied.
# adopt_local prints nothing: what it did goes to STDOUT, a file it kept and
# why to STDERR. A failure stops the run with its cause: without the object
# there is nowhere to record what the run rolls out.
#
# fresh => 1 is the deploy path, right after a bootstrap: no cluster existed
# before this run, so .ocp/status.yaml and .ocp/deployed.yaml left in the
# project belong to one that is gone. Adopting them would bring the k43 bug
# back (its hashes make apply skip components this cluster never had); they
# are removed instead, one STDOUT line each. A dry run removes nothing.
sub ensure_cluster_object {
    my ($self, $api, $config, %opt) = @_;
    my $object = $self->_cluster_object;
    my $refuse = sub {
        die 'Could not set up the cluster object ('.$OCP::ClusterObject::KIND.' '
            . $OCP::ClusterObject::NAMESPACE.'/'.$OCP::ClusterObject::NAME
            . '), where ocp apply records what it rolls out: '
            . OCP::ErrorLine::cause_line($_[0])."\n";
    };
    # The cluster lock (k481) before anything else this run writes: only
    # ocp-system, where its Lease lives, comes first -- creating a namespace
    # that exists changes nothing. The CRDs, the spec and the adoption of
    # .ocp/ files are a run's own writes, and two runs must not race there.
    # A refusal dies with the lock's own line, unwrapped.
    eval { ensure_system_namespace($self, $api); 1 } or $refuse->($@);
    $self->_take_cluster_lock($api, 'apply');
    # Under the lock, so no other run moves the stamp between this read and
    # the decision, and before the run's first write of its own (k487). Not
    # after a bootstrap: that cluster is this run's.
    refuse_other_release($object) unless $opt{fresh};
    eval {
        $self->_ensure_crds($api);
        $object->ensure_spec($config);
        1;
    } or $refuse->($@);
    print '  [ok] ensured '.$OCP::ClusterObject::KIND.'/'.$OCP::ClusterObject::NAME."\n";

    return drop_legacy_files($self, $config) if $opt{fresh};

    my $adopted = eval { $object->adopt_local($config, dry_run => $self->dry_run) }
        or die 'Could not adopt .ocp/status.yaml and .ocp/deployed.yaml into the cluster object: '
             . OCP::ErrorLine::cause_line($@)."\n";
    print "  [ok] $_\n" for @{ $adopted->{lines} };
    if (my @kept = @{ $adopted->{warnings} }) {
        print STDERR "  [WARN] $_\n" for @kept;
        push @{ $self->{_apply_warnings} }, 'local state kept';
    }
    return $adopted;
}

# The release the cluster object records, held against this ocp's (k487):
# another release dies with its refusal (OCP::Versions), a stamp that is no
# release with its own; an object or a stamp not there yet passes, as before
# -- the run stamps it at its end. A read that fails dies with its cause.
# Returns the recorded_release answer.
sub refuse_other_release {
    my ($object) = @_;
    my $recorded = refuse_newer_release($object);
    die OCP::Versions->older_cluster_refusal($recorded->{version})
        if $recorded->{state} eq 'recorded'
        && OCP::Versions->release_relation($recorded->{version}) eq 'older';
    return $recorded;
}

# Half of refuse_other_release, for the commands that work on a cluster of an
# older release but must not write a newer one back (k495: deploy-robocop,
# deploy-image, node rm): a newer stamp or one that is no release dies with
# its refusal, an older or the same passes, and so does no object or no
# stamp. A read that fails dies with its cause. Returns the recorded_release
# answer.
sub refuse_newer_release {
    my ($object) = @_;
    my $recorded = eval { $object->recorded_release }
        or die 'Could not read the OCP release this cluster records: '
             . OCP::ErrorLine::cause_line($@)."\nNothing was changed.\n";
    return $recorded unless $recorded->{state} eq 'recorded';
    my $version  = $recorded->{version};
    my $relation = OCP::Versions->release_relation($version);
    die OCP::Versions->invalid_release_refusal($version) if $relation eq 'invalid';
    die OCP::Versions->newer_cluster_refusal($version)   if $relation eq 'newer';
    return $recorded;
}

# The legacy state files of a cluster that is gone, removed and named on
# STDOUT; nothing of them goes into the object. Returns the removed paths.
# One exception: a status.yaml whose nodes: list holds a providerId is kept,
# with a [WARN] on STDERR counted as an apply warning -- a machine of that
# earlier cluster may still exist at the provider, and the file is its only
# record (the case adopt_local and `ocp destroy` keep it for).
sub drop_legacy_files {
    my ($self, $config) = @_;
    return [] if $self->dry_run;
    my %file = $self->_cluster_object->legacy_files($config);
    my @removed;
    for my $which (sort keys %file) {
        my $path = $file{$which};
        next unless -e $path;
        if ($which eq 'status' && (my @ids = legacy_provider_ids($self, $config, $path))) {
            print STDERR '  [WARN] .ocp/'.$path->basename.' is kept: it names provider id(s) '
                . join(', ', @ids).' of an earlier cluster; a machine may still exist at the'
                . " provider, and this file is its only record\n";
            push @{ $self->{_apply_warnings} }, 'local state kept';
            next;
        }
        $path->remove;
        push @removed, "$path";
        print '  [ok] Dropped .ocp/'.$path->basename
            . ": left over from an earlier cluster, not this one\n";
    }
    return \@removed;
}

# The providerIds the nodes: list of a legacy status.yaml names.
sub legacy_provider_ids {
    my ($self, $config, $path) = @_;
    my $status = $config->ocp->load_file("$path");
    return unless ref $status eq 'HASH' && ref $status->{nodes} eq 'ARRAY';
    return map  { "$_->{providerId}" }
           grep { ref $_ eq 'HASH' && defined $_->{providerId} && !ref $_->{providerId}
                  && length $_->{providerId} } @{ $status->{nodes} };
}

sub ensure_providers {
    my ($self, $api, $config, $secrets) = @_;
    my $ns = 'ocp-system';

    ensure_system_namespace($self, $api);

    my %seen;
    for my $entry (@{$config->control_planes}, @{$config->workers}) {
        my $type = $entry->{provider} // 'hetzner';
        next if $seen{$type}++;
        ensure_provider_cr($self, $api, $type, $ns, $config, $secrets);
    }
}

sub ensure_provider_cr {
    my ($self, $api, $type, $ns, $config, $secrets) = @_;

    # A `local` provider gets no auto-created OCPNodeProvider CR here.
    #
    # `local` is the machine `ocp` runs on: the control plane is bootstrapped
    # in place, and ensure_cp_ocpnode writes its OCPNode status directly and
    # observationally -- no reconcile loop reads it back, because there is no
    # local provider *controller* that provisions or manages a node the way the
    # hetzner and ssh paths do. A `local-default` CR would carry a type nothing
    # in the cluster consumes.
    #
    # It also aborted the run. apply server-side-applies the CRDs one step
    # earlier, but a cluster whose OCPNodeProvider CRD predates `local` in the
    # enum (k110) rejects the create with a 422, and "Step 3: Ensure CRDs and
    # provider CRs" dies BEFORE the worker-reconcile phase and the
    # status.ocpVersion stamp that both follow it -- so no worker could ever
    # join a local-CP cluster (k151). Skipping the write makes apply correct
    # regardless of the deployed CRD's enum.
    #
    # This is only the auto-creation apply does for the CP. A deliberate
    # `ocp provider add --type local` still writes its own CR through
    # OCP::Cmd::Provider::Add, which the k110 CRD enum accepts.
    if ($type eq 'local') {
        print "  [skip] local provider is observational; no OCPNodeProvider CR\n";
        return;
    }

    my $name = "$type-default";

    # clusterName sits OUTSIDE the per-type branch on purpose: it is the
    # cluster this provider serves, not a Hetzner setting, and one write here
    # covers every provider type present and future. The CR name is
    # "<type>-default" and says nothing about the cluster, so from_cr reading
    # metadata.name gave every worker's server the label
    # ocp-cluster=hetzner-default — invisible to `ocp destroy`, invisible to
    # server_exists, and billed for either way (k98).
    my $spec = { type => $type, clusterName => $config->name };

    # Cluster-wide GPU switches ride on the provider CR, outside the per-type
    # branch, for the same reason clusterName does: they are a fact about the
    # cluster, not the backend, and robocop -- which never sees ocp.yaml -- has
    # no other channel to learn them. Without this a worker robocop joins runs
    # the Rexfile's "missing means yes" defaults and comes up doing GPU
    # detection even on a cluster configured gpu.enabled: false (k31).
    # OCP::Provider->gpu_flags_from_cr reads them back. enabled goes out as a
    # JSON boolean because the CRD field is `type: boolean` and a bare Perl 1
    # serialises as an integer the API rejects (same reason `ocp node add
    # --gpu` uses JSON::PP::true, k50).
    #
    # toolkit (k223) goes the same way: with gpu.toolkit: false the operator
    # runs no toolkit DaemonSet and nothing writes the node's CDI specs, so the
    # install task has to -- on a worker robocop joins as much as on the
    # control plane.
    #
    # amd.integrated (k253) too: without it the Rexfile leaves an integrated
    # AMD GPU (a Ryzen iGPU or APU) alone on every node not joined with
    # --gpu, and robocop, `ocp apply` and `ocp node add` learn it from this
    # CR only. Only integrated of the gpu.amd keys: the others shape the
    # cluster's AMD stack, not a node's install.
    $spec->{gpu} = {
        enabled => $config->gpu_enabled ? JSON::PP::true : JSON::PP::false,
        driver  => $config->gpu_driver,
        toolkit => $config->gpu_toolkit ? JSON::PP::true : JSON::PP::false,
        amd     => {
            integrated => $config->gpu_amd_integrated ? JSON::PP::true : JSON::PP::false,
        },
    };

    # ocp.yaml's system: block, same channel and same reason as gpu above:
    # the control plane's prepare_node gets it straight from the config, a
    # worker robocop joins has no way to learn it but this CR. Without it the
    # Rexfile's UTC / en_US.UTF-8 defaults won on every worker (k217).
    # OCP::Provider->system_flags_from_cr reads it back; ntp is a JSON
    # boolean for the same reason gpu.enabled is.
    $spec->{system} = {
        timezone => $config->timezone,
        locale   => $config->locale,
        ntp      => $config->ntp_enabled ? JSON::PP::true : JSON::PP::false,
    };

    if ($type eq 'hetzner') {
        my $secret_name = "hetzner-api-token-$type";
        # The provider token goes into the cluster only for a robocop that
        # runs there (k482): robocop.run cluster, or the cluster an older OCP
        # turned robocop on for (robocop_mode 'legacy'). Off or external, the
        # CLI hands from_cr the token it decrypts from secrets.yaml
        # (local_provider_token) and nothing in the cluster needs it.
        #
        # A Secret an earlier apply wrote is not removed here: with robocop
        # off or external, remove_robocop takes it out together with the
        # Deployment and robocop-credentials, in the robocop step's place.
        my $mode  = robocop_mode($self, $api, $config);
        my $token = ($mode eq 'cluster' || $mode eq 'legacy')
            ? eval { $secrets->hetzner_token } : undef;
        if ($token) {
            $api->ensure({
                apiVersion => 'v1',
                kind       => 'Secret',
                type       => 'Opaque',
                metadata   => {
                    name      => $secret_name,
                    namespace => $ns,
                },
                data => {
                    token => MIME::Base64::encode_base64($token, ''),
                },
            });
            print "  [ok] ensured Secret/$secret_name\n";
        }
        # sshKeyName is what makes the worker path reachable at all. OCP::Node
        # is trigger-neutral and carries no cluster identity, and robocop has
        # none either — so the provider CR is the only thing that can tell a
        # Hetzner worker which uploaded key to boot with. This is the same
        # derivation bootstrap uses when it uploads it (k92).
        $spec->{hetzner} = {
            tokenSecretRef => { name => $secret_name, key => 'token' },
            sshKeyName     => $config->admin_ssh_key_name,
        };
    }
    # No spec.ssh branch: the SSH provider reads nothing from the CR (from_cr's
    # ssh branch takes no args) and the OCPNodeProvider CRD declares no spec.ssh
    # fields. `{ ssh => { user => 'root' } }` used to be written here and read by
    # nobody -- OCP::Provider::SSH hardwires the root user -- so it was a dead
    # write against a since-removed dead field (k126, ADR 0027).

    $api->ensure({
        apiVersion => 'ocp.internal/v1',
        kind       => 'OCPNodeProvider',
        metadata   => { name => $name, namespace => $ns },
        spec       => $spec,
    });
    print "  [ok] ensured OCPNodeProvider/$name\n";
}

# gpu.amd.integrated and gpu.toolkit are install-time settings (k359): a node
# takes them when its install task runs and keeps them after. police1 runs its
# install once, in the apply that builds the cluster -- every later apply takes
# the reconcile path, which installs nothing on it. A joined node, worker or
# police2+, is only verified while Ready. So a changed value reaches the nodes
# joined before only when each is joined again, and the maintainer's answer
# (2026-11-06) was to say so, not to re-run the host step on them.
#
# The [WARN] for one such change, or undef when no node joined before. $nodes
# is [ [ name, is_control_plane ], ... ]; undef (no list at hand, t/228's
# calls) says both re-joins. Off, gpu.amd.integrated uninstalls nothing: the
# amdgpu driver stays on the machine. To STDERR: it is about a value that does
# not take effect (the k368 rule for CR.pm's warnings).
sub install_time_warning {
    my (%arg) = @_;
    my $nodes = $arg{nodes};
    return undef if $nodes && !@$nodes;

    my @names = map { $_->[0] } @{ $nodes // [] };
    my $worker = !$nodes || grep { !$_->[1] } @$nodes;
    my $cp     = !$nodes || grep {  $_->[1] } @$nodes;
    my $flag   = sub { $_[0] ? 'true' : 'false' };

    my $text = sprintf "  [WARN] %s changed (%s -> %s), and it is set at a node's install:\n",
        $arg{setting}, $flag->($arg{was}), $flag->($arg{now});
    $text .= '         the ' . ($arg{what} // 'nodes') . ' that joined before keep the old value'
        . (@names ? ' (' . join(', ', @names) . ')' : '') . ".\n";
    $text .= "         A worker takes it when it is joined again: `ocp node rm NAME`, then\n"
           . "         `ocp apply` (a worker ocp.yaml lists) or `ocp node add NAME` with its\n"
           . "         flags again (a worker added by hand).\n"
        if $worker;
    $text .= "         A control plane cannot be joined again with ocp: it keeps the old value.\n"
        if $cp;
    $text .= "         Turning it off uninstalls nothing: the amdgpu driver stays on the machine.\n"
        if $arg{setting} eq 'gpu.amd.integrated' && $arg{was} && !$arg{now};
    return $text;
}

# Say, on STDERR, that gpu.amd.integrated differs from what the cluster's
# OCPNodeProvider CRs hold (k359). The CR is the one record of the value the
# nodes joined under: robocop, apply's worker reconcile and `ocp node add`
# read it at every join, and ensure_providers overwrites it in the same run,
# so the comparison is made before that write. Absent reads as false, what a
# join of a CR without it hands the install (OCP::Provider->gpu_flags_from_cr).
# A CR under gpu.enabled false joined nobody with GPU detection: not compared.
#
# The nodes named are the Ready OCPNodes without spec.gpu -- a node joined with
# `ocp node add --gpu` has its integrated GPU set up whatever the setting
# says. None, and nothing is said: there is nobody it does not reach.
#
# gpu.toolkit is not compared here: OCP::Cmd::Apply::Workloads::
# toolkit_switch_warning says its change against the running ClusterPolicy,
# only where NVIDIA nodes are, where the setting does anything.
#
# Only the reconcile path calls this (and its dry run): the deploy path builds
# the cluster, and every node that joins in it reads this run's CR. Returns
# true when it warned. A read that fails is a [WARN] too, with its cause --
# "could not look" is no "unchanged" -- and stops nothing. Both are counted
# in {_apply_warnings}, as CR.pm's other [WARN]s are (k367).
sub warn_install_time_changes {
    my ($self, $api, $config) = @_;
    return 0 unless $config->gpu_enabled;
    my $now = $config->gpu_amd_integrated ? 1 : 0;

    my $warning;
    my $ok = eval {
        my ($was, %seen);
        for my $entry (@{$config->control_planes}, @{$config->workers}) {
            my $type = $entry->{provider} // 'hetzner';
            next if $type eq 'local' || $seen{$type}++;
            my $name = "$type-default";
            my $obj = OCP::Cmd::Apply::K8s::read_or_absent("OCPNodeProvider ocp-system/$name",
                sub { $api->get('OCPNodeProvider', $name, namespace => 'ocp-system') })
                or next;
            my $gpu = $api->k8s->object_to_struct($obj)->{spec}{gpu} // {};
            next if defined $gpu->{enabled} && !$gpu->{enabled};
            my $had = ($gpu->{amd} // {})->{integrated} ? 1 : 0;
            $was = $had, last if $had != $now;
        }
        return 1 unless defined $was;

        my $list = OCP::Cmd::Apply::K8s::read_or_absent('OCPNodes in ocp-system',
            sub { $api->list('OCPNode', namespace => 'ocp-system') });
        my @nodes = sort { $a->[0] cmp $b->[0] } map {
            my $n = $api->k8s->object_to_struct($_);
            (($n->{status}{phase} // '') eq 'Ready' && !$n->{spec}{gpu})
                ? [ $n->{metadata}{name}, ($n->{spec}{role} // '') eq 'control-plane' ]
                : ();
        } @{ $list ? $list->items // [] : [] };

        $warning = install_time_warning(setting => 'gpu.amd.integrated',
            was => $was, now => $now, nodes => \@nodes);
        1;
    };
    unless ($ok) {
        $warning = '  [WARN] gpu.amd.integrated not compared with the cluster\'s: '
            . OCP::ErrorLine::cause_line($@) . "\n";
    }
    return 0 unless $warning;
    print STDERR $warning;
    push @{ $self->{_apply_warnings} }, 'gpu.amd.integrated' if ref $self;
    return 1;
}

# Address of a Kubernetes Node object: ExternalIP wins, InternalIP is the
# fallback. Returns undef when the Node is not (yet) registered -- a 404, and
# only that: any other failed read dies with its cause (k330).
sub k8s_node_ip {
    my ($self, $api, $name) = @_;
    return node_address(k8s_node($self, $api, $name));
}

# The Node called $name as a plain hash, or undef for a 404; any other failed
# read dies with its cause (k330).
sub k8s_node {
    my ($self, $api, $name) = @_;
    my $node = OCP::Cmd::Apply::K8s::read_or_absent("Node '$name'", sub { $api->get('Node', $name) })
        or return undef;
    return ref($node) eq 'HASH' ? $node : $api->k8s->object_to_struct($node);
}

# The address of a Node hash (k8s_node_ip), or undef.
sub node_address {
    my ($hash) = @_;
    return undef unless $hash;
    for my $want (qw(ExternalIP InternalIP)) {
        for my $addr (@{ $hash->{status}{addresses} // [] }) {
            return $addr->{address} if $addr->{type} eq $want && $addr->{address};
        }
    }
    return undef;
}

# Why a Node hash is not Ready, in the words node_not_ready_why
# (OCP::Cmd::Apply::Bootstrap) uses for the wait -- or undef when its Ready
# condition is True.
sub node_hash_not_ready_why {
    my ($name, $hash) = @_;
    return "no Node named $name" unless $hash;
    my ($ready) = grep { ($_->{type} // '') eq 'Ready' } @{ $hash->{status}{conditions} // [] };
    return 'it reports no Ready condition' unless $ready;
    return undef if ($ready->{status} // '') eq 'True';
    my $detail = join ': ', grep { length } map { $_ // '' } $ready->{reason}, $ready->{message};
    return 'Ready is ' . ($ready->{status} // '') . (length $detail ? " ($detail)" : '');
}

# Write an observational OCPNode CR for the first control plane. CP
# reconcile is not in scope; this CR makes `ocp node ls` show CP + workers
# uniformly.
#
# Its phase is what the Node says at the moment of the write (k417): Ready
# when the Node named after the control plane has its Ready condition True,
# Joining otherwise -- no Node, not Ready, or a Node that could not be read --
# with status.message saying why. It used to be Ready unconditionally, so
# `ocp node ls` showed police1 Ready over a Node that was not. Joining, of the
# phases the CRD allows, is the one no reconciler acts on beyond waiting for
# the Node: Pending would have robocop provision a server, Failed is terminal
# and has `ocp apply` send the operator to `ocp node rm`. Robocop, where it
# runs, re-reads a Joining OCPNode on its resync and writes Ready once the
# Node is. Whether that is a failure of the run is not decided here: the
# bootstrap's wait and the reconcile's check_control_plane_ready count it.
# A Ready write drops a message an earlier write left (a merge patch: null
# deletes it).
#
# Ownership: police1 is bootstrapped imperatively, never by a reconciler, and
# on a CLI-only cluster robocop is not running at all — so `ocp apply` writes
# the first status of this CR, stamped reconciler=cli. It is not left alone
# after that: where robocop runs, its resync and watch re-read a Joining or
# Ready control-plane OCPNode and mirror the Node's Ready state into it (the
# paragraph above).
#
# Spec and status are two writes on purpose. The CRD enables the status
# subresource, so the API server drops status from the ensure (see
# OCP::K8s::patch_status) — it has to go to /status separately.
#
# The node-ip (k254) as on a joined node: $cp_info->{node_ip} is what ocp.yaml
# asks for (control_planes[0].node_ip, spec.nodeIP), $cp_info->{handed_node_ip}
# what the bootstrap's install was handed (status.nodeIP) -- given only by the
# caller that ran that install. The status write is a merge patch, so a later
# call without it keeps the one recorded.
#
# Only a CRD that declares nodeIP stores it; one from before k254 drops it
# without an error (k290). Nothing here reads the CRD: both callers run
# ensure_crds first, in the same step, and t/290 holds them to that order.
sub ensure_cp_ocpnode {
    my ($self, $api, $cp_info) = @_;
    my $ns   = 'ocp-system';
    my $name = $cp_info->{name};
    my $type = $cp_info->{provider} // 'hetzner';

    $api->ensure({
        apiVersion => 'ocp.internal/v1',
        kind       => 'OCPNode',
        metadata   => { name => $name, namespace => $ns },
        spec       => {
            role        => 'control-plane',
            providerRef => "$type-default",
            ($cp_info->{node_ip} ? (nodeIP => $cp_info->{node_ip}) : ()),
        },
    });

    # Prefer the address the Node object reports, so `ocp node ls` and
    # `ocp status` agree. cp_info->{host} is whatever the user configured and
    # is frequently a DNS name rather than an IP. A Node that is not there yet
    # (a 404) falls back to it; one that could not be read leaves publicIP out
    # of the merge patch, so the recorded address stays, and says why on
    # STDERR (k330) -- the configured host is no answer to "could not look".
    # Each [WARN] of this sub is counted in {_apply_warnings}: the banner
    # reads WITH WARNINGS, the exit code stays 0 (k367). Each says its cause
    # in one line, without a Perl source location (OCP::ErrorLine, k363);
    # an API error as the line naming the server (cause_line, k464).
    my ($ip, $not_ready);
    my $node = eval { k8s_node($self, $api, $name) };
    if (my $err = $@) {
        my $line = OCP::ErrorLine::cause_line($err);
        print STDERR "  [WARN] OCPNode/$name keeps the address it has: $line\n";
        push @{ $self->{_apply_warnings} }, "OCPNode/$name address" if ref $self;
        $not_ready = "its Node could not be read: $line";
    } else {
        $ip = node_address($node) // $cp_info->{host};
        $not_ready = node_hash_not_ready_why($name, $node);
    }
    my $phase = defined $not_ready ? 'Joining' : 'Ready';

    my $ok = eval {
        OCP::K8s->patch_status($api,
            kind      => 'OCPNode',
            name      => $name,
            namespace => $ns,
            status    => {
                phase              => $phase,
                message            => defined $not_ready ? "Node $name not Ready: $not_ready" : undef,
                ($ip ? (publicIP => $ip) : ()),
                ($cp_info->{handed_node_ip} ? (nodeIP => $cp_info->{handed_node_ip}) : ()),
                kubernetesNodeName => $name,
                reconciler         => 'cli',
            },
        );
        1;
    };

    # A status write that failed is a failure: its [WARN] goes to STDERR, with
    # the cause, and STDOUT claims no Ready (k356).
    if ($ok) {
        print "  [ok] ensured OCPNode/$name (control-plane, $phase)\n";
    } else {
        print STDERR "  [WARN] ensured OCPNode/$name, but its status stayed unwritten: "
            .OCP::ErrorLine::cause_line($@)."\n";
        push @{ $self->{_apply_warnings} }, "OCPNode/$name status" if ref $self;
    }
}

# Write one Pending OCPNode CR (role: control-plane) per ADDITIONAL control
# plane -- police2, police3, ... (k8). police1 is bootstrapped imperatively
# and gets its observational Ready CR from ensure_cp_ocpnode above; this covers
# control_planes[1..], the entries OCP::Config already expands from `nodes: N`
# or the array form. Each is then driven to Ready by the same OCP::Node state
# machine that drives workers -- OCP::Node installs a control-plane role as an
# RKE2 server that joins police1's embedded etcd, so the CR carries every
# provider hint a worker CR does (serverType/location/image, or host for ssh).
# The police{N} names extend the RoboCop naming cp_identity gives police1;
# OCP::Config::control_plane_node_name has the rule for both (k480).
#
# RKE2-only by decision: k3s HA is out of scope, so a k3s cluster writes no
# join CRs here and only police1 is built -- the honest guard in
# OCP::Cmd::Apply::_announce_control_planes says so on STDERR.
sub ensure_control_plane_ocpnodes {
    my ($self, $api, $config) = @_;
    return () unless ($config->distribution || 'rke2') eq 'rke2';

    my $cps = $config->control_planes;
    return () unless @$cps > 1;

    my $ns = 'ocp-system';
    my @crs;
    for my $i (1 .. $#$cps) {
        my $cp   = $cps->[$i];
        my $name = $config->control_plane_node_name($i);
        my $type = $cp->{provider} // 'hetzner';

        my $spec = {
            role        => 'control-plane',
            providerRef => "$type-default",
        };
        $spec->{host}       = $cp->{host}        if $cp->{host};
        $spec->{serverType} = $cp->{server_type} if $cp->{server_type};
        $spec->{image}      = $cp->{image}       if $cp->{image};
        $spec->{location}   = $cp->{location}    if $cp->{location};
        # control_planes[].node_ip (k254), which OCP::Node hands the install
        # off the stored CR -- stored because deploy ran ensure_crds before
        # this (k290, as for ensure_cp_ocpnode).
        $spec->{nodeIP}     = $cp->{node_ip}     if $cp->{node_ip};
        # Its Hetzner network, firewalls and address (k453), as police1's.
        %$spec = (%$spec, network_spec($cp));

        my $cr = {
            apiVersion => 'ocp.internal/v1',
            kind       => 'OCPNode',
            metadata   => { name => $name, namespace => $ns },
            spec       => $spec,
        };
        $api->ensure($cr);
        print "  [ok] ensured OCPNode/$name (control-plane, Pending)\n";
        push @crs, $cr;
    }
    return @crs;
}

# For each k8s Node not yet tracked by an OCPNode CR, synthesize an
# observational OCPNode CR with phase=Ready and providerRef=legacy.
# Safe to run on every apply — already-synthesized CRs are no-ops via ensure.
#
# Only a 404 -- no OCPNode CRD, no Node list -- is nothing to migrate. Any other
# failed list dies with its cause, which the step it runs in reports (k330):
# "could not look" is no "nothing untracked".
sub migrate_legacy_nodes {
    my ($self, $api) = @_;

    my $cr_list = OCP::Cmd::Apply::K8s::read_or_absent('OCPNodes in ocp-system',
        sub { $api->list('OCPNode', namespace => 'ocp-system') }) or return;

    my %tracked = map {
        my $n = $api->k8s->object_to_struct($_);
        ($n->{metadata}{name} => 1);
    } @{ $cr_list->items // [] };

    my $node_list = OCP::Cmd::Apply::K8s::read_or_absent('Nodes', sub { $api->list('Node') })
        or return;

    my @untracked;
    for my $obj (@{ $node_list->items // [] }) {
        my $n    = $api->k8s->object_to_struct($obj);
        my $name = $n->{metadata}{name};
        next if $tracked{$name};
        push @untracked, $n;
    }

    return unless @untracked;

    $api->ensure({
        apiVersion => 'ocp.internal/v1',
        kind       => 'OCPNodeProvider',
        metadata   => {
            name        => 'legacy',
            namespace   => 'ocp-system',
            annotations => { 'ocp.internal/synthetic' => 'true' },
        },
        spec => { type => 'ssh' },
    });

    for my $n (@untracked) {
        my $name  = $n->{metadata}{name};
        my $is_cp = exists $n->{metadata}{labels}{'node-role.kubernetes.io/control-plane'};
        my $public_ip;
        for my $addr (@{ $n->{status}{addresses} // [] }) {
            $public_ip = $addr->{address}, last if $addr->{type} eq 'ExternalIP';
        }
        unless ($public_ip) {
            for my $addr (@{ $n->{status}{addresses} // [] }) {
                $public_ip = $addr->{address}, last if $addr->{type} eq 'InternalIP';
            }
        }

        my $cr = {
            apiVersion => 'ocp.internal/v1',
            kind       => 'OCPNode',
            metadata   => {
                name        => $name,
                namespace   => 'ocp-system',
                annotations => { 'ocp.internal/synthetic' => 'true' },
            },
            spec => {
                role        => $is_cp ? 'control-plane' : 'worker',
                providerRef => 'legacy',
            },
        };
        $api->ensure($cr);

        # Separate write: the ensure above cannot carry status past the
        # status subresource (see OCP::K8s::patch_status). One that failed is
        # a [WARN] on STDERR, with the cause in one line (OCP::ErrorLine,
        # k363), counted in {_apply_warnings} (k367); the [migrated] line on
        # STDOUT follows it all the same (k356).
        eval {
            OCP::K8s->patch_status($api,
                kind      => 'OCPNode',
                name      => $name,
                namespace => 'ocp-system',
                status    => {
                    phase              => 'Ready',
                    kubernetesNodeName => $name,
                    ($public_ip ? (publicIP => $public_ip) : ()),
                },
            );
            1;
        } or do {
            print STDERR "  [WARN] status for migrated OCPNode/$name stayed unwritten: "
                .OCP::ErrorLine::cause_line($@)."\n";
            push @{ $self->{_apply_warnings} }, "OCPNode/$name status" if ref $self;
        };

        printf "  [migrated] %s (%s, %s)\n", $name,
               $cr->{spec}{role}, $public_ip // 'no-ip';
    }
}

# The OCPNode spec fields for the Hetzner network, firewalls and address of
# the control plane or pool $entry (k453): spec.network, spec.firewalls,
# spec.address, and spec.routes (k456), each only when set -- an OCPNode without them is created as
# before, with its public address. Hetzner only; validate() refuses them
# elsewhere.
sub network_spec {
    my ($entry) = @_;
    return () unless ref $entry eq 'HASH' && ($entry->{provider} // 'hetzner') eq 'hetzner';
    my %spec;
    $spec{network}   = "$entry->{network}"        if defined $entry->{network} && length $entry->{network};
    $spec{firewalls} = [ map { "$_" } @{ $entry->{firewalls} } ]
        if ref $entry->{firewalls} eq 'ARRAY' && @{ $entry->{firewalls} };
    $spec{address}   = $entry->{address}          if defined $entry->{address};
    # Its static routes (k456), as written: via stays `gateway` here, the
    # provider resolves it when the node is installed (OCP::Node).
    $spec{routes}    = [ map { +{ to => "$_->{to}", via => "$_->{via}" } } @{ $entry->{routes} } ]
        if ref $entry->{routes} eq 'ARRAY' && @{ $entry->{routes} };
    return %spec;
}

# The OCPNode CRs ocp.yaml asks for, one per worker, in pool order. Pure: it
# reads the config and touches nothing. The one place the worker naming lives
# ("<pool>-<i>" for machines OCP creates, the first host label for ssh), so
# writing the CRs, driving them and asking which are missing (k26) cannot
# disagree about what a worker is called.
sub worker_ocpnodes {
    my ($config) = @_;
    my $ns = 'ocp-system';
    my @crs;

    my $pool_idx = 0;
    for my $pool (@{$config->workers}) {
        my $pool_name = $pool->{name} // 'pool' . ++$pool_idx;
        my $type      = $pool->{provider} // 'hetzner';
        my $count     = $pool->{nodes} // 1;

        my @hosts;
        if ($type eq 'ssh') {
            if (ref $pool->{nodes} eq 'ARRAY') {
                @hosts = map { ref $_ ? $_->{host} : $_ } @{$pool->{nodes}};
            } elsif ($pool->{host}) {
                @hosts = ($pool->{host});
            }
            $count = scalar @hosts || 1;
        }
        elsif (!(OCP::Provider->known_type($pool->{provider})
                 && OCP::Config::_is_whole_number($count)
                 && $count <= $OCP::Config::MAX_WORKER_POOL_NODES)) {
            # A count is taken where validate() takes one (k361): a whole
            # number, at most $MAX_WORKER_POOL_NODES (k425; validate() refuses
            # more since k325), (OCP::Config::_pool_nodes_errors) on a pool whose
            # provider OCP knows -- any other pool validate() refuses for its
            # provider, and asks nothing about its nodes:. Any other nodes:
            # stands for one worker, as control_planes() reads a count
            # validate() refuses (k296). Taken as a count, a list numified to
            # its address, and a huge number on such a pool ran as is: both
            # built OCPNodes until memory ran out, in the commands that walk
            # the machines without validate() (ocp keys operator add|rm,
            # ocp keys secure --drop-bootstrap, ocp node ls).
            $count = 1;
        }

        for my $i (1 .. $count) {
            my $w_name = "$pool_name-$i";
            my $host;
            if ($type eq 'ssh') {
                $host = $hosts[$i - 1] // next;
                # Same rule as the control plane (k218): a FQDN gives its first
                # label, an IP address is named in full with dashes -- cutting
                # 10.230.30.52 at the first dot named the worker "10", and every
                # 10.x worker of the pool alike (k211, lab 2026-10-15).
                ($w_name) = OCP::Cmd::Apply::Bootstrap::host_name_parts($host);
            }

            my $spec = {
                role        => 'worker',
                providerRef => "$type-default",
            };
            $spec->{host}       = $host                     if $host;
            $spec->{serverType} = $pool->{server_type}      if $pool->{server_type};
            $spec->{image}      = $pool->{image}            if $pool->{image};
            $spec->{location}   = $pool->{location}         if $pool->{location};
            # The pool's Hetzner network, firewalls and address (k453):
            # OCP::Provider::Hetzner::create_server reads them off the spec.
            %$spec = (%$spec, network_spec($pool));

            # Pool labels and taints (k211); OCP::Node applies them to the Node.
            my $labels = OCP::NodeMeta->spec_labels($pool->{labels});
            my $taints = OCP::NodeMeta->spec_taints($pool->{taints});
            $spec->{labels} = $labels if %$labels;
            $spec->{taints} = $taints if @$taints;

            # Which of them came from the pool, so a later apply can take back
            # what the pool drops and nothing else (k211, sync_worker_meta).
            my $pool_ann = OCP::NodeMeta->pool_annotations($labels, $taints);

            # The finalizer from the start (k179): deleting the OCPNode then
            # leaves its machine to robocop's teardown instead of orphaning it.
            push @crs, {
                apiVersion => 'ocp.internal/v1',
                kind       => 'OCPNode',
                metadata   => { name => $w_name, namespace => $ns,
                                finalizers => [ OCP::Node::TEARDOWN_FINALIZER ],
                                (%$pool_ann ? (annotations => $pool_ann) : ()) },
                spec       => $spec,
            };
        }
    }
    return @crs;
}

# The workers from ocp.yaml that have no OCPNode yet -- the ones `ocp apply`
# on an existing cluster has to create (k26). Read-only: one OCPNode list.
#
# A worker that has an OCPNode is left out whatever its phase. The OCPNode is
# the reflection of desired state; bringing it to Ready is robocop's job (or
# `ocp node`'s), and re-driving it from here would re-provision a machine and
# wait up to 600s on it on every apply.
#
# Dies when the list fails. "Could not look" must read neither as "nothing is
# missing" nor as "everything is missing" -- the caller would then provision
# every worker a second time.
sub missing_worker_ocpnodes {
    my ($self, $api, $config) = @_;

    my @wanted = worker_ocpnodes($config);
    return () unless @wanted;

    my $list = $api->list('OCPNode', namespace => 'ocp-system');
    my (%have, %on_host);
    for my $item (@{ $list->items // [] }) {
        my $h = $api->k8s->object_to_struct($item);
        $have{ $h->{metadata}{name} } = 1;
        my $host = $h->{spec}{host} // '';
        $on_host{ lc $host } = $h->{metadata}{name} if length $host;
    }

    # A pool may list a machine under another name than the OCPNode it already
    # has -- by IP where `ocp node add` named it otho-lab (lab 2026-10-15, k211).
    # Going by name alone, apply would create a second OCPNode for that machine
    # and bootstrap it a second time. The host is the machine: an OCPNode on the
    # same host counts as present, and the operator hears which name to use.
    my @missing;
    for my $w (@wanted) {
        my $name = $w->{metadata}{name};
        next if $have{$name};
        my $host = lc($w->{spec}{host} // '');
        if (length $host && defined(my $other = $on_host{$host})) {
            warn "  [!!] worker $name (host $w->{spec}{host}) is already OCPNode/$other;"
               . " not provisioning it again -- list it as $other in ocp.yaml\n";
            # The pool does not match the cluster: the run did not reach spec,
            # so it must not end 0 (k231). The line stays on STDERR.
            push @{ $self->{_failed_components} }, "worker $name" if ref $self;
            next;
        }
        push @missing, $w;
    }
    return @missing;
}

# Worker OCPNodes in phase Failed that ocp.yaml does not list -- one made by
# `ocp node add`, say. `ocp apply` checks the spec, so these do not count for
# its exit (k231); but a Failed machine nobody is told about is invisible, so
# each is named as a [WARN] with the way out. A Failed machine is something
# wrong, so the line goes to STDERR (k368) and is counted in
# {_apply_warnings}: the banner reads WITH WARNINGS (k415). A
# worker is "listed" by name or by host, the way missing_worker_ocpnodes
# matches. Dies when the list fails; returns the names it warned about.
sub warn_unlisted_failed_ocpnodes {
    my ($self, $api, $config) = @_;

    my (%name, %host);
    for my $w (worker_ocpnodes($config)) {
        $name{ $w->{metadata}{name} } = 1;
        $host{ lc $w->{spec}{host} } = 1 if length($w->{spec}{host} // '');
    }

    my @warned;
    for my $item (@{ $api->list('OCPNode', namespace => 'ocp-system')->items // [] }) {
        my $h = $api->k8s->object_to_struct($item);
        next unless ($h->{spec}{role} // '') eq 'worker';
        next unless ($h->{status}{phase} // '') eq 'Failed';
        my $n = $h->{metadata}{name};
        next if $name{$n} || $host{ lc($h->{spec}{host} // '') };
        print STDERR "  [WARN] OCPNode $n is Failed and not in ocp.yaml (ocp node rm $n)\n";
        push @{ $self->{_apply_warnings} }, "OCPNode $n" if ref $self;
        push @warned, $n;
    }
    return @warned;
}

# Workers listed in ocp.yaml whose OCPNode exists but is not Ready (k234).
# The reconcile never drives an existing OCPNode, and it used to say nothing
# about one either: a worker stuck in Installing ended in "SUCCESSFULLY",
# exit 0. Now a worker on its way (Pending, Provisioning, Installing, Joining)
# is a [WARN] on STDERR, since a worker short of spec is something wrong
# (k368) -- recorded in {_apply_warnings}, which turns the banner into WITH
# WARNINGS, exit 0 -- and a Failed one is a [!!] on STDERR counted for the
# exit. $skip: names of the OCPNodes this very run created, whose outcome the
# worker step has reported already. Dies when the list fails; returns the
# names it reported.
sub check_worker_phases {
    my ($self, $api, $config, $skip) = @_;
    $skip ||= {};

    my %wanted = map { $_->{metadata}{name} => 1 } worker_ocpnodes($config);
    return () unless %wanted;

    my @reported;
    for my $item (@{ $api->list('OCPNode', namespace => 'ocp-system')->items // [] }) {
        my $h = $api->k8s->object_to_struct($item);
        my $n = $h->{metadata}{name};
        next unless $wanted{$n} && !$skip->{$n};
        my $phase = $h->{status}{phase} // 'Pending';
        next if $phase eq 'Ready';
        if ($phase eq 'Failed') {
            my $msg = $h->{status}{message};
            print STDERR "  [!!] worker $n is Failed" . (length($msg // '') ? ": $msg" : '') . "\n";
            push @{ $self->{_failed_components} }, "worker $n" if ref $self;
        }
        else {
            print STDERR "  [WARN] worker $n is $phase, not Ready yet\n";
            push @{ $self->{_apply_warnings} }, "worker $n" if ref $self;
        }
        push @reported, $n;
    }
    return @reported;
}

# $label into {_failed_components}, once: the closing "Apply did not complete"
# line names each failed thing one time. A no-op for a class-method call.
sub count_failed {
    my ($self, $label) = @_;
    return unless ref $self;
    push @{ $self->{_failed_components} }, $label
        unless grep { $_ eq $label } @{ $self->{_failed_components} // [] };
    return;
}

# The control planes ocp.yaml asks for, by the name their Node registers
# with: OCP::Config::control_plane_node_name, the rule cp_identity and
# ensure_control_plane_ocpnodes name them by (OCP::Node registers a joined
# node under its OCPNode's name). police2+ on RKE2 only: k3s builds police1
# only, by decision (k8).
sub control_plane_names {
    my ($config) = @_;
    my @names = ($config->control_plane_node_name(0));
    push @names, map { $config->control_plane_node_name($_) } 1 .. $#{ $config->control_planes }
        if ($config->distribution || 'rke2') eq 'rke2';
    return @names;
}

# The control planes the cluster has, and the tls-san list a control-plane
# join carries, as the cluster object records them (k480, k478).
#
# The first control plane is $cp_ip, the address this run reaches it at (the
# bootstrap's, or cluster_status's), under control_plane_node_name(0). Every
# other one is a control-plane OCPNode in phase Ready -- police2+ from ocp.yaml
# and whatever `ocp node add --role control-plane` joined -- at the address
# OCP::Node joined it at and folded into its own certificate (status.publicIP,
# else spec.host). One not Ready yet is no control plane of the cluster.
# Sorted by name, so an unchanged cluster gives an unchanged record.
#
# The tls-san list is cp_tls_sans, the one rule for it (k446), with those
# addresses folded in: what a join is handed on the CLI paths, plus the control
# planes ocp.yaml does not name. Dies when the OCPNode list fails other than
# with a 404 (no CRD: no other control plane).
sub control_plane_record {
    my ($api, $config, $cp_ip) = @_;
    my $first = $config->control_plane_node_name(0);

    my $list = OCP::Cmd::Apply::K8s::read_or_absent('OCPNodes',
        sub { $api->list('OCPNode', namespace => 'ocp-system') });
    my @others;
    for my $item (@{ $list ? $list->items // [] : [] }) {
        my $h = ref $item eq 'HASH' ? $item : $api->k8s->object_to_struct($item);
        my ($meta, $spec, $status) = map { $h->{$_} // {} } qw(metadata spec status);
        my $name = $meta->{name};
        next unless defined $name && !ref $name && length $name && $name ne $first;
        next unless ($spec->{role} // '') eq 'control-plane' && ($status->{phase} // '') eq 'Ready';
        my ($address) = grep { defined && !ref && length } $status->{publicIP}, $spec->{host};
        push @others, { name => $name, address => $address } if defined $address;
    }

    my @cps = ({ name => $first, address => $cp_ip },
               sort { $a->{name} cmp $b->{name} } @others);
    return (\@cps, [ OCP::Cmd::Apply::Bootstrap::cp_tls_sans($config, map { $_->{address} } @cps) ]);
}

# control_plane_record into the cluster object $object. Returns 1 when it
# wrote, 0 when the object held it already; dies with the cause otherwise --
# also when no address is known for the first control plane, since a record
# without it would hand a join a list that misses the one server every
# cluster has. The callers say it: apply as a counted warning
# (record_control_planes), `ocp node add` on its own.
sub write_control_plane_record {
    my ($object, $api, $config, $cp_ip) = @_;
    die "no address is known for the first control plane\n"
        unless defined $cp_ip && !ref $cp_ip && length $cp_ip;
    return $object->set_control_planes(control_plane_record($api, $config, $cp_ip));
}

# apply's write of the record: after the first control plane is up on the
# deploy path (and again after police2+ joined), and on every reconcile. An
# [ok] line on STDOUT, written or not. A write that fails changes nothing
# about the rollout -- the cluster is up, only the record is missing -- so it
# is one [WARN] on STDERR, counted in {_apply_warnings} (WITH WARNINGS, exit
# code unchanged); the next apply writes it. Returns 1 written, 0 unchanged,
# undef failed.
sub record_control_planes {
    my ($self, $api, $config, $cp_ip) = @_;
    my $written = eval { write_control_plane_record($self->_cluster_object, $api, $config, $cp_ip) };
    if (my $err = $@) {
        print STDERR '  [WARN] The control planes and their tls-san list were not recorded in the cluster object: '
            . OCP::ErrorLine::cause_line($err)."\n"
            . "         The cluster is up; only the record is missing. Until an ocp apply writes it,\n"
            . "         a control plane robocop joins carries no tls-san list but its own address.\n";
        push @{ $self->{_apply_warnings} }, 'control-plane record' if ref $self;
        return;
    }
    print $written ? "  [ok] Recorded the control planes and their tls-san list in the cluster object\n"
                   : "  [ok] Control-plane record up to date\n";
    return $written;
}

# The reconcile path's judgement of the control planes (k417, the
# maintainer's call of 2026-11-08): every control plane ocp.yaml asks for is
# judged once, with the proof the first deploy's wait uses -- its Node, by
# name, with the Ready condition True, waited for up to 600 s
# (OCP::Cmd::Apply::Bootstrap::wait_nodes_ready). One that is Ready is
# progress on STDOUT. One that is not is the bootstrap's [!!] on STDERR, with
# what the API said last, counted as "control plane NAME": the run ends APPLY
# INCOMPLETE and non-zero. Until k417 nothing on this path looked at a control
# plane's Node: a rerun after a bootstrap whose police1 never got Ready could
# end SUCCESSFULLY over it.
#
# A control plane whose OCPNode is Failed is left out: it is no node to wait
# for, and check_control_plane_phases names it with the way back. A list of
# the OCPNodes that fails leaves nobody out; that check says why. Returns the
# names not seen Ready.
sub check_control_plane_ready {
    my ($self, $api, $config) = @_;

    my %failed;
    my $crs = eval {
        OCP::Cmd::Apply::K8s::read_or_absent('OCPNodes',
            sub { $api->list('OCPNode', namespace => 'ocp-system') });
    };
    for my $item ($crs ? @{ $crs->items // [] } : ()) {
        my $h = $api->k8s->object_to_struct($item);
        next unless ($h->{spec}{role} // '') eq 'control-plane';
        $failed{ $h->{metadata}{name} } = 1 if ($h->{status}{phase} // '') eq 'Failed';
    }

    my @names = grep { !$failed{$_} } control_plane_names($config);
    return () unless @names;

    my $wait = OCP::Cmd::Apply::Bootstrap::wait_nodes_ready($self, $api, \@names);
    my @not_ready;
    for my $n (@names) {
        if (exists $wait->{ready_after}{$n}) {
            print "  [ok] control plane $n is Ready\n";
            next;
        }
        print STDERR "  [!!] Node $n not seen Ready within $wait->{seconds}s$wait->{why}{$n}\n";
        count_failed($self, "control plane $n");
        push @not_ready, $n;
    }
    return @not_ready;
}

# Control-plane OCPNodes in phase Failed (k447): a police2 whose join was
# refused -- for Cilium leftovers, say (k445) -- stays Failed, and neither
# check_worker_phases nor warn_unlisted_failed_ocpnodes looks at a control
# plane. Each is a [!!] on STDERR with its message and the way back (Failed is
# terminal: the OCPNode goes, the machine stays, then node add), counted for
# the exit as a Failed worker is. Every Failed control plane, listed in
# ocp.yaml or added by `ocp node add`: either is a server the cluster lacks.
# Dies when the list fails; returns the names it reported.
sub check_control_plane_phases {
    my ($self, $api) = @_;

    my @reported;
    for my $item (@{ $api->list('OCPNode', namespace => 'ocp-system')->items // [] }) {
        my $h = $api->k8s->object_to_struct($item);
        next unless ($h->{spec}{role} // '') eq 'control-plane';
        next unless ($h->{status}{phase} // '') eq 'Failed';
        my $n   = $h->{metadata}{name};
        my $msg = $h->{status}{message};
        my $add = "ocp node add $n --role control-plane"
            . (length($h->{spec}{providerRef} // '') ? " --provider $h->{spec}{providerRef}" : '')
            . (length($h->{spec}{host} // '')        ? " --host $h->{spec}{host}"            : '');
        print STDERR "  [!!] control plane $n is Failed" . (length($msg // '') ? ": $msg" : '') . "\n";
        print STDERR "       the way back: ocp node rm $n --keep_machine, then $add\n";
        count_failed($self, "control plane $n");
        push @reported, $n;
    }
    return @reported;
}

# Pool labels and taints changed in ocp.yaml onto the worker OCPNodes that
# already exist (k211, decision 2026-10-01), and from there onto the Nodes.
# missing_worker_ocpnodes leaves existing OCPNodes alone on purpose (k26); this
# patches exactly spec.labels and spec.taints of them, nothing else, and takes
# back only what the pool itself put there (OCP::NodeMeta->spec_patch).
#
# A Ready worker's Node is converged right here too, through the same
# OCP::Node method its reconcile uses -- on a CLI-only cluster nobody else
# would, and with robocop running the second writer finds nothing left to do
# (both go by resourceVersion and the managed-* bookkeeping). This also repairs
# a Node that drifted from its OCPNode. A worker on its way to Ready gets its
# labels from its own state machine (_wait_ready, _verify).
#
# dry_run => 1 only reads and names what would change. Returns
# { patched => [ names ], failed => [ "name: reason" ] }; a failure is never
# fatal for the apply.
sub sync_worker_meta {
    my ($self, $api, $config, %opt) = @_;
    my %result = (patched => [], failed => []);

    my @wanted = worker_ocpnodes($config) or return \%result;
    my %have = map {
        my $h = $api->k8s->object_to_struct($_);
        ($h->{metadata}{name} => $h);
    } @{ $api->list('OCPNode', namespace => 'ocp-system')->items // [] };

    for my $want (@wanted) {
        my $name = $want->{metadata}{name};
        my $cr   = $have{$name} or next;      # missing ones are k26's business

        my ($err, $gone);
        for my $attempt (1 .. 3) {
            my $patch = OCP::NodeMeta->spec_patch($cr, $want->{spec}{labels}, $want->{spec}{taints});
            last unless $patch;
            if ($opt{dry_run}) {
                push @{ $result{patched} }, $name;
                last;
            }
            my $new = eval {
                $api->patch('OCPNode', name => $name, namespace => 'ocp-system',
                    patch => $patch, type => 'merge');
            };
            if ($new) {
                $cr = ref($new) eq 'HASH' ? $new : $api->k8s->object_to_struct($new);
                push @{ $result{patched} }, $name;
                $err = undef;
                last;
            }
            $err = $@ || "patch returned nothing\n";
            last unless OCP::ErrorLine::api_status_is($err, 409) && $attempt < 3;
            # The re-read after the conflict: a 404 is an OCPNode deleted in
            # the meantime, nothing left to patch (a missing one is k26's
            # business); any other failure is what the patch failed with, not
            # the 409 it re-read for (k330).
            my $fresh = eval { OCP::Cmd::Apply::K8s::read_or_absent("OCPNode ocp-system/$name",
                sub { $api->get('OCPNode', $name, namespace => 'ocp-system') }) };
            if ($@) { $err = $@; last }
            unless ($fresh) { ($err, $gone) = (undef, 1); last }
            $cr = ref($fresh) eq 'HASH' ? $fresh : $api->k8s->object_to_struct($fresh);
        }
        next if $gone;
        if ($err) {
            chomp $err;
            push @{ $result{failed} }, "$name: $err";
            next;
        }

        next if $opt{dry_run};
        next unless (($cr->{status} // {})->{phase} // '') eq 'Ready';
        OCP::Node->from_cr($cr, k8s => $api)->converge_node_meta;
    }
    return \%result;
}

# Write one Pending OCPNode CR per worker entry. If role/provider/etc. on
# the CR already differs in the cluster, the ensure preserves status
# (patch semantics are owned by the controller/CLI later).
#
# $names, when given, limits the write to those workers: the reconcile path
# creates only the missing ones and leaves every existing OCPNode as it is.
sub ensure_worker_ocpnodes {
    my ($self, $api, $config, $names) = @_;
    my %only = map { $_ => 1 } @{ $names // [] };

    my @crs;
    for my $cr (worker_ocpnodes($config)) {
        my $w_name = $cr->{metadata}{name};
        next if $names && !$only{$w_name};
        $api->ensure($cr);
        print "  [ok] ensured OCPNode/$w_name (worker, Pending)\n";
        push @crs, $cr;
    }
    return @crs;
}

# Apply RBAC + Deployment for robocop. CRDs were already applied in
# ensure_crds. Mirrors OCP::Cmd::DeployRobocop's loop but scoped to the
# non-CRD files under share/robocop/. Shaped from $config the way
# deploy-robocop shapes it (OCP::Robocop::Manifest->for_config): the same
# Deployment variant for robocop.security_level, or an apply would hand an
# inject cluster the secret variant back (k2), and the distribution and pod
# CIDR robocop refuses to start without (k186, k184).
sub ensure_robocop {
    my ($self, $api, $config) = @_;
    my $share_dir   = $self->_find_share_dir;
    my $robocop_dir = $share_dir->child('robocop');

    my @other_files = grep { $_->basename ne 'kustomization.yaml' }
                           $robocop_dir->children(qr/\.ya?ml$/);

    for my $file_path (sort @other_files) {
        my @docs = YAML::XS::LoadFile($file_path->stringify);
        for my $doc (@docs) {
            next unless ref $doc eq 'HASH' && $doc->{kind} && $doc->{metadata}{name};
            my $shaped = OCP::Robocop::Manifest->for_config($doc, $config);
            _say_robocop_image_change($self, $api, $config, $shaped);
            $api->ensure($shaped);
            print "  [ok] ensured $doc->{kind}/$doc->{metadata}{name}\n";
        }
    }
    retire_unannotated_robocop_pods($self, $api);
    return;
}

# The one-time transition to a robocop that handles SIGTERM (k232, k234): the
# Deployment now gives its pods a 600 s grace period, which a robocop from
# before ignores -- it runs the whole period out, with no robocop at all in the
# meantime. Such a pod is told apart by the missing template annotation
# ocp.internal/robocop-sigterm; each one still running after the rollout is
# deleted with a 30 s grace period instead, said on STDOUT. A pod that has the
# annotation is never touched, so this does nothing once the transition is
# over. Best effort: a failure is a [WARN] on STDERR, with its cause in one
# line (OCP::ErrorLine, k363), not a failed apply (k356) -- counted in
# {_apply_warnings}, so the banner reads WITH WARNINGS (k367).
sub retire_unannotated_robocop_pods {
    my ($self, $api) = @_;

    my @old = eval {
        my @found;
        for my $item (@{ $api->list('Pod', namespace => 'ocp-system', labelSelector => 'app=robocop')->items // [] }) {
            my $h = $api->k8s->object_to_struct($item);
            next if exists(($h->{metadata}{annotations} // {})->{'ocp.internal/robocop-sigterm'});
            push @found, $h->{metadata}{name};
        }
        @found;
    };
    if (my $err = $@) {
        print STDERR "  [WARN] could not check for robocop pods without SIGTERM handling: "
            .OCP::ErrorLine::cause_line($err)."\n";
        push @{ $self->{_apply_warnings} }, 'robocop pods' if ref $self;
        return;
    }

    for my $name (@old) {
        # The raw escape on purpose (k420): Kubernetes::REST's delete takes
        # propagationPolicy and nothing else (1.111, the pin) and croaks on
        # any other option, so a grace period cannot go through it.
        # DeleteOptions go out as query parameters. A pod that is gone
        # already (404) is fine.
        my $resp = eval {
            $api->_request('DELETE', "/api/v1/namespaces/ocp-system/pods/$name",
                undef, parameters => { gracePeriodSeconds => 30 });
        };
        my $ok = $resp && $resp->status < 400 || $resp && $resp->status == 404;
        $@ ||= "HTTP " . $resp->status . "\n" if $resp && !$ok;
        if ($ok) {
            print "  [..] robocop pod $name predates SIGTERM handling; deleted with a 30 s grace period (one-time transition)\n";
        }
        else {
            print STDERR "  [WARN] could not delete robocop pod $name (no SIGTERM handling): "
                .OCP::ErrorLine::cause_line($@)."\n";
            push @{ $self->{_apply_warnings} }, "robocop pod $name" if ref $self;
        }
    }
    return;
}

# What apply does to the robocop image, said out loud (k227): the spec decides
# (robocop.image, else this CLI's version), so an `ocp deploy-image` override
# on the live Deployment is replaced here -- and the operator should read that
# on STDOUT, not find it out from a pod that rolled back.
sub _say_robocop_image_change {
    my ($self, $api, $config, $doc) = @_;
    return unless ($doc->{kind} // '') eq 'Deployment' && ($doc->{metadata}{name} // '') eq 'robocop';

    if (defined(my $notice = OCP::Robocop::Manifest->image_notice($config))) {
        print "  $notice\n";
    }

    # No Deployment yet (a 404) replaces nothing. One that cannot be read is
    # written all the same -- this read only adds the line -- and says so on
    # STDERR with the cause (k330), counted in {_apply_warnings} (k367).
    my $want = OCP::Robocop::Manifest->image($config);
    my $ns   = $doc->{metadata}{namespace} // 'ocp-system';
    my $dep  = eval { OCP::Cmd::Apply::K8s::read_or_absent("Deployment $ns/robocop",
        sub { $api->get('Deployment', 'robocop', namespace => $ns) }) };
    if (my $err = $@) {
        print STDERR "  [WARN] robocop image $want, not compared with the running one: $err";
        push @{ $self->{_apply_warnings} }, 'robocop image' if ref $self;
        return;
    }
    return unless $dep;
    my $h    = $api->k8s->object_to_struct($dep);
    my ($c)  = grep { ($_->{name} // '') eq 'controller' } @{ $h->{spec}{template}{spec}{containers} // [] };
    my $live = $c && $c->{image};
    print "  [..] robocop image $live -> $want\n" if $live && $live ne $want;
    return;
}

# Looks at least once, so a timeout of 0 is "is it ready right now" -- what
# the inject level asks (k169): its pod is Ready only once a key was injected,
# which no amount of waiting inside this apply brings about.
#
# A read that failed is read again like a pod not ready yet. When the wait
# ends on one -- a 403/500, or a 404 for the Deployment just written -- its why
# goes to STDERR (k330, as k319's waits): the callers say "not ready", which
# without it reads as a robocop that is merely slow. That [WARN] counts for the
# banner (note_robocop_not_ready, k378); a wait that ends on a readable
# Deployment with no pod Ready says none, and its caller decides.
sub wait_robocop_ready {
    my ($self, $api, $timeout) = @_;
    $timeout //= 60;

    my $deadline = time + $timeout;
    my $why;
    while (1) {
        (my $dep, $why) = OCP::Cmd::Apply::K8s::read_or_why('Deployment ocp-system/robocop',
            sub { $api->get('Deployment', 'robocop', namespace => 'ocp-system') });
        if ($dep) {
            my $ready = eval { $dep->status->readyReplicas } // 0;
            return 1 if $ready && $ready >= 1;
        }
        last if time >= $deadline;
        $self->wait_seconds(5);
    }
    if ($why) {
        print STDERR "  [WARN] robocop not seen ready: $why\n";
        note_robocop_not_ready($self);
    }
    return 0;
}

# robocop not seen Ready, counted in {_apply_warnings} once (k378): the banner
# reads WITH WARNINGS, the exit code stays (k367). Its two [WARN]s -- the wait
# above ending on a failed read, worker_step's fallback to the CLI (k318) --
# have the one cause, so a run that prints both carries one tag. The CLI
# brings the workers up all the same; robocop, which drives every later worker
# change, does not run.
sub note_robocop_not_ready {
    my ($self) = @_;
    return unless ref $self;
    my $tag = 'robocop not ready';
    push @{ $self->{_apply_warnings} }, $tag
        unless grep { $_ eq $tag } @{ $self->{_apply_warnings} // [] };
    return;
}

# Where robocop runs for this apply (k482), once per run: 'cluster' or
# 'external' as robocop.run says, 'off' for robocop: false or enabled: false,
# and for no robocop: block at all one read of Deployment ocp-system/robocop:
#
#   404      'off'    -- what a hetzner cluster without the block is now
#   found    'legacy' -- an older OCP turned robocop on for the hetzner
#                        provider. This run keeps it as robocop.run cluster
#                        would (the Deployment, its credentials, the token
#                        Secret): an apply that dropped it would leave an old
#                        image running against a newer cluster (k487). The
#                        operator is told on STDERR, counted for the banner,
#                        on every apply until the block is written.
#   any other failure 'unknown' -- the robocop step fails with the cause
#                        ({_robocop_mode_error}), nothing is written for
#                        robocop and nothing removed (k328).
#
# Memoized on the apply, so the token Secret (ensure_provider_cr), the robocop
# step and the dry run agree, and the [WARN] is said once.
sub robocop_mode {
    my ($self, $api, $config) = @_;
    return $self->{_robocop_mode} if ref $self && defined $self->{_robocop_mode};

    my $mode = $config->robocop_in_cluster       ? 'cluster'
             : $config->robocop_external         ? 'external'
             : exists $config->spec->{robocop}   ? 'off'
             :                                     undef;
    unless (defined $mode) {
        my $dep = eval { OCP::Cmd::Apply::K8s::read_or_absent('Deployment ocp-system/robocop',
            sub { $api->get('Deployment', 'robocop', namespace => 'ocp-system') }) };
        if (my $err = $@) {
            $mode = 'unknown';
            $self->{_robocop_mode_error} = OCP::ErrorLine::cause_line($err) if ref $self;
        }
        elsif ($dep) {
            $mode = 'legacy';
            print STDERR "  [WARN] robocop runs in this cluster because older OCP turned it on for a\n"
                . "         Hetzner provider; write `robocop: true` (or `robocop: { run: external }`)\n"
                . "         into ocp.yaml — nothing was switched off.\n";
            push @{ $self->{_apply_warnings} }, 'robocop block' if ref $self;
        }
        else {
            $mode = 'off';
        }
    }
    $self->{_robocop_mode} = $mode if ref $self;
    return $mode;
}

# The in-cluster robocop objects, in the order they are removed: the
# Deployment first, so nothing that mounts the Secrets outlives them.
our @ROBOCOP_OBJECTS = (
    [ Deployment => 'robocop' ],
    [ Secret     => 'robocop-credentials' ],
    [ Secret     => 'hetzner-api-token-hetzner' ],
);

# Whether ocp.yaml says robocop does not run in the cluster (k482): robocop:
# false, enabled: false or run: external. No robocop: block at all is not
# saying so -- that cluster may run the robocop an older OCP turned on, kept
# by robocop_mode ('legacy').
sub robocop_removal_wanted {
    my ($self, $config) = @_;
    return 1 if $config->robocop_external;
    return exists $config->spec->{robocop} && !$config->robocop_enabled ? 1 : 0;
}

# Takes the in-cluster robocop out when ocp.yaml says it does not run there
# (robocop_removal_wanted; maintainer decision on k482): Deployment
# ocp-system/robocop, Secret robocop-credentials and the provider token
# Secret hetzner-api-token-hetzner -- the token stays in secrets.yaml, where
# the CLI reads it (local_provider_token). One STDOUT line per object removed;
# a 404 is said by nothing; any other failure is an [!!] on STDERR with the
# cause, counted in {_failed_components}, and the next object is still tried.
#
# With dry_run => 1 nothing is deleted: each object is read, and one that is
# there is said as "would remove". Returns the dry run's entries (the name of
# one it would remove, or an error entry for one it could not read) in the
# shape OCP::Cmd::Apply::Drift counts; the real run returns nothing.
sub remove_robocop {
    my ($self, $api, $config, %opt) = @_;
    my $why = 'robocop does not run in this cluster (ocp.yaml); the token stays in secrets.yaml';
    my @found;

    for my $obj (@ROBOCOP_OBJECTS) {
        my ($kind, $name) = @$obj;
        my $label = "$kind/$name";

        if ($opt{dry_run}) {
            my $there = eval { OCP::Cmd::Apply::K8s::read_or_absent("$kind ocp-system/$name",
                sub { $api->get($kind, $name, namespace => 'ocp-system') }) };
            if (my $err = $@) {
                my $cause = OCP::ErrorLine::cause_line($err);
                print "  [robocop] $label could not be checked\n";
                print STDERR "  [!!] $label not checked: $cause\n";
                push @found, { kind => 'error', label => $label, cause => $cause,
                               message => "$label: $cause" };
            }
            elsif ($there) {
                print "  [robocop] $label is there\n"
                    . "          would remove it: $why\n";
                push @found, "remove $label";
            }
            next;
        }

        if (eval { $api->delete($kind, name => $name, namespace => 'ocp-system'); 1 }) {
            print "  [ok] Removed $label: $why\n";
            next;
        }
        next if OCP::ErrorLine::api_status_is($@, 404);    # not there: nothing to say
        print STDERR "  [!!] Could not remove $label: ".OCP::ErrorLine::cause_line($@)."\n";
        push @{ $self->{_failed_components} }, "remove $label" if ref $self;
    }
    return @found;
}

# The token the CLI decrypted from secrets.yaml, as from_cr's token argument
# (k482): the stand-in for a hetzner-api-token-hetzner Secret that is not in
# the cluster because robocop does not run there. Only for hetzner-default,
# the CR ensure_provider_cr derives from secrets.yaml -- never for a CR from
# `ocp provider add`, which may hold another project's token (k181). An empty
# list when there is none to hand in; from_cr then says the Secret's 404.
# $secrets may be a code ref returning the OCP::Secrets, asked only for
# hetzner-default -- ocp node rm builds none for another provider.
sub local_provider_token {
    my ($self, $prov, $secrets) = @_;
    return () unless $secrets
        && ($prov->{spec}{type} // '') eq 'hetzner'
        && ($prov->{metadata}{name} // '') eq 'hetzner-default';
    my $token = eval {
        $secrets = $secrets->() if ref $secrets eq 'CODE';
        $secrets->hetzner_token;
    };
    return defined $token && length $token ? (token => $token) : ();
}

# Drive worker reconcile. Either poll CR phases (if robocop is running)
# or run the CLI reconcile path (via OCP::Node) in-process. Returns a
# list of { name, phase, message } results.
sub drive_workers {
    my ($self, $api, $config, $deps) = @_;

    # $deps->{names} narrows the drive to the workers this run created (the
    # reconcile path, k26); the fresh deploy leaves it out and drives every
    # worker in ocp.yaml.
    my @names = $deps->{names}
        ? @{ $deps->{names} }
        : map { $_->{metadata}{name} } worker_ocpnodes($config);

    if ($deps->{robocop_ready}) {
        return poll_nodes_until_terminal($self, $api, \@names, 600);
    }

    # CLI fallback: drive each OCPNode via OCP::Node.
    return cli_reconcile_workers($self, $api, $config, \@names, $deps);
}

# A read that fails is read again like an OCPNode still on its way; a worker
# that times out on one has the last read's why in its message -- "OCPNode ...
# not found" for a 404, the cause for any other failure (k330).
sub poll_nodes_until_terminal {
    my ($self, $api, $names, $timeout) = @_;
    $timeout //= 600;
    my $ns = 'ocp-system';

    my $deadline = time + $timeout;
    my (%terminal, %why);

    while (time < $deadline && scalar(keys %terminal) < scalar(@$names)) {
        for my $name (@$names) {
            next if $terminal{$name};
            (my $cr, $why{$name}) = OCP::Cmd::Apply::K8s::read_or_why("OCPNode $ns/$name",
                sub { $api->get('OCPNode', $name, namespace => $ns) });
            my $hash = $cr
                ? (ref($cr) eq 'HASH' ? $cr : $api->k8s->object_to_struct($cr))
                : undef;
            my $phase = $hash && $hash->{status} && $hash->{status}{phase} || 'Pending';
            my $msg   = $hash && $hash->{status} && $hash->{status}{message} || '';
            if ($phase eq 'Ready' || $phase eq 'Failed') {
                $terminal{$name} = { name => $name, phase => $phase, message => $msg };
            }
        }
        last if scalar(keys %terminal) == scalar(@$names);
        $self->wait_seconds(10);
    }

    my @results;
    for my $name (@$names) {
        push @results, $terminal{$name} // {
            name    => $name,
            phase   => 'Unknown',
            message => "timed out waiting for phase (after ${timeout}s)"
                     . ($why{$name} ? "; $why{$name}" : ''),
        };
    }
    return @results;
}

# The line OCP::Node hands its warnings and notes to on the CLI path (k254),
# here and in `ocp node add`. A warning is a [WARN] on STDERR -- the node-ip
# mismatch it finds at the Ready transition, "<name>: <diagnosis>", is the one
# this path can reach -- a note goes out as OCP::Node itself writes it without
# a logger. Robocop hands its own (OCP::Robocop::Controller::_node_logger).
sub node_logger {
    return sub {
        my ($level, $msg) = @_;
        print STDERR ($level eq 'warn' ? '[WARN] ' : '[node] ') . $msg . "\n";
        return;
    };
}

sub cli_reconcile_workers {
    my ($self, $api, $config, $names, $deps) = @_;
    my $ns = 'ocp-system';

    my $ssh_key_path = $deps->{ssh_key_path};
    my $cp_ip        = $deps->{cp_ip};
    my $secrets      = $deps->{secrets};
    my $distribution = $config->distribution || 'rke2';

    # The apiserver tls-san set every joining control plane must advertise: all
    # control-plane addresses, so TLS holds against any server and not just
    # police1 (k137). cp_ip (police1's advertised address) folds in for the
    # fresh-Hetzner case where the spec pins no CP addresses yet. Assembled once
    # and passed only to control-plane role nodes below -- a worker joins as an
    # agent and advertises nothing.
    my @cp_sans = OCP::Cmd::Apply::Bootstrap::cp_tls_sans($config, $cp_ip);

    # What a machine that will not answer probably means, ready to print.
    #
    # $deps carries only the key's PATH, but the OCP::ClusterKey it came from
    # is parked on the command object by
    # OCP::Cmd::Apply::Bootstrap::setup_ssh_key — which is exactly what the
    # caching in OCP::Role::Cmd was built for, and the only route this sub has
    # to the key's ORIGIN. A path cannot answer "was this the admin key", and
    # rebuilding the condition here would be a second copy of a decision that
    # already has one home.
    #
    # The non-building lookup on purpose: a rollout must not stop for a PIN2
    # prompt just to work out whether to print a paragraph. No key on the
    # object, no hint.
    #
    # OCP::Node learns none of this. It is the same class robocop runs in the
    # cluster, where `ocp keys show` is not a command anyone can type; robocop
    # also joins with the robo key, so its failure is a different one
    # (k97, ADR 0027).
    my $key  = $self->cluster_ssh_key_if_known($config);
    my $hint = $key ? $key->migration_hint : '';

    # One appearance per run, the way `ocp destroy` does it: five unreachable
    # machines are five failures, not five essays.
    my $hinted = 0;

    # The join token once, reused for every worker: secrets.yaml's join_token
    # when it holds one (k501), else read off the CP over SSH and stored in
    # secrets.yaml (k503).
    my $join_token = '';
    my $server_url = $config->join_url($cp_ip);
    my $ssh_key    = eval { path($ssh_key_path)->slurp } // '';

    my $read_over_ssh;
    eval {
        $join_token = $self->stored_join_token($secrets);
        unless (defined $join_token) {
            $join_token = $self->read_cp_join_token($config, $cp_ip, $ssh_key_path);
            $read_over_ssh = 1;
        }
    };
    if ($@ || !$join_token) {
        # The control plane itself refused the key — same diagnosis, and the
        # workers below are never attempted, so this is the only place it can
        # be said on this run.
        print STDERR $hint if $hint && !$hinted++;
        my @results = map { {
            name    => $_,
            phase   => 'Failed',
            message => "Could not read join token from CP: " . ($@ // 'empty'),
        } } @$names;
        return @results;
    }
    # After the check above: it reads $@, which the store's own eval resets.
    $self->keep_join_token($secrets, $join_token) if $read_over_ssh;

    # The project's kubeconfig, read once for every node (k196): OCP::Node
    # hands it to a worker's agent install, which checks the agent's version
    # against the control plane's before it touches the machine.
    # The control plane's own server where kubeconfig.yaml names the
    # api_endpoint (k137): the join reads it from this machine.
    my $kubeconfig = $secrets && OCP::Kubeconfig->for_ocp($secrets->read_kubeconfig);

    my @results;
    for my $name (@$names) {
        # Only a 404 is the CR not there; any other failed read is named with
        # its cause (k330).
        my $cr = eval { OCP::Cmd::Apply::K8s::read_or_absent("OCPNode $ns/$name",
            sub { $api->get('OCPNode', $name, namespace => $ns) }) };
        if (my $err = $@) {
            chomp $err;
            push @results, { name => $name, phase => 'Failed', message => $err };
            next;
        }
        my $hash = $cr
            ? (ref($cr) eq 'HASH' ? $cr : $api->k8s->object_to_struct($cr))
            : undef;
        unless ($hash) {
            push @results, { name => $name, phase => 'Failed',
                             message => 'CR not found after ensure' };
            next;
        }

        # from_cr reads its argument as a plain hash ($cr->{spec}{hetzner}...).
        # get() returns a typed IO::K8s object, which only answers that because
        # IO::K8s objects happen to be blessed hashes -- convert it, the way
        # the OCPNode above and OCP::Robocop::Controller already do. The struct
        # is captured because the cluster-wide GPU flags are read off it too.
        my $prov_struct;
        my $provider = eval {
            my $prov_cr = $api->get('OCPNodeProvider',
                $hash->{spec}{providerRef}, namespace => $ns);
            $prov_struct = ref($prov_cr) eq 'HASH'
                ? $prov_cr : $api->k8s->object_to_struct($prov_cr);
            OCP::Provider->from_cr($prov_struct, k8s => $api,
                local_provider_token($self, $prov_struct, $secrets));
        };
        if ($@ || !$provider) {
            push @results, { name => $name, phase => 'Failed',
                             message => "Provider resolve failed: " . ($@ // 'unknown') };
            next;
        }

        # The cluster-wide gpu.enabled / gpu.driver reach OCP::Node the same way
        # robocop feeds them (OCP::Robocop::Controller): off the provider CR, so
        # the CLI reconcile path and the controller honour the switch
        # identically. Absent from a CR that predates the field means absent
        # here, and OCP::Node keeps OCP::Rex's default (k31).
        my %gpu_flags = OCP::Provider->gpu_flags_from_cr($prov_struct);
        # ocp.yaml's system: block, off the same CR (k217).
        my %system_flags = OCP::Provider->system_flags_from_cr($prov_struct);

        my $node = OCP::Node->from_cr($hash,
            k8s          => $api,
            provider     => $provider,
            ssh_key      => $ssh_key,
            # Named as the operator knows it in a refusal (k226), when the
            # key object is on hand -- the same lookup as the hint above.
            ($key ? (ssh_key_label => $key->label) : ()),
            # And which key it is, so a refusal names the missing one (k209).
            ($key && $key->origin eq 'admin' ? (ssh_key_purpose => 'admin') : ()),
            server_url   => $server_url,
            join_token   => $join_token,
            distribution => $distribution,
            verbose      => $self->ocp->verbose,
            ($kubeconfig ? (kubeconfig => $kubeconfig) : ()),
            (($hash->{spec}{role} // '') eq 'control-plane'
                ? (tls_san => \@cp_sans, pod_cidr => $config->pod_cidr) : ()),
            # ocp.yaml's registry: block, the mirrors police1's install got
            # (k508); every role's registries.yaml names them.
            registry_cfg => $config->registry_config,
            %gpu_flags,
            %system_flags,
            # --clean_cilium_residue (k406), for the installs this run drives.
            clean_cilium_residue => $self->clean_cilium_residue ? 1 : 0,
            # An additional control plane's node-ip mismatch as a [WARN] of
            # this run's (k254), worded as `ocp node add` says it.
            logger       => node_logger(),
        );

        # The interval is this path's own (workers are driven one after the
        # other, so poll less often); the budget is not. It is the same
        # question `ocp node add` asks, and OCP::Node answers it once, in
        # $OCP::Node::READY_TIMEOUT -- the 600 named here was a third copy of a
        # number that no longer covered the waits underneath it (k109).
        my $ok = eval { $node->reconcile_until_ready(interval => 10) };
        my $phase = $ok ? 'Ready' : ($node->phase || 'Failed');

        # Only from here, where a key was actually offered to a machine. The
        # two `next` branches above failed before any SSH happened — blaming
        # authorized_keys for a missing CR would be a guess wearing a
        # diagnosis's clothes.
        #
        # Printed as it happens rather than after the loop, so the operator
        # reads it at the first refusal instead of after four more timeouts.
        # The result row is unchanged: this worker stays Failed and `ocp
        # apply` still ends the way it would have. On STDERR: it explains a
        # failure (k226).
        print STDERR $hint if !$ok && $hint && !$hinted++;

        push @results, {
            name    => $name,
            phase   => $phase,
            message => $hash->{status}{message} // '',
        };
    }
    return @results;
}

# The closing word on each node the step drove. A node that is Ready is
# progress, on STDOUT. One that is not -- Failed, or still short of Ready when
# the wait ended -- did not come up, and its message is why: that is
# diagnosis, on STDERR (k226; the per-node counterpart of k204's phase line in
# `ocp node add`). The callers count the same rows as unfinished (k226).
sub print_worker_status {
    my ($self, $results, $label) = @_;
    $label //= 'Worker';
    return unless $results && @$results;
    print "\n";
    print "  $label status:\n";
    for my $r (@$results) {
        my $tag = $r->{phase} eq 'Ready'  ? '[ok]'
                : $r->{phase} eq 'Failed' ? '[!!]'
                :                           '[..]';
        my $line = "    $tag $r->{name} — $r->{phase}" .
              ($r->{message} ? " ($r->{message})" : "");
        if ($r->{phase} eq 'Ready') { print "$line\n" }
        else                        { print STDERR "$line\n" }
    }
}

# The rows of a worker step that did not end Ready, as the names an
# unfinished apply reports (OCP::Cmd::Apply::Health::finish): "worker NAME",
# or "control plane NAME" for a joining control plane. Everything short of
# Ready counts -- the run is over, and that node is not at spec.
sub unready_nodes {
    my ($self, $results, $label) = @_;
    $label //= 'worker';
    return map { "$label $_->{name}" }
           grep { ($_->{phase} // '') ne 'Ready' } @{ $results // [] };
}

1;

__END__

=head1 SEE ALSO

L<OCP::Cmd::Apply>, L<OCP::Node>, L<OCP::K8s>.

=cut
