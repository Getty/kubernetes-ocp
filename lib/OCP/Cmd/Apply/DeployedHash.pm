package OCP::Cmd::Apply::DeployedHash;
# ABSTRACT: Track which manifests OCP last rolled out to the cluster

use strict;
use warnings;

=head1 SYNOPSIS

    my $hashes = OCP::Cmd::Apply::DeployedHash::load($apply, $config);
    OCP::Cmd::Apply::DeployedHash::save($apply, $config, 'registry', $hash);
    OCP::Cmd::Apply::DeployedHash::forget($apply, $config, 'amd-gpu-device-plugin');

=head1 DESCRIPTION

The hashes say what OCP last rolled out, not what the cluster has. They are
an optimisation over re-applying everything (ADR 0008) and never evidence on
their own: every component that consults them also asks the cluster whether
the thing is actually there before it claims to be up to date. A record
without that question survived C<ocp destroy> and told a freshly built
cluster its registry was already deployed.

They live in the cluster object's C<status.hashes> (L<OCP::ClusterObject>,
k480), reached through the apply's C<_cluster_object>; F<.ocp/deployed.yaml>,
where they were kept before, is adopted into it and removed by
L<OCP::Cmd::Apply::CR/ensure_cluster_object> before the first read -- on
the reconcile path; right after a bootstrap it belongs to an earlier cluster
and is dropped unread. A dry
run adopts nothing, so it reads what that file still records under what the
object records: what the run after it would see.

L<OCP::Cmd::Apply> re-exports these as C<_load_deployed_hashes>,
C<_save_deployed_hash> and C<_report_component> — the test surface, and the
call site that the rest of C<Apply.pm> still uses, stays the same.

=cut

sub load {
    my ($self, $config) = @_;
    my $object = $self->_cluster_object;
    my $hashes = $object->hashes;
    return $hashes unless $self->dry_run;

    my %file  = $object->legacy_files($config);
    my $local = -f $file{deployed} ? $self->ocp->load_file($file{deployed}->stringify) : undef;
    return $hashes unless ref $local eq 'HASH';
    return { (map { ($_ => $local->{$_}) } grep { defined $local->{$_} && !ref $local->{$_} && length $local->{$_} } keys %$local),
             %$hashes };
}

sub save {
    my ($self, $config, $component, $hash) = @_;
    $self->_cluster_object->set_hash($component, $hash);
    return;
}

# Drops the record of a component OCP removed from the cluster, so the next
# run does not read it as deployed. Nothing to drop is nothing to write.
sub forget {
    my ($self, $config, $component) = @_;
    return unless exists load($self, $config)->{$component};
    $self->_cluster_object->forget_hash($component);
    return;
}

# One vocabulary for what a hash-gated setup step did. The step itself is the
# only place that knows — it holds both the record and the answer from the
# cluster — so reconcile reports its verdict instead of forming a second one
# from the file. Returns whether anything changed, which is what the reconcile
# summary counts.
#
# 'skipped' is the odd one out: the component is not part of this cluster's
# spec (no NVIDIA card, gpu.enabled: false), so there is nothing to be up to
# date about. The step has already printed why on the line above; this one only
# states the verdict, and it counts as no change — a cluster with no GPU must
# not read as "1 component updated" on every run.
#
# 'removed' is a change: the component left the spec (the AMD GPU stack, k251)
# and this run took it out of the cluster.
#
# $changed says what an 'updated' changed: the manifest, for the hash-gated
# components. The Cilium Gateway's step reads metadata.generation, which
# moves with the spec and nothing else, so it says 'spec changed', as the
# step's own line does (k318).
sub report_component {
    my ($self, $label, $outcome, $changed) = @_;
    $outcome //= 'unchanged';
    $changed //= 'manifest changed';

    my %line = (
        unchanged => "$label up to date",
        deployed  => "$label deployed (was missing)",
        restored  => "$label redeployed (was gone from the cluster)",
        updated   => "$label updated ($changed)",
        skipped   => "$label skipped",
        removed   => "$label removed (no longer selected)",
    );

    print "  [ok] " . ($line{$outcome} // "$label $outcome") . "\n";

    return $outcome eq 'unchanged' || $outcome eq 'skipped' ? 0 : 1;
}

1;

__END__

=head1 SEE ALSO

L<OCP::Cmd::Apply>, L<OCP::ClusterObject>.

=cut
