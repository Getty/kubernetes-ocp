package OCP::Node;
# ABSTRACT: Trigger-neutral node reconcile state machine

use Moo;
use File::Temp ();
use Scalar::Util ();
use Socket ();
use Time::Piece ();
# The distribution's display name for the Joining message. OCP::Cmd::Apply::
# Bootstrap::dist_label gives the same answer, but lives in the CLI; this
# module is robocop's too.
use Rex::Rancher::Distribution;
# spec.nodeIP is refused in the words --node_ip and ocp.yaml are (k254).
use OCP::Choices;
use OCP::K8s;
use OCP::KnownHosts;
use OCP::ErrorLine ();
use OCP::NodeMeta;
# ssh_class and rex_class default to these by name. Nothing else in the
# reconcile path loads them, so without these two lines _install_kubernetes
# dies on ->new the first time it runs against a real host.
use OCP::Rex;
use OCP::SSH;
use OCP::TempKeyPair;
use OCP::Versions;
use namespace::clean;

has cr            => (is => 'ro', writer => '_set_cr', required => 1);
has k8s           => (is => 'ro', required => 1);
has provider      => (is => 'ro');
has ssh_key       => (is => 'ro');
# What ssh_key is called where it came from -- "the admin key 'admin-ssh' from
# keys.yaml" -- for a refused-key message, which would otherwise name the
# temporary copy this class writes (k226). Whoever hands the key in knows its
# name; absent, OCP::SSH names the file.
has ssh_key_label => (is => 'ro');
# Which secure-mode key ssh_key is: 'admin' (the CLI) or 'automation'
# (robocop's robo key). Handed to OCP::SSH as key_purpose, so a refusal names
# the missing key and `ocp keys authorized-keys --purpose ...` (k209). Absent
# -- dev mode's bootstrap key -- the refusal stays generic.
has ssh_key_purpose => (is => 'ro');
has server_url    => (is => 'ro');
has join_token    => (is => 'ro');
has distribution  => (is => 'ro', default => sub { 'rke2' });
# ocp.yaml's registry: block -- a hash of cache, upstream and name, the shape
# of that block and of the cluster object's spec.registry (k508). Cluster-wide
# and not on the OCPNode, so it arrives from outside like tls_san: the CLI
# hands OCP::Config->registry_config, robocop the cluster object's
# spec.registry. Each value set goes to the join task as registry_cache /
# registry_upstream / registry_name, the parameters police1's install gets;
# unset (or empty) leaves the Rexfile's defaults in charge, the NodePorts of
# ocp-cache and ocp-registry and the name ocp.internal.
has registry_cfg  => (is => 'ro');
has verbose       => (is => 'ro', default => 0);

# Optional coderef ->($level, $msg), level 'warn' or 'info' (k242): robocop
# hands one that stamps and routes the line like its own log. Unset (the CLI):
# the line is a plain warn, prefixed '[node] '.
has logger        => (is => 'ro');

# The apiserver tls-san entries an additional control plane must advertise: the
# full set of control-plane addresses, so TLS holds against every server and not
# just police1 (k137, point 1). An arrayref, assembled by the caller from
# OCP::Cmd::Apply::Bootstrap::cp_tls_sans -- OCP::Node is trigger-neutral and has
# no ocp.yaml, so the set has to arrive from outside, the same way server_url and
# join_token do. Only a control-plane role uses it (a worker joins as an agent
# and advertises nothing); this node's own resolved address is folded in at
# install time so a fresh cloud CP always advertises at least itself and police1.
has tls_san       => (is => 'ro');

# network.pod_cidr of the cluster (k184). A control plane joining as another
# RKE2 server must repeat the first server's cluster-cidr -- RKE2 refuses a
# mismatch -- so, like tls_san, it arrives from outside. Unset leaves the
# Rexfile's own fallback in charge. A worker takes none.
has pod_cidr      => (is => 'ro');

# A kubeconfig of the cluster, as content (k196). A worker's agent install
# hands it to Rex::Rancher, which then reads the control plane's version
# through the API and refuses an agent of a newer minor before the machine is
# touched -- a kubelet must never be newer than its API server. The Rex run
# happens on this machine, so it takes a file: written here, like the key
# pair, and kept as long as this object lives. `ocp apply` and `ocp node add`
# pass the project's kubeconfig, robocop its own service account as one
# (OCP::Kubernetes->in_cluster_kubeconfig, k205). A control plane takes none:
# it joins as a server.
has kubeconfig    => (is => 'ro');
has _kubeconfig_file => (is => 'lazy', builder => '_build_kubeconfig_file');

sub _build_kubeconfig_file {
    my ($self) = @_;
    my $fh = File::Temp->new(TEMPLATE => 'ocp-kubeconfig-XXXXXX', SUFFIX => '.yaml', TMPDIR => 1);
    print {$fh} $self->kubeconfig;
    close $fh or die "Cannot write the kubeconfig for the Rex run: $!\n";
    return $fh;
}

# Cluster-wide GPU switches, from ocp.yaml's gpu: block. They are not on the
# OCPNode CR -- they are the same for every node of a provider, and robocop
# never sees ocp.yaml, so `ocp apply` copies them onto the OCPNodeProvider CR
# and the caller reads them back with OCP::Provider->gpu_flags_from_cr and
# hands them here (k31). Both stay undef when the provider CR predates the
# field, which is what keeps a worker's install identical to the pre-k31
# baseline: _install_kubernetes then leaves the Rex parameter out and lets
# OCP::Rex's own default win. gpu_enabled is 0/1; gpu_driver is 'host' or
# 'operator'.
has gpu_enabled   => (is => 'ro');
has gpu_driver    => (is => 'ro');
# gpu.toolkit, same channel (k223): 0 has the install task write the node's
# CDI specs, because the operator runs no toolkit DaemonSet that would. Undef
# leaves the Rexfile's default (toolkit true, no CDI of OCP's) in charge.
has gpu_toolkit   => (is => 'ro');
# gpu.amd.integrated (k250): set up integrated AMD GPUs on every node of the
# cluster. Carried on the OCPNodeProvider CR like gpu_toolkit (k253) and
# OR-ed with the node's own spec.gpu, see _install_kubernetes. Undef (a
# provider CR predating the field) leaves spec.gpu the only way in.
has gpu_amd_integrated => (is => 'ro');

# ocp.yaml's system: block, cluster-wide like the GPU switches above and
# carried the same way, on the OCPNodeProvider CR (OCP::Provider->
# system_flags_from_cr, k217). Undef leaves the install task's own default
# (UTC, en_US.UTF-8, ntp on) in charge.
has timezone      => (is => 'ro');
has locale        => (is => 'ro');
has ntp           => (is => 'ro');
has reconciler_id => (is => 'ro', default => sub { 'cli' });
# Clear Cilium's leftover datapath state on the machine without a reboot,
# where the install would refuse the host otherwise (k406): handed to the
# install task as clean_cilium_residue. Set by whoever drives the node --
# `ocp apply --clean_cilium_residue` and `ocp node add --clean_cilium_residue`
# do. The OCPNode's spec.cleanCiliumResidue asks the same of whoever installs
# it (k422): `ocp node add` writes it when robocop joins the node. See
# _cleans_cilium_residue.
has clean_cilium_residue => (is => 'ro', default => 0);

# Set when the last reconcile left the node alone because another reconciler
# holds its lease (k227): the lease as found, or why it could not be taken.
# Not an error -- the holder carries on -- so it goes nowhere near status;
# robocop says it in its log, the CLI's poll loop simply looks again.
has lease_conflict => (is => 'rwp', init_arg => undef);

# Sticky version of the above (k232): the first lease this object ever left a
# node to, kept across later passes. See _patch_status.
has lease_conflict_seen => (is => 'rwp', init_arg => undef);

# Set when the last teardown failed at the machine -- the server delete or the
# uninstall -- rather than before it (k229). A fact, not advice: what to do
# about it depends on who called, and only `ocp node rm` has a --keep-machine
# to offer; robocop retries.
has machine_cleanup_failed => (is => 'rwp', init_arg => undef);

# Set when this pass met a host key other than the one pinned in
# status.hostKeys (k171). Like lease_conflict, a fact for the caller: the
# phase was not touched, only status.message says so, and reconcile_until_ready
# stops watching because waiting cannot change the answer.
has host_key_mismatch => (is => 'rwp', init_arg => undef);

# The known_hosts file every SSH/Rex contact of this node verifies against,
# alive as long as the node object (k171). Seeded from status.hostKeys before
# a contact -- so the trust is the one the FIRST contact established, wherever
# this reconcile runs (CLI, or whichever robocop pod) -- and empty for a node
# that has none yet, which is trust on first use.
has _node_known_hosts => (is => 'lazy', builder => '_build_node_known_hosts');

sub _build_node_known_hosts {
    return File::Temp->new(TEMPLATE => 'ocp-node-known_hosts-XXXXXX', TMPDIR => 1);
}

has ssh_class    => (is => 'ro', default => sub { 'OCP::SSH' });
has rex_class     => (is => 'ro', default => sub { 'OCP::Rex' });

# The key pair this node's Rex and SSH calls run on, alive as long as the node
# object and removed with it.
#
# It used to be a bare File::Temp holding the private half, which left every
# worker install pointing REX_PUBLIC_KEY at a file nobody had written:
# OCP::Rex sets it to key_file . '.pub' unconditionally, and nothing here put
# anything there (k93, the worker-path twin of k87). OCP::TempKeyPair
# writes both halves and owns both.
#
# The public half is DERIVED from `ssh_key` rather than passed in, and that is
# what keeps this class trigger-neutral: `ocp node add` could hand one over
# (it holds an OCP::ClusterKey, which has both), but robocop cannot -- the
# controller is handed private key material and nothing else, with no key
# store and no project directory in the container. A public half that only
# the CLI could supply would fix the CLI and leave the controller exactly as
# broken.
has _ssh_key_file => (is => 'lazy', builder => '_build_ssh_key_file');

sub _build_ssh_key_file {
    my ($self) = @_;
    return OCP::TempKeyPair->for_private_key($self->ssh_key);
}

# The two values spec.role may take, in the order the CRD lists them.
#
# The OCPNode CRD says the same thing in `enum: [control-plane, worker]`, and
# that duplication is the point rather than an accident: a CLI that does not
# check its own --role hands the typo to the API server, and the operator is
# shown a Kubernetes 422 about a schema instead of a sentence about what they
# typed (k103). Reading the CRD at flag-check time would mean parsing a
# share file on every `ocp node add` -- and the CRD installed in the cluster
# is not necessarily the one in this share dir anyway.
#
# So: two spellings, held together by a test.
# t/75-unknown-input-lists-choices.t reads the enum out of
# share/robocop/crds/ocpnode.yaml and asserts it against this list, which is
# the honest version of "one source" here (k102, k109).
#
# It lives on OCP::Node and not in the command because the set is a fact
# about a node, not about a CLI flag -- this class is trigger-neutral and
# robocop reads the same roles out of the same CRs.
my @ROLES = ('control-plane', 'worker');

sub roles { return @ROLES }

=head1 METHODS

=method roles

    my @roles = OCP::Node->roles;   # control-plane, worker

The values C<spec.role> may take, in the order the OCPNode CRD lists them.
The single source for the set on the Perl side: C<ocp node add> checks
C<--role> against it before touching the API, so a typo is answered by OCP
naming the two roles rather than by a raw Kubernetes 422 about an enum.

The CRD in F<share/robocop/crds/ocpnode.yaml> spells the same set a second
time -- it has to, nothing in a YAML schema can call Perl.  A test reads the
enum and asserts it against this list, so the two cannot drift.

=cut

sub known_role {
    my ($class, $role) = @_;
    return 0 unless defined $role;
    return scalar grep { $_ eq $role } @ROLES;
}

=method known_role

    die ... unless OCP::Node->known_role($role);

True if C<$role> is one of L</roles>.  C<undef> is not.

=cut

# The finalizer that keeps a worker's OCPNode in the API until its machine is
# cleaned up (k179). Deleting an OCPNode used to be the end of it: robocop
# ignored the DELETED event, and a Hetzner server kept running and billing with
# no record left. With the finalizer a delete only sets deletionTimestamp;
# robocop sees that, runs teardown, and teardown removes the finalizer as its
# last step before the objects go -- whoever runs it, robocop or `ocp node rm`.
#
# Only on workers OCP brought up. A control plane never gets one: robocop must
# not take a server of the cluster it runs in off its machine. Nor do the
# observational OCPNodes `ocp apply` synthesizes for nodes it found already
# joined (providerRef legacy): OCP did not install those machines.
use constant TEARDOWN_FINALIZER => 'ocp.internal/teardown';

sub wants_finalizer {
    my ($class, $cr) = @_;
    return 0 unless ($cr->{spec}{role} // '') eq 'worker';
    return 0 if ($cr->{metadata}{annotations} // {})->{'ocp.internal/synthetic'};
    return 1;
}

=method wants_finalizer

    OCP::Node->wants_finalizer($cr);

Class method on an OCPNode as a plain hash.  True when the OCPNode should
carry the C<ocp.internal/teardown> finalizer (see L</The teardown finalizer>):
its C<spec.role> is C<worker> and it is not an observational one, marked by
the C<ocp.internal/synthetic> annotation.  False for every control plane.

=cut

sub has_finalizer {
    my ($class, $cr) = @_;
    return scalar grep { $_ eq TEARDOWN_FINALIZER }
        @{ $cr->{metadata}{finalizers} // [] };
}

=method has_finalizer

    OCP::Node->has_finalizer($cr);

Class method on an OCPNode as a plain hash.  True when C<metadata.finalizers>
holds C<ocp.internal/teardown>.

=cut

sub name      { $_[0]->cr->{metadata}{name} }

=method name

C<metadata.name> of the OCPNode.

=cut

sub role      { $_[0]->cr->{spec}{role} }

=method role

C<spec.role> of the OCPNode, C<worker> or C<control-plane> (see L</roles>);
undef when the CR has none.

=cut

sub phase     { $_[0]->cr->{status}{phase} // 'Pending' }

=method phase

C<status.phase> of the OCPNode as the object holds it, C<Pending> when the
status has none yet.  Follows the CR: it changes after every status write and
after L</reconcile_until_ready> reads the CR again.

=cut

sub namespace { $_[0]->cr->{metadata}{namespace} // 'ocp-system' }

=method namespace

C<metadata.namespace> of the OCPNode, C<ocp-system> when the CR has none.

=cut

sub from_cr {
    my ($class, $cr, %deps) = @_;
    return $class->new(cr => $cr, %deps);
}

=method from_cr

    my $node = OCP::Node->from_cr($cr, k8s => $api, provider => $provider, ...);

Builds the node for the OCPNode C<$cr> (a plain hash).  Everything after it is
passed to the constructor as it is, so C<k8s> is required and the other
attributes (see L</Key Attributes>) are as they are there.

=cut

sub _rfc3339_now { Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ') }

sub _lease_parse {
    my $v = shift;
    return unless $v;
    # The holder may itself contain an '@' (robocop@<pod>, k232); the timestamp
    # and the TTL never do, so the greedy first group is unambiguous.
    $v =~ /^(.+)\@([^@]+)\@(\d+)$/ or return;
    return { holder => $1, ts => $2, ttl => $3 };
}

sub _lease_live {
    my $l = _lease_parse(shift);
    return 0 unless $l;
    my $t = Time::Piece->strptime($l->{ts}, '%Y-%m-%dT%H:%M:%SZ')->epoch;
    return (time - $t) < $l->{ttl};
}

sub _lease_mine {
    my ($v, $id) = @_;
    my $l = _lease_parse($v);
    return 0 unless $l;
    return $l->{holder} eq $id;
}

sub _kind { 'OCPNode' }

# --- Kubernetes::REST seam -------------------------------------------------
#
# Kubernetes::REST addresses resources by their registered Kind, never by
# api-version: get('OCPNode', $name, namespace => $ns). The first argument is
# fed to expand_class(), so passing an api-version there ('ocp.internal/v1')
# does not mis-address the request, it dies outright -- "argument is not a
# module name". Every call below therefore goes through these three helpers,
# and OCP::Node no longer knows an api-version at all: the CR hash carries
# apiVersion, and there is nothing left to accidentally pass as arg 0.
#
# The other half of the seam is typing. get() and update() return typed
# IO::K8s objects, while everything else in this class treats `cr` as a plain
# hash. Convert in exactly one place so a typed object can never leak into the
# state machine.

sub _struct {
    my ($self, $obj) = @_;
    return undef unless defined $obj;
    return $obj if ref($obj) eq 'HASH';
    return $self->k8s->k8s->object_to_struct($obj);
}

# get() croaks on 404 rather than returning undef. A CR that is not stored yet
# is not fatal -- callers fall back to the copy they were constructed with.
# Anything else (auth, 5xx, TLS) is fatal and must not be mistaken for
# "absent": treating a failed read as an empty one would take the lease on the
# strength of a CR nobody managed to read. Kubernetes::REST::ensure draws the
# same 404-vs-rest line the same way.
sub _get_cr {
    my $self = shift;
    my $obj = eval {
        $self->k8s->get($self->_kind, $self->name, namespace => $self->namespace);
    };
    if (my $err = $@) {
        die $err unless $self->_api_status_is($err, 404);
        return undef;
    }
    return $self->_struct($obj);
}

# Whether $err is the API's answer $code: an error object's code, or the
# status in a plain message -- never a number in the Perl source location a
# die appends (" at lib/OCP/Node.pm line 409."). That location used to count:
# a fake API without update() died "... line 409.", read as the lease's 409,
# and the CLI waited the whole ready budget out on a lease it could never
# take (k422). The rule lives in OCP::ErrorLine::api_status_is, shared with
# every other module that tells a status from an error (k507); this method
# is the override point for OCP::Node.
sub _api_status_is {
    my ($self, $err, $code) = @_;
    return OCP::ErrorLine::api_status_is($err, $code);
}

# update() takes a blessed IO::K8s object and calls ->metadata on it; handing
# it a plain hash dies with "Can't call method metadata on unblessed
# reference". Build the typed object from the struct we just read, which keeps
# its resourceVersion -- that is what makes two reconcilers racing for the
# lease collide with a 409 instead of silently overwriting each other.
sub _put_cr {
    my ($self, $struct) = @_;
    my $api   = $self->k8s;
    my $class = $api->k8s->expand_class($self->_kind);
    my $updated = $self->_struct($api->update($api->k8s->struct_to_object($class, $struct)));
    $self->_set_cr($updated) if $updated;
    return $updated;
}

# $ttl in seconds, 300 unless the caller needs longer (the install does, see
# $INSTALL_LEASE_TTL).
sub _acquire_lease {
    my ($self, $ttl) = @_;
    my $cr = $self->_get_cr // $self->cr;
    my $ann = $cr->{metadata}{annotations} //= {};
    my $existing = $ann->{'ocp.internal/reconciler-lease'};
    if ($existing && _lease_live($existing) && !_lease_mine($existing, $self->reconciler_id)
        && !$self->_lease_holder_gone($existing)) {
        die "lease held by another reconciler: $existing\n";
    }
    $ann->{'ocp.internal/reconciler-lease'} = sprintf "%s@%s@%d",
        $self->reconciler_id, _rfc3339_now(), $ttl // 300;

    # Two reconcilers that read the CR at the same moment both PUT it with the
    # same resourceVersion, and the second one gets a 409. That is the lease
    # working, not the node failing: said the same way as a lease found held,
    # so reconcile steps aside rather than marking the node Failed (k227).
    my $updated = eval { $self->_put_cr($cr) };
    if (my $err = $@) {
        die "lease held by another reconciler: lost the race for it, the OCPNode "
          . "changed between read and write (409)\n" if $self->_api_status_is($err, 409);
        die $err;
    }
    return $updated;
}

# An external robocop (k482, robocop.run: external) runs outside the cluster
# and has no pod: it leases as robocop-external@<host> and renews the
# coordination.k8s.io/v1 Lease $EXTERNAL_LIVENESS_NAMESPACE/
# $EXTERNAL_LIVENESS_LEASE while it runs. That Lease, not a Pod lookup, says
# whether it is gone. robocop writes it, ocp robocop bundle creates it and
# OCP::Node reads it: the one name for all three.
our $EXTERNAL_HOLDER_PREFIX      = 'robocop-external';
our $EXTERNAL_LIVENESS_LEASE     = 'robocop-external';
our $EXTERNAL_LIVENESS_NAMESPACE = 'ocp-system';

# A live lease of a robocop that provably no longer runs (k232, k482).
#
# robocop@<pod name>: every in-cluster robocop pod leases so; a predecessor
# killed in the middle of an install leaves its lease behind for up to
# $INSTALL_LEASE_TTL, and the successor -- another pod, another name -- would
# otherwise wait that out before it may continue. "Provably": the Pod answers
# 404, or has Succeeded / Failed. A pod that is merely terminating still
# exists and may still be working.
#
# robocop-external@<host>: never a Pod lookup -- there is no pod, and the 404
# a lookup would get stole the lease of a live install. Gone when its liveness
# Lease is absent (404) or stale (renewTime + leaseDurationSeconds in the
# past); see _external_robocop_gone.
#
# Any other answer (API error, no such lookup) is "not known gone" and leaves
# the TTL as the only way out. The CLI ('cli') and the old, pod-less
# 'robocop' leases name no pod, so they only ever expire.
sub _lease_holder_gone {
    my ($self, $lease) = @_;
    my $l = _lease_parse($lease) or return 0;
    return $self->_external_robocop_gone
        if $l->{holder} =~ /^\Q$EXTERNAL_HOLDER_PREFIX\E\@./;
    my ($pod) = $l->{holder} =~ /^robocop\@(.+)$/ or return 0;
    my $obj = eval {
        $self->k8s->get('Pod', $pod, namespace => $self->namespace);
    };
    if (my $err = $@) {
        return $self->_api_status_is($err, 404);
    }
    return 0 unless $obj;
    my $h = $self->_struct($obj);
    my $phase = $h->{status}{phase} // '';
    return ($phase eq 'Succeeded' || $phase eq 'Failed') ? 1 : 0;
}

# The external robocop is gone when its liveness Lease is absent -- a 404, read
# off the APIError's code, not the text: a 500 that quotes "404" is no absent
# Lease -- or stale: renewTime (acquireTime when it has none) plus
# leaseDurationSeconds lies in the past. Everything else is "not known gone",
# fail safe: a failed read, a Lease whose renewTime or leaseDurationSeconds
# cannot be read. Stealing the lease of a live install is the one outcome
# this must never produce; waiting out the TTL is the cost of not knowing.
sub _external_robocop_gone {
    my ($self) = @_;
    my $obj = eval {
        $self->k8s->get('Lease', $EXTERNAL_LIVENESS_LEASE, namespace => $EXTERNAL_LIVENESS_NAMESPACE);
    };
    if (my $err = $@) {
        return Scalar::Util::blessed($err) && $err->can('code') && ($err->code // 0) == 404 ? 1 : 0;
    }
    return 0 unless $obj;
    my $fresh = $self->liveness_lease_fresh($self->_struct($obj)->{spec});
    return defined $fresh && !$fresh ? 1 : 0;
}

# The one reading of the liveness Lease's times (k502), for this class and for
# `ocp node add`, which asks whether an external robocop runs: if they read it
# apart, the lease takeover and node add disagree on whether it is alive.
# Fresh while renewTime (acquireTime when it has none) plus
# leaseDurationSeconds is not past; undef when those cannot be read -- the
# callers decide what not knowing means (here: not gone; node add: not fresh).
sub liveness_lease_fresh {
    my ($self, $spec) = @_;
    return undef unless ref $spec eq 'HASH';
    my $renewed  = _microtime_epoch($spec->{renewTime} // $spec->{acquireTime});
    my $duration = $spec->{leaseDurationSeconds};
    return undef unless defined $renewed && defined $duration && !ref $duration && $duration =~ /\A\d+\z/;
    return $renewed + $duration >= time ? 1 : 0;
}

=method liveness_lease_fresh

    my $fresh = OCP::Node->liveness_lease_fresh($lease->{spec});

Whether the liveness Lease an external robocop renews
(C<$OCP::Node::EXTERNAL_LIVENESS_NAMESPACE>/C<$OCP::Node::EXTERNAL_LIVENESS_LEASE>)
is fresh, from its C<spec> as a plain hash: 1 while C<renewTime>
(C<acquireTime> when it has none) plus C<leaseDurationSeconds> is not past, 0
once it is.  C<undef> when that cannot be read -- no spec, no time, a time
that is no Kubernetes Time or MicroTime, a duration that is no whole number of
seconds.  The one reading for the lease takeover here and for C<ocp node add>,
which asks it whether an external robocop drives the node.

=cut

# Epoch seconds of a Kubernetes Time or MicroTime (2026-12-10T02:00:00Z,
# 2026-12-10T02:00:00.123456Z), undef for anything else.
sub _microtime_epoch {
    my ($time) = @_;
    return undef unless defined $time && !ref $time;
    my ($base, $frac) = $time =~ /\A(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z\z/ or return undef;
    my $t = eval { Time::Piece->strptime($base, '%Y-%m-%dT%H:%M:%S') } or return undef;
    return $t->epoch + ($frac // 0);
}

sub _release_lease {
    my $self = shift;
    # Re-read before writing. Between acquire and release the caller patched
    # /status, and a status write bumps the object's resourceVersion -- PUTting
    # the copy held in memory would send a stale one and 409, leaving the lease
    # stuck until its TTL expired.
    my $cr = $self->_get_cr // $self->cr;
    my $ann = $cr->{metadata}{annotations} // {};
    return unless exists $ann->{'ocp.internal/reconciler-lease'};
    delete $ann->{'ocp.internal/reconciler-lease'};
    return $self->_put_cr($cr);
}

sub _patch_status {
    my ($self, %updates) = @_;
    $updates{lastReconcileTime} //= _rfc3339_now();
    # Not when this pass stepped aside for another reconciler's lease (k232):
    # the one that did the work stays the node's reconciler, the observer
    # that merely saw it become Ready does not take the column over.
    $updates{reconciler}        //= $self->reconciler_id
        unless defined $self->lease_conflict_seen;

    my $status = $self->cr->{status} //= {};
    $status->{$_} = $updates{$_} for keys %updates;

    my $name = $self->name;
    my $ns   = $self->namespace;

    # Must go to /status: the OCPNode CRD enables the status subresource, so a patch
    # against the main endpoint returns 2xx and drops the status silently —
    # every phase transition would live only in this process's memory and no
    # other reader (ocp node ls, the Apply poll loop, a restarted robocop)
    # would ever see it. See OCP::K8s::patch_status.
    return OCP::K8s->patch_status(
        $self->k8s,
        kind      => 'OCPNode',
        name      => $name,
        namespace => $ns,
        status    => \%updates,
    );
}

sub _provision {
    my $self = shift;

    die "cannot provision: phase is not Pending (got: " . $self->phase . ")\n"
        unless $self->phase eq 'Pending';

    $self->_acquire_lease;

    # Under the lease, from the CR as stored now: another reconciler may have
    # provisioned the node between the read this pass started from and the
    # lease. Then there is nothing left to do here (k227).
    unless ($self->phase eq 'Pending') {
        eval { $self->_release_lease };
        return;
    }

    my $result = $self->provider->create_server(
        name => $self->name,
        node => $self->name,
        role => $self->role,
        spec => $self->cr->{spec},
    );

    # An address is not something provisioning knows. The host-based providers
    # hand theirs straight back (it came out of spec.host in the first place),
    # but a cloud provider allocates it when the machine reaches `running`,
    # seconds after create returns -- Hetzner's create_server documents the
    # `ip => undef` it returns for a fresh server.
    #
    # So write the key only when there is one. Two reasons: this is a merge
    # patch, so `publicIP => undef` would DELETE an address an earlier pass had
    # already found; and the message is the only place a human sees what this
    # node is actually waiting on. _install_kubernetes resolves what is missing
    # on the next pass -- that is the phase where the address is needed, and it
    # is re-enterable, whereas a wait here would hold the lease with the
    # provider id not yet written down (k99).
    my $ip = $result->{ip} // $result->{ipv4};
    $ip = undef unless defined $ip && length $ip;

    $self->_patch_status(
        phase      => 'Installing',
        providerId => $result->{id},
        ($ip ? (publicIP => $ip) : ()),
        message    => $ip
            ? 'Server provisioned, installing Kubernetes'
            : 'Server provisioned, waiting for it to report an address',
    );

    # Best-effort. The server exists and the phase is written; a failed release
    # only leaves the lease standing until its 300s TTL, and this same holder
    # re-acquires it on the next pass. Letting that failure out would send
    # reconcile down its catch-all and mark a machine that was provisioned
    # perfectly well as Failed -- which is terminal, so the node would never be
    # picked up again while the server kept running.
    eval { $self->_release_lease };

    return $result;
}

# Where this node can be reached, in the order the answer is cheapest.
#
#   1. status.publicIP  -- already known, and what every later pass sees
#   2. spec.host        -- the ssh/local providers; the user typed it
#   3. the provider     -- the server exists but has not been given an address
#
# Only step 3 is new (k99). It is a completion of the same lookup, not a
# new lifecycle step: `Installing` already means "the server exists, Kubernetes
# is going onto it", and finding out where the machine is belongs to getting
# onto it, exactly like the wait_for_ssh below. A phase of its own would have
# needed a new value in the OCPNode CRD's status.phase enum -- which the API
# server rejects until every deployed cluster's CRD is re-applied -- to make a
# distinction nobody reconciles on.
#
# ssh/local never reach step 3 twice over: their address is in spec.host, and
# their create_server returns `id => undef`, so there is no providerId to ask
# about. Their wait_for_running (OCP::Role::Provider::ExistingHost) is a
# passthrough that would hand back the hashref unchanged anyway.
sub _resolve_host {
    my $self = shift;

    my $host = $self->cr->{status}{publicIP} || $self->cr->{spec}{host};
    return $host if defined $host && length $host;

    my $id = $self->cr->{status}{providerId};
    return undef unless defined $id && length $id;

    # A provider double that does not implement it degrades to the old "nothing
    # to go on" answer rather than dying with a method-resolution error.
    my $provider = $self->provider;
    return undef unless $provider && $provider->can('wait_for_running');

    # spec.address and spec.network (k453): a node to be reached at its
    # address in a Hetzner network gets that address, not its public one. A
    # provider that knows no networks takes them as the hashref it hands
    # back.
    my $spec = $self->cr->{spec} // {};
    my $info = {
        id => $id,
        (defined $spec->{address} ? (address => $spec->{address}) : ()),
        (defined $spec->{network} ? (network => $spec->{network}) : ()),
    };
    # No budget named here on purpose: this is the same wait the control-plane
    # path makes in OCP::Cmd::Apply::Bootstrap, so it takes the same number
    # from the provider that owns the operation
    # ($OCP::Provider::Hetzner::ADDRESS_TIMEOUT, 120 s). Naming our own used
    # to disagree with what Bootstrap spent (k112).
    my $ok = eval { $provider->wait_for_running($info); 1 };
    unless ($ok) {
        my $err = $@ // '';
        chomp $err;
        die "No address for provider server $id after waiting up to "
          . "${OCP::Provider::Hetzner::ADDRESS_TIMEOUT}s for it to come up. "
          . "The server exists and is still billed -- check it with the "
          . "provider. Provider said: " . ($err || 'nothing') . "\n";
    }

    $host = $info->{ip};
    die "Provider server $id came up without an address\n"
        unless defined $host && length $host;

    # Persist before using it. `ocp node ls` prints status.publicIP, teardown
    # deletes host-based servers by it, and a robocop that restarts mid-install
    # must not have to ask the provider again.
    $self->_patch_status(publicIP => $host);

    return $host;
}

# The pins for this node: status.hostKeys as the CR holds them.
sub host_keys {
    my ($self) = @_;
    my $keys = $self->cr->{status}{hostKeys};
    return ref $keys eq 'ARRAY' ? @$keys : ();
}

=method host_keys

    my @pins = $node->host_keys;

The host keys pinned for this node, as C<status.hostKeys> holds them in the
CR: a list of hashes with C<type>, C<key> and C<fingerprint>.  Empty when the
node has none (see L</Host keys>).

=cut

# Point this node's known_hosts at what status.hostKeys says (empty: TOFU) and
# return its path, for `local $ENV{OCP_KNOWN_HOSTS}`: OCP::SSH, OCP::Rex, the
# Rexfile and the providers' own ssh all pick the file up from there, so no
# contact path needs to learn about pins one by one.
sub _seed_known_hosts {
    my ($self, $host) = @_;
    my $kh = OCP::KnownHosts->new(file => $self->_node_known_hosts->filename);
    $kh->seed($host, 22, $self->host_keys);
    return $kh->file;
}

# First successful contact: what the machine presented goes into
# status.hostKeys (k171). OpenSSH's accept-new recorded the type it
# negotiated; ssh-keyscan adds the other types, so a later libssh connection
# that negotiates another one finds its key pinned too. Nothing recorded (a
# test double, say) pins nothing. Already pinned: the contact verified
# against the pins and there is nothing to learn.
sub _pin_host_keys {
    my ($self, $host) = @_;
    return if $self->host_keys;

    my $kh = OCP::KnownHosts->new(file => $self->_node_known_hosts->filename);
    my @pins = $kh->pins($host, 22);
    return unless @pins;

    my %have = map { $_->{type} => 1 } @pins;
    for my $extra (eval { $self->_scan_host_keys($host) }) {
        next if $have{ $extra->{type} }++;
        push @pins, { type => $extra->{type}, key => $extra->{key},
                      fingerprint => $kh->fingerprint($extra->{key}) };
    }

    $self->_patch_status(hostKeys => \@pins);
    $kh->seed($host, 22, @pins);
    return;
}

# Every key the machine offers right now, { type, key } each: ssh-keyscan, no
# login and so no SSH key needed. The one seam for a contact that only looks at
# the host key (the pin of a node that has none, the check before a teardown);
# a test replaces it instead of faking ssh-keyscan.
sub _scan_host_keys {
    my ($self, $host) = @_;
    my $kh    = OCP::KnownHosts->new(file => $self->_node_known_hosts->filename);
    my @found = $kh->scan($host, 22);
    # Nothing found and ssh-keyscan said why: that is the reason (k239), for
    # callers that look at the exception; the list return is unchanged.
    die $kh->scan_error . "\n" if !@found && defined $kh->scan_error && length $kh->scan_error;
    return @found;
}

# The address OCP reaches this node on, without asking a provider for it:
# status.publicIP, then spec.host. Undef when neither is known yet.
sub _known_host {
    my ($self) = @_;
    my $host = $self->cr->{status}{publicIP} || $self->cr->{spec}{host};
    return defined $host && length $host ? $host : undef;
}

# A node that has no pins yet -- one that was installed before k171, or whose
# pins `ocp node trust-host` removed -- is pinned on the next contact that
# looks at its host key (k235): trust on first use, what the install does.
# Called from _verify for a Ready node only: a node that is not healthy may be
# a machine that was replaced, and its key is not one to learn. One
# ssh-keyscan until the pins are there, none after: a node that has pins costs
# no traffic. Never fatal -- a scan that finds nothing (unreachable) is tried
# again on the next reconcile, a failed status write is warned about.
#
# Not a control plane (k235 lab follow-up): k171 left the control plane on the
# project's known_hosts, and the first robocop with this pinned the bootstrap
# CP's OCPNode on its first reconcile all the same. A control plane joined
# through an OCPNode still gets its pins at install (_pin_host_keys); this
# only stops the after-the-fact trust on first use.
sub _pin_unpinned {
    my ($self) = @_;
    return if ($self->role // '') eq 'control-plane';
    if ($self->host_keys) {
        # Pinned by someone else -- the CLI's trust on first use -- after a
        # failed attempt here left its note (k239): the note goes, once.
        return unless ($self->cr->{status}{message} // '')
            =~ /\ANode joined and Ready(?:; .*?)?; host key not pinned/s;
        eval { $self->_patch_status(message => $self->_ready_base); 1 } or do {
            my $err = $@;
            chomp $err;
            warn '[node] could not clear the unpinned note of ' . $self->name . ": $err\n";
            return;
        };
        $self->_log_pinned($self->_known_host);
        return;
    }
    my $host = $self->_known_host;
    return unless defined $host;

    my @scan = eval { $self->_scan_host_keys($host) };
    unless (@scan) {
        my $err = $@;
        chomp $err if defined $err;
        $self->_note_unpinned($host, $err);
        return;
    }
    my $kh = OCP::KnownHosts->new(file => $self->_node_known_hosts->filename);
    my @pins = map { +{ type => $_->{type}, fingerprint => $kh->fingerprint($_->{key}),
                        key => $_->{key} } } @scan;

    # A message left by an earlier failed attempt goes with the success.
    my $had_note = ($self->cr->{status}{message} // '') =~ /; host key not pinned: /;
    my %clear = $had_note ? (message => $self->_ready_base) : ();
    eval { $self->_patch_status(hostKeys => \@pins, %clear); 1 } or do {
        my $err = $@;
        chomp $err;
        warn '[node] could not pin the host key of ' . $self->name . ": $err\n";
        return;
    };
    # Diagnosis, not payload (STDERR; robocop's log picks it up).
    print STDERR 'Trusted host key of ' . $host . ' (' . $self->name
        . ') on first contact, pinned in status.hostKeys: '
        . join(', ', map { $_->{fingerprint} . ' (' . $_->{type} . ')' } @pins) . "\n";
    $self->_log_pinned($host) if $had_note;
    return;
}

# A Ready node's status.message is one line holding up to two notes, in a
# fixed order:
#
#   Node joined and Ready[; <node-ip note>][; host key not pinned: <reason>]
#
# The node-ip note (k254) is written once, at the Ready transition, and only
# that transition knows it; the host-key note (k239) comes and goes on later
# passes. So the host-key code writes and clears only its own part, at the
# end, and keeps what stands before it -- this. Without it, noting or
# clearing an unpinned key would wipe the node-ip warning from the one place
# it is kept, while the Ready transition, which writes the whole line, runs
# before any host-key note can exist. A message that is no Ready line at all
# gives the plain one, as the host-key code always wrote.
sub _ready_base {
    my ($self) = @_;
    my $message = $self->cr->{status}{message} // '';
    return 'Node joined and Ready' unless $message =~ /\ANode joined and Ready(?:;|\z)/;
    $message =~ s/; host key not pinned: .*\z//s;
    return $message;
}

# One line through the logger, or a plain warn with the '[node] ' prefix.
sub _emit {
    my ($self, $level, $msg) = @_;
    return $self->logger->($level, $msg) if $self->logger;
    warn '[node] ' . $msg . "\n";
    return;
}

# The host key is pinned after a note said it was not (k242): said once.
sub _log_pinned {
    my ($self, $host) = @_;
    return $self->_emit('info', 'host key of ' . $self->name
        . (defined $host ? ' (' . $host . ')' : '') . ' pinned');
}

# A pin attempt that found nothing (k239): the Node stays Ready, the reason
# goes to status.message and to robocop's log; the next reconcile tries again.
# The name-does-not-resolve reason is the shared wording in the robocop
# context (k240). Patched only when the message changes -- no write per resync.
sub _note_unpinned {
    my ($self, $host, $err) = @_;
    my $reason = !defined $err || !length $err ? 'ssh-keyscan found no host key'
        : OCP::SSH->name_unresolved($err)      ? $self->_name_unresolved_message($host)
        :                                        $err;
    $reason =~ s/\s+\z//;
    my $msg = $self->_ready_base . '; host key not pinned: ' . $reason;
    # robocop forks per reconcile, so "already said" lives in status.message.
    return if ($self->cr->{status}{message} // '') eq $msg;
    $self->_emit('warn', 'host key of ' . $self->name . ' (' . $host . ') not pinned: ' . $reason);
    eval { $self->_patch_status(message => $msg); 1 } or do {
        my $e = $@;
        chomp $e;
        warn '[node] could not record the unpinned host key of ' . $self->name . ": $e\n";
    };
    return;
}

# Whether the machine's host key is the pinned one, before anything of the
# node is touched (k235). A scan is all it takes: the key is the pin or it is
# not. Returns the "host key of X changed" message, or nothing when it matches,
# when there are no pins (nothing to compare with), or when the machine does
# not answer (no verdict; the teardown's own contact fails on its own terms).
# Compared by key type, the way OpenSSH picks what to verify: a type present
# on both sides must be the same key, and a machine that offers keys but none
# of a pinned type is a changed machine.
sub host_key_mismatch_message {
    my ($self, $host) = @_;
    my @pins = $self->host_keys or return;
    my @scan = eval { $self->_scan_host_keys($host) } or return;

    my %pinned = map { $_->{type} => $_->{key} } @pins;
    my $overlap = 0;
    for my $got (@scan) {
        next unless exists $pinned{ $got->{type} };
        $overlap = 1;
        return $self->host_key_message($host, @scan) if $pinned{ $got->{type} } ne $got->{key};
    }
    return $overlap ? () : $self->host_key_message($host, @scan);
}

=head2 Host keys

An install pins the machine's host keys on its first contact and every later
contact verifies against them (C<ocp node trust-host> replaces them).  A node
that has none -- installed before pinning existed, or after C<trust-host>
cleared them -- is pinned by trust on first use: C<reconcile> on a C<Ready>
node scans the machine and pins what it offers, once; a machine that does not
answer is tried again on the next pass.  Only C<Ready> nodes learn a key this
way, because a node that is not healthy may be a machine that was replaced.
C<ocp ssh --node> checks against the OCPNode's pins as well (and pins on first
contact), and C<ocp node rm> checks before it touches anything.

=method host_key_mismatch_message

    if (my $message = $node->host_key_mismatch_message($host)) { die "$message\n" }

Scans the machine and compares the keys with the pins, by key type like
OpenSSH: a type on both sides must be the same key, and a machine that offers
keys but none of a pinned type counts as changed.  Returns
L</host_key_message> on a mismatch, and nothing when the keys match, when the
node has no pins (nothing to compare with) or when the machine does not answer
(no verdict).  C<ocp node rm> asks this before it changes anything, and
C<teardown> asks it itself before taking the lease -- so a machine that is not
the pinned one keeps its node, phase and pods.

=cut

# The words for a changed host key, shared by every place that refuses: the
# reconcile (status.message), teardown, `ocp ssh`. Pure -- it writes nothing.
# @got are the keys the machine offered ({ type, key }); none given, they are
# scanned.
sub host_key_message {
    my ($self, $host, @got) = @_;

    my $kh = OCP::KnownHosts->new(file => $self->_node_known_hosts->filename);
    @got = eval { $self->_scan_host_keys($host) } unless @got;
    my @expected = map { $_->{fingerprint} . ' (' . $_->{type} . ')' } $self->host_keys;
    my @seen = map { $kh->fingerprint($_->{key}) . ' (' . $_->{type} . ')' } @got;

    return "host key of $host changed (expected "
        . (join(', ', @expected) || 'none pinned') . ', got '
        . (join(', ', @seen) || 'nothing from ssh-keyscan') . '); '
        . 'refusing to touch the machine. If it was rebuilt on purpose: '
        . 'ocp node trust-host ' . $self->name;
}

=method host_key_message

    my $text = $node->host_key_message($host);
    my $text = $node->host_key_message($host, @got);   # @got: { type, key }

The words for a changed host key: what C<status.hostKeys> pins, what the
machine offered instead, and C<ocp node trust-host NAME> as the way out if it
was rebuilt on purpose.  The one text behind every refusal -- the reconcile
(C<status.message>), C<teardown>, C<ocp node rm>, C<ocp ssh --node>.  Without
C<@got> the machine is scanned with C<ssh-keyscan>.  Pure: it writes nothing.

=cut

# A key other than the pinned one: say so in status.message, keep the phase,
# touch nothing (k171). Returns the message.
sub _host_key_changed {
    my ($self, $host) = @_;

    my $message = $self->host_key_message($host);
    $self->_set_host_key_mismatch($message);
    $self->_patch_status(message => $message);
    return $message;
}

# The known_hosts file for contacting this node at $host, seeded from the
# pins (empty: trust on first use) -- for a caller outside the state machine
# that makes the contact itself, `ocp ssh`. Alive as long as the node object.
sub known_hosts_for { my ($self, $host) = @_; return $self->_seed_known_hosts($host) }

=method known_hosts_for

    my $file = $node->known_hosts_for($host);

The path of a known_hosts file for contacting this node at C<$host>, seeded
from C<status.hostKeys> -- empty for a node without pins, which makes the first
contact trust on first use.  For a caller outside the state machine that makes
the contact itself (C<ocp ssh --node>); the file lives as long as the object.

=cut

# Pin what a first contact over known_hosts_for recorded (k235). A no-op for
# a node that has pins already.
sub pin_host_keys { my ($self, $host) = @_; return $self->_pin_host_keys($host) }

=method pin_host_keys

    $node->pin_host_keys($host);

Writes what a first contact over L</known_hosts_for> recorded into
C<status.hostKeys> (the type it negotiated, plus the other types from
C<ssh-keyscan>).  A no-op for a node that has pins already, and for a contact
that recorded nothing.  Dies when the status write fails.

=cut

# The operator-facing "name does not resolve" text for a status.message
# (k236): OCP::SSH's wording, one line, naming the host the node was given.
# The context follows the reconciler (k240): under robocop the lookup ran in
# its pod, not on an operator's machine. Other ssh-failure texts reuse this.
sub _ssh_message_context { ($_[0]->reconciler_id // '') =~ /^robocop/ ? 'cluster' : 'cli' }

sub _name_unresolved_message {
    my ($self, $host) = @_;
    my $m = OCP::SSH->unresolved_message($host // 'the host', context => $self->_ssh_message_context);
    chomp $m;
    return $m;
}

sub _is_host_key_changed { return ref $_[1] && $_[1]->isa('OCP::SSH::HostKeyChanged') }

# The status.message of a failed install (k449). OCP::Rex names a failed task
# itself ("Rex task 'install_rke2_agent' failed: ...", pinned by t/219), and
# the "Rex task failed: " in front of it said it twice. Only an error raised
# before the task ran (learning the host key, a missing Rexfile) gets it.
sub _rex_failed_message {
    my ($self, $err) = @_;
    $err //= 'unknown';
    return "$err" =~ /\ARex task '[^']*' failed: / ? "$err" : 'Rex task failed: ' . $err;
}

sub _install_kubernetes {
    my $self = shift;

    my $name = $self->name;
    my $role = $self->role;

    # spec.nodeIP (k254), the address the node is to register by: refused
    # already, if it is no node-ip, before reconcile dispatched here
    # (_refuse_bad_node_ip). Explicit only -- absent, no node_ip is passed.
    my $node_ip = $self->cr->{spec}{nodeIP};

    my $host = eval { $self->_resolve_host };
    unless (defined $host && length $host) {
        # $@ carries the reason when there was one to give. The bare fallback
        # is the case it used to report for everything, including a Hetzner
        # worker that simply had not been asked yet.
        $self->_patch_status(phase => 'Failed', message => $@
            || "No host IP in status or spec, and no provider server to ask\n");
        return;
    }

    # Every contact below -- the readiness probe, the Rex run and its child --
    # verifies against the pinned host keys (k171).
    local $ENV{OCP_KNOWN_HOSTS} = $self->_seed_known_hosts($host);

    my $ssh = $self->ssh_class->new(
        host     => $host,
        key_file => $self->_ssh_key_file->path,
        user     => 'root',
        (defined $self->ssh_key_label   ? (key_label   => $self->ssh_key_label)   : ()),
        (defined $self->ssh_key_purpose ? (key_purpose => $self->ssh_key_purpose) : ()),
    );
    # No budget named here on purpose: this is the same wait for the same kind
    # of freshly created machine the control-plane path does, so it takes the
    # same number from the module that owns the operation
    # ($OCP::SSH::WAIT_TIMEOUT, 120s). It used to name 60 -- half of what
    # Bootstrap spends -- and the failure below is terminal (k109).
    eval { $ssh->wait_for_ssh };
    if (my $err = $@) {
        if ($self->_is_host_key_changed($err)) {
            $self->_host_key_changed($host);
            return;
        }
        # The wait dies with OCP::SSH's finished CLI text for a name that does
        # not resolve, not ssh's raw resolver error -- so the text itself is
        # matched too, and replaced by the reconciler's wording (k240).
        $err = $self->_name_unresolved_message($host) . "\n"
            if OCP::SSH->name_unresolved($err)
            || $err eq OCP::SSH->unresolved_message($host);
        $self->_patch_status(phase => 'Failed', message => "SSH not ready: $err");
        return;
    }
    $self->_pin_host_keys($host);

    my $rex = $self->rex_class->new(
        host     => $host,
        key_file => $self->_ssh_key_file->path,
        user     => 'root',
        verbose  => $self->verbose,
    );

    # The install tag is the distribution's own pin: an RKE2 release tags as
    # +rke2rN, a k3s release as +k3sN, and the two are not interchangeable.
    # Handing a k3s agent the RKE2 tag sets INSTALL_K3S_VERSION to a value no
    # k3s release answers to (k148). A control-plane is always RKE2 -- a k3s
    # control-plane is rejected just below -- so the same distribution test
    # that picks the Rex task picks the version to pin.
    my $version = OCP::Versions->get_component_version(
        $self->distribution eq 'k3s' ? 'k3s' : 'rke2');

    # Which install this node gets is a function of its ROLE, not just the
    # distribution. A worker joins as an AGENT; an additional control plane
    # joins the existing embedded-etcd cluster as another SERVER (server: +
    # token: in the RKE2 config, written by the install_rke2_server task). Both
    # use the very same join machinery -- server_url is police1's supervisor
    # URL, join_token its node-token -- so the only thing that changes is the
    # Rex task name.
    #
    # This is also where a latent gap closes: spec.role has always accepted
    # control-plane (OCP::Node->roles, the OCPNode CRD enum), and `ocp node add
    # --role control-plane` writes exactly that, but this method installed every
    # role as an agent. So a control-plane OCPNode was silently brought up as a
    # worker.
    #
    # Multi-control-plane is RKE2-only by decision (k8): k3s HA is out of
    # scope, there is no k3s server-join task, and a control-plane OCPNode on a
    # k3s cluster is a configuration error rather than something to bring up as
    # a worker behind the operator's back.
    my $is_cp = $role eq 'control-plane';
    if ($is_cp && $self->distribution eq 'k3s') {
        $self->_patch_status(phase => 'Failed',
            message => 'control-plane join is RKE2-only; k3s HA is not supported (k8)');
        return;
    }

    my $task = $is_cp
        ? 'install_rke2_server'
        : ($self->distribution eq 'k3s' ? 'install_k3s_agent' : 'install_rke2_agent');

    my %params = (
        server    => $self->server_url,
        token     => $self->join_token,
        version   => $version,
        node_name => $name,
        # The machine keeps its hostname when the OCPNode's name is only the
        # dashed form of an IP host (k218/k211 naming), not a name anybody
        # gave it (k229). A name chosen with `ocp node add NAME` still is one.
        ($self->_name_is_from_address($name) ? () : (hostname => $name)),
        ntp       => $self->ntp // 1,
        (defined $self->timezone ? (timezone => $self->timezone) : ()),
        (defined $self->locale   ? (locale   => $self->locale)   : ()),
        (defined $node_ip        ? (node_ip  => $node_ip)        : ()),
        ($self->_cleans_cilium_residue ? (clean_cilium_residue => 1) : ()),
    );

    # Two GPU inputs meet here. spec.gpu on the OCPNode is per-node: `ocp node
    # add --gpu` writes it as a JSON boolean (k50), and OCP::Rex and the
    # Rexfile have always honoured a `gpu` parameter (k13) -- but this
    # method built its own %params without it, so the CR flag was decoration
    # until k70 threaded it through. gpu_enabled / gpu_driver are
    # cluster-wide, from ocp.yaml's gpu: block, carried on the OCPNodeProvider
    # CR because robocop never sees ocp.yaml; the caller read them off that CR
    # with OCP::Provider->gpu_flags_from_cr and handed them in (k31).
    #
    # gpu.enabled: false is a cluster kill switch -- "no detection on any node"
    # -- so it wins over a per-node spec.gpu that says yes: a worker robocop
    # joins must not come up running GPU detection on a cluster configured to
    # skip it. Otherwise the per-node flag decides, exactly as k70 left
    # it. Only when neither is set is the parameter left out, so OCP::Rex's
    # // 1 default stays in charge -- the documented baseline. That needs an
    # absent spec.gpu to arrive here absent: the CRD carries no schema
    # default for it (k208), or the API server would stamp a false into every
    # CR written without --gpu and every worker would opt itself out.
    my $cr_gpu      = $self->cr->{spec}{gpu};
    my $gpu_enabled = $self->gpu_enabled;
    if (defined $gpu_enabled && !$gpu_enabled) {
        $params{gpu} = 0;
    }
    elsif (defined $cr_gpu) {
        $params{gpu} = $cr_gpu ? 1 : 0;
    }

    # gpu_driver is cluster-wide only -- there is no per-node override on the
    # OCPNode CRD. Absent leaves OCP::Rex's 'host' default in charge, the same
    # reason the gpu flag above can be omitted entirely. The Rexfile ignores it
    # when gpu is off, so passing it alongside gpu => 0 is harmless.
    my $gpu_driver = $self->gpu_driver;
    $params{gpu_driver} = $gpu_driver if defined $gpu_driver && length $gpu_driver;

    # gpu_toolkit, cluster-wide as well (k223): 0 has install_nvidia write the
    # CDI specs no operator toolkit writes. Absent leaves the Rexfile's
    # default -- toolkit true -- in charge.
    my $gpu_toolkit = $self->gpu_toolkit;
    $params{gpu_toolkit} = $gpu_toolkit ? 1 : 0 if defined $gpu_toolkit;

    # gpu_amd_integrated (k250): the Rexfile leaves an integrated AMD GPU (a
    # Ryzen iGPU or APU) alone unless asked -- detection runs on every node,
    # and a control plane's iGPU is nobody's GPU node. Asked means this node
    # was joined as a GPU node on purpose (`ocp node add --gpu`, spec.gpu
    # true), or the cluster said so for every node (gpu.amd.integrated).
    # Nothing is passed otherwise, and nothing where gpu is 0 (the gpu.enabled
    # kill switch, or spec.gpu false): no detection runs there at all. The
    # Rexfile's default (0) decides.
    $params{gpu_amd_integrated} = 1
        if ($cr_gpu || $self->gpu_amd_integrated)
        && !(exists $params{gpu} && !$params{gpu});

    # tls-san is a control-plane concern only: an additional server has to carry
    # every control-plane address in its apiserver cert or TLS against it fails
    # (k137). The caller assembled the set from the config; this node's own
    # resolved address ($host) is folded in here, because a fresh cloud CP's
    # address is not knowable until now -- so even without a passed list a joined
    # control plane advertises at least itself. A worker takes none: it joins as
    # an agent and advertises nothing.
    if ($is_cp) {
        my %seen;
        my @sans = sort grep { defined && length && !$seen{$_}++ }
                        (@{ $self->tls_san // [] }, $host);
        $params{tls_san} = \@sans if @sans;

        my $pod_cidr = $self->pod_cidr;
        $params{pod_cidr} = $pod_cidr if defined $pod_cidr && length $pod_cidr;
    }

    # spec.routes (k456): the static routes the node's OS gets, via: gateway
    # resolved by the provider from spec.network's ip_range. Only a provider
    # that creates servers in a network has resolve_routes (Hetzner); it
    # always hands a list, an empty one too, so a node whose routes were
    # dropped gets them removed on its next install. Other providers pass
    # nothing, and the install task leaves the machine's routes alone. A
    # network that cannot be read fails the node before the Rex run.
    my $provider = $self->provider;
    if ($provider && $provider->can('resolve_routes')) {
        my $spec   = $self->cr->{spec} // {};
        my $routes = eval { $provider->resolve_routes($spec->{routes},
            network => $spec->{network}, server => $name) };
        unless ($routes) {
            $self->_patch_status(phase => 'Failed', message => 'spec.routes: ' . ($@ || "not resolved\n"));
            return;
        }
        $params{routes} = $routes;
    }

    # The cluster's registry mirrors (k508), for every role: registries.yaml
    # is written on each node by its own install, and police1's gets the same
    # three from ocp.yaml.
    my $registry = $self->registry_cfg;
    if (ref $registry eq 'HASH') {
        for my $key (qw( cache upstream name )) {
            my $value = $registry->{$key};
            $params{'registry_' . $key} = $value if defined $value && !ref $value && length $value;
        }
    }

    # spec.labels at registration (k211), those the kubelet may set itself;
    # the rest, and every taint, follow through the API once the Node exists
    # (_converge_node_meta).
    my $join_labels = OCP::NodeMeta->join_labels($self->cr->{spec}{labels});
    $params{node_labels} = $join_labels if @$join_labels;

    # The agent's version check against the control plane (k196): a path on
    # this machine, where the Rex run reads it. See `kubeconfig`.
    my $kubeconfig = $self->kubeconfig;
    $params{kubeconfig} = $self->_kubeconfig_file->filename
        if !$is_cp && defined $kubeconfig && length $kubeconfig;

    my $ok = eval { $rex->run_task($task, %params) };
    if (!$ok && $self->_is_host_key_changed($@)) {
        $self->_host_key_changed($host);
        return;
    }
    if (!$ok || $@) {
        # robocop resolves the name itself, in the cluster: say so (k236).
        my $unresolved = OCP::SSH->name_unresolved($@);
        $self->_patch_status(phase => 'Failed',
            message => $unresolved
                ? $self->_name_unresolved_message($host)
                : $self->_rex_failed_message($@));
        return;
    }

    # Named after what was installed, by the same test that picked the task: a
    # k3s worker used to report "RKE2 agent installed" (live, 2026-09-27).
    my $label = Rex::Rancher::Distribution->new_for(
        $self->distribution eq 'k3s' ? 'k3s' : 'rke2')->label;
    $self->_patch_status(phase => 'Joining',
        # status.nodeIP is what this install was handed (k254), the address
        # the Ready check holds the registered InternalIP against -- not
        # spec.nodeIP, which may be edited after the install. One left by an
        # earlier install goes when this one was handed none (a merge patch:
        # undef deletes), or the check would hold the node to it.
        (defined $node_ip                       ? (nodeIP => $node_ip)
          : defined $self->cr->{status}{nodeIP} ? (nodeIP => undef)
          :                                       ()),
        message => $label . ($is_cp ? ' server' : ' agent')
            . ' installed, waiting for node registration');
}

sub _wait_ready {
    my $self = shift;

    my $name     = $self->name;
    my $k8s_name = $self->cr->{status}{kubernetesNodeName} // $name;

    my $k8s_node = eval {
        $self->k8s->get('Node', name => $k8s_name);
    };

    return 0 unless $k8s_node;

    my $node_hash = ref($k8s_node) eq 'HASH'
        ? $k8s_node
        : $self->k8s->k8s->object_to_struct($k8s_node);

    # Registered: labels and taints now, before it turns Ready and takes
    # workloads a NoSchedule taint is there to keep off.
    $self->_converge_node_meta($node_hash);

    my $ready = 0;
    for my $cond (@{ $node_hash->{status}{conditions} // [] }) {
        if ($cond->{type} eq 'Ready' && $cond->{status} eq 'True') {
            $ready = 1;
            last;
        }
    }

    if ($ready) {
        # status.publicIP is the connection/teardown address (spec.host for
        # ssh workers, a hostname often) and stays that. What the cluster
        # itself says the node's address is goes to status.address (k174).
        my $address;
        for my $want (qw(ExternalIP InternalIP)) {
            ($address) = map { $_->{address} }
                grep { ($_->{type} // '') eq $want && length($_->{address} // '') }
                @{ $node_hash->{status}{addresses} // [] };
            last if $address;
        }

        # Registered where it was told to (k254)? A node-ip the install was
        # handed but the node does not carry -- a Rex::Rancher without
        # node_ip support, a node-ip in config.yaml.d that wins -- leaves the
        # node Ready on its default route's address, unreachable from the
        # other nodes. Not a failure: the node did join, and only a human can
        # say which address is right. Said once: robocop forks per reconcile,
        # so "already said" is the message being there already, as for the
        # unpinned host key. The note stays in status.message; see
        # _ready_base for how the host-key note keeps it.
        my $diag    = $self->node_ip_mismatch($node_hash, $self->cr->{status}{nodeIP});
        my $message = 'Node joined and Ready' . (defined $diag ? '; ' . $diag : '');
        $self->_emit('warn', $name . ': ' . $diag)
            if defined $diag && ($self->cr->{status}{message} // '') ne $message;

        $self->_patch_status(
            phase              => 'Ready',
            kubernetesNodeName => $k8s_name,
            ($address ? (address => $address) : ()),
            joinedAt           => _rfc3339_now(),
            message            => $message,
        );
        $self->_clear_clean_cilium_residue;
    }

    return $ready;
}

# Whether this install clears Cilium's leftovers (k406): the caller's switch,
# or the OCPNode's spec.cleanCiliumResidue (k422). Read off the CR the install
# runs from, the one _install_under_lease read under the lease.
sub _cleans_cilium_residue {
    my ($self) = @_;
    return 1 if $self->clean_cilium_residue;
    return ($self->cr->{spec} // {})->{cleanCiliumResidue} ? 1 : 0;
}

# spec.cleanCiliumResidue removed once the node is Ready (k422), so the switch
# is spent on the install it was written for and on no later one. Asked on the
# Ready transition and again by every pass over a Ready node (_verify), which
# is the guard against a reconciler that dies between the two writes: the
# field stays until a pass removes it. Until then it is harmless -- only an
# install reads it, and a Joining or Ready node runs none -- and the clean it
# asks for is idempotent: a machine with nothing on it, or one running
# RKE2/K3s, is only probed. A pass that dies mid-install (phase still
# Installing) runs the install again, with the field, as it should.
#
# Under the node lease, like every write of the spec's owner, with a merge
# patch: null deletes the key. Never fatal -- the node is Ready either way, and
# a phase handler that died here would mark it Failed over a spent switch. A
# lease someone else holds leaves it to the next pass without a word; any
# other failure is a warning and the next pass tries again. True when the
# field is gone.
sub _clear_clean_cilium_residue {
    my ($self) = @_;
    return 1 unless ($self->cr->{spec} // {})->{cleanCiliumResidue};

    my $ok = eval {
        $self->_acquire_lease;
        my $patched = eval {
            $self->k8s->patch('OCPNode', name => $self->name, namespace => $self->namespace,
                patch => { spec => { cleanCiliumResidue => undef } }, type => 'merge');
            1;
        };
        my $err = $@;
        eval { $self->_release_lease };
        die $err unless $patched;
        1;
    };
    if (my $err = $@) {
        return 0 if $err =~ /^lease held by another reconciler/;
        chomp $err;
        $self->_emit('warn', $self->name . ': spec.cleanCiliumResidue not removed, the '
            . 'next reconcile tries again: ' . $err);
        return 0;
    }
    delete $self->cr->{spec}{cleanCiliumResidue};
    $self->_emit('info', $self->name . ': spec.cleanCiliumResidue removed, the node is Ready');
    return 1;
}

# What is wrong with where a node registered (k254): undef when it carries
# every address of the node-ip it was installed with as an InternalIP, or no
# node-ip was given; otherwise one line, without the node's name. A class
# method and pure -- the Ready transition above asks it, and so does `ocp
# apply` for the control plane it bootstraps without an OCPNode.
sub node_ip_mismatch {
    my ($self, $node_hash, $node_ip) = @_;
    return undef unless defined $node_ip && length $node_ip;

    my $status = ref $node_hash eq 'HASH' ? $node_hash->{status} : undef;
    my $addrs  = ref $status eq 'HASH' ? $status->{addresses} : undef;
    my @internal = grep { defined && length }
        map  { $_->{address} }
        grep { ref $_ eq 'HASH' && ($_->{type} // '') eq 'InternalIP' }
        @{ ref $addrs eq 'ARRAY' ? $addrs : [] };

    my @want    = split /,/, $node_ip;
    my %have    = map { $self->_ip_key($_) => 1 } @internal;
    my @missing = grep { !$have{ $self->_ip_key($_) } } @want;
    return undef unless @missing;

    # The way out, the same for every case. A registered node keeps its
    # address until RKE2/K3s comes up again with the node-ip in config.yaml,
    # and Cilium's agent on the node keeps the old one in its CiliumNode until
    # that pod restarts too: live on synapse the tunnel stayed broken one way
    # until it did.
    my $fix = ' until it rejoins: re-run its install so config.yaml carries the node-ip '
        . 'and rke2/k3s restarts, then restart the Cilium agent pod on the node';

    return 'registered no InternalIP, though it was installed with the node-ip ' . $node_ip
         . ', and has none' . $fix
        unless @internal;
    return 'registered InternalIP' . (@internal > 1 ? 's ' : ' ') . join(' and ', @internal)
         . ', not the node-ip ' . $node_ip . ' it was installed with'
         . (@missing < @want ? ' (' . join(' and ', @missing) . ' missing)' : '')
         . ', and keeps ' . (@internal > 1 ? 'those addresses' : 'that address') . $fix;
}

=method node_ip_mismatch

    my $diag = OCP::Node->node_ip_mismatch($node_hash, $node_ip);
    warn "[WARN] $name: $diag\n" if defined $diag;

Whether a Kubernetes Node, as a plain hash (C<object_to_struct>), registered
at the node-ip it was installed with.  C<undef> when C<$node_ip> is
undef or empty, or when every address of it -- both, for C<"v4,v6"> -- is
one of the Node's C<status.addresses> of type C<InternalIP>; addresses
compare as IPs, so C<FD00:0::5> is C<fd00::5>.  Otherwise one line, without
the node's name, for the caller to prefix: what it registered, what it was
installed with, and the way out, which is the same every time -- the node
keeps its address until RKE2/K3s comes up again with the node-ip in
F<config.yaml>, and Cilium's agent keeps the old one until its pod on the
node restarts as well:

    registered InternalIP 192.168.0.165, not the node-ip 10.230.30.50 it was installed with, and keeps that address until it rejoins: re-run its install so config.yaml carries the node-ip and rke2/k3s restarts, then restart the Cilium agent pod on the node

The address part of the other cases (the way out follows as above):

    registered InternalIPs 192.168.0.165 and fd00::1, not the node-ip 10.230.30.50 it was installed with, and keeps those addresses until it rejoins: ...
    registered InternalIP 10.230.30.50, not the node-ip 10.230.30.50,fd00::5 it was installed with (fd00::5 missing), and keeps that address until it rejoins: ...
    registered no InternalIP, though it was installed with the node-ip 10.230.30.50, and has none until it rejoins: ...

Pure: no I/O, no state.  The Ready transition asks it with
C<status.nodeIP>, and C<ocp apply> can for the control plane it bootstraps
without an OCPNode.  C<$node_ip> is taken as L<OCP::Choices/node_ip_error>
accepts it (no whitespace).

=cut

# One spelling per address, so 'FD00:0::5' is the 'fd00::5' the kubelet
# reports: the packed address, or the text when it is no IP literal.
sub _ip_key {
    my ($self, $ip) = @_;
    for my $af ([ 4 => Socket::AF_INET() ], [ 6 => Socket::AF_INET6() ]) {
        my $packed = Socket::inet_pton($af->[1], $ip);
        return 'v' . $af->[0] . ':' . $packed if defined $packed;
    }
    return 'text:' . $ip;
}

# Is $name the name OCP derives from an IP spec.host (10.230.30.250 ->
# 10-230-30-250), i.e. no name of the machine's own?
sub _name_is_from_address {
    my ($self, $name) = @_;
    my $host = $self->cr->{spec}{host};
    # The naming rule lives with the control-plane identity; loaded here only,
    # OCP::Node does not need the rest of the deploy path.
    require OCP::Cmd::Apply::Bootstrap;
    return 0 unless OCP::Cmd::Apply::Bootstrap::is_address($host);
    my ($derived) = OCP::Cmd::Apply::Bootstrap::host_name_parts($host);
    return $derived eq $name ? 1 : 0;
}

# How long the lease of an install lives.
#
# The install runs under the reconciler lease like _provision and teardown do
# (k227): `ocp node add` took a node into Installing while robocop restarted,
# the new robocop found it there and ran a second Rex install on the same host
# alongside the first. The lease cannot be renewed in the middle of a blocking
# Rex run, so it has to outlive the whole install from the start:
#
#   address:   $OCP::Provider::Hetzner::ADDRESS_TIMEOUT  <= 120 s
#   ssh:       $OCP::SSH::WAIT_TIMEOUT                    <= 120 s
#   install:   prepare_node + download, install           ~150 s
#   start:     Rex::Rancher's wait_for_service for the
#              unit to turn active (60 x 10 s)            <= 600 s
#   ------------------------------------------------------------
#                                                         ~990 s
#
# That is the slowest install that still succeeds -- a healthy one is the
# ~540 s $READY_TIMEOUT counts with -- and the install line has no ceiling.
# Running out mid-install lets a second reconciler start the very double
# install this exists to prevent; outliving a holder that died only delays the
# takeover: robocop's resync picks the node up once the lease expires, and the
# same holder retakes its own lease at once. So it errs long.
#
# `our` so a test can set it.
our $INSTALL_LEASE_TTL = 1200;

sub _install_under_lease {
    my $self = shift;
    my $phase = $self->phase;

    $self->_acquire_lease($INSTALL_LEASE_TTL);

    # Under the lease, from the CR as stored now: the holder before us may
    # have finished the install meanwhile and moved the node on.
    my $ok = eval {
        $self->_install_kubernetes if $self->phase eq $phase;
        1;
    };
    my $err = $@;

    # Best-effort, for the reason _provision gives: the phase is written, a
    # lease left behind only stands until its TTL.
    eval { $self->_release_lease };

    die $err unless $ok;
    return;
}

# spec.nodeIP (k254) that is no node-ip fails the node, in the words `ocp node
# add --node_ip` refuses it with: that command checks it, a CR written by hand
# was checked by nobody. Asked once, ahead of the dispatch, for the phases
# still to provision or install -- so a Hetzner node is refused before a
# server is ordered, not after it has been and is billed -- and not for a
# node that is Joining or Ready: its install has run, and a spec edited since
# changes nothing that did. Lease-free, like reconcile's own Failed: nothing
# is started. True when it failed the node.
sub _refuse_bad_node_ip {
    my ($self) = @_;
    return 0 unless grep { $_ eq $self->phase } qw( Pending Provisioning Installing );
    my $err = OCP::Choices::node_ip_error($self->cr->{spec}{nodeIP});
    return 0 unless defined $err;
    $self->_patch_status(phase => 'Failed', message => 'spec.nodeIP: ' . $err);
    return 1;
}

sub reconcile {
    my $self = shift;
    my $p = $self->phase;

    $self->_set_lease_conflict(undef);
    $self->_set_host_key_mismatch(undef);
    return 0 if $p eq 'Failed' || $p eq 'Terminating';

    # Before the first step that costs: _provision orders a server, the
    # install contacts the machine (k254).
    return 0 if $self->_refuse_bad_node_ip;

    eval {
        # 'Installing' means "the server exists, Kubernetes is going on it" --
        # it is what _provision writes, and the only phase from which the Rex
        # install can start. It used to dispatch to _wait_ready, which left
        # _install_kubernetes reachable only from 'Provisioning', a phase
        # nothing in OCP ever writes: the agent was never installed and the
        # node sat waiting for a registration that could not happen.
        if    ($p eq 'Pending')      { $self->_provision }
        elsif ($p eq 'Provisioning') { $self->_install_under_lease }
        elsif ($p eq 'Installing')   { $self->_install_under_lease }
        elsif ($p eq 'Joining')      { $self->_wait_ready }
        elsif ($p eq 'Ready')        { $self->_verify }
        else                         { die "unknown phase: $p\n" }
    };
    if (my $err = $@) {
        # Another reconciler holds the lease: it is working on this node, so
        # this pass leaves it alone. Failed here would be terminal for a node
        # that is doing fine (k227).
        if ($err =~ /^lease held by another reconciler: (.*)/) {
            $self->_set_lease_conflict($1);
            $self->_set_lease_conflict_seen($1);
            return 1;
        }
        $self->_patch_status(phase => 'Failed', message => "$err");
        return 0;
    }
    return 1;
}

=method reconcile

    my $ok = $node->reconcile;

Advances the node by one step, by its C<status.phase>: C<Pending> provisions,
C<Provisioning> and C<Installing> install Kubernetes under the lease,
C<Joining> waits for the Node to register and turn C<Ready>, C<Ready> verifies
it (and converges labels and taints).  Returns false, doing nothing, for a
C<Failed> or C<Terminating> node, and for a C<Pending>, C<Provisioning> or
C<Installing> one whose C<spec.nodeIP> is refused (the node is then set
C<Failed>).  Any other error sets the node C<Failed> with the error as
C<status.message> and returns false.  Returns true otherwise -- also when
another reconciler holds the lease, which is recorded in C<lease_conflict> and
left to the holder, and when the node is not C<Ready> yet.  A changed host key
leaves the phase alone and is recorded in C<host_key_mismatch>.  See
L</Lease Mechanics>.

=cut

sub _refresh {
    my $self = shift;
    # This one runs inside a poll loop, so a failed read is not terminal: keep
    # the phase we already have and look again on the next tick, rather than
    # failing a worker over one API blip.
    my $fresh = eval { $self->_get_cr };
    $self->_set_cr($fresh) if $fresh;
}

# How long a caller may watch one node on its way to Ready.
#
# Everything a fresh cloud worker does has to fit in here, and two of the
# lines are ceilings this distribution sets itself:
#
#   provision: create_server + the status writes            ~10 s
#   address:   $OCP::Provider::Hetzner::ADDRESS_TIMEOUT  <= 120 s   (k99, k112)
#   ssh:       $OCP::SSH::WAIT_TIMEOUT                    <= 120 s   (k109)
#   install:   prepare_node (apt refresh, chrony,
#              locale-gen) + get.rke2.io download,
#              install, service start                      ~300 s
#   join:      kubelet registers, Cilium's agent pod is
#              scheduled and its image pulled, node Ready   ~180 s
#   loop:      interval sleeps and API round trips           ~30 s
#   ------------------------------------------------------------
#                                                           ~760 s
#
# The first three numbers are exact; the last three are what a slow-but-healthy
# machine costs, and nothing caps them -- they are a mirror, an image and a
# network away from this code. 600 was already short of that sum, and k109
# added 60 s of it by giving the worker the same SSH budget as the control
# plane. Hence 900.
#
# Running out is not terminal: the loop only stops watching. The CR keeps the
# phase it reached, and robocop -- or the next `ocp apply` -- carries it the
# rest of the way. What it does cost is the report: `ocp node add` calls the
# node not Ready and prints the authorized_keys migration hint with it, so a
# budget shorter than the install turns "still installing" into a wrong
# diagnosis. That asymmetry is why this errs long rather than short.
#
# `our` so a test can shorten it without timing the real thing.
our $READY_TIMEOUT = 900;

# Where the control plane stores the join token each distro writes, on disk
# inside the server. Read once by the CLI (ocp node add, ocp apply) before
# any worker can be told to use it.
#
# These are facts about how RKE2 and K3s lay their files out, not facts about
# OCP, but they have to live in one place: the literal was duplicated between
# OCP::Cmd::Node::Add and OCP::Cmd::Apply::CR, and bumping one without the
# other meant the two commands disagreed on which file to read (k122).
# OCP::Node already owns the analogous `our` constant for the ready budget,
# and both call sites already `use OCP::Node`, so the same shape applies.
#
# `our` so a test can substitute a temp path without spinning a real cluster.
our $K3S_TOKEN_PATH   = '/var/lib/rancher/k3s/server/node-token';
our $RKE2_TOKEN_PATH  = '/var/lib/rancher/rke2/server/node-token';

sub reconcile_until_ready {
    my ($self, %opt) = @_;
    my $timeout  = $opt{timeout}  // $READY_TIMEOUT;
    my $interval = $opt{interval} // 5;
    my $on_phase = $opt{on_phase};
    my $deadline = time + $timeout;
    my $reported = '';

    while (time < $deadline) {
        $self->_refresh;
        my $phase = $self->phase;

        # This class still never prints -- it hands the phase to whoever asked
        # for it. `ocp node add` has an operator sitting in front of it for up
        # to fifteen minutes and passes a sink that says what they are for;
        # robocop passes none and nothing is written. Reported before the two
        # returns below, so a Failed CR's message is the one that gets read.
        if ($on_phase && $phase ne $reported) {
            $reported = $phase;
            $on_phase->($phase, $self->cr->{status}{message});
        }

        return 1 if $phase eq 'Ready';
        return 0 if $phase eq 'Failed';
        $self->reconcile;
        # A changed host key does not change by waiting (k171): the phase is
        # as it was, status.message says why, and the operator decides.
        die $self->host_key_mismatch . "\n" if defined $self->host_key_mismatch;
        sleep $interval;
    }
    return 0;
}

=method reconcile_until_ready

    my $ready = $node->reconcile_until_ready(
        timeout  => 900,
        interval => 5,
        on_phase => sub { my ($phase, $message) = @_; ... },
    );

Reads the CR and calls L</reconcile> until the node is C<Ready> or C<Failed>.
Returns 1 for C<Ready>, 0 for C<Failed> and 0 when C<timeout> (seconds,
default C<$OCP::Node::READY_TIMEOUT>) runs out -- which only stops the
watching, the CR keeps the phase it reached.  C<interval> (seconds, default 5)
is the sleep between passes.  C<on_phase>, optional, is called with the phase
and C<status.message> the first time each phase is seen.  Dies with the
message when a pass meets a host key other than the pinned one, because waiting
cannot change that.  See L</Waiting for Ready>.

=cut

# How long a drain may take, and how often it looks again.
#
# kubectl drain waits forever by default. A teardown must not: `ocp node rm`
# has an operator in front of it and a PodDisruptionBudget that never allows a
# disruption would hold the command for good. Five minutes is what a rolling
# restart of a healthy Deployment needs; running out is loud, not silent (see
# _drain). `our` so a test can shorten both without waiting the real thing.
our $DRAIN_TIMEOUT  = 300;
our $DRAIN_INTERVAL = 5;

# Take the node out of the cluster, then off the machine, then out of the API.
#
# The order is the point, and every step before the last two is allowed to
# stop the rest (k175):
#
#   1. cordon  -- nothing new lands on the node while it is drained
#   2. drain   -- evict its pods through the Eviction API
#   3. provider delete -- delete the server (hetzner) or uninstall RKE2/K3s
#                 from it (ssh/local, OCP::Role::Provider::ExistingHost)
#   4. delete the k8s Node and the OCPNode
#
# A failure in 1-3 leaves the OCPNode in place, phase Failed with the reason,
# and dies. Deleting the objects anyway -- which is what this did while the
# provider delete was a warn -- is how `ocp node rm` reported "removed" for an
# ssh worker whose rke2-agent kept running: the one record that said the
# machine still ran Kubernetes was the thing deleted. It would not even stay
# deleted -- a running kubelet registers its Node again. A Failed OCPNode is
# visible in `ocp node ls`, is left alone by every reconciler, and
# `ocp node rm` on it simply runs this again.
#
# keep_machine => 1 leaves out step 3, and nothing else (k229). It is for a
# node whose machine cannot be cleaned up and need not be: typically one that
# never reached its host (phase Failed, "SSH not ready"), where the uninstall
# can only fail the same way again, so the OCPNode -- finalizer and all --
# would otherwise stay for good. Only ever on request: the caller asked for it
# by name and owns telling whoever asked that the machine was left as it is.
# Cordon and drain still run. For a node that never registered they find
# nothing to do (_cordon answers a 404 with "no drain"); for one that did, its
# pods have to move all the same, because its Node object goes either way.
sub teardown {
    my ($self, %opt) = @_;
    $self->_set_machine_cleanup_failed(undef);
    $self->_set_host_key_mismatch(undef);

    # The host key before everything else (k235): a machine that is not the
    # one pinned is not touched, and neither is its node -- no lease, no
    # Terminating, no cordon, no drain. Only where the teardown goes on to
    # contact the machine: a cloud server is deleted through the provider's
    # API, and keep_machine never reaches it.
    my $status0 = $self->cr->{status} // {};
    my $host0   = $self->_known_host;
    if ($self->provider && !$opt{keep_machine} && defined $host0
        && !(defined $status0->{providerId} && length $status0->{providerId})) {
        if (my $message = $self->host_key_mismatch_message($host0)) {
            $self->_set_host_key_mismatch($message);
            die 'Teardown of node ' . $self->name . " not done: $message\n";
        }
    }

    # The lease first, before anything is touched (k179). robocop tears down a
    # deleted OCPNode and `ocp node rm` tears down the one it is pointed at;
    # the lease is what keeps the two from draining and deleting the same
    # machine at once -- or from tearing down a node the other is provisioning.
    eval { $self->_acquire_lease; 1 } or do {
        my $err = $@;
        chomp $err;
        die 'Teardown of node ' . $self->name . " not started, nothing was touched: $err\n"
          . ($err =~ /^lease held/
              ? "Another reconciler is working on it (robocop tears down an OCPNode that\n"
              . "was deleted); try again once its lease has been released or has expired.\n"
              : '');
    };

    $self->_patch_status(phase => 'Terminating', message => $opt{keep_machine}
        ? 'Teardown initiated; the machine is left as it is'
        : 'Teardown initiated');

    my $k8s_name = $self->cr->{status}{kubernetesNodeName} // $self->name;

    my $ok = eval {
        $self->_drain($k8s_name) if $self->_cordon($k8s_name);

        # Renewed: the drain alone may take as long as the lease lives.
        $self->_acquire_lease;

        if ($self->provider && !$opt{keep_machine}) {
            # Providers take the id they handed out at creation time; the
            # host-based ones need the address instead. Pass both. A provider
            # reports failure by dying -- Hetzner when the API refuses,
            # ExistingHost when the uninstall does not complete.
            my $status = $self->cr->{status} // {};
            my $host   = $status->{publicIP} // $self->cr->{spec}{host};
            # The uninstall verifies the pinned host keys like the install did
            # (k171). The caller's own known_hosts is kept for the forget
            # below: whatever it holds for a deleted address is stale (k168).
            my $outer_kh = OCP::KnownHosts->new(file => OCP::KnownHosts->default_file);
            local $ENV{OCP_KNOWN_HOSTS} = defined $host
                ? $self->_seed_known_hosts($host) : $ENV{OCP_KNOWN_HOSTS};
            eval {
                $self->provider->delete_server(
                    $status->{providerId},
                    name => $self->name,
                    host => $status->{publicIP} // $self->cr->{spec}{host},
                );
                1;
            } or do {
                my $err = $@;
                if ($self->_is_host_key_changed($err)) {
                    $self->_set_host_key_mismatch($self->_host_key_changed($host));
                    die $err;
                }
                $self->_set_machine_cleanup_failed(1);
                die $err;
            };
            $outer_kh->forget($host) if defined $host;
        }
        1;
    };
    unless ($ok) {
        # A changed host key is neither a failed node nor a reason to retry
        # blindly: the phase stays, status.message (written above) names the
        # way out, and nothing was uninstalled (k171).
        if (defined $self->host_key_mismatch) {
            my $message = $self->host_key_mismatch;
            eval { $self->_release_lease };
            die 'Teardown of node ' . $self->name . " not done: $message\n";
        }
        my $err = $@ || "unknown error\n";
        chomp $err;
        my $message = 'Teardown failed: '
            . (OCP::SSH->name_unresolved($err)
                ? $self->_name_unresolved_message($self->cr->{status}{publicIP} // $self->cr->{spec}{host})
                : $err)
            . "\nThe node is kept; fix the cause and run 'ocp node rm "
            . $self->name . "' again.";
        eval { $self->_patch_status(phase => 'Failed', message => $message); 1 }
            or warn '[node] could not record the failed teardown of '
                  . $self->name . ": $@";
        # Best-effort: a lease left behind only holds off the next attempt
        # until its TTL runs out.
        eval { $self->_release_lease };
        die 'Teardown of node ' . $self->name . " failed: $err\n"
          . "The node is kept (phase Failed); fix the cause and run 'ocp node rm "
          . $self->name . "' again.\n";
    }

    # Both deletes are Kind-first. They used to lead with an api-version
    # ('v1' / 'ocp.internal/v1'), which dies in expand_class -- and since both
    # were wrapped in a bare eval, teardown reported success while the k8s Node
    # object and the OCPNode CR were both left behind.
    #
    # The eval is still there, because a node that is already gone is a normal
    # outcome here, but it no longer swallows the answer: see _delete_object.
    #
    # The finalizer goes before the OCPNode delete: with it still on, the
    # delete would only mark the CR deleted, and robocop would tear the
    # machine down a second time.
    $self->_release_finalizer;
    $self->_delete_object('Node', $k8s_name);
    $self->_delete_object($self->_kind, $self->name, namespace => $self->namespace);

    return 1;
}

=method teardown

    $node->teardown;
    $node->teardown(keep_machine => 1);

Takes the node out of the cluster and off its machine: lease, cordon, drain,
the provider's C<delete_server>, then the finalizer, the Kubernetes Node and
the OCPNode.  Returns 1.  Dies, leaving the OCPNode in place, when the lease is
held by someone else, when the machine's host key is not the pinned one (the
node is then untouched; the message is in C<host_key_mismatch>), or when the
cordon, the drain or the machine cleanup fails (phase C<Failed> with the
reason; C<machine_cleanup_failed> is set when it failed at the machine).
C<keep_machine> leaves out the machine cleanup and nothing else.  The steps
and their reasons are under L</Teardown>.

=cut

# --- Rebuild (k486) --------------------------------------------------------
#
# Back to Pending, so the node is built again through the normal path: the
# user says a node is gone or broken, nobody watches for it (robocop does no
# monitoring). Only from Ready and Failed -- the phases in which nobody works
# on the node: Failed is terminal for every reconciler, Ready is only
# verified. Any other phase is a build or a teardown under way.
#
# What the old machine left goes with it, so the new one starts as a node
# that was never built:
#
#   - the status fields that describe the machine (@REBUILD_CLEARS), the
#     pinned host keys among them: a new machine presents new keys, and a
#     reimaged ssh host would otherwise fail every contact with "host key
#     changed" until ocp node trust-host;
#   - the Kubernetes Node object. RKE2/K3s drop the node's node-password
#     Secret with it, and a server's etcd member: without that a new machine
#     of the same name is refused at the join.
#
# No drain: the node is gone or broken, which is why it is rebuilt, and pods
# bound to a deleted Node are garbage-collected.
#
# delete_server => ID deletes that server through the provider first, under
# the same lease: a Hetzner server still standing would otherwise be found by
# its labels and reused by create_server. Whether to delete it is the
# caller's decision (ocp node rebuild asks a person first); this class never
# asks anyone. Deleted before the Node object, so a kubelet still running on
# it cannot register the Node again.
our @REBUILD_PHASES = qw( Ready Failed );
our @REBUILD_CLEARS = qw(
    providerId publicIP address privateIP nodeIP kubernetesNodeName
    hostKeys conditions joinedAt
);

sub rebuild_refusal {
    my ($class, $cr) = @_;
    my $name = $cr->{metadata}{name} // '';

    return "Node $name is observational: it joined the cluster outside OCP, which "
         . "only records it, so OCP has no machine to build it on again. Nothing was "
         . "changed.\n"
        if (($cr->{metadata}{annotations} // {})->{'ocp.internal/synthetic'} // '') eq 'true';

    my $phase = ($cr->{status} // {})->{phase} // 'Pending';
    return undef if grep { $_ eq $phase } @REBUILD_PHASES;

    return "Node $name is $phase: only a Ready or a Failed node is rebuilt. "
         . ($phase eq 'Terminating'
             ? "It is being removed."
             : "It is being built now; ocp node ls shows how far it got.")
         . " Nothing was changed.\n";
}

=method rebuild_refusal

    my $why = OCP::Node->rebuild_refusal($cr);

Class method on an OCPNode as a plain hash.  Why L</rebuild> refuses it, as a
line ending in a newline, or undef when it does not: an observational OCPNode
(the C<ocp.internal/synthetic> annotation, a node that joined outside OCP) and
every phase but C<Ready> and C<Failed> are refused.

=cut

sub rebuild {
    my ($self, %opt) = @_;
    my $name = $self->name;

    if (defined(my $why = $self->rebuild_refusal($self->cr))) { die $why }
    die "Rebuild of node $name: delete_server needs the node's provider\n"
        if defined $opt{delete_server} && !$self->provider;

    eval { $self->_acquire_lease; 1 } or do {
        my $err = $@;
        chomp $err;
        die "Rebuild of node $name not started, nothing was changed: $err\n";
    };

    # Under the lease, from the CR as stored now: another reconciler may have
    # moved the node on since the caller read it.
    if (defined(my $why = $self->rebuild_refusal($self->cr))) {
        eval { $self->_release_lease };
        die $why;
    }

    my $was    = $self->phase;
    my $status = $self->cr->{status} // {};
    my $server = $opt{delete_server};
    my $ok = eval {
        $self->provider->delete_server($server,
            name => $name,
            host => $status->{publicIP} // $self->cr->{spec}{host},
        ) if defined $server;

        # Unlike teardown's best-effort delete: a Node object left standing
        # keeps the old node-password, and the new machine's join is refused.
        my $k8s_name = $status->{kubernetesNodeName} // $name;
        eval { $self->k8s->delete('Node', $k8s_name); 1 } or do {
            my $err = $@;
            die "the Node object $k8s_name could not be deleted: $err"
                unless $self->_api_status_is($err, 404);
        };

        $self->_patch_status(
            phase   => 'Pending',
            message => "Rebuild requested; it was $was"
                     . (defined $server ? ", and its server $server was deleted" : ''),
            map { $_ => undef } @REBUILD_CLEARS,
        );
        1;
    };
    my $err = $@;

    # Best-effort, as everywhere: a lease left behind stands until its TTL.
    eval { $self->_release_lease };

    unless ($ok) {
        $err = "unknown error\n" unless length($err // '');
        $err .= "\n" unless $err =~ /\n\z/;
        die "Rebuild of node $name stopped, the node stays $was: $err";
    }
    return 1;
}

=method rebuild

    $node->rebuild;
    $node->rebuild(delete_server => $server_id);

Puts a C<Ready> or C<Failed> node back to C<Pending>, so the next
L</reconcile> builds it again through the normal path.  Under the reconciler
lease: it deletes the Kubernetes Node object (C<status.kubernetesNodeName>,
else the OCPNode's name; a 404 is fine) and clears the status fields of the
old machine -- C<providerId>, C<publicIP>, C<address>, C<privateIP>,
C<nodeIP>, C<kubernetesNodeName>, C<hostKeys>, C<conditions>, C<joinedAt> --
writing C<phase: Pending> with a message that says what it was.  No drain.

C<delete_server> deletes that server through the node's C<provider> first
(C<< provider->delete_server >>), under the same lease; whether to is the
caller's decision.

Returns 1.  Dies, changing nothing, when L</rebuild_refusal> refuses the node
(asked again under the lease) or the lease is held by someone else.  Dies with
the phase unchanged when the server delete or the Node delete fails; running
it again retries.

=cut

# Delete one object, best-effort but never silently.
#
# Teardown must not fail over a delete: by the time it runs the server is gone,
# and a Node object that was never registered (or a CR someone already removed)
# is a legitimate outcome, not an error. That is what 404 means, and it stays
# quiet.
#
# Everything else is a real failure that used to disappear into a bare eval:
# robocop's ClusterRole had no `delete` on core nodes, so the Node delete came
# back 403 and teardown still returned 1 -- the OCPNode CR gone, the Node
# object left behind as NotReady, nothing in the log (k35, same shape as
# the api-version defect in k21). Warn the way the provider delete above
# warns; the caller keeps going either way.
sub _delete_object {
    my ($self, $kind, $name, @args) = @_;

    return 1 if eval { $self->k8s->delete($kind, $name, @args); 1 };

    my $err = $@;
    return 1 if $self->_api_status_is($err, 404);

    warn "[node] delete of $kind/$name failed: $err";
    return 0;
}

# Remove TEARDOWN_FINALIZER and the lease in one write, from the CR as stored
# now. On an OCPNode that was deleted this is what lets it go. A CR that is
# already gone is fine; any other failure is warned about the way a refused
# delete is -- the machine is clean by now, and the OCPNode left behind says
# so in its status.
sub _release_finalizer {
    my $self = shift;

    my $ok = eval {
        my $cr = $self->_get_cr or return 1;
        my $meta = $cr->{metadata};
        delete $meta->{annotations}{'ocp.internal/reconciler-lease'}
            if $meta->{annotations};
        $meta->{finalizers} = [
            grep { $_ ne TEARDOWN_FINALIZER } @{ $meta->{finalizers} // [] }
        ];
        $self->_put_cr($cr);
        1;
    };
    return 1 if $ok;

    my $err = $@;
    return 1 if $self->_api_status_is($err, 404);
    warn '[node] could not remove the teardown finalizer from OCPNode/'
       . $self->name . ": $err";
    return 0;
}

# Mark the Node unschedulable. False when there is no Node object -- a worker
# that never registered has nothing to cordon and nothing to drain. Any other
# failure stops the teardown: draining a node that still takes new pods chases
# its own tail.
sub _cordon {
    my ($self, $k8s_name) = @_;

    return 1 if eval {
        $self->k8s->patch(
            'Node',
            name  => $k8s_name,
            patch => { spec => { unschedulable => \1 } },
        );
        1;
    };

    my $err = $@;
    return 0 if $self->_api_status_is($err, 404);
    die "cordon of Node/$k8s_name failed: $err";
}

# Evict every pod a drain moves, the way `kubectl drain --ignore-daemonsets`
# does, through the Eviction API so PodDisruptionBudgets are honoured.
#
# Bounded by $DRAIN_TIMEOUT, and what running out means depends on why:
#
#   * an eviction still refused (429, a PodDisruptionBudget) -- die. Removing
#     the node now would be exactly the disruption the budget forbids.
#   * every eviction accepted, some pods still terminating -- warn and go on.
#     Their controllers have already been told to replace them; what is left
#     is a grace period, or a kubelet that is not answering any more, which is
#     the usual reason to remove a node in the first place.
#
# Any other refusal (403 without RBAC, 5xx) dies at once: waiting would not
# change it.
sub _drain {
    my ($self, $k8s_name) = @_;

    my $deadline = time + $DRAIN_TIMEOUT;
    my %accepted;

    while (1) {
        my @pods = $self->_pods_to_drain($k8s_name);
        return 1 unless @pods;

        my @refused;
        for my $pod (@pods) {
            my $meta = $pod->{metadata};
            my $key  = $meta->{namespace} . '/' . $meta->{name};
            next if $accepted{$key} || $meta->{deletionTimestamp};

            my ($code, $body) = OCP::K8s->evict($self->k8s,
                name      => $meta->{name},
                namespace => $meta->{namespace},
            );
            if ($code < 300 || $code == 404) { $accepted{$key} = 1; next }
            if ($code == 429)                { push @refused, $key; next }

            die "drain of Node/$k8s_name failed: eviction of pod $key answered "
              . $code . ': ' . ($body // '') . "\n";
        }

        if (time >= $deadline) {
            die "drain of Node/$k8s_name timed out after ${DRAIN_TIMEOUT}s:"
              . ' a PodDisruptionBudget still refuses to evict '
              . join(', ', @refused) . "\n"
                if @refused;

            warn "[node] drain of $k8s_name: evicted, but still terminating after "
               . "${DRAIN_TIMEOUT}s: "
               . join(', ', map { $_->{metadata}{namespace} . '/' . $_->{metadata}{name} } @pods)
               . "; removing the node anyway\n";
            return 1;
        }

        sleep $DRAIN_INTERVAL;
    }
}

# The pods on this node a drain has to move. DaemonSet pods are left: their
# controller ignores unschedulable and would put them straight back, and the
# node going away takes them with it. Mirror pods (static pods the kubelet
# reflects into the API) cannot be evicted at all.
sub _pods_to_drain {
    my ($self, $k8s_name) = @_;

    my $list = $self->k8s->list('Pod', fieldSelector => 'spec.nodeName=' . $k8s_name);

    return grep {
        my $meta = $_->{metadata} // {};
        !($meta->{annotations} // {})->{'kubernetes.io/config.mirror'}
            && !grep { ($_->{kind} // '') eq 'DaemonSet' } @{ $meta->{ownerReferences} // [] };
    } map { $self->_struct($_) } @{ $list->items // [] };
}

sub _verify {
    my $self = shift;

    my $name     = $self->name;
    my $k8s_name = $self->cr->{status}{kubernetesNodeName} // $name;

    my $k8s_node = eval {
        $self->k8s->get('Node', name => $k8s_name);
    };

    return 0 unless $k8s_node;

    my $node_hash = ref($k8s_node) eq 'HASH'
        ? $k8s_node
        : $self->k8s->k8s->object_to_struct($k8s_node);

    # A spec edited after the join reaches the Node here.
    $self->_converge_node_meta($node_hash);

    for my $cond (@{ $node_hash->{status}{conditions} // [] }) {
        if ($cond->{type} eq 'Ready' && $cond->{status} eq 'True') {
            $self->_pin_unpinned;
            $self->_clear_clean_cilium_residue;
            return 1;
        }
    }

    return 0;
}

# The Node of a Ready OCPNode brought to its spec.labels / spec.taints, for a
# caller outside the state machine: `ocp apply` after it changed the spec of an
# existing worker (k211, OCP::Cmd::Apply::CR::sync_worker_meta). Undef when the
# Node is not registered (nothing to do yet), otherwise what
# _converge_node_meta says.
sub converge_node_meta {
    my ($self) = @_;
    my $k8s_name = $self->cr->{status}{kubernetesNodeName} // $self->name;
    my $node = eval { $self->k8s->get('Node', name => $k8s_name) } or return undef;
    return $self->_converge_node_meta($self->_struct($node));
}

=method converge_node_meta

    OCP::Node->from_cr($ready_cr, k8s => $api)->converge_node_meta;

Brings the Kubernetes Node of this OCPNode to its C<spec.labels> and
C<spec.taints>, outside the state machine -- what C<ocp apply> calls after it
pulled changed pool labels onto an existing worker. Removes only what OCP set
(L<OCP::NodeMeta/converge_patch>). Undef when the Node is not registered, false
(with a warning) when the patch failed.

=cut

# Bring the Kubernetes Node's labels and taints to the OCPNode's spec.labels
# and spec.taints (k211), leaving what others set alone (OCP::NodeMeta). The
# patch is conditional on the Node's resourceVersion; a 409 -- the kubelet or
# the node controller wrote in between -- reads the Node again and retries.
#
# Never fatal: the node is up either way, and a phase handler that died here
# would mark a Ready worker Failed over its labels. A failure is a warning and
# the next reconcile tries again.
sub _converge_node_meta {
    my ($self, $node_hash) = @_;

    my $spec   = $self->cr->{spec} // {};
    my $name   = $node_hash->{metadata}{name};

    for my $attempt (1 .. 3) {
        my $patch = OCP::NodeMeta->converge_patch($node_hash, $spec->{labels}, $spec->{taints});
        return 1 unless $patch;

        my $ok = eval {
            $self->k8s->patch('Node', name => $name, patch => $patch, type => 'merge');
            1;
        };
        return 1 if $ok;

        my $err = $@;
        if ($self->_api_status_is($err, 409) && $attempt < 3) {
            my $fresh = eval { $self->k8s->get('Node', name => $name) } or last;
            $node_hash = ref($fresh) eq 'HASH' ? $fresh : $self->k8s->k8s->object_to_struct($fresh);
            next;
        }
        warn '[node] labels/taints of Node/' . $name . ' not applied: ' . $err;
        return 0;
    }
    warn '[node] labels/taints of Node/' . $name . " not applied: it kept changing underneath\n";
    return 0;
}

1;

__END__

=head1 SYNOPSIS

    use OCP::Node;

    my $node = OCP::Node->from_cr($cr,
        k8s           => $api,
        provider      => $provider,
        ssh_key       => $key,
        server_url    => "https://cp-1:9345",
        join_token    => $token,
        reconciler_id => 'cli',
    );

    # Single step (called by Robocop watch-loop)
    $node->reconcile;

    # Block until Ready or Failed (called by ocp node add), optionally
    # reporting each phase it passes through
    $node->reconcile_until_ready(on_phase => sub {
        my ($phase, $message) = @_;
        print "  [..] $phase\n";
    });

    # Cordon + drain, delete or uninstall the server, delete the objects;
    # dies (OCPNode kept, phase Failed) when the machine could not be cleaned
    $node->teardown;

=head1 DESCRIPTION

OCP::Node drives a single OCPNode CR through its lifecycle:

    Pending -> Installing -> Joining -> Ready

Each call to C<reconcile> advances the node by one phase based on the
current C<status.phase> stored in the CR.  The method is idempotent and
trigger-neutral: the same code runs whether called from the CLI one-shot
path (C<ocp node add>) or from Robocop's in-cluster watch-loop.

C<Provisioning> is also accepted and behaves exactly like C<Installing>,
but nothing in OCP writes it: C<_provision> creates the server and moves
straight to C<Installing>.  The CRD keeps it in its enum, so a CR that
arrived there some other way still reconciles instead of dying on an
unknown phase.

=head2 Where the node is

C<_provision> records the address only when the provider already knows one.
A cloud provider does not: Hetzner allocates the IP when the machine reaches
C<running>, seconds after C<create_server> returns, so a freshly created
worker enters C<Installing> with C<status.publicIP> unset and a message
saying so.

The C<Installing> pass resolves it, in this order: C<status.publicIP>,
then C<spec.host> (which is where the C<ssh> and C<local> providers keep
it), then the provider itself — bounded by
C<$OCP::Provider::Hetzner::ADDRESS_TIMEOUT> (120 s, the same budget
L<OCP::Cmd::Apply::Bootstrap> spends on the same wait).  A resolved address
is written back to C<status.publicIP> before it is used, so later passes,
C<ocp node ls> and C<teardown> all see it.

The SSH wait that follows is bounded the same way and for the same reason, by
C<$OCP::SSH::WAIT_TIMEOUT> — see L<OCP::SSH/Waiting for a machine to come up>.
Neither budget is named here: a worker and a control plane wait for the same
kind of freshly created machine, and when this class named its own number it
drifted to half of what L<OCP::Cmd::Apply::Bootstrap> spends, on the one of the
two paths where running out is terminal.

Waiting there rather than in C<_provision> is deliberate.  C<Installing> is
re-enterable and the provider id is already in status by the time the wait
starts; a wait inside C<_provision> would sit on the reconciler lease with
the id of a running, billing server written down nowhere.  It needs no new
phase either: the C<status.phase> enum in the OCPNode CRD is closed, so an
extra value would be rejected by the API server until every deployed
cluster's CRD had been re-applied.

All Kubernetes access goes through C<_get_cr> / C<_put_cr> / C<_struct>.
L<Kubernetes::REST> takes the B<Kind> in its first argument and resolves it
through C<expand_class>, so an api-version passed there is fatal rather than
merely wrong; and C<update> requires a blessed L<IO::K8s> object while this
class handles C<cr> as a plain hash.  Both rules are honoured in those three
methods and nowhere else.

=head2 Waiting for Ready

C<reconcile_until_ready> drives the phases in a loop until the node is C<Ready>
or C<Failed>, for up to C<$OCP::Node::READY_TIMEOUT> (900 s).  That one budget
has to hold the address wait, the SSH wait, the whole Rex install and the join
— the sum is written out above the constant, and it is why 900 and not the 600
each caller used to name.

Running out of it is not a verdict on the node.  The loop stops watching; the
CR keeps the phase it reached and Robocop or the next C<ocp apply> carries it
on.  Only the caller's report is affected, which is the reason the budget errs
long: C<ocp node add> answers a timeout with "did not reach Ready" and an SSH
key hint, and neither is true of a machine that is merely still installing.

C<on_phase> is an optional coderef, called with C<($phase, $message)> the first
time each phase is seen — including the C<Ready> or C<Failed> the loop returns
on.  It exists because this class must not print: C<ocp node add> has an
operator waiting and passes a sink, Robocop passes none.

=head2 The node-ip

C<spec.nodeIP> is the address the node is to register as its C<InternalIP>
-- RKE2's and K3s's C<node-ip>: one IP literal, or C<"v4,v6"> for
dual-stack.  It is explicit only, written by C<ocp node add --node_ip> (or
by hand); absent, the install is handed no C<node_ip>, and the install task
has L<Rex::Rancher> take the node-ip from the machine's route to the join
server (C<node_ip_from_route>) -- an image whose Rex::Rancher cannot do that
registers the address of its default route, as before, with a C<[WARN]>.
Such a derived address is not handed over, so C<status.nodeIP> stays unset
and nothing holds the node to it.  An OCPNode CRD that
predates the node-ip declares neither C<spec.nodeIP> nor C<status.nodeIP>, and
the API server drops both without an error; this class only ever sees the
stored CR, so a dropped C<spec.nodeIP> reads as none asked for (C<ocp node add
--node_ip> refuses such a cluster, L<OCP::Drift/ocp_crd_drift> reports it).

C<reconcile> checks it first, with L<OCP::Choices/node_ip_error>, for a
node that is C<Pending>, C<Provisioning> or C<Installing>: a value that does
not pass fails the node with C<spec.nodeIP: E<lt>whyE<gt>> before a server
is ordered, an address resolved, a machine contacted or anything installed.
A node that is C<Joining> or C<Ready> is not checked -- its install has run.
One that passes goes to the install task as its C<node_ip> parameter, and
the C<Joining> write records it as C<status.nodeIP> -- what this install was
handed, which C<spec.nodeIP> need not stay.  An install handed none removes
a C<status.nodeIP> an earlier one left.

At the C<Ready> transition the Node's C<InternalIP>s are held against
C<status.nodeIP> (L</node_ip_mismatch>).  A node that did not register there
-- an image whose L<Rex::Rancher> cannot set a node-ip, a C<node-ip> in
F<config.yaml.d> that wins -- still turns C<Ready>, but its message says so,
C<Node joined and Ready; E<lt>diagnosisE<gt>>, and the same diagnosis goes
out once as a warning naming the node (robocop's log, or STDERR in the
CLI).  Once: the message is the memory, as for the unpinned host key,
because robocop forks per reconcile.

The message of a C<Ready> node holds both notes in a fixed order, the
node-ip note first and the host-key note (L</Host keys>) last:

    Node joined and Ready; registered InternalIP 192.168.0.165, not the node-ip 10.230.30.50 it was installed with, and keeps that address until it rejoins: ...; host key not pinned: ssh-keyscan found no host key

Pinning a host key later, or failing to, rewrites only the host-key part and
keeps the node-ip note in front of it.  Nothing clears the node-ip note: it
records how the node joined, and a node fixed by hand afterwards (C<node-ip>
in its F<config.yaml>, a restart of the service and of the node's Cilium
agent pod) keeps it until it joins again.

=head2 Teardown

    $node->teardown;   # 1, or dies

Takes the node out of the cluster and off its machine, in this order:

=over 4

=item 0. take the reconciler lease (see L</Lease Mechanics>); held by someone
else, teardown dies before touching anything

=item 1. mark the OCPNode C<Terminating> and cordon the Kubernetes Node

=item 2. drain it: every pod on the node except DaemonSet and mirror pods is
evicted through the C<policy/v1> Eviction API (L<OCP::K8s/evict>), which
honours PodDisruptionBudgets

=item 3. C<< provider->delete_server >>: delete the server (Hetzner, which
also forgets its host key) or uninstall RKE2/K3s from it (C<ssh>/C<local>,
L<OCP::Role::Provider::ExistingHost/delete_server>)

=item 4. remove the C<ocp.internal/teardown> finalizer (and the lease), then
delete the Kubernetes Node and the OCPNode

=back

    $node->teardown(keep_machine => 1);

Leaves out step 3 and nothing else: the server is not deleted, nothing is
uninstalled, the machine is not contacted at all.  For a node whose machine
cannot be cleaned up -- typically one that never reached its host, where the
uninstall can only fail again -- and which would otherwise keep its OCPNode
for good.  Only ever on request (C<ocp node rm --keep-machine>); telling the
operator what was left running is the caller's job.  Cordon and drain still
run: a node that never registered has nothing to cordon, one that did has its
pods moved, because its Node object is deleted either way.

=head2 The teardown finalizer

    OCP::Node::TEARDOWN_FINALIZER            # 'ocp.internal/teardown'
    OCP::Node->wants_finalizer($cr);         # worker, not synthesized
    OCP::Node->has_finalizer($cr);

Worker OCPNodes carry the finalizer C<ocp.internal/teardown> from creation
(C<ocp apply>, C<ocp node add>; robocop adds it to older ones), so deleting
one through the API only marks it deleted and robocop runs this teardown on
it.  Control-plane OCPNodes and the observational ones C<ocp apply>
synthesizes for nodes it found already joined never get it.  Whoever runs
the teardown -- robocop or C<ocp node rm> -- removes the finalizer in step 4,
before the OCPNode delete; the lease keeps the two from running at once.

The drain is bounded by C<$OCP::Node::DRAIN_TIMEOUT> (300 s).  An eviction a
PodDisruptionBudget still refuses when it runs out fails the teardown; pods
whose eviction was accepted but which are still terminating are named in a
warning and do not hold it up.

B<A failure in steps 1-3 dies and removes nothing.>  The OCPNode is patched to
C<Failed> with the reason and a retry hint as its message, and the Node is
left cordoned.  Deleting the objects of a machine that still runs Kubernetes
would drop the only record of it (and a running kubelet registers its Node
again anyway); a C<Failed> OCPNode is left alone by every reconciler, and
calling C<teardown> on it again retries.  A refused delete in step 4 is
warned about and does not fail the teardown; a 404 there is silent.

=head2 Lease Mechanics

Before provisioning infrastructure and before installing Kubernetes on it,
C<OCP::Node> writes a C<ocp.internal/reconciler-lease> annotation to the
OCPNode CR.  The annotation encodes the holder id, timestamp, and TTL: 300 s
for C<Pending>, C<$OCP::Node::INSTALL_LEASE_TTL> (1200 s) for C<Installing>
-- the lease cannot be renewed during the Rex run, so it has to outlive the
address wait, the SSH wait and the slowest install that still succeeds
together (the sum is written out above the variable).  A second reconciler
will refuse to proceed while a live lease is held by a different
C<reconciler_id>; one that loses the race for a free lease (a 409 on the
write) is treated the same.  The lease is released, best-effort, after the
phase transition is written to status.

Having taken the lease, C<reconcile> checks the phase again on the CR as
stored: if the previous holder moved the node on meanwhile, the step is
skipped.

A lease held by someone else is not a failure.  C<reconcile> leaves the node
in the phase it is in, returns C<1>, and records the lease it found in
C<lease_conflict> (undef after any other pass).  The holder carries on:
C<reconcile_until_ready> simply looks again on its next tick, robocop logs
who holds it and takes the node up on the next event or resync -- which is
also how a node whose holder died gets picked up once the lease expires.
Older releases ran the install without a lease, and C<ocp node add> and a
restarting robocop installed onto the same host at the same time.

A live lease of another robocop pod (holder C<robocop@E<lt>podE<gt>>) is taken
over before it expires when that pod provably no longer exists: the Pod answers
404, or is C<Succeeded>/C<Failed>.  A pod that is merely terminating still
exists and may still be working, and a failed lookup proves nothing -- both
leave the TTL as the only way out, as do the CLI's lease and the pod-less
C<robocop> of older releases.

An external robocop (C<robocop.run: external>, k482) has no pod and leases as
C<robocop-external@E<lt>hostE<gt>> (C<$OCP::Node::EXTERNAL_HOLDER_PREFIX>).
Its lease is never judged by a Pod lookup: it is taken over before it expires
only when the robocop's liveness Lease C<ocp-system/robocop-external>
(C<$OCP::Node::EXTERNAL_LIVENESS_NAMESPACE>/C<$OCP::Node::EXTERNAL_LIVENESS_LEASE>)
is absent (404) or stale (C<renewTime> plus C<leaseDurationSeconds> in the
past). A failed read of that Lease, or one whose times cannot be read, proves
nothing and leaves the TTL as the only way out.

C<teardown> takes the same lease before it starts and renews it after the
drain, so C<ocp node rm> and robocop never tear down the same node at once,
nor one the other is provisioning.  C<rebuild> takes it too, and asks again
under it whether the node is still C<Ready> or C<Failed>.

=head2 Key Attributes

=over 4

=item cr

The OCPNode CR as a plain hash.  Updated in place via C<_set_cr> after
every K8s write.

=item k8s

A L<Kubernetes::REST> API instance, pre-registered with
C<OCP::K8s->register>.

=item provider

An C<OCP::Provider::*> instance used for server create/delete.  Optional
when the node already has a public IP in status.

=item ssh_key / ssh_key_label / ssh_key_purpose

The private key the node is reached with, what the operator calls it, and
which of the secure-mode keys it is: C<admin> when the CLI drives the node,
C<automation> when robocop does. Label and purpose only shape the
message of a refused key (L<OCP::SSH/A refused key>); without a purpose it
stays generic.

=item gpu_enabled / gpu_driver

The cluster-wide GPU switches from F<ocp.yaml>'s C<gpu:> block, both optional.
They are not on the OCPNode CR — they are the same for every node of a provider
and robocop never sees F<ocp.yaml> — so C<ocp apply> copies them onto the
OCPNodeProvider CR and the caller reads them back with
L<OCP::Provider/gpu_flags_from_cr> and passes them here.  C<gpu_enabled> is 0/1
and acts as a cluster kill switch: false forces C<gpu =E<gt> 0> at install even
when the OCPNode's own C<spec.gpu> is true.  C<gpu_driver> is C<'host'> or
C<'operator'>.  Both unset (a provider CR predating the field) leaves
L<OCP::Rex>'s own defaults in charge — the baseline from before these
switches reached robocop-joined workers.

=item gpu_toolkit

F<ocp.yaml>'s C<gpu.toolkit>, carried the same way, 0/1.  0 means the
GPU Operator runs no toolkit DaemonSet, so the install task writes the node's
CDI specs itself.  Unset leaves the Rexfile's default: toolkit true, no CDI
specs of OCP's.

=item gpu_amd_integrated

F<ocp.yaml>'s C<gpu.amd.integrated>, 0/1: set up integrated AMD GPUs
(a Ryzen iGPU or APU) on every node.  OR-ed with the OCPNode's own
C<spec.gpu> — a node joined with C<ocp node add --gpu> opts in by itself — into
the install task's C<gpu_amd_integrated =E<gt> 1>.  Nothing is passed when
neither says yes, or when C<gpu> is 0 for the node; the Rexfile then leaves
integrated AMD GPUs alone.  It is carried like C<gpu_toolkit>: C<ocp
apply> writes C<spec.gpu.amd.integrated> onto the OCPNodeProvider CR and the
caller reads it back with L<OCP::Provider/gpu_flags_from_cr>.  Unset (a
provider CR predating the field) leaves C<spec.gpu> the only way in.

=item timezone / locale / ntp

F<ocp.yaml>'s C<system:> block, carried like the GPU switches: C<ocp apply>
writes it onto the OCPNodeProvider CR, the caller reads it back with
L<OCP::Provider/system_flags_from_cr>.  Passed to the install task, whose
C<prepare_node> sets them on the machine.  Unset leaves the task's own defaults
(UTC, en_US.UTF-8, NTP on).

=item pod_cidr

The cluster's C<network.pod_cidr>. Only a control-plane join uses it: an
additional RKE2 server must carry the first server's C<cluster-cidr>. Unset
leaves the Rexfile's fallback in charge.

=item registry_cfg

The cluster's registry mirrors, as a hash of C<cache>, C<upstream> and
C<name> — the shape of F<ocp.yaml>'s C<registry:> block and of the cluster
object's C<spec.registry>. C<ocp apply> and C<ocp node add> pass
L<OCP::Config/registry_config>, robocop the cluster object's C<spec.registry>
(L<OCP::ClusterObject/spec_for>). Every role's join passes each value set to
the install task as C<registry_cache>, C<registry_upstream> and
C<registry_name>, the parameters police1's install gets, so the node's
F<registries.yaml> names the same mirrors. Unset, or a value empty, leaves the
Rexfile's defaults in charge: C<ocp-cache> and C<ocp-registry> on their
NodePorts, the name C<ocp.internal>.

=item kubeconfig

A kubeconfig of the cluster, as content. Only a worker's join uses it: it is
written to a C<0600> file on this machine for as long as the object lives, and
the agent install hands that to L<Rex::Rancher::Agent>, which checks the agent
against the control plane's version before it touches the machine. C<ocp apply>
and C<ocp node add> pass the project's kubeconfig, robocop its service account
as one (C<< OCP::Kubernetes->in_cluster_kubeconfig >>); unset, the join goes without
the check.

=item clean_cilium_residue

True: the install clears the Cilium datapath state an earlier cluster left on
a machine without RKE2/K3s, without a reboot, where it would refuse the
machine otherwise -- the install task's C<clean_cilium_residue> parameter,
passed only when true.  Default false.  The caller decides: C<ocp apply> and
C<ocp node add> set it for their C<--clean_cilium_residue>.

The OCPNode's C<spec.cleanCiliumResidue> asks the same of whoever installs
the node, robocop included: C<ocp node add --clean_cilium_residue> writes it
when robocop joins the node.  Once the node is C<Ready> the field is removed
from the OCPNode (a merge patch under the node lease, asked again by every
pass over a C<Ready> node until it is gone), so it reaches no later install.
A failed removal is a warning, never a failed node.

=item reconciler_id

String identifying the reconciler holding the lease.  Defaults to
C<'cli'>.  Robocop sets it to C<robocop@E<lt>pod nameE<gt>> -- one id per pod,
shared by that pod's reconcile children.  A successor pod therefore does
not mistake its predecessor's lease for its own; see L</Lease Mechanics>.

=item lease_conflict_seen

Read-only: the first lease this object ever left a node to.  Once set,
status writes no longer stamp C<status.reconciler> -- the reconciler that did
the work stays the node's reconciler.

=item lease_conflict

Read-only, set by C<reconcile>: the lease that made the last pass leave the
node alone (see L</Lease Mechanics>), undef otherwise.

=item machine_cleanup_failed

Read-only, set by C<teardown>: true when the last teardown failed at step 3,
the server delete or the uninstall, rather than before it.  C<ocp node rm>
reads it to offer C<--keep-machine>; robocop retries.

=back

=head1 SEE ALSO

L<OCP::Provider>, L<OCP::K8s>, L<OCP::Cmd::Node::Add>

=cut
