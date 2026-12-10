package OCP::Cmd::DeployImage;
# ABSTRACT: Roll out a new robocop image into the running cluster

use Moo;
use MooX::Cmd;
use MooX::Options;

use Time::Piece ();

use OCP;
use OCP::Cmd::Apply::CR ();
use OCP::ClusterObject;
use OCP::Config;
use OCP::Robocop::Manifest;

with 'OCP::Role::Cmd';
# It patches the robocop Deployment (k495).
with 'OCP::Role::Cmd::ClusterLock';

# --- Defaults --------------------------------------------------------------
#
# Verified against share/robocop/deployment.yaml:
#   metadata.namespace: ocp-system
#   metadata.name:      robocop
#   containers[0].name: controller
#
# OCP today is a one-cluster-per-spec tool, so --cluster has nothing to choose
# between: the target is always the project's kubeconfig. It is a guard -- CI
# names the cluster it means, and a checkout of another project is refused
# instead of patched (_resolve_cluster).
#
# The image repo defaults to raudssus/ocp (the project's public registry).
# Override via --repo on the CLI or OCP_IMAGE_REPO in the environment; this is
# the path for air-gapped registries and forks without touching the spec.

our $DEFAULT_NAMESPACE = 'ocp-system';
our $DEFAULT_REPO      = 'raudssus/ocp';

# --- Options ---------------------------------------------------------------

=opt image

    --image REF

Shorthand for the full image reference. Accepts the tag form
C<< <repo>:<tag> >> (e.g. C<ghcr.io/foo/bar:v1.2.3>, or C<foo/bar:v1.2.3> with
implicit Docker Hub) and the digest form C<< <repo>@sha256:<64hex> >> for
content-addressable rollouts. Mutually exclusive with both C<--repo> and
C<--tag>.

=cut

option image => (
    is     => 'ro',
    format => 's',
    doc    => 'Full image reference: REPO:TAG or REPO@sha256:DIGEST (mutually exclusive with --repo/--tag)',
);

=opt tag

    --tag TAG

Image tag (e.g. C<v1.2.3>, C<latest>). Combined with the repository as
C<< <repo>:<tag> >>. Mutually exclusive with C<--image>; together with
C<--repo> it forms the legacy two-flag form.

=cut

option tag => (
    is     => 'ro',
    format => 's',
    doc    => 'Image tag, e.g. v1.2.3 (combined with --repo as REPO:TAG; mutually exclusive with --image)',
);

=opt repo

    --repo REPO

Image repository (default: C<raudssus/ocp>, or C<OCP_IMAGE_REPO>).
Mutually exclusive with C<--image>.

=cut

option repo => (
    is     => 'ro',
    format => 's',
    doc    => 'Image repository (default: raudssus/ocp or OCP_IMAGE_REPO; mutually exclusive with --image)',
);

=opt cluster

    --cluster NAME

Cluster name to operate on (default: C<OCP_CLUSTER>, else the C<name> in
C<ocp.yaml>). Must match the spec name: the target is always the cluster of
the project's C<kubeconfig.yaml>, so the name selects nothing and guards
against the wrong checkout. A C<--cluster> or C<OCP_CLUSTER> that names
another cluster dies before anything is sent, as does a C<--cluster> that
contradicts C<OCP_CLUSTER>.

=cut

option cluster => (
    is     => 'ro',
    format => 's',
    doc    => 'Cluster name, must match ocp.yaml (default: OCP_CLUSTER env, else the ocp.yaml name)',
);

=opt namespace

    --namespace NS

Namespace of the robocop Deployment (default: C<ocp-system>).

=cut

option namespace => (
    is     => 'ro',
    format => 's',
    doc    => 'Namespace of the robocop deployment (default: ocp-system)',
);

=opt wait

    --wait
    --no-wait

Wait until the rollout is through before returning: the new pod template
observed, every replica running it and available, and no pod of the old one
left -- what C<kubectl rollout status> waits for. Use C<--timeout> to cap the
wait. Off by default; C<--no-wait> states that explicitly.

=cut

# `negatable` is what makes Getopt::Long accept the --no- form: it puts the
# `!` in the option spec, and it is also the flag MooX::Options checks before
# it hands a stripped `--no-` back as a negation rather than as part of the
# name. Without it `--no-wait` died with "Unknown option: no_wait" — see
# `nowait` in OCP::Cmd::Node::Add for the other half of that trap. The default
# is unchanged: no waiting unless asked.
option wait => (
    is        => 'ro',
    negatable => 1,
    doc       => 'Wait until the rollout is through: new pods Ready, old ones gone (default: off)',
);

=opt timeout

    --timeout SECONDS

Maximum wait time when C<--wait> is set (default: C<300>). Ignored unless
C<--wait> is given.

=cut

option timeout => (
    is     => 'ro',
    format => 'i',
    doc    => 'Wait timeout in seconds (default: 300, requires --wait)',
);

=opt restart

    --restart / --no-restart

Trigger a rollout restart by patching the
C<kubectl.kubernetes.io/restartedAt> annotation (default: on). Pass
C<--no-restart> to update the image without restarting.

=cut

# `negatable` is what turns the attribute into a real on/off pair. It used to
# say `is_bool => 1`, which MooX::Options does not know at all — the key was
# handed straight through to `has` and quietly ignored, so the documented
# --no_restart had no spelling that worked and the flag could not be switched
# off from the command line. The default keeps the "patch and restart"
# behaviour; --no-restart leaves the old pod running.
option restart => (
    is        => 'ro',
    negatable => 1,
    default   => 1,
    doc       => 'Trigger rollout restart via annotation (default: on; --no-restart to skip)',
);

# Tests override the sleep interval to keep the suite fast; production uses
# the documented 5-second poll cadence.
has _poll_interval => (
    is      => 'rw',
    default => 5,
);

# What deploy-image reads of ocp.yaml, declared as its spec_paths:
# OCP::Role::Cmd refuses their lines, validate()'s own, before anything is
# printed or sent (k400). The cluster's name (_resolve_cluster), the
# distribution and the pod CIDR robocop is told (cluster_env: kubernetes,
# network.pod_cidr) and robocop.image, for the override warning. The
# clusters:/cluster: lists _resolve_cluster also looks at are keys validate()
# does not know, so there is no line to refuse there.
sub spec_paths {
    return ('name', 'kubernetes', 'network', 'network.pod_cidr', 'robocop', 'robocop.image');
}

# --- Execute ---------------------------------------------------------------

=method execute

    $cmd->execute($args, $chain)

Reads the encrypted C<kubeconfig.yaml>, patches the robocop Deployment's
container image and cluster settings, optionally restarts the pods via the
C<kubectl.kubernetes.io/restartedAt> annotation, and optionally waits until
the rollout is through.

Returns C<0> on success, C<1> on a wait timeout. Dies loud on a missing
project, missing kubeconfig, missing Deployment, or a mismatching
C<--cluster>. Before any of it, what it reads of F<ocp.yaml> -- the
cluster's name, C<kubernetes>, C<network.pod_cidr> and C<robocop.image> --
is checked, and a value L<OCP::Config/validate> refuses there stops it with
that line (L<OCP::Role::Cmd/refuse_spec_errors>).

Once the Deployment is found it takes the cluster lock (L<OCP::ClusterLock>,
the Lease C<ocp-system/ocp-run>, via L<OCP::Role::Cmd::ClusterLock>, k495)
before the first patch and holds it until the command ends, the C<--wait>
included. Another C<ocp apply>, C<ocp update>, C<ocp destroy>,
C<ocp robocop bundle>, C<ocp node add>, C<ocp node rm> or
C<ocp deploy-robocop> that holds it refuses this command with the holder
named, and nothing is patched. The Lease lives in C<ocp-system>; a cluster
without that namespace refuses with the lock's line.

Under the lock it reads the OCP release the cluster object records (k487,
k495). A cluster a newer ocp stamped, or a stamp that is no release, is
refused, exit 1, nothing patched: the newer one names the image of its
release, the same words as C<ocp apply>
(L<OCP::Cmd::Apply::CR/refuse_newer_release>). An older release, this one, no
object and no stamp go on.

=cut

sub execute {
    my ($self, $args, $chain) = @_;

    my $file = $self->ocp->config;
    die "Config file '$file' not found. Run 'ocp init' first.\n" unless -f $file;

    my $config = OCP::Config->new(file => $file);

    if (defined $self->timeout && !$self->wait) {
        die "--timeout is only valid with --wait\n";
    }

    # Mutual exclusion + at-least-one guard. We do this once at the top so
    # every downstream branch can assume either (--image) xor (--repo + --tag)
    # and never the awkward middle of "both filled in partially".
    if ($self->image) {
        if (defined $self->tag) {
            die "--image and --tag are mutually exclusive -- pass them as one ref, e.g. --image ghcr.io/foo/bar:\${tag}\n";
        }
        if (defined $self->repo) {
            die "--image and --repo are mutually exclusive -- the repo part of --image already names the registry\n";
        }
    }
    elsif (!defined $self->tag) {
        die "either --image or --tag is required\n";
    }

    # Resolve (repo, tag, optional digest) from whichever flag path the
    # caller chose. --image takes precedence and is parsed here; the
    # --repo + --tag path stays backwards-compatible.
    my ($repo, $tag, $digest);
    if ($self->image) {
        my $parsed     = $self->_parse_image_ref($self->image);
        $repo   = $parsed->{repo};
        $tag    = $parsed->{tag};
        $digest = $parsed->{digest};
    }
    else {
        $repo = $self->repo // $ENV{OCP_IMAGE_REPO} // $DEFAULT_REPO;
        $tag  = $self->tag;
    }

    # Docker accepts both "repo:tag" and "repo@digest" -- keep the separator
    # the user gave us, since the cluster's pull resolver treats them
    # differently (digest is content-addressable, tag is mutable).
    my $image = defined $digest ? "$repo\@$digest" : "$repo:$tag";

    my $cluster = $self->_resolve_cluster($config);
    my $ns      = $self->namespace // $DEFAULT_NAMESPACE;

    # What robocop has to know about the cluster (k186) travels in the same
    # patch as the image (k187): a Deployment written before robocop needed
    # it would otherwise crash-loop on the new image until `ocp apply` or
    # `ocp deploy-robocop` ran. Read before anything is printed or sent.
    my $env = OCP::Robocop::Manifest->cluster_env($config);

    print "Cluster:  $cluster\n";
    print "Namespace: $ns\n";
    print "Image:    $image\n";
    print "\n";

    my $api = $self->_build_api;

    # Fail loud if the Deployment isn't there -- patching nothing is the kind
    # of silent success that turns a deploy outage into a "wait why didn't
    # anything roll out?" mystery tomorrow morning.
    my $existing = eval { $api->get('Deployment', 'robocop', namespace => $ns) };
    die "robocop Deployment not found in namespace '$ns'. "
      . "Run 'ocp deploy-robocop' first.\n"
        unless $existing;

    # The cluster lock (k481), held to the end of the command, wait
    # included: after the reads above, before the first patch. Under it the
    # release the cluster records (k487): a cluster a newer ocp stamped is
    # not patched with this ocp's idea of robocop's settings (k495). A
    # refusal unwinds past the lock, which releases it. The Lease lives in
    # ocp-system, the Deployment's namespace unless --namespace names
    # another; deploy-image creates no namespace.
    $self->_take_cluster_lock($api, 'deploy-image');
    OCP::Cmd::Apply::CR::refuse_newer_release($self->_cluster_object($api));

    my $patched = $self->_patch_image($api, $ns, $image, $env);

    # An override, not a setting (k227): the next `ocp apply` writes the
    # Deployment from ocp.yaml again. Said here, where the operator is looking,
    # on STDERR (k415).
    my $spec_image = OCP::Robocop::Manifest->image($config);
    print STDERR "[WARN] ad-hoc override: ocp apply resets robocop to $spec_image; "
        . "set robocop.image in ocp.yaml to keep it\n"
        if $image ne $spec_image;

    if ($self->restart) {
        $patched = $self->_patch_restart($api, $ns);
    }
    else {
        print "[--] rollout restart skipped (--no-restart)\n";
    }

    if ($self->wait) {
        my $timeout = $self->timeout // 300;
        # The generation our last write produced, from the API server's answer
        # to it: the rollout to wait for is that one, whatever the status
        # object of a later poll happens to say about itself (k227).
        my $generation = $api->k8s->object_to_struct($patched)->{metadata}{generation};
        return $self->_wait_for_ready($api, $ns, $timeout, $generation) ? 0 : 1;
    }

    return 0;
}

# --- Internals -------------------------------------------------------------

=method _parse_image_ref

    my $parts = $cmd->_parse_image_ref('ghcr.io/foo/bar:v1.2.3');
    # $parts->{repo} = 'ghcr.io/foo/bar'
    # $parts->{tag}  = 'v1.2.3'

    my $digest = $cmd->_parse_image_ref('foo/bar@sha256:<64hex>');
    # $digest->{repo}   = 'foo/bar'
    # $digest->{digest} = 'sha256:<64hex>'

Splits an image reference into its parts. Pure function -- no instance
state is read, so it is also exposed for direct testing:

    OCP::Cmd::DeployImage->_parse_image_ref('ghcr.io/foo/bar:v1.2.3');

Recognises both the tag form C<< <repo>:<tag> >> and the digest form
C<< <repo>@sha256:<64-hex> >>. Dies loud on every malformed input. The
deliberate non-feature is the rejection of a bare C<REPO> without tag or
digest: there is no implicit C<latest>, because content-addressable
deploys want a name and a number, not a moving target.

=cut

# Pure parsing helper: takes a string like "ghcr.io/foo/bar:v1.2.3" or
# "foo/bar@sha256:<64hex>" and returns {repo => ..., tag => ...} or
# {repo => ..., digest => ...}. We accept this as a class-method-shaped sub
# (no $self state needed) so t/54-deploy-image.t can call it directly without
# going through execute(). Failloud with a precise message on every malformed
# input -- we deliberately do NOT default to 'latest' because content-
# addressable deploys need explicit pins.
sub _parse_image_ref {
    my ($class_or_self, $ref) = @_;

    # First arg is the class or instance; we don't read its state. Keeping
    # the signature as a method lets both call sites share the same code:
    #   $self->_parse_image_ref($self->image)        # runtime
    #   OCP::Cmd::DeployImage->_parse_image_ref(...) # tests
    $ref = defined $ref ? "$ref" : '';

    die "_parse_image_ref: empty image reference\n"
        if $ref eq '';

    die "_parse_image_ref: image reference cannot start with ':' or '@' (got '$ref')\n"
        if $ref =~ /^[:@]/;

    # Digest form: REPO@sha256:<64hex>. Reject anything that smells like
    # a tag bolted onto a digest, and reject any digest whose hex part is
    # the wrong length -- the lazy "@sha256:abc" shortcut has wasted enough
    # mornings already.
    if ($ref =~ /\@/) {
        my ($repo_part, $after) = split /\@/, $ref, 2;
        die "_parse_image_ref: empty repository in '$ref'\n"
            unless defined $repo_part && $repo_part ne '';
        die "_parse_image_ref: multiple '@' in '$ref'\n"
            if $after =~ /\@/;
        die "_parse_image_ref: digest ref must not carry a ':' / tag (got '$ref')\n"
            if $repo_part =~ /:/;
        die "_parse_image_ref: invalid digest format in '$ref' (expected sha256:<64 hex chars>)\n"
            unless $after =~ /\Asha256:[a-f0-9]{64}\z/;
        return { repo => $repo_part, digest => $after };
    }

    # Tag form: REPO:TAG. Split on the LAST ':' so registry:port survives
    # intact (ghcr.io:5000/foo:bar -> repo=ghcr.io:5000/foo, tag=bar).
    die "_parse_image_ref: missing tag or digest in '$ref' -- no implicit 'latest' here, pin the version you want\n"
        unless $ref =~ /:/;

    my $i    = rindex $ref, ':';
    my $repo = substr($ref, 0, $i);
    my $tag  = substr($ref, $i + 1);

    die "_parse_image_ref: empty repository in '$ref'\n"
        unless defined $repo && $repo ne '';
    die "_parse_image_ref: empty tag in '$ref'\n"
        unless defined $tag && $tag ne '';

    # foo/bar:baz/qux is ambiguous -- the slash could belong to the repo path
    # or to the tag. Force callers to disambiguate by writing the registry
    # explicitly (ghcr.io/foo/bar:baz/qux parses cleanly because 'ghcr.io'
    # anchors the repo side).
    if ($tag =~ m{/}) {
        my ($first) = split m{/}, $repo, 2;
        unless ($first =~ /\./ || $first eq 'localhost') {
            die "_parse_image_ref: ambiguous tag-with-slashes in '$ref' -- add an explicit registry prefix (e.g. registry.example/foo/bar:tag)\n";
        }
    }

    return { repo => $repo, tag => $tag };
}

sub _resolve_cluster {
    my ($self, $config) = @_;

    my $spec_name = $config->name;

    # OCP is single-cluster-per-spec today. Detect a future multi-cluster spec
    # by walking the spec for any unexpected 'clusters' / 'cluster' keys; if we
    # find more than one entry we fail loud with the list, exactly as the
    # ticket asks.
    my $spec = $config->spec;
    my @spec_clusters;
    if (ref $spec eq 'HASH') {
        for my $key (qw(clusters cluster)) {
            push @spec_clusters, @{ $spec->{$key} // [] }
                if ref $spec->{$key} eq 'ARRAY';
        }
    }
    if (@spec_clusters > 1 && !$self->cluster && !$ENV{OCP_CLUSTER}) {
        die "Multiple clusters in ocp.yaml but no --cluster given: "
          . join(', ', map { $_->{name} // '?' } @spec_clusters) . "\n";
    }

    my $chosen = $self->cluster // $ENV{OCP_CLUSTER} // $spec_name;

    if ($self->cluster && defined $ENV{OCP_CLUSTER} && $self->cluster ne $ENV{OCP_CLUSTER}) {
        die "--cluster '".$self->cluster."' contradicts OCP_CLUSTER='".$ENV{OCP_CLUSTER}."'\n";
    }

    # The name picks nothing: the patch goes to the cluster of this project's
    # kubeconfig whatever it says. A name that is not this project's cluster
    # is a wrong checkout or a stale variable, so it is refused before
    # anything is sent instead of being printed as the target (k293).
    my @known = ($spec_name,
        map { ref $_ eq 'HASH' && defined $_->{name} ? $_->{name} : () } @spec_clusters);
    unless (grep { $_ eq $chosen } @known) {
        my $given = defined $self->cluster
            ? "--cluster '".$chosen."'"
            : "OCP_CLUSTER='".$chosen."'";
        die $given." is not this project's cluster: ocp.yaml names '".$spec_name
          . "', and its kubeconfig is the cluster deploy-image patches.\n"
          . "Run it from the project of '".$chosen."', or "
          . (defined $self->cluster ? 'drop --cluster' : 'unset OCP_CLUSTER').".\n";
    }

    return $chosen;
}

# The cluster object the release is read from; the override point for tests.
sub _cluster_object {
    my ($self, $api) = @_;
    return OCP::ClusterObject->new(api => $api);
}

sub _build_api {
    my ($self) = @_;

    # The key, kubeconfig.yaml, the client and one GET /version: an API that
    # does not answer, or answers /version with an error, is said there, in
    # one line (k389, k399).
    return $self->cluster_api;
}

# Strategic merge by container name: addresses the controller container in
# place, leaves siblings and unrelated fields alone. Matches what `kubectl
# set image deployment/robocop controller=...` does on the wire. env merges
# by name too, so the cluster settings are set or replaced and every other
# variable (ROBO_SSH_KEY, the inject level's entries) stays as it is. One
# patch, so the image and the env it needs arrive in one pod template: no
# rollout of the new image without them.
sub _patch_image {
    my ($self, $api, $ns, $image, $env) = @_;

    my $patched = $api->patch(
        'Deployment', 'robocop',
        namespace => $ns,
        patch => {
            spec => {
                template => {
                    spec => {
                        containers => [
                            { name => 'controller', image => $image, env => $env },
                        ],
                    },
                },
            },
        },
        type => 'strategic',
    );

    print "[ok] image patched to $image\n";
    print '[ok] '.join(' ', map { $_->{name}.'='.$_->{value} } @$env)."\n";
    return $patched;
}

# kubectl rollout restart's wire form: a strategic merge that adds/updates
# exactly one annotation. Annotation maps merge by key, so a stale value is
# replaced and unrelated annotations survive.
sub _patch_restart {
    my ($self, $api, $ns) = @_;

    my $now = Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ');

    my $patched = $api->patch(
        'Deployment', 'robocop',
        namespace => $ns,
        patch => {
            spec => {
                template => {
                    metadata => {
                        annotations => {
                            'kubectl.kubernetes.io/restartedAt' => $now,
                        },
                    },
                },
            },
        },
        type => 'strategic',
    );

    print "[ok] rollout restart triggered (restartedAt=$now)\n";
    return $patched;
}

# Poll the Deployment until the rollout is through, the way `kubectl rollout
# status` decides it (_rollout_pending). Ready replicas alone are not that:
# `ocp deploy-image --wait` once said "robocop is Ready (1/1)" about the OLD
# pod, because a status that has observed the new generation can still count
# the old pod as the one available replica -- the new one had not even started
# (k227). $generation is the one our last patch produced; a poll whose status
# has not observed it yet is not an answer about this rollout.
sub _wait_for_ready {
    my ($self, $api, $ns, $timeout, $generation) = @_;

    my $interval = $self->_poll_interval;
    my $deadline = time + $timeout;
    my $pending  = 'the Deployment was not read yet';

    while (time < $deadline) {
        my $deploy = eval { $api->get('Deployment', 'robocop', namespace => $ns) };
        if ($deploy) {
            my $h = $api->k8s->object_to_struct($deploy);
            $pending = $self->_rollout_pending($h, $generation);
            unless (defined $pending) {
                my ($ctr) = grep { ($_->{name} // '') eq 'controller' }
                    @{ $h->{spec}{template}{spec}{containers} // [] };
                my $revision = ($h->{metadata}{annotations} // {})
                    ->{'deployment.kubernetes.io/revision'};
                my $updated  = $h->{status}{updatedReplicas} // 0;
                print '[ok] robocop is Ready on ' . ($ctr->{image} // '?')
                    . (defined $revision ? ' (revision ' . $revision . ')' : '')
                    . ', ' . $updated . '/' . ($h->{spec}{replicas} // 1)
                    . " replica(s) rolled out\n";
                return 1;
            }
        }
        else {
            my $err = $@ || "no answer\n";
            chomp $err;
            $pending = 'the Deployment could not be read: ' . $err;
        }

        last if time >= $deadline;
        sleep $interval if $interval > 0;
    }

    print STDERR "Timed out after ${timeout}s waiting for robocop to roll out: $pending\n";
    return 0;
}

# What the rollout of $h still waits for, as a phrase for the timeout message;
# undef once it is through. The checks and their order are kubectl rollout
# status's: the new spec observed, every replica on the new pod template, no
# old pod left, every new one available. Recreate (robocop's strategy) shows
# the old pod as `replicas 1, updatedReplicas 0` until it is gone -- exactly
# the status that read as Ready before.
sub _rollout_pending {
    my ($self, $h, $generation) = @_;

    my $status = $h->{status} // {};
    my $want   = $h->{metadata}{generation} // 0;
    $want = $generation if defined $generation && $generation > $want;
    my $observed = $status->{observedGeneration} // 0;
    return 'the new spec is not observed yet (generation ' . $want
         . ', observed ' . $observed . ')'
        if $observed < $want;

    my $replicas  = $h->{spec}{replicas}         // 1;
    my $updated   = $status->{updatedReplicas}   // 0;
    my $current   = $status->{replicas}          // 0;
    my $available = $status->{availableReplicas} // 0;
    my $old       = $current - $updated;

    return $updated . ' of ' . $replicas . ' replica(s) updated'
         . ($old > 0 ? ', ' . $old . ' old replica(s) still running' : '')
        if $updated < $replicas;
    return $old . ' old replica(s) still running' if $old > 0;
    return $available . ' of ' . $updated . ' updated replica(s) available'
        if $available < $updated;
    return;
}

1;

__END__

=synopsis

    ocp deploy-image --tag v1.2.3
    ocp deploy-image --tag latest --wait
    ocp deploy-image --tag v1.2.3 --no-restart
    ocp deploy-image --tag v1.2.3 --wait --timeout 60
    ocp deploy-image --tag v1.2.3 --repo my-registry.example/ocp
    ocp deploy-image --image ghcr.io/foo/bar:v1.2.3
    ocp deploy-image --image ghcr.io/foo/bar@sha256:<64hex>

=description

Updates the running robocop Deployment to a new image without touching
C<kubectl> (ADR 0007: no kubectl in code paths).

The default target is the C<robocop> Deployment in the C<ocp-system>
namespace on the cluster named in the project's C<ocp.yaml>. Two patches
are issued against the live Deployment:

This is an override, not a setting: C<ocp apply> and C<ocp deploy-robocop>
write the Deployment from C<ocp.yaml> (C<robocop.image>, else the CLI's own
version) and set the image back. When the image differs from that one, the
command says so with a C<[WARN]> on STDERR; to keep an image, set C<robocop.image>.

=over 4

=item 1.

A strategic-merge patch that addresses the C<controller> container by name
and updates its C<image> field together with the C<OCP_DISTRIBUTION> and
C<OCP_POD_CIDR> env entries from C<ocp.yaml> (see
L<OCP::Robocop::Manifest/cluster_env>). A robocop that needs them and a
Deployment written before it did would otherwise meet in a crash loop; in
one patch they roll out together. Other env entries, sibling containers and
the rest of the pod template are left untouched.

=item 2.

When C<--restart> is in effect (the default), a second strategic-merge patch
writes C<spec.template.metadata.annotations["kubectl.kubernetes.io/restartedAt"]>
to the current UTC timestamp -- exactly what C<kubectl rollout restart
deployment/robocop> does on the wire. Pass C<--no-restart> to update the
image without rolling the pods.

=back

If C<--wait> is set the command polls the Deployment until the rollout is
through, by the checks C<kubectl rollout status> makes: C<status.observedGeneration>
has caught up with the generation the patches produced, C<status.updatedReplicas>
reaches C<spec.replicas>, no replica of the old pod template is left
(C<status.replicas> no more than C<updatedReplicas>), and every updated replica
is available.  Ready replicas alone are not enough: right after the patch the
status can still count the old pod as the available one.  The wait is capped by
C<--timeout> seconds (default C<300>).  On success it prints the image and the
Deployment revision now running, exit status C<0>; on timeout it says on STDERR
what the rollout was still waiting for (e.g. C<0 of 1 replica(s) updated, 1 old
replica(s) still running>), exit status C<1>.

The image is specified either as the full reference via C<--image REF>
(tag form C<REPO:TAG> or digest form C<REPO@sha256:<64hex>>) or as the
two-flag pair C<--repo REPO --tag TAG>. Reach for C<--image> when you have
the reference at hand; reach for C<--repo>/C<--tag> when only one half
changes (e.g. promoting the same tag across registries without rewriting
the tag value). C<--image> is mutually exclusive with both C<--repo> and
C<--tag> -- a digest or tag cannot be combined with the pre-split flags.

The image repository defaults to C<raudssus/ocp> when neither C<--image>
nor C<--repo> is given; override via the environment with C<OCP_IMAGE_REPO>.
A digest form pins the rollout to a content-addressable identifier
(C<repo@sha256:<64hex>>); a tag form is mutable. Both produce a normal
strategic-merge patch on the C<image> field.

B<Pre-requisites:> the cluster must already be able to pull from the
target repository (imagePullSecret, public registry, etc.) -- this command
does not configure credentials.

=method execute

See L</execute> in the inline =method block above.

=seealso

L<OCP::Cmd::DeployRobocop>, L<OCP::K8s>, L<Kubernetes::REST>, L<OCP::Config>

=cut
