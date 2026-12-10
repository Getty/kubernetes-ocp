package OCP::Kubernetes;
# ABSTRACT: Shared typed Kubernetes helpers for OCP

use Moo;
use Carp qw(croak);
use File::Temp ();
use Kubernetes::REST::Kubeconfig;
use OCP::K8s;
use OCP::Kubeconfig ();

has kubeconfig => (
    is => 'ro',
);

has kubeconfig_path => (
    is => 'ro',
);

# Run off the pod's service account instead of a kubeconfig. Opt-in rather
# than "no kubeconfig means in-cluster": a caller that lost its kubeconfig by
# accident must keep failing with the message that says so, instead of quietly
# authenticating as something else.
has in_cluster => (
    is      => 'ro',
    default => 0,
);

has api => (
    is      => 'lazy',
    builder => '_build_api',
);

# Kubernetes::REST::Kubeconfig->api falls back to the pod's service account
# (its _in_cluster_api) in exactly one case: when its kubeconfig_path does not
# name a readable file. Asking for that fallback therefore means handing it a
# path that cannot exist -- not leaving kubeconfig_path unset, because the
# attribute's own default is $ENV{KUBECONFIG} // ~/.kube/config, and a stray
# kubeconfig anywhere in the image would then silently outrank the service
# account the controller is supposed to run as. /dev/null is not a directory,
# so nothing can ever appear underneath it.
my $IN_CLUSTER_ONLY = '/dev/null/ocp-in-cluster';

# A kubeconfig document made of the pod's service account (k205): server from
# KUBERNETES_SERVICE_HOST/PORT, the CA and the token by path -- tokenFile, so a
# rotated token is picked up. For the one consumer that needs a kubeconfig FILE
# in a pod: a worker join, whose Rex::Rancher agent install reads the control
# plane's version through it (robocop has no admin kubeconfig). Undef outside a
# pod, or when the account's files are not there. $dir is a test seam.
sub in_cluster_kubeconfig {
    my ($class, %opt) = @_;

    my $dir  = $opt{dir}  // '/var/run/secrets/kubernetes.io/serviceaccount';
    my $host = $opt{host} // $ENV{KUBERNETES_SERVICE_HOST};
    my $port = $opt{port} // $ENV{KUBERNETES_SERVICE_PORT} // 443;
    return undef unless defined $host && length $host;
    return undef unless -r "$dir/token" && -r "$dir/ca.crt";

    $host = "[$host]" if $host =~ /:/ && $host !~ /^\[/;

    return join "\n",
        'apiVersion: v1',
        'kind: Config',
        'clusters:',
        '- name: in-cluster',
        '  cluster:',
        "    server: https://$host:$port",
        "    certificate-authority: $dir/ca.crt",
        'users:',
        '- name: robocop',
        '  user:',
        "    tokenFile: $dir/token",
        'contexts:',
        '- name: in-cluster',
        '  context:',
        '    cluster: in-cluster',
        '    user: robocop',
        'current-context: in-cluster',
        '';
}

sub _build_api {
    my ($self) = @_;

    my %args;
    if ($self->kubeconfig_path) {
        $args{kubeconfig_path} = $self->kubeconfig_path;
    } elsif (defined $self->kubeconfig) {
        # The control plane's own server, where kubeconfig.yaml names the
        # api_endpoint (k137): OCP talks to an address it knows, so an apply
        # works before the name resolves. The temp file a library reads
        # (temp_kubeconfig) names it too.
        my $fh = File::Temp->new(SUFFIX => '.yaml', UNLINK => 1);
        print {$fh} OCP::Kubeconfig->for_ocp($self->kubeconfig);
        close $fh;
        $self->{_temp_kubeconfig} = $fh;
        $args{kubeconfig_path} = $fh->filename;
    } elsif ($self->in_cluster) {
        $args{kubeconfig_path} = $IN_CLUSTER_ONLY;
    } else {
        croak "kubeconfig, kubeconfig_path or in_cluster required";
    }

    my $api = Kubernetes::REST::Kubeconfig->new(%args)->api;
    $self->register_resource_providers($api);

    # OCP's own CRD classes, as on the apply api. Without them list('OCPNode')
    # on a cluster that does not serve the CRD died "unknown resource" before
    # any request, and OCP::Drift read that as drift unknown instead of the
    # 404 that says no OCPNode is recorded (k275). register puts them on the
    # `with` list and asks the cluster nothing (k283): against an API that
    # does not answer, `ocp status` says so once, from list_nodes.
    OCP::K8s->register($api);

    return $api;
}

# The file _build_api wrote the kubeconfig text to. A library that takes a
# kubeconfig file (the AMD GPU stack's) reads it, and it is gone when this
# object is (k399).
sub temp_kubeconfig {
    my ($self) = @_;
    return $self->{_temp_kubeconfig};
}

# The resource-map providers for the Kinds OCP addresses by name. All three
# ship inside IO::K8s itself (cpanfile pins IO::K8s 1.112).
#
# Registered with add_provider, which puts them on the client's `with` list,
# NOT with a one-shot $api->k8s->add(). The inner IO::K8s is a rebuildable
# cache: invalidate_discovery (ensure_crd ends with it) drops it, and the next
# access builds it again from `with`. An add() on the inner instance is lost
# there, after which CiliumNetworkPolicy and friends fall back to fabricated
# IO::K8s::<Kind> names that die at load time (design D12; k131/k132).
my @RESOURCE_PROVIDERS = qw(
    IO::K8s::Cilium
    IO::K8s::CertManager
    IO::K8s::GatewayAPI
);

sub register_resource_providers {
    my ($self, $api) = @_;

    # add_provider (Kubernetes::REST 1.113, the pinned version) appends to
    # `with` and merges into an inner IO::K8s that is already built, so an $api
    # already in use gets the providers too; one not built yet stays unbuilt.
    # A provider already on `with` is skipped, so a second call adds nothing.
    my %present = map { $_ => 1 } @{ $api->with };
    $api->add_provider(grep { !$present{$_} } @RESOURCE_PROVIDERS);

    return $api;
}

# Kubernetes::REST 1.107 answers list() with an IO::K8s::List whose items is a
# required arrayref, and croaks on the way there for anything the API server
# did not answer 2xx to. So there is one shape, and exactly one meaning for an
# empty arrayref: the cluster has no nodes.
#
# This used to guess -- undef, an object with items, a plain arrayref, else []
# -- and the else was the whole problem. An api that is not a Kubernetes::REST,
# or one too old to inflate a list, came back as "no nodes", which OCP::Cmd::Status
# prints as a successful reading of an empty cluster. Now an unreachable
# cluster or an unexpected client dies where it happened, and the callers that
# want to survive that (Status) already wrap it in an eval.
sub list_nodes {
    my ($self) = @_;
    return $self->api->list('Node')->items;
}

sub node_name {
    my ($self, $node) = @_;
    return $self->_dig($node, qw(metadata name)) // '';
}

sub node_ready {
    my ($self, $node) = @_;
    for my $cond (@{ $self->_array($self->_dig($node, qw(status conditions))) }) {
        next unless ($self->_dig($cond, 'type') // '') eq 'Ready';
        return ($self->_dig($cond, 'status') // '') eq 'True' ? 1 : 0;
    }
    return 0;
}

sub node_roles {
    my ($self, $node) = @_;
    my $labels = $self->_dig($node, qw(metadata labels)) || {};
    my @roles;

    push @roles, 'control-plane' if exists $labels->{'node-role.kubernetes.io/control-plane'};
    push @roles, 'master' if exists $labels->{'node-role.kubernetes.io/master'};

    return @roles ? join(',', @roles) : '<none>';
}

sub node_version {
    my ($self, $node) = @_;
    return $self->_dig($node, qw(status nodeInfo kubeletVersion)) // '';
}

sub node_internal_ip {
    my ($self, $node) = @_;
    for my $addr (@{ $self->_array($self->_dig($node, qw(status addresses))) }) {
        next unless ($self->_dig($addr, 'type') // '') eq 'InternalIP';
        return $self->_dig($addr, 'address') // '';
    }
    return '';
}

sub node_external_ip {
    my ($self, $node) = @_;
    for my $addr (@{ $self->_array($self->_dig($node, qw(status addresses))) }) {
        next unless ($self->_dig($addr, 'type') // '') eq 'ExternalIP';
        return $self->_dig($addr, 'address') // '';
    }
    return '';
}

# Allocatable is the count: it is what the scheduler hands out. The kubelet
# keeps capacity standing after a device plugin unregisters, so capacity never
# says the GPU can be used (k270; the AMD side has read allocatable since
# k251/k252).
sub node_gpu_count {
    my ($self, $node) = @_;
    return $self->_nvidia_gpu_quantity($node, 'allocatable') // 0;
}

sub node_gpu_capacity {
    my ($self, $node) = @_;
    return $self->_nvidia_gpu_quantity($node, 'capacity');
}

# A node whose device plugin is gone (capacity 1, allocatable 0) is still a
# GPU node: it stays in the list with nothing to hand out instead of dropping
# out of sight, which is the one case the count has to show.
sub gpu_nodes {
    my ($self) = @_;
    my $nodes = $self->list_nodes;
    return [ grep {
        $self->node_gpu_count($_) > 0 || ($self->node_gpu_capacity($_) // 0) > 0
    } @$nodes ];
}

sub _nvidia_gpu_quantity {
    my ($self, $node, $field) = @_;
    my $resources = $self->_dig($node, 'status', $field);
    return ref $resources eq 'HASH' ? $resources->{'nvidia.com/gpu'} : undef;
}

sub _array {
    my ($self, $value) = @_;
    return [] unless $value;
    return $value if ref $value eq 'ARRAY';
    return [];
}

sub _dig {
    my ($self, $value, @path) = @_;

    for my $part (@path) {
        return undef unless defined $value;
        if (ref($value) eq 'HASH') {
            $value = $value->{$part};
        } elsif (ref($value) && eval { $value->can($part) }) {
            $value = $value->$part();
        } else {
            return undef;
        }
    }

    return $value;
}

1;

__END__

=synopsis

    use OCP::Kubernetes;

    # From a decrypted kubeconfig string (the common path for ocp status)
    my $k8s = OCP::Kubernetes->new(kubeconfig => $kc_yaml);
    my $nodes = $k8s->list_nodes;
    for my $node (@$nodes) {
        printf "%-20s %s\n", $k8s->node_name($node), $k8s->node_internal_ip($node);
    }

    # From robocop, running in-cluster as the pod's service account
    my $k8s = OCP::Kubernetes->new(in_cluster => 1);

=description

C<OCP::Kubernetes> wraps L<Kubernetes::REST::Kubeconfig> with two helpers
the CLI and the controller both need: a typed-resource bootstrap
(C<register_resource_providers>) and the node-extraction methods that
L<OCP::Cmd::Status>, L<OCP::Drift> and L<OCP::Cmd::Node::Ls> all reach
for.

Three ways to authenticate, picked by which attribute is set:

=over 4

=item C<kubeconfig>

A kubeconfig document as a string.  Written to a C<File::Temp> so
L<Kubernetes::REST::Kubeconfig> can take a path; the temp file is
auto-unlinked.

=item C<kubeconfig_path>

A path to a kubeconfig file.  Useful in tests and on the host where
the decrypted file already lives on disk.

=item C<in_cluster>

Boolean.  Off by default — a caller that lost its kubeconfig by accident
must keep failing with the message that says so, instead of quietly
authenticating as the pod's service account.  When on, the path
C</dev/null/ocp-in-cluster> is handed to L<Kubernetes::REST::Kubeconfig>;
that path cannot exist, so its in-cluster fallback is the only way the
resulting API can authenticate.

=back

Without any of the three, the constructor croaks.

=attr kubeconfig

Kubeconfig document as a string.  Mutually exclusive with
C<kubeconfig_path> and C<in_cluster>.  A cluster entry that keeps a
control-plane server in OCP's C<ocp.internal/control-plane> extension (a
F<kubeconfig.yaml> naming C<api_endpoint>, k137) is reached at that server,
not at the endpoint (L<OCP::Kubeconfig/for_ocp>).

=attr kubeconfig_path

Path to a kubeconfig file on disk.

=attr in_cluster

Boolean.  When true, the API authenticates via the pod's service account.
Defaults to false.

=attr api

Lazy-built L<Kubernetes::REST> client.  Built once on first access; do
not construct it directly — it relies on C<register_resource_providers>
being run.  It also knows OCP's own Kinds, C<OCPNode> and C<OCPNodeProvider>
(L<OCP::K8s::OCPNode>, L<OCP::K8s::OCPNodeProvider>), on the same C<with>
list: on a cluster that does not serve their CRD a C<list> or C<get> is
answered with a 404, not refused as an unknown resource.

=method temp_kubeconfig

    my $file = $kubernetes->temp_kubeconfig;   # a File::Temp
    say $file->filename;

The temporary file C<api> wrote C<kubeconfig> to and built the client from,
for a library that reads a kubeconfig file (L<OCP::Cmd::Apply::K8s/kubeconfig_path>).
It lives as long as this object.  Undef until C<api> is built, and when it was
built from C<kubeconfig_path> or C<in_cluster>.

=method register_resource_providers

    OCP::Kubernetes->register_resource_providers($api);

Registers the typed IO::K8s classes OCP relies on (C<IO::K8s::Cilium>,
C<IO::K8s::CertManager>, C<IO::K8s::GatewayAPI>) on C<$api>'s C<with> list, so
they survive a rebuild of the inner L<IO::K8s> cache.  Called automatically from
the C<api> builder; also usable as a class method by callers that already hold a
L<Kubernetes::REST> — L<OCP::Cmd::Apply::K8s> registers the same providers this
way.

Since L<Kubernetes::REST> 1.108 the C<resource_map>/C<with> configuration lives
on the L<Kubernetes::REST> instance and its C<k8s> attribute is a lazy,
rebuildable L<IO::K8s>.  A one-shot C<< $api->k8s->add(...) >> is discarded the
first time the discovery or OpenAPI cache is invalidated (C<ensure_crd> does
this), after which the provider Kinds fall back to fabricated
C<< IO::K8s::<Kind> >> names.  Registering on C<with> is durable: the C<k8s>
builder re-applies it on every rebuild (design D12).  It registers through
L<Kubernetes::REST/add_provider>, so an C<$api> whose inner instance is already
built gets the providers merged into it at once.  A provider already on C<with>
is not added again.

=method list_nodes

    my $nodes = $k8s->list_nodes;

Returns the arrayref of C<Node> resources from C<< $api->list('Node') >>.

Empty means empty: the cluster has no nodes.  A cluster that could not be
reached, or an API object that is not a L<Kubernetes::REST>, dies instead
of reporting nothing — the two are not the same answer.  Callers that must
survive an unreachable cluster (L<OCP::Cmd::Status>) wrap the call.

=method node_name

    my $name = $k8s->node_name($node);

Extracts C<metadata.name>.  Empty string when absent.

=method node_ready

    my $bool = $k8s->node_name($node);

Walks C<status.conditions> and returns 1 when a C<Ready=True> condition
is present, 0 otherwise.

=method node_roles

    my $csv = $k8s->node_roles($node);

Returns a comma-joined list of C<control-plane>/C<master> for the
C<node-role.kubernetes.io/> labels that are present, or C<< <none> >>.

=method node_version

    my $v = $k8s->node_version($node);

Returns C<status.nodeInfo.kubeletVersion>.

=method node_internal_ip

    my $ip = $k8s->node_internal_ip($node);

First C<InternalIP> entry from C<status.addresses>, or the empty string.

=method node_external_ip

    my $ip = $k8s->node_external_ip($node);

First C<ExternalIP> entry from C<status.addresses>, or the empty string.

=method node_gpu_count

    my $n = $k8s->node_gpu_count($node);

Reads C<status.allocatable.nvidia.com/gpu>; 0 when absent.  Allocatable,
not capacity: the kubelet keeps capacity after a device plugin unregisters,
so only allocatable says how many GPUs the scheduler can hand out.

=method node_gpu_capacity

    my $n = $k8s->node_gpu_capacity($node);

Reads C<status.capacity.nvidia.com/gpu>; undef when absent.  For showing
beside L</node_gpu_count> only -- it never says the GPU is usable.

=method gpu_nodes

    my $gpu_nodes = $k8s->gpu_nodes;

Returns the subset of C<list_nodes> with an C<nvidia.com/gpu> allocatable or
capacity greater than zero, so a node whose device plugin is gone (capacity
standing, allocatable 0) is still listed.

=seealso

L<Kubernetes::REST>, L<OCP::Drift>, L<OCP::Cmd::Status>,
L<OCP::Cmd::Node::Ls>

=cut
