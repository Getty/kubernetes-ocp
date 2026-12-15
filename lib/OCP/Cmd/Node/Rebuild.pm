package OCP::Cmd::Node::Rebuild;
# ABSTRACT: Build an OCPNode again: back to Pending, then built the way node add builds it

use Moo;
use MooX::Cmd;
use MooX::Options;
use OCP::Choices;
use OCP::Cmd::Apply::CR ();
use OCP::ClusterObject ();
use OCP::Config;
use OCP::ErrorLine ();
use OCP::Node;
use OCP::Provider;
use OCP::Secrets;

with 'OCP::Role::Cmd';
# It writes the OCPNode, may delete a server and builds the node (k486).
with 'OCP::Role::Cmd::ClusterLock';
# A Hetzner server that still stands is deleted after a yes only.
with 'OCP::Role::Cmd::Confirm';
# The join token, when this command builds the node itself.
with 'OCP::Role::Cmd::JoinToken';

option name => (
    is     => 'rw',
    format => 's',
    doc    => 'Node name (may also be given as the first argument)',
);

option yes => (
    is  => 'ro',
    doc => 'Delete a Hetzner server that still stands without asking',
);

# Who builds the node and the wait for Ready, node add's own. After the
# options: the role requires name.
with 'OCP::Role::Cmd::DriveNode';

# What it reads of ocp.yaml, as node add without --gpu: the first control
# plane (its name, which is refused here, its address, the cluster key) and
# what a join hands the install (kubernetes, network.pod_cidr). Whether
# robocop builds the node the cluster says only later, so all is declared.
sub spec_paths {
    my ($self) = @_;
    return (
        $self->first_control_plane_spec_paths,
        'kubernetes', 'network', 'network.pod_cidr',
    );
}

has k8s => (is => 'rw');

sub _k8s {
    my $self = shift;
    return $self->k8s if $self->k8s;

    my $file = $self->ocp->config;
    die "Config file '$file' not found. Run 'ocp init' first.\n" unless -f $file;

    # The key, kubeconfig.yaml, the client and one GET /version: an API that
    # does not answer is said there, in one line (k389, k399).
    return $self->k8s($self->cluster_api);
}

sub _config {
    my ($self) = @_;
    return OCP::Config->new(file => $self->ocp->config);
}

# The cluster object the release is read from; the override point for tests.
sub _cluster_object {
    my ($self, $api) = @_;
    return OCP::ClusterObject->new(api => $api);
}

sub execute {
    my ($self, $args, $chain) = @_;

    $self->name($self->name // ($self->positional_args($args))[0]);
    my $name = $self->name;
    die "Usage: ocp node rebuild NAME [--yes]\n" unless defined $name && length $name;

    my $api = $self->_k8s;
    my $ns  = 'ocp-system';
    my $cr  = $self->_read_ocpnode($api, $ns);

    # Refusals that only read, before the lock: an observational OCPNode, a
    # phase someone is working in (OCP::Node's rule, asked again under the
    # node lease), and a control plane no node could join after.
    if (defined(my $why = OCP::Node->rebuild_refusal($cr))) { die $why }
    $self->_refuse_control_plane($api, $cr)
        if ($cr->{spec}{role} // '') eq 'control-plane';

    # The cluster lock (k481, k494) to the end of the command, before the
    # provider is built, a server deleted or a PIN asked for.
    $self->_take_cluster_lock($api, 'node rebuild');

    # A cluster of another OCP release, older or newer, is refused as node
    # add refuses it (k487): the build is node add's.
    OCP::Cmd::Apply::CR::refuse_other_release($self->_cluster_object($api));

    my ($provider, $server) = $self->_standing_server($api, $ns, $cr);
    if ($server) {
        my $id   = $server->id;
        my $ip   = ($cr->{status} // {})->{publicIP};
        unless ($self->yes || $self->confirmed(
            question => "Node '$name' still has its Hetzner server $id"
                      . (defined $ip && length $ip ? " ($ip)" : '') . ".\n"
                      . 'Delete it, with everything on it, and create a new one?',
            action   => "deleting the Hetzner server of node '$name'",
            switch   => '--yes',
        )) {
            print STDERR "Aborted; node '$name' and its server stay as they are.\n";
            return 1;
        }
    }

    my $node = OCP::Node->from_cr($cr, k8s => $api,
        ($provider ? (provider => $provider) : ()));
    $node->rebuild($server ? (delete_server => $server->id) : ());
    print "Node '$name' is Pending again"
        . ($server ? '; its server ' . $server->id . ' was deleted' : '') . ".\n";

    # Who builds it, as for node add (k482): a robocop that runs, else this
    # command.
    my ($ok, $config);
    if ($self->_robocop_ready($api)) {
        print "  [..] robocop builds it\n";
        $ok = $self->_poll_until_ready($api);
    }
    else {
        $config = $self->_config;
        my $secrets = OCP::Secrets->new(project_dir => $config->project_dir);
        $ok = $self->_cli_build($node->cr, $api, $config, $secrets,
            reason => 'ocp node rebuild');
    }

    unless ($ok) {
        print STDERR "Node '$name' did not reach Ready state.\n";
        return 1;
    }

    print "Node '$name' is Ready.\n";
    $self->_record_control_plane($api, $config // $self->_config)
        if ($cr->{spec}{role} // '') eq 'control-plane';
    return 0;
}

# The OCPNode as a plain hash. Only a 404 makes the name unknown, said with
# the names there are (k470); any other failed read is said as that.
sub _read_ocpnode {
    my ($self, $api, $ns) = @_;
    my $name = $self->name;

    my $obj = eval { $api->get('OCPNode', name => $name, namespace => $ns) };
    if (my $err = $@) {
        die "Could not read OCPNode '$name' from the cluster API: "
          . OCP::ErrorLine::cause_line($err, empty => 'no answer') . "\n"
          . "Nothing was changed.\n"
            unless OCP::ErrorLine::api_status_is($err, 404);
    }
    return $api->k8s->object_to_struct($obj) if $obj;

    my $list = eval { $api->list('OCPNode', namespace => $ns) };
    die OCP::Choices::unknown('node', $name,
        $list
            ? [ sort map { $api->k8s->object_to_struct($_)->{metadata}{name} } @{ $list->items // [] } ]
            : 'Could not read the OCPNodes from the cluster API: '
              . OCP::ErrorLine::cause_line($@, empty => 'no answer') . "\n",
        empty => "No OCPNode exists in this cluster; 'ocp node add' creates one.\n");
}

# A control plane is rebuilt as a rejoin (k486): never the first one, the
# one every node joins through (police1, OCP::Config control_plane_node_name),
# and only while the cluster has another control plane that is Ready -- a
# Kubernetes Node with the control-plane label and condition Ready=True.
sub _refuse_control_plane {
    my ($self, $api, $cr) = @_;
    my $name = $cr->{metadata}{name};

    die "Node $name is the first control plane: every node joins the cluster through "
      . "it, so it cannot join again through itself. Nothing was changed.\n"
        if $name eq $self->_config->control_plane_node_name(0);

    my $list = eval {
        $api->list('Node', labelSelector => 'node-role.kubernetes.io/control-plane')
    };
    die "Could not read the cluster's control-plane Nodes: "
      . OCP::ErrorLine::cause_line($@, empty => 'no answer') . "\n"
      . "Nothing was changed.\n"
        unless $list;

    my %self_name = map { $_ => 1 } grep { defined }
        $name, ($cr->{status} // {})->{kubernetesNodeName};
    my @ready = grep {
        my $n = $_;
        !$self_name{ $n->{metadata}{name} // '' }
          && grep { ($_->{type} // '') eq 'Ready' && ($_->{status} // '') eq 'True' }
                  @{ ($n->{status} // {})->{conditions} // [] };
    } map { $api->k8s->object_to_struct($_) } @{ $list->items // [] };
    return 1 if @ready;

    die "Node $name is a control plane, and the cluster has no other control plane "
      . "that is Ready: rebuilt, it would have none to join. Nothing was changed.\n";
}

# The node's provider, and its Hetzner server when one still stands (found by
# its labels, as create_server finds it). Built for a hetzner node only: an
# ssh or local node is rebuilt on its host as it is, and its provider is built
# by whoever builds it. A provider that cannot be read leaves nothing to build
# the node through, robocop or this command, so it stops here.
sub _standing_server {
    my ($self, $api, $ns, $cr) = @_;
    my $name = $cr->{metadata}{name};
    my $ref  = $cr->{spec}{providerRef};
    return () unless defined $ref && length $ref;

    my $obj = eval { $api->get('OCPNodeProvider', name => $ref, namespace => $ns) };
    die "Cannot load OCPNodeProvider/$ref, which node $name is built through: "
      . OCP::ErrorLine::cause_line($@, empty => 'not found') . "\n"
      . "Nothing was changed. Restore the provider ('ocp apply' or 'ocp provider add') "
      . "and run this again.\n"
        unless $obj;

    my $prov_cr = $api->k8s->object_to_struct($obj);
    return () unless ($prov_cr->{spec}{type} // '') eq 'hetzner';

    # The hetzner-default token from the local secrets.yaml when the cluster
    # holds none (k482); never for a CR from `ocp provider add` (k181).
    my $provider = eval {
        OCP::Provider->from_cr($prov_cr, k8s => $api,
            OCP::Provider->local_token($prov_cr,
                sub { OCP::Secrets->new(project_dir => $self->_config->project_dir) }));
    };
    die "Cannot build provider '$ref': " . OCP::ErrorLine::cause_line($@) . "\n"
      . "Nothing was changed.\n"
        unless $provider;

    my $server = eval { $provider->server_exists($name) };
    if (my $err = $@) {
        die "Could not ask Hetzner whether node $name still has a server: "
          . OCP::ErrorLine::cause_line($err) . "\n"
          . "Nothing was changed.\n";
    }
    return ($provider, $server);
}

1;

__END__

=head1 SYNOPSIS

    ocp node rebuild worker-1
    ocp node rebuild worker-1 --yes   # delete a Hetzner server that still stands

=head1 DESCRIPTION

Builds a node again, for a node whose machine is gone or broken: nobody
watches for that, the user says so.  The node's C<OCPNode> goes back to
C<Pending> (L<OCP::Node/rebuild>), and it is built through the normal path,
as C<ocp node add> builds a node: by robocop when one runs (in the cluster,
or C<robocop.run: external> with its liveness Lease fresh), else by this
command.  It waits for C<Ready> either way and exits 0 once the node is,
1 when it is not.

Only a C<Ready> or a C<Failed> node is rebuilt; every other phase is a build
or a teardown under way.  An observational C<OCPNode> -- one C<ocp apply>
records for a node that joined outside OCP -- is refused: OCP has no machine
to build it on.

Back to C<Pending> means, under the node's reconciler lease: the Kubernetes
Node object is deleted (RKE2/K3s drop its node password, and a control
plane's etcd member, with it) and the status fields of the old machine are
cleared, its pinned host keys among them -- the new machine is trusted on
first use.  The node is not drained.

=over 4

=item C<hetzner>

A server of the node that still stands (found by its C<ocp-cluster> and
C<ocp-node> labels) is deleted first and a new one is created.  That is
asked on a terminal; C<--yes> answers it from a script.  Without a terminal
and without C<--yes> the command says so on STDERR, deletes nothing, changes
nothing and exits 1.  A server that is gone is simply created again.

=item C<ssh>, C<local>

The node is installed again on the same host.

=back

A control plane is rebuilt as a rejoin, and refused, with nothing changed,
when it is the first control plane (the one every node joins through) or when
the cluster has no other control plane Node that is C<Ready>.  Once a rebuilt
control plane is C<Ready> it goes into the cluster object's record, as with
C<ocp node add>.

It takes the cluster lock (L<OCP::ClusterLock>, via
L<OCP::Role::Cmd::ClusterLock>) once the C<OCPNode> is found and passes these
checks, and holds it to the end.  Under it, a cluster of another OCP release,
older or newer, is refused as C<ocp node add> refuses it
(L<OCP::Cmd::Apply::CR/refuse_other_release>).

=head1 OPTIONS

=head2 --yes

Delete a Hetzner server that still stands without asking; the only way to
have it deleted without a terminal.

=cut
