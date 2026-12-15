package OCP::Role::Cmd::DriveNode;
# ABSTRACT: Drive one OCPNode to Ready from a command: robocop's way or the CLI's own

use OCP::Cmd::Apply::Bootstrap ();
use OCP::Cmd::Apply::CR ();
use OCP::ClusterObject ();
use OCP::ErrorLine ();
use OCP::Kubeconfig ();
use OCP::Node;
use OCP::Provider;

use Moo::Role;

# The two commands that bring one node up, `ocp node add` and `ocp node
# rebuild` (k486): who builds it -- a robocop that runs, or the command itself
# through OCP::Node -- the wait for Ready and the control-plane record after
# it. One copy, so a node rebuilt joins the way a node added does.
requires qw( name _config cluster_ssh_key stored_join_token read_cp_join_token keep_join_token );

# Whether a robocop is there to drive the node (k482), by where ocp.yaml says
# it runs:
#   cluster   its Deployment ocp-system/robocop has a Ready replica
#   external  its liveness Lease ocp-system/robocop-external is fresh
#   off       robocop: false or enabled: false -- this command drives the node
#   no block  the Deployment, as for cluster: a cluster an older OCP turned
#             robocop on for still runs it (ocp apply says so, CR::robocop_mode);
#             none there, and this command drives the node
# Anything not read is "not ready": the CLI drives the node, and OCP::Node's
# lease keeps it from racing a robocop that does run.
sub _robocop_ready {
    my ($self, $api) = @_;
    my $config = $self->_config;

    return $self->_external_robocop_fresh($api) if $config->robocop_external;
    return 0 unless $config->robocop_in_cluster || !exists $config->spec->{robocop};

    my $deploy = eval {
        $api->get('Deployment', name => 'robocop', namespace => 'ocp-system')
    };
    return 0 unless $deploy;

    my $h = $api->k8s->object_to_struct($deploy);
    return ($h->{status}{readyReplicas} // 0) >= 1;
}

# The liveness Lease an external robocop renews (OCP::Node's names for it),
# read as OCP::Node reads it for the lease takeover (liveness_lease_fresh,
# k502). Absent, unreadable or without those fields is not fresh.
sub _external_robocop_fresh {
    my ($self, $api) = @_;
    my $lease = eval {
        $api->get('Lease', name => $OCP::Node::EXTERNAL_LIVENESS_LEASE,
            namespace => $OCP::Node::EXTERNAL_LIVENESS_NAMESPACE)
    } or return 0;
    return OCP::Node->liveness_lease_fresh($api->k8s->object_to_struct($lease)->{spec}) ? 1 : 0;
}

# Robocop is doing the work; this only watches the CR it writes.
#
# Same budget as the CLI path below, from the same place: the machine takes as
# long as it takes, and who drives it changes nothing about that -- if anything
# this side is slower, since every phase has to wait for robocop's next tick.
sub _poll_until_ready {
    my ($self, $api, %opt) = @_;

    my $timeout  = $opt{timeout}  // $OCP::Node::READY_TIMEOUT;
    my $interval = $opt{interval} // 5;
    my $deadline = time + $timeout;
    my $reported = '';

    while (time < $deadline) {
        my $cr = eval {
            $api->get('OCPNode', name => $self->name, namespace => 'ocp-system')
        };
        if ($cr) {
            my $h     = $api->k8s->object_to_struct($cr);
            my $phase = $h->{status}{phase} // 'Pending';
            $reported = $self->_report_phase($reported, $phase,
                $h->{status}{message});
            return 1 if $phase eq 'Ready';
            return 0 if $phase eq 'Failed';
        }
        sleep $interval;
    }
    return 0;
}

# Say what is being waited for, once per phase.
#
# Both wait paths can sit here for a quarter of an hour (OCP::Node's
# READY_TIMEOUT, and the sum it is made of), and both used to do it in complete
# silence: the operator saw the command hang and, if the budget ran out, a bare
# "did not reach Ready state" with nothing to say how far it got. Returns the
# phase now reported, so the caller can pass it back in on the next tick.
#
# Failed is not progress: its message is the reason the node did not come up,
# often with the fix, so it goes to STDERR in the [!!] style (k204). It is the
# only place that reason is said -- execute's "did not reach Ready state" only
# names the node.
sub _report_phase {
    my ($self, $reported, $phase, $message) = @_;

    return $reported if $phase eq $reported;

    my $line = "$phase"
        . (defined $message && length $message ? ": $message" : '');
    $line .= "\n" unless $line =~ /\n\z/;

    if ($phase eq 'Failed') { print STDERR "  [!!] $line" }
    else                    { print "  [..] $line" }

    return $phase;
}

# The command builds the node itself, through OCP::Node, as robocop would:
# the provider off its OCPNodeProvider, the join token and the cluster key,
# the control plane's address, everything ocp.yaml hands an install. %opt:
#   reason                what asks for the cluster key (its PIN prompt)
#   clean_cilium_residue  OCP::Node's switch (k406)
# In list context (, , ): the OCP::Node that ran, and whether
# it was seen short of Ready -- node add tells its node-ip warning by them.
sub _cli_build {
    my ($self, $cr, $api, $config, $secrets, %opt) = @_;

    my $provider_cr = eval {
        $api->get('OCPNodeProvider',
            name      => $cr->{spec}{providerRef},
            namespace => 'ocp-system',
        )
    };
    my $provider_h = $provider_cr
        ? $api->k8s->object_to_struct($provider_cr)
        : undef;

    my $provider_obj = $provider_h
        ? eval { OCP::Provider->from_cr($provider_h, k8s => $api,
              OCP::Provider->local_token($provider_h, $secrets)) }
        : undef;

    # The control plane's address comes from cluster_status: what ocp.yaml
    # pins (public_ip, or private_ip under address: private; host; a local
    # provider's advertised address), else the host of the API server URL in
    # the kubeconfig this command talks to -- where a Hetzner control plane
    # with no public_ip pinned is found (k480). Nothing under .ocp/ records
    # it. One reader for every command, so `ocp node add` reaches the
    # machine `ocp apply` reaches (k120, sibling of k98).
    my $cp_ip = $config->cluster_status(api => $api)->{public_ip};

    # $key outlives the block on purpose: the failure it explains happens at
    # the bottom of this sub, long after the join token was read.
    my ($ssh_key, $server_url, $join_token, $key);

    if ($cp_ip) {
        # The key has to be the one the CONTROL PLANE trusts: this reads the
        # join token off it over SSH. Reading $config->ssh_private_key_path
        # straight was right for dev mode and wrong for every secure-mode
        # cluster, where machines trust the admin key and that file is not
        # even created — `ocp node add` died with "Cannot read SSH key" on the
        # one path it was most needed. k87.
        #
        # The same key goes on to OCP::Node as ssh_key, which is what the
        # deploy path does too (OCP::Cmd::Apply::CR::cli_reconcile_workers
        # slurps the very file bootstrap picked): one key for the control
        # plane and the workers it brings up.
        $key = $self->cluster_ssh_key($config, reason => $opt{reason} // 'ocp node add');
        my $ssh_key_path = $key->path;
        $ssh_key = $key->content;

        $server_url = $config->join_url($cp_ip);

        # secrets.yaml's join_token when it holds one (k501); the control
        # plane's node-token file otherwise, stored in secrets.yaml then
        # (k503). The key above is needed either way: the new machine is
        # installed with it.
        $join_token = $self->stored_join_token($secrets);
        unless (defined $join_token) {
            $join_token = $self->read_cp_join_token($config, $cp_ip, $ssh_key_path);
            $self->keep_join_token($secrets, $join_token);
        }
        die "Could not retrieve join token from control plane\n"
          . $key->migration_hint
            unless $join_token;
    }

    # The project's kubeconfig (k196): OCP::Node hands it to a worker's agent
    # install, which checks the agent's version against the control plane's
    # before it touches the machine.
    # The control plane's own server where kubeconfig.yaml names the
    # api_endpoint (k137): the join reads it from this machine.
    my $kubeconfig = $secrets && OCP::Kubeconfig->for_ocp($secrets->read_kubeconfig);

    my $node = OCP::Node->from_cr($cr,
        k8s           => $api,
        ($provider_obj ? (provider => $provider_obj) : ()),
        ($ssh_key      ? (ssh_key  => $ssh_key)      : ()),
        # A refused key named as the operator knows it, not as the temp copy
        # OCP::Node writes (k226).
        ($key          ? (ssh_key_label => $key->label) : ()),
        # Which key, so a refusal names the one missing (k209); the bootstrap
        # key of dev mode is neither.
        ($key && $key->origin eq 'admin' ? (ssh_key_purpose => 'admin') : ()),
        ($server_url   ? (server_url => $server_url) : ()),
        ($join_token   ? (join_token => $join_token) : ()),
        ($kubeconfig   ? (kubeconfig => $kubeconfig) : ()),
        distribution  => ($config->distribution || 'rke2'),
        pod_cidr      => $config->pod_cidr,   # a control-plane join repeats it (k184)
        # ocp.yaml's registry: block, the mirrors police1's install got (k508).
        registry_cfg  => $config->registry_config,
        # And the cluster's tls-san list, the one `ocp apply` hands its
        # control-plane joins (k446): without it the new server's certificate
        # carries its own address only. A worker advertises nothing.
        (($cr->{spec}{role} // '') eq 'control-plane'
            ? (tls_san => [ OCP::Cmd::Apply::Bootstrap::cp_tls_sans($config, $cp_ip) ]) : ()),
        reconciler_id => 'cli',
        clean_cilium_residue => $opt{clean_cilium_residue} ? 1 : 0,
        # ocp.yaml's system: block, off the provider CR like robocop reads it
        # (k217) -- one source for every join path.
        ($provider_h ? OCP::Provider->system_flags_from_cr($provider_h) : ()),
        # ocp.yaml's gpu: switches off the same CR, all of them, as robocop
        # and `ocp apply` hand them over (k31): gpu.enabled false is the
        # cluster kill switch, which wins over this node's spec.gpu (--gpu)
        # here as it does when robocop joins the node; gpu.driver operator
        # leaves the driver to the GPU Operator; gpu.toolkit (k223) and
        # gpu.amd.integrated (k253) as before. Each absent from a CR that
        # predates its field. Until k358 only those last two came here: k31
        # wired the robocop and apply paths and left this one out.
        ($provider_h ? OCP::Provider->gpu_flags_from_cr($provider_h) : ()),
        # Its warnings as this command's own (k254), the line `ocp apply`
        # hands it too (OCP::Cmd::Apply::CR::node_logger).
        logger        => OCP::Cmd::Apply::CR::node_logger(),
    );

    # No budget named here: OCP::Node owns it ($OCP::Node::READY_TIMEOUT), and
    # it is one question -- how long may a machine take to become a node --
    # regardless of who is watching. The 600 this used to name did not cover
    # the sum of the waits underneath it.
    my $reported = '';
    my $unready;
    my $ok = $node->reconcile_until_ready(on_phase => sub {
        my ($phase, $message) = @_;
        $unready = 1 if $phase ne 'Ready';
        $reported = $self->_report_phase($reported, $phase, $message);
    });

    # Ran out of budget rather than reaching a verdict. Worth separating: the
    # node is not broken, nobody rolled anything back, and the very next run
    # continues from the phase in the CR.
    #
    # Told apart by what the sink last reported, not by asking the node again:
    # a phase of Failed means OCP::Node reached a verdict and said so, and
    # anything else means the loop stopped watching mid-flight. Nothing
    # reported at all (nothing was ever waited for) says nothing here either.
    if (!$ok && length $reported && $reported ne 'Failed') {
        print STDERR "  [!!] Still in phase '$reported' after "
          . $OCP::Node::READY_TIMEOUT . "s -- the install may well still be "
          . "running on the machine. The CR keeps its phase; re-running this "
          . "command or `ocp apply` continues from there.\n";
    }

    # The worker never came up, and this project still has the pre-ADR-0027
    # bootstrap key on disk: most likely a machine whose authorized_keys were
    # written back when that key was what OCP handed out, so it refuses the
    # admin key this run offered. migration_hint says nothing unless both
    # halves of that are true.
    #
    # It is said HERE and not in OCP::Node, which is trigger-neutral: the same
    # class runs inside robocop, where `ocp keys show` is not a command anyone
    # can type and nobody reads the output (k97).
    #
    # Diagnosis, not preflight — nothing looked ahead to see which key this
    # machine accepts, and the hint's own wording says so. Nothing falls back
    # to the bootstrap key either, and $ok is passed through untouched: a
    # worker that did not come up still fails, with the same exit code.
    #
    # Once per run comes free here — the command builds one node. The other
    # place this key is named is the join-token failure above, which dies
    # before ever reaching this line.
    print STDERR $key->migration_hint if !$ok && $key;

    return wantarray ? ($ok, $node, $unready) : $ok;
}

# A control plane that joined goes into the cluster object's record (k480):
# status.controlPlanes and the tls-san list robocop hands every control plane
# it joins (k478) -- the same write `ocp apply` makes, so the record is
# rebuilt from the cluster, the new control plane's OCPNode among it, never
# appended to by hand. At the address its OCPNode reports, which OCP::Node
# folded into its certificate; the first control plane where _cli_build
# reaches it.
#
# The node is Ready whatever happens here: a write that fails is one [WARN] on
# STDERR with its cause, and the command still ends 0 -- the join succeeded,
# only its record is missing, and the next `ocp apply` writes it from the
# same OCPNodes. Returns 1 written, 0 unchanged, nothing on failure.
sub _cluster_object {
    my ($self, $api) = @_;
    return OCP::ClusterObject->new(api => $api);
}

sub _record_control_plane {
    my ($self, $api, $config) = @_;
    my $written = eval {
        OCP::Cmd::Apply::CR::write_control_plane_record($self->_cluster_object($api), $api, $config,
            $config->cluster_status(api => $api)->{public_ip});
    };
    if (my $err = $@) {
        print STDERR "  [WARN] Node '".$self->name."' is Ready, but it was not recorded in the cluster object: "
            . OCP::ErrorLine::cause_line($err)."\n"
            . "         Until `ocp apply` records it, a control plane robocop joins does not carry its address.\n";
        return;
    }
    print "  [ok] Recorded control plane '".$self->name."' and the tls-san list in the cluster object\n"
        if $written;
    return $written;
}

1;
