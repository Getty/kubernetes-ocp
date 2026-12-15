package OCP::Cmd::Apply::Bootstrap;
# ABSTRACT: First-deploy server provisioning and K8s install

use strict;
use warnings;

use OCP::ClusterKey;
use OCP::Config;
use OCP::ErrorLine ();
use OCP::Keys;
use OCP::Node;
use OCP::Provider;
use OCP::Rex;
use OCP::Secrets;
use OCP::SSH;
use OCP::Versions;
use OCP::Cmd::Apply::APIEndpoint ();
use OCP::Cmd::Apply::JoinToken ();
use OCP::Cmd::Apply::K8s ();

=head1 SYNOPSIS

    # One call: provision server, install K8s, save the kubeconfig, wait
    # for the Node named after the control plane to be Ready (Cilium CNI
    # up). Returns a hashref: the K8s api handle for the component deploy
    # steps that follow, the control plane's identity and address, and
    # whether its Node was seen Ready. A node not Ready when the wait ends
    # is counted as a failed component on $self, and the call returns all
    # the same.
    my $b = OCP::Cmd::Apply::Bootstrap::bootstrap_control_plane(
        $self, $config, $secrets,
        admin_key      => $admin_key,
        ssh_public_key => $ssh_public_key,
        verbose        => $self->ocp->verbose,
    );
    # $b->{api}, $b->{cp_name}, $b->{cp_hostname}, $b->{cp_domain},
    # $b->{cp_ip}, $b->{provider}, $b->{ssh_key_path}, $b->{node_ip},
    # $b->{ready}

    # The same Ready proof for any set of Nodes, by name: up to 60 lists,
    # 10 s apart. The reconcile path judges every control plane with it.
    my $wait = OCP::Cmd::Apply::Bootstrap::wait_nodes_ready($self, $api,
        [ 'police1', 'police2' ]);
    # $wait->{ready_after}{police1} -- seconds, for a Node seen Ready
    # $wait->{why}{police2}         -- why not, for one that was not
    # $wait->{seconds}              -- the whole wait, 600

    # Pure identity helpers -- same answer as the deploy path needs to
    # write a control-plane OCPNode CR for a cluster this OCP did not
    # bootstrap itself.
    my $cp_id = OCP::Cmd::Apply::Bootstrap::cp_identity($config);
    my $label = OCP::Cmd::Apply::Bootstrap::dist_label($distribution);

    # The node-ip police1 is installed with (control_planes[0].node_ip), or
    # undef.
    my $node_ip = OCP::Cmd::Apply::Bootstrap::cp_node_ip($config);

    # What OCP::Rex install_server gets for the first control plane: the
    # bootstrap's install and `ocp update`'s K3s datastore conversion (k490)
    # both take it from here.
    my %install = OCP::Cmd::Apply::Bootstrap::server_install_opts($config,
        advertised => $advertised,   # the tls-san's own address
        cp_ip      => $cp_ip,        # the node-ip under address: private
        routes     => $routes,       # optional, resolved (k456)
        clean_cilium_residue => 1,   # optional (k406)
    );

    # Dev mode (no keys.yaml): the age key the kubeconfig is encrypted to,
    # generated when the project has none -- said, not made, under --dry-run.
    OCP::Cmd::Apply::Bootstrap::ensure_dev_age_key($self, $secrets);

    # Mutating helper: pick the SSH key the rest of the deploy will use
    # (OCP::ClusterKey decides which), publish its path on the command
    # object and keep the object alive so its temp files outlive the
    # call. Pass admin_key when PIN2 was already entered further up.
    my $key = OCP::Cmd::Apply::Bootstrap::setup_ssh_key($self, $config,
        admin_key => $admin_key,
    );

=head1 DESCRIPTION

The first-deploy half of `ocp apply`: pick the right SSH key, ask the
provider for a control-plane server, install RKE2/K3s via Rex, save the
kubeconfig, and wait for the node to be Ready. Everything past that
(registry, NFD, GPU operator, cert-manager, Cilium Gateway, LB-IPAM,
workers) lives in the other phase modules and is wired up by
OCP::Cmd::Apply::execute.

The wait for the node to be Ready lasts up to 600 seconds and judges the Node
named after the control plane (the name the install registers it by), not
whichever Node the API lists first. A control plane that is not Ready when it
ends is a failed component of the run: one C<[!!]> line on STDERR names the
node and what the API said last (its C<Ready> condition with reason and
message, no Node by that name, or why the Node list could not be read), and
C<ocp apply> ends C<APPLY INCOMPLETE> with a non-zero exit code, as it does for
a further control plane or a worker that did not come up. The run goes on with
the steps after it, as it does after a further control plane that did not
join. On a node that stays not Ready, the steps that need a pod running there
fail with their own errors. One the deploy cannot go on without, such as the
registry, stops the deploy: L<OCP::Cmd::Apply> says its error in one C<[!!]>
line, and the run still ends at the banner, C<APPLY INCOMPLETE>, with the
control plane named first in the closing C<Apply did not complete> line (k417).

C<wait_nodes_ready> is that wait for any set of Nodes. The reconcile path of
C<ocp apply> judges every control plane with it (k417), so the proof is the
same on both paths.

Splitting this out of execute() serves two purposes:

=over

=item *

One cohesive operation becomes one callable name. t/38's reconcile-path
tests can stay narrow: the reconcile path never reaches provision /
install, and the deploy path always does.

=item *

The "the wrong distribution was installed" regression (see the comment
on OCP::Versions in execute) is local to one place that has to answer
the same question as Drift and Node.

=back

The identity helpers (cp_identity, dist_label) live here too -- they
are spec-shaped, not state-shaped, so they belong with the deploy
helpers rather than with the reconcile path.

=cut

# Spec-shaped helper: the deploy path and the reconcile path have to
# agree on the name of the control plane (and its hostname/domain) so
# that the OCPNode CR for a cluster this OCP did not bootstrap itself
# can still be addressed.
sub cp_identity {
    my ($config) = @_;

    my $first_cp = $config->control_planes->[0] // {};
    my $provider = $first_cp->{provider} // 'hetzner';

    # The name has one rule, OCP::Config's (k480).
    my $name = $config->control_plane_node_name(0);
    my ($hostname, $domain);
    my $set_hostname = 1;
    if ($provider eq 'ssh' && $first_cp->{host}) {
        ($hostname, $domain) = host_name_parts($first_cp->{host});
        # An IP names the Node and the OCPNode (k218), not the machine: the
        # host keeps the hostname it has (k229). The dashed form is no name
        # anybody gave that host, and setting it threw away the one it had
        # (agent-lab-2 became 10-230-30-212, lab 2026-10-15).
        $set_hostname = 0 if is_address($first_cp->{host});
    } else {
        $hostname = $config->name . "-" . $name;   # police1, RoboCop naming
        $domain   = '';
    }

    return {
        name     => $name,
        provider => $provider,
        hostname => $hostname,
        domain   => $domain,
        host     => $first_cp->{host},
        # Whether the install sets the machine's hostname to `hostname`.
        set_hostname => $set_hostname,
    };
}

# Is $host an IP address (IPv4 dotted quad, or anything with a colon: IPv6)
# rather than a name?
sub is_address {
    my ($host) = @_;
    return 0 unless defined $host;
    return $host =~ /\A\d{1,3}(?:\.\d{1,3}){3}\z/ || $host =~ /:/ ? 1 : 0;
}

# (short name, domain) of an ssh control plane's host. A FQDN splits at its
# first dot: cp1.lab.example is cp1 in lab.example. An IP address has no short
# name -- cutting 10.5.10.20 at the first dot named the Node, the OCPNode and
# the machine "10", and every 10.x control plane alike (k218) -- so it is
# named in full, dots and colons as dashes (10-5-10-20, 2a01-4f8--20), with no
# domain. `ocp ssh --node` matches by the same name (OCP::Cmd::SSH).
sub host_name_parts {
    my ($host) = @_;

    if (is_address($host)) {
        (my $name = lc $host) =~ s/[.:]/-/g;
        $name =~ s/\A-+|-+\z//g;
        return ($name, '');
    }

    return $host =~ /\./ ? split(/\./, $host, 2) : ($host, '');
}

# The apiserver tls-san set every control plane must advertise: one entry per
# control-plane address, so a TLS handshake holds against ANY control plane and
# not just police1 (k137, point 1). Without it a joined server's serving cert
# carries only its own SAN, and a client that reaches it by another CP's address
# is rejected.
#
# The addresses come from two places, folded together and deduplicated: each
# configured control plane's known address (public_ip, else host -- set for the
# ssh/local providers up front, pinned back by a prior apply for Hetzner), plus
# @extra, the runtime addresses a caller already holds (police1's advertised IP
# at bootstrap; the join URL's host on the CR path). A fresh Hetzner deploy has
# no addresses in the spec yet, so the list is whatever @extra carries plus each
# joiner's own resolved address, which OCP::Node folds in itself at install time.
#
# Sorted for a deterministic config.
#
# A control plane with address: private (k453) is known by its private_ip, not
# its public_ip; and the names the control planes' tls_san: lists add go in
# too -- an operator's own name for the API (api.hz.example) --, as does
# api_endpoint, the name clients reach the API at (k137).
sub cp_tls_sans {
    my ($config, @extra) = @_;
    my @addrs = map {
        (OCP::Config->uses_private_address($_) ? $_->{private_ip} : $_->{public_ip}) // $_->{host}
    } @{ $config->control_planes };
    push @addrs, $config->extra_tls_sans, @extra;
    my %seen;
    return sort grep { defined && length && !$seen{$_}++ } @addrs;
}

# The node-ip the first control plane is installed with (k254):
# control_planes[0].node_ip, or undef when ocp.yaml sets none -- then the
# install is handed none and the node registers the address of its default
# route. Only ever explicit; OCP::Config has refused a malformed one already.
# Bootstrap passes it to install_server, Deploy records it on the control
# plane's OCPNode, and both ask here so they cannot disagree.
sub cp_node_ip {
    my ($config) = @_;
    my $ip = ($config->control_planes->[0] // {})->{node_ip};
    return defined $ip && length $ip ? $ip : undef;
}

# The options OCP::Rex install_server gets for the first control plane, from
# ocp.yaml and what the run found out about the machine:
#
#   advertised            the address the cluster is told by (tls-san)
#   cp_ip                 its address, the node-ip under address: private
#   routes                its static routes, resolved (k456), when given
#   clean_cilium_residue  --clean_cilium_residue (k406), when true
#
# One builder for two callers (k490): the bootstrap's install, and `ocp
# update`'s conversion of a K3s server from SQLite to embedded etcd, which runs
# the same server install again (OCP::Rex convert_server_datastore). The
# install writes config.yaml whole, so an option the conversion was handed
# differently from the bootstrap would change the server or drop a line from
# its config.yaml.
sub server_install_opts {
    my ($config, %at) = @_;

    my $distribution = $config->distribution || 'rke2';
    my $cp_id        = cp_identity($config);
    my $first_cp     = $config->control_planes->[0] // {};

    # Fall back to the version manifest, not to '' — an empty version makes the
    # Rex task resolve the distribution's *stable* channel, while OCP::Drift and
    # OCP::Node both answer this same question from OCP::Versions. Leaving it
    # empty installed a control plane that OCP then reported as drifted against
    # its own manifest, and joined workers (OCP::Node) one minor ahead of the
    # apiserver, which the Kubernetes version skew policy forbids.
    my $version = $config->version
        || OCP::Versions->get_component_version($distribution)
        || '';

    # The address police1 registers by, when ocp.yaml names one (k254). Under
    # address: private on Hetzner (k453), else its address in the network:
    # police1 joins nothing, so it would register its default route's -- the
    # public one -- and RKE2 would advertise the API and etcd there.
    my $node_ip = cp_node_ip($config);
    $node_ip //= $at{cp_ip}
        if $cp_id->{provider} eq 'hetzner' && OCP::Config->uses_private_address($first_cp);

    return (
        distribution      => $distribution,
        version           => $version,
        # Every control-plane address goes into police1's tls-san, not just its
        # own, so TLS holds against any server once police2+ join the HA
        # cluster (k137). The advertised address is folded in for the
        # fresh-Hetzner case, where the spec pins no addresses yet and
        # police1's is the only one known.
        tls_san           => [ cp_tls_sans($config, $at{advertised}) ],
        node_name         => $cp_id->{name},
        registry_cache    => $config->registry_cache,
        registry_upstream => $config->registry_upstream,
        registry_name     => $config->registry_name,
        hostname          => $cp_id->{set_hostname} ? $cp_id->{hostname} // '' : '',
        domain            => $cp_id->{set_hostname} ? $cp_id->{domain} // '' : '',
        timezone          => $config->timezone,
        locale            => $config->locale,
        ntp               => $config->ntp_enabled,
        gpu               => $config->gpu_enabled,
        gpu_driver        => $config->gpu_driver,
        gpu_toolkit       => $config->gpu_toolkit,
        gpu_amd_integrated => $config->gpu_amd_integrated,
        pod_cidr          => $config->pod_cidr,
        cilium_helm_values => $config->cilium_helm_values,
        # kubernetes.etcd (k490): 1 or 0, always 1 under rke2. The Rexfile
        # turns it into cluster-init for a first K3s server only, and never
        # converts one that runs on SQLite.
        etcd              => $config->etcd,
        (defined $node_ip ? (node_ip => $node_ip) : ()),
        ($at{routes} ? (routes => $at{routes}) : ()),
        ($at{clean_cilium_residue} ? (clean_cilium_residue => 1) : ()),
    );
}

# Once the first control plane is Ready (k254): is $node_ip among the
# InternalIPs of its Node, $cp_name in $nodes (the list the Ready wait read)?
# A mismatch -- an image whose Rex::Rancher cannot set a node-ip, a node-ip in
# config.yaml.d that wins -- leaves the cluster up on an address the other
# nodes may not reach, so it is said on STDERR, and changes nothing else: the
# control plane is Ready, and only a human can say which address is right.
# The diagnosis is OCP::Node's, the one a joined node's Ready transition gives.
sub warn_node_ip_mismatch {
    my ($api, $nodes, $cp_name, $node_ip) = @_;
    return unless defined $node_ip;

    my ($node) = grep { ($_->{metadata}{name} // '') eq $cp_name }
                 map  { $api->k8s->object_to_struct($_) } @{ $nodes->items };
    my $diag = $node
        ? OCP::Node->node_ip_mismatch($node, $node_ip)
        : "InternalIP not checked against node_ip $node_ip: no Node named '$cp_name'";
    print STDERR "  [WARN] $cp_name: $diag\n" if defined $diag;
    return;
}

# The Node called $name in a Node list, or undef -- not the first one listed
# (k417): on a fresh one-node bootstrap that is the same Node, anywhere else
# it is whichever the API happens to list first.
sub named_node {
    my ($nodes, $name) = @_;
    return undef unless $nodes && $nodes->items && defined $name;
    my ($node) = grep { my $m = $_->metadata; $m && ($m->name // '') eq $name }
                 @{ $nodes->items };
    return $node;
}

# The status of a Node's Ready condition ('True', 'False', 'Unknown'), or
# undef for no Node or no Ready condition.
sub node_ready_status {
    my ($node) = @_;
    return undef unless $node && $node->status;
    my ($ready) = grep { $_->type eq 'Ready' } @{ $node->status->conditions || [] };
    return $ready ? $ready->status : undef;
}

# Why a node-Ready wait ended without the Node called $name Ready, as the end
# of its [!!] on STDERR (k327, k336): the last Node list's failure (k319), or
# what the Ready condition of that Node said -- its status, and the reason and
# message the kubelet gives ("container runtime network not ready: ... cni
# plugin not initialized"). The Node is looked up by name (k417), so a list
# without it says so and names what it did list. $nodes is that last list,
# undef for a 404.
sub node_not_ready_why {
    my ($nodes, $read_err, $name) = @_;
    if ($read_err) {
        my $reason = "$read_err";
        chomp $reason;
        return "; the last read failed: $reason";
    }
    my @listed = $nodes && $nodes->items ? @{ $nodes->items } : ();
    return ': no Node listed' unless @listed;
    my $node = named_node($nodes, $name);
    unless ($node) {
        my @names = grep { length } map { my $m = $_->metadata; $m ? $m->name // '' : '' } @listed;
        return ": no Node named $name listed"
            . (@names ? ' (listed: ' . join(', ', @names) . ')' : '');
    }
    my ($ready) = grep { $_->type eq 'Ready' } @{ $node->status->conditions || [] };
    return ': it reports no Ready condition' unless $ready;
    my $detail = join ': ', grep { length } map { $_ // '' } $ready->reason, $ready->message;
    return ': Ready is ' . $ready->status . (length $detail ? " ($detail)" : '');
}

# The node-Ready wait, for the Nodes named in @$names: up to $opt{attempts}
# (60) Node lists, $opt{interval} (10) seconds apart, until each of them has
# its Ready condition True. The first deploy's wait for its control plane,
# and since k417 the reconcile path's judgement of every control plane: one
# proof on both paths. A list that fails is polled again like a Node not
# Ready yet; a 404 lists nothing and is no failure. Progress goes to STDOUT,
# on the first list and every sixth; what to say about a Node that did not
# turn Ready is the caller's. Returns
#   { ready_after => { NAME => seconds }, why => { NAME => node_not_ready_why },
#     nodes => the last list, seconds => the whole wait }
sub wait_nodes_ready {
    my ($self, $api, $names, %opt) = @_;
    my $attempts = $opt{attempts} // 60;
    my $interval = $opt{interval} // 10;

    my %pending = map { $_ => 1 } @$names;
    my (%ready_after, $read_err, $last_nodes);
    for my $i (1 .. $attempts) {
        my $nodes = eval { OCP::Cmd::Apply::K8s::read_or_absent('Nodes', sub { $api->list('Node') }) };
        $read_err   = $@;
        $last_nodes = $nodes;
        for my $name (grep { $pending{$_} } @$names) {
            next unless (node_ready_status(named_node($nodes, $name)) // '') eq 'True';
            $ready_after{$name} = $i * $interval;
            delete $pending{$name};
        }
        last unless %pending;
        if ($i == 1 || $i % 6 == 0) {
            my @waiting = grep { $pending{$_} } @$names;
            my $status  = @$names == 1
                ? node_ready_status(named_node($nodes, $waiting[0])) // 'unknown'
                : join ' ', map { "$_=" . (node_ready_status(named_node($nodes, $_)) // 'unknown') } @waiting;
            print "      ... waiting (${i}/${attempts}) status='$status'\n";
        }
        $self->wait_seconds($interval);
    }

    return {
        ready_after => \%ready_after,
        why         => { map { $_ => node_not_ready_why($last_nodes, $read_err, $_) }
                         grep { $pending{$_} } @$names },
        nodes       => $last_nodes,
        seconds     => $attempts * $interval,
    };
}

# Display name for a distribution id. Apply hardcoded "RKE2" in its
# progress lines, so a `dist: k3s` cluster was announced as "Installing
# RKE2 server..." while install_k3s_server was the task actually
# running.
sub dist_label {
    my ($dist) = @_;
    $dist //= '';
    return { rke2 => 'RKE2', k3s => 'K3s' }->{ lc $dist } // uc $dist;
}

# Pick the SSH key the rest of the deploy will use, and remember it on the
# command object so its temp files live exactly as long as the run that needs
# them.
#
# Which key that is, and why, lives in OCP::ClusterKey — the same question is
# asked by `ocp update`, `ocp node add` and the reconcile path's Rex remedy,
# and four separate answers to it is what k87 was. The short version: the
# MODE decides. Secure mode reaches every machine with the admin key, on every
# provider — Hetzner uploads it through the API before the server exists, an
# ssh-provider machine gets it from a human with `ocp keys show --purpose
# admin`. The bootstrap key is dev mode's only key and nothing else's.
#
# OCP::Cmd::Init::_ensure_bootstrap_key is the other half of that contract:
# it creates .ocp/id_ed25519 only under --nopassword.
#
# The result is cached in the slot OCP::Role::Cmd::cluster_ssh_key uses, so a
# later reconcile step on the same command object reuses this key instead of
# prompting for PIN2 a second time.
sub setup_ssh_key {
    my ($self, $config, %opt) = @_;

    my $key = OCP::ClusterKey->for_config($config, %opt);

    $self->_ssh_key_path($key->path);
    $self->{_cluster_ssh_key}{ OCP::ClusterKey::cache_slot($config, %opt) } = $key;

    return $key;
}

# k216: the first deploy of a secure-mode cluster is the project key's
# holder's. An operator (Leitstand, SOPS_AGE_KEY_FILE) reconciles a cluster
# unattended with its own key, but this run uploads the admin and robo public
# keys, creates the machines with them and hands robocop the robo private key
# -- which opens for the project key alone. Refused before anything is asked
# or built; another recipient that is no operator likewise.
sub assert_first_deploy_identity {
    my ($config) = @_;

    my ($who, $operator) = OCP::ClusterKey->identity_of($config);
    die "ERROR: There is no cluster yet (no kubeconfig.yaml), and this run decrypts\n"
      . "       as the operator '$operator->{name}' (SOPS_AGE_KEY_FILE). The first\n"
      . "       'ocp apply' is made with the project key (PIN1 + PIN2): it builds\n"
      . "       the machines with the admin and robo keys and hands robocop its\n"
      . "       key, none of which the operator can open. After that the operator\n"
      . "       reconciles without a PIN. Nothing was done.\n"
        if $who eq 'operator';
    die OCP::ClusterKey->foreign_identity_refusal($config,
        "There is no cluster yet (no kubeconfig.yaml), and the first 'ocp apply'\n"
      . "needs the admin key (PIN2), which opens for the project key alone.")
        if $who eq 'other';
    return 1;
}

# Dev mode's age key, which the kubeconfig is encrypted to later. Dev mode
# never prompts for a PIN: a plain .ocp/age.key that is there is used,
# otherwise a fresh one is generated. The bound check is on the project, not
# this machine: .ocp/ is gitignored, so a clone of a --nopassword project can
# carry committed secrets.yaml / kubeconfig.yaml while missing the private
# half. Generating over that would replace .ocp/age.pub with a recipient none
# of the committed files could be opened with any more, and PIN-protected
# unlock is not an option in dev mode. Honest answer: the key has to come
# back from a backup or from whoever set the project up.
#
# A dry run generates none (k297): it says that a real run would, and stops
# before anything reads the key. Returns whether the key is there.
sub ensure_dev_age_key {
    my ($self, $secrets) = @_;

    return 1 if $secrets->has_age_key;
    die "ERROR: This project is bound to an age recipient\n"
      . "       (secrets.yaml / kubeconfig.yaml / age.key.enc), but\n"
      . "       .ocp/age.key is missing from this checkout.\n\n"
      . "       PIN-protected unlock is disabled in dev mode. Restore\n"
      . "       .ocp/age.key from a backup or from the machine that\n"
      . "       created this project, then re-run 'ocp apply'.\n"
        if $secrets->project_has_age_key;

    if ($self->dry_run) {
        print "[..] No age key in .ocp/ yet: a real run generates one for kubeconfig encryption\n";
        return 0;
    }

    print "[..] Generating age key for kubeconfig encryption (dev mode)\n";
    my $keys = $secrets->generate_age_key;
    print "[ok] Generated age key: $keys->{public_key}\n";
    return 1;
}

# The (name => public-key) pairs to upload before a machine of this cluster
# exists. The admin key is always present, under $config->admin_ssh_key_name;
# the robo public follows, under $config->robo_ssh_key_name, whenever secure
# mode holds an automation key. See the upload block in bootstrap_control_plane
# for why robocop needs it (k101).
sub _cluster_ssh_key_uploads {
    my ($config, $secrets, $admin_key) = @_;

    my @uploads = ([ $config->admin_ssh_key_name, $admin_key->{public} ]);

    if (my $robo_public = _robo_public_key($config, $secrets)) {
        push @uploads, [ $config->robo_ssh_key_name, $robo_public ];
    }

    return @uploads;
}

# The robo (automation) PUBLIC key for this cluster, or undef when there is
# none (dev mode has no keys.yaml, so no robo key at all). Reads it off
# keys.yaml with the age layer alone -- public halves carry no PIN2 layer
# (OCP::Keys ENCRYPTION LAYERS), so nothing here prompts. Deliberately never
# decrypts the private half: only the public key travels to the provider.
sub _robo_public_key {
    my ($config, $secrets) = @_;

    my $keys = OCP::Keys->new(project_dir => $config->project_dir);
    return unless $keys->has_keys_file;   # dev mode: no robo key exists

    # PIN1 only, and idempotent -- in secure mode the age key is already
    # unlocked by the time apply has an admin key in hand.
    $secrets->ensure_age_key;

    my ($robo) = grep { ($_->{purpose} // '') eq 'automation' && !$_->{deprecated} }
                 @{ $keys->list_keys };
    return unless $robo;

    my $public = $robo->{public};
    return unless defined $public && length $public;

    return $public;
}

# The whole first-deploy sequence: provision, install, kubeconfig,
# wait-Ready. Returns the Kubernetes api handle plus the control-plane
# identity the caller needs to write the OCPNode CR afterwards -- also when
# the node was not seen Ready, which is counted in {_failed_components}
# instead (k336) and returned as {ready} false (k417).
#
# This is the call site that used to be 240 lines of inline Perl in
# execute(). Splitting it does not change behaviour — same provider
# dispatch, same Rex task, same wait loop — but the entry point gets
# one name that tests can reason about.
sub bootstrap_control_plane {
    my ($self, $config, $secrets, %opts) = @_;

    my $admin_key      = $opts{admin_key}      or die "bootstrap_control_plane: admin_key is required";
    my $ssh_public_key = $opts{ssh_public_key} // $admin_key->{public};
    my $verbose        = $opts{verbose};

    # no_password_mode is deliberately NOT read here any more. It used to gate
    # the inline key selection below; OCP::ClusterKey derives the same fact
    # from the absence of keys.yaml, which is where every other caller reads
    # it from too. Accepting the option and ignoring it would be the silently
    # swallowed flag this repo keeps having to fix (k67, k37, k85), so
    # OCP::Cmd::Apply stops passing it.

    # Resolve control plane identity (RoboCop naming for Hetzner, host
    # label for SSH).
    my $cp_id        = cp_identity($config);
    my $cp_name      = $cp_id->{name};
    my $cp_hostname  = $cp_id->{hostname};
    my $cp_domain    = $cp_id->{domain};

    my $hetzner_token = $secrets->hetzner_token;
    my $cps = $config->control_planes;
    my $first_cp = $cps->[0] // {};
    my $provider = $first_cp->{provider} // 'hetzner';

    # The SSH key first, because the provider needs it too. This used to be
    # picked further down (see the block above the OCP::SSH call below) while
    # the provider was handed $config->ssh_private_key_path unconditionally —
    # .ocp/id_ed25519, which in secure mode is now a file that does not exist
    # on any provider. OCP::Provider::SSH runs its reachability check and its
    # uninstall over that path, so it has to be the same key everything else
    # uses.
    #
    # admin_key is passed through because `ocp apply` already unlocked it with
    # PIN2 further up: prompting again here would be a bug, not extra safety.
    # setup_ssh_key parks the key on $self, so it lives as long as the command
    # object and its temp files go away together with it.
    my $key = setup_ssh_key($self, $config, admin_key => $admin_key);
    my $ssh_key_path = $key->path;

    # Initialize provider
    my $prov = OCP::Provider->for_spec($first_cp,
        token        => $hetzner_token,
        cluster_name => $config->name,
        ssh_key_path => $ssh_key_path,
        verbose      => $verbose,
    );

    print "Deploying control plane: $cp_name\n";

    # Create server via provider
    my $cp_host;
    my $cp_ip;

    print "  [..] Provisioning server ($provider)...\n";

    # Upload the SSH keys this machine must trust (Hetzner uploads to the cloud
    # project, SSH/Local is a no-op), and collect their names for create_server.
    #
    # The admin key always: it is what every human command reaches a machine
    # with, and its name is derived, not spelled out here, because the worker
    # path references the same key later off the OCPNodeProvider CR that
    # OCP::Cmd::Apply::CR writes from the same derivation (k92).
    #
    # The robo (automation) public key too, when secure mode has one: robocop
    # holds the robo key, never the admin one, so a Hetzner worker it
    # provisions needs the robo public in authorized_keys or its install can
    # never connect and the node goes Failed (k101, variant a). Only the
    # PUBLIC half travels to the provider and it sits behind the age layer
    # alone, so this costs no PIN2 -- the age-encrypted robo tier ADR 0006/0027
    # keep, not the unencrypted bootstrap key their "upload both keys"
    # rejection was about.
    my @ssh_key_names;
    for my $upload (_cluster_ssh_key_uploads($config, $secrets, $admin_key)) {
        my ($name, $pubkey) = @$upload;
        $prov->upload_ssh_key($name, $pubkey);
        push @ssh_key_names, $name;
    }

    # Where the machine goes: what ocp.yaml says. A Hetzner control plane takes
    # what it leaves out from the one default there is, OCP::Config's
    # %HETZNER_DEFAULTS -- the image, in practice: validate() requires
    # server_type and location before `ocp apply` gets here (k255). This used
    # to fall back to cx32 of its own, which no spec ever said (k298). The ssh
    # and local providers read none of the three.
    my %placement = map { $_ => $first_cp->{$_} } qw( server_type image location );
    if ($provider eq 'hetzner') {
        $placement{$_} //= $OCP::Config::HETZNER_DEFAULTS{$_} for keys %placement;

        # The existing Hetzner network and firewalls it is created in and
        # with, and the address OCP reaches it at (k453). Under address:
        # private create_server and wait_for_running report its address in
        # that network, so from here on that is the address: SSH, the
        # kubeconfig, the tls-san, the join URL.
        $placement{$_} = $first_cp->{$_}
            for grep { defined $first_cp->{$_} } qw( network firewalls address );
    }

    # Its static routes (k456), via: gateway resolved to the network's
    # gateway now, before anything is ordered: a network that is not there
    # refuses the run here. Always a list on Hetzner, an empty one too -- the
    # install then removes routes an earlier ocp.yaml had. The ssh and local
    # providers have no resolve_routes: OCP leaves their machines' routes
    # alone (validate() refuses routes: on them).
    my $routes = $provider eq 'hetzner' && $prov->can('resolve_routes')
        ? $prov->resolve_routes($first_cp->{routes},
            network => $first_cp->{network}, server => $cp_hostname)
        : undef;

    # Create server (idempotent for Hetzner — checks labels first)
    my $server_info = $prov->create_server(
        name        => $cp_hostname,
        cluster     => $config->name,
        node        => $cp_name,
        role        => 'control-plane',
        %placement,
        ssh_keys    => \@ssh_key_names,
        host        => $first_cp->{host},
    );

    if ($server_info->{newly_created}) {
        print "  [ok] Server created: " . ($server_info->{id} // 'n/a') . "\n";
        print "  [..] Waiting for server to be running...\n";
        # Takes the module's default; naming our own 120 used to silently
        # disagree with what workers spent (k112).
        $prov->wait_for_running($server_info);
        print "  [ok] Server running: $server_info->{ip}\n";
    } else {
        print "  [ok] Using existing server: $server_info->{ip}\n";
    }

    $cp_ip = $server_info->{ip};
    $cp_host = $cp_ip;

    # Two addresses, kept apart from here on. $cp_host is the TRANSPORT: where
    # Rex and OCP::SSH connect. $advertised is what the cluster tells the world
    # -- the tls-san, the kubeconfig server endpoint, and the cp_ip every
    # downstream deploy step (registry DNS, LB-IPAM, join_url) addresses the CP
    # by. For every provider but one they are the same value; the local provider
    # reaches localhost over 127.0.0.1 but must advertise a routable IP, or the
    # saved kubeconfig is useless from anywhere but the machine (k138, pikachu).
    # Providers that do not model the distinction (Hetzner) advertise the very
    # IP they just handed back.
    my $advertised = $prov->can('advertised_host')
        ? $prov->advertised_host(host => $cp_ip)
        : $cp_ip;

    # Wait for SSH
    print "  [..] Waiting for SSH to be ready...\n";

    # The key was picked before the provider (Rex needs both private + .pub,
    # and the provider needs the same file). It used to be picked here, in a
    # second inline copy of setup_ssh_key with one fatal difference: it held
    # the File::Temp object in a lexical of THIS sub and returned only
    # ssh_key_path. For secure mode + Hetzner that meant the admin key was
    # unlinked the moment bootstrap_control_plane returned, and the caller —
    # OCP::Cmd::Apply::Deploy, which slurps that path to hand OCP::Node an
    # ssh_key for every worker — got a path to a file that no longer existed.
    # Workers then failed as "Could not read join token from CP". The .pub
    # written next to it had no owner at all and stayed in /tmp forever.
    # key_label: the key as the operator knows it. $ssh_key_path is a temp copy
    # of the admin key in secure mode, and a refusal naming /tmp/XXXX told them
    # nothing (k226).
    # key_purpose: a refused admin key names `ocp keys authorized-keys
    # --purpose admin` (k209); dev mode's bootstrap key is neither purpose.
    my $ssh = OCP::SSH->new(
        host      => $cp_host,
        key_file  => $ssh_key_path,
        key_label => $key->label,
        ($key->origin eq 'admin' ? (key_purpose => 'admin') : ()),
        user      => 'root',
    );

    # The 120s this has always spent, now taken from $OCP::SSH::WAIT_TIMEOUT
    # rather than restated here -- OCP::Node does the same wait on a worker and
    # had drifted to half of it (k109).
    eval { $ssh->wait_for_ssh };
    if ($@) {
        # The one failure that is usually not a network problem: an existing
        # ssh-provider machine that only ever had the bootstrap key
        # authorised. migration_hint says so when the evidence is there and
        # stays quiet otherwise — there is deliberately no fallback to that
        # key (ADR: two tiers, robo and admin, nothing else).
        #
        # No "  [FAIL]" in front: this reaches the operator through
        # OCP::run_cli as "Error: ...", and an indented status tag after that
        # label read as "Error:   [FAIL] SSH not ready" (k226).
        die "SSH not ready: $@" . $key->migration_hint . "\n";
    }
    print "  [ok] SSH ready\n";

    my $distribution = $config->distribution || 'rke2';
    my $dist_label   = dist_label($distribution);

    # Install the server (wrapped for failure cleanup)
    print "  [..] Installing $dist_label server...\n";

    # The nodes reach the API server where the agents join: Cilium's
    # k8sServiceHost on k3s is the join address, where a pinned public_ip wins
    # over an advertised name the nodes may not resolve. tls-san and the
    # kubeconfig endpoint stay $advertised.
    my $rex = OCP::Rex->new(
        host            => $cp_host,      # transport: where Rex connects
        advertised_host => $advertised,   # tls-san + kubeconfig server endpoint
        node_api_host   => $config->join_host($advertised),
        key_file        => $ssh_key_path,
        user            => 'root',
        verbose         => $verbose,
    );

    # What install_server gets: server_install_opts, the one builder for this
    # install and for `ocp update`'s datastore conversion (k490), which runs
    # the same server install again and must hand it the same options --
    # config.yaml is written whole.
    my %install = server_install_opts($config,
        advertised => $advertised,
        cp_ip      => $cp_ip,
        ($routes ? (routes => $routes) : ()),
        # --clean_cilium_residue (k406): clear, rather than refuse, what
        # Cilium left on the machine from an earlier cluster.
        ($self->clean_cilium_residue ? (clean_cilium_residue => 1) : ()),
    );
    my $node_ip = $install{node_ip};

    my $result;
    eval {
        $result = $rex->install_server(%install);
    };
    if ($@) {
        my $err = $@;
        if ($server_info->{newly_created}) {
            print STDERR "  [!!] Installation failed, cleaning up server...\n";
            $prov->cleanup_on_failure($server_info->{id});
        }
        die $err;
    }

    print "  [ok] $dist_label server installed\n";

    # Save kubeconfig (encrypted)
    # Naming api_endpoint as the server when ocp.yaml sets one (k137); OCP's
    # own client below keeps police1's address, from $result->{kubeconfig}.
    print "  [..] Saving kubeconfig...\n";
    $secrets->save_kubeconfig(OCP::Cmd::Apply::APIEndpoint::stored($config, $result->{kubeconfig}));

    print "  [ok] Kubeconfig saved (encrypted to kubeconfig.yaml)\n";
    print "       Install it with: ocp kubeconfig -e\n";

    # The join token into secrets.yaml (k501), read on police1 with the key
    # the install used: the joins below read it from there, and a restore
    # onto new machines needs it once police1 is gone.
    OCP::Cmd::Apply::JoinToken::store_at_bootstrap($self, $config, $secrets,
        name     => $cp_name,
        host     => $cp_host,
        key_path => $ssh_key_path,
    );

    # Initialize K8s API for all subsequent component deployments
    my $api = $self->_k8s_api($result->{kubeconfig});

    # Wait for node to be Ready (Cilium CNI must be running)
    # Nothing can be scheduled until the node is Ready!
    print "  [..] Waiting for node to be Ready (Cilium CNI)...\n";
    my $node_ready = 0;
    {
        # Quick connectivity check first: the kube-system Namespace, typed
        # (k420). The raw _request it was hands back an error status as the
        # response, and a transport failure too (Kubernetes::REST's 599), so
        # only a request that died was ever warned about -- an API that did
        # not answer read "reachable". get dies with an APIError for both.
        my $api_ok = eval { $api->get('Namespace', 'kube-system'); 1 };
        if ($api_ok) {
            print "      API server reachable\n";
        } else {
            print STDERR "  [WARN] API server may not be reachable: "
                . OCP::ErrorLine::cause_line($@) . "\n";
        }

        # The Node named after the control plane, not the first one listed
        # (k417). See wait_nodes_ready.
        my $wait = wait_nodes_ready($self, $api, [ $cp_name ]);
        if (defined(my $after = $wait->{ready_after}{$cp_name})) {
            print "  [ok] Node is Ready after ~${after}s\n";
            warn_node_ip_mismatch($api, $wait->{nodes}, $cp_name, $node_ip);
            $node_ready = 1;
        }
        # Not Ready within 600s is a failed component (k336, the maintainer's
        # call of 2026-11-06), as a police2+ that did not join and a worker
        # short of Ready have been since k226: said on STDERR with what the
        # API said last, and counted under the name unready_nodes
        # (OCP::Cmd::Apply::CR) gives a control plane, so
        # OCP::Cmd::Apply::Health::finish ends the run APPLY INCOMPLETE and
        # non-zero. Until k336 it was a [WARN] that left banner and exit code
        # alone.
        #
        # The bootstrap goes on, as the deploy does after a police2+ that did
        # not join: the kubeconfig is saved and the API answers, so the steps
        # after it run and each says for itself what it could not do. On a
        # node that stays NotReady nothing that needs a pod scheduled comes
        # up, and the registry step (MUST succeed, Deploy.pm) dies with its
        # own timeout. Since k417 that stops the deploy, not the run:
        # OCP::Cmd::Apply::execute sees {ready} false below, says the step's
        # error in an [!!] and ends at the banner, APPLY INCOMPLETE, with this
        # control plane named first. A node that turns Ready late gets the
        # stack deployed, and the run still ends incomplete: the wait did not
        # see it Ready.
        #
        # An SSH fallback used to follow: RKE2's kubectl and rke2.yaml on the
        # node, on k3s as well, asking the apiserver this wait has just read,
        # and its answer only chose the line to print (k327). The Ready
        # condition's reason and message say why the node is not Ready; a
        # failed list says why nothing could be read (k319).
        unless ($node_ready) {
            print STDERR "  [!!] Node $cp_name not seen Ready within $wait->{seconds}s"
                . $wait->{why}{$cp_name} . "\n";
            push @{ $self->{_failed_components} }, "control plane $cp_name";
        }
    }

    # api_endpoint (k137): said on STDERR when the name does not resolve yet,
    # does not answer, or answers with a certificate that lacks it.
    OCP::Cmd::Apply::APIEndpoint::warn_unreachable($self, $config, $api);

    return {
        api       => $api,
        cp_name   => $cp_name,
        cp_hostname => $cp_hostname,
        cp_domain => $cp_domain,
        # The ADVERTISED address, not the transport. Downstream (registry DNS,
        # LB-IPAM, the worker join_url, the CP OCPNode host field) needs the
        # address other machines and the operator's kubeconfig reach the cluster
        # at. Same as $cp_host for every provider but local (k138). A pinned
        # public_ip wins over it, as on the reconcile path: the ssh provider
        # advertises `host`, which may be a name the workers cannot use (k185).
        cp_ip     => $config->join_host($advertised),
        provider  => $provider,
        ssh_key_path => $ssh_key_path,
        # The node-ip the install was handed: cp_node_ip, or under address:
        # private the address in the network (k453). Deploy records it as the
        # control plane's status.nodeIP.
        node_ip   => $node_ip,
        # Whether the wait saw the control plane's Node Ready (k417): false is
        # counted in {_failed_components} already, and tells execute that a
        # deploy step that dies after it most likely died of this node.
        ready     => $node_ready,
    };
}

1;

__END__

=head1 SEE ALSO

L<OCP::Cmd::Apply>, L<OCP::ClusterKey>, L<OCP::Provider>, L<OCP::Rex>,
L<OCP::SSH>, L<OCP::Versions>.

=cut
