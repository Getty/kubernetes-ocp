package OCP::Cmd::Apply::Deploy;
# ABSTRACT: Post-bootstrap component deployment + worker rollout

use strict;
use warnings;

use OCP::Cmd::Apply::AMDGPU ();
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Apply::K8s ();
use OCP::Cmd::Apply::Network;
use OCP::Cmd::Apply::Registry;
use OCP::Cmd::Apply::Workloads;
use OCP::ErrorLine ();
use OCP::Versions;

=head1 SYNOPSIS

    my $step = OCP::Cmd::Apply::Deploy::deploy($apply, {
        config         => $config,
        secrets        => $secrets,
        api            => $api,
        cp_name        => $cp_name,
        cp_ip          => $cp_ip,
        cp_node_ip     => $node_ip,        # optional: the node-ip the bootstrap handed
        provider       => $provider,
        ssh_key_path   => $ssh_key_path,
        deploy_step    => $deploy_step,    # step counter so messages stay ordered
    });

    # The same, as `ocp apply` runs it after the bootstrap: the same args
    # plus cp_ready, whether the bootstrap saw its control plane Ready. With
    # it false a step that must succeed stops the deploy, not the run: an
    # [!!] on STDERR, and undef back (k417).
    my $step_or_undef = OCP::Cmd::Apply::Deploy::deploy_after_bootstrap($apply, {
        %deploy_args,
        cp_ready => $bootstrap->{ready},
    });

    # robocop and the worker step, as the reconcile path runs them. robocop
    # comes first and on its own; the worker step only uses its answer:
    my $robocop = OCP::Cmd::Apply::Deploy::robocop_step($apply, $api, $config, {
        cp_ip   => $cp_ip,
        secrets => $secrets,
    });
    my @results = OCP::Cmd::Apply::Deploy::worker_step($apply, $api, $config, {
        robocop      => $robocop,
        names        => \@missing,         # omit to cover every worker
        ssh_key_path => sub { ... },       # a path, or a code ref run lazily
        cp_ip        => $cp_ip,
        secrets      => $secrets,
    });

=head1 DESCRIPTION

The "the cluster is up, now put the stack on it" half of `ocp apply`.

Sits between OCP::Cmd::Apply::Bootstrap (which produced the working api
handle) and OCP::Cmd::Apply::Health::finish (which evaluates the result).
This module is the orchestrator: it owns the order in which registry,
CoreDNS/registry.local, NFD, GPU operator, cert-manager, Cilium Gateway
and LB-IPAM come up, and it owns the CR-first worker flow that follows.

The order is forced by the dependencies, not by convention:

=over

=item *

Registry FIRST — every other component pulls images through it.

=item *

NFD NEXT — GPU operator gating reads the pci-10de label NFD writes.

=item *

The AMD GPU stack (L<OCP::Cmd::Apply::AMDGPU>) on nodes the host step marked
as AMD GPU nodes -- the marker comes with the node's registration, so no NFD.

=item *

cert-manager manifests applied + Cilium Gateway established in
parallel (cert-manager takes time to start; Gateway needs no webhook).

=item *

LB-IPAM opt-in, only when the user asked for it.

=item *

cert-manager ready + issuers created (we let it start during Gateway
+ LB-IPAM setup so the wait is hidden).

=item *

CR layer (providers, CP OCPNode) — observational, runs even
without workers. OCP's CRDs, the C<ocp-system> namespace and the cluster
object (L<OCP::Cmd::Apply::CR/ensure_cluster_object>) come before the
registry, the first step that records a hash (k480). Right after it the
control planes and their tls-san list go into the object's status
(L<OCP::Cmd::Apply::CR/record_control_planes>), and again once police2+
joined.

=item *

robocop rollout (credentials Secret + Deployment) whenever
C<robocop.enabled> -- with or without workers. Only a 404 on the
existing Deployment means there is none: a read of it that fails otherwise
fails the step with its cause before anything is written, the same
read the dry run reports as "could not be checked".

=item *

Worker OCPNodes, driven by robocop or the CLI reconcile fallback.

=back

The deploy function returns the final step counter so finish_apply
prints "Step N: Verify cluster health" with the right number.

=cut

sub deploy {
    my ($self, $args) = @_;

    my $config       = $args->{config};
    my $secrets      = $args->{secrets};
    my $api          = $args->{api};
    my $cp_name      = $args->{cp_name};
    my $cp_ip        = $args->{cp_ip};
    my $provider     = $args->{provider};
    my $ssh_key_path = $args->{ssh_key_path};
    my $deploy_step  = $args->{deploy_step} // 2;

    # OCP's CRDs, ocp-system and the cluster object before anything else
    # (k480): every hash-gated step below reads and records what it rolled
    # out in that object, and the release stamp at the end goes there too.
    # Fresh: this cluster was just bootstrapped, so .ocp/ files left in the
    # project are an earlier cluster's -- dropped, never adopted (k43).
    print "  [..] Ensuring OCP's CRDs and the cluster object...\n";
    $self->_ensure_cluster_object($api, $config, fresh => 1);

    # The first control plane is up: record it and the tls-san list a
    # control-plane join carries, the list robocop hands every control plane
    # it joins (k478). Again below once police2+ joined. A failed write is a
    # counted warning, never the end of the rollout.
    OCP::Cmd::Apply::CR::record_control_planes($self, $api, $config, $cp_ip);

    # Deploy registry (pull-through cache + local) FIRST after node Ready.
    # MUST succeed: all image pulls go through this.
    print "  [..] Setting up OCP registry (pull-through cache + local)...\n";
    $self->_setup_registry($config);
    print "  [ok] OCP registry ready\n";

    # Configure CoreDNS for registry.local
    eval {
        $self->_configure_registry_dns($cp_ip);
    };
    if (my $err = $@) {
        # STDERR with its cause (k278), not counted, as on the reconcile path;
        # in one line, without a Perl source location (k435).
        print STDERR '  [WARN] registry.local DNS setup failed: '.OCP::ErrorLine::cause_line($err)."\n";
    }

    # Deploy NFD (Node Feature Discovery) — always, detects hardware automatically.
    # This MUST succeed: GPU Operator gating depends on NFD labels, and a silent
    # NFD failure produces a "successful" cluster that has no GPU workloads.
    print "  [..] Setting up Node Feature Discovery (NFD)...\n";
    $self->_setup_nfd($config);
    print "  [ok] NFD ready\n";

    # Deploy GPU Operator if NFD detects NVIDIA GPU (pci-10de label).
    # The step's verdict is its return value (including 'skipped' for a
    # cluster with no NVIDIA card), so both apply paths close the block with
    # the same line instead of the deploy path having none at all.
    print "  [..] Checking GPU Operator...\n";
    my ($gpu_outcome, $gpu_changed) = eval { $self->_setup_gpu_operator($config) };
    if ($@) {
        # Only a real failure gets here ('skipped' is a return value), and it
        # leaves a cluster that has GPU nodes without GPU workloads. Said on
        # STDERR, counted, and the run ends non-zero (k203).
        print STDERR '  [!!] GPU Operator setup failed: '.OCP::ErrorLine::cause_line($@)."\n";
        push @{ $self->{_failed_components} }, 'GPU Operator';
    } else {
        $self->_report_component('GPU Operator', $gpu_outcome, $gpu_changed);
        # The worker step comes later; gpu_after_join checks again after the
        # worker join (k228 after skipped, k287 for an NVIDIA worker after a
        # check that ran).
        $self->{_gpu_outcome} = $gpu_outcome;
    }

    # The AMD GPU stack on nodes with the AMD marker (k251). Reports its own
    # components; what failed is counted like the GPU Operator.
    print "  [..] Checking AMD GPU stack...\n";
    push @{ $self->{_failed_components} },
        @{ OCP::Cmd::Apply::AMDGPU::step($self, $config)->{failed} };

    # Apply cert-manager manifests AFTER node is Ready (pods can be scheduled now)
    # Apply cert-manager — MUST succeed: TLS certificates depend on it.
    my $cert_manager_applied = 0;
    unless ($config->no_cert) {
        print "  [..] Applying cert-manager manifests...\n";
        $self->_apply_cert_manager();
        $cert_manager_applied = 1;
        $self->_save_deployed_hash($config, 'certmanager', OCP::Versions->get_component_version('cert_manager'));
        print "  [ok] cert-manager applied (starting in background)\n";
    }

    # Setup Cilium Gateway API (while cert-manager starts up).
    # MUST succeed: the Gateway is the entry point for all HTTP(S) traffic.
    print "  [..] Setting up Cilium Gateway API...\n";
    $self->_setup_cilium_gateway($config);
    print "  [ok] Cilium Gateway ready\n";

    # Setup LB-IPAM for bare-metal LoadBalancer support.
    # OPT-IN: set 'lbipam: true' in ocp.yaml to enable. Disabled by default
    # because the host-public-IP-as-pool + L2 announcement combo makes Cilium
    # hijack ARP for the host IP and drop all host-bound traffic (sshd,
    # kube-apiserver) that isn't a registered Service. If you need external
    # web access, enable this manually and be prepared for the tradeoffs —
    # see https://docs.cilium.io/en/stable/network/lb-ipam/
    if ($config->lbipam) {
        print "  [..] Setting up LB-IPAM (opt-in)...\n";
        eval {
            $self->_setup_lb_ipam($cp_ip, $config);
        };
        if (my $err = $@) {
            # STDERR with its cause, and counted: the run ends APPLY
            # INCOMPLETE and non-zero (k278), as the reconcile path does; in
            # one line, without a Perl source location (k435).
            print STDERR '  [!!] LB-IPAM setup failed: '.OCP::ErrorLine::cause_line($err)."\n";
            push @{ $self->{_failed_components} }, 'LB-IPAM';
        } else {
            print "  [ok] LB-IPAM ready\n";
        }
    } else {
        print "  [ok] LB-IPAM skipped (opt-in — set 'lbipam: true' in ocp.yaml if needed)\n";
    }

    # Now wait for cert-manager and create issuers (had time to start during Gateway + LB-IPAM setup)
    if ($cert_manager_applied) {
        print "  [..] Waiting for cert-manager to be ready...\n";
        $self->_wait_cert_manager_and_create_issuers($config);
        print "  [ok] cert-manager ready\n";
    }

    # CR-first worker flow:
    #   1. The CRDs are there already: _ensure_cluster_object applied them
    #      first, regardless of robocop_enabled (k480).
    #   2. Ensure OCPNodeProvider + Secret CRs for every provider referenced.
    #   3. Write CP OCPNode CR (phase=Ready, observational).
    #   4. If robocop runs in the cluster: deploy robocop -- with or without
    #      workers (robocop_step_wanted).
    #   5. Write Pending OCPNode CR for each worker pool entry.
    #   6. Workers: let a ready robocop drive them (waiting briefly for one
    #      that is still starting), else drive them from the CLI via
    #      OCP::Node.
    my $workers = $config->workers;
    print "\n";
    print "Step " . ($deploy_step + 1) . ": Ensure provider and node CRs\n";
    $self->_ensure_providers($api, $config, $secrets);
    $self->_migrate_legacy_nodes($api);
    # deploy runs right after the bootstrap, which handed its install exactly
    # this node-ip (k254), so it is both what is asked and what was handed --
    # unless the bootstrap derived one (address: private, k453): that one was
    # handed, and is not asked for in ocp.yaml.
    my $cp_node_ip = OCP::Cmd::Apply::Bootstrap::cp_node_ip($config);
    $self->_ensure_cp_ocpnode($api, {
        name           => $cp_name,
        provider       => $provider,
        host           => $cp_ip,
        node_ip        => $cp_node_ip,
        handed_node_ip => $args->{cp_node_ip} // $cp_node_ip,
    });

    # Additional control planes (police2+) join police1's embedded-etcd cluster
    # as RKE2 servers (k8). police1 was bootstrapped imperatively above and its
    # bootstrap is deliberately unchanged; these are provisioned and installed
    # through the same OCP::Node machinery workers use, which brings a
    # control-plane role up as a server-join. RKE2-only: for k3s, or a lone
    # control plane, ensure_control_plane_ocpnodes writes nothing and this is a
    # no-op. Runs before the worker step so the HA control plane exists first.
    # Gated by --only exactly like the worker step: `--only workers` neither
    # writes nor drives the join CRs, so it cannot provision a control plane.
    if (!$self->only || $self->only eq 'control-planes') {
        my @cp_crs = $self->_ensure_control_plane_ocpnodes($api, $config);
        if (@cp_crs) {
            my @cp_names = map { $_->{metadata}{name} } @cp_crs;
            print "  [..] Joining " . scalar(@cp_names)
                . " additional control plane(s) to the cluster...\n";
            my @cp_results = $self->_cli_reconcile_workers($api, $config, \@cp_names, {
                ssh_key_path => $ssh_key_path,
                cp_ip        => $cp_ip,
                secrets      => $secrets,
            });
            $self->_print_worker_status(\@cp_results, 'Control plane');
            # A control plane that did not join is an apply that did not
            # complete: counted for the exit code (k226).
            push @{ $self->{_failed_components} },
                OCP::Cmd::Apply::CR::unready_nodes($self, \@cp_results, 'control plane');
            # The ones that joined into the record (k480); unchanged, it
            # writes nothing.
            OCP::Cmd::Apply::CR::record_control_planes($self, $api, $config, $cp_ip);
        }
    }

    # robocop is a component of its own (k173): robocop.run cluster means
    # robocop runs in the cluster, so it is rolled out whether or not ocp.yaml
    # lists a worker -- it also picks up the OCPNodes `ocp node add` writes
    # later. After the control-plane joins, which the CLI drives and robocop
    # must not race, and before the workers, which it may drive. Its gate is
    # the worker gate: robocop provisions workers and nothing else, so `--only
    # control-planes` leaves it alone and `--only workers` includes it.
    # External or off, apply installs nothing (k482); a cluster an older OCP
    # turned robocop on for is kept as cluster ('legacy'), and one whose
    # Deployment could not be read fails the step ('unknown',
    # robocop_step).
    my $step = $deploy_step + 2;
    my $robocop;
    if (robocop_step_wanted($self, $api, $config) && worker_gate($self)) {
        print "\n";
        print "Step $step: Deploy robocop controller\n";
        $step++;
        $robocop = robocop_step($self, $api, $config, {
            cp_ip   => $cp_ip,
            secrets => $secrets,
        });
        # robocop.enabled is spec: a robocop that could not be rolled out
        # leaves the run short of it, as on the reconcile path (k226).
        push @{ $self->{_failed_components} }, 'robocop'
            if $robocop->{state} eq 'failed';
    }
    elsif (OCP::Cmd::Apply::CR::robocop_removal_wanted($self, $config) && worker_gate($self)) {
        # ocp.yaml says robocop does not run in the cluster: what an
        # earlier apply rolled out there is taken out (k482).
        OCP::Cmd::Apply::CR::remove_robocop($self, $api, $config);
    }

    if (@$workers && worker_gate($self)) {
        print "\n";
        print "Step $step: Deploy workers (CR-driven)\n";
        $step++;
        my @results = worker_step($self, $api, $config, {
            ssh_key_path => $ssh_key_path,
            cp_ip        => $cp_ip,
            secrets      => $secrets,
            robocop      => $robocop,
        });
        # A worker that did not come up ends the apply non-zero (k226): the
        # lab cluster's Failed worker printed its reason and exited 0.
        push @{ $self->{_failed_components} },
            OCP::Cmd::Apply::CR::unready_nodes($self, \@results);
        push @{ $self->{_failed_components} }, 'GPU Operator'
            unless gpu_after_join($self, $config, \@results);
        push @{ $self->{_failed_components} },
            OCP::Cmd::Apply::AMDGPU::after_join($self, $config, \@results);
    }

    return $step;
}

# deploy, as `ocp apply` runs it after the bootstrap (k417). A step the deploy
# cannot go on without (the registry, NFD, cert-manager, the Gateway) dies,
# and the run with it: OCP.pm's "Error: ...", exit 1, no banner. On a control
# plane the bootstrap did not see Ready ($args->{cp_ready} false) that error
# is a consequence -- the registry's pods cannot be scheduled -- and it used
# to be the last word, naming the registry instead of the node. Then the
# step's error is one [!!] on STDERR, the steps after it do not run, and
# undef comes back for the caller to go on to the single exit: APPLY
# INCOMPLETE, non-zero, the control plane named first in "Apply did not
# complete" (the bootstrap counted it). With a Ready control plane such a
# death is the step's own and stays as it was.
sub deploy_after_bootstrap {
    my ($self, $args) = @_;
    return deploy($self, $args) if $args->{cp_ready};

    my $step;
    return $step if eval { $step = deploy($self, $args); 1 };
    print STDERR '  [!!] Deploy stopped: '.OCP::ErrorLine::one_line($@)."\n";
    print STDERR "       the steps after it did not run; control plane $args->{cp_name} was not seen Ready,\n"
               . "       and they need pods scheduled on it\n";
    push @{ $self->{_failed_components} }, 'deploy steps';
    return undef;
}

# The GPU check once more after workers came up: when the one before the
# worker step found no GPU node (k228 point 2; the node-add side is k220), and
# for an NVIDIA worker after a check that ran (k287).
# Both apply paths call it with the worker step's results. Returns false when
# the check failed -- said on STDERR here, counted by the caller -- and true
# otherwise, including when there was nothing to do.
sub gpu_after_join {
    my ($self, $config, $results) = @_;

    my @joined = map { $_->{name} } grep { ($_->{phase} // '') eq 'Ready' } @{ $results // [] };
    return 1 unless @joined;

    my ($outcome, $changed) = eval {
        $self->_setup_gpu_operator_after_join($config, $self->{_gpu_outcome}, @joined)
    };
    if (my $err = $@) {
        print STDERR '  [!!] GPU Operator setup failed: '.OCP::ErrorLine::cause_line($err)."\n";
        return 0;
    }
    return 1 unless defined $outcome;    # no second check needed
    $self->_report_component('GPU Operator', $outcome, $changed);
    $self->{_gpu_outcome} = $outcome;
    return 1;
}

# Whether this run has a robocop step at all (k482): robocop.run cluster, a
# cluster an older OCP turned robocop on for ('legacy'), or one where that
# could not be told ('unknown', which the step fails). External and off have
# none: apply installs nothing for them. Both apply paths and the dry run ask
# it (OCP::Cmd::Apply::Drift).
sub robocop_step_wanted {
    my ($self, $api, $config) = @_;
    my $mode = OCP::Cmd::Apply::CR::robocop_mode($self, $api, $config);
    return ($mode eq 'cluster' || $mode eq 'legacy' || $mode eq 'unknown') ? 1 : 0;
}

# Whether --only lets the worker side run -- robocop and the worker step: no
# --only, or --only workers. Both apply paths put it in front of the same
# steps (OCP::Cmd::Apply::Drift).
sub worker_gate {
    my ($self) = @_;
    return !$self->only || $self->only eq 'workers';
}

# Make robocop run: its credentials Secret, then its Deployment, shaped for
# robocop.security_level. The one place `ocp apply` rolls robocop out, on the
# fresh deploy and on every reconcile alike (k173) -- so a cluster that got
# the Deployment without the Secret (k169) is repaired by the next apply.
#
# The Secret comes BEFORE the Deployment that mounts it: without it the pod
# sits in CreateContainerConfigError (k169). Same code as `ocp deploy-robocop`
# (OCP::Role::Cmd::RobocopCredentials); a Secret that is already current is
# left alone, so a reconcile costs no SSH read and no PIN2. When it cannot be
# written the Deployment is not rolled out either -- a pod that cannot start
# is no controller.
#
# Readiness is looked at once, not waited for: only a worker step that wants
# robocop to drive has a reason to wait, and worker_step does.
#
# Returns { state => 'ready' | 'pending' | 'failed', changed => 0|1 } --
# changed when the Secret was written or the Deployment was not there before.
# worker_step takes it as $deps->{robocop}.
sub robocop_step {
    my ($self, $api, $config, $deps) = @_;

    # No robocop: block and a Deployment that could not be read (k482): no
    # telling whether an older OCP turned robocop on here, so nothing is
    # written for it and nothing removed -- the step fails with the cause.
    if (OCP::Cmd::Apply::CR::robocop_mode($self, $api, $config) eq 'unknown') {
        print STDERR '  [!!] robocop not checked: '
            .($self->{_robocop_mode_error} // 'Deployment ocp-system/robocop could not be read')."\n";
        print STDERR "       ocp.yaml has no robocop: block; nothing was written or removed for robocop\n";
        return { state => 'failed', changed => 0 };
    }

    my $level = $config->robocop_security_level;

    print "  [..] Deploying robocop controller ($level)...\n";

    # Only a 404 is no Deployment. A read that fails otherwise said "none" too,
    # and the step reported a rollout it could not tell from a re-apply; now
    # it fails the step with its cause, before anything is written -- what
    # the dry run says a real run does (k328, k319).
    my ($had_deployment, $secret);
    my $deployed = eval {
        $had_deployment = OCP::Cmd::Apply::K8s::read_or_absent('Deployment ocp-system/robocop',
            sub { $api->get('Deployment', 'robocop', namespace => 'ocp-system') }) ? 1 : 0;
        $secret = $self->_ensure_robocop_credentials($api, $config, $deps->{secrets},
            $level, host => $deps->{cp_ip});
        $self->_ensure_robocop($api, $config);
        1;
    };
    # A failure, so STDERR -- mostly a credentials problem (refused PIN2,
    # unreadable join token) the operator has to act on.
    unless ($deployed) {
        # In one line, without a Perl source location (k435).
        print STDERR '  [!!] robocop deploy failed: '.OCP::ErrorLine::cause_line($@)."\n";
        return { state => 'failed', changed => 0 };
    }

    my $changed = (($secret // '') eq 'written' || !$had_deployment) ? 1 : 0;

    if ($self->_wait_robocop_ready($api, 0)) {
        print "  [ok] robocop ready\n";
        return { state => 'ready', changed => $changed };
    }

    # inject: the pod turns Ready only once `ocp inject-key` handed it the
    # robo key, which nothing in this run does.
    print $level eq 'inject'
        ? "  [..] robocop waits for its SSH key (security_level inject):\n"
        . "       run 'ocp inject-key' once the pod is running.\n"
        : "  [..] robocop rolled out, not ready yet\n";
    return { state => 'pending', changed => $changed };
}

# The CR-driven worker step, shared by the fresh deploy (every worker) and
# the reconcile path of an existing cluster (only the workers that have no
# OCPNode yet, k26): write the Pending OCPNodes, then let robocop drive them
# or fall back to the CLI reconcile. Returns the per-worker results
# ({ name, phase, message }).
#
# robocop is not rolled out here (k173): the caller runs robocop_step first
# and hands its answer in as $deps->{robocop}. Left out -- robocop disabled,
# or not rolled out in this run -- the CLI drives the workers.
#
# $deps->{names} limits the step to those workers; left out, it covers all
# of ocp.yaml. $deps->{ssh_key_path} is a path, or a code ref returning one:
# the reconcile path has no key in hand and obtaining it can cost a PIN2
# prompt, so it is asked for only when the CLI fallback is actually taken --
# never when robocop does the work.
#
# Who drives the workers is settled BEFORE their OCPNodes are written (k506):
# --clean_cilium_residue reaches an install the CLI runs as OCP::Node's
# switch (k406, cli_reconcile_workers), and one robocop runs only as the
# OCPNode's spec.cleanCiliumResidue (k422) -- which has to be on the OCPNode
# when robocop first sees it, since robocop starts on a Pending OCPNode at
# once. A merge patch after the write would race that install. So only the
# workers robocop brings up get the field, and only into a CRD that stores it
# (CR::unstored_clean_field): one that does not leaves their OCPNodes
# unwritten, with an [!!] on STDERR, and each worker Failed.
sub worker_step {
    my ($self, $api, $config, $deps) = @_;
    my $names   = $deps->{names};
    my $robocop = ($deps->{robocop} // {})->{state} // 'absent';

    my $robocop_ready = $robocop eq 'ready' ? 1 : 0;
    if ($robocop eq 'pending' && $config->robocop_security_level eq 'inject') {
        # A key that cannot arrive in this run is not waited for; a pod
        # injected on an earlier run was Ready in robocop_step already.
        print "  [..] robocop holds no SSH key yet: this run brings the\n"
            . "       workers up from the CLI.\n";
    } elsif ($robocop eq 'pending') {
        $robocop_ready = $self->_wait_robocop_ready($api, 60);
        if ($robocop_ready) {
            print "  [ok] robocop ready — grace period (5s)\n";
            $self->wait_seconds(5);
        } else {
            # Something that went wrong, so STDERR (k318), and counted for
            # the banner, once with the wait's own [WARN] (k378).
            print STDERR "  [WARN] robocop not ready after 60s — falling back to CLI reconcile\n";
            OCP::Cmd::Apply::CR::note_robocop_not_ready($self);
        }
    } elsif ($robocop eq 'failed') {
        print "  [..] robocop is not running: the CLI brings the workers up\n";
    }

    my $clean_field = $robocop_ready && $self->clean_cilium_residue ? 1 : 0;
    if ($clean_field) {
        if (my $why = OCP::Cmd::Apply::CR::unstored_clean_field($self, $api)) {
            my @which = step_workers($config, $names);
            print STDERR "  [!!] --clean_cilium_residue: robocop brings up worker(s) "
                . join(', ', @which) . "\n"
                . "       and reads the switch off their OCPNodes, but\n";
            print STDERR "       $_\n" for split /\n/, $why;
            print STDERR "       Their OCPNodes are NOT written, the machines are NOT set up.\n"
                . "       Run the ocp that installed the CRD, or leave out\n"
                . "       --clean_cilium_residue and reboot the machines first.\n";
            my @failed = map { {
                name    => $_,
                phase   => 'Failed',
                message => 'the OCPNode CRD does not store spec.cleanCiliumResidue',
            } } @which;
            $self->_print_worker_status(\@failed);
            return @failed;
        }
    }

    $self->_ensure_worker_ocpnodes($api, $config, $names,
        ($clean_field ? (clean_cilium_residue => 1) : ()));

    my $ssh_key_path = $deps->{ssh_key_path};
    if (!$robocop_ready && ref $ssh_key_path eq 'CODE') {
        $ssh_key_path = eval { $ssh_key_path->() };
        unless ($ssh_key_path) {
            my $why = $@ || "no usable SSH key for the cluster\n";
            my @which = step_workers($config, $names);
            print STDERR "  [!!] Bringing up worker(s) " . join(', ', @which)
                . " needs SSH access to the cluster and\n"
                . "       could not get a key for it. Their OCPNodes are written,\n"
                . "       the machines are NOT set up.\n";
            print STDERR "       $_\n" for split /\n/, $why;
            my @failed = map { {
                name    => $_,
                phase   => 'Failed',
                message => 'no SSH key for the CLI reconcile',
            } } @which;
            $self->_print_worker_status(\@failed);
            return @failed;
        }
    }

    my @results = $self->_drive_workers($api, $config, {
        robocop_ready => $robocop_ready,
        ssh_key_path  => $ssh_key_path,
        cp_ip         => $deps->{cp_ip},
        secrets       => $deps->{secrets},
        ($names ? (names => $names) : ()),
    });
    $self->_print_worker_status(\@results);
    return @results;
}

# The workers worker_step covers, by name: $names, or every worker of
# ocp.yaml.
sub step_workers {
    my ($config, $names) = @_;
    return $names ? @$names
        : map { $_->{metadata}{name} } OCP::Cmd::Apply::CR::worker_ocpnodes($config);
}

1;

__END__

=head1 SEE ALSO

L<OCP::Cmd::Apply>, L<OCP::Cmd::Apply::Bootstrap>,
L<OCP::Cmd::Apply::Health>, L<OCP::Cmd::Apply::CR>,
L<OCP::Cmd::Apply::Registry>, L<OCP::Cmd::Apply::Workloads>,
L<OCP::Cmd::Apply::Network>.

=cut
