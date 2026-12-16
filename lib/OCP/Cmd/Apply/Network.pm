package OCP::Cmd::Apply::Network;
# ABSTRACT: Cluster ingress (cert-manager + Cilium Gateway + LB-IPAM + CoreDNS)

use strict;
use warnings;

use HTTP::Tiny;
use JSON::MaybeXS ();
use YAML::XS ();

# No `use Socket` here on purpose: both places that turned a configured host
# into an address now go through OCP::Drift::resolve_address, and an import
# sitting here unused is how the second copy grows back.
use OCP::Config ();
use OCP::Corefile;
use OCP::Drift;
use OCP::ErrorLine ();
use OCP::Versions;
use OCP::Cmd::Apply::K8s;

# CoreDNS ConfigMap names per distribution. Stored here (and aliased into
# OCP::Drift) so the writer and the drift probe read the same list — a writer
# looking in "coredns" while the reader looks in "rke2-coredns-rke2-coredns"
# is exactly the silent no-op OCP::Drift's registry_dns_drift exists to catch.
our @COREDNS_CONFIGMAPS = @OCP::Drift::COREDNS_CONFIGMAPS;

=head1 SYNOPSIS

    OCP::Cmd::Apply::Network::apply_cert_manager($apply);
    my @resources = OCP::Cmd::Apply::Network::cert_manager_with_gateway_api(@manifest);
    OCP::Cmd::Apply::Network::wait_cert_manager_and_create_issuers($apply, $config);
    OCP::Cmd::Apply::Network::setup_cilium_gateway($apply, $config);
    OCP::Cmd::Apply::Network::setup_lb_ipam($apply, $node_ip, $config);
    OCP::Cmd::Apply::Network::configure_registry_dns($apply, $node_ip);

    # Pure functions (no $self):
    my $patched = OCP::Cmd::Apply::Network::corefile_with_host($corefile, $ip, 'registry.local');
    my $cleaned = OCP::Cmd::Apply::Network::corefile_drop_added_hosts($corefile, 'registry.local');
    my $has     = OCP::Cmd::Apply::Network::corefile_has_root_block($corefile);

=head1 DESCRIPTION

The bits the apply path wires up *between* the cluster being reachable and
the registry being reachable by name:

- cert-manager (downstream manifest, its controller with
  C<--enable-gateway-api>, + the issuer CRs that follow it)
- the Cilium Gateway (HTTP+HTTPS, the LB-IPAM pool that hands it an IP,
  the L2 announcement that makes the IP reachable -- or, under
  C<gateway.mode: host_network>, the labelled nodes Envoy listens on)
- the CoreDNS patch that turns registry.local into an address

The Corefile machinery is purely textual: t/39 feeds in the stock k3s and
RKE2 Corefiles and never tells C<corefile_with_host> how the cluster was
built. That is the only reason it can be tested without a real cluster. The
C<corefile_*> functions read the Corefile through L<OCP::Corefile>, the same
reading L<OCP::Drift> checks the record with.

L<OCP::Cmd::Apply> re-exports the helpers called through it as thin
forwarders, so the test surface (t/31, t/39) keeps working.

=cut

sub apply_cert_manager {
    my ($self, $version, $api) = @_;

    $api //= $self->_k8s_api;
    $version //= OCP::Versions->get_component_version('cert_manager');
    my $url = "https://github.com/cert-manager/cert-manager/releases/download/$version/cert-manager.yaml";

    # Download manifest via HTTP

    my $http = HTTP::Tiny->new(timeout => 60);
    my $response = $http->get($url);
    die "Failed to download cert-manager manifest: $response->{status} $response->{reason}\n"
        unless $response->{success};

    # Parse multi-document YAML and server-side apply each resource, the
    # controller with Gateway API support on (k451).
    my @resources = do {
        local $YAML::XS::Boolean = 'JSON::PP';
        grep { $_ && ref $_ eq 'HASH' && $_->{kind} }
            YAML::XS::Load($response->{content});
    };
    OCP::Cmd::Apply::K8s::server_side_apply($self, $api, $_)
        for cert_manager_with_gateway_api(@resources);
}

# The resources of cert-manager's release manifest, with
# --enable-gateway-api on the controller container of its Deployment (k451).
# The ACME issuers below solve HTTP-01 through a gatewayHTTPRoute on
# cilium-gateway, and cert-manager answers that solver only with the flag;
# the release manifest does not set it. Cilium always runs with Gateway API
# under OCP (its CRDs go in before Cilium), so the flag is always set. An
# =false is replaced, not kept beside it. A manifest without that Deployment
# or container dies: applying it as it came would leave every ACME order
# hanging without a word. OCP::Drift::cert_manager_gateway_api_drift reads
# the running Deployment against the same names.
sub cert_manager_with_gateway_api {
    my (@resources) = @_;

    my %c   = %OCP::Drift::CERT_MANAGER_CONTROLLER;
    my $arg = $OCP::Drift::CERT_MANAGER_GATEWAY_API_ARG;
    my ($deployment) = grep {
        $_->{kind} eq 'Deployment'
            && ($_->{metadata}{name} // '') eq $c{deployment}
            && ($_->{metadata}{namespace} // '') eq $c{namespace}
    } @resources;
    die "cert-manager manifest has no Deployment $c{namespace}/$c{deployment};"
      . " cannot set $arg\n" unless $deployment;

    my ($container) = grep { ($_->{name} // '') eq $c{container} }
        @{ $deployment->{spec}{template}{spec}{containers} // [] };
    die "cert-manager manifest: Deployment $c{namespace}/$c{deployment} has no"
      . " $c{container} container; cannot set $arg\n" unless $container;

    $container->{args} = [ (grep { !/\A\Q$arg\E(?:=|\z)/ } @{ $container->{args} // [] }), $arg ];
    return @resources;
}

# Upgrade cert-manager on a running cluster (k198). The same server-side apply
# with the same field manager as the installation -- the old Rex task ran a
# client-side `kubectl apply` on the node, which mixed field managers and put
# kubectl on a code path that has none by house rule (ADR 0007).
sub upgrade_cert_manager {
    my ($self, $api, $version) = @_;

    die "cert-manager version required\n" unless defined $version && length $version;

    print "  Applying cert-manager $version manifests...\n";
    apply_cert_manager($self, $version, $api);

    print "  Waiting for cert-manager rollout...\n";
    OCP::Cmd::Apply::K8s::poll_deployment_ready($self, $api, 'cert-manager', 'cert-manager', 300)
        or die "cert-manager deployment not ready after the upgrade to $version\n";

    return 1;
}

sub wait_cert_manager_and_create_issuers {
    my ($self, $config) = @_;

    my $api = $self->_k8s_api;

    # Poll for cert-manager deployment to become available (up to 600s)
    unless ($self->_poll_deployment_ready($api, 'cert-manager', 'cert-manager', 600)) {
        die "cert-manager deployment not ready\n";
    }

    $self->_create_cert_issuers($config);
}

sub create_cert_issuers {
    my ($self, $config) = @_;

    my $api = $self->_k8s_api;
    my $email = $config->ssl_email;

    # Wait a bit for webhook to be fully ready (timing issue)
    print "      Waiting for cert-manager webhook to stabilize...\n";
    $self->wait_seconds(5);

    # Build issuer resources
    my @issuers = (selfsigned_issuer());

    if ($email) {
        print "      Creating Let's Encrypt issuers (email: $email)...\n";
        push @issuers, acme_issuer('letsencrypt-prod',
            'https://acme-v02.api.letsencrypt.org/directory', $email);
        push @issuers, acme_issuer('letsencrypt-staging',
            'https://acme-staging-v02.api.letsencrypt.org/directory', $email);
    }

    # Server-side apply each issuer (retry for webhook readiness)
    my (@created, @failed);
    for my $issuer (@issuers) {
        my $name = $issuer->{metadata}{name};

        # cert-manager's webhook can take ~30s after the Deployment reports
        # Ready — endpoints, then admissionregistration. 15s of retries was
        # not enough on a fresh install: the first three attempts all hit
        # "no endpoints available for service cert-manager-webhook" and the
        # whole run failed. 90s with backoff is enough in practice.
        my $retries = 12;
        my $error;
        for my $attempt (1..$retries) {
            if (eval { $self->_server_side_apply($api, $issuer); 1 }) {
                push @created, $name;
                undef $error;
                last;
            }
            $error = $@;
            if ($attempt < $retries) {
                my $delay = $attempt < 4 ? 5 : 10;
                print "      Webhook not ready (attempt $attempt/$retries), retrying in ${delay}s...\n";
                $self->wait_seconds($delay);
            }
        }
        push @failed, [$name, $error] if defined $error;
    }

    # Report what actually exists, not what we intended to create. This used to
    # print the planned list unconditionally, with failures going to a warn() on
    # stderr — so a run where no issuer was created at all still announced
    # "ClusterIssuers created: selfsigned-issuer" and looked clean in the log.
    print "      ClusterIssuers created: " . join(', ', @created) . "\n" if @created;

    if (@failed) {
        for my $f (@failed) {
            my ($name, $error) = @$f;
            chomp(my $msg = $error // 'unknown error');
            print "      [FAILED] ClusterIssuer $name: $msg\n";
        }
        die "cert-manager issuers not created: "
            . join(', ', map { $_->[0] } @failed) . "\n";
    }

    unless ($email) {
        print "      (Add 'ssl: { email: your\@email.com' } to ocp.yaml for Let's Encrypt)\n";
    }
}

sub selfsigned_issuer {
    return {
        apiVersion => 'cert-manager.io/v1',
        kind       => 'ClusterIssuer',
        metadata   => { name => 'selfsigned-issuer' },
        spec       => { selfSigned => {} },
    };
}

sub acme_issuer {
    my ($name, $server, $email) = @_;
    return {
        apiVersion => 'cert-manager.io/v1',
        kind       => 'ClusterIssuer',
        metadata   => { name => $name },
        spec       => {
            acme => {
                server             => $server,
                email              => $email,
                privateKeySecretRef => { name => $name },
                solvers            => [{
                    http01 => {
                        gatewayHTTPRoute => {
                            parentRefs => [{
                                name      => 'cilium-gateway',
                                namespace => 'kube-system',
                            }],
                        },
                    },
                }],
            },
        },
    };
}

# Puts the Cilium Gateway in place and says what that took: 'deployed' (there
# was none), 'updated' (the apply changed its spec) or 'unchanged' -- the
# vocabulary of OCP::Cmd::Apply::DeployedHash::report_component.
sub setup_cilium_gateway {
    my ($self, $config) = @_;

    my $api = $self->_k8s_api;

    # Gateway API CRDs are already installed by Rexfile (before Cilium)

    my $gateway = {
        apiVersion => 'gateway.networking.k8s.io/v1',
        kind       => 'Gateway',
        metadata   => { name => 'cilium-gateway', namespace => 'kube-system' },
        spec       => {
            gatewayClassName => 'cilium',
            listeners        => [
                {
                    name     => 'http',
                    port     => 80,
                    protocol => 'HTTP',
                    allowedRoutes => { namespaces => { from => 'All' } },
                },
                {
                    name     => 'https',
                    port     => 443,
                    protocol => 'HTTPS',
                    allowedRoutes => { namespaces => { from => 'All' } },
                    tls => {
                        mode            => 'Terminate',
                        certificateRefs => [{
                            kind      => 'Secret',
                            name      => 'default-gateway-cert',
                            namespace => 'kube-system',
                        }],
                    },
                },
            ],
        },
    };

    # Gateway is a CRD (gateway.networking.k8s.io), not a core resource —
    # $api->get('Gateway', ...) fails silently because Kubernetes::REST has
    # no IO::K8s class for it. Use raw API path instead.
    my $gw_path = '/apis/gateway.networking.k8s.io/v1/namespaces/kube-system/gateways/cilium-gateway';

    # Read first, so the progress report says what this run does: it said
    # "Creating Cilium Gateway..." on every apply, over a Gateway created once
    # and never changed since (k300). Only a 404 is "there is none"; any other
    # failed read dies with its cause, which the caller reports on STDERR --
    # a Gateway nobody could read is neither missing nor up to date (k269).
    my $before = $self->_crd_get($api, $gw_path);
    print "      Creating Cilium Gateway...\n" unless $before;

    # Applied on every run all the same: the forced server-side apply is what
    # takes back a field someone else changed, and only the API server knows
    # whether the apply changed the spec. metadata.generation says so -- it
    # moves on a spec change and on nothing else (amdlab's Gateway: generation
    # 1 after six applies).
    $self->_server_side_apply($api, $gateway);
    my $after = $self->_crd_get($api, $gw_path);

    my ($was, $now) = map { ref $_ eq 'HASH' && ref $_->{metadata} eq 'HASH'
                                ? $_->{metadata}{generation} : undef } $before, $after;
    my $outcome = !$before ? 'deployed'
                : defined $was && defined $now && $was eq $now ? 'unchanged'
                : 'updated';
    print "      Cilium Gateway already deployed (up to date)\n" if $outcome eq 'unchanged';
    print "      Cilium Gateway updated (spec changed)\n"        if $outcome eq 'updated';

    # Wait for the Gateway resource to be *Accepted* by the Cilium gateway
    # controller. We deliberately do NOT wait for Programmed=True: the HTTPS
    # listener references a cert-manager Secret that won't exist yet at this
    # point, so Programmed stays False until cert-manager finishes its work
    # later. Accepted is the "controller has claimed this Gateway" signal and
    # is enough for our setup ordering.
    #
    # Not waited for when the read after the apply already says Accepted for
    # the spec as it stands -- the up-to-date run (k300). A Gateway the
    # controller never accepted, or accepted only in an earlier generation,
    # is still waited for, so skipping the wait hides nothing.
    _wait_gateway_accepted($self, $api, $gw_path) unless gateway_accepted($after);

    # gateway: { mode: host_network } (k454): no LoadBalancer address is
    # coming, Envoy listens on the labelled nodes. Say which they are.
    report_gateway_nodes($self, $api, $config)
        if $config && $config->gateway_host_network;

    return $outcome;
}

sub _wait_gateway_accepted {
    my ($self, $api, $gw_path) = @_;
    print "      Waiting for Gateway to be Accepted by Cilium...\n";
    # A read that fails is polled again like a Gateway not Accepted yet; when
    # the last one failed too, the death says its cause (k269).
    my $read_err;
    for my $i (1..30) {
        my $gw = eval { $self->_crd_get($api, $gw_path) };
        $read_err = $@;
        if (gateway_accepted($gw)) {
            print "      Gateway is accepted (Programmed will follow once cert-manager provides the Secret)\n";
            return;
        }
        $self->wait_seconds(2);
    }
    chomp $read_err if $read_err;
    die "Gateway 'cilium-gateway' did not become Accepted within 60s"
        . ($read_err ? "; the last read failed: $read_err" : '') . "\n";
}

# The nodes Envoy listens on under gateway.mode host_network (k454): those
# whose labels hold every pair of gateway.node_selector, each with its
# InternalIP -- the address an edge proxy sends the Gateway's traffic to.
# Pure, so a test needs no cluster: $nodes are the IO::K8s Node objects
# $api->list('Node') returns. Sorted by name.
sub gateway_nodes {
    my ($nodes, $selector) = @_;
    my @found;
    for my $node (@{ $nodes // [] }) {
        my $labels = $node->metadata->labels // {};
        next if grep { !defined $labels->{$_} || $labels->{$_} ne $selector->{$_} } keys %$selector;
        my $status = $node->status;
        my ($ip) = map { $_->address }
            grep { ($_->type // '') eq 'InternalIP' } @{ ($status ? $status->addresses : undef) // [] };
        push @found, { name => $node->metadata->name, address => $ip };
    }
    return [ sort { $a->{name} cmp $b->{name} } @found ];
}

# Says on STDOUT which nodes Envoy listens on. None is no error here: on a
# first apply the Gateway comes before the workers, and the labelled worker
# joins later. A Node list that fails is said on STDERR and fails nothing --
# the Gateway itself is in place.
sub report_gateway_nodes {
    my ($self, $api, $config) = @_;
    my $selector = $config->gateway_node_selector;
    my $wanted = join ', ', map { "$_=$selector->{$_}" } sort keys %$selector;

    my $list = eval {
        OCP::Cmd::Apply::K8s::read_or_absent('Nodes (for the Gateway host network)',
            sub { $api->list('Node') });
    };
    if (my $err = $@) {
        print STDERR '  [!!] Gateway host network: the nodes were not read, so which of them carry '
            . "$wanted is unknown: " . OCP::ErrorLine::cause_line($err) . "\n";
        return;
    }

    my $found = gateway_nodes($list ? $list->items : [], $selector);
    if (!@$found) {
        print "      Gateway host network: no node carries $wanted yet -- Envoy listens on 80/443 "
            . "of each node that does, once it joins\n";
        return;
    }
    print "      Gateway host network: Envoy listens on 80/443 of "
        . join(', ', map { $_->{name} . (defined $_->{address} ? " ($_->{address})" : '') } @$found)
        . "\n";
}

# Whether the Gateway $gw, as read, is Accepted by its controller: a condition
# Accepted=True, written for the generation the Gateway has now when the
# condition says which one it was written for. One from an earlier generation
# speaks for a spec that is no longer there (Gateway API conditions carry
# observedGeneration, and its conformance suite checks that a controller
# bumps it: GatewayObservedGenerationBump).
sub gateway_accepted {
    my ($gw) = @_;
    return 0 unless ref $gw eq 'HASH' && ref $gw->{status} eq 'HASH';
    my $generation = ref $gw->{metadata} eq 'HASH' ? $gw->{metadata}{generation} : undef;
    for my $cond (@{ $gw->{status}{conditions} // [] }) {
        next unless ref $cond eq 'HASH'
            && ($cond->{type} // '') eq 'Accepted' && ($cond->{status} // '') eq 'True';
        return 1 unless defined $generation && defined $cond->{observedGeneration};
        return 1 if $cond->{observedGeneration} >= $generation;
    }
    return 0;
}

#
# Build the two LB-IPAM objects OCP manages: the CiliumLoadBalancerIPPool and
# the CiliumL2AnnouncementPolicy. Pure so t/78 can assert their shape without a
# cluster.
#
# The pool range comes from network.lb_pool when the user set it; otherwise the
# node IP as a /32. That /32 is a single-node convenience — the node is the
# whole cluster — but on a multi-node cluster it hands the LoadBalancer an
# address that already belongs to a node (k127). So without a configured
# pool we build the /32 only when the cluster has exactly one node, and die
# otherwise rather than announce a node's own IP.
#
# The L2 policy takes a nodeSelector (network.l2.node_selector) so a node that
# should not announce is excluded by a capability label rather than by trying
# to spell its interface names out of a regex — which cannot tell the LAN port
# from a QSFP fabric anyway.
#
sub lb_ipam_resources {
    my ($node_ip, $config) = @_;

    my $blocks;
    if ($config && (my $configured = $config->lb_pool_blocks)) {
        $blocks = $configured;
    }
    elsif ($config && !$config->single_node) {
        die "LB-IPAM: refusing to use the node IP ($node_ip) as the pool on a "
          . "multi-node cluster — set network.lb_pool (cidr, or start+stop) in ocp.yaml\n";
    }
    else {
        $blocks = [{ cidr => "$node_ip/32" }];
    }

    my $l2_spec = {
        interfaces => $config ? $config->l2_interfaces
                              : [ @$OCP::Config::DEFAULT_L2_INTERFACES ],
        externalIPs     => JSON::MaybeXS::true,
        loadBalancerIPs => JSON::MaybeXS::true,
    };
    if ($config) {
        my $ns = $config->l2_node_selector;
        $l2_spec->{nodeSelector} = { matchLabels => $ns } if %$ns;
    }

    return [
        {
            apiVersion => 'cilium.io/v2',
            kind       => 'CiliumLoadBalancerIPPool',
            metadata   => { name => 'default-pool' },
            spec       => { blocks => $blocks },
        },
        {
            apiVersion => 'cilium.io/v2alpha1',
            kind       => 'CiliumL2AnnouncementPolicy',
            metadata   => { name => 'default-l2' },
            spec       => $l2_spec,
        },
    ];
}

sub _describe_blocks {
    my ($blocks) = @_;
    return join ', ', map {
        defined $_->{cidr} ? $_->{cidr} : "$_->{start}-$_->{stop}"
    } @$blocks;
}

sub setup_lb_ipam {
    my ($self, $node_ip, $config) = @_;

    my $api = $self->_k8s_api;

    # Name to address, through the one derivation there is. This used to be a
    # second inline inet_aton copy, and a second copy of that step is what
    # produced k19: writer and reader derived the same address separately, one
    # resolved and the other did not, and `ocp status` reported drift on a
    # correctly configured cluster forever.
    $node_ip = OCP::Drift::resolve_address($node_ip)
        // die "Cannot resolve $node_ip\n";

    # The loopback fallback stays here rather than moving into resolve_address,
    # and deliberately so. It is not name resolution: it asks the cluster for a
    # node's InternalIP, which needs the API and answers a different question —
    # "this address is useless as a load-balancer pool, what else does this node
    # have?". Folding it in would give resolve_address an API dependency, and it
    # would change what the registry.local writer and OCP::Drift's probe agree
    # on, which is the exact invariant k19 established. LB-IPAM-specific, so it
    # runs where LB-IPAM is set up.
    if ($node_ip =~ /^127\./) {
        # Only a 404 lists nothing. A list that fails otherwise dies with its
        # cause, which the caller reports as the step's failure: a cluster
        # nobody could read is no node with only a loopback address (k318).
        my $nodes = OCP::Cmd::Apply::K8s::read_or_absent("Nodes (for an address instead of $node_ip)",
            sub { $api->list('Node') });
        if ($nodes && $nodes->items && @{ $nodes->items }) {
            for my $addr (@{ $nodes->items->[0]->status->addresses || [] }) {
                if ($addr->type eq 'InternalIP' && $addr->address !~ /^127\./) {
                    print "      Using node IP " . $addr->address . " (instead of $node_ip)\n";
                    $node_ip = $addr->address;
                    last;
                }
            }
        }
        # A pool nobody outside can reach is something wrong, if not fatal:
        # a [WARN] on STDERR, counted in {_apply_warnings} so the banner
        # reads WITH WARNINGS, as the other [WARN]s of the run (k462, k415).
        if ($node_ip =~ /^127\./) {
            print STDERR "      [WARN] Only loopback IP available, LB-IPAM may not work externally\n";
            push @{ $self->{_apply_warnings} }, 'LB-IPAM loopback' if ref $self;
        }
    }

    # Build the objects now, before the long CRD wait: a multi-node cluster with
    # no configured pool must fail fast here, not after five minutes of polling.
    my $resources = lb_ipam_resources($node_ip, $config);
    print "      LB-IPAM pool: " . _describe_blocks($resources->[0]{spec}{blocks}) . "\n";

    # Wait for Cilium to serve the LB-IPAM API. In Cilium 1.19+ both
    # CiliumLoadBalancerIPPool and most BGP resources are served under v2;
    # CiliumL2AnnouncementPolicy is still v2alpha1. This matches the typed
    # classes in IO::K8s::Cilium 1.100.
    print "      Waiting for CiliumLoadBalancerIPPool API...\n";
    # A 404 is the API not served yet. A read that fails otherwise is polled
    # again too; when the last one failed, the death says its cause (k277).
    my ($crd_ready, $read_err) = (0);
    for my $i (1..30) {
        my $served = eval {
            $self->_crd_get($api, '/apis/cilium.io/v2/ciliumloadbalancerippools');
        };
        $read_err = $@;
        if ($served) {
            $crd_ready = 1;
            last;
        }
        print "      ... waiting for Cilium operator (${i}/30)\n" if $i % 5 == 0;
        $self->wait_seconds(10);
    }
    chomp $read_err if $read_err;
    die "CiliumLoadBalancerIPPool API (cilium.io/v2) not served after 300s"
        . ($read_err ? "; the last read failed: $read_err" : '') . "\n"
        unless $crd_ready;

    $self->_server_side_apply_all($api, @$resources);

    # Under gateway.mode host_network (k454) the Gateway gets no address from
    # the pool: Envoy listens on the labelled nodes, which
    # setup_cilium_gateway reported. The pool is for other Services.
    return if $config && $config->gateway_host_network;

    # Verify Gateway got an IP (raw CRD get — Gateway has no IO::K8s class)
    $self->wait_seconds(2);
    my $gw_path = '/apis/gateway.networking.k8s.io/v1/namespaces/kube-system/gateways/cilium-gateway';
    my $gw = $self->_crd_get($api, $gw_path);
    if ($gw && $gw->{status} && $gw->{status}{addresses} && @{ $gw->{status}{addresses} }) {
        print "      Gateway external IP: $gw->{status}{addresses}[0]{value}\n";
    }
}

sub configure_registry_dns {
    my ($self, $node_ip) = @_;

    my $api = $self->_k8s_api;

    # Resolve to IP if hostname. Through OCP::Drift, because `ocp status`
    # reports on this record and has to arrive at the same address from the
    # same starting value — a project whose control plane is a DNS name
    # (control_planes: host:) otherwise reads as permanently drifted.
    $node_ip = OCP::Drift::resolve_address($node_ip)
        // die "Cannot resolve $node_ip\n";

    # Get current CoreDNS ConfigMap
    my ($cm_name, $cm);
    for my $candidate (@COREDNS_CONFIGMAPS) {
        # Only a 404 is "not under this name"; a read that fails otherwise
        # dies with its cause instead of reading as "up to date" (k277).
        $cm = OCP::Cmd::Apply::K8s::read_or_absent("ConfigMap kube-system/$candidate",
            sub { $api->get('ConfigMap', $candidate, namespace => 'kube-system') });
        next unless $cm;
        $cm_name = $candidate;
        last;
    }
    # Neither name there is no record to keep, not one in place: "up to date"
    # said so. The step says this on STDERR, like any failure here (k319).
    die "found no CoreDNS ConfigMap in kube-system (tried "
        . join(', ', @COREDNS_CONFIGMAPS) . ")\n"
        unless $cm;

    # The ConfigMap CoreDNS mounts, with no Corefile in it: nothing answers
    # from it and there is no place for the record. The probe reads the same
    # ConfigMap and says the same (k348).
    my $corefile = ($cm->data // {})->{Corefile};
    die "ConfigMap kube-system/$cm_name has no Corefile key, so registry.local has no place in it\n"
        unless defined $corefile;

    # The server blocks a k3s Corefile imports from coredns-custom answer like
    # its own (k348). Read only when the Corefile imports from there, and only
    # a 404 is no snippets: a read that fails otherwise dies with its cause.
    my $files = {};
    if (OCP::Drift::corefile_imports_custom($corefile)) {
        my $custom = OCP::Cmd::Apply::K8s::read_or_absent(
            "ConfigMap kube-system/$OCP::Drift::COREDNS_CUSTOM_CONFIGMAP",
            sub { $api->get('ConfigMap', $OCP::Drift::COREDNS_CUSTOM_CONFIGMAP, namespace => 'kube-system') });
        $files = OCP::Drift::coredns_custom_files($custom ? $custom->data : undef);
    }

    # The record goes into the root block only (ADR 0016, 0022). A server
    # block of its own for the name, or for a zone above it, answers in the
    # root block's place and shadows its record: that block is where the name
    # resolves from, and the one OCP::Drift's probe reads too (k338) -- a
    # snippet from coredns-custom as well, which ocp apply does not write
    # over (k348). Mapping the name to this node is up to date; anything else
    # is not ours to fix.
    my $answers = OCP::Corefile->new(text => $corefile, imports => $files);
    my $block   = $answers->block_for('registry.local');
    my $ours    = $block && $block->{root} && !defined $block->{file};

    # Two server blocks with the same key are a Corefile CoreDNS rejects
    # ("already defined"): a record written into either one resolves from
    # neither. ocp apply adds and removes no server block, so it writes
    # nothing and says so; the probe says the same (k440).
    if (my $twice = $answers->doubled_key) {
        die "ConfigMap kube-system/$cm_name: CoreDNS rejects its Corefile, as it "
          . OCP::Drift::corefile_key_twice($twice)
          . ' (' . OCP::Drift::corefile_rejected() . "); ocp apply leaves it as it is\n";
    }

    # Where the record does not go into the root block, the Corefile stays as
    # it is: a server block in it that runs the hosts plugin twice, any block,
    # stays one CoreDNS rejects. The probe says so too (k393).
    if (!$ours and my $twice = $answers->doubled_hosts_block) {
        die _hosts_twice_error($cm_name, $twice, 0, $answers);
    }
    if ($block && !$ours) {
        my $at = $answers->address_of('registry.local');
        return 0 if defined $at && $at eq $node_ip;
        die "ConfigMap kube-system/$cm_name: registry.local is answered by the "
          . OCP::Drift::corefile_block_name($block) . ', which '
          . (defined $at ? "maps it to $at" : 'has no record for it')
          . '; ' . OCP::Drift::corefile_shadow_tail($corefile) . "\n";
    }
    # corefile_with_host leaves a Corefile with no server block for the root
    # zone as it is, with no place for the record, and unchanged read as
    # "up to date" (k328). The step says this on STDERR, like any failure here.
    die "ConfigMap kube-system/$cm_name: its Corefile has no server block for the "
      . "root zone (.), so registry.local has no place in it\n"
        unless corefile_has_root_block($corefile);
    my $patched  = corefile_with_host($corefile, $node_ip, 'registry.local');

    # corefile_with_host takes out the hosts block an older OCP added, and
    # only that. A root block that still runs the plugin twice is a Corefile
    # CoreDNS rejects, record or not; the probe says so too (k348). So is any
    # other block that does, snippets included (k393).
    my $result = OCP::Corefile->new(text => $patched, imports => $files);
    if (my $twice = $result->doubled_hosts_block) {
        die _hosts_twice_error($cm_name, $twice, 1, $result);
    }

    # Already resolves to this node
    return 0 if $patched eq $corefile;

    # Patch the ConfigMap via server-side apply
    $self->_server_side_apply($api, {
        apiVersion => 'v1',
        kind       => 'ConfigMap',
        metadata   => { name => $cm_name, namespace => 'kube-system' },
        data       => { Corefile => $patched },
    });

    print "  [ok] CoreDNS configured for registry.local -> $node_ip\n";
    return 1;
}

# What configure_registry_dns dies with over a server block that runs the
# hosts plugin twice, named as OCP::Drift's probe names it (k393). When an
# override snippet the block imports ($corefile's imported_hosts_count) holds
# one of them, it points at coredns-custom, as the probe's manual step does
# (k439, k505).
sub _hosts_twice_error {
    my ($cm_name, $block, $writes, $corefile) = @_;
    my ($where, $tail) = OCP::Drift::corefile_hosts_twice($block, $writes);
    my $snippets = $corefile->imported_hosts_count($block)
        ? " (counting the snippets it imports from ConfigMap kube-system/$OCP::Drift::COREDNS_CUSTOM_CONFIGMAP)"
        : '';
    return "ConfigMap kube-system/$cm_name: its Corefile's $where runs the hosts plugin more than once$snippets,"
        . ' which CoreDNS rejects (' . OCP::Drift::corefile_rejected() . "); $tail\n";
}

#
# Point a name at an address in a Corefile.
#
# CoreDNS allows the hosts plugin only once per server block — a second one
# and it rejects the Corefile with "plugin/hosts: this plugin can only be
# used once per Server Block": a running CoreDNS keeps its previous config, a
# restarted one does not start, taking cluster DNS down with it. k3s ships a
# Corefile whose root block already runs hosts for /etc/coredns/NodeHosts (a
# file k3s' own controller owns and rewrites), RKE2's has no hosts plugin at
# all. So the record goes *into* an existing hosts block as an inline entry,
# and only a Corefile without one gets a block of its own.
#
sub corefile_with_host {
    my ($corefile, $ip, $hostname) = @_;

    # A cluster bootstrapped by an older OCP carries the block that broke it.
    # Take that back out first: the record inside it would otherwise read as
    # "already configured" and re-running apply would leave CoreDNS down.
    $corefile = corefile_drop_added_hosts($corefile, $hostname);

    # Lines and the brace depth at the start of each (OCP::Corefile)
    my $parsed = OCP::Corefile->new(text => $corefile);
    my @lines  = @{ $parsed->lines };
    my @depth  = @{ $parsed->depth };

    my $root = $parsed->root_block or return $corefile;
    my ($from, $to) = @{$root}{qw(from to)};

    # Already listed somewhere in the block: only the address may need fixing
    my $listed = $parsed->record_index($root, $hostname);
    if (defined $listed) {
        my ($address, @names) = $parsed->record($lines[$listed]);
        return $corefile if $address eq $ip;
        my ($indent) = $lines[$listed] =~ /^(\s*)/;
        $lines[$listed] = $indent . join ' ', $ip, @names;
        return join "\n", @lines;
    }

    # One indentation step, as this Corefile writes it
    my $indent = '    ';
    for my $i ($from + 1 .. $to - 1) {
        next unless $depth[$i] == 1 && $lines[$i] =~ /^(\s+)\S/;
        $indent = $1;
        last;
    }

    # Merge into the hosts plugin the distribution already runs
    for my $i ($from + 1 .. $to) {
        next unless $depth[$i] == 1;
        my ($args, $open) = $lines[$i] =~ /^\s*hosts\b([^{]*?)\s*(\{?)\s*$/;
        next unless defined $args;

        if ($open) {
            my $inner = ($i < $#lines && $lines[$i + 1] =~ /^(\s+)\S/) ? $1 : "$indent$indent";
            splice @lines, $i + 1, 0, "$inner$ip $hostname";
        }
        else {
            # "hosts FILE" without a config block — wrap it around the entry,
            # adding no option that would change what the plugin already does
            splice @lines, $i, 1,
                "${indent}hosts$args {",
                "$indent$indent$ip $hostname",
                "$indent}";
        }
        return join "\n", @lines;
    }

    # No hosts plugin in this block: add one, in front of the first plugin
    # that has an opinion about names, or last if there is none
    my $at = $to;
    for my $i ($from + 1 .. $to - 1) {
        next unless $depth[$i] == 1 && $lines[$i] =~ /^\s*(?:ready|kubernetes)\b/;
        $at = $i;
        last;
    }

    splice @lines, $at, 0,
        "${indent}hosts {",
        "$indent$indent$ip $hostname",
        "$indent${indent}fallthrough",
        "$indent}";

    return join "\n", @lines;
}

=method corefile_with_host

    my $patched = corefile_with_host($corefile, $ip, 'registry.local');

Pure function: takes the Corefile text, an address and a name and returns the
Corefile with a hosts record mapping the name to the address in its root
(C<.>) server block. It touches no other block.

The hosts block an older OCP added next to the distribution's own is taken out
first (L</corefile_drop_added_hosts>). Then, in this order:

=over

=item *

The root block already lists the name in a hosts record: only the address is
corrected, in place; the text comes back as it is when it already matches.

=item *

The root block runs the hosts plugin (k3s does, for C</etc/coredns/NodeHosts>):
the record is added to it as an inline entry. A bare C<hosts FILE> line is
wrapped around the entry, adding no option.

=item *

The root block has no hosts plugin (RKE2): a C<hosts> block with the record and
C<fallthrough> is added in front of the first C<ready> or C<kubernetes> plugin,
or last when there is none.

=back

A Corefile with no root server block comes back unchanged, see
L</corefile_has_root_block>. The Corefile is read as given, without the files
an C<import> reads.

=cut

#
# Undo the block an older OCP added: a hosts plugin that names no file and
# lists the record OCP itself writes. Only ever when the block is a duplicate,
# so a Corefile CoreDNS is happy with is never touched — and never the last
# hosts plugin standing, which is the distribution's own.
#
# OCP::Corefile does it, because the drift probe asks whether this repair is
# enough (k348).
sub corefile_drop_added_hosts {
    my ($corefile, $hostname) = @_;
    return OCP::Corefile->new(text => $corefile)->without_added_hosts($hostname);
}

=method corefile_drop_added_hosts

    my $cleaned = corefile_drop_added_hosts($corefile, 'registry.local');

Pure function: the Corefile without the hosts block an older OCP added to the
root block, a C<hosts { ... }> that names no file and lists the name. Only
while the root block runs the hosts plugin more than once, which CoreDNS
rejects, and never the last one standing, which is the distribution's own. The
text comes back as it is otherwise. L<OCP::Corefile/without_added_hosts> does
the work, so the drift probe can ask whether this repair is enough.

=cut

# Whether $corefile has a server block for the root zone, the block
# corefile_with_host puts a record in (k328).
sub corefile_has_root_block {
    my ($corefile) = @_;
    return OCP::Corefile->new(text => $corefile)->root_block ? 1 : 0;
}

=method corefile_has_root_block

    my $has = corefile_has_root_block($corefile);

Pure function: true (1) when the Corefile has a server block for the root zone
on the cluster's port (plain DNS, port 53), the block L</corefile_with_host>
puts the record in; false (0) otherwise. C<configure_registry_dns> asks it
before patching and dies on a false answer, since C<corefile_with_host> leaves such a
Corefile unchanged.

=cut

1;

__END__

=head1 SEE ALSO

L<OCP::Cmd::Apply>, L<OCP::Corefile>, L<OCP::Drift>, L<OCP::Versions>.

=cut
