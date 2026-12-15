package OCP::Cmd::Status;
# ABSTRACT: Show cluster status

use Moo;
use MooX::Cmd;
use MooX::Options;
use JSON::MaybeXS ();
use Scalar::Util ();

use OCP;
use OCP::Choices;
use OCP::ClusterObject;
use OCP::Config;
use OCP::Drift;
use OCP::ErrorLine ();
use OCP::Kubernetes;
use OCP::Provider;
use OCP::Robocop::Manifest ();
use OCP::Secrets;
use OCP::Versions;

with 'OCP::Role::Cmd';

=opt json

    --json

Print one canonical JSON document on STDOUT instead of the text report;
diagnostics go to STDERR.  See L</JSON OUTPUT>.

=cut

option json => (
    is  => 'ro',
    doc => 'Print the status as canonical JSON on STDOUT (diagnostics on STDERR, no timestamps)',
);

# What status reads of ocp.yaml, the same for the text and the --json form,
# declared as its spec_paths: OCP::Role::Cmd refuses their lines, validate()'s
# own, before the report begins (k400). Before, each accessor refused where it
# was reached, and network: foo stopped the drift check with "Cannot detect
# drift: network: must be a mapping" under a report half printed (k394).
#
# The summary reads the name, the distribution and its version (kubernetes),
# the first control plane's provider and server_type, the count of control
# planes and every pool's name, provider and machines (nodes, an ssh pool's
# host: _pool_machines). The drift check reads the first control plane as
# cluster_status does and the bootstrap key's path for the host probes (ssh:,
# rex_prober, the paths cluster_ssh_key reads): first_control_plane_spec_paths
# (k401). It reads every other control plane's public_ip, host and name too
# (spec_drift, the host probes), so those are declared at [*], which holds
# the first one's; and the pod network (network.pod_cidr) and Cilium's values
# for its remedy (cilium:).
#
# Read around on purpose, so not declared (t/400's %READS_AROUND): gpu:, the
# AMD allocation a bad gpu.amd.allocation turns into one WARNING line while
# status exits 0 (t/252-status-amd-gpu.t:332-334,
# t/258-status-json-amd-gpu.t:342-348, t/379-section-shapes.t's "ocp status,
# a gpu.amd.allocation it refuses"); and nocert, the cert-manager probe's
# skip_if, which a bad value turns into a check that could not be made while
# the rest of the report runs, exit 0 (k332, t/332-status-switch-and-host-pool.t
# claim 1).
sub spec_paths {
    my ($self) = @_;
    return (
        'name', 'kubernetes',
        $self->first_control_plane_spec_paths,
        'control_planes[*]',
        map({ "control_planes[*].$_" } qw( public_ip host name )),
        'control_planes[1].server_type',
        'workers', 'workers[*]',
        map({ "workers[*].$_" } qw( name provider nodes host )),
        'network', 'network.pod_cidr', 'cilium',
    );
}

sub execute {
    my ($self, $args, $chain) = @_;

    my $file = $self->ocp->config;

    unless (-f $file) {
        die "Config file '$file' not found. Run 'ocp init' first.\n";
    }

    my $config = OCP::Config->new(file => $file);

    return $self->_execute_json($config, $file) if $self->json;

    print "Cluster: ", $config->name, "\n";
    print "Config:  $file\n";
    print "\n";

    # Spec summary
    my $cps = $config->control_planes;
    my @workers = @{$config->workers};

    print "=== Spec ===\n";
    # Show what would actually be installed, not the word 'latest' — an unpinned
    # version means the manifest decides, and that is a concrete number.
    my $dist = $config->distribution;
    my $dist_version = $config->version
        || OCP::Versions->get_component_version($dist)
        || 'latest';
    print "Distribution: $dist $dist_version\n";

    my $cp_count = scalar @$cps;
    my $cp_provider = $cps->[0]{provider} || 'hetzner';
    my $cp_type     = $cps->[0]{server_type};
    print "Control Planes: $cp_count (",
          join(', ', ($cp_type ? $cp_type : ()), $cp_provider), ")\n";

    for my $pool (@workers) {
        my $nodes = $self->_pool_machines($pool);
        my $provider = $pool->{provider} // 'ssh';
        print "Workers ($pool->{name}): $nodes ($provider)\n";
    }
    if (my $gpu = $self->_install_time_gpu($config)) {
        printf "GPU, set at install: toolkit %s, amd.integrated %s\n",
            map { $_ ? 'true' : 'false' } @$gpu{qw( toolkit amd_integrated )};
        print "  a joined worker takes a change only when joined again, a control plane never\n";
    }
    print "\n";

    # Live status via the Kubernetes API (typed client)
    unless ($config->cluster_exists) {
        print "=== Status ===\n";
        print "No cluster deployed yet. Run 'ocp apply' to deploy.\n";
        return 0;
    }

    print "=== Status ===\n";
    print "Cluster exists (kubeconfig.yaml found)\n\n";

    # The key, kubeconfig.yaml, the client and one GET /version (k399); a key
    # problem stops the command there, in OCP::Secrets' words (k382). What
    # went wrong and why goes to STDERR (k257); the report on STDOUT ends
    # where it got to, the API case on the kubeconfig hint a good run ends on.
    my ($api, $why) = $self->cluster_api(optional => 1);
    unless ($api) {
        unless (defined $why) {
            $self->_say_error(OCP::Secrets->no_kubeconfig_refusal);
            return 1;
        }
        # A client that cannot be built, or an API that does not answer: one
        # line, naming the server when there is one (k384, k395).
        $self->_say_error($why);
        print "\nKubeconfig available. Export with: ocp kubeconfig -e\n";
        return 1;
    }

    # The OCP::Kubernetes cluster_api built the client in, not a second one.
    my $k8s = $self->{_cluster_kubernetes};

    # A list that fails after the check is one line too: an API error names
    # the server, what became of the request and why (k384, k387).
    my $nodes = eval { $k8s->list_nodes };
    if (!$nodes || $@) {
        my $error = $@ || 'Unknown Kubernetes API error';
        my $line  = $self->cluster_api_error($k8s, $error) // OCP::ErrorLine::one_line($error);
        $self->_say_error($line);
        print "\nKubeconfig available. Export with: ocp kubeconfig -e\n";
        return 1;
    }
    my @nodes = @$nodes;

    print 'OCP release: '.$self->_ocp_release_text($self->_cluster_release($k8s->api))."\n\n";

    unless (@nodes) {
        print "No nodes found in cluster.\n";
        return 0;
    }

    # Show nodes
    printf "%-20s %-10s %-20s %-16s %s\n",
        'NAME', 'STATUS', 'ROLES', 'VERSION', 'INTERNAL-IP';
    print "-" x 80, "\n";

    for my $node (@nodes) {
        my $name = $k8s->node_name($node);
        my $version = $k8s->node_version($node);
        my $ready = $k8s->node_ready($node) ? 'Ready' : 'NotReady';
        my $roles = $k8s->node_roles($node);
        my $internal_ip = $k8s->node_internal_ip($node);

        printf "%-20s %-10s %-20s %-16s %s\n",
            $name, $ready, $roles, $version, $internal_ip;
    }

    # GPU Status. NVIDIA nodes are counted by allocatable (k270), capacity
    # beside it where the two differ; AMD nodes (k252) follow in a block of
    # their own, and a cluster without one prints exactly what it printed
    # before and reads nothing more.
    my $gpu_nodes = $k8s->gpu_nodes;
    my @amd_nodes = grep { $self->_amd_gpu_node($_) } @nodes;
    if (@$gpu_nodes || @amd_nodes) {
        print "\n=== GPU Status ===\n";
        for my $gnode (@$gpu_nodes) {
            print '  '.$k8s->node_name($gnode).': '.$self->_nvidia_gpu_count($k8s, $gnode)."\n";
        }
        $self->_print_amd_gpu($config, $k8s, \@amd_nodes) if @amd_nodes;
    }

    # Hetzner servers the provider no longer has (k486): part of the report,
    # one line each; a lookup that failed goes to STDERR, never as missing.
    my @missing = $self->_missing_server_lines($config, $k8s->api);
    if (@missing) {
        print "\n=== Missing servers ===\n";
        print "$_\n" for @missing;
    }

    # Drift between what ocp.yaml/the version manifest say and what runs.
    #
    # rex_prober adds OCP::Drift's SSH-side detection (host residue no API query
    # can see). It is non-prompting and returns undef when no key is at hand, so
    # this stays as read-only and interaction-free as the rest of the command --
    # an unreachable host or a missing key degrades to "not checked", never a
    # prompt and never a failure of `ocp status`.
    my ($drift, $drift_error) = $self->_detect_drift($config, $k8s);

    if (@$drift) {
        print "\n=== Drift ===\n";
        print "$_\n" for $self->_drift_lines($drift);

        # A check that could not be made found no drift: not counted (k262).
        my @found   = grep { !$self->_drift_unknown($_) } @$drift;
        my $fixable = grep { $self->_drift_fixable($_) } @found;
        print "\n$fixable of ", scalar(@found),
              " can be reconciled automatically: run 'ocp apply'.\n" if $fixable;
    }

    print "\n";
    print "Kubeconfig: ocp kubeconfig -e\n";

    return defined $drift_error ? 1 : 0;
}

# The --json form of the report. Same data as the text form, one object, and
# nothing else on STDOUT; whatever went wrong is told on STDERR as well. The
# AMD GPU block (k252) is the amd_gpu object (k258), there only when the
# cluster has an AMD node.
sub _execute_json {
    my ($self, $config, $file) = @_;

    my @workers = @{ $config->workers };
    my $cps     = $config->control_planes;
    my $dist    = $config->distribution;

    my %out = (
        cluster  => $config->name,
        config   => $file,
        deployed => JSON::MaybeXS::false(),
        nodes    => [],
        drift    => [],
        spec     => {
            distribution  => $dist,
            version       => ($config->version || OCP::Versions->get_component_version($dist) || 'latest'),
            control_planes => {
                count       => scalar(@$cps),
                provider    => ($cps->[0]{provider} || 'hetzner'),
                server_type => $cps->[0]{server_type},
            },
            workers => [ map {
                +{
                    name     => $_->{name},
                    provider => ($_->{provider} // 'ssh'),
                    nodes    => $self->_pool_machines($_) + 0,
                }
            } @workers ],
        },
    );
    if (my $gpu = $self->_install_time_gpu($config)) {
        $out{spec}{gpu} = { map {
            $_ => ($gpu->{$_} ? JSON::MaybeXS::true() : JSON::MaybeXS::false())
        } keys %$gpu };
    }

    my $exit = $self->_collect_json($config, \%out);

    print JSON::MaybeXS->new(canonical => 1, pretty => 1)->encode(\%out);
    return $exit;
}

sub _collect_json {
    my ($self, $config, $out) = @_;

    return 0 unless $config->cluster_exists;
    $out->{deployed} = JSON::MaybeXS::true();

    # As the text form: the key, kubeconfig.yaml, the client and one GET
    # /version (k399); a client that cannot be built, an API that does not
    # answer, and a list that fails after it are each one line (k395).
    my ($api, $why) = $self->cluster_api(optional => 1);
    unless ($api) {
        # $why is undef in one case only: no kubeconfig.yaml when cluster_api
        # looks, gone since cluster_exists saw it. A key problem dies inside
        # cluster_api in OCP::Secrets' words (k382), a client or API failure
        # is $why. STDERR is the text form's refusal, the error field the same
        # words as one line, without its label -- OCP::ErrorLine::json_error,
        # as ocp health and OCP.pm's renderer fill theirs (k395) -- and errors
        # the same words one entry per line (k431).
        unless (defined $why) {
            my $refusal = OCP::Secrets->no_kubeconfig_refusal;
            $self->_set_json_error($out, $refusal);
            $self->_say_error($refusal);
            return 1;
        }
        $self->_set_json_error($out, $why);
        $self->_say_error($out->{error});
        return 1;
    }

    my $k8s   = $self->{_cluster_kubernetes};
    my $nodes = eval { $k8s->list_nodes };
    if (!$nodes || $@) {
        my $error = $@ || 'Unknown Kubernetes API error';
        $self->_set_json_error($out, $self->cluster_api_error($k8s, $error) // $error);
        $self->_say_error($out->{error});
        return 1;
    }

    # gpu is nvidia.com/gpu allocatable since k270 (it was capacity before);
    # gpu_capacity stands beside it, null on a node without one.
    $out->{nodes} = [ sort { $a->{name} cmp $b->{name} } map {
        my $gpu_capacity = $k8s->node_gpu_capacity($_);
        +{
            name         => $k8s->node_name($_),
            ready        => ($k8s->node_ready($_) ? JSON::MaybeXS::true() : JSON::MaybeXS::false()),
            roles        => $k8s->node_roles($_),
            version      => $k8s->node_version($_),
            internal_ip  => $k8s->node_internal_ip($_),
            gpu          => ($k8s->node_gpu_count($_) // 0) + 0,
            gpu_capacity => (defined $gpu_capacity ? $gpu_capacity + 0 : undef),
        }
    } @$nodes ];

    $out->{ocp_release} = $self->_cluster_release($k8s->api);

    my @amd_nodes = grep { $self->_amd_gpu_node($_) } @$nodes;
    $out->{amd_gpu} = $self->_amd_gpu_json($config, $k8s, \@amd_nodes) if @amd_nodes;

    # The text form's missing-server section (k486), there whenever the API
    # answered: [] when no server is missing. A node that could not be
    # checked is not in it -- its WARNING is on STDERR, as in the text form.
    $out->{missing_servers} = [ map {
        +{
            name      => $_->{name},
            role      => $_->{role},
            provider  => $_->{provider},
            server_id => $_->{server_id},
        }
    } sort { $a->{name} cmp $b->{name} } @{ $self->_missing_server_entries($config, $k8s->api) } ];

    my ($drift, $drift_error) = $self->_detect_drift($config, $k8s);

    $out->{drift} = [ sort { $a->{component} cmp $b->{component} || $a->{message} cmp $b->{message} } map {
        +{
            kind        => $_->{kind},
            component   => $_->{component} // $_->{label} // '',
            expected    => $_->{expected},
            actual      => $_->{actual},
            message     => $_->{message} // '',
            manual_step => $_->{manual_step},
            fixable     => ($self->_drift_fixable($_) ? JSON::MaybeXS::true() : JSON::MaybeXS::false()),
        }
    } @$drift ];

    # The exit and the error field of a cluster that cannot be read: the
    # object is the report as far as it got, error says what it is missing.
    if (defined $drift_error) {
        $self->_set_json_error($out, $drift_error, 'Cannot detect drift: ');
        return 1;
    }

    return 0;
}

#
# The OCP release the cluster records (k480)
#

# The cluster object's reader, a seam for the tests.
sub _cluster_object {
    my ($self, $api) = @_;
    return OCP::ClusterObject->new(api => $api);
}

# The OCP release rolled out, from the cluster object (OCPCluster
# ocp-system/cluster, status.release.ocpVersion), the same for both forms:
# { state, version }. OCP::ClusterObject->recorded_release answers three
# states, never merged: recorded; absent, no object (a 404 -- a cluster
# deployed before k480, or one whose CRD is not there yet: the next ocp apply
# creates both); unstamped, an object without a stamp (an apply that did not
# finish, or is still running). The fourth, unknown, is the read that failed
# -- its cause on STDERR once, the exit code left alone, as for the AMD
# reads. version is null unless recorded.
sub _ocp_release {
    my ($self, $api) = @_;
    my $release = eval { $self->_cluster_object($api)->recorded_release };
    if (my $err = $@) {
        print STDERR 'WARNING: Cannot read the OCP release: '.OCP::ErrorLine::cause_line($err)."\n";
        return { state => 'unknown', version => undef };
    }
    return $release;
}

# _ocp_release plus how the recorded release stands to this ocp's (k487):
# same, older, newer or invalid (OCP::Versions->release_relation), undef
# unless a release is recorded. Status only says it; it never refuses on it
# and leaves the exit code alone.
sub _cluster_release {
    my ($self, $api) = @_;
    my $release = $self->_ocp_release($api);
    return { %$release, relation => $release->{state} eq 'recorded'
        ? OCP::Versions->release_relation($release->{version})
        : undef };
}

# The text form's words for _cluster_release.
sub _ocp_release_text {
    my ($self, $release) = @_;
    my $object = "$OCP::ClusterObject::KIND $OCP::ClusterObject::NAMESPACE/$OCP::ClusterObject::NAME";
    return $release->{state} eq 'recorded' ? $self->_recorded_release_text($release)
         : $release->{state} eq 'absent'
             ? "not recorded yet: the cluster has no $object, which the next 'ocp apply' creates"
         : $release->{state} eq 'unstamped'
             ? "not recorded yet: the last 'ocp apply' did not finish, or is still running"
         : 'unknown (read failed, see STDERR)';
}

# A recorded release with its relation to this ocp: the same release is the
# version alone, as before k487.
sub _recorded_release_text {
    my ($self, $release) = @_;
    my ($version, $relation) = @$release{qw( version relation )};
    my $image = $OCP::VERSION;
    return $relation eq 'same'  ? $version
         : $relation eq 'older' ? $version.", older than this ocp ($image): run 'ocp update'"
         : $relation eq 'newer'
             ? $version.", newer than this ocp ($image): use "
               .$OCP::Robocop::Manifest::IMAGE_REPO.':'.$version
         : "'".$version."', not a release this ocp can compare (this ocp: $image)";
}

# k431: the error of the --json object, twice: error, the message as one line
# a script reads as one string (k395), and errors, the same message one entry
# per line, so a refusal written over several lines -- a list below it --
# keeps its layout for a human reading the JSON. The two always come
# together. $prefix goes in front of the one line and the first entry.
sub _set_json_error {
    my ($self, $out, $err, $prefix) = @_;
    $prefix //= '';
    my @lines = @{ OCP::ErrorLine::json_errors($err) };
    $lines[0] = $prefix.$lines[0];
    $out->{error}  = $prefix.OCP::ErrorLine::json_error($err);
    $out->{errors} = \@lines;
    return;
}

# k430: a refusal on STDERR says it as every other command does, through the
# one renderer in OCP.pm (ADR 0031): "Error:" and the message, a label the
# message brings of its own (OCP::Secrets' "ERROR:") taken off first. It
# said "ERROR:" here alone. Never --verbose's raw form: these are lines
# already, and raw would print them without the label.
sub _say_error {
    my ($self, $msg) = @_;
    $msg .= "\n" unless $msg =~ /\n\z/;
    OCP::_report_error($msg, 0, 0);
    return;
}

# gpu.toolkit and gpu.amd.integrated, { toolkit, amd_integrated } as 0/1, for
# the Spec line of both forms (k359): they are set at a node's install, so the
# running cluster has the values its nodes joined under, not necessarily these
# -- a joined worker takes a change only when it is joined again, a control
# plane never (police1 installs once, when the cluster is built). undef where
# there is nothing to say: under gpu.enabled false (no node gets either), and
# before the cluster is deployed (no node has joined). A value OCP::Config
# refuses leaves it out too, its line once on STDERR as for gpu.amd.allocation;
# the report goes on.
sub _install_time_gpu {
    my ($self, $config) = @_;
    return undef unless $config->cluster_exists;
    my $gpu = eval {
        $config->gpu_enabled
            ? { toolkit => $config->gpu_toolkit, amd_integrated => $config->gpu_amd_integrated }
            : 0;
    };
    return $gpu || undef if defined $gpu;
    print STDERR 'WARNING: '.OCP::ErrorLine::one_line($@)
        ."; the GPU settings set at install are left out of the Spec\n";
    return undef;
}

# How many machines a worker pool has, for both forms: the workers ocp apply
# makes of it (worker_ocpnodes). An ssh pool names them (k322): a nodes:
# list, else host: for one. A host-only pool read 0 here, where apply makes it
# one worker (k332). Any other pool counts them, nodes: N, and one without
# nodes: is one machine; its host: is not read. Without nodes: it read 0
# here, or a count: that apply does not read at all (k339).
sub _pool_machines {
    my ($self, $pool) = @_;
    my $nodes = $pool->{nodes};
    return scalar @$nodes if ref $nodes eq 'ARRAY';
    my $ssh = ($pool->{provider} // 'ssh') eq 'ssh';
    return 1 if $ssh && $pool->{host};
    return $nodes // ($ssh ? 0 : 1);
}

# OCP::Drift's entries, the same for both forms, and the cause when detection
# itself died (undef when it did not). A die used to read as an empty list:
# no drift, exit 0, nothing on STDERR (k262). Now the cause goes to STDERR
# and the list holds one entry of kind error -- the shape OCP::Drift gives a
# probe it could not read (k256, k268) -- so both forms say drift unknown,
# never none.
sub _detect_drift {
    my ($self, $config, $k8s) = @_;

    my $drift = eval {
        OCP::Drift->new(
            config     => $config,
            api        => $k8s->api,
            rex_prober => $self->rex_prober($config),
            cert_prober => $self->cert_prober,
        )->detect;
    };
    return ($drift, undef) if ref $drift eq 'ARRAY';

    # An API error is its one line, without a source location (k395).
    my $err    = $@;
    my $reason = $err ? OCP::ErrorLine::user_line($err) // "$err"
                      : 'OCP::Drift->detect returned no list';
    chomp $reason;
    print STDERR 'WARNING: Cannot detect drift: '.$reason."\n";
    return ([ {
        kind      => 'error',
        component => 'drift',
        label     => 'Drift detection',
        expected  => undef,
        actual    => undef,
        message   => 'Drift detection: could not complete, drift unknown: '.$reason,
        remedy    => undef,
    } ], $reason);
}

# A drift entry that is a check OCP::Drift could not make, not a finding.
sub _drift_unknown {
    my ($self, $entry) = @_;
    return ($entry->{kind} // '') eq 'error';
}

# A drift entry `ocp apply` closes, for the text count and --json's fixable
# alike (k312). Counting remedies alone left out every entry whose message
# says "ocp apply updates it". The rule is OCP::Drift's apply_closes, the one
# `ocp apply --dry-run` draws between what a real run acts on and what it
# only reports (k188), so the two commands count the same entries (k313).
sub _drift_fixable {
    my ($self, $entry) = @_;
    return OCP::Drift->apply_closes($entry);
}

# The drift section's lines. A check that could not be made reads as `ocp
# apply` words it (k267): "could not be checked", then the message with its
# cause -- never as a plain [drift] finding.
sub _drift_lines {
    my ($self, $drift) = @_;
    return map {
        $self->_drift_unknown($_)
            ? '  [drift] could not be checked: '.$_->{message}
            : OCP::Drift->format_lines([ $_ ])
    } @$drift;
}

#
# Servers gone at the provider (k486)
#

# The phases in which an OCPNode stands on a server it was built on. Pending
# and Provisioning have none yet, Terminating is on its way out; a Failed
# node has one only when it recorded a providerId (_server_expected).
my %BUILT_PHASES = map { $_ => 1 } qw( Installing Joining Ready );

# The phases ocp node rebuild takes a node in: OCP::Node's @REBUILD_PHASES,
# named here because OCP::Node loads Rex and ocp status must not (t/391,
# t/395). t/486-ocpnode-names.t holds _rebuild_offered to
# OCP::Node->rebuild_refusal.
my %REBUILD_PHASES = map { $_ => 1 } qw( Ready Failed );

# The missing-server section's lines, one per OCPNode whose Hetzner server
# the provider no longer has. robocop does no monitoring and ocp status only
# reports (k486): nothing is changed, and the line names the ways out there
# are (_missing_server_line). One provider lookup per Hetzner node
# -- by its ocp-cluster/ocp-node labels, OCP::Provider::Hetzner's
# server_exists, the lookup create_server keeps itself idempotent with --, so
# the first control plane counts too, whose OCPNode records no providerId.
# ssh and local nodes are not looked up at all. Whatever could not be checked
# is said on STDERR with its cause, never as missing; the report goes on and
# the exit code is left alone, as for the other reads of this command.
sub _missing_server_lines {
    my ($self, $config, $api) = @_;
    my $missing = $self->_missing_server_entries($config, $api);
    return unless @$missing;

    # The workers the next ocp apply creates again once their OCPNode is gone
    # (OCP::Config::pool_workers): an apply on a cluster that exists builds
    # the missing workers of ocp.yaml's pools, and no control plane.
    my %pool_worker = map { $_->{name} => 1 } $config->pool_workers;
    my $first       = $config->control_plane_node_name(0);
    return map { $self->_missing_server_line($_, $pool_worker{ $_->{name} }, $first) } @$missing;
}

# The missing servers both forms report, after STDERR said what could not be
# checked.
sub _missing_server_entries {
    my ($self, $config, $api) = @_;
    my ($missing, $unchecked) = $self->_missing_servers($config, $api);
    $self->_say_unchecked_servers($unchecked);
    return $missing;
}

# One missing server, and the ways out (k486, maintainer decision
# 2026-12-15). The first control plane $first has none in OCP: every node
# joins through it, ocp node rebuild refuses it (k511), and neither ocp apply
# nor ocp node add builds it again. Any other node: ocp node rebuild where it
# takes the node (_rebuild_offered; the server is gone, so it deletes none),
# and ocp node rm. After that a worker of ocp.yaml's pools ($pool_worker)
# comes back with the next ocp apply; a control plane only through ocp node
# add, as an apply on a cluster that exists builds no control plane; any
# other worker (one ocp node add made) is removed for good.
sub _missing_server_line {
    my ($self, $m, $pool_worker, $first) = @_;
    my $name = $m->{name};
    my $line = '  '.$name.' ('.$m->{role}.'): its Hetzner server'
        .(defined $m->{server_id} ? ' '.$m->{server_id} : '')
        .' no longer exists at provider '.$m->{provider};
    return $line.'; ocp cannot build the first control plane again yet'
        if $name eq $first;
    $line .= $self->_rebuild_offered($m->{node}, $first)
        ? '; build it again: ocp node rebuild '.$name.', or'
        : ';';
    return $line.' remove it: ocp node rm '.$name
        .', then ocp node add '.$name.' --role control-plane --provider '.$m->{provider}
        .' builds it again (ocp apply does not)'
        if $m->{role} eq 'control-plane';
    return $line.($pool_worker
        ? ' remove it: ocp node rm '.$name.', and the next ocp apply creates it again'
        : ' remove it for good: ocp node rm '.$name);
}

# Whether ocp node rebuild takes the OCPNode $node, as far as its object
# says: OCP::Node->rebuild_refusal's rule (not observational, phase Ready or
# Failed), and not the first control plane $first, which every node joins
# through and rebuild refuses (k511). Another control plane is rebuilt when
# the cluster has a Ready one beside it; rebuild says so when it has not.
sub _rebuild_offered {
    my ($self, $node, $first) = @_;
    return 0 if ($node->{metadata}{name} // '') eq $first;
    return 0 if (($node->{metadata}{annotations} // {})->{'ocp.internal/synthetic'} // '') eq 'true';
    return $REBUILD_PHASES{ ($node->{status} // {})->{phase} // 'Pending' } ? 1 : 0;
}

# One WARNING per cause, naming every node it kept from being checked: a
# token the API refuses fails every lookup of its provider the same way.
sub _say_unchecked_servers {
    my ($self, $unchecked) = @_;
    my (@order, %nodes);
    for my $u (@$unchecked) {
        push @order, $u->{why} unless $nodes{ $u->{why} };
        push @{ $nodes{ $u->{why} } }, $u->{name};
    }
    print STDERR 'WARNING: Cannot check whether the Hetzner server of '
        .join(', ', @{ $nodes{$_} }).' still exists: '.$_."\n" for @order;
    return;
}

# ([ { name, role, provider, server_id, node } ], [ { name, why } ]): the
# nodes whose server is gone (node: the OCPNode), and the ones that could
# not be checked.
sub _missing_servers {
    my ($self, $config, $api) = @_;

    my @nodes = grep { $self->_server_expected($_) } $self->_status_ocpnodes($api);
    return ([], []) unless @nodes;

    my @providers = $self->provider_crs($api, unread => \my $unread);
    if (defined $unread) {
        return ([], [ map { +{ name => $_->{metadata}{name}, why => $unread } } @nodes ]);
    }
    my %provider = map { $_->{metadata}{name} => $_ } @providers;

    my (%adapter, @missing, @unchecked);
    for my $node (@nodes) {
        my $name   = $node->{metadata}{name};
        my $status = $node->{status} // {};
        my $id     = $status->{providerId};
        $id = undef unless defined $id && length $id;
        my $ref    = $node->{spec}{providerRef};
        next unless defined $ref && length $ref;

        # A provider that is gone says nothing of its type: a node that
        # recorded a server id stood on a cloud server, as ocp node rm reads
        # it; any other is left alone.
        my $cr = $provider{$ref};
        unless ($cr) {
            push @unchecked, { name => $name, why => "its OCPNodeProvider $ref does not exist" }
                if defined $id;
            next;
        }
        next unless ($cr->{spec}{type} // 'hetzner') eq 'hetzner';

        $adapter{$ref} //= $self->_server_provider($config, $api, $cr);
        my ($prov, $why) = @{ $adapter{$ref} };
        unless ($prov) {
            push @unchecked, { name => $name, why => $why };
            next;
        }

        my $server = eval { $prov->server_exists($name) };
        if (my $err = $@) {
            push @unchecked, { name => $name, why => OCP::ErrorLine::cause_line($err) };
            next;
        }
        push @missing, {
            name      => $name,
            role      => $node->{spec}{role} // 'worker',
            provider  => $ref,
            server_id => $id,
            node      => $node,
        } unless $server;
    }
    return (\@missing, \@unchecked);
}

# An OCPNode that stands on a server: built (Installing, Joining, Ready), or
# Failed with a providerId it recorded.
sub _server_expected {
    my ($self, $node) = @_;
    my $status = $node->{status} // {};
    my $phase  = $status->{phase} // '';
    return 1 if $BUILT_PHASES{$phase};
    return $phase eq 'Failed' && defined $status->{providerId} && length $status->{providerId} ? 1 : 0;
}

# The OCPNodes as plain hashes. No OCPNode CRD (a 404) is none -- the drift
# section names the CRD; any other failed list is said on STDERR, and none
# is checked.
sub _status_ocpnodes {
    my ($self, $api) = @_;
    my $list = eval { $api->list('OCPNode', namespace => 'ocp-system') };
    if (my $err = $@) {
        return if OCP::ErrorLine::api_status_is($err, 404);
        print STDERR 'WARNING: Cannot check whether the Hetzner servers of the cluster still exist: '
            .'could not list OCPNode in ocp-system: '.OCP::ErrorLine::cause_line($err)."\n";
        return;
    }
    my $items = $self->_dig($list, 'items');
    return map { ref $_ eq 'HASH' ? $_ : $api->k8s->object_to_struct($_) }
           @{ ref $items eq 'ARRAY' ? $items : [] };
}

# [ the Hetzner adapter of an OCPNodeProvider CR ], or [ undef, why ]. The
# token as ocp node rm takes it: the CR's Secret, else OCP::Provider->local_token.
sub _server_provider {
    my ($self, $config, $api, $cr) = @_;
    my $prov = eval {
        OCP::Provider->from_cr($cr, k8s => $api, OCP::Provider->local_token($cr,
            sub { OCP::Secrets->new(project_dir => $config->project_dir) }));
    };
    return [ $prov ] if $prov;
    return [ undef, 'provider '.$cr->{metadata}{name}.': '
        .OCP::ErrorLine::cause_line($@ || 'no adapter') ];
}

#
# AMD GPU nodes in the GPU section (k252; design spec 2026-10-31, section 6)
#

# A node with an AMD GPU: the host step's marker label, or amd.com/gpu on the
# node at all (a node labelled by hand or before k249). Under DRA allocatable
# is 0 and only the marker is left; whether a count is real is the count
# line's business, not this test's.
sub _amd_gpu_node {
    my ($self, $node) = @_;
    return 1 if ($self->_node_labels($node)->{$OCP::Config::AMD_GPU_PRESENT_LABEL} // '') eq 'true';
    return 1 if $self->_amd_gpu_quantity($node, 'allocatable');
    return 1 if $self->_amd_gpu_quantity($node, 'capacity');
    return 0;
}

sub _print_amd_gpu {
    my ($self, $config, $k8s, $nodes) = @_;

    my $default = $self->_amd_gpu_default_allocation($config);
    for my $node (@$nodes) {
        print '  '.$k8s->node_name($node).": AMD GPU\n";
        print '    '.$OCP::Config::AMD_GPU_RESOURCE.': '.$self->_amd_gpu_count($node)."\n";
        print '    gfx target:  '.$self->_amd_gpu_gfx_targets($node)."\n";
        print '    allocation:  '.$self->_amd_gpu_allocation($node, $default)."\n";
    }

    my $api = $k8s->api;
    print '  '.$_."\n" for $self->_amd_gpu_slice_lines($api);

    print "  AMD DaemonSets:\n";
    for my $role (sort keys %OCP::Drift::AMD_GPU_DAEMONSETS) {
        my $ds = $OCP::Drift::AMD_GPU_DAEMONSETS{$role};
        print '    '.$ds->{namespace}.'/'.$ds->{name}
            .($role eq 'dra' ? ' [experimental]' : '')
            .': '.$self->_amd_gpu_daemonset($api, $ds)."\n";
    }
}

# The same block as the amd_gpu object of --json (k258), read in the same
# order, so STDERR tells a failed read in the same order too. Counts are
# numbers; what could not be read is null, never a guess.
sub _amd_gpu_json {
    my ($self, $config, $k8s, $nodes) = @_;

    my $default = $self->_amd_gpu_default_allocation($config);
    my @nodes = sort { $a->{name} cmp $b->{name} } map {
        my ($allocation, $source) = $self->_amd_gpu_effective_allocation($_, $default);
        my $capacity = $self->_amd_gpu_quantity($_, 'capacity');
        my %targets  = map { $_->[0] => 1 } $self->_amd_gpu_gfx_target_labels($_);
        +{
            name              => $k8s->node_name($_),
            allocatable       => ($self->_amd_gpu_quantity($_, 'allocatable') // 0) + 0,
            capacity          => (defined $capacity ? $capacity + 0 : undef),
            gfx_targets       => [ sort keys %targets ],
            allocation        => $allocation,
            allocation_source => $source,
        }
    } @$nodes;

    my $api    = $k8s->api;
    my $slices = $self->_amd_gpu_slices($api);
    my %daemonsets;
    for my $role (sort keys %OCP::Drift::AMD_GPU_DAEMONSETS) {
        my $ds = $OCP::Drift::AMD_GPU_DAEMONSETS{$role};
        $daemonsets{$role} = {
            namespace => $ds->{namespace},
            name      => $ds->{name},
            %{ $self->_amd_gpu_daemonset_status($api, $ds) },
        };
    }

    return {
        nodes           => \@nodes,
        resource_slices => $slices,
        daemonsets      => \%daemonsets,
    };
}

# Allocatable is the count: it is what the scheduler hands out. Capacity
# stands beside it only, because the kubelet keeps it after a device plugin
# unregisters (seen live 2026-10-31) -- capacity never says the plugin runs.
sub _amd_gpu_count {
    my ($self, $node) = @_;
    my $allocatable = $self->_amd_gpu_quantity($node, 'allocatable') // 0;
    my $capacity    = $self->_amd_gpu_quantity($node, 'capacity');
    my $count = $allocatable.' allocatable';
    return $count unless defined $capacity;
    return $count.' (capacity '.$capacity.')' if $capacity eq $allocatable;
    return $count.$self->_stale_gpu_capacity($capacity);
}

# The NVIDIA line counts allocatable the same way (k270). Where capacity
# agrees it is the line of before, so a healthy node prints what it always
# did; where it does not, the count says allocatable and capacity stands
# beside it with the AMD line's reason.
sub _nvidia_gpu_count {
    my ($self, $k8s, $node) = @_;
    my $allocatable = $k8s->node_gpu_count($node);
    my $capacity    = $k8s->node_gpu_capacity($node);
    my $count = sprintf '%dx NVIDIA GPU', $allocatable;
    return $count if !defined $capacity || $capacity eq $allocatable;
    return $count.' allocatable'.$self->_stale_gpu_capacity($capacity);
}

sub _stale_gpu_capacity {
    my ($self, $capacity) = @_;
    return ' (capacity '.$capacity.': stale after a device plugin unregisters,'
        .' or unhealthy devices; only allocatable schedules)';
}

sub _amd_gpu_quantity {
    my ($self, $node, $field) = @_;
    my $resources = $self->_dig($node, 'status', $field);
    return ref $resources eq 'HASH' ? $resources->{$OCP::Config::AMD_GPU_RESOURCE} : undef;
}

# Both forms the host step writes: one target as the label's value, several
# as one label per target (key plus ".<gfx>") valued with the count. As
# [ target, count ] pairs, count undef for the one-label form.
sub _amd_gpu_gfx_target_labels {
    my ($self, $node) = @_;
    my $labels = $self->_node_labels($node);
    my $key    = $OCP::Config::AMD_GPU_GFX_TARGET_LABEL;
    return (
        (defined $labels->{$key} && length $labels->{$key} ? [ $labels->{$key}, undef ] : ()),
        (map { [ substr($_, length($key) + 1), $labels->{$_} ] }
            sort grep { index($_, $key.'.') == 0 } keys %$labels),
    );
}

sub _amd_gpu_gfx_targets {
    my ($self, $node) = @_;
    my @targets = map { defined $_->[1] ? $_->[1].'x '.$_->[0] : $_->[0] }
        $self->_amd_gpu_gfx_target_labels($node);
    return @targets ? join(', ', @targets) : 'not labelled';
}

# The node's override label wins, else gpu.amd.allocation: the value, undef
# when ocp.yaml holds one OCP::Config refuses, and where it came from
# (node-label or config).
sub _amd_gpu_effective_allocation {
    my ($self, $node, $default) = @_;
    my $value = $self->_node_labels($node)->{$OCP::Config::AMD_GPU_ALLOCATION_LABEL};
    return defined $value ? ($value, 'node-label') : ($default, 'config');
}

# The line names where the allocation comes from. A label value OCP does not
# know is shown as it is and said to be unknown -- what the stack's affinity
# terms make of it is theirs to decide.
sub _amd_gpu_allocation {
    my ($self, $node, $default) = @_;
    my ($value, $from) = $self->_amd_gpu_effective_allocation($node, $default);
    my $source = $from eq 'node-label'
        ? 'node label '.$OCP::Config::AMD_GPU_ALLOCATION_LABEL
        : 'cluster default gpu.amd.allocation';
    return 'unknown (gpu.amd.allocation is invalid, see STDERR)' unless defined $value;

    my @known = @OCP::Config::GPU_AMD_ALLOCATIONS;
    return (length $value ? $value : "''")
        .($value eq 'dra' ? ' [experimental]' : '')
        .' ('.$source
        .(grep({ $_ eq $value } @known) ? '' : '; not one of '.OCP::Choices::or_list(@known))
        .')';
}

# gpu.amd.allocation, or undef when ocp.yaml holds a value OCP::Config
# refuses. The reason goes to STDERR once and the report goes on: a read-only
# command that died on a typo would hide everything else it can tell. The
# reason is one line by OCP::ErrorLine (k363): a location in the middle of it
# goes too, not only one at its end.
sub _amd_gpu_default_allocation {
    my ($self, $config) = @_;
    my $allocation = eval { $config->gpu_amd_allocation };
    return $allocation if defined $allocation;
    print STDERR 'WARNING: '.OCP::ErrorLine::one_line($@).'; AMD nodes without their own '
        .$OCP::Config::AMD_GPU_ALLOCATION_LABEL." label show their allocation as unknown\n";
    return undef;
}

# The header line, then one line per node.
sub _amd_gpu_slice_lines {
    my ($self, $api) = @_;
    my $head = 'AMD DRA ResourceSlices (driver '.$OCP::Config::AMD_GPU_DRA_DRIVER.') [experimental]:';

    my $slices = $self->_amd_gpu_slices($api);
    return $head." not served (this cluster's API has no resource.k8s.io/v1)"
        if $slices->{state} eq 'not-served';
    return $head.' unknown (read failed, see STDERR)' if $slices->{state} eq 'unknown';

    my $devices = $slices->{devices};
    return $head.' none published' unless %$devices;
    return $head, map {
        '  '.$_.': '.$devices->{$_}.($devices->{$_} == 1 ? ' device' : ' devices')
    } sort keys %$devices;
}

# The devices per node and the state of the read: served, not-served (a 404
# on the list: the cluster has no resource.k8s.io/v1, a state and not a
# fault, so there are none) or unknown (the read failed, said on STDERR, and
# devices is undef -- not known, not none).
sub _amd_gpu_slices {
    my ($self, $api) = @_;
    my $list = eval { $api->list('ResourceSlice') };
    if (my $err = $@) {
        return { state => 'not-served', devices => {} } if OCP::ErrorLine::api_status_is($err, 404);
        $self->_amd_gpu_read_failed('ResourceSlices', $err);
        return { state => 'unknown', devices => undef };
    }
    return { state => 'served', devices => $self->_amd_gpu_slice_devices($list->items) };
}

# Devices per node over the slices of AMD's driver. A pool republishes under
# a higher generation and only the newest one counts (the scheduler ignores
# the rest), so a slice of the old generation still listed is not added.
sub _amd_gpu_slice_devices {
    my ($self, $slices) = @_;
    my @ours = grep { ($self->_dig($_, qw(spec driver)) // '') eq $OCP::Config::AMD_GPU_DRA_DRIVER } @$slices;

    my %newest;
    for my $slice (@ours) {
        my $pool = $self->_dig($slice, qw(spec pool name)) // '';
        my $gen  = $self->_dig($slice, qw(spec pool generation)) // 0;
        $newest{$pool} = $gen if !defined $newest{$pool} || $gen > $newest{$pool};
    }

    my %devices;
    for my $slice (@ours) {
        my $pool = $self->_dig($slice, qw(spec pool name)) // '';
        next if ($self->_dig($slice, qw(spec pool generation)) // 0) < $newest{$pool};
        my $node = $self->_dig($slice, qw(spec nodeName)) // $pool;
        my $list = $self->_dig($slice, qw(spec devices));
        $devices{$node} += ref $list eq 'ARRAY' ? scalar @$list : 0;
    }
    return \%devices;
}

sub _amd_gpu_daemonset {
    my ($self, $api, $ds) = @_;
    my $status = $self->_amd_gpu_daemonset_status($api, $ds);
    return 'not deployed' if $status->{state} eq 'not-deployed';
    return 'unknown (read failed, see STDERR)' if $status->{state} eq 'unknown';
    return $status->{ready}.'/'.$status->{desired}.' ready';
}

# ready/desired of one DaemonSet of %OCP::Drift::AMD_GPU_DAEMONSETS and its
# state: ready (every desired pod is, 0 of 0 included), partial,
# not-deployed or unknown (the read failed, said on STDERR). The stack exists
# only where an AMD card and gpu.enabled are, and gpu.amd picks which of the
# four run: one that is not there is not deployed, not a fault. ready and
# desired are undef unless the DaemonSet was read.
sub _amd_gpu_daemonset_status {
    my ($self, $api, $ds) = @_;
    my $object = eval {
        $api->get('DaemonSet', name => $ds->{name}, namespace => $ds->{namespace});
    };
    if (my $err = $@) {
        return { state => 'not-deployed', ready => undef, desired => undef } if OCP::ErrorLine::api_status_is($err, 404);
        $self->_amd_gpu_read_failed('DaemonSet '.$ds->{namespace}.'/'.$ds->{name}, $err);
        return { state => 'unknown', ready => undef, desired => undef };
    }
    my $ready   = ($self->_dig($object, qw(status numberReady)) // 0) + 0;
    my $desired = ($self->_dig($object, qw(status desiredNumberScheduled)) // 0) + 0;
    return { state => ($ready >= $desired ? 'ready' : 'partial'), ready => $ready, desired => $desired };
}

sub _amd_gpu_read_failed {
    my ($self, $what, $err) = @_;
    my $reason = "$err";
    chomp $reason;
    print STDERR 'WARNING: Cannot read '.$what.': '.$reason."\n";
}

sub _node_labels {
    my ($self, $node) = @_;
    my $labels = $self->_dig($node, qw(metadata labels));
    return ref $labels eq 'HASH' ? $labels : {};
}

# A field of a node, DaemonSet or ResourceSlice, whether the api handed over
# IO::K8s objects or plain hashes -- the way OCP::Kubernetes reads nodes.
sub _dig {
    my ($self, $value, @path) = @_;
    for my $part (@path) {
        return undef unless defined $value;
        if (ref $value eq 'HASH') {
            $value = $value->{$part};
        } elsif (Scalar::Util::blessed($value) && $value->can($part)) {
            $value = $value->$part;
        } else {
            return undef;
        }
    }
    return $value;
}

1;

__END__

=synopsis

    ocp status

=description

C<ocp status> is the read-only inspection command for a project.  It prints
the spec summary (cluster name, distribution + pinned version, control planes,
worker pools) from C<ocp.yaml> and, when the cluster has been deployed, the
live state from the Kubernetes API: node name, Ready/NotReady, role labels,
kubelet version, InternalIP, the GPUs each node can hand out, the Hetzner
nodes whose server is gone at the provider (L</MISSING SERVERS>) and any
L<OCP::Drift> entries that the spec or version manifest disagree with.
A worker pool shows how many machines it has, in both forms, as many as
C<ocp apply> makes workers of: an ssh pool the ones it names, its C<nodes:>
list or its one C<host:> (earlier builds showed 0 for a pool with C<host:>),
any other pool its C<nodes:> count, and one machine without C<nodes:>
(earlier builds showed 0 there, or the pool's C<count:>, which C<ocp apply>
does not read).

If C<ocp.yaml> is missing the command dies with a hint to run C<ocp init>.
Before the report begins, both forms check what they read of F<ocp.yaml> --
the cluster's name, C<kubernetes>, the control planes, the worker pools,
C<network>, C<network.pod_cidr>, C<cilium> and C<ssh> -- and refuse with
L<OCP::Config/validate>'s lines for them, all at once, exit 1; C<--json>
prints that refusal as its one JSON error object
(L<OCP::Role::Cmd/refuse_spec_errors>).  Earlier builds began the
report and stopped where a bad value was read, a C<network: foo> as
C<Cannot detect drift>.  A bad key status does not read holds no report up;
nor does a bad C<gpu.amd.allocation> or C<nocert>, which it reads around as
described below.
If the cluster has never been deployed the spec section is printed and the
status section says so.  The kubeconfig is read through L<OCP::Secrets>, so
the C<.ocp/age.key> must be present for the live-status section to render.
When the API cannot be reached, the report on STDOUT stops there, the error
and its diagnosis go to STDERR, and the exit code is 1.  A kubeconfig that
cannot be decrypted is a key problem, not a missing cluster: it dies in
L<OCP::Role::Cmd/cluster_api> in L<OCP::Secrets>' words, before any
request, and the command ends through the error renderer of L<OCP> -- the
message on STDERR, the exit code 1, and the report on STDOUT ends at the line
C<Cluster exists (kubeconfig.yaml found)>.  An API server that does not answer, or answers with an
error status, is one line naming the server from the kubeconfig, what became
of the request and why (L<OCP::Role::Cmd/cluster_api>); a kubeconfig no
client can be built from is one C<Error:> line too:

    Error: The cluster API at https://10.0.0.1:6443 could not be reached: Can't connect to 10.0.0.1:6443 (Connection refused)
    Error: The cluster API at https://10.0.0.1:6443 refused the credentials in the kubeconfig (401 Unauthorized)

The label is C<Error:>, as every other command says a refusal on STDERR
(L<OCP>'s error renderer); earlier builds said C<ERROR:> here alone.

Earlier builds printed the client's error as it came, Perl source locations
included, under C<WARNING: Cannot connect to cluster API>.

Below C<Cluster exists> comes the OCP release the cluster records, read from
the cluster object C<OCPCluster> C<ocp-system/cluster>
(L<OCP::ClusterObject>), not from a local file:

    OCP release: 0.123
    OCP release: not recorded yet: the cluster has no OCPCluster ocp-system/cluster, which the next 'ocp apply' creates
    OCP release: not recorded yet: the last 'ocp apply' did not finish, or is still running
    OCP release: unknown (read failed, see STDERR)

A recorded release that is not this ocp's says how it stands to it (k487),
the same release stays the version alone:

    OCP release: 0.001, older than this ocp (0.002): run 'ocp update'
    OCP release: 0.003, newer than this ocp (0.002): use raudssus/ocp:0.003
    OCP release: '0.2.0', not a release this ocp can compare (this ocp: 0.002)

C<ocp status> only says it: it runs and exits as for the same release.  The
image named is that of the cluster's release, its repository from
L<OCP::Robocop::Manifest>.  What C<ocp apply> and C<ocp update> do with each
is theirs to say.

A cluster deployed before the object existed reads as the second line until
its next C<ocp apply>; its drift section lists the missing C<OCPCluster CRD>
too, which that apply installs and the count of what C<ocp apply> closes
includes.  A read that fails is one C<WARNING: Cannot read the OCP release:
...> line on STDERR and leaves the exit code alone.

The command never modifies cluster state.  Every drift entry is listed,
followed by the count of those C<ocp apply> closes:

    5 of 8 can be reconciled automatically: run 'ocp apply'.

An entry counts when C<ocp apply> carries a C<remedy> for it, when it is
C<self_healing> (C<ocp apply> re-applies that manifest anyway: NFD, the GPU
stack, the GPU Operator CRDs, OCP's own CRDs) or when it is of kind
C<missing> (C<ocp apply> deploys it) -- L<OCP::Drift/apply_closes>.  The rest
is report only: C<ocp apply> names it and leaves it, among them a
distribution upgrade, a moved address, the pod CIDR, a CRD newer than this
C<ocp>, and a GPU Operator off its pin where the GPU step of C<ocp apply>
skips the cluster (C<gpu.enabled: false>, or no node NFD labelled NVIDIA),
whose line under it says so.  These are the entries
C<ocp apply --dry-run> counts as "a real run would act on" and as "reported
only".  Earlier builds counted only the entries with a C<remedy>.
A check L<OCP::Drift> could not make (an entry of kind C<error>: an RBAC
denial, an apiserver 5xx) is listed as C<could not be checked> with its
cause, and is not counted as drift:

    [drift] could not be checked: Worker host probes: could not list OCPNode in ocp-system, drift unknown: 403 ...

So is the check that reads a switch F<ocp.yaml> sets to neither true nor
false: C<nocert: no> leaves the cert-manager check undecided, and its line
from L<OCP::Config/validate> goes to STDERR once.  The rest of the report
runs and the exit code stays 0, as for any check that could not be made:

    [drift] could not be checked: cert-manager: ocp.yaml does not say whether to check it, drift unknown: nocert: must be true or false, not 'no'; write nocert: false

When drift detection itself dies, the cause goes to STDERR
(C<WARNING: Cannot detect drift: ...>), the drift section says that drift
could not be determined, and the exit code is 1:

    [drift] could not be checked: Drift detection: could not complete, drift unknown: ...

=head1 GPU SECTION

NVIDIA nodes, i.e. nodes with an C<nvidia.com/gpu> allocatable or capacity,
are listed with their C<nvidia.com/gpu> allocatable, the count the scheduler
hands out:

    police2: 1x NVIDIA GPU
    police3: 0x NVIDIA GPU allocatable (capacity 1: stale after a device plugin unregisters, or unhealthy devices; only allocatable schedules)

Capacity is named beside it only where the two differ: the kubelet keeps
capacity after the device plugin unregisters, so a node whose plugin is gone
shows 0 allocatable and its capacity, not a usable GPU.  Below them comes
every AMD GPU node, i.e. a node with the marker label
C<ocp.internal/amd-gpu.present=true> or an C<amd.com/gpu> resource:

=over 4

=item * C<amd.com/gpu> allocatable.  Capacity is shown beside it only: the
kubelet keeps capacity after a device plugin unregisters, so capacity never
says that the plugin runs.

=item * its gfx target, from C<ocp.internal/amd-gpu.gfx-target> or, on a node
with several targets, from one C<ocp.internal/amd-gpu.gfx-target.E<lt>gfxE<gt>>
label per target with its count;

=item * its effective allocation and where it comes from: the node label
C<ocp.internal/amd-gpu.allocation> if set, else C<gpu.amd.allocation>.

=back

Then the devices per node in the ResourceSlices of driver C<gpu.amd.com>
(C<resource.k8s.io/v1>), and ready/desired of the AMD DaemonSets named in
C<%OCP::Drift::AMD_GPU_DAEMONSETS>.  DRA is marked C<[experimental]>.  A
DaemonSet that does not exist is "not deployed", a cluster that does not
serve C<resource.k8s.io/v1> says so; a read that fails shows "unknown" in the
report and the API error on STDERR.  A cluster without an AMD node prints the
section as before and reads none of these objects.  C<--json> carries the
same as its C<amd_gpu> object, see L</JSON OUTPUT>.

=head1 MISSING SERVERS

Nothing watches for a Hetzner server that vanished -- deleted in the Hetzner
console, by another tool or by hand -- not even robocop.  C<ocp status>
looks, and prints one line per node it finds without its server under
C<=== Missing servers ===>, after the GPU section and before the drift
section.  The section is there only when there is such a node, and not at all
when the cluster has no nodes ("No nodes found in cluster").  It only reports:
nothing is changed, and the exit code is left alone.

The nodes looked at are the C<OCPNode>s of C<ocp-system> that stand on a
server: those in phase C<Installing>, C<Joining> or C<Ready>, and a C<Failed>
one only when it recorded a C<status.providerId>.  A node in C<Pending>,
C<Provisioning> or C<Terminating> has no server to ask for.  The provider is
the node's C<spec.providerRef>, an C<OCPNodeProvider> of type C<hetzner> (a CR
without a type counts as one); C<ssh> and C<local> nodes are not looked up at
all.  The first control plane is looked at too, although its C<OCPNode>
records no C<status.providerId>.  Each lookup is one call to
L<OCP::Provider::Hetzner/server_exists> -- the server is found by its
C<ocp-cluster> and C<ocp-node> labels, as C<create_server> finds it -- with the
token C<ocp node rm> uses: the provider CR's Secret, else the one in
F<secrets.yaml>.

A line names the node, its role, the server id (left out where the C<OCPNode>
recorded none, as for the first control plane) and the C<OCPNodeProvider>, and
then the ways out, which depend on the node:

    === Missing servers ===
      worker-1 (worker): its Hetzner server 12345678 no longer exists at provider hetzner-default; build it again: ocp node rebuild worker-1, or remove it: ocp node rm worker-1, and the next ocp apply creates it again
      gpu-1 (worker): its Hetzner server 12345679 no longer exists at provider hetzner-default; build it again: ocp node rebuild gpu-1, or remove it for good: ocp node rm gpu-1
      police2 (control-plane): its Hetzner server 12345680 no longer exists at provider hetzner-default; build it again: ocp node rebuild police2, or remove it: ocp node rm police2, then ocp node add police2 --role control-plane --provider hetzner-default builds it again (ocp apply does not)
      police1 (control-plane): its Hetzner server no longer exists at provider hetzner-default; ocp cannot build the first control plane again yet

=over 4

=item * C<build it again: ocp node rebuild NAME, or> is there where
C<ocp node rebuild> takes the node as far as its C<OCPNode> says (the
L<OCP::Node/rebuild_refusal> rule): a C<Ready> or C<Failed> node that is not
observational, and not the first control plane, which every node joins through.
Another control plane is offered it as well; C<ocp node rebuild> itself says
so when the cluster has no other C<Ready> control plane.  The server is gone,
so the rebuild deletes none.  Without it, the line goes on straight with the
second way out.

=item * C<remove it: ocp node rm NAME, and the next ocp apply creates it
again> is for a worker of the pools of F<ocp.yaml> (L<OCP::Config/pool_workers>):
an C<ocp apply> on a cluster that exists creates the C<OCPNode> of such a
worker again, and builds it.

=item * C<remove it: ocp node rm NAME, then ocp node add NAME --role
control-plane --provider PROVIDER builds it again (ocp apply does not)> is for
a control plane other than the first, whether F<ocp.yaml> lists it or
C<ocp node add> made it: an C<ocp apply> on a cluster that exists builds no
control plane, it only waits for the Nodes of those F<ocp.yaml> lists.

=item * C<remove it for good: ocp node rm NAME> is for any other worker, one
C<ocp node add> made: nothing creates it again.

=item * C<ocp cannot build the first control plane again yet> is all the line
says for the first control plane: every node joins the cluster through it,
C<ocp node rebuild> refuses it, and neither C<ocp apply> nor C<ocp node add>
builds it again.  Its line is seldom seen, as C<ocp status> reaches the cluster
through that same control plane.

=back

A lookup that could not be made is never reported as missing.  It is a
C<WARNING> on STDERR with its cause, once per cause, naming every node it kept
from being checked (a token the API refuses fails every lookup of its provider
the same way):

    WARNING: Cannot check whether the Hetzner server of worker-1, worker-2 still exists: provider hetzner-default: ...

So is a node whose C<OCPNodeProvider> does not exist (only when the node
recorded a server id), and a failed list of the C<OCPNode>s
(C<WARNING: Cannot check whether the Hetzner servers of the cluster still
exist: could not list OCPNode in ocp-system: ...>).  A cluster without the
C<OCPNode> CRD has no nodes to check, and says nothing here; the drift section
names the CRD.  C<--json> carries the section as C<missing_servers>, see
L</JSON OUTPUT>.

=head1 JSON OUTPUT

C<ocp status --json> prints exactly one JSON object (canonical: sorted keys,
pretty-printed, no timestamps or ages) on STDOUT; diagnostics go to STDERR.
Two runs against an unchanged cluster print identical bytes, so a script can
compare them.  The exit code is that of the text form: 1 when the API cannot
be reached or drift detection dies (the object then carries an C<error>
string -- the message as one line, without an C<Error:> label --, an
C<errors> array -- the same message one entry per line, so a refusal written
over several lines keeps its layout (L<OCP::ErrorLine/json_errors>) -- and
whatever could be collected), else 0.  C<errors> is there whenever C<error>
is, and its entries joined by one space are C<error>; earlier builds had
C<error> alone.

A kubeconfig that cannot be decrypted is the exception: the key problem dies
in L<OCP::Role::Cmd/cluster_api> before the object is built, so there is no
report to carry an C<error>.  The error renderer of L<OCP> prints one JSON
object holding only the C<error> string (the message as one line, without an
C<Error:> label) and its C<errors> array on STDOUT, the message on STDERR,
and the exit code is 1.

    {
       "cluster" : "mycluster",
       "config" : "ocp.yaml",
       "deployed" : true,
       "drift" : [
          {
             "actual" : "v1.32.0+rke2r1",
             "component" : "rke2",
             "expected" : "v1.32.1+rke2r1",
             "fixable" : false,
             "kind" : "version",
             "manual_step" : null,
             "message" : "rke2: ..."
          }
       ],
       "nodes" : [
          {
             "gpu" : 0,
             "gpu_capacity" : null,
             "internal_ip" : "10.0.0.10",
             "name" : "police1",
             "ready" : true,
             "roles" : "control-plane",
             "version" : "v1.32.1+rke2r1"
          }
       ],
       "spec" : {
          "control_planes" : { "count" : 1, "provider" : "hetzner", "server_type" : "cx32" },
          "distribution" : "rke2",
          "version" : "v1.32.1+rke2r1",
          "workers" : [ { "name" : "pool-a", "nodes" : 2, "provider" : "ssh" } ]
       }
    }

Once the API answered, the object carries C<ocp_release> as well (earlier
builds did not have it; an undeployed project's object is unchanged):

    "ocp_release" : { "relation" : "same", "state" : "recorded", "version" : "0.123" }

C<state> is C<recorded>, C<absent> (the cluster has no OCPCluster object),
C<unstamped> (the object records no release: an C<ocp apply> did not finish)
or C<unknown> (the read failed; the cause is on STDERR).  C<version> is
C<null> unless C<recorded>.  C<relation> says how the recorded release stands
to this ocp's: C<same>, C<older> (the cluster is behind: C<ocp update>),
C<newer> (the cluster is ahead: use its release's image) or C<invalid> (the
stamp is no release this ocp can compare); C<null> unless C<recorded>.
Earlier builds had no C<relation>; the exit code does not depend on it.

C<nodes> are sorted by name, C<drift> by component and message; a drift
entry's C<fixable> says whether C<ocp apply> closes it, true for exactly the
entries the text form counts: a C<remedy>, C<self_healing> or kind
C<missing>.  Earlier builds set C<fixable> only for an entry with a remedy,
so a self-healing or missing entry that C<ocp apply> closes read C<false>; a
report-only entry is C<false> as before.  The drift list includes the
C<< kind => 'error' >> entry that L<OCP::Drift> reports when the API call behind a check failed: drift unknown
for what it names, never C<fixable>.  When drift detection itself dies, the
list is not empty but holds one such entry with C<component> C<drift>, and
C<error> says C<Cannot detect drift: ...>, as the first entry of C<errors>
does.  An empty list means no drift was
found.  A node's
C<gpu> is its C<nvidia.com/gpu> allocatable (0 when it has none), the same
as C<gpu> in C<ocp node ls --json>, and C<gpu_capacity> its C<nvidia.com/gpu>
capacity (C<null> when it has none).  Earlier builds reported the capacity as
C<gpu>; the two differ only on a node whose device plugin is gone or whose
devices are unhealthy, and there C<gpu> now says what can be scheduled.

A cluster with an AMD GPU node (see L</GPU SECTION>) adds an C<amd_gpu>
object; any other cluster prints the object above without it, byte for byte:

    "amd_gpu" : {
       "daemonsets" : {
          "device_plugin" : {
             "desired" : 1,
             "name" : "amdgpu-device-plugin-daemonset",
             "namespace" : "kube-system",
             "ready" : 1,
             "state" : "ready"
          },
          "dra" : { "desired" : null, "name" : "...", "namespace" : "kube-system", "ready" : null, "state" : "not-deployed" },
          "labeller" : { ... },
          "metrics" : { ... }
       },
       "nodes" : [
          {
             "allocatable" : 1,
             "allocation" : "device-plugin",
             "allocation_source" : "config",
             "capacity" : 1,
             "gfx_targets" : [ "gfx1151" ],
             "name" : "synapse"
          }
       ],
       "resource_slices" : {
          "devices" : { "synapse" : 1 },
          "state" : "served"
       }
    }

=over 4

=item * C<nodes>, sorted by name: C<amd.com/gpu> C<allocatable> (0 when the
node has none) and C<capacity> (C<null> when the node has none), the sorted
C<gfx_targets> from the gfx target labels (C<[]> when unlabelled), the
effective C<allocation> and its C<allocation_source>: C<node-label> or
C<config>.  C<allocation> is C<null> when C<gpu.amd.allocation> is invalid
and the node has no label of its own (the reason is on STDERR); a label
value OCP does not know is carried as it is.

=item * C<resource_slices>: the C<devices> per node in the newest generation
of each pool of driver C<gpu.amd.com>, and the C<state> of the read:
C<served>, C<not-served> (no C<resource.k8s.io/v1>; C<devices> is C<{}>) or
C<unknown> (the read failed; C<devices> is C<null>).

=item * C<daemonsets>, keyed by role as in C<%OCP::Drift::AMD_GPU_DAEMONSETS>:
C<namespace>, C<name>, C<ready>, C<desired> and C<state>: C<ready> (every
desired pod is ready, 0 of 0 too), C<partial>, C<not-deployed> or C<unknown>
(the read failed).  C<ready> and C<desired> are C<null> unless the DaemonSet
was read.

=back

A read that fails here is told on STDERR and leaves the exit code alone.

Once the API answered, the object carries C<missing_servers> as well, the
text form's L</MISSING SERVERS> section (earlier builds did not have it):

    "missing_servers" : [
       {
          "name" : "worker-1",
          "provider" : "hetzner-default",
          "role" : "worker",
          "server_id" : "12345678"
       }
    ]

It is a list of C<{ name, role, provider, server_id }>, sorted by name, one
entry per node whose Hetzner server is gone at the provider.  C<provider> is
the name of the node's C<OCPNodeProvider>, C<server_id> is C<null> where the
C<OCPNode> recorded none (the first control plane).  The key is there whenever
the cluster API answered -- also when drift detection died and the object
carries an C<error> -- and is C<[]> when no server is missing.  A node that
could not be checked is not in it; its C<WARNING> is on STDERR, as in the text
form, and the exit code does not depend on the list.  The ways out the text
form's line names are not in the object: it says which node, not what to do
about it.

=method execute

    $cmd->execute($args, $chain)

Prints the spec summary, then — when the cluster is deployed — the live
node table, GPU nodes and drift entries.  Returns 0 on success, 1 when the
kubeconfig could not be decrypted, the API could not be reached or drift
detection died.

=seealso

L<OCP::Cmd::Apply>, L<OCP::Cmd::Destroy>, L<OCP::Config>,
L<OCP::Drift>, L<OCP::Kubernetes>, L<OCP::Secrets>, L<OCP::Versions>

=cut
