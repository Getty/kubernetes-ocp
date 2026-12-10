package OCP::Cmd::Destroy;
# ABSTRACT: Destroy cluster

use Moo;
use MooX::Cmd;
use MooX::Options;
use Path::Tiny qw(path);

use OCP;
use OCP::Choices;
use OCP::ClusterKey ();
use OCP::ClusterObject ();
use OCP::Config;
use OCP::ErrorLine ();
use OCP::Provider;
use OCP::Secrets;
use OCP::Versions ();

with 'OCP::Role::Cmd';
with 'OCP::Role::Cmd::Confirm';
with 'OCP::Role::Cmd::ClusterLock';

option force => (
    is    => 'ro',
    short => 'f',
    doc   => 'Skip confirmation',
);

option keep_status => (
    is  => 'ro',
    doc => 'Keep a leftover .ocp/status.yaml and .ocp/deployed.yaml (goes away in the next release)',
);

# Names the class that knows where the legacy files are, once (k480).
sub _cluster_object_class { 'OCP::ClusterObject' }

# What destroy reads of ocp.yaml, declared as its spec_paths: OCP::Role::Cmd
# refuses their lines, validate()'s own, before a PIN is asked or the cluster
# or a server is reached (k323, k326, k335, k353, k400), as `ocp apply`
# refuses an invalid ocp.yaml (k255).
#
# Only where destroy reads, not all of validate(). Destroy is the way out of
# a cluster: a refusal there for a key it never reads -- a gpu.driver typo, a
# robocop key a newer validate() refuses (k315), a pool count, which destroy
# does not read at all -- would keep paid servers running until someone
# edits a line that has nothing to do with them.
#
# The name (k305, k335): the ocp-cluster label the servers are searched by.
# A list searched ocp-cluster=ARRAY(0x...), so a server status.yaml does not
# record was missed while the run ended "Cluster destroyed." -- and kept
# billing. Only its shape: validate()'s "name is required" is at no path, as
# a name such as '' or 0 is a label like any other, searched as written --
# a cluster applied under it before `ocp apply` validated (k255) carries it.
#
# The shape of control_planes and of each entry (k326). Destroy reads every
# entry's provider for the k98 report, after the deletes and the status
# cleanup, and the whole entry when the control-plane fallback is the only
# source left. An entry that is no mapping names no provider, and destroy
# never guesses one (k116); read on, the run ended on a Perl error after the
# servers were gone. And an entry's host where the fallback reads it (k335):
# an ssh or local one -- a list there became a machine named ARRAY(0x...)
# that asked PIN2 and was sent the uninstall -- and the public_ip of a local
# one with no host (k353). A hetzner control plane is named by its label,
# not by a host (k345). Counted as validate() counts them: nodes: N stands
# for N copies of one entry, said once (k322).
#
# The shape of workers and of each pool (k326), and in a pool whose provider
# destroy knows the machines _spec_worker_entries reads (k323, k335): the
# nodes: list, else the pool's own host where it takes one. A list, a mapping
# or a boolean there became one machine named ARRAY(0x...) (or 0, or 1).
# Which pool takes a host is validate()'s answer (k331): it has a line at
# workers[I].host only for such a pool, an ssh one, so a hetzner or local
# pool's host asks nothing here. Beside a nodes: list host is not read, and
# its shape is not checked.
#
# Not a provider, a server_type, a location, an image, a count or the bound
# of seven, which destroy reads around or not at all.
sub spec_paths {
    my ($self, $config) = @_;
    my $spec = $config->spec;

    my @cps;
    my $raw = $spec->{control_planes};
    if (!defined $raw || ref $raw eq 'HASH' || ref $raw eq 'ARRAY') {
        my $entries = $config->control_planes;
        for my $i (0 .. (ref $raw eq 'HASH' ? 0 : $#$entries)) {
            my $cp = $entries->[$i];
            next unless ref $cp eq 'HASH';
            my $prov = $cp->{provider} // 'hetzner';
            next if ref $prov || !OCP::Provider->known_type($prov) || $prov eq 'hetzner';
            my $idx = $i + 1;
            push @cps, "control_planes[$idx].host";
            push @cps, "control_planes[$idx].public_ip"
                unless ref $cp->{host} || $cp->{host} || $prov eq 'ssh';
        }
    }

    my @pools;
    my $workers = $config->workers;
    if (ref $workers eq 'ARRAY') {
        for my $n (1 .. @$workers) {
            my $w = $workers->[$n - 1];
            next unless ref $w eq 'HASH';
            next if ref $w->{provider} || !OCP::Provider->known_type($w->{provider});
            push @pools, ref $w->{nodes} eq 'ARRAY' ? "workers[$n].nodes" : "workers[$n].host";
        }
    }

    return ('name', 'control_planes', 'control_planes[*]', @cps, 'workers', 'workers[*]', @pools);
}

# The cluster API. Built from the encrypted kubeconfig on first use; tests
# hand in a double.
has k8s => (is => 'rw');

# Set once the API failed to answer, so the teardown does not wait out a
# second timeout on it.
has _api_down => (is => 'rw');

# The OCPNodeProvider CRs as _ocpnode_entries read them, by name.
has _provider_crs => (is => 'rw', default => sub { {} });

# Why those CRs could not be read, in one line, when the list failed (k433).
has _providers_unread => (is => 'rw');

# The Hetzner adapters built from those CRs, by CR name, and why a CR gave
# none (k181). Filled while the API answers, before anything is deleted.
has _cr_hetzner       => (is => 'ro', default => sub { {} });
has _cr_hetzner_error => (is => 'ro', default => sub { {} });

# The adapter built from the local token, if there is one.
has _local_hetzner => (is => 'rw');

# That token itself, for the hetzner-default CR whose Secret is absent (k482).
has _local_token => (is => 'rw');

# Set by every line that says destroy leaves something standing on purpose --
# "NOT torn down", and the k98 report's "NOT deleted" -- so the run ends on a
# line that says so, never on "Cluster destroyed.", and exits 1 (k354). It
# changes only the exit and that closing line: what the local cleanup removes
# is decided as before, by a provider delete that failed and --keep_status.
has _left_standing => (is => 'rw', default => 0);

# Servers this project paid for but which are not labelled with its name.
#
# Until k98, OCP::Provider::from_cr took the provider CR's OWN name for
# the cluster name, and `ocp apply` writes that CR as "<type>-default". So
# every worker brought up by `ocp node add` or robocop was labelled
# ocp-cluster=hetzner-default while the control plane carried the real cluster
# name. The teardown above searches ocp-cluster=<cluster> and walks straight
# past them — they keep running, keep billing, and this command still says
# "Cluster destroyed."
#
# The fix stops new ones appearing; it cannot relabel the machines already out
# there. So they get NAMED, never deleted. That label is generic by
# construction: a match may belong to a different OCP cluster in the same
# Hetzner project with the same defect, and deleting someone else's control
# plane to tidy up a labelling bug would be worse than the bug.
sub _report_mislabelled_servers {
    my ($self, $config, $hetzner_prov) = @_;
    return unless $hetzner_prov;

    # Exactly the names OCP::Cmd::Apply::CR::ensure_provider_cr writes, so this
    # is a derivation and not a guess. A provider added by hand under some
    # other name is out of reach here — the selector printed below finds those.
    my %stale;
    for my $entry (@{$config->control_planes}, @{$config->workers}) {
        my $type = $entry->{provider} // 'hetzner';
        next unless $type eq 'hetzner';
        my $label = "$type-default";
        next if $label eq $config->name;   # then the label was right all along
        $stale{$label} = 1;
    }
    return unless %stale;

    for my $label (sort keys %stale) {
        my $servers = eval { $hetzner_prov->list_servers_by_cluster($label) || [] };
        unless ($servers) {
            $self->_say_failed_old_label_search($label, $@);
            next;
        }
        next unless @$servers;

        # Left running on purpose, so the run says it is not done (k354).
        $self->_left_standing(1);
        print STDERR "\n";
        printf STDERR "[!!] %d Hetzner server(s) carry the label ocp-cluster=%s and were\n",
               scalar @$servers, $label;
        print  STDERR "     NOT deleted. They are this cluster's, mislabelled before the\n";
        print  STDERR "     fix for k98 — they keep running and keep billing.\n";
        for my $s (@$servers) {
            printf STDERR "       - %s (id %s, %s)\n",
                   eval { $s->name } // '?',
                   eval { $s->id }   // '?',
                   eval { $s->ipv4 } // '-';
        }
        print  STDERR "     They are not removed automatically: that label is generic, so a\n";
        print  STDERR "     match can belong to another cluster in the same project. Check\n";
        print  STDERR "     and delete by hand:\n";
        print  STDERR "       hcloud server list -l ocp-cluster=$label\n";
        print  STDERR "       hcloud server delete <name>\n";
    }
}

# The old-label search above, when it fails (k396). It was taken for one that
# found nothing, and a server of this cluster under that label kept running
# with nothing said. Said as a failed search under the cluster's own label is
# (k353): the cause in one line, what it leaves unnamed, the selector -- and,
# like the servers the report names, it makes the run incomplete (k354). Only
# "look by hand": after a teardown the local state is gone when this runs, and
# a token read from a provider CR went with the kubeconfig.
sub _say_failed_old_label_search {
    my ($self, $label, $err) = @_;
    $self->_left_standing(1);
    print STDERR "\n";
    print STDERR "[!!] The search under the old label ocp-cluster=$label failed: "
               . OCP::ErrorLine::one_line($err)
               . " -- a server of this cluster still labelled so is NOT deleted, and not named here.\n";
    print STDERR "     Look by hand:\n";
    print STDERR "       hcloud server list -l ocp-cluster=$label\n";
}

# The cluster API, or undef when there is none to ask. A teardown has to run
# on a project whose kubeconfig is already gone, whose age key is missing, or
# whose control plane is half down -- that is when people run it -- so none of
# that stops it: cluster_api's optional mode answers undef, and why. No
# kubeconfig.yaml is nothing to say; a kubeconfig no client is built from, or
# an API that does not answer GET /version, is said once, here, and the
# teardown goes on without the API (k396, k399).
#
# A key problem is no missing API (k382). A PIN1 that does not open
# age.key.enc, an empty one, an empty age.key.enc, or a key this project's
# files are not bound to is the user's to hear, in OCP::Secrets' words
# (k375), and stops the run before anything is touched -- as it does where
# secrets.yaml is read for the Hetzner token. cluster_api reads
# kubeconfig.yaml outside its eval, so a mistyped PIN1 is never taken for a
# cluster that does not answer.
#
# No key at all is the one exception, and it stays one: a checkout without
# .ocp/age.key, age.key.enc or SOPS_AGE_KEY_FILE cannot open kubeconfig.yaml,
# but status.yaml, the Hetzner labels and ocp.yaml still say what to tear
# down. cluster_api would stop on it, so it is not asked; why is said once.
sub _cluster_api {
    my ($self, $config) = @_;
    return $self->k8s if $self->k8s;

    my $secrets = OCP::Secrets->new(project_dir => $config->project_dir);
    if (   $secrets->has_kubeconfig
        && !$secrets->sops_age_key_file
        && !$secrets->has_age_key
        && !$secrets->has_age_key_enc)
    {
        $self->_api_down(1);
        $self->_say_ocpnodes_unread(
            'this checkout has no age key to open kubeconfig.yaml (no .ocp/age.key,',
            'no age.key.enc, no SOPS_AGE_KEY_FILE), so destroy goes on without it.');
        return;
    }

    my ($api, $why) = $self->cluster_api(optional => 1);
    return $self->k8s($api) if $api;
    if (defined $why) {
        $self->_api_down(1);
        $self->_say_ocpnodes_unread($why);
    }
    return;
}

# Every machine this cluster has, one entry each, workers first (k177).
#
# A leftover status.yaml records control planes -- nothing else, and only
# for a checkout from before the cluster object (k480). Workers robocop
# brought up exist only as OCPNodes, so while the API answers those are read
# as the source of truth; the Hetzner label search and the ocp.yaml worker
# pools are merged in on every run, not only when status.yaml is empty, so a
# worker is still found when the API is already gone. The control-plane
# guess from ocp.yaml stays a last resort: its names are made up
# ("<cluster>-cp-N") and would never match a recorded node.
#
# Workers go first because a control plane torn down first takes the API --
# and with it the only record of the workers -- along.
sub _collect_nodes {
    my ($self, $config, $hetzner_prov, $api) = @_;

    my (@nodes, %by_key);
    my $add = sub {
        my ($node, @aliases) = @_;
        my @keys = $self->_node_keys($node, @aliases);
        my ($have) = grep { defined } @by_key{@keys};
        if ($have) {
            # The same machine from a second source: fill in what the first
            # did not know (a role, a providerId), never overwrite it. A
            # public_ip of '-' (or '') is one it did not know either (k432):
            # an ocp.yaml pool's host, merged in after a status.yaml entry or
            # an OCPNode that recorded none, was lost to it, and the
            # uninstall skipped for want of a host that was known.
            for my $k (keys %$node) {
                $have->{$k} = $node->{$k}
                    if !defined $have->{$k}
                    || ($k eq 'public_ip' && ($have->{$k} eq '' || $have->{$k} eq '-'));
            }
            $by_key{$_} = $have for @keys;
            return 0;
        }
        push @nodes, $node;
        $by_key{$_} = $node for @keys;
        return 1;
    };

    $add->($_) for $self->_legacy_nodes($config);

    $add->(@$_) for $self->_ocpnode_entries($api);

    # The tokens the provider CRs hold, read now: the API goes with the
    # control planes (k181).
    $self->_build_cr_hetzner($config, $api);

    # Hetzner servers carrying this cluster's label that no other source knew
    # -- searched under every distinct token, since a provider CR can point at
    # another Hetzner project than the local token does. A find remembers the
    # CR whose token found it, so the same token deletes it. Whether a search
    # answered, and why one did not, is kept for the control-plane fallback
    # below (k345), and for the line a failed one gets when the fallback does
    # not say it (k353).
    my ($announced, $searched, @failed);
    for my $source ($self->_hetzner_sources($hetzner_prov)) {
        my ($ref, $prov) = @$source;
        my $servers = eval { $prov->list_servers_by_cluster($config->name) || [] };
        unless ($servers) {
            push @failed, [ $ref, $@ ];
            next;
        }
        $searched++;
        for my $s (@$servers) {
            my $new = $add->({
                name       => $s->name,
                provider   => 'hetzner',
                providerId => $s->id,
                public_ip  => $s->ipv4 // '-',
                (defined $ref ? (provider_ref => $ref) : ()),
            });
            next unless $new;
            print "Found orphaned servers at Hetzner (not in status):\n"
                unless $announced++;
            print '  - '.$s->name."\n";
        }
    }

    $add->(@$_) for $self->_spec_worker_entries($config);

    # Last resort: the control planes as ocp.yaml describes them.
    #
    # The gate uses OCP::Provider->known_type rather than `eq 'ssh'`, so a
    # CP carrying `provider: local` reaches the destroy loop instead of being
    # dropped on the floor -- the same seam k103 found in six other input
    # checks. An unknown provider is skipped rather than relabelled ssh: a
    # literal `// 'ssh'` would put an unsupported node on the destruction list
    # (k116). A missing one is hetzner, as apply and validate() read it. An
    # entry skipped for its provider is said, on STDERR (k341): this is the
    # last source, so it may be the only record of a machine, and "No nodes
    # to destroy." was then the only word. With nodes: N it is N copies of
    # one entry, said once, as validate() says it (k322).
    #
    # A hetzner control plane is said too, and not listed (k345). Listed, it
    # was "Deleting <cluster>-cp-N..." and deleted nothing: there is no
    # server id here to delete it by. Its server is one Hetzner created,
    # found by its ocp-cluster label -- the search above, which found nothing
    # if this runs -- or not at all; see _say_hetzner_control_plane.
    #
    # A host Perl calls false (0, '') is no host, as apply reads it
    # (cp_identity, ensure_control_plane_ocpnodes) -- not a machine named 0
    # (k345, as k341 for a pool's).
    #
    # An ssh control plane is reached at its host and nowhere else: one with
    # none is said, in validate()'s line for it, and not listed (k353), as a
    # control plane whose provider destroy does not know. Listed, it was
    # "Deleting <cluster>-cp-N..." and nothing more: the uninstall had nowhere
    # to go, and nothing said that the machine, if it runs, keeps its install.
    # A local one needs no host -- its uninstall runs on 127.0.0.1 (k146) --
    # and without one is listed by its public_ip, whose shape is checked up
    # front (k353).
    my $search_error = @failed ? $failed[0][1] : undef;
    my $search_said;
    unless (@nodes) {
        my $cps    = $config->control_planes;
        my $shared = $config->_control_planes_shared;
        my $idx    = 0;
        for my $i (0 .. $#$cps) {
            my $cp    = $cps->[$i];
            my $where = 'control_planes[' . ($i + 1) . ']';
            unless (OCP::Provider->known_type($cp->{provider} // 'hetzner')) {
                $self->_say_unknown_provider($where, $cp->{provider}, 'that control plane is')
                    unless $shared && $i;
                next;
            }
            $idx++;
            my $prov = $cp->{provider} // 'hetzner';
            if ($prov eq 'hetzner') {
                $self->_say_hetzner_control_plane($config, $where, $searched, $search_error)
                    unless $shared && $i;
                # That line carries the failed search when none answered.
                $search_said ||= !$searched;
                next;
            }
            my $host = $cp->{host} || undef;
            if (!defined $host && $prov eq 'ssh') {
                $self->_say_skipped($where, 'host required for ssh', 'that control plane is')
                    unless $shared && $i;
                next;
            }
            $add->({
                name      => $host // ($config->name . "-cp-$idx"),
                provider  => $prov,
                role      => 'control-plane',
                public_ip => $host // $cp->{public_ip} // '-',
            });
        }
    }

    # A label search that failed and that the fallback did not say (k353):
    # some source found nodes, so the fallback did not run, or it had no
    # hetzner control plane to say it for, or another search answered there.
    # A server only that search would find stays up, and nothing named it.
    # The fallback's line says the first failure only: a second one is said
    # here all the same (k432).
    $self->_say_failed_search($config, @$_)
        for $search_said ? @failed[1 .. $#failed] : @failed;

    # A local pool's worker with the OCPNodes unread (k354), once the list is
    # complete: a local node on it clears this machine.
    $self->_say_local_pools($config, \@nodes);

    my @workers = grep { ($_->{role} // '') eq 'worker' } @nodes;
    my @rest    = grep { ($_->{role} // '') ne 'worker' } @nodes;
    return [ @workers, @rest ];
}

# The nodes: list of a leftover .ocp/status.yaml, one copy of each entry that
# is a mapping (k480). `ocp apply` writes that file no more: it adopts it into
# the cluster object, but keeps it while it names a machine no OCPNode
# carries -- a control plane recorded before February 2026 -- and this is
# where destroy still finds and deletes that machine. Read here, not through
# OCP::Config, and for one release: the next one reads no status.yaml at all.
# A file that is no YAML stops the run before anything is touched, as it did
# when OCP::Config read it.
sub _legacy_nodes {
    my ($self, $config) = @_;
    my %file = $self->_cluster_object_class->legacy_files($config);
    return unless -f $file{status};
    my $status = $config->ocp->load_file($file{status});
    return unless ref $status eq 'HASH' && ref $status->{nodes} eq 'ARRAY';
    return map { +{ %$_ } } grep { ref $_ eq 'HASH' } @{ $status->{nodes} };
}

# What identifies a machine across the sources: its name, its address, its
# provider id -- any one of them matching is the same machine. A name is
# compared by its first label, the way `ocp apply` names an ssh worker's
# OCPNode after its host (OCP::Cmd::Apply::CR::worker_ocpnodes).
sub _node_keys {
    my ($self, $node, @aliases) = @_;
    my @keys;
    if (defined $node->{name} && length $node->{name}) {
        my ($short) = split /\./, lc $node->{name}, 2;
        push @keys, 'name:'.$short;
    }
    for my $host ($node->{public_ip}, @aliases) {
        next unless defined $host && length $host && $host ne '-';
        push @keys, 'host:'.lc $host;
    }
    push @keys, 'id:'.$node->{providerId}
        if defined $node->{providerId} && length $node->{providerId};
    return @keys;
}

# The OCPNodes could not be read, and why (one line or more): said once,
# with where the workers come from instead -- for a cluster API that is not
# there to ask (_cluster_api) and for an OCPNode list that failed
# (_ocpnode_entries).
sub _say_ocpnodes_unread {
    my ($self, @why) = @_;
    print STDERR "[!!] Could not read the OCPNodes from the cluster API:\n";
    print STDERR "     $_\n" for @why;
    print STDERR "     Workers come from .ocp/status.yaml, Hetzner labels and the\n";
    print STDERR "     hosts of ocp.yaml's ssh pools only; a worker only its OCPNode\n";
    print STDERR "     records -- a local pool's, or one added with `ocp node add` --\n";
    print STDERR "     may be missed and keep running.\n";
    return;
}

# The OCPNodeProvider list failed while the OCPNodes answered (k433): said on
# STDERR with what it costs, and the run goes on -- a teardown does not stop
# on a half-answering API. Each OCPNode then takes its type from the
# "<type>-default" name or is named as not torn down; a Hetzner node without
# the local token is named in the refusal, with this as the reason.
sub _say_providers_unread {
    my ($self, $why) = @_;
    $self->_providers_unread($why);
    print STDERR "[!!] $why\n";
    print STDERR "     An OCPNode's provider type comes from a '<type>-default' name\n";
    print STDERR "     only, and no provider CR's Hetzner token is used for a delete.\n";
    return;
}

# Every OCPNode, every role, as [ node entry, alias addresses ]. The provider
# TYPE comes from the OCPNodeProvider the node names; failing that from the
# "<type>-default" name `ocp apply` gives the CRs it writes (the derivation
# _report_mislabelled_servers relies on). A node neither answers is named on
# STDERR: it keeps running, and saying nothing about it is the bug this
# closes.
#
# When the API does not answer, the warning says where the workers come from
# instead. ocp.yaml names the machines of its ssh pools only: a local pool's
# worker, like one `ocp node add` brought up, is found by its OCPNode alone
# (k353; _spec_worker_entries).
sub _ocpnode_entries {
    my ($self, $api) = @_;
    return unless $api;

    # Why the list failed, in one line, as the robocop-stop warning says an
    # API error (k396): an APIError as the line naming the server, anything
    # else without its source location. It was the raw text, croak's
    # location on it.
    my $list = eval { $api->list('OCPNode', namespace => 'ocp-system') };
    unless ($list) {
        $self->_api_down(1);
        my $err = $@;
        $self->_say_ocpnodes_unread(OCP::ErrorLine::cause_line($err, empty => 'no answer'));
        return;
    }

    # A provider list that fails is said, not taken for none (k433): without
    # it a node's type comes from its "<type>-default" name alone, and a
    # Hetzner node has no provider CR's token to be deleted with.
    my %cr   = map { ($_->{metadata}{name} => $_) }
               $self->provider_crs($api, unread => \my $unread);
    $self->_say_providers_unread($unread) if defined $unread;
    my %type = map { ($_ => $cr{$_}{spec}{type}) } keys %cr;
    $self->_provider_crs(\%cr);

    my @entries;
    for my $cr (map { $api->k8s->object_to_struct($_) } @{ $list->items // [] }) {
        my $name   = $cr->{metadata}{name};
        my $spec   = $cr->{spec}   // {};
        my $status = $cr->{status} // {};
        my $ref    = $spec->{providerRef} // q();

        my $type = $type{$ref};
        ($type) = $ref =~ /\A(\w+)-default\z/ unless defined $type;
        unless (defined $type && OCP::Provider->known_type($type)) {
            print STDERR "[!!] OCPNode $name: provider '$ref' is unknown here;"
                       . " it is NOT torn down.\n";
            $self->_left_standing(1);
            next;
        }

        push @entries, [ {
            name      => $name,
            provider  => $type,
            role      => $spec->{role} // 'worker',
            public_ip => $spec->{host} // $status->{publicIP} // '-',
            (defined $status->{providerId}
                ? (providerId => $status->{providerId}) : ()),
            # Which provider -- and so which token -- created it (k181).
            (length $ref ? (provider_ref => $ref) : ()),
        }, grep { defined } $status->{publicIP}, $spec->{host} ];
    }
    return @entries;
}

# A Hetzner adapter for every hetzner-type OCPNodeProvider, built through the
# factory from the CR's token Secret (k181). A CR that gives none -- Secret
# gone, key missing -- is remembered with the reason, which is only printed
# if a server then has no token at all.
#
# A CR from before k98 carries no spec.clusterName, and from_cr refuses it:
# that guard is for CREATING servers, which would come out unfindable. Here
# servers are deleted by id and searched by the cluster name passed in
# explicitly, and a provider CR in this cluster's ocp-system serves this
# cluster -- so the name is filled in rather than the token thrown away.
#
# The token Secret is in the cluster only while robocop runs there (k482).
# For hetzner-default -- the CR `ocp apply` derives from secrets.yaml -- the
# local token stands in when that Secret is not there (a 404; a Secret that
# is there wins). A CR from `ocp provider add` is never handed it: it may
# hold another Hetzner project's token (k181), and a missing Secret there
# stays the reason it gave none.
sub _build_cr_hetzner {
    my ($self, $config, $api) = @_;
    my $crs   = $self->_provider_crs;
    my $local = $self->_local_token;
    for my $name (sort keys %$crs) {
        my $cr = $crs->{$name};
        next unless ($cr->{spec}{type} // '') eq 'hetzner';

        my $spec = { %{ $cr->{spec} } };
        $spec->{clusterName} = $config->name
            unless length($spec->{clusterName} // '');

        my %token = $name eq 'hetzner-default' && length($local // '')
            ? (token => $local) : ();
        my $prov = eval {
            OCP::Provider->from_cr({ %$cr, spec => $spec }, k8s => $api, %token);
        };
        if ($prov) {
            $self->_cr_hetzner->{$name} = $prov;
            next;
        }
        # In one line, for the refusal's line (k396): the Secret read is an
        # API call, whose error names the server; anything else without its
        # source location.
        my $err = $@;
        $self->_cr_hetzner_error->{$name} = OCP::ErrorLine::cause_line($err, empty => 'no adapter');
    }
}

# Every distinct Hetzner token as [ CR name or undef, adapter ], the local
# one first. Two CRs holding one token are one source: the same project,
# searched once.
sub _hetzner_sources {
    my ($self, $local) = @_;
    my (@sources, %seen);
    for my $source ([ undef, $local ],
                    map { [ $_, $self->_cr_hetzner->{$_} ] }
                        sort keys %{ $self->_cr_hetzner }) {
        my $prov = $source->[1] or next;
        my $token = eval { $prov->token } // "$prov";
        next if $seen{$token}++;
        push @sources, $source;
    }
    return @sources;
}

# The adapter that deletes this Hetzner node, or undef (k181). A node that
# names its provider is deleted with that provider's token -- the one that
# created it; the local token may belong to another Hetzner project, where
# the id means nothing. Failing that, the local token. A node that names no
# provider (a control plane from status.yaml) takes the local token, else
# the one `ocp apply` wrote into hetzner-default, else the only hetzner CR
# there is. Never a guess among several: a wrong token fails the delete only
# after the control plane -- and with it the record -- may be gone.
sub _hetzner_for {
    my ($self, $node) = @_;
    my $crs = $self->_cr_hetzner;
    my $ref = $node->{provider_ref};

    return $crs->{$ref} if defined $ref && $crs->{$ref};
    return $self->_local_hetzner if $self->_local_hetzner;
    return if defined $ref;

    return $crs->{'hetzner-default'} if $crs->{'hetzner-default'};
    my @all = values %$crs;
    return @all == 1 ? $all[0] : undef;
}

# Why no adapter reaches this node, in one line for the refusal.
sub _no_token_reason {
    my ($self, $node) = @_;
    my $ref = $node->{provider_ref};
    my $err = defined $ref ? $self->_cr_hetzner_error->{$ref} : undef;
    return "no local Hetzner token, and OCPNodeProvider/$ref gave none: $err"
        if defined $err;
    return 'no local Hetzner token, and the OCPNodeProviders could not be read'
        if defined $self->_providers_unread;
    return "no local Hetzner token, and no OCPNodeProvider/$ref in the cluster"
        if defined $ref;
    return 'no local Hetzner token, and no OCPNodeProvider token'
         . ($self->_api_down || !keys %{ $self->_provider_crs }
            ? ' (cluster API not reachable or no hetzner provider CR)'
            : ' that could stand in for it');
}

# The worker machines ocp.yaml names by host -- `nodes: [host, ...]` and the
# single-host `host:` form alike -- as [ node entry ]. A pool that gives a
# count (`nodes: 2`) names no machine; its servers are found by label or by
# OCPNode, not here.
#
# The single host is read where `ocp apply` reads it (k341): on an ssh pool
# with no nodes: list, and only when Perl calls it true, as
# OCP::Cmd::Apply::CR::worker_ocpnodes does -- host: 0 is no machine named 0.
# A hetzner pool's machines are servers Hetzner creates, at addresses it
# hands out, and a local pool is the machine ocp runs on: apply puts no host
# on their OCPNodes. Read anyway, a hetzner pool's host was listed as a
# machine to destroy and deleted nothing, and a local pool's sent the
# uninstall to 127.0.0.1. A nodes: list is read on every pool whose provider
# destroy knows: on one that counts its machines it is refused before this
# (k323).
#
# A pool whose provider destroy does not know is skipped, never guessed
# (k116), and said, on STDERR (k341).
#
# Which pool takes a host is OCP::Config::_pool_takes_host's answer, the one
# validate() gives (k331). Asked only behind the known-provider gate, here as
# spec_paths declares a pool's host only behind it: for a provider it does
# not know it answers yes, as validate() reads such a pool, and destroy
# reads none (k345).
sub _spec_worker_entries {
    my ($self, $config) = @_;
    my @entries;
    my $n = 0;
    for my $w (@{ $config->workers }) {
        $n++;
        unless (OCP::Provider->known_type($w->{provider} // q())) {
            $self->_say_unknown_provider($config->_pool_where($w, $n),
                $w->{provider}, 'a machine it names is', pool => 1);
            next;
        }
        my @hosts = ref $w->{nodes} eq 'ARRAY'
            ? map { ref $_ ? $_->{host} : $_ } @{ $w->{nodes} }
            : ($config->_pool_takes_host($w) && $w->{host} ? ($w->{host}) : ());
        for my $host (grep { defined && length } @hosts) {
            push @entries, [ {
                name      => $host,
                provider  => $w->{provider},
                role      => 'worker',
                public_ip => $host,
            } ];
        }
    }
    return @entries;
}

# One line on STDERR for a control plane or pool destroy skips because it
# does not know its provider (k341), in validate()'s words for it, then what
# that leaves running. It was skipped without a word. A provider that is not
# set is not said: validate() and apply read a control plane without one as
# hetzner, which the fallback says by itself, and apply read such a pool as
# hetzner too, which names no machine destroy could read.
#
# A pool's provider validate() reads as '' -- false, a YAML boolean -- is a
# missing one there: "provider required", not "invalid provider false"
# (k345). Asked with the test validate() makes, so the two cannot part. A
# control plane's false is invalid in validate() too: it reads a control
# plane's provider as hetzner only when it is absent.
#
# provider: '' is set, and said (k353): "provider required" on a pool, as
# false is, and "invalid provider ''" on a control plane. It was taken for
# one not set, and skipped without a word.
sub _say_unknown_provider {
    my ($self, $where, $prov, $left, %as) = @_;
    return unless defined $prov;
    my $what = $as{pool} && $prov eq ''
        ? 'provider required'
        : 'invalid provider ' . OCP::Config::_shown_value($prov)
          . ' (must be ' . OCP::Choices::or_list(OCP::Provider->types) . ')';
    $self->_say_skipped($where, $what, $left);
}

# The line for a control plane or pool destroy skips (k341): where, why in
# validate()'s words, and what that leaves running -- then, where there is
# one, how to tear it down by hand (k354). It leaves that standing, so the
# run exits 1.
sub _say_skipped {
    my ($self, $where, $what, $left, $by_hand) = @_;
    print STDERR "[!!] $where: $what -- skipped: $left NOT torn down"
               . (defined $by_hand ? "; $by_hand" : '') . ".\n";
    $self->_left_standing(1);
}

# The worker of a local pool, when the OCPNodes could not be read (k354).
#
# Its only record is its OCPNode: apply puts no host on it, and ocp.yaml names
# no machine for a local pool (k341, _spec_worker_entries). Nothing is
# uninstalled on suspicion -- the machine ocp runs on may hold another
# project's RKE2/K3s, or one apply never reconciled -- so the pool is said,
# with the uninstall to run by hand, and the run exits 1.
#
# Not said when a local node is on the list: its uninstall on 127.0.0.1 runs
# every RKE2/K3s uninstall script on this machine, the worker's too (and a
# failed one is named at the end). Not for a pool of nodes: 0, which apply
# gives no OCPNode, counted as worker_ocpnodes counts it. And not when there
# is no kubeconfig.yaml at all: no cluster API was there to read OCPNodes
# from -- the shape a project takes after a teardown, which removes it --
# and "NOT torn down" would then claim what nobody knows.
sub _say_local_pools {
    my ($self, $config, $nodes) = @_;
    return unless $self->_api_down;
    return if grep { ($_->{provider} // '') eq 'local' } @$nodes;

    my $n = 0;
    for my $w (@{ $config->workers }) {
        $n++;
        next unless OCP::Provider->known_type($w->{provider} // q())
                 && $w->{provider} eq 'local';
        my $count = $w->{nodes} // 1;
        $count = 1 unless OCP::Config::_is_whole_number($count);
        next if $count == 0;
        $self->_say_skipped($config->_pool_where($w, $n),
            "a local pool's worker is found by its OCPNode only, which could not be read",
            'its worker, this machine, is',
            'to tear it down by hand, run ' . $self->_agent_uninstall_script($config) . ' here');
    }
}

# The uninstall script of a worker's RKE2/K3s, by the cluster's distribution,
# where OCP's install puts it: the one Rex::Rancher runs for an agent --
# rke2-uninstall.sh for both RKE2 roles, k3s-agent-uninstall.sh on a K3s
# agent -- in /usr/local/bin, where the RKE2 artifact install (a pinned
# version, as apply always passes) and the K3s script install put it. A
# kubernetes: destroy cannot read names both: destroy does not read it
# otherwise, and must not stop on it.
my %AGENT_UNINSTALL = (
    rke2 => '/usr/local/bin/rke2-uninstall.sh',
    k3s  => '/usr/local/bin/k3s-agent-uninstall.sh',
);

sub _agent_uninstall_script {
    my ($self, $config) = @_;
    my $dist = eval { $config->distribution };
    return $AGENT_UNINSTALL{$dist} if defined $dist && $AGENT_UNINSTALL{$dist};
    return "$AGENT_UNINSTALL{rke2} (RKE2) or $AGENT_UNINSTALL{k3s} (K3s)";
}

# A label search that failed where the control-plane fallback does not say it
# (k353), as the fallback says it (k345): the cause, what it may leave
# running, the label to look by. The provider whose token it ran under is
# named when it is not the local one: hcloud looks in one project at a time.
sub _say_failed_search {
    my ($self, $config, $ref, $err) = @_;
    my $label = 'ocp-cluster=' . $config->name;
    my $with  = defined $ref ? " with OCPNodeProvider/${ref}'s token" : '';
    print STDERR "[!!] The label search for $label$with failed: "
               . OCP::ErrorLine::one_line($err)
               . " -- a server only it would find is NOT torn down.\n";
    print STDERR "     Fix the cause and run `ocp destroy` again, or look by hand:\n";
    print STDERR "       hcloud server list -l $label\n";
    $self->_left_standing(1);
}

# What the control-plane fallback says for a hetzner control plane, in place
# of the delete line that deleted nothing (k345). Its server is found by its
# ocp-cluster label, or not at all: the fallback runs only when that search,
# above it, found nothing.
#
# When a search answered, that is the whole story: on STDOUT, nothing to
# delete. When none did -- no token to search with, or the search failed --
# the server may still run, and nothing here can find it: on STDERR, with
# the label to look for it by. The k98 report after the teardown searches
# the hetzner-default label with the same tokens; with none it has nothing
# to search with either.
#
# The search's error is one line without its croak location, as
# _say_failed_search says it (k353): Hetzner's carries one.
#
# A search that answered while another failed (k396) is not the whole story:
# "no server carries it" was said for the token that was never searched as
# well. The line says only what the answering ones found; the failed one is
# said on STDERR, by _say_failed_search, with what it may leave running.
sub _say_hetzner_control_plane {
    my ($self, $config, $where, $searched, $search_error) = @_;
    my $label = 'ocp-cluster=' . $config->name;
    my $found = "$where: a hetzner control plane is found by its $label label or not at all";
    if ($searched) {
        print defined $search_error
            ? "$found; no label search that answered found a server carrying it.\n"
            : "$found; no server carries it, nothing to delete.\n";
        return;
    }
    my ($why, $fix) = defined $search_error
        ? ('the label search failed: ' . OCP::ErrorLine::one_line($search_error), 'Fix the cause')
        : ('no Hetzner token searched for it', "Put the project's Hetzner token into secrets.yaml");
    print STDERR "[!!] $found, and $why -- if it runs, it is NOT torn down.\n";
    print STDERR "     $fix and run `ocp destroy` again, or look by hand:\n";
    print STDERR "       hcloud server list -l $label\n";
    $self->_left_standing(1);
}

# The project key for the SSH key's lookup (k396, the case k382 left open). In
# secure mode the lookup opens keys.yaml with it, and with no kubeconfig.yaml
# and HETZNER_API_TOKEN set nothing before has: PIN1 was first asked inside
# the eval in execute, and a mistyped one was taken for a key that cannot be
# had -- the uninstalls SKIPPED and the Hetzner servers deleted, on a typo.
# So it is done here first, outside the eval, as _cluster_api's read of
# kubeconfig.yaml does it (k382): PIN1 when age.key.enc is where the key
# comes from, a key already here (.ocp/age.key, SOPS_AGE_KEY_FILE) checked
# against the project. A refusal stops the run in OCP::Secrets' words; nothing
# has been deleted yet.
#
# Only where the lookup would need it: dev mode (no keys.yaml) reaches the
# machines with the bootstrap key, which needs no age key. And PIN1 only with
# someone to ask, by the rule the PIN2 prompt follows too (OCP::ClusterKey
# can_prompt, k434): with nobody there the lookup refuses before it asks, the
# downgrade it always was, and a PIN1 asked here would read a pipe. No key at
# all is left to the
# lookup as well: it refuses, and the uninstalls are skipped, as destroy goes
# on without the API then (k399).
sub _ssh_key_age_key {
    my ($self, $config) = @_;
    return unless -f $config->project_dir->child('keys.yaml');

    my $secrets  = OCP::Secrets->new(project_dir => $config->project_dir);
    my $from_enc = !$secrets->sops_age_key_file
                && !$secrets->has_age_key
                && $secrets->has_age_key_enc;
    unless ($from_enc) {
        $secrets->check_local_age_key;
        return;
    }
    $secrets->ensure_age_key if OCP::ClusterKey->can_prompt;
    return;
}

# An error as the lines of a block on STDERR (k396), not one_line's one long
# line -- a refusal of several lines, an uninstaller's stderr: each line
# without a Perl source location, secrets masked (OCP::ErrorLine). The
# "ERROR:" label goes, as the block names the failure already, and so does
# the indent the lines after the first share, which only lined them up under
# it. Blank lines go: the block is one paragraph. A foreign exception
# OCP::ErrorLine has a line for (user_line) is that line.
sub _error_lines {
    my ($err) = @_;
    my $text = OCP::ErrorLine::user_line($err) // (defined $err ? "$err" : '');
    $text =~ s/\A\s*ERROR:[ \t]*//;
    my ($first, @rest) = grep { /\S/ } split /\n/, $text;
    my ($cut) = sort { $a <=> $b } map { length +(/\A([ \t]*)/)[0] } @rest;
    my @lines;
    for my $line (grep { defined } $first, map { substr $_, $cut } @rest) {
        my ($lead) = $line =~ /\A([ \t]*)/;
        my $body = OCP::ErrorLine::one_line($line, empty => '');
        push @lines, $lead . $body if length $body;
    }
    return @lines ? @lines : (OCP::ErrorLine::one_line(undef));
}

# robocop reconciles OCPNodes: left running, it would see a worker vanish
# under it and provision a replacement -- a new paid server, created after the
# label search, that nothing is left to delete. Scaled to zero before the
# first delete. Best-effort: a cluster without robocop answers 404.
sub _stop_robocop {
    my ($self, $api) = @_;
    return if !$api || $self->_api_down;
    my $ok = eval {
        $api->patch('Deployment', 'robocop',
            namespace => 'ocp-system',
            patch     => { spec => { replicas => 0 } },
            type      => 'merge',
        );
        1;
    };
    if ($ok) {
        print "robocop stopped.\n";
        return 1;
    }
    my $err = $@ // q();
    return if OCP::ErrorLine::api_status_is($err, 404);
    # One line, as every API error is said (k396).
    my $why = OCP::ErrorLine::cause_line($err);
    print STDERR "  Warning: could not stop robocop ($why);"
               . " it may re-provision a worker.\n";
    return;
}

# The cluster lock (k481, OCP::Role::Cmd::ClusterLock), taken as soon as
# the API answers: before the node list is read, so the list the question
# shows is not changed under it by another run, and before the first change.
# Returns the refusal line when another run holds the lock, else nothing.
#
# No lock is no reason to stop. A teardown has to clean up a cluster whose
# API is half gone or that never had an ocp-system -- that is when people
# run it -- so an API that does not answer, or a Lease that cannot be read
# or written, is said on STDERR once and the run goes on unguarded. Only a
# lock another run holds stops it: that run is working, and is who the
# lock is for. --force does not change that: it confirms the teardown, it
# does not overrule a second operator.
#
# The refusal is told from a failure by its type
# (OCP::ClusterLock->is_refusal), not by its wording.
sub _lock_cluster {
    my ($self, $api) = @_;
    unless ($api) {
        # No kubeconfig.yaml at all is no cluster to lock: nothing to say.
        $self->_say_no_lock('the cluster API does not answer') if $self->_api_down;
        return;
    }
    return if eval { $self->_take_cluster_lock($api, 'destroy'); 1 };
    my $err = $@;
    return "$err" if $self->_cluster_lock_class->is_refusal($err);
    $self->_say_no_lock(OCP::ErrorLine::one_line($err));
    return;
}

# The release the cluster records (k487), read once the lock is held, so no
# other run moves the stamp between the read and the teardown. Returns the
# refusal when the cluster is newer than this ocp, or records a stamp that
# is no release; else nothing.
#
# A newer cluster is refused, --force or not: an older ocp may misread the
# OCPNodes and provider records a newer one wrote, and a server it does not
# find keeps running with nothing left that records it. An older cluster is
# torn down: refusing it would send someone looking for an old image while
# its servers bill. No object, or none stamped, is a cluster from before the
# stamp or an apply that did not finish: torn down as before.
#
# Only when the API answers. A read that fails is no reason to stop, as for
# the lock: said once on STDERR, and the teardown goes on.
sub _release_refusal {
    my ($self, $api) = @_;
    return unless $api;
    my $recorded = eval { $self->_cluster_object_class->new(api => $api)->recorded_release };
    unless ($recorded) {
        print STDERR '[WARN] Could not check which OCP release this cluster records ('
                   . OCP::ErrorLine::cause_line($@)."); the teardown goes on.\n";
        return;
    }
    return unless $recorded->{state} eq 'recorded';
    my $release  = $recorded->{version};
    my $relation = OCP::Versions->release_relation($release);
    return $relation eq 'newer'   ? OCP::Versions->newer_cluster_refusal($release)
         : $relation eq 'invalid' ? OCP::Versions->invalid_release_refusal($release)
         :                          undef;
}

sub _say_no_lock {
    my ($self, $why) = @_;
    print STDERR "[WARN] No cluster lock taken ($why): no other ocp command that takes\n";
    print STDERR "       the cluster lock is held off while this one runs. The teardown goes on,\n";
    print STDERR "       as it must for a cluster that is half gone.\n";
    return;
}

sub execute {
    my ($self, $args, $chain) = @_;

    my $file = $self->ocp->config;

    unless (-f $file) {
        die "Config file '$file' not found.\n";
    }

    my $config = OCP::Config->new(file => $file);

    $self->_say_keep_status_goes if $self->keep_status;

    my $secrets = OCP::Secrets->new(project_dir => $config->project_dir);
    # Initialize Hetzner provider if token available
    my $hetzner_token = $secrets->hetzner_token;
    my $hetzner_prov;
    if ($hetzner_token) {
        $hetzner_prov = OCP::Provider->for_spec(
            { provider => 'hetzner' },
            token        => $hetzner_token,
            cluster_name => $config->name,
        );
    }
    $self->_local_hetzner($hetzner_prov);
    $self->_local_token($hetzner_token);

    # The cluster API, if it still answers: its OCPNodes are the only record
    # of the workers robocop brought up (k177), its provider CRs hold the
    # tokens a worker was created with (k181).
    my $api = $self->_cluster_api($config);

    # The cluster lock (k481): another run holding it stops this one here,
    # before anything is read or changed. Held until execute ends -- through
    # the control planes too, abandoned below rather than released; a Ctrl-C
    # or TERM before that releases it (OCP::Role::Cmd::ClusterLock).
    if (defined(my $refused = $self->_lock_cluster($api))) {
        print STDERR '[!!] '.$refused;
        print STDERR "     Nothing was deleted. Run `ocp destroy` again once that run is done.\n";
        return 1;
    }

    # The release the cluster records (k487): a newer one, or a stamp that is
    # no release, stops the run here, before anything is read or deleted --
    # --force or not. Leaving execute releases the lock.
    if (defined(my $refused = $self->_release_refusal($api))) {
        my ($first, @rest) = split /\n/, $refused;
        print STDERR '[!!] '.$first."\n";
        print STDERR '     '.$_."\n" for @rest;
        return 1;
    }

    my $nodes = $self->_collect_nodes($config, $hetzner_prov, $api);

    # A paid server no token reaches is refused BEFORE anything is deleted
    # (k181). It used to be skipped without a word and the run ended on
    # "Cluster destroyed." while it kept billing. Going on with the rest
    # would be worse than stopping: the control planes take the API along,
    # and with it the OCPNode and the Secret -- the only record of that
    # server and the only token that could still delete it.
    my @no_token = grep {
        $_->{provider} eq 'hetzner' && $_->{providerId}
            && !$self->_hetzner_for($_)
    } @$nodes;
    if (@no_token) {
        print STDERR "[!!] Nothing was deleted: no Hetzner API token reaches these\n";
        print STDERR "     servers. They keep running and keep billing:\n";
        for my $node (@no_token) {
            printf STDERR "       - %s (id %s, %s)\n",
                   $node->{name}, $node->{providerId}, $node->{public_ip} // '-';
            print  STDERR "         ".$self->_no_token_reason($node)."\n";
        }
        print STDERR "     Put the project's Hetzner token into secrets.yaml (or\n";
        print STDERR "     restore the provider's Secret in ocp-system), then run\n";
        print STDERR "     `ocp destroy` again -- or delete them by hand:\n";
        print STDERR "       hcloud server delete <id>\n";
        return 1;
    }

    unless (@$nodes) {
        print "No nodes to destroy.\n";

        # The k98 report, as at the end of a teardown -- here before the
        # question, so the servers it names are known before the kubeconfig
        # goes. A hetzner control plane in the fallback used to reach it
        # through the delete line that deleted nothing; said instead (k345),
        # it leaves nothing to list, and the run lands here.
        $self->_report_mislabelled_servers($config,
            $hetzner_prov // $self->_hetzner_for({}));

        # k78: this early-return used to skip the cleanup that runs at
        # the bottom of execute(). It is exactly the shape a project takes
        # after a cluster was torn down out of band — status.yaml with
        # `nodes: []`, the spec slimmed down, no orphans at Hetzner — and
        # leaving deployed.yaml behind made the next `ocp apply` compare a
        # fresh cluster against the hashes of one that was gone (ADR 0004).
        # --keep_status opts out below.
        #
        # k304: but not unasked. An empty node list is also what a stale
        # status.yaml or a read that failed looks like while the cluster is
        # alive, and the kubeconfig is the way into it. So the same yes as
        # the main path -- a person at a terminal, or --force -- naming the
        # files. Nothing to remove, nothing to ask.
        #
        # Something said NOT torn down above ends the run on 1 here too
        # (k354), after the cleanup, which it does not change.
        my @files = $self->_project_state_files($config);
        return $self->_said_left_standing unless @files;

        my $listed = join ', ',
            map { path($_)->relative($config->project_dir) } @files;
        my $state  = "the local state of cluster '".$config->name."' (".$listed.')';
        unless ($self->force || $self->confirmed(
            question => 'Remove '.$state.'?',
            action   => 'removing '.$state,
            switch   => '--force',
        )) {
            print STDERR "Aborted; nothing was removed.\n";
            return 1;
        }

        $self->_cleanup_project_state($config);
        return $self->_said_left_standing;
    }

    print "Cluster: ", $config->name, "\n";
    print "Nodes to destroy:\n";
    for my $node (@$nodes) {
        print "  - $node->{name} ($node->{provider}, " . ($node->{public_ip} // '-') . ")\n";
    }
    print "\n";

    # Nothing has been deleted or changed up to here; a refusal leaves the
    # servers, robocop and the local state exactly as they were. Deleting the
    # cluster's servers needs a person's yes at a terminal; --force is the way
    # to confirm without one (k301).
    unless ($self->force || $self->confirmed(
        question => 'Are you sure you want to destroy this cluster?',
        action   => "destroying cluster '".$config->name."'",
        switch   => '--force',
    )) {
        print STDERR "Aborted; nothing was deleted.\n";
        return 1;
    }

    $self->_stop_robocop($api);

    # The key for the ssh-provider nodes: fetched ONCE, BEFORE the loop, in an
    # eval of its own. Three decisions in one block, and all three are about
    # never letting a cleanup step cost someone money.
    #
    #   * Why it is needed at all now. Until the two-tier decision this branch
    #     used the bootstrap key and could not fail: an unencrypted file, or
    #     no teardown. In secure mode there is no bootstrap key any more — an
    #     ssh machine trusts the admin key like every other machine — so the
    #     lookup is behind PIN2 and CAN die: wrong PIN, no terminal, no
    #     keys.yaml.
    #
    #   * Why before the loop. Each delete sits in its own eval so a host that
    #     is already gone is a warning, not the end of the run. A dying lookup
    #     inside the loop but outside those evals would abort the teardown
    #     midway — on a mixed cluster that leaves PAID Hetzner servers running
    #     because an ssh worker's key could not be unlocked. Hetzner deletes go
    #     through the API and need no SSH at all, so they must never depend on
    #     this.
    #
    #   * Why only when an ssh node is actually in the list. A pure Hetzner
    #     teardown must not grow a PIN2 prompt it never had.
    #
    # A failure here therefore downgrades to "the uninstall script did not
    # run on those machines", which is recoverable by hand, and says so. Its
    # reason is said without a croak location (k353, OCP::ErrorLine):
    # ssh_config's refusal of an ssh: key came with "at .../ClusterKey.pm
    # line N." on it. A refusal of several lines keeps its lines (k396):
    # one_line made one long line of it, the command it names to run buried
    # in the middle.
    #
    # The project key is the exception (k382, k396): asked or checked first,
    # outside the eval -- see _ssh_key_age_key.
    my $needs_ssh_key = grep {
        ($_->{provider} // '') eq 'ssh'
            && $_->{public_ip} && $_->{public_ip} ne '-'
    } @$nodes;

    my $ssh_key;
    if ($needs_ssh_key) {
        $self->_ssh_key_age_key($config);
        $ssh_key = eval {
            $self->cluster_ssh_key($config,
                provider => 'ssh',
                reason   => 'ocp destroy',
            );
        };
        unless ($ssh_key) {
            my @why = _error_lines($@);
            print STDERR "\n";
            print STDERR "[!!] Could not obtain the SSH key for the ssh-provider nodes:\n";
            print STDERR "     $_\n" for @why;
            print STDERR "     Their RKE2/K3s uninstall will be SKIPPED. Everything\n";
            print STDERR "     that costs money is deleted through the provider API\n";
            print STDERR "     and is unaffected.\n";
            print STDERR "     To clean those machines up later, run on each of them:\n";
            print STDERR "       rke2-uninstall.sh   # or k3s-uninstall.sh / k3s-agent-uninstall.sh\n";
            print STDERR "\n";
        }
    }

    # Delete nodes. $hinted keeps the migration diagnosis to one appearance
    # per run: six unreachable machines are six warnings, not six essays.
    #
    # @undeleted records the nodes whose PROVIDER delete failed -- a paid
    # server the API did not remove. It gates the cleanup below: status.yaml
    # is the only local record of a Hetzner server's providerId, so throwing
    # it away while the server is still running strands a billing machine with
    # no handle to find it by. That is the money-losing failure the ssh-key
    # block above guards against, in the one delete path that was not. An
    # existing-host (ssh/local) uninstall that fails is deliberately NOT
    # counted here: the machine is pre-existing, OCP never provisioned or
    # billed it, and the k116 branch below already treats "host already gone"
    # as a recoverable warning, not a stranded resource.
    #
    # Those go to @still_installed instead, as [ host, reason ]: the machines
    # that keep their RKE2/K3s install. They do not hold the cleanup back --
    # nothing in the local state is needed to reach them again, and a host
    # that is already gone would otherwise make the project impossible to tear
    # down -- but they do make the run incomplete: named at the end, exit 1
    # (k180).
    #
    # @unchecked, as [ host, [ warnings ] ]: machines uninstalled cleanly, but
    # where the uninstall had no tool for part of Cilium's datapath (no tc, no
    # iptables backend with -save and -restore), so that part may still be
    # there (k213). Not a failure -- the library's own outcome check passed --
    # but the next install on such a host meets it, so the run ends by naming
    # them and asking for a reboot.
    my $hinted = 0;
    my @undeleted;
    my @still_installed;
    my @unchecked;
    for my $node (@$nodes) {
        # The lock is abandoned before the first node that may carry the
        # API -- a control plane, or a server whose role no source knew
        # (k481): held through the control-plane deletes, so no ocp apply
        # can take it and scale robocop back up while they run, but with no
        # call to the API from here on. Its Lease lives in that API and goes
        # with it; released after it, the release would wait out a dead
        # API's timeout and then warn about a lock that went with the
        # cluster. Before the FIRST such node, not the last: with several
        # control planes the API goes when etcd loses its quorum, an ssh or
        # local one goes during its uninstall, and a server of unknown role
        # may be either. It is renewed once first, while the API still
        # answers, so it holds a full TTL from here (quietly skipped when
        # the API is already gone). A teardown that fails here and leaves
        # the API up leaves the Lease held by nobody alive: it expires by
        # its TTL (OCP::Role::Cmd::ClusterLock::_abandon_cluster_lock).
        $self->_abandon_cluster_lock if ($node->{role} // '') ne 'worker';

        print "Deleting $node->{name}...\n";

        # Every such node has an adapter: the refusal above saw to it (k181).
        if ($node->{provider} eq 'hetzner' && $node->{providerId}) {
            my $prov = $self->_hetzner_for($node);
            # The address goes along so its host key leaves known_hosts with
            # the machine (k168).
            my $ip = ($node->{public_ip} // '-') ne '-' ? $node->{public_ip} : undef;
            eval {
                $prov->delete_server($node->{providerId},
                    ($ip ? (host => $ip) : ()));
            };
            # One line, by OCP::ErrorLine (k363): the adapter's error ends in
            # a newline already, and "$@\n" left a blank line after it.
            if ($@) {
                print STDERR '  Warning: ' . OCP::ErrorLine::one_line($@) . "\n";
                push @undeleted, $node;
            }
        }
        # An existing-host node (ssh, local): the machine survives, so what we
        # remove is what we installed on it. The branch used to hard-code
        # `eq 'ssh'`, so a local-provider node fell through with nothing --
        # the same way a future provider type would silently fall through
        # today. Both consume OCP::Role::Provider::ExistingHost, so the
        # delete call is identical; only ssh needs the key (the cluster
        # key comes from above, resolved or already known to be unavailable
        # -- nothing in this branch may die).
        #
        # The uninstall target is the provider's OWN resolve_host, not the
        # node's public_ip -- so which nodes can be cleaned up is the provider's
        # call, expressed through the ExistingHost contract, rather than a
        # string test on the provider name here. A spec-fallback node with no
        # `host` in ocp.yaml arrives with public_ip '-'; that is passed through
        # as "no host". ssh has nowhere to go without one -- resolve_host dies
        # and the node is skipped, on STDERR and in the closing list (k396):
        # an ssh node from status.yaml, or an OCPNode, with no host recorded
        # was skipped without a word -- while the local
        # provider ignores the host entirely (resolve_host is a constant
        # 127.0.0.1) and still tears the box down. That last case is the bug
        # this closes: a `provider: local` cluster discovered only via the spec
        # fallback used to keep RKE2 installed after `ocp destroy` because the
        # old `public_ip ne '-'` gate dropped it (k146).
        elsif (OCP::Provider->known_type($node->{provider} // q())
               && $node->{provider} ne 'hetzner') {
            my $host_prov = OCP::Provider->for_spec(
                { provider => $node->{provider} },
                ($node->{provider} eq 'ssh' && $ssh_key
                    ? (ssh_key_path => $ssh_key->path)
                    : ()),
            );

            # '-' is the spec-fallback marker for "no host was recorded"; hand
            # the provider undef in that case so ssh's resolve_host dies rather
            # than treating '-' as a literal target, while local ignores it.
            my $ip = ($node->{public_ip} && $node->{public_ip} ne '-')
                ? $node->{public_ip} : undef;
            my $target = eval { $host_prov->resolve_host(host => $ip) };
            unless (defined $target && length $target) {
                my $why = defined $ip
                    ? OCP::ErrorLine::one_line($@, empty => 'no host to reach it at')
                    : 'no host recorded';
                print STDERR "  Skipped: $why, $node->{name} keeps its RKE2/K3s install.\n";
                push @still_installed, [ $node->{name}, $why ];
                next;
            }

            if ($node->{provider} eq 'ssh') {
                unless ($ssh_key) {
                    print STDERR "  Skipped: no SSH key, $target keeps its RKE2/K3s install.\n";
                    push @still_installed, [ $target, 'no SSH key' ];
                    next;
                }
            }

            print "  Uninstalling RKE2/K3s on $target...\n";
            my $result = eval {
                $host_prov->delete_server(undef, host => $target)
            };
            # ExistingHost::delete_server dies with the host, the exit code and
            # the uninstaller's stderr (k175); a provider that returns a
            # non-zero exit instead is the same failure. Either way the reason
            # is what gets printed -- a fixed "may already be down" threw it
            # away and left the operator guessing (k180). Its lines as they
            # are, without a Perl source location (k396): a run_command that
            # died over SSH carried one.
            my $why = $@;
            if (!$why && (!ref $result || ($result->{exit} // 0) != 0)) {
                my $exit   = ref $result ? $result->{exit} : '?';
                my $stderr = ref $result ? $result->{stderr} // '' : '';
                $stderr =~ s/\s+\z//;
                $why = "Uninstall of RKE2/K3s on $target failed (exit $exit)"
                     . (length $stderr ? ": $stderr" : '');
            }
            if ($why) {
                my @why = _error_lines($why);
                print STDERR "  Warning: could not uninstall on $target:\n";
                print STDERR "    $_\n" for @why;
                push @still_installed, [ $target, join "\n", @why ];
                # The migration hint names the bootstrap-vs-admin key story,
                # which is ssh-only. A local uninstall has no key.
                if ($node->{provider} eq 'ssh' && !$hinted++) {
                    print STDERR $ssh_key->migration_hint;
                }
            } else {
                print "  RKE2/K3s uninstalled on $target.\n";
                my $warnings = ref $result eq 'HASH' ? $result->{warnings} // [] : [];
                push @unchecked, [ $target, $warnings ] if @$warnings;
            }
        }
    }

    # Clear status + kubeconfig. Pulled into a helper so the early-return
    # path above ("no nodes to destroy") and the main path land at the same
    # code; the early-return bypass used to leave .ocp/deployed.yaml behind
    # when a cluster was torn down out of band (k78).
    #
    # Skipped entirely when a provider delete failed (k140): the local state
    # is the only record of the surviving server's providerId, and removing it
    # would leave a paid machine running with nothing to find it by. Keeping
    # status.yaml (and deployed.yaml, and the kubeconfig that still reaches the
    # live cluster) intact lets a re-run pick up exactly where this one
    # stopped once the cause is fixed.
    unless (@undeleted) {
        $self->_cleanup_project_state($config);
    }

    # Last, so it is the thing left on screen: a teardown that reported success
    # while paid machines kept running is the failure mode this is here for.
    $self->_report_mislabelled_servers($config,
        $hetzner_prov // $self->_hetzner_for({}));

    # A failed provider delete is the money-losing case: say so plainly, name
    # the survivors, and exit non-zero so callers and CI do not read this as a
    # clean teardown. Diagnosis on STDERR, per the output-channel rule (k105);
    # the "Cluster destroyed." payload below is only ever printed when the run
    # really did tear everything down.
    if (@undeleted) {
        print STDERR "\n";
        printf STDERR "[!!] Teardown INCOMPLETE: %d node(s) could not be deleted and\n",
               scalar @undeleted;
        print  STDERR "     are still running (and, at Hetzner, still billing):\n";
        for my $node (@undeleted) {
            printf STDERR "       - %s (%s, id %s)\n",
                   $node->{name}, $node->{provider},
                   $node->{providerId} // $node->{public_ip} // '?';
        }
        print  STDERR "     The local state is kept so a re-run can find them again:\n";
        print  STDERR "     fix the cause, then run `ocp destroy` again.\n";
    }

    # The machines that are not billed but not clean either (k180). The same
    # exit code as above: a caller needs to know "not everything is gone",
    # and the STDERR list says which kind of leftover it is.
    if (@still_installed) {
        print STDERR "\n";
        printf STDERR "[!!] Teardown INCOMPLETE: %d machine(s) keep their RKE2/K3s install:\n",
               scalar @still_installed;
        for my $left (@still_installed) {
            my ($host, $why) = @$left;
            my ($first) = split /\n/, $why;
            print STDERR "       - $host: $first\n";
        }
        # Not "once they are reachable" (k432): one may be listed for having
        # no host recorded, which no waiting makes reachable.
        print  STDERR "     Nothing is billed for them through OCP. To tear them down by hand,\n";
        print  STDERR "     run on each of them:\n";
        print  STDERR "       rke2-uninstall.sh   # or k3s-uninstall.sh / k3s-agent-uninstall.sh\n";
    }

    if (@unchecked) {
        print STDERR "\n";
        printf STDERR "[!] %d machine(s) uninstalled, but part of Cilium's datapath could not be\n",
               scalar @unchecked;
        print  STDERR "    checked there and may still be on them:\n";
        for my $left (@unchecked) {
            my ($host, $warnings) = @$left;
            print STDERR "       - $host: $_\n" for @$warnings;
        }
        print  STDERR "    Reboot them before RKE2/K3s is installed on them again.\n";
    }

    # What was left standing on purpose (k354) makes the run incomplete as
    # well: not "Cluster destroyed.", and exit 1.
    my $left = $self->_said_left_standing;
    return 1 if @undeleted || @still_installed || $left;

    print "\nCluster destroyed.\n";

    return 0;
}

# The end of a run that did all it could (k354): 0, or 1 when a line said
# that something is NOT torn down (or, in the k98 report, NOT deleted) --
# then after one line on STDERR saying so, so the run does not end on a
# cleanup line as if nothing were left. 1, as every incomplete teardown and
# an incomplete `ocp apply` exit.
sub _said_left_standing {
    my ($self) = @_;
    return 0 unless $self->_left_standing;
    print STDERR "\n";
    print STDERR "[!!] Teardown INCOMPLETE: the lines above that say NOT torn down\n";
    print STDERR "     (or NOT deleted) name what is left standing.\n";
    return 1;
}

# Remove the local files a successful destroy is meant to leave behind. Both
# paths through execute() -- the early "no nodes to destroy" return and the
# "nodes deleted, now tidy up" tail -- call this, so the local state dies with
# the cluster it described regardless of whether anything was actually torn
# down on the wire (k78).
#
# deployed.yaml goes with status.yaml, and for the same reason: both describe
# the cluster that was just deleted (ADR 0004). Leaving the manifest hashes
# behind made the next `ocp apply` compare a brand new cluster against the
# components of the old one — it announced "Registry already deployed (up to
# date)" on an empty ocp-system and then pointed CoreDNS at a registry that
# was never rolled out. Nothing on the way to that was an error, so nothing
# reported one.
#
# Since the cluster object (k480) `ocp apply` writes neither file: they are
# leftovers of a checkout from before it, found where
# OCP::ClusterObject->legacy_files says, and the cluster's state is in the
# object, which goes with the cluster. --keep_status keeps the leftovers for
# this one release (see _say_keep_status_goes). The encrypted kubeconfig is
# removed unconditionally — it is cluster access material, not cluster state.
sub _cleanup_project_state {
    my ($self, $config) = @_;

    my $kubeconfig = $self->_kubeconfig_file($config);
    for my $file ($self->_project_state_files($config)) {
        unlink $file;
        print $file eq $kubeconfig ? "Encrypted kubeconfig removed.\n"
                                   : 'Removed '.path($file)->basename.".\n";
    }
}

# The files _cleanup_project_state removes, those that exist, in the order it
# removes them. One list, so what the no-nodes question names (k304) is what
# goes.
sub _project_state_files {
    my ($self, $config) = @_;
    my %legacy = $self->_cluster_object_class->legacy_files($config);
    return grep { -f $_ }
        ($self->keep_status ? () : map { "$_" } @legacy{qw( status deployed )}),
        $self->_kubeconfig_file($config);
}

# --keep_status, said once on STDERR before anything else (k480): what it
# keeps, a leftover .ocp/status.yaml and .ocp/deployed.yaml, no `ocp apply`
# writes any more, and the option goes with the next release.
sub _say_keep_status_goes {
    my ($self) = @_;
    print STDERR "[WARN] --keep_status goes away in the next release. This run still keeps a\n";
    print STDERR "       leftover .ocp/status.yaml and .ocp/deployed.yaml; ocp apply writes\n";
    print STDERR "       neither any more: the cluster's state is in its cluster object\n";
    print STDERR '       ('.$OCP::ClusterObject::KIND.' '.$OCP::ClusterObject::NAMESPACE.'/'
               . $OCP::ClusterObject::NAME."), which goes with the cluster.\n";
}

sub _kubeconfig_file {
    my ($self, $config) = @_;
    return $config->project_dir->child('kubeconfig.yaml')->stringify;
}

1;

__END__

=synopsis

    ocp destroy            # prompts for confirmation
    ocp destroy --force    # skip prompt
    ocp destroy --keep_status   # keep a leftover .ocp/status.yaml and .ocp/deployed.yaml

=description

C<ocp destroy> tears down every node recorded for the current cluster,
across both providers:

=over 4

=item *

Hetzner — each node carrying a C<providerId> is deleted via
L<OCP::Provider::Hetzner/delete_server>; the encrypted SSH key the
project uploaded is left in place and may be re-used by a later C<ocp apply>.

The token comes from where the server came from.  A node whose
OCPNode names an C<OCPNodeProvider> is deleted with the token in that
provider's Secret, read while the cluster API answers; a node that names
none (a control plane from a leftover C<status.yaml>) with the local token from
C<secrets.yaml>, else the one in C<hetzner-default>.  The label search runs
under every distinct token.  A server that no token reaches stops the
teardown B<before anything is deleted>: its name, id and address and the
reason are printed on STDERR and the command returns 1.  Going on without it
would take the control plane down, and with it the OCPNode and the Secret —
the only record of that server and the only token that could delete it.

=item *

SSH / local — the RKE2/K3s uninstaller is run on the host.  A failure here
does not stop the tear-down: the reason the uninstaller gave (host, exit
code, its stderr) is printed on STDERR and the next machine is tried.  At
the end every machine that kept its install is listed with its reason and
the command returns 1.  A reason of several lines keeps its lines,
without a Perl source location.  An ssh machine with no host recorded -- an
OCPNode or a F<status.yaml> entry with no address -- has nowhere to send its
uninstall: it is skipped with a line on STDERR and listed at the end the same
way.  The local state is still removed — the
machine is not billed through OCP and nothing in C<status.yaml> is needed to
reach it again, while holding the cleanup back would make a project whose
host is already gone impossible to tear down.

=back

The key those SSH uninstalls use is resolved once, before the loop, and only
when the node list actually contains an ssh-provider machine (see
L<OCP::ClusterKey> — in secure mode that is the PIN2-protected admin key, so
it can fail; a Hetzner-only teardown never asks).  B<A failure to obtain it
does not stop the teardown.>  It is reported -- a refusal of several lines
with its lines --, the uninstall steps are skipped with a per-host line, and
every Hetzner server is still deleted through the API — those cost money, an
uninstall script does not.  The age key that opens F<keys.yaml> is the
exception, as it is for F<kubeconfig.yaml> below: a PIN1 that does not open
F<age.key.enc>, or a C<SOPS_AGE_KEY_FILE> or F<.ocp/age.key> this project's
files are not bound to, stops the run there, before anything is deleted,
with L<OCP::Secrets>' refusal.  Without a terminal (and no C<--pins-stdin>)
no PIN1 is asked, and the uninstalls are skipped as above.

Before the final line the teardown looks once more, under the C<ocp-cluster>
labels C<ocp apply> would have written a provider CR as
(C<< <type>-default >>), and B<names> anything still running there.  Those are
servers created while the worker path took the provider CR's own name for
the cluster name: they belong to this cluster but
carry a label no teardown searches.  They are reported, never deleted — the
label is generic, so a match can belong to another OCP cluster in the same
Hetzner project.  The printed C<hcloud> selector is the way to inspect and
remove them by hand, and it is also the way to find servers under a provider
that was added with C<ocp provider add --name> rather than by C<ocp apply>.
The report runs when no node was found to delete as well, before the
question about the local state.  A search under such a label that
fails is said on STDERR with its cause and the selector, B<NOT deleted>, and
not taken for one that found nothing.

Before anything else -- before a PIN is asked, the cluster API or a provider
is reached -- the C<nodes:> lists of the worker pools are checked, the lists
destroy reads machines off.  A list L<OCP::Config/validate>
refuses -- an entry that is no host name, address or mapping with C<host>,
or a list at all on a pool that counts its machines -- stops the teardown
with C<validate()>'s lines, all at once, in the text every command refuses
with (L<OCP::Role::Cmd/refuse_spec_errors>), on STDERR and exit 1,
and nothing is deleted.  So is the shape those lists and the control planes are read out
of: a C<control_planes> that is neither a mapping nor a list, a
C<control_planes> list entry that is no mapping, a C<workers> that is no list,
a worker pool that is no mapping.  Such an entry names no provider, and
destroy never guesses one, so it could only be skipped -- and a string there
may be the host of a control plane that nothing else records.  So is a
C<name>, or a C<host> where destroy reads one, that is a list, a mapping or
a boolean: the name is the C<ocp-cluster> label the servers are
searched by, and C<name: [prod]> missed every server under C<prod> that
F<.ocp/status.yaml> does not record; a host became a machine named
C<ARRAY(0x...)>.  A pool's C<host> is read on an ssh pool whose C<nodes:> is
no list -- never on a hetzner or local pool, where C<ocp apply> does not read
it either -- a control plane's on an ssh or local one, which the
fallback below lists (a hetzner one it does not).  So is the
C<public_ip> of a local control plane with no C<host>, which the fallback
lists it by.  Only
those: an F<ocp.yaml> that C<validate()> refuses for a key destroy reads
around or does not read -- C<gpu>, C<robocop>, a pool's
count, an unknown provider, a missing C<server_type>, a C<server_type>,
C<location> or C<image> of the wrong shape, more than seven control planes,
a C<name> of C<''> or C<0> (searched as written) -- is still torn down, so a
newer C<validate()> never stands between a cluster and its teardown.

The node list is merged from every source, one entry per machine
(matched by name, address or provider id): the C<nodes:> list of a
leftover C<.ocp/status.yaml> (see below); every OCPNode in the cluster, all roles, while the
cluster API answers (the only record of the workers robocop or
C<ocp node add> brought up); the Hetzner servers carrying this cluster's
label (L<OCP::Provider::Hetzner/list_servers_by_cluster>); and the worker
pools of C<ocp.yaml> that name their machines: the C<nodes: [...]> list, and
the single C<host:> of an ssh pool, read as C<ocp apply> reads it -- a host
Perl calls false, such as C<0>, names no machine.  A hetzner pool's
machines are found by label or by OCPNode, a local pool's by OCPNode.  The
C<control_planes> section of C<ocp.yaml> is a last resort, used only when
nothing else found a node.  A worker pool, or a control plane in that last
resort, whose provider destroy does not know is skipped and named on STDERR
with C<validate()>'s words for its provider -- for a pool's
C<provider: false> or C<provider: ''> that is C<provider required>.  A control
plane there is read as C<ocp apply> reads it: with no C<provider> it is
hetzner, and a C<host> Perl calls false, such as C<0>, names no machine.  An
ssh one with no host is skipped and named on STDERR the same way, with
C<validate()>'s C<host required for ssh>: there is nowhere to send
its uninstall.  A
hetzner one is not listed: there is no server id to delete it by, and its
server is found by its C<ocp-cluster> label -- the search before the last
resort, which found nothing if it runs -- or not at all.  The run says so,
on STDOUT when that search answered, and on STDERR, with the C<hcloud>
selector to look for it by hand, when none did (no token, or the search
failed): then it may still run.  A label search that fails anywhere else is
named on STDERR the same way, with its cause and the selector: a
server only it would have found keeps running.  An API that does not
answer is reported on STDERR and the teardown continues from the other
sources.  The key that opens C<kubeconfig.yaml> is not such a
failure: a PIN1 that does not open C<age.key.enc>, an empty PIN1 or
C<age.key.enc>, or a key this project's files are not bound to stops the run
before anything is listed or touched, with L<OCP::Secrets>' refusal --
C<HETZNER_API_TOKEN> set or not.  No key at all to open it -- no
F<.ocp/age.key>, no F<age.key.enc>, no C<SOPS_AGE_KEY_FILE> -- is said once on
STDERR, and the teardown goes on without the API.

With the OCPNodes unread that way, the worker of a C<provider: local> pool
is not found: its OCPNode is its only record, and nothing is uninstalled on
a guess -- the machine ocp runs on may hold another project's RKE2/K3s, or
one C<ocp apply> never set up.  One line on STDERR says that this pool's
worker, this machine, is B<NOT torn down>, and names the uninstall script to
run there by hand, by the cluster's distribution:
F</usr/local/bin/rke2-uninstall.sh>, or F</usr/local/bin/k3s-agent-uninstall.sh>
on K3s (both, with their distribution, when C<kubernetes:> cannot be read).
It is not said when a local node is on the list -- its uninstall on
C<127.0.0.1> runs every RKE2/K3s uninstall script on this machine, the
worker's too --, for a pool of C<nodes: 0>, which has no worker, or when
there is no F<kubeconfig.yaml> at all: then no cluster API was there to read
OCPNodes from.

Workers are torn down before the control planes, and robocop is scaled to
zero first so it does not provision a replacement for a worker it sees
disappear.  A Hetzner server is deleted together with its known_hosts
entries.

As soon as the cluster API answers, before the node list is read and
anything is changed, destroy takes the cluster lock (L<OCP::ClusterLock>,
the Lease C<ocp-system/ocp-run>) that C<ocp apply>, C<ocp update>,
C<ocp robocop bundle>, C<ocp node add>, C<ocp node rm>, C<ocp deploy-robocop>
and C<ocp deploy-image> take too.  When another run holds it, the teardown stops there: the lock's line
-- who holds it, for which command, since when and until when -- and
C<Nothing was deleted.> on STDERR, and the command returns 1, C<--force> or
not.  The lock is held through the control planes as well: before the first
of them -- or a server whose role is not known -- it is abandoned, not
released (L<OCP::ClusterLock/abandon>).  It is renewed one last time, its
renewer stops, no further call goes to the API, and the Lease stays held
for its full 120 seconds, so no other run takes the lock while the control
planes are torn down; the Lease then goes with the cluster.  A teardown
that fails there and leaves the API up leaves the Lease to expire, within
120 seconds of that renewal.  A teardown of
workers only releases the lock when it ends.  No lock is no reason to stop a
teardown: when the API does not answer, or the Lease cannot be read or
written, one C<[WARN]> on STDERR says that no lock was taken and why, and
the teardown goes on unguarded -- it has to clean up a cluster that is half
gone.  While the lock is held, Ctrl-C (or a C<TERM>) releases it and ends
the run at once, exit 130 (143), one line on STDERR saying so
(L<OCP::Role::Cmd::ClusterLock>); the local state is kept, and C<ocp
destroy> run again finishes the job.

With the lock held, destroy reads the OCP release the cluster records in
its cluster object (C<OCPCluster ocp-system/cluster>,
L<OCP::ClusterObject/recorded_release>), still before the node list is read
and anything is changed.  A cluster that records a newer release than this
ocp is refused: an older ocp may misread the OCPNodes and provider records
a newer one wrote, and a server it does not find keeps running with nothing
left that records it.  The refusal names the image of the cluster's release
(C<raudssus/ocp:E<lt>releaseE<gt>>) on STDERR, with C<Nothing was changed.>;
nothing is deleted, robocop is left running, the lock is released, and the
command returns 1, C<--force> or not.  A stamp that is no OCP release (see
L<OCP::Versions/release_relation>) is refused the same way, naming the
value.  A cluster that records an older release, or the same one, is torn
down -- so is one with no cluster object or no stamp in it.  When the API
does not answer, nothing is read and nothing is said about the release;
when the read fails otherwise, one C<[WARN]> line on STDERR says the
release could not be checked, and why, and the teardown goes on.

C<ocp apply> keeps what the cluster became in its cluster object,
C<OCPCluster ocp-system/cluster>, which lives in the cluster and goes with it:
destroy does not touch it.  A checkout from before that object may still hold
F<.ocp/status.yaml> and F<.ocp/deployed.yaml>, the files the state was kept
in then (L<OCP::ClusterObject/legacy_files>).  C<ocp apply> adopts them into
the object, but keeps F<status.yaml> while it names a machine no OCPNode
carries, and destroy reads that file's C<nodes:> list itself, so such a
machine is still found and deleted.  This release only: the next one reads no
F<status.yaml>.

After the run, a leftover C<.ocp/status.yaml> and C<.ocp/deployed.yaml> are
removed (unless C<--keep_status> is set), each said on STDOUT, and the
encrypted C<kubeconfig.yaml> is deleted.  Leaving C<deployed.yaml> behind was the bug behind C<ADR 0004>:
a fresh C<ocp apply> compared a brand-new cluster against the hash file of
the previous one and announced every component as "up to date" against a
registry that was never rolled out.  Cleanup runs even when no nodes were
found to delete — a teardown that discovers nothing on the
wire is exactly the shape a project directory takes after a cluster was
torn down out of band.  It is asked for first, the way the teardown is:
an empty node list is also what a failed
read looks like while the cluster is alive, and the kubeconfig is the way in.
The question names the files that would go; it needs a person at a terminal
or C<--force>, and a no keeps every file and returns 1.  With nothing to
remove nothing is asked.  It is B<skipped>, though, when any provider delete
failed: the survivor is still running (and still billing), and the
kubeconfig that reaches its OCPNode, or a leftover C<status.yaml> that
records its C<providerId>, is what lets a re-run find it and finish the job.

A teardown that leaves something standing on purpose B<returns 1>.  Each
such thing is said on STDERR as the run meets it, with B<NOT torn down>: a
worker pool or control plane skipped for its provider or for want of a host,
a hetzner control plane no label search answered for, a label search that
failed, an OCPNode whose provider is unknown here, a local pool's worker with
the OCPNodes unread (above) -- and the servers under the old
C<< <type>-default >> label, or a failed search under it, which the report
above says B<NOT deleted>.
The run still does everything else it can: the deletes, the uninstalls and
the cleanup of the local state go on as described above, which none of
these change.  It then ends on one line on STDERR,
C<Teardown INCOMPLETE: the lines above that say NOT torn down (or NOT
deleted) name what is left standing.>, instead of C<Cluster destroyed.>.

=opt force

    --force, -f

Skip the C<Are you sure?> prompt; the only way to destroy without a
terminal.  Otherwise the question is asked on STDERR, and the command aborts
unless the answer is C<y> or C<yes> (case-insensitive).  An abort deletes
nothing, leaves the local state alone and returns 1.

The confirmation is asked on a terminal only.  Without one (a pipe,
a CI step, a here-string, a closed STDIN) the command does not read STDIN at
all: it says on STDERR that it needs a person at a terminal or C<--force>,
deletes nothing and returns 1.  A piped C<y> is not a confirmation.

When no node is found, C<--force> likewise skips the question before the
local state is removed.

C<--force> does not skip the cluster lock (see L</DESCRIPTION>): it
confirms this teardown, it does not overrule another run.  A cluster locked
by a running C<ocp apply>, C<update> or C<destroy> is refused with
C<--force> as without it.

Nor does it skip the release check (see L</DESCRIPTION>): a cluster that
records a newer OCP release than this ocp, or a stamp that is no release,
is refused with C<--force> as without it.

=opt keep_status

    --keep-status

Keep a leftover C<.ocp/status.yaml> and C<.ocp/deployed.yaml> in place
after teardown.  B<This option goes away in the next release>, and says so
on STDERR when it is given: C<ocp apply> writes neither file any more, and
the state of a cluster is in its cluster object, which goes with the
cluster.  It changes what is removed, not the exit code: a teardown that
leaves something standing returns 1 either way.

=method execute

    $cmd->execute($args, $chain)

Dies with the lines of L<OCP::Config/validate> on a worker pool C<nodes:>
list it cannot read, on a C<control_planes> or C<workers> in a
shape it cannot read, an entry that is no mapping among them, or
on a C<name> or a C<host> it reads that is no string, before it
touches anything.  Then lists the
candidate nodes, asks for confirmation on a terminal (unless
C<--force>, the only way without a terminal; without one it returns 1 having
touched nothing), deletes each via its provider and, on a clean run, removes
the local state and the encrypted kubeconfig and returns 0.  A failed or skipped SSH/local
uninstall does not stop the run and does not keep the local state, but it is
named with its reason at the end and the command returns 1.  A
failed B<provider>
delete — a Hetzner server the API did not remove — is different: the local
state is B<kept> so a re-run can find the survivor by its C<providerId>, the
teardown is reported B<incomplete> on STDERR, and the command returns
non-zero.  Anything said B<NOT torn down> (or, by the old-label
report, B<NOT deleted>) on the way makes it return 1 as well, after the
cleanup, which it leaves as it is: the run ends on C<Teardown INCOMPLETE>
instead of C<Cluster destroyed.>.

An uninstall that succeeded but could not check part of Cilium's datapath on
its machine -- no C<tc>, no iptables backend with C<-save> and C<-restore>
(L<Rex::Rancher::Uninstall/uninstall_warnings>) -- is not a failure: its
warnings go to STDERR as they come, and the run ends by naming those machines
with them and asking for a reboot before the next install.

=seealso

L<OCP::Cmd::Apply>, L<OCP::Cmd::Status>, L<OCP::Provider::Hetzner>,
L<OCP::Config>, L<OCP::Secrets>

=cut
