package OCP::Role::Cmd::Machines;
# ABSTRACT: Every machine of a cluster, and their authorized_keys

use OCP::Cmd::Apply::Bootstrap ();
use OCP::Cmd::Apply::CR ();
use OCP::Config ();
use OCP::ErrorLine ();
use OCP::SSH;

use Moo::Role;

requires qw( provider_crs );

# What `ocp keys secure` (k96) and `ocp keys operator add|rm` (k216) share:
# finding every machine of the cluster, and adding a public key to -- or
# removing one from -- root's authorized_keys there over SSH. Written for k96
# in OCP::Cmd::Keys::Secure and moved here unchanged when the operator
# commands needed the same walk over the same machines.

# The cluster API. Injectable for tests, the way OCP::Cmd::Destroy has it;
# otherwise OCP::Role::Cmd's cluster_api, on first use.
has k8s => (is => 'rw');

#
# Machines
#

# The key paths _machines reads of ocp.yaml: what `ocp keys operator add|rm`
# and `ocp keys secure --drop-bootstrap` on a project that is secure already
# declare as their spec_paths, so OCP::Role::Cmd refuses their lines in
# validate()'s words before the age key, a PIN or the cluster is asked (k346,
# k400). Those commands do not run validate() (k321): the walk below died
# inside Perl on an entry that is no mapping ("Not a HASH reference ...
# internal error"), after PIN1, and a host that is a list became the machine
# ARRAY(0x...).
#
# Only what is read, as ocp destroy has it (k323, k326, k335): the shape of
# control_planes and of each entry; each entry's host, public_ip and name,
# whatever the provider -- its address is its host, else its public_ip, and
# cluster_status reads the first one's public_ip before its host; each
# entry's address, and under address: private (k453) its private_ip, which
# takes public_ip's part there, for the walk as for cluster_status (k510); no
# private_ip under public (k493: a list there died in cluster_status after
# PIN1, and an address that is no choice was taken for public without a
# word); the name
# is the machine's (k306: a list in either became the machine ARRAY(0x...),
# or died in cluster_status after PIN1); the shape of workers and of each
# pool, and in a pool whose provider OCP knows the nodes as worker_ocpnodes
# reads them -- a list of hosts for ssh, a count for the others -- and an ssh
# pool's host where no nodes: list stands beside it. With nodes: N the
# control planes are N copies of one entry, said once (k322). And a pool's
# labels and taints, which worker_ocpnodes puts on each OCPNode it reads
# (OCP::Cmd::Apply::CR, OCP::NodeMeta): a taints: foo croaked there, after
# PIN1 (k400).
#
# Machines picks the paths; the lines are OCP::Config::spec_errors', which
# are validate()'s own (k306).
sub machines_spec_paths {
    my ( $self, $config ) = @_;

    # The pools whose host worker_ocpnodes reads: ssh, no nodes: list beside.
    my $workers = $config->workers;
    my @ssh_hosts = ref $workers eq 'ARRAY'
        ? map  { "workers[$_].host" }
          grep { my $w = $workers->[$_ - 1];
                 ref $w eq 'HASH' && !ref $w->{provider} && ($w->{provider} // '') eq 'ssh'
                 && ref $w->{nodes} ne 'ARRAY' } 1 .. @$workers
        : ();

    # The private_ip of each control plane on address: private, where the
    # walk and cluster_status read it (k493, k510).
    my $cps = $config->control_planes;
    my @private = map  { "control_planes[$_].private_ip" }
                  grep { $config->uses_private_address($cps->[$_ - 1]) } 1 .. @$cps;

    return (
        'control_planes', 'control_planes[*]', map({ "control_planes[*].$_" } qw( host public_ip name address )),
        @private,
        'workers', 'workers[*]', map({ "workers[*].$_" } qw( nodes labels taints )), @ssh_hosts,
    );
}

# Every machine of this cluster that exists, as { name, address, role }: the
# OCPNodes when the cluster can be asked (every role -- status.publicIP, else
# spec.host, the address OCP installed them over; the control planes' too;
# under address: private that is the node's address in its Hetzner network,
# which OCP::Node resolves from spec.address), the control planes of ocp.yaml
# with a known address -- under address: private their private_ip (k510), as
# cluster_status reads it --, and the first one at the address cluster_status
# finds for it. The OCPNodes go first, so their
# addresses win. Nothing is read of .ocp/status.yaml: its nodes: list had no
# control-plane writer since February 2026 (k480).
#
# One machine shows up under several sources, and not always under the same
# address: an ssh control plane is a hostname in ocp.yaml and may be an IP in
# its OCPNode. So, as in OCP::Cmd::Destroy, a name (its first label) or an
# address already seen is the same machine.
#
# Second return: ocp.yaml pool hosts with no OCPNode. Not machines yet --
# nothing has joined them -- but they will need the keys when they do.
sub _machines {
    my ( $self, $config, $api ) = @_;

    my ( @machines, %seen );
    my $add = sub {
        my ( $name, $address, $role ) = @_;
        return unless defined $address && length $address && $address ne '-';
        my @ids = ( 'addr:'.lc $address );
        push @ids, 'name:'.lc( (split /\./, $name, 2)[0] ) if defined $name && length $name;
        # A second source for a known machine still teaches its other ids.
        my $known = grep { $seen{$_} } @ids;
        $seen{$_} = 1 for @ids;
        return if $known;
        push @machines, { name => $name // $address, address => $address, role => $role };
    };

    my @nodes = $api ? $self->_ocpnodes($api) : ();
    $add->($_->{metadata}{name}, $_->{status}{publicIP} || $_->{spec}{host},
           $_->{spec}{role} // 'worker') for @nodes;

    my $hetzner = 0;
    for my $cp (@{ $config->control_planes }) {
        my $provider = $cp->{provider} // 'hetzner';
        my $name = $cp->{name}
            // ( $provider eq 'ssh' && $cp->{host}
                 ? (OCP::Cmd::Apply::Bootstrap::host_name_parts($cp->{host}))[0]
                 : $provider eq 'hetzner' ? 'police'.++$hetzner : undef );
        # Under address: private (k453) its public address is closed to OCP:
        # it is reached at its private_ip, as cluster_status reaches it (k510).
        my $address = $config->uses_private_address($cp)
            ? $cp->{private_ip} // $cp->{host}
            : $cp->{host} // $cp->{public_ip};
        $add->($name, $address, 'control-plane');
    }
    # The first control plane where ocp.yaml names no address for it (a
    # Hetzner one without a pinned public_ip, no OCPNode to say it): the host
    # of the kubeconfig's API server. Under the name apply gives its OCPNode,
    # so an OCPNode that already said it at another address (NAT, a private
    # network) keeps it one machine.
    my $status = $config->cluster_status(api => $api);
    $add->($config->control_plane_node_name(0), $status->{public_ip}, 'control-plane');

    my %named = map { $_->{metadata}{name} => 1 } @nodes;
    my @pending =
        grep { !$named{ $_->{name} } && !$seen{ 'addr:'.lc $_->{host} } }
        map  { { name => $_->{metadata}{name}, host => $_->{spec}{host} } }
        grep { defined $_->{spec}{host} && length $_->{spec}{host} }
        OCP::Cmd::Apply::CR::worker_ocpnodes($config);

    return ( \@machines, \@pending );
}

# Every OCPNode, as plain hashes. A cluster that has a kubeconfig but does not
# answer is not "no workers": the workers would be unknown and skipped. So it
# stops here, before anything was asked or changed; _ocpnodes_unreadable says
# what skipping them would have cost the command at hand.
sub _ocpnodes {
    my ( $self, $api ) = @_;

    my $list = eval { $api->list('OCPNode', namespace => 'ocp-system') };
    unless ($list) {
        my $why = $self->_oneline($@ || 'no answer');
        die "ERROR: Could not read the OCPNodes from the cluster API: $why\n"
          . $self->_ocpnodes_unreadable;
    }

    return map { ref $_ eq 'HASH' ? $_ : $api->k8s->object_to_struct($_) }
           @{ $list->items // [] };
}

# The rest of that message; a consumer says what is at stake for it.
sub _ocpnodes_unreadable {
    return "       Without them the workers are unknown. Nothing was changed;\n"
         . "       run the command again once the cluster answers.\n";
}

# The cluster API, or undef when the project has no kubeconfig.yaml (never
# deployed, or deployed and destroyed). A key problem stops in OCP::Secrets'
# words, as the read here always did; a client that cannot be built, or an
# API that does not answer, stops in the words _ocpnodes says it with, naming
# the server (k399): the workers would be unknown.
sub _cluster_api {
    my ( $self, $config, $secrets ) = @_;

    return $self->k8s if $self->k8s;
    return undef unless $secrets->has_kubeconfig;

    my ($api, $why) = $self->cluster_api(optional => 1);
    die "ERROR: Could not read the OCPNodes from the cluster API: $why\n"
      . $self->_ocpnodes_unreadable
        unless $api;
    return $self->k8s($api);
}

# Hetzner is in this project when a control plane, a worker pool or an
# OCPNodeProvider says so. Undef when only the providers could tell and they
# could not be read (k433): said on STDERR here, in one line, and the caller
# says what the unknown answer costs it -- it was 0, "no Hetzner", unsaid.
sub _uses_hetzner {
    my ( $self, $config, $api ) = @_;

    return 1 if grep { ($_->{provider} // 'hetzner') eq 'hetzner' } @{ $config->control_planes };
    return 1 if grep { ($_->{provider} // '') eq 'hetzner' } @{ $config->workers };
    return 0 unless $api;
    my @crs = $self->provider_crs($api, unread => \my $unread);
    if (defined $unread) {
        print STDERR "[!!] $unread\n";
        print STDERR "     Whether this project uses Hetzner is unknown.\n";
        return;
    }
    return 1 if grep { ($_->{spec}{type} // '') eq 'hetzner' } @crs;
    return 0;
}

#
# One machine
#

# Appends public keys to root's authorized_keys unless a line already carries
# the key's blob -- the blob, not the line: the same key under another
# comment or behind options is the same key. Each key is [ line, word ], the
# word naming it in the answer ("admin key added"). $key is [ path, label ],
# the key to log in with. Returns what it did, in words.
sub _append_keys {
    my ( $self, $m, $key, @public ) = @_;

    my @adds;
    for my $pk (@public) {
        my ( $line, $word ) = @$pk;
        chomp $line;
        my $blob = $self->_key_blob($line);
        push @adds, 'add '.$self->_sq($line).' '.$self->_sq($blob).' '.$self->_sq($word);
    }

    my $script = join "\n",
        'set -e',
        'umask 077',
        'd=/root/.ssh',
        'f=$d/authorized_keys',
        'mkdir -p "$d"',
        'chmod 700 "$d"',
        'touch "$f"',
        'chmod 600 "$f"',
        # A last line without its newline would swallow the first key added.
        'if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f"; fi',
        'has() { awk -v b="$1" \'{ for (i = 1; i <= NF; i++) if ($i == b) { f = 1; exit } } END { exit !f }\' "$f"; }',
        'add() { if has "$2"; then echo "$3 key already there"; else printf \'%s\n\' "$1" >> "$f"; echo "$3 key added"; fi; }',
        @adds,
        '';

    my $res = $self->_ssh($m, $key)->run_script($script);
    die $self->_ssh_failure($res) if $res->{exit};

    my @did = grep { /\S/ } split /\n/, ($res->{stdout} // '');
    return @did ? join(', ', @did) : 'keys in place';
}

# Removes every authorized_keys line carrying $blob, logged in with the admin
# key $key ([ path, label ]). Returns how many.
sub _remove_blob {
    my ( $self, $m, $key, $blob ) = @_;

    my $script = join "\n",
        'set -e',
        'umask 077',
        'f=/root/.ssh/authorized_keys',
        'if [ ! -f "$f" ]; then echo 0; exit 0; fi',
        't="$f.ocp-keys"',
        ': > "$t"',
        'n=$(awk -v b='.$self->_sq($blob).' -v out="$t" \'{ m = 0; for (i = 1; i <= NF; i++) if ($i == b) m = 1 } m { c++; next } { print > out } END { print c + 0 }\' "$f")',
        # cat into the file rather than mv over it: owner, mode and any
        # SELinux label stay the ones it had.
        'cat "$t" > "$f"',
        'rm -f "$t"',
        'echo "$n"',
        '';

    my $res = $self->_ssh($m, $key, 'admin')->run_script($script);
    die $self->_ssh_failure($res) if $res->{exit};

    my ($n) = ($res->{stdout} // '') =~ /(\d+)\s*\z/;
    die "unexpected answer: ".$self->_oneline($res->{stdout} // '')."\n" unless defined $n;
    return $n;
}

# Undef when the admin key opens $m, the reason otherwise.
sub _admin_refused {
    my ( $self, $m, $key ) = @_;

    my $res = eval { $self->_ssh($m, $key, 'admin')->run('true') };
    return $self->_oneline($@) unless $res;
    return undef unless $res->{exit};
    return $self->_ssh_failure($res);
}

# $key is [ path, label ]; $purpose names the admin key to OCP::SSH, so a
# refusal says which key is missing (k209). The bootstrap key has none.
sub _ssh {
    my ( $self, $m, $key, $purpose ) = @_;
    my ( $path, $label ) = @$key;
    return OCP::SSH->new(
        host      => $m->{address},
        user      => 'root',
        key_file  => $path,
        key_label => $label,
        ($purpose ? (key_purpose => $purpose) : ()),
    );
}

#
# Helpers
#

sub _machine_label {
    my ( $self, $m ) = @_;
    return $m->{name} eq $m->{address} ? $m->{name} : $m->{name}.' ('.$m->{address}.')';
}

# The base64 body of an authorized_keys line: what identifies the key, with
# the type in front and the comment after it left out.
sub _key_blob {
    my ( $self, $line ) = @_;
    my ($blob) = $line =~ m{\A\s*\S+\s+([A-Za-z0-9+/]+=*)(?:\s|\z)};
    die "Not an SSH public key: ".$self->_oneline($line)."\n" unless defined $blob;
    return $blob;
}

sub _sq {
    my ( $self, $s ) = @_;
    $s =~ s/'/'\\''/g;
    return "'".$s."'";
}

sub _ssh_failure {
    my ( $self, $res ) = @_;
    my $why = $res->{stderr} // '';
    $why = $res->{stdout} // '' unless $why =~ /\S/;
    $why = 'ssh exited with '.($res->{exit} // '?') unless $why =~ /\S/;
    return $self->_oneline($why);
}

# As OCP::Cmd::Init says a failure (k342). Nothing left stays '': the callers
# put their own words in front ("unexpected answer: ").
sub _oneline {
    my ( $self, $s ) = @_;
    return OCP::ErrorLine::one_line($s, empty => '');
}

1;

__END__

=head1 SYNOPSIS

    package OCP::Cmd::Keys::Something;
    use Moo;
    with 'OCP::Role::Cmd', 'OCP::Role::Cmd::Machines';

    my $api = $self->_cluster_api($config, $secrets);
    my ($machines, $pending) = $self->_machines($config, $api);
    for my $m (@$machines) {
        $self->_append_keys($m, [ $key->path, $key->label ], [ $public, 'operator' ]);
    }

=head1 DESCRIPTION

What L<OCP::Cmd::Keys::Secure> and the operator commands
L<OCP::Cmd::Keys::Operator::Add> and L<OCP::Cmd::Keys::Operator::Rm>
share.

C<machines_spec_paths> returns the key paths of F<ocp.yaml> C<_machines>
reads: C<control_planes> and C<workers>, each entry and pool,
each control plane's host, C<public_ip>, C<name> and C<address> and, under
C<address: private>, its C<private_ip>, a pool's
C<nodes>, C<labels> and C<taints>, and an ssh pool's host where no C<nodes>
list stands beside it. A consumer returns them from its
L<OCP::Role::Cmd/spec_paths>, and L<OCP::Role::Cmd/refuse_spec_errors>
refuses their lines, L<OCP::Config/validate>'s own, before the command runs:
before the age key, a PIN or the cluster.

C<_machines> lists every machine of the cluster as C<< { name, address, role } >>:
each OCPNode in C<ocp-system> when the cluster can be asked (at
C<status.publicIP>, else C<spec.host>), plus the control planes of
F<ocp.yaml> (at their host, else C<public_ip>; under C<address: private> at
their C<private_ip>, else host, as L<OCP::Config/cluster_status> reaches
them), the first one at the address L<OCP::Config/cluster_status>
finds for it (with the API handle, so a Hetzner control plane without a
pinned C<public_ip> is found at the kubeconfig's API server), deduplicated by
name or address. F<.ocp/status.yaml> is not read. Its second
return are the F<ocp.yaml> pool hosts that have no OCPNode yet. A kubeconfig
whose cluster does not answer dies before anything is changed;
C<_ocpnodes_unreadable> is the consumer's say in that message.

C<_append_keys> appends public keys to F</root/.ssh/authorized_keys> unless
their blob is already there; C<_remove_blob> removes every line carrying a
blob, logged in with the admin key, keeping owner, mode and the other lines;
C<_admin_refused> tries the admin key alone. They speak to the machine through
L<OCP::SSH>.

The consumer also consumes L<OCP::Role::Cmd>. The C<k8s> attribute takes an
API handle (tests); otherwise C<_cluster_api> takes one from
L<OCP::Role::Cmd/cluster_api>, checked with one C<GET /version>: one that does
not answer stops the command naming the server, before anything is changed.

=cut
