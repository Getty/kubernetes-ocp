package OCP::Provider;
# ABSTRACT: Provider factory for infrastructure backends

use strict;
use warnings;

use OCP::Choices;
use Scalar::Util ();

# The provider types OCP can build -- one _build branch each, below.
#
# This is the ONE place the set is written down. Everything that needs it
# asks here: OCP::Config::validate, `ocp provider add --type`, `ocp node
# add`'s flag check, and OCP::Role::Cmd's name-vs-type hint all used to spell
# it out again, four hand-maintained copies of three words (k103).
#
# It sits with the factory because the factory decides: a type OCP supports
# is exactly a type _build knows how to construct, and nothing else. To keep
# this list and that dispatch from drifting apart across the ten lines
# between them, t/75-unknown-input-lists-choices.t builds every type in the
# list and asserts a type outside it is refused.
#
# The one reader that cannot call Perl is the CRD enum in
# share/robocop/crds/ocpnodeprovider.yaml, which today lists two of these
# three -- see k110, which will need this list to compare against.
my @TYPES = qw(hetzner ssh local);

sub types { return @TYPES }

sub known_type {
    my ($class, $type) = @_;
    return 0 unless defined $type;
    return scalar grep { $_ eq $type } @TYPES;
}

# The cluster-wide GPU switches, read off an OCPNodeProvider CR.
#
# They ride on the provider CR rather than the OCPNode CR because robocop
# never sees ocp.yaml: the provider CR is the one channel through which the
# cluster-wide gpu.enabled / gpu.driver reach a worker robocop joins (k31).
# `ocp apply` writes them there (OCP::Cmd::Apply::CR::ensure_provider_cr);
# from_cr's callers -- OCP::Robocop::Controller, the CLI reconcile path of
# `ocp apply`, and (since k358) `ocp node add`'s own join (robocop off)
# -- read them back here and hand them to OCP::Node as gpu_enabled / gpu_driver.
#
# It lives at the factory layer, next to from_cr, and reads only spec.gpu --
# never provider-type-specific fields -- so the same parse serves hetzner, ssh
# and local without the adapter classes carrying the flags.
#
# Normalised the way OCP::Config normalises the same two ocp.yaml keys: 0/1 for
# enabled (the CR stores a JSON boolean neither OCP::Node nor the Rexfile should
# have to know about), the string for driver. Absent stays absent -- a key that
# is not present in the returned list, so OCP::Node leaves the parameter out and
# OCP::Rex's own defaults win. That is the behaviour a provider CR predating the
# field must keep.
sub gpu_flags_from_cr {
    my ($class, $cr) = @_;

    my $gpu = ($cr->{spec} && $cr->{spec}{gpu}) || {};

    my %flags;
    my $enabled = $gpu->{enabled};
    $flags{gpu_enabled} = $enabled ? 1 : 0 if defined $enabled;

    my $driver = $gpu->{driver};
    $flags{gpu_driver} = $driver if defined $driver && length $driver;

    # gpu.toolkit (k223): false means the GPU Operator runs no toolkit
    # DaemonSet, so the install task writes the node's CDI specs itself.
    my $toolkit = $gpu->{toolkit};
    $flags{gpu_toolkit} = $toolkit ? 1 : 0 if defined $toolkit;

    # gpu.amd.integrated (k253): set up integrated AMD GPUs (a Ryzen iGPU or
    # APU) on every node of the provider. A CR an older ocp wrote has no
    # spec.gpu.amd: absent, and OCP::Node leaves the Rexfile's 0 in charge.
    my $integrated = ($gpu->{amd} || {})->{integrated};
    $flags{gpu_amd_integrated} = $integrated ? 1 : 0 if defined $integrated;

    return %flags;
}

# ocp.yaml's system: block (timezone, locale, ntp) off an OCPNodeProvider CR,
# for OCP::Node -- the same channel and the same contract as gpu_flags_from_cr
# above (k217): `ocp apply` writes spec.system, robocop and the CLI reconcile
# paths read it back here. ntp comes back 0/1; absent stays absent, so a CR
# predating the field leaves the Rexfile's defaults in charge.
sub system_flags_from_cr {
    my ($class, $cr) = @_;

    my $system = ($cr->{spec} && $cr->{spec}{system}) || {};

    my %flags;
    $flags{timezone} = $system->{timezone}
        if defined $system->{timezone} && length $system->{timezone};
    $flags{locale} = $system->{locale}
        if defined $system->{locale} && length $system->{locale};
    $flags{ntp} = $system->{ntp} ? 1 : 0 if defined $system->{ntp};

    return %flags;
}

# Two entry points, one dispatch.
#
# `for_spec` is the CLI/bootstrap path: the control plane spec is a plain hash
# from the YAML file, and credentials (Hetzner token, SSH key path) come in as
# named arguments because the CLI just decrypted them.
#
# `from_cr` is the in-cluster path: an OCPNodeProvider CR is the source of
# truth, and the Hetzner token lives in a Kubernetes Secret that only a
# Kubernetes client can fetch.
#
# Both normalise to the same %args shape and call _build(). Adding a fourth
# provider is one `elsif` in _build(); the entry points stay thin because they
# only know how to gather credentials, not how to dispatch.
sub from_cr {
    my ($class, $cr, %opts) = @_;

    my $type = $cr->{spec}{type} // 'hetzner';
    my %args = (
        type => $type,
        ($opts{k8s} ? (k8s => $opts{k8s}) : ()),
    );

    if ($type eq 'hetzner') {
        my $k8s = $opts{k8s}
            or die "from_cr: k8s client required for hetzner provider\n";

        my $name = $cr->{metadata}{name};
        my $ns   = $cr->{metadata}{namespace} // 'ocp-system';

        require MIME::Base64;
        my $hspec  = $cr->{spec}{hetzner} // {};
        my $ref    = $hspec->{tokenSecretRef} // {};
        my $secret_name = $ref->{name}
            or die "from_cr: spec.hetzner.tokenSecretRef.name missing\n";
        my $secret_key  = $ref->{key} // 'token';

        # The token Secret is in the cluster only while robocop runs there
        # (k482). Without it the CLI hands in the token it decrypted from
        # secrets.yaml -- and only for the <type>-default CR apply derives from
        # those secrets, never for a CR from `ocp provider add`, which may hold
        # another project's token (k181). The caller decides that; here the
        # rule is only: a Secret that is there wins, a 404 is the one answer
        # that lets a handed-in token stand in, and every other failed read
        # dies with its cause, token or not -- a 403 or a 5xx says nothing
        # about whether the Secret exists.
        my $secret = eval {
            $k8s->get(
                'Secret',
                name      => $secret_name,
                namespace => $ns,
            );
        };
        if (my $err = $@) {
            die $err unless $class->_is_not_found($err)
                && defined $opts{token} && length $opts{token};
            $args{token} = $opts{token};
        }
        else {
            my $secret_hash = ref($secret) eq 'HASH'
                ? $secret
                : $k8s->k8s->object_to_struct($secret);
            my $encoded = $secret_hash->{data}{$secret_key}
                or die "from_cr: Secret '$secret_name' has no key '$secret_key'\n";

            $args{token} = MIME::Base64::decode_base64($encoded);
        }

        # The cluster this provider serves — and NOT the CR's own name.
        #
        # It used to be $cr->{metadata}{name}, which ensure_provider_cr writes
        # as "<type>-default". So every server the worker path created was
        # labelled ocp-cluster=hetzner-default while bootstrap labelled the
        # control plane ocp-cluster=<cluster>. Two silent consequences, both
        # costing money: `ocp destroy` searches ocp-cluster=<cluster> and never
        # saw those machines — they keep running and keep billing while the
        # teardown reports success — and server_exists searched the same wrong
        # label pair, so a second provisioning pass created a SECOND server
        # instead of recognising the one already standing there (k98).
        #
        # The CR is the carrier because nothing else can be: OCP::Node is
        # trigger-neutral, and robocop has no cluster identity beyond what is
        # stored in the cluster. Exactly the reason sshKeyName lives here too
        # (k92), and the reason a label on the CR was rejected in its
        # favour — metadata is shared ground that kustomize, kubectl and other
        # controllers rewrite, and this value decides which paid servers a
        # teardown finds.
        #
        # Absent means refuse, for the same reason the missing key below does:
        # an adapter built without it produces machines that run, bill, and
        # cannot be found again. One `ocp apply` rewrites the CR.
        my $cluster = $cr->{spec}{clusterName};
        die "from_cr: OCPNodeProvider/$name in $ns has no spec.clusterName.\n"
          . "Servers created through it would be labelled with the provider's "
          . "name instead of the cluster's, and `ocp destroy` would never find "
          . "them again — they would run and be billed forever.\n"
          . "Run `ocp apply` once to rewrite the provider CR, or set "
          . "spec.clusterName to the cluster name from ocp.yaml.\n"
            unless defined $cluster && length $cluster;
        $args{cluster_name} = $cluster;

        # Which uploaded SSH key a server created through this provider gets.
        # The CR is the carrier because it is the only end of the seam that
        # knows: OCP::Node is trigger-neutral, and robocop -- the other
        # caller of create_server -- never learns the cluster name. Absent
        # here means create_server refuses rather than building a machine
        # with an empty authorized_keys (k92).
        $args{ssh_key_name} = $hspec->{sshKeyName};

        # What every node of this provider gets when it names nothing itself.
        # These three were written by `ocp provider add` and shown by `ocp
        # provider ls` since the beginning and read by NOBODY, so
        # `--location nbg1` moved no server (k100). They land at rank 3 of
        # OCP::Provider::Hetzner::create_server's four: below the node's own
        # spec, above the code default -- which the server type has none of
        # (k308), so for it this is the last rank.
        #
        # They stay under spec.hetzner, unlike clusterName, because that is
        # what they are: Hetzner backend configuration. clusterName went
        # top-level in k98 for the opposite reason -- it names the cluster,
        # not the backend, and every provider type has one.
        #
        # Only from_cr fills them. for_spec is the bootstrap path and there is
        # no provider CR there at all; the control plane's server type comes
        # out of ocp.yaml and is passed to create_server by name, which is
        # rank 1 and beats this outright.
        $args{default_server_type} = $hspec->{serverType};
        $args{default_image}       = $hspec->{image};
        $args{default_location}    = $hspec->{location};
    }
    # 'ssh' reads no extra args from the CR: the OCPNodeProvider CRD declares no
    # spec.ssh fields at all (the dead user + keySecretRef declarations were
    # removed in k126), and the SSH private key travels through
    # OCP::ClusterKey / the CLI pipeline, not the CR (ADR 0027, k111).
    #
    # So the caller that holds the key hands its path in, exactly as for_spec
    # takes it. `ocp node rm` did not, and the adapter ran ssh with no identity
    # at all: every uninstall was refused at the login, and nothing said so
    # (k175).
    elsif ($type eq 'ssh') {
        $args{ssh_key_path} = $opts{ssh_key_path} if $opts{ssh_key_path};
    }
    # 'local' needs no extra args from the CR.

    return $class->_build(\%args);
}

# from_cr's token argument for a CR the CLI reads (k482): the token decrypted
# from secrets.yaml, standing in for a hetzner-api-token-hetzner Secret that is
# not in the cluster because robocop does not run there. Only for
# hetzner-default, the CR ensure_provider_cr derives from secrets.yaml -- never
# for a CR from `ocp provider add`, which may hold another project's token
# (k181). The one home of that rule: ocp apply, ocp node add|rm and ocp status
# all ask here.
#
# $secrets is the OCP::Secrets, or a code ref returning it, called only for
# hetzner-default -- so a caller that has none built yet opens secrets.yaml
# only when the rule says the token is wanted. Taken from the caller rather
# than built here: this factory loads neither OCP::Secrets nor anything that
# pulls in Rex, and ocp status must stay that way (t/391, t/395).
sub local_token {
    my ($class, $cr, $secrets) = @_;
    return () unless $secrets
        && ($cr->{spec}{type} // '') eq 'hetzner'
        && ($cr->{metadata}{name} // '') eq 'hetzner-default';
    my $token = eval {
        $secrets = $secrets->() if ref $secrets eq 'CODE';
        $secrets->hetzner_token;
    };
    return defined $token && length $token ? (token => $token) : ();
}

# A read the API answered with 404 -- the Kubernetes::REST::APIError the
# client throws for it. Read off the code, not the text: a 500 whose message
# happens to quote "404" is not an absent Secret.
sub _is_not_found {
    my ($class, $err) = @_;
    return Scalar::Util::blessed($err)
        && $err->can('code')
        && ($err->code // 0) == 404 ? 1 : 0;
}

sub for_spec {
    my ($class, $spec, %opts) = @_;

    return $class->_build({
        type         => $spec->{provider} // 'hetzner',
        token        => $opts{token},
        cluster_name => $opts{cluster_name},
        ssh_key_path => $opts{ssh_key_path},
        verbose      => $opts{verbose},
    });
}

# The single dispatch. Each branch is the construction contract for one
# provider — what attributes it needs, which package to load. The two entry
# points above are just ways of gathering those attributes.
sub _build {
    my ($class, $args) = @_;
    my $type = $args->{type};

    if ($type eq 'hetzner') {
        require OCP::Provider::Hetzner;
        return OCP::Provider::Hetzner->new(
            token        => $args->{token},
            cluster_name => $args->{cluster_name},
            # Guarded rather than passed straight: the attributes default to
            # '' and treat '' as absent, and an explicit undef would defeat
            # both. Absent from the CR must arrive as absent on the adapter.
            ($args->{ssh_key_name} ? (ssh_key_name => $args->{ssh_key_name}) : ()),
            ($args->{default_server_type}
                ? (default_server_type => $args->{default_server_type}) : ()),
            ($args->{default_image}
                ? (default_image       => $args->{default_image})       : ()),
            ($args->{default_location}
                ? (default_location    => $args->{default_location})    : ()),
        );
    }
    elsif ($type eq 'ssh') {
        require OCP::Provider::SSH;
        return OCP::Provider::SSH->new(
            ($args->{ssh_key_path} ? (ssh_key_path => $args->{ssh_key_path}) : ()),
        );
    }
    elsif ($type eq 'local') {
        require OCP::Provider::Local;
        return OCP::Provider::Local->new(
            verbose => $args->{verbose} // 0,
        );
    }
    else {
        die OCP::Choices::unknown('provider type', $type, [@TYPES]);
    }
}

1;

__END__

=synopsis

    use OCP::Provider;

    # CLI/bootstrap path — credentials come in as named args
    my $prov = OCP::Provider->for_spec($cp_spec,
        token        => $hetzner_token,
        cluster_name => $config->name,
        ssh_key_path => $ssh_key_path,
        verbose      => 1,
    );

    # In-cluster path — credentials are fetched from a Kubernetes Secret
    my $prov = OCP::Provider->from_cr($provider_cr, k8s => $api);

    $prov->upload_ssh_key($key_name, $pubkey);
    my $server = $prov->create_server(name => ..., node => ..., role => ...);
    $prov->cleanup_on_failure($server->{id});

=description

Factory that returns the appropriate L<OCP::Provider> adapter based on the
provider declared in either the control-plane spec (C<provider: hetzner|ssh|local>)
or an C<OCPNodeProvider> CR (C<spec.type>).

Two entry points exist because the source of the credentials differs:

=over 4

=item *

C<for_spec($spec, %opts)> — used by C<ocp apply> and C<ocp destroy>. The Hetzner
token was just decrypted from C<secrets.yaml> and arrives as a named argument.

=item *

C<from_cr($cr, k8s => $api)> — used by C<ocp node add|rm> and robocop. The
token lives in a Kubernetes Secret referenced by the CR, so a C<k8s> client
is required to fetch it.

=back

Both entry points normalise to the same internal shape and dispatch through a
single private C<_build> method. Add a fourth provider in exactly one place.

=method types

    my @types = OCP::Provider->types;   # hetzner, ssh, local

The provider types OCP can build, in declaration order.  The single source
for the set: every rejection that lists valid provider types reads it from
here rather than spelling out three words again.

It lives with the factory because the factory decides -- a supported type is
exactly a type C<_build> knows how to construct.

=method known_type

    die ... unless OCP::Provider->known_type($type);

True if C<$type> is one of L</types>.  C<undef> is not.

=method gpu_flags_from_cr

    my %flags = OCP::Provider->gpu_flags_from_cr($provider_cr);
    # %flags = ( gpu_enabled => 0|1, gpu_driver => 'host'|'operator', gpu_toolkit => 0|1,
    #            gpu_amd_integrated => 0|1 )

The cluster-wide GPU switches read off an C<OCPNodeProvider> CR, ready to
splat into C<< OCP::Node->from_cr >>.  They live on the provider CR because
robocop never sees F<ocp.yaml>: this is the only channel through which the
cluster's C<gpu.enabled> / C<gpu.driver> reach a worker robocop joins.
C<ocp apply> copies them there from F<ocp.yaml>
(L<OCP::Cmd::Apply::CR/ensure_provider_cr>), and all three callers of
L</from_cr> read them back with this method: robocop's controller, the CLI
reconcile path of C<ocp apply>, and C<ocp node add>'s own join
(robocop off).  Under C<gpu_enabled> 0 the cluster kill
switch wins over a node's C<--gpu> on each of them.

Normalised like the matching L<OCP::Config> accessors: C<gpu_enabled>,
C<gpu_toolkit> and C<gpu_amd_integrated> are 0/1 (the CR stores JSON
booleans), C<gpu_driver> is the string.  C<gpu_toolkit> false has the
install task write the node's CDI specs, because no operator toolkit
DaemonSet does.  C<gpu_amd_integrated> (C<spec.gpu.amd.integrated>) has
it set up integrated AMD GPUs on every node.  A field absent
from the CR is B<absent> from the returned list, so L<OCP::Node> leaves the
Rex parameter out and L<OCP::Rex>'s own default wins — the behaviour a
provider CR that predates the field must keep.

=method system_flags_from_cr

    my %flags = OCP::Provider->system_flags_from_cr($provider_cr);
    # %flags = ( timezone => 'Europe/Berlin', locale => 'de_DE.UTF-8', ntp => 0|1 )

F<ocp.yaml>'s C<system:> block read off an C<OCPNodeProvider> CR's
C<spec.system>, ready to splat into C<< OCP::Node->from_cr >> -- the same
channel and contract as L</gpu_flags_from_cr>.  Absent fields are absent
from the list, so the install task's own defaults stay in charge.

=method for_spec

    my $prov = OCP::Provider->for_spec($spec,
        token        => ...,
        cluster_name => ...,
        ssh_key_path => ...,
        verbose      => 0|1,
    );

CLI/bootstrap entry point.  C<$spec> is the control-plane spec hash; the
named arguments carry the credentials.

=method from_cr

    my $prov = OCP::Provider->from_cr($cr, k8s => $api);

In-cluster entry point.  C<$cr> is an C<OCPNodeProvider> resource as a hash;
C<k8s> is a L<Kubernetes::REST> client, required when C<spec.type> is
C<hetzner> (the token is fetched from the referenced Secret).

    my $prov = OCP::Provider->from_cr($cr, k8s => $api,
        ssh_key_path => $key->path);

    my $prov = OCP::Provider->from_cr($cr, k8s => $api,
        token => $secrets->hetzner_token);

For C<hetzner>, C<token> is the fallback for a token Secret that is not
there.  C<spec.hetzner.tokenSecretRef> is always written, but the Secret it
names exists only while robocop runs in the cluster; otherwise the token
stays in F<secrets.yaml>.  The rule:

=over 4

=item *

A Secret that is there always wins, whatever C<token> says.  A Secret
without the referenced key still dies.

=item *

Only a C<404> on the Secret read lets C<token> stand in.  Any other failed
read (C<403>, C<5xx>, no answer) dies with its cause, C<token> or not.

=item *

A C<404> without C<token> dies with the API's own error, as before.

=back

A caller passes C<token> B<only> for the C<< <type>-default >> CR that
C<ocp apply> derives from the project's own F<secrets.yaml> -- never for a
provider added with C<ocp provider add>: that CR names its own Secret and may
hold another project's token, and the local token must not stand in for it
(k181).  L</local_token> applies that rule; pass its list straight in.

For C<ssh>, C<ssh_key_path> is the private key the adapter logs in with.  The
CR carries no key (ADR 0027), so the caller that holds one passes it, as
C<ocp node rm> does with the cluster key; without it the adapter's ssh runs
with no identity and every login is refused.

For C<hetzner>, C<spec.clusterName> becomes the adapter's
L<OCP::Provider::Hetzner/cluster_name> — the value of the C<ocp-cluster>
label every server gets, and the selector C<ocp destroy> tears the cluster
down by.  It is B<not> the CR's own name: C<ocp apply> writes the CR as
C<< <type>-default >>, so taking C<metadata.name> labelled every worker
C<ocp-cluster=hetzner-default> while the control plane carried the real
cluster name.  Those workers survived C<ocp destroy> and kept billing, and
C<server_exists> could never match one, so a repeat provisioning run built a
second server next to the first.

A CR without C<spec.clusterName> makes C<from_cr> die rather than build an
adapter that would create unfindable machines; one C<ocp apply> rewrites it.

For C<hetzner>, C<spec.hetzner.sshKeyName> becomes the adapter's
L<OCP::Provider::Hetzner/ssh_key_name> — the key every server created
through this provider boots with.  It is the only route by which a worker
learns which key to use: L<OCP::Node> is trigger-neutral and neither it nor
robocop knows the cluster name.

C<spec.hetzner.serverType>, C<.image> and C<.location> become
L<OCP::Provider::Hetzner/default_server_type>,
L<OCP::Provider::Hetzner/default_image> and
L<OCP::Provider::Hetzner/default_location> — what a node of this provider
gets when its own OCPNode spec names none.  They sit at rank 3 of the four
L<OCP::Provider::Hetzner/create_server> resolves: below the node's own spec,
above the code default.  The server type has no code default, so for it this
is the last rank: a node whose own spec and provider name none is refused
rather than created.  Written since the beginning by C<ocp provider add>
and once read by nobody, which is why C<--location nbg1> used to
move no server at all.

C<for_spec> sets none of them, and that is the point rather than an omission:
it is the bootstrap path, there is no provider CR in it, and the control
plane's server type comes out of C<ocp.yaml> as a named C<create_server>
argument — rank 1, which beats every rank below.

=method local_token

    my $prov = OCP::Provider->from_cr($cr, k8s => $api,
        OCP::Provider->local_token($cr, $secrets));

    OCP::Provider->local_token($cr,
        sub { OCP::Secrets->new(project_dir => $dir) });

The C<token> argument L</from_cr> takes for C<$cr> on the CLI side:
C<< (token => $t) >> with L<OCP::Secrets/hetzner_token> from the project's
F<secrets.yaml>, to stand in for the token Secret that is in the cluster only
while robocop runs there (k482).  Only for the C<hetzner-default> CR -- the
one C<ocp apply> derives from that same F<secrets.yaml> -- and never for a
provider from C<ocp provider add>, which names its own Secret and may hold
another project's token (k181).  Any other CR, no C<$secrets>, or no token to
read (empty, or reading it dies) gives an empty list, and L</from_cr> then
dies with the Secret's C<404>.

C<$secrets> is an L<OCP::Secrets>, or a code ref returning one, called only
for C<hetzner-default>: a caller that has none at hand opens F<secrets.yaml>
only when the token is wanted.  The caller builds it because this factory
loads neither L<OCP::Secrets> nor L<OCP::Rex>, and C<ocp status> relies on
that.  C<ocp apply>, C<ocp node add>, C<ocp node rm> and C<ocp status> all
take the token from here.

=seealso

L<OCP::Provider::Hetzner>, L<OCP::Provider::SSH>, L<OCP::Provider::Local>,
L<OCP::Role::Provider::ExistingHost>

=cut
