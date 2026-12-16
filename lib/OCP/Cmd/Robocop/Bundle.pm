package OCP::Cmd::Robocop::Bundle;
# ABSTRACT: Hand an external robocop what it needs, as one JSON bundle

use Moo;
use MooX::Cmd;
use MooX::Options;
use JSON::MaybeXS ();
use MIME::Base64 ();
use Path::Tiny ();
use YAML::XS ();

use OCP;
use OCP::Cmd::Apply::CR ();
use OCP::Cmd::Apply::K8s ();
use OCP::ClusterObject ();
use OCP::Config;
use OCP::ErrorLine ();
use OCP::Node ();
use OCP::Robocop::Manifest;
use OCP::Secrets;
use OCP::Share;
use OCP::StateDir;

with 'OCP::Role::Cmd';
# The join token, the join URL and the robo key: read exactly as the
# robocop-credentials Secret reads them (k169), so the bundle and the Secret
# can never disagree about what robocop gets.
with 'OCP::Role::Cmd::RobocopCredentials';
# It writes RBAC, a token Secret and a Lease into the cluster (k481).
with 'OCP::Role::Cmd::ClusterLock';

option output => (
    is     => 'ro',
    format => 's',
    short  => 'o',
    doc    => "Where the bundle goes: a file (default .ocp/robocop-bundle.json), or '-' for STDOUT",
);

option force => (
    is  => 'ro',
    doc => 'Overwrite an existing bundle file',
);

# The frozen bundle format (k482); OCP::Robocop::Controller->read_bundle is
# its reader.
our $BUNDLE_KIND    = 'ocp-robocop-bundle';
our $BUNDLE_VERSION = 1;

our $NAMESPACE       = 'ocp-system';
our $SERVICE_ACCOUNT = 'robocop-external';
our $TOKEN_SECRET    = 'robocop-external-token';
our $DEFAULT_FILE    = 'robocop-bundle.json';

# How long the token controller gets to fill in the ServiceAccount token
# Secret, in one-second waits.
has _token_tries => (is => 'ro', default => 30);

# What the bundle reads of ocp.yaml (k400): where and how robocop runs and
# which image, the first control plane (the join URL names it; the join
# token is read there, over SSH with the key cluster_ssh_key picks, when
# secrets.yaml holds none -- k501), the distribution (the token file's path),
# the cluster's name and every provider (which token goes in).
sub spec_paths {
    my ($self) = @_;
    return (
        'name', 'robocop', 'robocop.run', 'robocop.security_level', 'robocop.image',
        $self->first_control_plane_spec_paths,
        'control_planes[*].provider', 'workers', 'workers[*].provider',
        'kubernetes',
    );
}

sub execute {
    my ($self, $args, $chain) = @_;

    my $file = $self->ocp->config;
    die "Config file '$file' not found. Run 'ocp init' first.\n" unless -f $file;
    my $config = OCP::Config->new(file => $file);

    # Every line but the payload goes to STDERR (house rule: output channels),
    # also what the shared helpers print -- the bundle on STDOUT must be the
    # one JSON document there.
    my $previous = select(STDERR);
    my $done = eval { $self->_bundle($config) };
    my $err  = $@;
    select($previous);
    die $err unless $done;

    my ($target, $json, $summary) = @$done;
    if ($target eq '-') {
        print STDOUT $json;
    } else {
        $self->_write_file($target, $json);
    }
    print STDERR '[ok] robocop bundle '
        . ($target eq '-' ? 'written to STDOUT' : "written to $target (mode 0600)")
        . ": $summary\n"
        . "     It holds the provider token, the robo SSH key, the join token and a\n"
        . "     ServiceAccount token in clear text: keep it like a decrypted secrets.yaml,\n"
        . "     never commit it. Start robocop with ROBOCOP_BUNDLE=<path to it>.\n";
    return 0;
}

# Everything up to the JSON: the refusals, the cluster writes, the secrets.
# Returns [ target, json, summary ].
sub _bundle {
    my ($self, $config) = @_;

    $self->_refuse_not_external($config);
    my $target = $self->_target($config);

    my $secrets = $self->_secrets($config);
    my $level   = $config->robocop_security_level;
    die "ERROR: ocp robocop bundle puts the robo private key into the bundle, and this\n"
      . "       run's age identity (SOPS_AGE_KEY_FILE) does not open it -- that key\n"
      . "       opens for the project key alone. Run it with the project key (PIN1).\n"
        if $self->_robo_key_unreadable($config, $secrets, $level);

    # The key, kubeconfig.yaml, the client and one GET /version (k399).
    my $api = $self->cluster_api;

    # ocp-system first, where the lock's Lease lives; then the lock, and the
    # release under it, before anything of this command's own (k481, k487).
    OCP::Cmd::Apply::CR::ensure_system_namespace($self, $api);
    $self->_take_cluster_lock($api, 'robocop bundle');
    OCP::Cmd::Apply::CR::refuse_other_release(OCP::ClusterObject->new(api => $api));

    # The secrets before the first write: a refused PIN2 or a control plane
    # that cannot be reached leaves the cluster as it was.
    my $providers = $self->_provider_tokens($config, $secrets);
    $secrets->ensure_age_key;
    my $admin = $level eq 'secret_approved' ? $self->_robocop_admin_approval($config) : undef;
    # The join token from secrets.yaml, else off the control plane (k501).
    my ($host, $token) = $self->_cp_join_token($config, $secrets, $admin, undef, $api);
    my $creds = $self->_robocop_credentials($config, $host, $token, $level);

    $self->_apply_rbac($api);
    $self->_ensure_liveness_lease($api);
    my $sa = $self->_service_account_token($api);

    my $bundle = {
        kind       => $BUNDLE_KIND,
        version    => $BUNDLE_VERSION,
        cluster    => $config->name,
        ocpRelease => $OCP::VERSION,
        image      => OCP::Robocop::Manifest->image($config),
        namespace  => $NAMESPACE,
        kubeconfig => $self->_kubeconfig($api, $config, $sa),
        serverUrl  => $creds->{'server-url'},
        rke2Token  => $creds->{'rke2-token'},
        roboSshKey => $creds->{'robo-ssh-key'},
        providers  => $providers,
    };
    my $json = JSON::MaybeXS->new(utf8 => 1, canonical => 1, pretty => 1, convert_blessed => 1)
        ->encode($bundle);

    my @names = sort keys %$providers;
    my $summary = "kubeconfig for ServiceAccount $NAMESPACE/$SERVICE_ACCOUNT, join token and URL, "
        . 'robo SSH key, provider tokens: ' . (@names ? join(', ', @names) : 'none');
    return [ $target, $json, $summary ];
}

# The bundle is for a robocop outside the cluster: ocp.yaml has to say so
# (robocop.run: external), or the next ocp apply would not leave the two of
# them to it.
sub _refuse_not_external {
    my ($self, $config) = @_;
    return if $config->robocop_external;
    my $why = $config->robocop_in_cluster
        ? 'ocp.yaml says robocop runs in the cluster'
        : exists $config->spec->{robocop}
        ? 'ocp.yaml turns robocop off'
        : 'ocp.yaml has no robocop: block, and robocop is off by default';
    die "ocp robocop bundle is for a robocop outside the cluster, but $why.\n"
      . "Nothing was written. To run it outside, write `robocop: { run: external }`\n"
      . "into ocp.yaml and run `ocp apply`, then this command.\n";
}

# Where the bundle goes, settled before anything is asked or written: '-' (a
# terminal refused: the secrets would land in its scrollback), or a path that
# is not there yet unless --force.
sub _target {
    my ($self, $config) = @_;
    my $out = $self->output;

    if (defined $out && $out eq '-') {
        die "ocp robocop bundle --output -: STDOUT is a terminal, and the bundle holds\n"
          . "secrets in clear text. Nothing was written. Redirect it, e.g.\n"
          . "  (umask 077; ocp robocop bundle --output - > robocop-bundle.json)\n"
            if $self->_stdout_is_terminal;
        return '-';
    }

    my $path = defined $out && length $out
        ? Path::Tiny::path($out)
        : $config->project_dir->child('.ocp', $DEFAULT_FILE);
    die "$path exists. Nothing was written. Pass --force to replace it, or\n"
      . "--output another path.\n"
        if (-e $path || -l $path) && !$self->force;
    return $path;
}

sub _stdout_is_terminal { -t STDOUT ? 1 : 0 }

sub _secrets {
    my ($self, $config) = @_;
    return OCP::Secrets->new(project_dir => $config->project_dir);
}

# The provider tokens the bundle carries: hetzner-default's, the CR ocp apply
# derives from secrets.yaml, when ocp.yaml has a hetzner provider. A provider
# added by hand (ocp provider add) is not copied out: its token Secret is in
# ocp-system, and the external Role lets robocop get it there.
sub _provider_tokens {
    my ($self, $config, $secrets) = @_;
    my %type = map { (($_->{provider} // 'hetzner') => 1) }
               grep { ref $_ eq 'HASH' } @{ $config->control_planes }, @{ $config->workers };
    return {} unless $type{hetzner};

    my $token = $secrets->hetzner_token;
    die "ERROR: ocp.yaml has a hetzner provider, but no Hetzner API token is in\n"
      . "       secrets.yaml or HETZNER_API_TOKEN: an external robocop could create no\n"
      . "       server. Store it with 'ocp init --hetzner'. Nothing was written.\n"
        unless defined $token && length $token;
    return { 'hetzner-default' => { token => $token } };
}

# share/robocop/external/rbac.yaml, one object at a time. The token Secret
# only when it is not there: a write over it -- ensure is a PUT -- would make
# the token controller issue a new token and revoke the one a running robocop
# holds.
sub _apply_rbac {
    my ($self, $api) = @_;
    my $file = $self->_rbac_file;
    die "robocop's external RBAC not found at $file\n" unless -f $file;

    my @docs;
    {
        local $YAML::XS::Boolean = 'JSON::PP';
        @docs = YAML::XS::LoadFile("$file");
    }
    for my $doc (@docs) {
        next unless ref $doc eq 'HASH' && $doc->{kind} && $doc->{metadata}{name};
        my $label = "$doc->{kind}/$doc->{metadata}{name}";
        if ($doc->{kind} eq 'Secret') {
            my $ns = $doc->{metadata}{namespace} // $NAMESPACE;
            my $there = OCP::Cmd::Apply::K8s::read_or_absent("Secret $ns/$doc->{metadata}{name}",
                sub { $api->get('Secret', $doc->{metadata}{name}, namespace => $ns) });
            if ($there) {
                print STDERR "  [ok] $label is there, left as it is\n";
                next;
            }
        }
        $api->ensure($doc);
        print STDERR "  [ok] ensured $label\n";
    }
    return;
}

sub _rbac_file { OCP::Share->dir->child('robocop', 'external', 'rbac.yaml') }

# The liveness Lease the external robocop renews (OCP::Node's names). Its
# Role may get and update that one Lease and create none -- RBAC cannot narrow
# a create to a name, and a create would reach the cluster lock's Lease too --
# so it is created here, with the admin kubeconfig. One that is there is left
# as it is: a running robocop holds it.
sub _ensure_liveness_lease {
    my ($self, $api) = @_;
    my $name  = $OCP::Node::EXTERNAL_LIVENESS_LEASE;
    my $ns    = $OCP::Node::EXTERNAL_LIVENESS_NAMESPACE;
    my $label = "Lease/$name";

    if (OCP::Cmd::Apply::K8s::read_or_absent("Lease $ns/$name",
            sub { $api->get('Lease', $name, namespace => $ns) })) {
        print STDERR "  [ok] $label is there, left as it is\n";
        return;
    }

    my $struct = {
        apiVersion => 'coordination.k8s.io/v1',
        kind       => 'Lease',
        metadata   => { name => $name, namespace => $ns },
        spec       => { holderIdentity => '', leaseDurationSeconds => 60 },
    };
    my $k8s = $api->k8s;
    my $ok = eval { $api->create($k8s->struct_to_object($k8s->expand_class('Lease'), $struct)); 1 };
    unless ($ok) {
        my $err = $@;
        die "could not create $label in $ns: ".OCP::ErrorLine::cause_line($err)."\n"
            unless OCP::ErrorLine::api_status_is($err, 409);    # created in between: there now
    }
    print STDERR "  [ok] created $label\n";
    return;
}

# The ServiceAccount's token and CA, once the token controller has filled
# them into the token Secret. Returns { token, ca } (ca base64, as the Secret
# carries it).
sub _service_account_token {
    my ($self, $api) = @_;
    my $what = "Secret $NAMESPACE/$TOKEN_SECRET";

    for my $try (1 .. $self->_token_tries) {
        my $obj = OCP::Cmd::Apply::K8s::read_or_absent($what,
            sub { $api->get('Secret', $TOKEN_SECRET, namespace => $NAMESPACE) });
        my $s = !$obj ? {} : ref $obj eq 'HASH' ? $obj : $api->k8s->object_to_struct($obj);
        my $data = $s->{data} // {};
        if (length($data->{token} // '') && length($data->{'ca.crt'} // '')) {
            my $token = MIME::Base64::decode_base64($data->{token});
            OCP::ErrorLine::add_secret($token);
            return { token => $token, ca => $data->{'ca.crt'} };
        }
        $self->wait_seconds(1) if $try < $self->_token_tries;
    }
    die "$what has no token after " . $self->_token_tries . "s: the cluster's token\n"
      . "controller did not fill it in. Nothing was written to the bundle file; run it again.\n";
}

# A kubeconfig for the ServiceAccount: the API server this CLI talks to, the
# cluster CA from the token Secret, the token.
sub _kubeconfig {
    my ($self, $api, $config, $sa) = @_;
    my $cluster = $config->name;
    my $user    = $SERVICE_ACCOUNT;
    my $context = "$user\@$cluster";
    {
        local $YAML::XS::Boolean = 'JSON::PP';
        return YAML::XS::Dump({
            apiVersion        => 'v1',
            kind              => 'Config',
            clusters          => [ { name => $cluster, cluster => {
                server                       => $api->server->endpoint,
                'certificate-authority-data' => $sa->{ca},
            } } ],
            users             => [ { name => $user, user => { token => $sa->{token} } } ],
            contexts          => [ { name => $context, context => {
                cluster   => $cluster,
                user      => $user,
                namespace => $NAMESPACE,
            } } ],
            'current-context' => $context,
        });
    }
}

# Readable by its owner only: written under umask 077 (Path::Tiny writes a
# temp file and renames it), then chmod'd, so a --force over a file of
# another mode leaves 0600 too. A path into a .ocp/ gets that directory as
# OCP::StateDir makes it (0700, its .gitignore).
sub _write_file {
    my ($self, $path, $json) = @_;
    OCP::StateDir::make_parent($path);
    my $umask = umask 077;
    my $ok = eval { $path->spew_raw($json); $path->chmod(0600); 1 };
    my $err = $@;
    umask $umask;
    die "could not write $path: " . OCP::ErrorLine::cause_line($err) . "\n" unless $ok;
    return;
}

1;

__END__

=head1 SYNOPSIS

    ocp robocop bundle                         # .ocp/robocop-bundle.json
    ocp robocop bundle --output /srv/robocop/bundle.json
    ocp robocop bundle --force                 # replace the file
    (umask 077; ocp robocop bundle --output - > bundle.json)

    ROBOCOP_BUNDLE=/srv/robocop/bundle.json robocop

=head1 DESCRIPTION

Hands a robocop that runs outside the cluster (C<< robocop: { run: external } >>
in F<ocp.yaml>, L<OCP::Config/robocop_external>) everything it needs, as one
JSON document: the bundle L<OCP::Robocop::Controller/from_bundle> reads.

It refuses, before anything is asked or written, when F<ocp.yaml> says
robocop runs in the cluster, turns it off or has no C<robocop:> block; when
the bundle file is there already and C<--force> is not given; when
C<--output -> is given and STDOUT is a terminal; and when the run's age
identity cannot open the robo private key (an operator, C<SOPS_AGE_KEY_FILE>).
It then takes the cluster lock (L<OCP::Role::Cmd::ClusterLock>) and refuses a
cluster of another OCP release, as C<ocp apply> does
(L<OCP::Cmd::Apply::CR/refuse_other_release>).

Before it writes anything into the cluster it reads the secrets: the Hetzner
API token for C<hetzner-default> when F<ocp.yaml> has a hetzner provider
(none there is a refusal), the join token (C<join_token> from F<secrets.yaml>,
else off the first control plane over SSH, then stored in F<secrets.yaml> with
an C<[ok]> line on STDERR) and the robo private key, as the
C<robocop-credentials> Secret gets them
(L<OCP::Role::Cmd::RobocopCredentials>; C<secret_approved> asks for its PIN2
approval). A provider added by hand is not copied into the bundle: robocop
reads its token Secret in C<ocp-system>.

Then it applies F<share/robocop/external/rbac.yaml> -- the ServiceAccount
C<ocp-system/robocop-external>, its ClusterRole, Role and bindings, and the
token Secret C<robocop-external-token>, which is only created, never written
over (that would revoke the token a running robocop holds; delete the Secret
to revoke it). It creates the liveness Lease C<ocp-system/robocop-external>
when it is not there (no holder, 60 seconds), since robocop's Role may not
create one, and waits up to 30 seconds for the token. The bundle's kubeconfig
is that ServiceAccount's token, the cluster CA from its Secret and the API
server URL this CLI uses.

=head2 Output

The bundle is the payload: on STDOUT with C<--output ->, and then nothing
else is there. Otherwise it goes to a file, by default
F<.ocp/robocop-bundle.json> in the project -- F<.ocp/> is where the
decrypted state lives already, mode 0700 and gitignored by its own
F<.gitignore>. The file is written mode 0600 and never replaced without
C<--force>. Every other line, progress and errors alike, is on STDERR, and
none of them carries a secret.

=head2 Bundle format

One JSON object (format version 1): C<kind> (C<ocp-robocop-bundle>),
C<version>, C<cluster>, C<ocpRelease>, C<image>, C<namespace>,
C<kubeconfig>, C<serverUrl>, C<rke2Token>, C<roboSshKey> and C<providers>
(C<< { NAME => { token => ... } } >>).

=cut
