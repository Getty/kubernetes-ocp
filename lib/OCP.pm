package OCP;
# ABSTRACT: Omni Control Plane - Kubernetes Cluster Management

use Moo;
with 'MooX::Singleton';
use MooX::Cmd;
use MooX::Options;
use OCP::ErrorLine ();
use OCP::KnownHosts;
use Path::Tiny ();
use YAML::XS ();
use JSON::PP ();
# A YAML or CR true/false compares the same on either side of eq and ne:
# corrects Cpanel::JSON::XS's operand swap on JSON::PP::Boolean (k314). Loaded
# before anything is read; share/Rexfile loads it for the rex child (k316).
use OCP::BooleanEq ();
use JSON::MaybeXS ();

# Enable proper YAML boolean serialization (JSON::PP::true/false → true/false)
#
# Keep the explicit `use JSON::PP ()`: JSON::MaybeXS does NOT pull JSON::PP in
# when Cpanel::JSON::XS is installed, and JSON::PP::true written as a bareword
# has to resolve at compile time. 'JSON::PP' below is also a fixed YAML::XS
# mode name, not a module choice.
$YAML::XS::Boolean = 'JSON::PP';

our $VERSION = '0.001';

# Register MooX::Cmd-created instance as singleton
sub BUILD {
    my ($self, $args) = @_;
    {
        no strict 'refs';
        ${"OCP::_instance"} //= $self;
    }

    # The project's known_hosts file, for everything this run connects to
    # (k168): OCP::SSH records a machine's key there on first contact, and the
    # Rex children verify against it. Exported rather than threaded through
    # every OCP::SSH/OCP::Rex constructor, the way OCP_SSH_KEY already is; an
    # explicit OCP_KNOWN_HOSTS from the caller wins.
    #
    # Here and not in run_cli, because MooX::Cmd runs the command inside
    # new_with_cmd -- this is the last point between knowing --config and the
    # command executing. Only for that construction (command_chain is its
    # mark): an OCP->instance made by library code is not a CLI run in a
    # project directory, and must not point SSH at ./.ocp/.
    if (exists $args->{command_chain}
        && !(defined $ENV{OCP_KNOWN_HOSTS} && length $ENV{OCP_KNOWN_HOSTS})) {
        $ENV{OCP_KNOWN_HOSTS} =
            OCP::KnownHosts->project_file(Path::Tiny::path($self->config)->parent);
    }
    return;
}

#
# YAML (central serialization)
#

=head1 METHODS

=cut

sub dump {
    my ($self, @resources) = @_;
    return join('', map { YAML::XS::Dump($_) } @resources);
}

=method dump

    my $yaml = $ocp->dump($resource, ...);

Returns the YAML of each resource (a hash or array reference), one document
per resource, concatenated.  Booleans are written as C<true>/C<false>.

=cut

sub load {
    my ($self, $string) = @_;
    return YAML::XS::Load($string);
}

=method load

    my $data = $ocp->load($yaml);

Parses a YAML string with L<YAML::XS> and returns the (first) document.

=cut

sub dump_file {
    my ($self, $file, $data) = @_;
    return YAML::XS::DumpFile("$file", $data);
}

=method dump_file

    $ocp->dump_file($file, $data);

Writes C<$data> as YAML to C<$file> (a path or a L<Path::Tiny>), replacing it.

=cut

sub load_file {
    my ($self, $file) = @_;
    return YAML::XS::LoadFile("$file");
}

=method load_file

    my $data = $ocp->load_file($file);

Reads the YAML in C<$file> (a path or a L<Path::Tiny>) with L<YAML::XS> and
returns the (first) document.

=cut

option verbose => (
    is      => 'ro',
    short   => 'v',
    doc     => 'Verbose output',
    default => 0,
);

#
# CLI entry point
#
# Wraps new_with_cmd so users never see a Perl stacktrace. Commands report
# problems with `die "message\n"`; a foreign exception OCP knows is said as
# its own line (OCP::ErrorLine::user_line, k398); anything else ending in
# the " at FILE line N." Perl puts there is an internal error and says so
# (_clean_message, k403). --verbose keeps the raw message. Secrets the
# process has read are masked in all of it.
#
# Returns the process exit code: the value the command's execute returned,
# or 1 when it died.
#

# MooX::Cmd derives command names from class names, so OCP::Cmd::DeployImage
# is 'deployimage' and OCP::Cmd::DeployRobocop is 'deployrobocop'. Accept the
# readable spellings too.
#
# Below the root an alias is keyed by the words in front of it (k209):
# 'keys authorized-keys' is the spelling of OCP::Cmd::Keys::AuthorizedKeys,
# and 'authorized-keys' means nothing at the root.
our %COMMAND_ALIASES = (
    'deploy-image'         => 'deployimage',
    'deploy-robocop'       => 'deployrobocop',
    'inject-key'           => 'injectkey',
    'keys add-pin2'        => 'addpin2',
    'keys authorized-keys' => 'authorizedkeys',
    'node trust-host'      => 'trusthost',
);

# MooX::Cmd resolves a word it does not recognise by quietly falling back to
# the enclosing command: `ocp typo --help` printed the root usage and exited
# 0, and `ocp typo apply` ran apply. A tool that bootstraps clusters must not
# accept input it does not understand, so every command word is checked
# against its own level before MooX::Cmd ever sees the argument vector.

# The commands a class dispatches to, keyed by the name MooX::Cmd derives from
# the class name. Empty for a leaf command.
sub _command_map {
    my ($cmd_class) = @_;

    return {} unless $cmd_class->can('_build_command_commands');
    return $cmd_class->_build_command_commands({});
}

# Index of the next command word in $argv at or after $from: the first
# argument that is neither an option nor an option's value. Options declared
# with a format consume the following argument, unless they were written in
# the --option=value form. Returns -1 when there is no command word left.
sub _command_word_index {
    my ($cmd_class, $argv, $from) = @_;

    my %takes_value;
    if ($cmd_class->can('_options_data')) {
        my %data = $cmd_class->_options_data;
        for my $name (keys %data) {
            next unless defined $data{$name}{format};
            my $dashed = $name;
            $dashed =~ tr/_/-/;
            $takes_value{$name} = $takes_value{$dashed} = 1;
            $takes_value{ $data{$name}{short} } = 1
                if defined $data{$name}{short};
        }
    }

    for (my $i = $from; $i <= $#$argv; $i++) {
        my $arg = $argv->[$i];
        return -1 if $arg eq '--';
        return $i unless $arg =~ /\A-\S/;
        next if $arg =~ /=/;
        my ($name) = $arg =~ /\A--?(?:no-?)?(\S+)\z/;
        $i++ if defined $name && $takes_value{$name};
    }

    return -1;
}

# Walk the command words in $argv level by level, rewriting the aliases of
# each level in place. Dies naming the available commands as soon as one of
# them does not resolve. Returns the leaf: the last command class it required,
# or $class when no command word resolved (k398: run_cli asks it for --json).
sub _resolve_commands {
    my ($class, $argv) = @_;

    my $current = $class;
    my $from    = 0;
    my @path    = ('ocp');

    while (1) {
        my $known = _command_map($current);
        last unless %$known;

        my $i = _command_word_index($current, $argv, $from);
        last if $i < 0;

        # The aliases of this level: the keys that are these words plus one.
        my $prefix = join '', map { $_ . ' ' } @path[1 .. $#path];
        my %alias  = map  { substr($_, length $prefix) => $COMMAND_ALIASES{$_} }
                     grep { substr($_, 0, length $prefix) eq $prefix
                            && index($_, ' ', length $prefix) < 0 }
                     keys %COMMAND_ALIASES;
        my %spelling = reverse %alias;

        my $word = $argv->[$i];
        my $name = $alias{$word} // $word;

        my $cmd_class = $known->{$name}
            or die sprintf "Unknown command '%s' for '%s'.\nAvailable: %s\n",
                $word, join(' ', @path),
                join(', ', sort map { $spelling{$_} // $_ } keys %$known);

        $argv->[$i] = $name;

        my $file = $cmd_class;
        $file =~ s{::}{/}g;
        require "$file.pm";

        push @path, $word;
        $current = $cmd_class;
        $from    = $i + 1;
    }

    return $current;
}

sub run_cli {
    my ($class) = @_;

    my $verbose = grep { $_ eq '-v' || $_ eq '--verbose' } @ARGV;
    my $json_given = grep { $_ eq '--json' } @ARGV;

    # BUILD exports the project's known_hosts file for this run; scoped here so
    # it ends with the run (k168).
    local $ENV{OCP_KNOWN_HOSTS} = $ENV{OCP_KNOWN_HOSTS};

    # A command run with --json keeps STDOUT one JSON document when it dies
    # (k398): only one that has the option -- for any other, MooX::Options
    # refuses --json as before -- and not when the command words themselves
    # did not resolve: there is no command then.
    my $json = 0;
    my $root = eval {
        my $leaf = _resolve_commands($class, \@ARGV);
        $json = $json_given && $leaf->can('json') ? 1 : 0;
        $class->new_with_cmd;
    };
    if (my $err = $@) {
        return _report_error($err, $verbose, $json);
    }

    my $ret = $root->execute_return;
    return 0 unless ref $ret eq 'ARRAY' && defined $ret->[0];
    return $ret->[0] =~ /\A-?\d+\z/ ? $ret->[0] : 0;
}

=method run_cli

    exit OCP->run_cli;

Entry point used by F<bin/ocp>. Runs the command chain, turns exceptions
into a single-line error message (unless C<--verbose> is given) and returns
the process exit code.

Every command word is resolved against its own level first. A word that
names no command is reported on STDERR together with the commands that do
exist, and the process exits non-zero — L<MooX::Cmd> would otherwise fall
back to the enclosing command and report success.

=cut

# Split an exception into (message, is_internal). Anything that ends in a
# source location was raised without a trailing newline, i.e. not meant for
# the user.
#
# Not OCP::ErrorLine::one_line (k363): this has another job. The location at
# the end is the signal it decides by -- user error or internal error -- so
# it must see it, not have it taken away. And a user error is said as it was
# written: a "die ...\n" of several lines (Init's and OCP::Secrets' refusals,
# validate()'s) keeps its lines, where one_line would fold them into one.
#
# k403, the rule as this renderer decides it (ADR 0031), not each site:
# internal is what ends in the location Perl or Carp put there, " at FILE
# line N." and the one newline after it -- nothing else follows it. A
# message that ends in "line N.\n\n" was raised with a newline of its own,
# a user error that wraps an inner croak (die "Could not ...: $@\n"); it used
# to read as internal because the strip took any whitespace after the
# location. What is said, user or internal error, carries no source
# location: the inner croak's stays out of the line too, and --verbose
# keeps them all. The location is Perl's whole one: once a line was read
# from a filehandle -- the PINs --pins-stdin reads -- it ends ", <STDIN>
# line 1." (or "chunk 1."), which the strip did not see at all.
sub _clean_message {
    my ($err) = @_;

    my $at  = qr/ at \S+ line \d+(?:, <[^>]*> (?:line|chunk) \d+)?\.?/;
    my $msg = "$err";
    $msg =~ s/\n\s+\S+::\S+ called at .*\z//s;   # Carp::confess trace tail
    my $internal = $msg =~ s/$at\n?\z// ? 1 : 0;
    $msg =~ s/$at//g;
    $msg =~ s/\s+\z//;
    $msg =~ s/\A(?:ERROR|Error|error):\s*//;     # normalize existing prefixes
    $msg = 'unknown error' unless length $msg;

    return ($msg, $internal);
}

# A foreign exception OCP knows -- the cluster API, a file it could not read
# or write -- is said as the line OCP::ErrorLine::user_line gives, and is no
# internal error (k398). Every secret the process has read is masked in
# whatever goes out, the raw --verbose text included.
#
# With $json (a command run with --json) the message goes to STDOUT first, as
# the one JSON error object k388 settled on for ocp node ls: {"error": the
# line STDERR says, without its label or hint}, so a script reading STDOUT
# tells a failure from a result by its type. STDERR says it as without --json.
# A message of several lines -- a refusal such as OCP::Secrets'
# no_kubeconfig_refusal -- is one line there, by OCP::ErrorLine::json_error,
# as ocp status and ocp health fill their error field (k395); beside it,
# errors holds it one entry per line (OCP::ErrorLine::json_errors, k431).
#
# Without $json it says the error on STDERR only, and ocp health --json calls
# it so: its STDOUT is its own object, its STDERR the one ocp health says
# without --json (k395).
sub _report_error {
    my ($err, $verbose, $json) = @_;

    my $line = OCP::ErrorLine::user_line($err);
    my ($msg, $internal) = defined $line ? ($line, 0) : _clean_message($err);
    $msg = OCP::ErrorLine::mask_secrets($msg);

    print JSON::MaybeXS->new(canonical => 1, pretty => 1)
        ->encode({
            error  => OCP::ErrorLine::json_error($msg),
            errors => OCP::ErrorLine::json_errors($msg),
        })
        if $json;

    if ($verbose) {
        my $raw = OCP::ErrorLine::mask_secrets("$err");
        $raw .= "\n" unless $raw =~ /\n\z/;
        print STDERR $raw;
        return 1;
    }

    my $label = eval {
        require Term::ANSIColor;
        -t STDERR ? Term::ANSIColor::colored('Error:', 'red bold') : 'Error:';
    } || 'Error:';

    print STDERR "$label $msg\n";
    print STDERR "\nThis is an internal error. Run again with --verbose for the full trace.\n"
        if $internal;

    return 1;
}

option config => (
    is      => 'ro',
    short   => 'c',
    format  => 's',
    doc     => 'Config file path',
    default => sub { 'ocp.yaml' },
);

sub execute {
    my ($self, $args_ref, $chain_ref) = @_;

    print <<"HELP";
OCP - Omni Control Plane v$VERSION

Usage: ocp <command> [options]

Commands:
  init            Initialize OCP project (git, keys, config)
  apply           Reconcile cluster to match config, fix drift
  status          Show cluster status and drift (--json for scripts)
  health          One-shot pod health report (--json for scripts)
  destroy         Destroy cluster
  kubeconfig      Print kubeconfig (-e merges it into ~/.kube/config)
  ssh             SSH into a cluster node
  node            Manage nodes: ls, add, rm, rebuild, trust-host
  provider        Manage providers: ls, add, rm
  version         Show OCP and component versions
  update          Update components to the bundled versions
  deploy-robocop  Deploy the robocop controller
  deploy-image    Roll out a new robocop image (--tag)
  hetzner         Hetzner Cloud debugging (list servers the token sees)

Options:
  -c, --config=FILE   Config file (default: ocp.yaml)
  -v, --verbose       Verbose output

Examples:
  ocp init --hetzner          # Initialize with Hetzner token setup
  ocp apply                   # Deploy/update cluster
  ocp status                  # Check cluster health and drift
  ocp kubeconfig -e           # Merge into ~/.kube/config
  ocp node add worker-1       # Add a worker
HELP

    return 1;   # no command given is a usage error
}

=method execute

Runs when C<ocp> is called without a command: prints the usage text -- the
commands, the C<-c>/C<--config> and C<-v>/C<--verbose> options and a few
examples -- to STDOUT and returns 1, because no command given is a usage error.

=cut

1;

__END__

=head1 SYNOPSIS

    # Initialize project
    ocp init --hetzner

    # Deploy cluster
    ocp apply

    # Check status
    ocp status

    # Export kubeconfig
    ocp kubeconfig > ~/.kube/config

    # Destroy cluster
    ocp destroy

=head1 DESCRIPTION

OCP (Omni Control Plane) is a Kubernetes cluster management tool that deploys
RKE2/K3s clusters using a single configuration file. It supports multiple providers:

=over 4

=item * B<Hetzner Cloud> - Creates and manages cloud servers via Hetzner API

=item * B<SSH> - Adds existing servers as workers

=back

=head2 Key Features

=over 4

=item * Single config file (ocp.yaml) for entire cluster specification

=item * Spec/Status separation for clean state management

=item * Encrypted secrets using L<Crypt::Age> and L<File::SOPS> (pure Perl, no external tools)

=item * Automatic SSH and age key generation

=item * Idempotent operations - run C<ocp apply> repeatedly to converge

=back

=head1 COMMANDS

=over 4

=item B<init>

Initialize OCP project with git, keys, and config template.
Use C<--hetzner> for interactive Hetzner token setup.

=item B<apply>

Reconcile cluster to match configuration. Creates servers, installs
RKE2/K3s, joins nodes, and runs the upgrade step for any drift it can fix
automatically. Idempotent.

=item B<status>

Show current cluster status including node health, IPs and drift against the
spec and version manifest.

=item B<health>

Scan all pods once, without waiting, and report the critical, warning and
still-starting ones; exit 1 when a core (C<kube-system>) pod is broken.
C<--json> prints canonical JSON. See L<OCP::Cmd::Health>.

=item B<destroy>

Destroy all cluster resources. Deletes servers from providers.

=item B<kubeconfig>

Output kubeconfig for kubectl. C<-e> merges it into C<$KUBECONFIG> or
F<~/.kube/config>, C<-o FILE> writes it to a file. See
L<OCP::Cmd::Kubeconfig>.

=item B<ssh>

SSH into a cluster node using the admin key, or run a command on it
(C<ocp ssh --node NAME -- COMMAND>).

=item B<node>

Manage nodes as C<OCPNode> CRs: C<ls>, C<add NAME>, C<rm NAME>, C<rebuild NAME>, C<trust-host NAME>.

=item B<provider>

Manage infrastructure providers as C<OCPNodeProvider> CRs: C<ls>, C<add>,
C<rm NAME>.

=item B<version>

Show the OCP version and the component versions it bundles.

=item B<update>

Update cluster components to the bundled versions. C<--dry-run> shows what
would change, C<--component NAME> limits it to one component.

=item B<deploy-robocop>

Deploy the robocop controller and its CRDs into the cluster.

=item B<deploy-image>

Roll out a new robocop image into the running cluster. Patches the
Deployment in place via L<Kubernetes::REST> (no C<kubectl> per ADR 0007),
optionally triggers a rollout restart, and optionally waits for all pods
to be Ready. See L<OCP::Cmd::DeployImage>.

=item B<hetzner>

Debug commands against the Hetzner Cloud API. Currently just
C<list>; the cluster adapter lives in L<OCP::Provider::Hetzner>.

=back

=head1 CONFIGURATION

OCP uses C<ocp.yaml> for cluster specification:

    name: mycluster

    control_planes:
      provider: hetzner
      server_type: cpx21
      location: fsn1

    workers:
      - name: cloud-workers
        provider: hetzner
        server_type: cpx31
        nodes: 2

      - name: bare-metal
        provider: ssh
        nodes:
          - name: gpu-1
            host: 192.168.1.50

Status is stored separately, in the cluster: one C<OCPCluster> object
C<ocp-system/cluster> (group C<ocp.internal/v1>), written by the CLI and read
through L<OCP::ClusterObject>. Its spec holds what C<ocp.yaml> says
(C<clusterName>, C<release>, C<tlsSans>); its status holds the OCP release and
component versions, the component hashes, the API server's tls-sans, the
control planes and the time of the last apply. A fresh checkout with the
committed files and C<ocp.yaml> therefore sees the same state as anyone else.

=head1 FILES

=over 4

=item C<ocp.yaml> - Cluster specification (version controlled)

=item C<secrets.yaml> - Encrypted secrets (SOPS, version controlled)

=item C<keys.yaml> - SSH keys: admin-ssh + robo-ssh (SOPS encrypted, version controlled)

=item C<age.key.enc> - PIN1-protected age key (version controlled)

=item C<kubeconfig.yaml> - Cluster access (SOPS encrypted, version controlled)

=item C<.ocp/> - Local state directory (gitignored)

=item C<.ocp/age.key> - Age private key (decrypted cache)

=item C<.ocp/known_hosts> - SSH host keys learned on first contact

=back

=head1 ENVIRONMENT

=over 4

=item C<HETZNER_API_TOKEN> - Hetzner Cloud API token (alternative to secrets.yaml)

=back

=head1 SEE ALSO

L<OCP::Config>, L<OCP::Secrets>, L<OCP::Keys>, L<OCP::SSH>, L<OCP::Rex>

L<Crypt::Age>, L<File::SOPS>, L<WWW::Hetzner>

=cut
