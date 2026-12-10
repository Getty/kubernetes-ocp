package OCP::Role::Cmd::JoinToken;
# ABSTRACT: The cluster join token, from secrets.yaml first and off the control plane as fallback

use Moo::Role;

use OCP::ErrorLine ();
use OCP::Node ();      # the node-token paths ($RKE2_TOKEN_PATH, $K3S_TOKEN_PATH)
use OCP::SSH;

# Every join reads the token here (k501): a worker or a control plane the CLI
# joins (ocp apply, ocp node add), the robocop-credentials Secret and the
# robocop bundle. secrets.yaml first -- it holds what a restore needs, and
# reading it costs no SSH and no PIN2 -- the control plane over SSH only when
# secrets.yaml has none (a cluster no ocp apply since k501 has reached).
#
# The value is the node-token file, the form every join has always been
# handed: K10<CA hash>::server:<secret>. The CA hash in it lets a joining
# agent verify the server it joins; the 48-character config.yaml token
# install_server returns carries none.

sub join_token_path {
    my ($self, $config) = @_;
    return ($config->distribution || 'rke2') eq 'k3s'
        ? $OCP::Node::K3S_TOKEN_PATH
        : $OCP::Node::RKE2_TOKEN_PATH;
}

# The token secrets.yaml holds, or undef. Reading it may ask PIN1 on a clone,
# as every other secrets.yaml read does.
sub stored_join_token {
    my ($self, $secrets) = @_;
    return undef unless $secrets;
    my $token = $secrets->join_token;
    return defined $token && length $token ? $token : undef;
}

# The node-token file off the control plane at $host, over SSH with the key
# at $key_path, or '' when the file is empty or not there (cat said nothing).
# A connection that fails dies, as OCP::SSH says it. Masked in whatever OCP
# prints from here on, as secrets.yaml's copy is.
sub read_cp_join_token {
    my ($self, $config, $host, $key_path) = @_;

    my $ssh = OCP::SSH->new(host => $host, key_file => $key_path, user => 'root');
    my $res = $ssh->run('cat '.$self->join_token_path($config));
    my $token = $res->{stdout} // '';
    $token =~ s/\s+\z//;

    OCP::ErrorLine::add_secret($token);
    return $token;
}

# A token a command read off the control plane because secrets.yaml had none
# is stored there (k503): ocp node add, ocp deploy-robocop, ocp robocop bundle
# and ocp apply's joins hold the key for that read already, so a secure-mode
# cluster gets its token stored without a PIN2 asked only for it. The write
# needs no PIN either: secrets.yaml was just read to find no token, with the
# age key that encrypts it again. One line when written; a write that fails
# (an operator identity that cannot tell the project's recipient) is a [WARN]
# on STDERR, and the command goes on -- the token it read is good. 1 when
# written, 0 otherwise.
sub keep_join_token {
    my ($self, $secrets, $token) = @_;
    return 0 unless $secrets && defined $token && length $token;

    my $written = eval { $secrets->set_join_token($token) };
    unless (defined $written) {
        print STDERR '  [WARN] Join token not saved to secrets.yaml: '
            . OCP::ErrorLine::cause_line($@) . "\n";
        return 0;
    }
    print "  [ok] Stored the cluster join token in secrets.yaml\n" if $written;
    return $written ? 1 : 0;
}

1;

__END__

=description

Consumed by L<OCP::Role::Cmd::RobocopCredentials> (and so by C<ocp apply>,
C<ocp deploy-robocop> and C<ocp robocop bundle>) and by C<ocp node add>. Every
command that hands a machine the cluster's join token takes it from
F<secrets.yaml> (L<OCP::Secrets/join_token>) when it is there, and reads it
off the control plane over SSH only when it is not -- and then stores it
there (L</keep_join_token>, k503).

The token is the content of the distribution's F<server/node-token> file
(C<$OCP::Node::RKE2_TOKEN_PATH>, C<$OCP::Node::K3S_TOKEN_PATH>), the form
C<K10E<lt>CA hashE<gt>::server:E<lt>secretE<gt>>: a joining agent checks the
server's CA against the hash in it.

=method join_token_path

    my $path = $self->join_token_path($config);

The F<node-token> path on a control plane of C<$config>'s distribution.

=method stored_join_token

    my $token = $self->stored_join_token($secrets);

The token in F<secrets.yaml>, or C<undef> when there is none (or no
C<$secrets>).

=method read_cp_join_token

    my $token = $self->read_cp_join_token($config, $host, $key_path);

The token read off the control plane at C<$host> as C<root>, with the key at
C<$key_path>, trailing whitespace trimmed; C<''> when the file is empty or not
there. A connection that fails dies with L<OCP::SSH>'s error. From then on
the value is masked in what OCP prints (L<OCP::ErrorLine/add_secret>).

=method keep_join_token

    $self->keep_join_token($secrets, $token);

Stores C<$token>, just read with L</read_cp_join_token> because F<secrets.yaml>
had none, with L<OCP::Secrets/set_join_token>, and prints C<[ok] Stored the
cluster join token in secrets.yaml> (on the selected handle: C<ocp robocop
bundle> selects STDERR). A token already stored is not rewritten. Asks no
PIN. A write that fails is a C<[WARN]> on STDERR and returns 0; the caller
goes on with the token. Returns 1 when written.

=cut
