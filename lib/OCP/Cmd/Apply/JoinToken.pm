package OCP::Cmd::Apply::JoinToken;
# ABSTRACT: Keep the cluster join token in secrets.yaml on ocp apply

use strict;
use warnings;

use OCP::ClusterKey;
use OCP::ErrorLine ();

# The files are the whole access (k501): a cluster that loses police1 needs
# the join token from secrets.yaml to join another control plane, and a
# restore onto new machines needs it to open the datastore. These keep it
# there. $self is the OCP::Cmd::Apply, which has OCP::Role::Cmd::JoinToken
# (through OCP::Role::Cmd::RobocopCredentials).

# The first deploy: police1 was just installed over SSH with $key_path, so
# its node-token file is read with the same key and stored. A token that
# cannot be read or stored is a counted [WARN]: the cluster is up, and the
# next ocp apply that reaches police1 with a key stores it (sync).
sub store_at_bootstrap {
    my ($self, $config, $secrets, %arg) = @_;

    my $token = eval { $self->read_cp_join_token($config, $arg{host}, $arg{key_path}) };
    my $err   = $@;
    unless (defined $token && length $token) {
        my $why = $err ? OCP::ErrorLine::cause_line($err)
                       : $self->join_token_path($config) . ' is empty';
        print STDERR "  [WARN] Join token not saved to secrets.yaml: could not read it on $arg{name}: $why\n";
        push @{ $self->{_apply_warnings} }, 'join token';
        return 0;
    }

    unless (eval { $secrets->set_join_token($token); 1 }) {
        print STDERR '  [WARN] Join token not saved to secrets.yaml: '
            . OCP::ErrorLine::cause_line($@) . "\n";
        push @{ $self->{_apply_warnings} }, 'join token';
        return 0;
    }
    print "  [ok] Join token saved (encrypted to secrets.yaml)\n";
    return 1;
}

# Every ocp apply against a cluster that exists. secrets.yaml without the
# token gets it from police1 (an older cluster); one whose token police1 no
# longer carries gets police1's (a rotated token) -- each said in one line.
# Only with a key this run holds without asking: no PIN2 just for this.
# Without one, a stored token is left alone without a word, and a missing
# one is a [WARN] -- not counted, as a skipped host probe is not: the run
# cannot do anything about it, and the cluster is no different for it.
sub sync {
    my ($self, $config, $secrets, %arg) = @_;
    my $cp = $arg{name};

    my $stored = eval { $self->stored_join_token($secrets) };
    if (my $err = $@) {
        print STDERR '  [WARN] Could not read the join token in secrets.yaml: '
            . OCP::ErrorLine::cause_line($err) . "\n";
        push @{ $self->{_apply_warnings} }, 'join token';
        return;
    }

    my $key_path = key_at_hand($self, $config);
    unless (defined $key_path) {
        return if defined $stored;
        print STDERR "  [WARN] secrets.yaml has no join token, and this run holds no key for $cp\n"
            . "         that needs no PIN2: not stored. A restore onto new machines needs it.\n"
            . "         'ocp node add', 'ocp deploy-robocop' or 'ocp robocop bundle' stores it\n"
            . "         (they read it with the admin key anyway), as does an ocp apply that\n"
            . "         holds the admin key (a repair asked PIN2) or OCP_OPERATOR_KEY.\n";
        return;
    }

    my $token = eval { $self->read_cp_join_token($config, $arg{host}, $key_path) };
    my $err   = $@;
    unless (defined $token && length $token) {
        my $why = $err ? OCP::ErrorLine::cause_line($err)
                       : $self->join_token_path($config) . ' is empty';
        print STDERR "  [WARN] Could not read the join token on $cp: $why\n";
        push @{ $self->{_apply_warnings} }, 'join token';
        return;
    }
    return if defined $stored && $stored eq $token;

    unless (eval { $secrets->set_join_token($token); 1 }) {
        print STDERR '  [WARN] Join token not saved to secrets.yaml: '
            . OCP::ErrorLine::cause_line($@) . "\n";
        push @{ $self->{_apply_warnings} }, 'join token';
        return;
    }
    print defined $stored
        ? "  [ok] The join token on $cp differs from the one in secrets.yaml: updated secrets.yaml\n"
        : "  [ok] Stored the cluster join token in secrets.yaml\n";
    return 1;
}

# What sync would do, read-only: secrets.yaml is read, police1 is not. 1 when
# a real run would store the token (it is missing and a key is at hand).
sub dry_run {
    my ($self, $config, $secrets, %arg) = @_;

    my $stored = eval { $self->stored_join_token($secrets) };
    if (my $err = $@) {
        print STDERR '  [WARN] Could not read the join token in secrets.yaml: '
            . OCP::ErrorLine::cause_line($err) . "\n";
        return 0;
    }
    return 0 if defined $stored;

    print "  [secrets] secrets.yaml has no join token\n";
    if (defined key_at_hand($self, $config)) {
        print "          would read it on $arg{name} and store it\n";
        return 1;
    }
    print "          a real run holds no key for $arg{name} that needs no PIN2, and would not store it\n";
    return 0;
}

# A private key for the control plane this run holds without a prompt, as a
# path, or undef: the key the run asked for already (the admin key a repair
# unlocked, dev mode's bootstrap key), an operator's key (OCP_OPERATOR_KEY,
# k237), or a key file on disk (the ssh and local providers) -- the order
# OCP::Role::Cmd::rex_prober takes, without the robo key, which by intent
# does not reach control planes.
sub key_at_hand {
    my ($self, $config) = @_;

    my $known = $self->cluster_ssh_key_if_known($config);
    return $known->path if $known;

    $self->{_operator_probe_key} //= (OCP::ClusterKey->operator_probe_key($config))[0];
    return $self->{_operator_probe_key}->path if $self->{_operator_probe_key};

    my $disk = $config->ssh_private_key_path;
    return defined $disk && -f $disk ? "$disk" : undef;
}

1;

__END__

=head1 DESCRIPTION

F<secrets.yaml> holds the cluster's RKE2/K3s join token (C<join_token>,
L<OCP::Secrets/join_token>) so the project files alone can join a control
plane after police1 is gone and restore the cluster onto new machines (k501).
The value is police1's F<node-token> file, the form every join is handed
(L<OCP::Role::Cmd::JoinToken>). The token is never printed.

=func store_at_bootstrap

    OCP::Cmd::Apply::JoinToken::store_at_bootstrap($self, $config, $secrets,
        name => 'police1', host => $ip, key_path => $path);

After the first control plane is installed: reads its token over SSH with the
key the install used and stores it, C<[ok] Join token saved (encrypted to
secrets.yaml)>. When it cannot be read or stored, a C<[WARN]> on STDERR says
why, counted in C<{_apply_warnings}>, and the deploy goes on.

=func sync

    OCP::Cmd::Apply::JoinToken::sync($self, $config, $secrets,
        name => 'police1', host => $ip);

On C<ocp apply> against an existing cluster, with a key at hand
(L</key_at_hand>): reads the token on the control plane and stores it when
F<secrets.yaml> has none (C<[ok] Stored the cluster join token in
secrets.yaml>) or holds another one (C<[ok] The join token on police1 differs
from the one in secrets.yaml: updated secrets.yaml>). The same token is left
alone, without a line and without a rewrite. No key at hand: a stored token
is left alone; a missing one is a C<[WARN]> on STDERR, not counted, that
names C<ocp node add>, C<ocp deploy-robocop> and C<ocp robocop bundle> as the
commands that store it (they read it over SSH anyway, L<OCP::Role::Cmd::JoinToken/keep_join_token>). A read or
a write that fails is a counted C<[WARN]>. No PIN is asked.

=func dry_run

    my $would = OCP::Cmd::Apply::JoinToken::dry_run($self, $config, $secrets, name => 'police1');

C<ocp apply --dry-run>: reads F<secrets.yaml> only. Says when the token is
missing and whether a real run would store it; 1 when it would.

=func key_at_hand

    my $path = OCP::Cmd::Apply::JoinToken::key_at_hand($self, $config);

The path of a key for the control plane this run holds without a prompt, or
C<undef>: the cluster key already obtained, the operator key
(C<OCP_OPERATOR_KEY>), or the project's on-disk key file.

=cut
