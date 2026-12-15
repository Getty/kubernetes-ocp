package OCP::Role::Cmd::ClusterLock;
# ABSTRACT: The cluster lock for the length of one command that changes the cluster

use OCP::ClusterLock;
use POSIX ();

use Moo::Role;

requires 'execute';

# The lock lives in $self->{_cluster_lock} for exactly one execute: leaving it
# -- a return, or a die unwinding past it -- drops the lock object, whose
# DEMOLISH releases it. Not a lexical: the apply paths take the lock deep in
# OCP::Cmd::Apply::CR, and the run's last write (the release stamp) is in
# execute's own frame. The signal handlers _take_cluster_lock installs are
# scoped the same way.
around execute => sub {
    my ($orig, $self, @args) = @_;
    local $self->{_cluster_lock};
    local @SIG{qw( INT TERM )} = @SIG{qw( INT TERM )};
    return $self->$orig(@args);
};

# The override point for tests.
sub _cluster_lock_class { 'OCP::ClusterLock' }

sub _take_cluster_lock {
    my ($self, $api, $command) = @_;
    return if $self->can('dry_run') && $self->dry_run;
    return $self->{_cluster_lock} if $self->{_cluster_lock};
    my $lock = $self->_cluster_lock_class->new(api => $api, command => $command)->acquire;
    $self->{_cluster_lock} = $lock;
    my $pid = $$;
    for my $sig (qw( INT TERM )) {
        $SIG{$sig} = sub { $self->_cluster_lock_interrupted($sig, $pid) };
    }
    return $lock;
}

# Before execute ends: given up now, while the API answers (release), or
# dropped without a word to the API, for a run about to take the API down
# itself (abandon). Either way the slot is empty after it, so a Ctrl-C has
# nothing to release and the end of execute nothing to drop.
sub _release_cluster_lock {
    my ($self) = @_;
    my $lock = delete $self->{_cluster_lock} or return;
    $lock->release;
    return;
}

# One renewal first, while the API still answers: the Lease then lives a
# full TTL from the abandon, not TTL minus the time since the renewer last
# ran. A renewal that fails (the API already gone) changes nothing about
# the abandon and says nothing: renew dies quietly into the eval.
sub _abandon_cluster_lock {
    my ($self) = @_;
    my $lock = delete $self->{_cluster_lock} or return;
    eval { $lock->renew; 1 };
    $lock->abandon;
    return;
}

# Ctrl-C (or a TERM) while the lock is held: release it, then end the run
# the way the signal would have, exit 128 + its number. Not a die: the apply
# steps run in evals that turn a failure into a [!!] line and go on, and one
# of them would swallow the interrupt. A process forked from this run that
# inherited the handler (no exec) is not the holder: it takes the signal's
# default action.
sub _cluster_lock_interrupted {
    my ($self, $sig, $pid) = @_;
    my $number = $sig eq 'INT' ? POSIX::SIGINT() : POSIX::SIGTERM();
    if ($$ != $pid) {
        # Perl blocks the signal while its handler runs: unblocked, the
        # default action ends the process; the exit is the fallback.
        $SIG{$sig} = 'DEFAULT';
        POSIX::sigprocmask(POSIX::SIG_UNBLOCK(), POSIX::SigSet->new($number));
        kill $sig, $$;
        POSIX::_exit(128 + $number);
    }
    my $lock = delete $self->{_cluster_lock};
    print STDERR "\nInterrupted (SIG".$sig.')'
        .($lock ? '; releasing the cluster lock' : '')."\n";
    $lock->release if $lock;
    exit(128 + $number);
}

1;

__END__

=description

C<ocp apply>, C<ocp update>, C<ocp destroy>, C<ocp robocop bundle>,
C<ocp node add>, C<ocp node rm>, C<ocp node rebuild>, C<ocp deploy-robocop> and
C<ocp deploy-image> change the cluster; each takes the cluster lock
(L<OCP::ClusterLock>, the Lease C<ocp-system/ocp-run>) before its first
change and holds it until the command ends (k481, k494, k495). C<ocp node add>
takes it once its input is checked and the provider is read, and holds it
until the node is Ready (the control-plane record and the GPU stack included);
with C<--nowait> the command ends right after the OCPNode is written, and the
lock is released with it. C<ocp node rm> takes it once the OCPNode is found. C<ocp node rebuild>
takes it once the OCPNode is found and passes its checks, and holds it until
the node is Ready (k486). C<ocp deploy-robocop>
takes it once the API answers and C<ocp-system> exists, before PIN1;
C<ocp deploy-image> once the robocop Deployment is found, and holds it
through C<--wait>. A second run that comes while it is held is refused before it changes anything: the acquire's one
line on STDERR names the holder, its command, how long it has held the lock
and when it expires, and the run exits 1.

The consumer also consumes L<OCP::Role::Cmd>.

=method _take_cluster_lock

    $self->_take_cluster_lock($api, 'apply');

Takes the lock on C<$api> for this command and keeps it until C<execute>
returns or dies. Dies with L<OCP::ClusterLock/acquire>'s line when someone
else holds it. Takes nothing under C<--dry-run> (a dry run changes nothing)
and nothing a second time in the same run.

While the lock is held, C<SIGINT> and C<SIGTERM> release it and end the run
with exit code 128 plus the signal's number, one line on STDERR saying so.
A C<SIGKILL> or a crash leaves it to expire (L<OCP::ClusterLock/Lifetime>).

=method _release_cluster_lock

    $self->_release_cluster_lock;

Releases the lock before C<execute> ends (L<OCP::ClusterLock/release>).
Nothing when no lock is held.

=method _abandon_cluster_lock

    $self->_abandon_cluster_lock;

Renews the lock once (L<OCP::ClusterLock/renew>), then drops it without
another call to the API (L<OCP::ClusterLock/abandon>): for a run about to
take the API, and the Lease with it, down itself -- C<ocp destroy> before
its first control plane. The Lease is left held, a full TTL from that
renewal; it goes with the cluster, or expires. A renewal that fails -- the
API already gone -- is no error and says nothing: the lock is abandoned all
the same, and expires a TTL after its last good renewal. Nothing when no
lock is held.

=cut
