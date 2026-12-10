package OCP::ClusterLock;
# ABSTRACT: One lock per cluster for the commands that change it

use Moo;
use Carp qw( croak );
use POSIX ();
use Scalar::Util ();
use Sys::Hostname ();
use Time::HiRes ();
use Time::Piece ();
use OCP::Cmd::Apply::K8s ();
use OCP::ErrorLine;

use namespace::clean;

# A coordination.k8s.io/v1 Lease, the Kubernetes primitive for exactly this:
# no CRD of OCP's own, and one object for the whole cluster where the
# OCPNode lease (OCP::Node::_acquire_lease) is one per node (k481).
our $KIND      = 'Lease';
our $NAME      = 'ocp-run';
our $NAMESPACE = 'ocp-system';

# The run's own process renews every $RENEW_INTERVAL seconds (a forked
# renewer, see _start_renewer); $TTL is four of those, so three renewals in a
# row may fail before another run may take the lock over. A run that died
# without releasing blocks the next one for at most $TTL.
our $TTL            = 120;
our $RENEW_INTERVAL = 30;

# The annotation that says which command holds the lock, for the refusal.
our $COMMAND_ANNOTATION = 'ocp.internal/command';

has api => (is => 'ro', required => 1);

has command => (is => 'ro', required => 1);

has holder => (is => 'lazy');

sub _build_holder {
    my ($self) = @_;
    my $env = $ENV{OCP_LOCK_HOLDER};
    if (defined $env) {
        $env =~ s/[^\x20-\x7e]+/ /g;
        $env =~ s/\A\s+|\s+\z//g;
        return substr($env, 0, 128) if length $env;
    }
    my $user = $ENV{USER} // $ENV{LOGNAME} // scalar(getpwuid($<)) // 'unknown';
    return $user.'@'.Sys::Hostname::hostname();
}

has ttl => (is => 'lazy');

sub _build_ttl { $TTL }

has renew_interval => (is => 'lazy');

sub _build_renew_interval { $RENEW_INTERVAL }

# holder plus a token of this run: two runs of the same person on the same
# host are two holders, and only the run that took the lock releases it.
has identity => (is => 'lazy', init_arg => undef);

sub _build_identity {
    my ($self) = @_;
    return $self->holder.' run '.sprintf('%08x', int(rand(2**32)) ^ $$);
}

has _held        => (is => 'rw', default => 0, init_arg => undef);
has _renewer_pid => (is => 'rw', init_arg => undef);

=head1 ATTRIBUTES

=attr api

A L<Kubernetes::REST> API object (the one L<OCP::Kubernetes> builds from
the admin kubeconfig). Required.

=attr command

The command that takes the lock, as the refusal names it to whoever comes
second: C<apply>, C<update>, C<destroy>, C<robocop bundle>, C<node add>,
C<node rm>, C<deploy-robocop>, C<deploy-image>. Required.

=attr holder

Who is working, as the refusal names it. C<OCP_LOCK_HOLDER> when it is set
(control characters dropped, at most 128 characters), else
C<$USER@hostname>: C<$USER> or C<$LOGNAME>, else the name of the process's
uid. Never a secret: it is stored in the cluster and printed to anyone who
is refused. Not C<git config user.name>: the image carries no git
configuration of the operator, and the lock must not shell out.

In the Docker image the user is C<ocp> and, without C<--net=host>, the host
name is the container's id; set C<-e OCP_LOCK_HOLDER=$USER@$(hostname)> in
the alias to name the person. C<OCP_LOCK_HOLDER> and not C<OCP_OPERATOR>:
C<OCP_OPERATOR_KEY> already names the key of an operator I<machine>
(ADR 0033), and the holder is any run, a person's or a station's.

=attr ttl

Seconds a lock stays live after its last renewal; C<$OCP::ClusterLock::TTL>,
120, by default.

=attr renew_interval

Seconds between two renewals of the forked renewer;
C<$OCP::ClusterLock::RENEW_INTERVAL>, 30, by default. C<0> starts no
renewer: the caller then calls L</renew> itself, often enough.

=attr identity

L</holder> plus C<run> and a random token of this process, e.g.
C<frank@laptop run 3f9a1c2e>: the C<holderIdentity> the Lease carries. Two
runs of the same holder are two identities.

=cut

#
# Read
#

# The Lease as a plain struct, undef for a 404 (no lock, or no ocp-system),
# and any other failure dies "could not read Lease ocp-system/ocp-run:
# <cause>": "could not look" is no "free" (k277).
sub read {
    my ($self) = @_;
    my $api = $self->api;
    my $lease = OCP::Cmd::Apply::K8s::read_or_absent("$KIND $NAMESPACE/$NAME",
        sub { $api->get($KIND, $NAME, namespace => $NAMESPACE) }) or return;
    return $api->k8s->object_to_struct($lease);
}

=method read

    my $lease = $lock->read;

The Lease C<ocp-system/ocp-run> as a plain struct, or nothing when there is
none (a 404: no lock taken yet, or no C<ocp-system> namespace). Any other
failure dies C<could not read Lease ocp-system/ocp-run: E<lt>causeE<gt>>.
Three states, never merged: present, absent, unreachable.

=cut

sub _now { Time::HiRes::time() }

sub _microtime {
    my ($self, $t) = @_;
    my $whole = int $t;
    return Time::Piece::gmtime($whole)->strftime('%Y-%m-%dT%H:%M:%S')
        .sprintf('.%06dZ', ($t - $whole) * 1_000_000);
}

# Epoch seconds of a Time or MicroTime, undef for anything else.
sub _epoch {
    my ($self, $time) = @_;
    return unless defined $time && !ref $time;
    my ($base, $frac) = $time =~ /\A(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z\z/ or return;
    my $t = eval { Time::Piece->strptime($base, '%Y-%m-%dT%H:%M:%S') } or return;
    return $t->epoch + ($frac // 0);
}

# Seconds left of the lease, measured on this machine's clock against the
# holder's renewTime. <= 0: expired. A lease without a holder or without a
# readable renewTime counts as expired, never as held for ever.
sub _remaining {
    my ($self, $lease) = @_;
    my $spec = $lease->{spec} // {};
    return 0 unless defined $spec->{holderIdentity} && length $spec->{holderIdentity};
    my $renewed = $self->_epoch($spec->{renewTime} // $spec->{acquireTime}) // return 0;
    return $renewed + ($spec->{leaseDurationSeconds} // 0) - $self->_now;
}

sub _duration {
    my ($self, $s) = @_;
    $s = int($s + 0.5);
    $s = 0 if $s < 0;
    return $s >= 3600 ? sprintf('%dh%02dm', $s / 3600, ($s % 3600) / 60)
         : $s >= 60   ? sprintf('%dm%02ds', $s / 60, $s % 60)
         :              $s.'s';
}

sub refusal {
    my ($self, $lease) = @_;
    my $spec    = $lease->{spec} // {};
    my $command = ($lease->{metadata}{annotations} // {})->{$COMMAND_ANNOTATION};
    my $since   = $self->_epoch($spec->{acquireTime});
    return 'the cluster is locked by '.$spec->{holderIdentity}
        .(defined $command ? ' (ocp '.$command.')' : '')
        .(defined $since ? ', held for '.$self->_duration($self->_now - $since) : '')
        .'; the lock expires in '.$self->_duration($self->_remaining($lease))
        .' unless its holder renews it'."\n";
}

=method refusal

    print STDERR $lock->refusal($lease);

The one line L</acquire> dies with when C<$lease> is someone else's live
lock, newline included:

    the cluster is locked by frank@laptop run 3f9a1c2e (ocp destroy), held for 3m12s; the lock expires in 1m48s unless its holder renews it

L</acquire> dies with it wrapped in an C<OCP::ClusterLock::Refused> object
that stringifies to exactly this line; L</is_refusal> tells it from every
other failure.

=cut

sub is_refusal {
    my ($self, $err) = @_;
    return Scalar::Util::blessed($err) && $err->isa('OCP::ClusterLock::Refused') ? 1 : 0;
}

=method is_refusal

    my $ok = eval { $lock->acquire; 1 };
    if (!$ok && OCP::ClusterLock->is_refusal($@)) { ... }   # another run holds it

True when C<$err> is the refusal L</acquire> dies with because another run
holds a live lock, false for everything else -- the Lease that could not be
read or written included. A class method as well. The refusal is an
C<OCP::ClusterLock::Refused> object: it stringifies to the L</refusal> line,
so a caller that prints C<$@> prints that line, and it carries the Lease it
was refused by in C<lease>. Decided by the object's class, never by the
text.

=cut

#
# Write
#

sub _status_code {
    my ($self, $err) = @_;
    return $err->code if ref $err && eval { $err->can('code') };
    my ($code) = "$err" =~ /\b([45]\d\d)\b/;
    return $code // 0;
}

sub _write {
    my ($self, $verb, $struct) = @_;
    my $api   = $self->api;
    my $class = $api->k8s->expand_class($KIND);
    return $api->$verb($api->k8s->struct_to_object($class, $struct));
}

sub _spec_for {
    my ($self, $previous) = @_;
    my $now  = $self->_microtime($self->_now);
    my $prev = ($previous // {})->{spec} // {};
    my $mine = defined $prev->{holderIdentity} && $prev->{holderIdentity} eq $self->identity;
    return {
        holderIdentity       => $self->identity,
        leaseDurationSeconds => 0 + $self->ttl,
        acquireTime          => $mine ? $prev->{acquireTime} : $now,
        renewTime            => $now,
        leaseTransitions     => ($prev->{leaseTransitions} // 0) + ($mine || !$previous ? 0 : 1),
    };
}

# Three tries: a 409 on the create (someone created it since the read) or on
# the update (someone wrote it since the read -- resourceVersion is in the
# struct, so the API server refuses a write from a stale read) means another
# run moved first. The next read sees it and refuses with its holder.
sub acquire {
    my ($self) = @_;
    croak __PACKAGE__.'->acquire: already held' if $self->_held;
    for my $attempt (1 .. 3) {
        my $lease = $self->read;
        my ($verb, $struct);
        if ($lease) {
            die OCP::ClusterLock::Refused->new(text => $self->refusal($lease), lease => $lease)
                if $lease->{spec}{holderIdentity}
                && $lease->{spec}{holderIdentity} ne $self->identity
                && $self->_remaining($lease) > 0;
            $struct = $lease;
            $verb   = 'update';
        } else {
            $struct = { metadata => { name => $NAME, namespace => $NAMESPACE } };
            $verb   = 'create';
        }
        $struct->{apiVersion} = 'coordination.k8s.io/v1';
        $struct->{kind}       = $KIND;
        $struct->{metadata}{annotations}{$COMMAND_ANNOTATION} = ''.$self->command;
        $struct->{spec} = $self->_spec_for($lease);
        my $ok = eval { $self->_write($verb, $struct); 1 };
        unless ($ok) {
            my $err = $@;
            next if $self->_status_code($err) == 409;
            die 'could not take the cluster lock (Lease '.$NAMESPACE.'/'.$NAME.'): '
                .OCP::ErrorLine::cause_line($err)."\n";
        }
        $self->_held(1);
        $self->_start_renewer if $self->renew_interval;
        return $self;
    }
    die 'could not take the cluster lock (Lease '.$NAMESPACE.'/'.$NAME
        .'): it changed between read and write three times in a row'."\n";
}

=method acquire

    my $lock = OCP::ClusterLock->new(api => $api, command => 'apply')->acquire;

Takes the lock and returns the lock object, which is also the guard: when
it goes out of scope -- the end of the run, or a C<die> unwinding past it --
it releases the lock (L</release>). Hold it in a lexical for exactly the
part of the run that changes the cluster.

Takes a lock that is free: no Lease yet, one without a holder (released),
or one whose holder stopped renewing more than L</ttl> seconds ago (a run
that died). Every write carries the C<resourceVersion> it read, so of two
runs racing for the same lock the API server lets exactly one write
through; the other gets a 409, reads again and is refused.

Dies with one line, newline included, that the caller prints to STDERR and
exits non-zero on:

=over 4

=item * someone else holds a live lock: L</refusal>, naming the holder, its
command, how long it has held the lock and when the lock expires; an
object that stringifies to that line (L</is_refusal>)

=item * the Lease could not be read or written: C<could not read Lease
ocp-system/ocp-run: E<lt>causeE<gt>> or C<could not take the cluster lock
(Lease ocp-system/ocp-run): E<lt>causeE<gt>>. The C<ocp-system> namespace
has to exist; on the apply paths it does once
L<OCP::Cmd::Apply::CR/ensure_cluster_object> has run.

=back

Unless L</renew_interval> is C<0>, a renewer process is forked that renews
the lock every L</renew_interval> seconds while this process lives (see
L</renew>).

=cut

sub renew {
    my ($self) = @_;
    for my $attempt (1 .. 3) {
        my $lease = $self->read;
        die 'the cluster lock is gone: someone deleted Lease '.$NAMESPACE.'/'.$NAME."\n"
            unless $lease;
        my $holder = $lease->{spec}{holderIdentity};
        die 'the cluster lock was taken over by '.($holder // 'nobody').' while '
            .$self->identity.' held it'."\n"
            unless defined $holder && $holder eq $self->identity;
        $lease->{spec}{renewTime} = $self->_microtime($self->_now);
        $lease->{spec}{leaseDurationSeconds} = 0 + $self->ttl;
        my $ok = eval { $self->_write('update', $lease); 1 };
        return 1 if $ok;
        my $err = $@;
        next if $self->_status_code($err) == 409;
        die 'could not renew the cluster lock: '.OCP::ErrorLine::cause_line($err)."\n";
    }
    die 'could not renew the cluster lock: it changed between read and write three times in a row'."\n";
}

=method renew

    $lock->renew;

Moves the lock's C<renewTime> to now. Dies when the lock is no longer this
run's (taken over after it expired, or deleted) and when the API does not
answer. The forked renewer calls it; a caller with C<renew_interval =E<gt> 0>
calls it itself at least once per L</ttl>.

=cut

# The renewer: a forked child of the run that renews every renew_interval
# seconds. A long ocp apply has no event loop and single steps (an RKE2
# install, a cloud-init wait) run longer than any TTL worth waiting out
# after a crash, so renewing at step boundaries would need a long TTL. The
# child shares nothing with the run but the api object; Kubernetes::REST's
# LWP transport keeps no connections, so the child opens its own. It leaves
# through POSIX::_exit: no DEMOLISH, no END block, no flush of the run's
# buffered STDOUT.
sub _start_renewer {
    my ($self) = @_;
    my $parent = $$;
    my $pid = fork;
    unless (defined $pid) {
        print STDERR '[WARN] could not start the cluster lock renewer: '.$!
            .'; the lock expires '.$self->_duration($self->ttl)." after it was taken\n";
        return;
    }
    if ($pid == 0) {
        my $code = eval { $self->_renew_loop($parent) } // 1;
        POSIX::_exit($code);
    }
    $self->_renewer_pid($pid);
    return $pid;
}

# 0 when the parent is gone or the lock was lost, after one STDERR line for
# the latter. A renewal that fails for another reason is said once and tried
# again on the next tick: the lock lives TTL from the last good one.
sub _renew_loop {
    my ($self, $parent) = @_;
    my $failing = 0;
    while (1) {
        Time::HiRes::sleep($self->renew_interval);
        return 0 if getppid() != $parent;
        my $ok = eval { $self->renew; 1 };
        if ($ok) {
            $failing = 0;
            next;
        }
        my $err = $@;
        if ($err =~ /\Athe cluster lock (?:is gone|was taken over)/) {
            print STDERR '[!!] '.$err;
            return 0;
        }
        print STDERR '[WARN] '.$err unless $failing++;
    }
}

sub _stop_renewer {
    my ($self) = @_;
    my $pid = $self->_renewer_pid or return;
    $self->_renewer_pid(undef);
    kill 'TERM', $pid;
    waitpid $pid, 0;
    return;
}

sub release {
    my ($self) = @_;
    $self->_stop_renewer;
    return 0 unless $self->_held;
    $self->_held(0);
    my $failed;
    for my $attempt (1 .. 3) {
        my $lease = eval { $self->read };
        if (my $err = $@) {
            $failed = OCP::ErrorLine::one_line($err);
            last;
        }
        return 0 unless $lease;
        my $holder = $lease->{spec}{holderIdentity};
        unless (defined $holder && $holder eq $self->identity) {
            print STDERR '[WARN] the cluster lock was taken over by '.($holder // 'nobody')
                .' while this run held it; it is left to them'."\n"
                if defined $holder && length $holder;
            return 0;
        }
        delete $lease->{spec}{holderIdentity};
        my $ok = eval { $self->_write('update', $lease); 1 };
        return 1 if $ok;
        my $err = $@;
        next if $self->_status_code($err) == 409;
        $failed = OCP::ErrorLine::cause_line($err);
        last;
    }
    print STDERR '[WARN] could not release the cluster lock'
        .(defined $failed ? ': '.$failed : ': it changed between read and write three times in a row')
        .'; it expires by itself within '.$self->_duration($self->ttl)."\n";
    return 0;
}

=method release

    $lock->release;

Stops the renewer and gives the lock up: the Lease stays, without a
C<holderIdentity>, so the next run takes it at once. Releases only a lock
this run still holds, through an update that carries the C<resourceVersion>
it just read: a lock someone else took over after it expired is left alone
(one C<[WARN]> line on STDERR says so). Returns 1 when it released, 0
otherwise. Never dies: a release that fails says so on STDERR in one
C<[WARN]> line and leaves the lock to expire. Called for you when the lock
object goes out of scope; calling it twice is harmless.

=cut

sub abandon {
    my ($self) = @_;
    $self->_stop_renewer;
    $self->_held(0);
    return;
}

=method abandon

    $lock->abandon;

Stops and reaps the renewer and drops this run's hold on the lock without
a single call to the API: the Lease stays as the last renewal left it,
held by this run, and expires L</ttl> seconds after that renewal. After
it, L</release> -- and so the guard going out of scope -- does nothing.

For a run that is about to take the API down itself: C<ocp destroy> before
the first control plane, whose deletion takes the Lease along with the
cluster. Holding the lock through those deletes keeps another run out
while they happen; a L</release> instead would free it too early, and a
release after them would wait out a dead API and warn about a lock that is
gone. When the API survives after all (a delete that failed), nobody
releases the Lease: it expires by itself, within L</ttl> seconds of the
last renewal.

=cut

sub DEMOLISH {
    my ($self, $in_global_destruction) = @_;
    local ($@, $!, $?);
    return if $in_global_destruction;
    eval { $self->release; 1 };
    return;
}

# The refusal acquire dies with (k481): the line, as an object, so a caller
# that has to tell "someone else holds it" from "could not look" -- ocp
# destroy goes on without a lock, but not past another run -- decides by
# the class, not the wording. Stringifies to the line, so whatever printed
# the string prints the same.
#
# It sits below OCP::ClusterLock because Pod::Weaver names the file's POD
# after its first package and first ABSTRACT (k317), hidden from the indexer
# as OCP::SSH::HostKeyChanged is (k366).
{
    package    # loaded with OCP::ClusterLock, no file of its own; hidden from the indexer
        OCP::ClusterLock::Refused;
    use overload '""' => sub { $_[0]{text} }, fallback => 1;

    sub new   { my ($class, %args) = @_; return bless {%args}, $class }
    sub text  { $_[0]{text} }
    sub lease { $_[0]{lease} }
}

1;

__END__

=head1 SYNOPSIS

    use OCP::ClusterLock;

    # After the API answers and ocp-system exists, before the first change:
    my $lock = OCP::ClusterLock->new(api => $api, command => 'apply')->acquire;
    # dies "the cluster is locked by ...\n" when another run holds it

    ...   # the run; a die from here releases the lock on the way out

    $lock->release;

=head1 DESCRIPTION

C<ocp apply>, C<ocp update>, C<ocp destroy>, C<ocp robocop bundle>,
C<ocp node add>, C<ocp node rm>, C<ocp deploy-robocop> and
C<ocp deploy-image> change the cluster, and anybody with the keys may run
them, so two people can start a run at once. Each takes this lock before its
first change (through L<OCP::Role::Cmd::ClusterLock>); the run that comes
second is told who is working, since when and for how much longer, and exits
non-zero (k481, k494, k495).

The lock is one C<coordination.k8s.io/v1> Lease, C<ocp-system/ocp-run>.
Not the mechanics of the OCPNode lease (an annotation on each OCPNode,
L<OCP::Node>): that one guards a single node and needs a CRD that a cluster
from before robocop may not have; a Lease is the Kubernetes primitive for
one holder at a time and needs nothing installed. The Lease carries
C<holderIdentity> (L</identity>), C<acquireTime>, C<renewTime>,
C<leaseDurationSeconds> (L</ttl>), C<leaseTransitions>, and the command in
the annotation C<ocp.internal/command>.

=head2 Lifetime

A run renews its lock from a forked child every 30 seconds; the lock lives
120 seconds after the last renewal. A run that ends releases it (the
guard, L</release>); a run that dies through C<die> releases it on the way
out; a run killed outright (C<SIGKILL>, a crashed machine, a Ctrl-C the
command does not turn into a C<die>) leaves it, and it expires within 120
seconds. C<ocp destroy> neither releases it before the control planes go
nor after: it abandons it (L</abandon>), and the Lease goes with the
cluster, or expires within 120 seconds when the cluster survives a failed
teardown. There is no C<--force-unlock>.

Expiry is measured on the clock of the machine that wants the lock against
the C<renewTime> the holder's machine wrote: clocks that differ shift it by
the difference.

=head2 What it does not cover

=over 4

=item * The very first bootstrap. Before the first control plane runs there
is no API and no Lease; that phase stays guarded by the provider's labels
(a second run finds the servers the first one created). The lock is taken
once the API answers and C<ocp-system> exists.

=item * Read-only commands (C<ocp status>, C<ocp version>,
C<ocp kubeconfig>, C<ocp node ls>) take no lock.

=item * robocop does not take this lock and has no RBAC on Leases for it.
It reconciles single nodes under the OCPNode lease. The CLI takes this lock
with the admin kubeconfig.

=back

=seealso

L<OCP::Node> (the per-node lease), L<OCP::ClusterObject>,
F<docs/adr/0036-cluster-state-lives-in-one-cluster-object.md>.

=cut
