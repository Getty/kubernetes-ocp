package OCP::Rex::SnapshotStream;
# ABSTRACT: The channel an etcd snapshot travels on from the rex child to OCP::Rex, both ends

use Moo;
use Carp qw(croak);
use Digest::SHA ();
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
use Scalar::Util qw(openhandle);
use namespace::clean;

# k483. share/Rexfile's etcd_snapshot runs in a rex child; the snapshot it
# fetches holds every Secret of the cluster in plaintext, and has to reach the
# caller of OCP::Rex->take_etcd_snapshot as a stream of chunks without a
# temporary file on this machine. Not on the child's stdout: OCP::Rex reads
# that stream for the task's [STEP]/WARN/ERROR lines and prints it on STDERR on
# --verbose, on a failure without an ERROR line and live under OCP_REX_DEBUG --
# every one of those would put the snapshot on a terminal or into a pod log.
# A pipe of its own instead, file descriptor 3 of the child (IPC::Run's '3>'),
# which nothing but the task writes to. Both ends live in this one module, so
# the Rexfile (which loads it from OCP's lib/, like OCP::BooleanEq) and
# OCP::Rex cannot drift apart.
#
# The framing, in this order, nothing before or between:
#
#   OCP-ETCD-SNAPSHOT-STREAM 1\n     the magic, once
#   S <path>\n                       saved: the file on the host
#   D <seq> <len>\n<len bytes>       a chunk, seq from 0, len >= 1
#   E <size> <sha256>\n              fetched: all of it, verified by the library
#   X\n                              deleted on the host: after E, or after the
#                                    chunks of a fetch that failed
#
# A stream may stop after any record: the task died there. Anything else --
# another line, a chunk out of sequence, a size or sha256 that is not the one
# of the chunks delivered -- breaks the stream, and what the sink received is
# not the snapshot.

our $MAGIC = "OCP-ETCD-SNAPSHOT-STREAM 1\n";

# The child's end of the pipe OCP::Rex hands rex.
our $FD = 3;

# A record header is short; a longer run of bytes without a newline is not
# this framing.
our $MAX_HEADER = 4096;

# Rex::Rancher::Etcd's MAX_CHUNK_SIZE: no chunk of a fetch is larger.
our $MAX_CHUNK = 16 * 1024 * 1024;

#### Writer: the rex child

# The child's end of the channel, refused unless it is a pipe: a file there
# would be the plaintext snapshot on disk, and an fd nobody opened means the
# task runs outside OCP::Rex. Dies before anything on the host is touched.
sub open_channel {
    my ($class, %opts) = @_;
    my $fd = $opts{fd} // $FD;
    open(my $fh, '>&=', $fd)
        or die "etcd_snapshot streams the snapshot on file descriptor $fd, which is not open: "
             . "run it through OCP::Rex->take_etcd_snapshot. Nothing was changed.\n";
    die "etcd_snapshot streams the snapshot on file descriptor $fd, which is not a pipe: "
      . "it never writes the snapshot to a file. Nothing was changed.\n"
        unless -p $fh;
    binmode $fh;
    # Not inherited by anything the child starts, which would hold the pipe
    # open and OCP::Rex waiting for its end.
    my $flags = fcntl($fh, F_GETFD, 0);
    fcntl($fh, F_SETFD, $flags | FD_CLOEXEC) if defined $flags;
    return $fh;
}

sub write_magic   { $_[0]->_write($_[1], $MAGIC) }
sub write_saved   { $_[0]->_write($_[1], 'S ' . _one_word($_[2]) . "\n") }
sub write_end     { $_[0]->_write($_[1], 'E ' . (0 + $_[2]) . ' ' . _one_word($_[3]) . "\n") }
sub write_deleted { $_[0]->_write($_[1], "X\n") }

sub write_data {
    my ($class, $fh, $seq, $bytes) = @_;
    croak 'write_data: no bytes' unless defined $bytes && length $bytes;
    return $class->_write($fh, 'D ' . (0 + $seq) . ' ' . length($bytes) . "\n" . $bytes);
}

sub _one_word {
    my ($word) = @_;
    croak 'a stream header field must be one word' unless defined $word && $word =~ /\A\S+\z/;
    return $word;
}

# syswrite, all of it: no PerlIO buffer between the record and the pipe.
sub _write {
    my ($class, $fh, $data) = @_;
    my $off = 0;
    while ($off < length $data) {
        my $n = syswrite $fh, $data, length($data) - $off, $off;
        die "Could not write the etcd snapshot stream: $!\n" unless defined $n;
        $off += $n;
    }
    return 1;
}

#### Reader: OCP::Rex

# Where the chunks go: a code ref called with each chunk's raw bytes, in
# order, never with an empty one; or an open filehandle, printed to.
has to => ( is => 'ro', required => 1 );

has _sink => ( is => 'lazy' );

sub _build__sink {
    my ($self) = @_;
    my $to = $self->to;
    return $to if ref $to eq 'CODE';
    my $fh = ref $to ? openhandle($to) : undef;
    croak 'take_etcd_snapshot needs to: a code ref or an open filehandle' unless $fh;
    return sub {
        print {$fh} $_[0] or die "Could not write the etcd snapshot to the filehandle in to: $!\n";
    };
}

# What the stream said so far.
has path     => ( is => 'rwp' );   # S: the file on the host
has size     => ( is => 'rwp' );   # E: as the library verified it
has sha256   => ( is => 'rwp' );
has complete => ( is => 'rwp', default => 0 );   # E, and it matches what the sink got
has deleted  => ( is => 'rwp', default => 0 );   # X

# Bytes handed to the sink.
has received => ( is => 'rwp', default => 0 );

# Why the stream is not the snapshot: the framing broke, or it ended early.
has error => ( is => 'rwp' );

# The sink's own die. From then on nothing more reaches it, but the stream
# is read to its end: the child still has to delete the file on the host.
has sink_error => ( is => 'rwp' );

has _buf   => ( is => 'rw', default => '' );
has _state => ( is => 'rw', default => 'magic' );
has _seq   => ( is => 'rw', default => 0 );
has _sha   => ( is => 'lazy' );

sub _build__sha { Digest::SHA->new(256) }

sub BUILD { $_[0]->_sink }   # a bad `to` dies before any task runs

# Each piece of the pipe as it arrives, cut anywhere. Never dies: IPC::Run
# calls it, and a die there would leave the child -- and the file on the host
# -- to IPC::Run's mercy.
sub feed {
    my ($self, $bytes) = @_;
    return if $self->error || !defined $bytes || !length $bytes;
    $self->_buf($self->_buf . $bytes);
    1 while !$self->error && $self->_next_record;
    return;
}

# The pipe's end. A stream that stopped inside a record is broken; one that
# stopped between records says how far the task got.
sub finish {
    my ($self) = @_;
    return if $self->error;
    $self->_broken('the stream ends inside a record') if length $self->_buf;
    $self->_broken('the stream is empty: the task wrote nothing to it')
        if !$self->error && $self->_state eq 'magic';
    return;
}

# Discard what the sink received: it is not the whole, verified snapshot.
sub discard { $_[0]->complete && !$_[0]->sink_error ? 0 : 1 }

sub _broken {
    my ($self, $why) = @_;
    $self->_set_error($why);
    $self->_set_complete(0);
    $self->_buf('');
    return 0;
}

# One record off the buffer: 1 when one was taken, 0 when more bytes are
# needed or the stream broke.
sub _next_record {
    my ($self) = @_;
    my $buf = $self->_buf;
    return 0 unless length $buf;

    if ($self->_state eq 'magic') {
        my $have = length $buf < length $MAGIC ? length $buf : length $MAGIC;
        return $self->_broken('the stream does not start with the OCP snapshot magic')
            unless substr($buf, 0, $have) eq substr($MAGIC, 0, $have);
        return 0 if $have < length $MAGIC;
        $self->_buf(substr $buf, length $MAGIC);
        $self->_state('saved');
        return 1;
    }

    my $nl = index $buf, "\n";
    if ($nl < 0) {
        return $self->_broken('a record header without its end') if length $buf > $MAX_HEADER;
        return 0;
    }
    my $header = substr $buf, 0, $nl;
    my $state  = $self->_state;

    if ($state eq 'saved' && $header =~ /\AS (\S+)\z/) {
        $self->_set_path($1);
        $self->_state('data');
    }
    elsif ($state eq 'data' && $header =~ /\AD (\d+) (\d+)\z/) {
        my ($seq, $len) = ($1, $2);
        return $self->_broken("chunk $seq where chunk " . $self->_seq . ' was due')
            unless $seq == $self->_seq;
        return $self->_broken("chunk $seq has a length of $len")
            unless $len >= 1 && $len <= $MAX_CHUNK;
        return 0 if length($buf) < $nl + 1 + $len;
        my $chunk = substr $buf, $nl + 1, $len;
        $self->_buf(substr $buf, $nl + 1 + $len);
        $self->_seq($seq + 1);
        $self->_sha->add($chunk);
        $self->_set_received($self->received + $len);
        $self->_deliver($chunk);
        return 1;
    }
    elsif ($state eq 'data' && $header =~ /\AE (\d+) ([0-9a-f]{64})\z/) {
        my ($size, $sha) = ($1, $2);
        return $self->_broken("the task fetched $size bytes, " . $self->received . ' arrived')
            unless $size == $self->received;
        my $have = $self->_sha->hexdigest;
        return $self->_broken("the sha256 of what arrived ($have) is not the snapshot's ($sha)")
            unless $have eq $sha;
        $self->_set_size(0 + $size);
        $self->_set_sha256($sha);
        $self->_set_complete(1);
        $self->_state('end');
    }
    elsif (($state eq 'end' || $state eq 'data') && $header eq 'X') {
        $self->_set_deleted(1);
        $self->_state('done');
    }
    else {
        my $shown = $header =~ /\A[\x20-\x7e]{1,80}\z/ ? "'$header'" : 'unreadable bytes';
        return $self->_broken("$shown where the stream expected " . {
            saved => 'the saved record',
            data  => 'a chunk, the end or the deleted record',
            end   => 'the deleted record',
            done  => 'nothing more',
        }->{$state});
    }
    $self->_buf(substr $buf, $nl + 1);
    return 1;
}

sub _deliver {
    my ($self, $chunk) = @_;
    return if $self->sink_error;
    eval { $self->_sink->($chunk); 1 } or do {
        my $err = $@ || "the sink died\n";
        $self->_set_sink_error($err);
    };
    return;
}

1;

=head1 SYNOPSIS

    # the rex child (share/Rexfile, task etcd_snapshot)
    my $out = OCP::Rex::SnapshotStream->open_channel;
    OCP::Rex::SnapshotStream->write_magic($out);
    OCP::Rex::SnapshotStream->write_saved($out, $path);
    OCP::Rex::SnapshotStream->write_data($out, $seq++, $bytes);   # per chunk
    OCP::Rex::SnapshotStream->write_end($out, $size, $sha256);
    OCP::Rex::SnapshotStream->write_deleted($out);

    # OCP::Rex, fed from the child's fd 3
    my $stream = OCP::Rex::SnapshotStream->new(to => sub { $encrypt->add($_[0]) });
    $stream->feed($_) for @pieces;
    $stream->finish;
    $stream->discard;     # 1 unless the whole snapshot arrived, verified

=head1 DESCRIPTION

Both ends of the channel L<OCP::Rex/take_etcd_snapshot> receives an etcd
snapshot on: a pipe on file descriptor 3 of the rex child, never its stdout,
and never a file (k483). The framing is described at the top of the source.

=method open_channel

    my $fh = OCP::Rex::SnapshotStream->open_channel;            # fd 3
    my $fh = OCP::Rex::SnapshotStream->open_channel(fd => 7);

The writer's end. Dies when the descriptor is not open or not a pipe.

=method write_magic

=method write_saved

=method write_data

=method write_end

=method write_deleted

The records, each written whole with C<syswrite>; a failing write dies.

=attr to

Required: a code ref called with each chunk's raw bytes, or an open
filehandle printed to. Anything else dies at construction.

=method feed

Hands the reader the next bytes off the pipe, cut anywhere. Never dies.

=method finish

Marks the end of the pipe.

=method discard

C<1> unless the whole snapshot reached C<to>, verified against the size and
sha256 the task reported, and C<to> never died.

=attr path

=attr size

=attr sha256

=attr complete

=attr deleted

=attr received

=attr error

=attr sink_error

What the stream said: the file on the host, its size and sha256 once
fetched, whether the task reported it deleted, the bytes handed to C<to>, why
the stream broke, and the error C<to> died with.

=cut
