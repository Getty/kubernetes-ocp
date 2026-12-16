#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use Digest::SHA qw(sha256_hex);
use File::Temp qw(tempdir);
use JSON::MaybeXS qw(decode_json);
use MIME::Base64 qw(encode_base64);
use Path::Tiny qw(path);
use Cwd qw(getcwd);

# Rex first: it puts <cwd>/lib at the front of @INC, and what is loaded after
# it must still come from the tree under test.
use Rex ();
use lib 't/lib';
use OCPTest::Rexfile;

use OCP::Rex;
use OCP::Rex::SnapshotStream;

no warnings 'once';

#
# k483, plan step 1: an etcd snapshot taken on the first control plane, brought
# here and deleted there.
#
# The claims:
#   1. the Rexfile's etcd_snapshot saves, fetches and deletes, in that order,
#      and deletes also when the fetch failed -- the file holds every Secret in
#      plaintext, so no copy stays on the host;
#   2. the bytes travel on file descriptor 3 in OCP::Rex::SnapshotStream's
#      framing, never on stdout, never through a file; a stream that is not
#      exactly that framing is not the snapshot;
#   3. OCP::Rex->take_etcd_snapshot hands the caller the chunks as they
#      arrive, returns size and sha256, and on any failure dies saying whether
#      to discard what was received and whether the file may still be on the
#      host;
#   4. the refusals reach the caller as one clean line: K3s on SQLite (with
#      OCP's way out, kubernetes.etcd), no embedded etcd, no pipe on fd 3.
#
# Network-free: the Rexfile runs against recorders (t/lib/OCPTest/Rexfile.pm);
# for take_etcd_snapshot, IPC::Run's run() is replaced by one that runs the
# sandboxed task in this process and feeds its fd 3 to OCP::Rex's sink in
# pieces cut at arbitrary places.
#

OCPTest::Rexfile->load;
my $SANDBOX = $OCPTest::Rexfile::SANDBOX;
my $SAVE    = 'Rex::Rancher::Etcd::save_etcd_snapshot';
my $FETCH   = 'Rex::Rancher::Etcd::fetch_etcd_snapshot';
my $DELETE  = 'Rex::Rancher::Etcd::delete_etcd_snapshot';
my $NAME    = 'ocp-k483-0.200-20261215T130405Z';

# A payload with a marker no other file has, bigger than one pipe buffer.
my $MARKER  = 'K483-PLAINTEXT-' . join('', map { sprintf '%02x', int rand 256 } 1 .. 16);
my $PAYLOAD = join '', map { "$MARKER $_ " . ("\x00\xff" x 50) } 1 .. 3000;

# The one place a test feels the scratch space: TMPDIR and the working
# directory are fresh, so a copy of the snapshot there can be found.
my $SCRATCH = path(tempdir(CLEANUP => 1));
my $TMP     = $SCRATCH->child('tmp');
my $CWD     = $SCRATCH->child('cwd');
$_->mkpath for $TMP, $CWD;
$ENV{TMPDIR} = "$TMP";

sub files_with_marker {
    my @hits;
    for my $dir ($TMP, $CWD) {
        $dir->visit(sub {
            my ($p) = @_;
            return unless -f $p;
            my $raw = eval { $p->slurp_raw } // '';
            push @hits, "$p" if index($raw, $MARKER) >= 0 || index($raw, encode_base64($MARKER, '')) >= 0;
        }, { recurse => 1 });
    }
    return @hits;
}

sub step_index {
    my ($name) = @_;
    return OCPTest::Rexfile->index_of(sub { $_->{name} eq $name });
}

# --- the Rexfile task, against a real pipe -----------------------------------

# Runs etcd_snapshot with its fd 3 a pipe whose reading end this test drains
# afterwards (the payload stays under one pipe buffer here). Returns the
# bytes on the wire, the task's stdout and its error.
sub run_task_on_pipe {
    my (%params) = @_;
    pipe(my $r, my $w) or die "pipe: $!";
    binmode $_ for $r, $w;
    my ($out, $err, $fh);
    {
        no warnings 'redefine';
        local *OCP::Rex::SnapshotStream::open_channel = sub {
            my ($class) = @_;
            # the real check, on the real pipe
            return $fh = OCP::Rex::SnapshotStream::open_channel_real($class, fd => fileno $w);
        };
        $out = eval { OCPTest::Rexfile->run_task('etcd_snapshot', {
            distribution => 'rke2', name => $NAME, %params }) };
        $err = $@;
    }
    # PerlIO counts the handles on an fd: the task's own, which the recorded
    # fetch call keeps alive, has to go too before the pipe ends -- the rex
    # child's ends with the process.
    close $fh if $fh;
    close $w;
    local $/;
    my $wire = <$r> // '';
    close $r;
    return ($wire, $out, $err);
}
{
    no warnings 'once';
    *OCP::Rex::SnapshotStream::open_channel_real = \&OCP::Rex::SnapshotStream::open_channel;
}

sub decode_wire {
    my ($wire) = @_;
    my @chunks;
    my $s = OCP::Rex::SnapshotStream->new(to => sub { push @chunks, $_[0] });
    $s->feed($wire);
    $s->finish;
    return ($s, @chunks);
}

subtest 'etcd_snapshot: save, fetch, delete, in that order, on the saved path' => sub {
    OCPTest::Rexfile->reset;
    # the recorder cuts at whatever size it is given
    my ($wire, $out, $err) = run_task_on_pipe(chunk_size => 10);
    is $err, '', 'the task works' or return;

    my ($save, $fetch, $delete) = map { step_index($_) } $SAVE, $FETCH, $DELETE;
    ok $save >= 0 && $fetch > $save && $delete > $fetch, 'save, then fetch, then delete';

    my $s = OCPTest::Rexfile->lib_opts($SAVE);
    is $s->{distribution}, 'rke2', 'the distribution reaches the save';
    is $s->{name}, $NAME, 'and the name';
    my $path = "/var/lib/rancher/rke2/server/db/snapshots/$NAME-police1-1765756800";
    is(OCPTest::Rexfile->lib_opts($FETCH)->{path}, $path, 'the fetch reads the file the save wrote');
    is(OCPTest::Rexfile->lib_opts($FETCH)->{chunk_size}, 10, 'with the chunk size asked for');
    is(OCPTest::Rexfile->lib_opts($DELETE)->{path}, $path, 'the delete removes that file');
    is(OCPTest::Rexfile->lib_opts($DELETE)->{distribution}, 'rke2', 'on that distribution');

    my ($st, @chunks) = decode_wire($wire);
    ok !$st->error, 'the wire is the framing' or diag $st->error;
    is join('', @chunks), $OCPTest::Rexfile::SNAPSHOT, 'the snapshot, whole';
    is_deeply [ map { length } @chunks ], [ map { length } $OCPTest::Rexfile::SNAPSHOT =~ /(.{1,10})/gs ],
        'chunk by chunk, as the library handed them over';
    ok $st->complete && $st->deleted, 'fetched and reported deleted';
    is $st->path, $path, 'the saved path is on the wire';
    is $st->sha256, sha256_hex($OCPTest::Rexfile::SNAPSHOT), 'with the sha256';

    unlike $out, qr/\QSecret in plaintext\E/, 'nothing of the snapshot on stdout';
    # OCP::Rex prints the child's stdout on --verbose, on a failure and live
    # under OCP_REX_DEBUG: nothing but the task's narrative goes there, not
    # even the snapshot in another encoding.
    is_deeply [ grep { !/^\[STEP\] etcd snapshot (?:saved|fetched) / } split /\n/, $out ], [],
        'stdout carries the [STEP] lines only';
    like $out, qr/^\[STEP\] etcd snapshot fetched \(\d+ bytes, sha256 [0-9a-f]{64}\) and deleted/m,
        'only what happened';
};

subtest 'etcd_snapshot: a failed fetch still deletes, and says so on one line' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_CODE{$FETCH} = sub {
        my (%o) = @_;
        $o{to}->('first piece');
        die "Short read of $o{path} at byte 11: got 3 bytes, expected 7. Discard what was "
          . "received: it is not the snapshot.\n";
    };
    my ($wire, undef, $err) = run_task_on_pipe();
    like $err, qr/\AThe etcd snapshot fetch failed: Short read .* the snapshot was deleted on the host\n\z/,
        'the fetch error, and that the file is gone';
    unlike $err, qr/\n./, 'one line';
    ok step_index($DELETE) > step_index($FETCH), 'the delete ran after the failed fetch';

    my ($st, @chunks) = decode_wire($wire);
    is join('', @chunks), 'first piece', 'what the fetch delivered went over the wire';
    ok !$st->complete, 'no end record';
    ok $st->deleted, 'the deletion is on the wire';
    ok $st->discard, 'so the reader says: discard';
};

subtest 'etcd_snapshot: fetch and delete failing are both said' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_DIE{$FETCH}  = "Could not read chunk 0 (exited 1)\n";
    local $OCPTest::Rexfile::LIB_DIE{$DELETE} = "The etcd snapshot X is still there after rke2 etcd-snapshot delete (exited 1):\n  boom\n";
    my ($wire, undef, $err) = run_task_on_pipe();
    like $err, qr/fetch failed: Could not read chunk 0.*deleting it on the host failed too: .*still there.* \/ boom/,
        'both reasons';
    unlike $err, qr/\n./, 'one line';
    my ($st) = decode_wire($wire);
    ok !$st->deleted, 'no deletion record';
    is $st->path, OCPTest::Rexfile->lib_opts($DELETE)->{path}, 'but the path the file has';
};

subtest 'etcd_snapshot: a fetch that worked and a delete that did not' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_DIE{$DELETE} = "The etcd snapshot X is still there\n";
    my ($wire, undef, $err) = run_task_on_pipe();
    like $err, qr/\AThe etcd snapshot arrived, but deleting it on the host failed: The etcd snapshot X is still there\n\z/,
        'the task fails';
    my ($st, @chunks) = decode_wire($wire);
    ok $st->complete, 'the snapshot itself is complete on the wire';
    ok !$st->deleted, 'and not reported deleted';
    ok !$st->discard, 'so it need not be discarded';
};

subtest 'etcd_snapshot: K3s on SQLite is refused with OCP\'s way out, before anything else' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_DIE{$SAVE} =
        "The k3s server on this host runs on SQLite (/var/lib/rancher/k3s/server/db/state.db), which "
      . "has no etcd to snapshot. Start the first server with cluster_init => 1 (install_server), which "
      . "converts it to embedded etcd, then save again. Nothing was changed.\n";
    my ($wire, undef, $err) = run_task_on_pipe(distribution => 'k3s');
    like $err, qr/\AThe k3s server on this host runs on SQLite, which has no etcd to snapshot: set kubernetes\.etcd: true in ocp\.yaml and run ocp update/,
        'names kubernetes.etcd and ocp update';
    unlike $err, qr/cluster_init|install_server/, 'not the library\'s function names';
    unlike $err, qr/\n./, 'one line';
    is scalar(OCPTest::Rexfile->calls($_)), 0, "no $_" for $FETCH, $DELETE;
    is $wire, $OCP::Rex::SnapshotStream::MAGIC, 'the wire carries the magic only';
};

subtest 'etcd_snapshot: a host without embedded etcd, and a failing save' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_DIE{$SAVE} =
        "No rke2 server on embedded etcd on this host (no /var/lib/rancher/rke2/server/db/etcd), so "
      . "there is no etcd to snapshot. Nothing was changed.\n";
    my (undef, undef, $err) = run_task_on_pipe();
    like $err, qr/\AThe etcd snapshot was not taken: No rke2 server on embedded etcd on this host/,
        'the library\'s reason';
    is scalar(OCPTest::Rexfile->calls($_)), 0, "no $_" for $FETCH, $DELETE;

    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_DIE{$SAVE} = "rke2 etcd-snapshot save exited 1, no snapshot taken:\n  line one\n  line two\n";
    (undef, undef, $err) = run_task_on_pipe();
    is $err, "The etcd snapshot was not taken: rke2 etcd-snapshot save exited 1, no snapshot taken: / line one / line two\n",
        'a multi-line reason, on one line';
};

subtest 'etcd_snapshot: fd 3 must be a pipe, or nothing is touched' => sub {
    for my $case (
        [ 'not open'     => sub { 900 }, qr/file descriptor 900, which is not open: run it through OCP::Rex/ ],
        [ 'not a pipe'   => sub { open my $null, '>', '/dev/null' or die $!; $_[0]{keep} = $null; fileno $null },
          qr/which is not a pipe: it never writes the snapshot to a file/ ],
    ) {
        my ($label, $fd, $want) = @$case;
        OCPTest::Rexfile->reset;
        my %keep;
        my $n = $fd->(\%keep);
        no warnings 'redefine';
        local *OCP::Rex::SnapshotStream::open_channel = sub {
            OCP::Rex::SnapshotStream::open_channel_real($_[0], fd => $n);
        };
        ok !eval { OCPTest::Rexfile->run_task('etcd_snapshot', { distribution => 'rke2', name => $NAME }); 1 },
            "$label: refused";
        like $@, $want, "$label: saying why";
        is scalar(OCPTest::Rexfile->calls($SAVE)), 0, "$label: before any save";
    }
};

subtest 'etcd_snapshot: Rex\'s debug log is off while the snapshot moves' => sub {
    OCPTest::Rexfile->reset;
    local $Rex::Logger::debug = 1;
    my %seen;
    for my $fq ($SAVE, $FETCH, $DELETE) {
        my $orig = $OCPTest::Rexfile::LIB_DEFAULT{$fq};
        $OCPTest::Rexfile::LIB_CODE{$fq} = sub { $seen{$fq} = $Rex::Logger::debug; $orig ? $orig->(@_) : 1 };
    }
    my (undef, undef, $err) = run_task_on_pipe();
    %OCPTest::Rexfile::LIB_CODE = ();
    is $err, '', 'the task works';
    is $seen{$_}, 0, "off in $_" for $SAVE, $FETCH, $DELETE;
    is $Rex::Logger::debug, 1, 'and back on after';
};

subtest 'etcd_snapshot: OCP::Rex gone mid-fetch still deletes' => sub {
    OCPTest::Rexfile->reset;
    pipe(my $r, my $w) or die "pipe: $!";
    local $OCPTest::Rexfile::LIB_CODE{$SAVE} = sub {
        close $r;   # the reading end goes away after the save
        return "/var/lib/rancher/rke2/server/db/snapshots/$NAME-police1-1765756800";
    };
    no warnings 'redefine';
    local *OCP::Rex::SnapshotStream::open_channel = sub {
        OCP::Rex::SnapshotStream::open_channel_real($_[0], fd => fileno $w);
    };
    ok !eval { OCPTest::Rexfile->run_task('etcd_snapshot', { distribution => 'rke2', name => $NAME }); 1 },
        'the task fails' or return;
    like $@, qr/fetch failed: Could not write the etcd snapshot stream: .*the snapshot was deleted on the host/,
        'on the write into the closed pipe, not killed by SIGPIPE';
    is scalar(OCPTest::Rexfile->calls($DELETE)), 1, 'and deleted the file';
    close $w;
};

# --- OCP::Rex->take_etcd_snapshot, end to end --------------------------------

# A tied handle standing in for the child's fd 3: what the task syswrites goes
# to OCP::Rex's '3>' sink, cut into pieces of 1 to 5000 bytes.
{
    package Fd3ToSink;
    sub TIEHANDLE { my ($c, $sink) = @_; bless { sink => $sink, n => 0 }, $c }
    sub WRITE {
        my ($self, $buf, $len, $off) = @_;
        my $data = substr $buf, $off // 0, $len;
        while (length $data) {
            my $cut = 1 + ($self->{n}++ * 7919) % 5000;
            $self->{sink}->(substr $data, 0, $cut, '');
        }
        return $len;
    }
    sub BINMODE { 1 }
    sub CLOSE   { 1 }
    sub FILENO  { 3 }
}

my @RUNS;
{
    no warnings 'redefine';
    *OCP::Rex::_ensure_host_key = sub { };
    *OCP::Rex::run = sub {
        my ($cmd, undef, @rest) = @_;
        my ($outref, $errref) = ref $rest[0] eq 'SCALAR' ? splice(@rest, 0, 2) : ();
        my %ops = @rest;
        push @RUNS, { cmd => [@$cmd], ops => [ sort keys %ops ] };
        my $task   = $cmd->[-1];
        my $params = decode_json($ENV{REX_TASK_PARAMS});
        my $sink   = $ops{'3>'} or die "no fd 3 for $task";
        local *FD3;
        tie *FD3, 'Fd3ToSink', $sink;
        local *OCP::Rex::SnapshotStream::open_channel = sub { \*FD3 };
        my $out = eval { OCPTest::Rexfile->run_task($task, $params) };
        my $err = $@;
        untie *FD3;
        $$outref = $out // '';
        $$errref = $err ? "[2026-12-15 13:04:05] ERROR - $err" : '';
        return $err ? 0 : 1;
    };
}

sub rex { OCP::Rex->new(host => '203.0.113.7', key_file => '/nonexistent/id', quiet => 1, @_) }

# take_etcd_snapshot with STDOUT and STDERR captured; returns the result or
# the error, and both channels.
sub take {
    my (%opts) = @_;
    my ($got, $err, $stdout, $stderr) = (undef, undef, '', '');
    {
        open my $o, '>', \$stdout or die $!;
        open my $e, '>', \$stderr or die $!;
        local *STDOUT = $o;
        local *STDERR = $e;
        my $cwd = getcwd;
        chdir "$CWD" or die $!;
        $got = eval { rex()->take_etcd_snapshot(distribution => 'rke2', name => $NAME, %opts) };
        $err = $@;
        chdir $cwd;
    }
    return ($got, $err, $stdout, $stderr);
}

subtest 'take_etcd_snapshot: the chunks reach the caller, and nothing touches disk' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::SNAPSHOT = $PAYLOAD;
    @RUNS = ();
    my ($received, $calls, @on_disk) = ('', 0);
    my ($got, $err, $stdout, $stderr) = take(
        chunk_size => 65536,
        to         => sub {
            my ($bytes) = @_;
            ok length $bytes, 'never an empty chunk' unless length $bytes;
            $received .= $bytes;
            $calls++;
            push @on_disk, files_with_marker();
        },
    );
    is $err, '', 'it works' or return;
    ok $received eq $PAYLOAD, 'the caller got the snapshot, byte for byte ('
        . length($PAYLOAD) . ' bytes)';
    ok $calls > 1, "in chunks ($calls), as they arrived";
    is_deeply $got, {
        name   => $NAME,
        path   => "/var/lib/rancher/rke2/server/db/snapshots/$NAME-police1-1765756800",
        size   => length $PAYLOAD,
        sha256 => sha256_hex($PAYLOAD),
    }, 'name, path, size and sha256 come back';

    is_deeply \@on_disk, [], 'no file in TMPDIR or the working directory held the snapshot while it streamed';
    is_deeply [ files_with_marker() ], [], 'nor after';
    for ([ STDOUT => $stdout ], [ STDERR => $stderr ]) {
        unlike $_->[1], qr/\Q$MARKER\E/, "nothing of it on $_->[0]";
        unlike $_->[1], qr/\Q${\ encode_base64($MARKER, '') }\E/, "not even as base64 on $_->[0]";
    }

    is scalar @RUNS, 1, 'one rex run';
    is $RUNS[0]{cmd}[-1], 'etcd_snapshot', 'of etcd_snapshot';
    is_deeply $RUNS[0]{ops}, ['3>'], 'with a sink on fd 3';
    is(OCPTest::Rexfile->lib_opts($FETCH)->{chunk_size}, 65536, 'the chunk size reaches the fetch');
    ok step_index($DELETE) > step_index($FETCH), 'and the file was deleted after the fetch';
};

subtest 'take_etcd_snapshot: an open filehandle as the sink' => sub {
    OCPTest::Rexfile->reset;
    my $buf = '';
    open my $fh, '>', \$buf or die $!;
    my ($got, $err) = take(to => $fh);
    is $err, '', 'it works';
    close $fh;
    is $buf, $OCPTest::Rexfile::SNAPSHOT, 'printed to it';
};

subtest 'take_etcd_snapshot: a failed fetch says discard, and the file is gone' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_CODE{$FETCH} = sub {
        my (%o) = @_;
        $o{to}->('half of it');
        die "The sha256 of what was received from $o{path} (aa) is not the host's (bb). Discard what was received: it is not the snapshot.\n";
    };
    my $received = '';
    my (undef, $err) = take(to => sub { $received .= $_[0] });
    isa_ok $err, 'OCP::Rex::SnapshotFailed';
    ok $err->discard, 'discard';
    is $err->received, length 'half of it', 'counting what was received';
    is $err->left_on_host, undef, 'nothing left on the host';
    like "$err", qr/\ARex task 'etcd_snapshot' failed: The etcd snapshot fetch failed: The sha256 .* the snapshot was deleted on the host\n/,
        'the task\'s reason';
    like "$err", qr/^Discard what was received \(10 bytes\): it is not the snapshot\.$/m, 'and what to do';
    unlike "$err", qr/still be on/, 'no remote copy to remove';
    is scalar(OCPTest::Rexfile->calls($DELETE)), 1, 'deleted';
};

subtest 'take_etcd_snapshot: a complete fetch whose delete failed' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_DIE{$DELETE} = "The etcd snapshot is still there after rke2 etcd-snapshot delete (exited 1):\n";
    my (undef, $err) = take(to => sub { });
    isa_ok $err, 'OCP::Rex::SnapshotFailed';
    ok !$err->discard, 'the bytes are the snapshot: no discard';
    my $path = "/var/lib/rancher/rke2/server/db/snapshots/$NAME-police1-1765756800";
    is $err->left_on_host, $path, 'the file left on the host';
    like "$err", qr/The snapshot arrived whole and verified/, 'said';
    like "$err", qr/\Q$path\E may still be on 203\.0\.113\.7, with every Secret of the cluster in plaintext/,
        'the danger, named';
    like "$err", qr/^  rke2 etcd-snapshot delete --etcd-s3=false \Q$NAME\E-police1-1765756800$/m,
        'and the command that removes it';
};

subtest 'take_etcd_snapshot: a sink that dies stops getting bytes, and the file is still deleted' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::SNAPSHOT = $PAYLOAD;
    my $calls = 0;
    my (undef, $err) = take(chunk_size => 4096, to => sub { $calls++; die "age: disk full\n" if $calls == 2 });
    isa_ok $err, 'OCP::Rex::SnapshotFailed';
    is $calls, 2, 'not called again after it died';
    ok $err->discard, 'discard';
    like "$err", qr/^Writing the snapshot failed: age: disk full$/m, 'the sink\'s error';
    is $err->left_on_host, undef, 'the task ran on to the delete';
    is scalar(OCPTest::Rexfile->calls($DELETE)), 1, 'deleted';
};

subtest 'take_etcd_snapshot: the refusals reach the caller' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_DIE{$SAVE} =
        "The k3s server on this host runs on SQLite (/var/lib/rancher/k3s/server/db/state.db), which has no etcd to snapshot. Nothing was changed.\n";
    my $calls = 0;
    my (undef, $err) = take(distribution => 'k3s', to => sub { $calls++ });
    isa_ok $err, 'OCP::Rex::SnapshotFailed';
    like "$err", qr/\ARex task 'etcd_snapshot' failed: The k3s server on this host runs on SQLite, which has no etcd to snapshot: set kubernetes\.etcd: true in ocp\.yaml and run ocp update/,
        'K3s on SQLite: the reason, with kubernetes.etcd';
    is $calls, 0, 'nothing received';
    is $err->left_on_host, undef, 'nothing on the host';
    is scalar(OCPTest::Rexfile->calls($_)), 0, "no $_" for $FETCH, $DELETE;

    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::LIB_DIE{$SAVE} = "No rke2 server on embedded etcd on this host (no /var/lib/rancher/rke2/server/db/etcd), so there is no etcd to snapshot. Nothing was changed.\n";
    (undef, $err) = take(to => sub { });
    like "$err", qr/\ARex task 'etcd_snapshot' failed: The etcd snapshot was not taken: No rke2 server on embedded etcd/,
        'no etcd: the library\'s reason';
};

subtest 'take_etcd_snapshot: refuses before any task runs' => sub {
    @RUNS = ();
    for my $case (
        [ 'no distribution' => { distribution => undef, to => sub { } }, qr/needs distribution/ ],
        [ 'no name'         => { name => undef, to => sub { } },         qr/needs name/ ],
        [ 'no sink'         => {},                                       qr/needs to: a code ref or an open filehandle/ ],
        [ 'a closed handle' => { to => do { open my $fh, '<', '/dev/null' or die; close $fh; $fh } },
          qr/needs to: a code ref or an open filehandle/ ],
        [ 'a string'        => { to => 'snapshots/x.age' },              qr/needs to: a code ref or an open filehandle/ ],
    ) {
        my ($label, $opts, $want) = @$case;
        my (undef, $err) = take(%$opts);
        like "$err", $want, $label;
    }
    is scalar @RUNS, 0, 'no rex run';
};

subtest 'take_etcd_snapshot: a stream that is not the framing is not the snapshot' => sub {
    my $path = '/var/lib/rancher/rke2/server/db/snapshots/x-police1-1';
    my $data = 'some bytes';
    my $good = $OCP::Rex::SnapshotStream::MAGIC . "S $path\n" . 'D 0 ' . length($data) . "\n$data"
             . 'E ' . length($data) . ' ' . sha256_hex($data) . "\nX\n";
    for my $case (
        # label, wire, discard, left on the host
        [ 'stdout noise on fd 3' => "Running task\n$good", 1, 0 ],
        [ 'no deleted record'    => substr($good, 0, -2), 0, 1 ],
        [ 'cut inside a chunk'   => substr($good, 0, index($good, $data) + 3), 1, 1 ],
        [ 'nothing at all'       => '', 1, 0 ],
    ) {
        my ($label, $wire, $discard, $left) = @$case;
        no warnings 'redefine';
        local *OCP::Rex::run = sub {
            my %ops = @_[4 .. $#_];
            $ops{'3>'}->($_) for $wire =~ /(.{1,3})/gs;
            ${ $_[2] } = ${ $_[3] } = '';
            return 1;
        };
        my $got = '';
        my (undef, $err) = take(to => sub { $got .= $_[0] });
        isa_ok $err, 'OCP::Rex::SnapshotFailed', $label;
        is $err->discard, $discard, "$label: discard $discard";
        is $err->left_on_host, ($left ? $path : undef), "$label: " . ($left ? 'the file may be left' : 'no file named');
    }
};

# --- the framing, on its own --------------------------------------------------

sub frames {
    my ($data, $path) = @_;
    $path //= '/var/lib/rancher/k3s/server/db/snapshots/a-b-1';
    my @c = $data =~ /(.{1,5})/gs;
    my $seq = 0;
    return $OCP::Rex::SnapshotStream::MAGIC . "S $path\n"
         . join('', map { 'D ' . $seq++ . ' ' . length($_) . "\n$_" } @c)
         . 'E ' . length($data) . ' ' . sha256_hex($data) . "\nX\n";
}

subtest 'the reader: any cut, same result' => sub {
    my $data = join '', map { chr } 0 .. 255;
    my $wire = frames($data);
    for my $step (1, 2, 3, 7, 64, length $wire) {
        my $got = '';
        my $s = OCP::Rex::SnapshotStream->new(to => sub { $got .= $_[0] });
        $s->feed($_) for $wire =~ /(.{1,$step})/gs;
        $s->finish;
        ok !$s->error && $got eq $data && $s->complete && $s->deleted && !$s->discard,
            "fed $step byte(s) at a time" or diag $s->error;
    }
};

subtest 'the reader: what breaks the stream' => sub {
    my $data = 'abcdefghijklmnop';
    my $wire = frames($data);
    my $bad_sha = $wire =~ s/E (\d+) [0-9a-f]{64}/'E ' . $1 . ' ' . ('0' x 64)/er;
    my %case = (
        'another magic'          => [ $wire =~ s/STREAM 1/STREAM 2/r,         qr/magic/ ],
        'a chunk out of order'   => [ $wire =~ s/D 1 5\n/D 2 5\n/r,             qr/chunk 2 where chunk 1 was due/ ],
        'an empty chunk'         => [ $wire =~ s/D 0 5\nabcde/D 0 0\n/r,     qr/chunk 0 has a length of 0/ ],
        'a size that is not it'  => [ $wire =~ s/E 16 /E 17 /r,               qr/fetched 17 bytes, 16 arrived/ ],
        'a sha256 that is not it'=> [ $bad_sha,                                qr/sha256 of what arrived/ ],
        'a line between records' => [ $wire =~ s/E 16 /hello\nE 16 /r,         qr/'hello' where the stream expected a chunk/ ],
        'anything after X'       => [ "${wire}X\n",                           qr/expected nothing more/ ],
        'a header without end'   => [ $OCP::Rex::SnapshotStream::MAGIC . ('x' x 5000), qr/header without its end/ ],
        'a stream cut short'     => [ substr($wire, 0, -1),                   qr/ends inside a record/ ],
        'nothing'                => [ '',                                     qr/empty/ ],
    );
    for my $label (sort keys %case) {
        my ($w, $want) = @{ $case{$label} };
        my $s = OCP::Rex::SnapshotStream->new(to => sub { });
        $s->feed($w);
        $s->finish;
        like $s->error // '', $want, $label;
        ok $s->discard, "$label: discard";
    }
};

subtest 'the writer: records as the reader takes them' => sub {
    pipe(my $r, my $w) or die $!;
    my $fh = OCP::Rex::SnapshotStream->open_channel(fd => fileno $w);
    my $S = 'OCP::Rex::SnapshotStream';
    $S->write_magic($fh);
    $S->write_saved($fh, '/x/y-z-1');
    $S->write_data($fh, 0, "\0\n\0");
    $S->write_end($fh, 3, sha256_hex("\0\n\0"));
    $S->write_deleted($fh);
    ok !eval { $S->write_data($fh, 1, ''); 1 }, 'an empty chunk is never written';
    ok !eval { $S->write_saved($fh, 'two words'); 1 }, 'a header field is one word';
    close $fh;
    close $w;
    local $/;
    my $wire = <$r>;
    my ($st, @chunks) = decode_wire($wire);
    ok $st->complete && $st->deleted && !$st->error, 'read back whole';
    is_deeply \@chunks, ["\0\n\0"], 'the bytes';
};

# --- the name -----------------------------------------------------------------

subtest 'etcd_snapshot_name: cluster, release, time, in what the library takes' => sub {
    my $t = 1765803845;   # 2025-12-15 13:04:05 UTC
    is(OCP::Rex->etcd_snapshot_name(cluster => 'prod', release => '0.200', time => $t),
        'ocp-prod-0.200-20251215T130405Z', 'the parts');
    is(OCP::Rex->etcd_snapshot_name(cluster => 'my cluster/ä', release => 'v1.2+x', time => $t),
        'ocp-my-cluster-v1.2-x-20251215T130405Z', 'other characters become -');
    my $long = OCP::Rex->etcd_snapshot_name(cluster => 'c' x 300, release => '0.200', time => $t);
    is length $long, 100, 'at most 100 characters';
    like $long, qr/-0\.200-20251215T130405Z\z/, 'release and time stay whole';
    for my $n ('ocp-prod-0.200-20251215T130405Z', $long) {
        like $n, qr/\A[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z/, "$n: Rex::Rancher::Etcd's SNAPSHOT_NAME";
    }
    like(OCP::Rex->etcd_snapshot_name(cluster => 'x', release => '1'), qr/\Aocp-x-1-\d{8}T\d{6}Z\z/, 'now by default');
    ok !eval { OCP::Rex->etcd_snapshot_name(release => '1'); 1 }, 'no cluster: dies';
    ok !eval { OCP::Rex->etcd_snapshot_name(cluster => 'x'); 1 }, 'no release: dies';
};

# --- run_task is unchanged without a stream ------------------------------------

subtest 'run_task asks no fd 3 of an ordinary task' => sub {
    @RUNS = ();
    no warnings 'redefine';
    local *OCP::Rex::run = sub { push @RUNS, [ @_[1 .. $#_] ]; ${ $_[2] } = "OCP-DATASTORE etcd\n"; ${ $_[3] } = ''; 1 };
    is(rex()->server_datastore(distribution => 'rke2'), 'etcd', 'detect_server_datastore works');
    is scalar @{ $RUNS[0] }, 3, 'stdin, stdout, stderr and nothing more';
};

done_testing;
