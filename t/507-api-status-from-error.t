#!/usr/bin/env perl
# karr k507 -- an API status is read off the error, never off a Perl source
# location in its text.
#
# k422 found OCP::Node reading /\b409\b/ off an error's text: a die at
# "lib/OCP/Node.pm line 409." read as the lease's 409, and node add waited
# 900 s on a lease it could never take. Every module that told a 404
# (absent) or a 409 (conflict) from an error matched it that way. k507 moves
# them all to OCP::ErrorLine::api_status_is. The claims:
#
#   1. api_status_is: an error object with a numeric code is read by its code
#      alone (a 500 quoting "404" is no 404); a plain text is read without
#      any source location -- " at FILE line N.", a wrapping die's second
#      one, a string eval's "(eval N)", ", <STDIN> line N." -- so a die on
#      source line 404/409 is not that status; a status in the message still
#      is; OCP::Node's _api_status_is answers the same.
#   2. every call site: a die on "line 404"/"line 409" takes the path of a
#      failure, a real Kubernetes::REST::APIError of that code the path of
#      the status (absent / conflict). One pair per call site.
#   3. no code under lib/ or bin/ matches a 4xx/5xx status in a regex any
#      more: the decision is api_status_is's (or ->code) alone.
#
# Network-free and cluster-free: one fake API that dies with what it is told.

use strict;
use warnings;

BEGIN { *CORE::GLOBAL::sleep = sub { 0 } }

use Test::More;
use Kubernetes::REST::APIError;
use Path::Tiny qw(path);
use YAML::XS ();

use lib 'lib';

use OCP;
use OCP::ErrorLine;
use OCP::Config;
use OCP::Node;
use OCP::Drift;
use OCP::ReadonlyKubeconfig;
use OCP::Cmd::Apply::K8s;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Destroy;
use OCP::Cmd::Node::Rm;
use OCP::Cmd::Robocop::Bundle;
use OCP::Cmd::SSH;
use OCP::Cmd::Status;
use OCP::Robocop::Controller;

OCP::ErrorLine::set_cluster_endpoint(undef);

sub api_error {
    my ($code, $reason) = @_;
    return Kubernetes::REST::APIError->new(code => $code, context => 'get',
        body => '{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"'
              .$reason.'","code":'.$code.'}');
}

# A die on source line 404 / 409 -- what a fake without the method, a typo,
# a bug in OCP raises -- and the API's own answers.
my $LINE404 = "Can't call method \"x\" on an undefined value at lib/OCP/Fake.pm line 404.\n";
my $LINE409 = "Can't call method \"x\" on an undefined value at lib/OCP/Fake.pm line 409.\n";
my $API404  = api_error(404, 'NotFound');
my $API409  = api_error(409, 'Conflict');

{
    package FakeList;
    sub new   { my ($c, @items) = @_; bless { items => [ @items ] }, $c }
    sub items { $_[0]{items} }

    # Every call is recorded; a method in {die} dies with that error, one in
    # {ret} answers what its sub returns.
    package FakeAPI;
    sub new              { my ($c, %o) = @_; bless { die => {}, ret => {}, calls => [], %o }, $c }
    sub k8s              { $_[0] }
    sub object_to_struct { $_[1] }
    sub expand_class     { 'FakeClass' }
    sub struct_to_object { $_[2] }
    for my $m (qw( get list delete patch create update )) {
        no strict 'refs';
        *{$m} = sub {
            my ($s, @a) = @_;
            push @{ $s->{calls} }, $m;
            die $s->{die}{$m} if defined $s->{die}{$m};
            return $s->{ret}{$m} ? $s->{ret}{$m}->(@a)
                 : $m eq 'list'  ? FakeList->new
                 :                 1;
        };
    }

    package FakeSelf;
    sub new          { bless {}, shift }
    sub wait_seconds { 1 }

    package TestDestroy;
    our @ISA = ('OCP::Cmd::Destroy');
    sub _api_down { 0 }

    package TestController;
    our @ISA = ('OCP::Robocop::Controller');
    sub kube      { $_[0]{kube} }
    sub namespace { 'ocp-system' }
    sub log       { push @{ $_[0]{log} }, $_[1] }
    sub log_error { push @{ $_[0]{error} }, $_[1] }
}

sub calls { scalar grep { $_ eq $_[1] } @{ $_[0]{calls} } }

sub capture (&) {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die;
    open my $efh, '>', \$err or die;
    my ($rv, $died);
    {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        local $SIG{__WARN__} = sub { $err .= $_[0] };
        $rv = eval { $code->() };
        $died = $@;
    }
    return { rv => $rv, out => $out, err => $err, died => $died };
}

#### 1. the helper ------------------------------------------------------------

subtest 'api_status_is: the code of an error object, the status of a text without its location' => sub {
    my $is = \&OCP::ErrorLine::api_status_is;
    ok $is->($API404, 404),  'an APIError 404 is a 404';
    ok !$is->($API404, 409), '... and no 409';
    ok $is->($API409, 409),  'an APIError 409 is a 409';
    ok !$is->(Kubernetes::REST::APIError->new(code => 500, context => 'get',
        body => '{"kind":"Status","message":"lookup of 404 failed","code":500}'), 404),
        'a 500 whose message quotes 404 is no 404: the object is read by its code';

    ok !$is->($LINE404, 404), 'a die at line 404 is no 404';
    ok !$is->($LINE409, 409), 'a die at line 409 is no 409';
    ok !$is->("wrapped: inner at lib/A.pm line 404.\n at lib/B.pm line 409.\n", 404),
        'a wrapping die, two locations: neither counts (404)';
    ok !$is->("wrapped: inner at lib/A.pm line 404.\n at lib/B.pm line 409.\n", 409),
        'a wrapping die, two locations: neither counts (409)';
    ok !$is->("boom at (eval 12) line 409.\n", 409), 'a string eval\'s location';
    ok !$is->("boom at lib/A.pm line 404, <STDIN> line 409.\n", 409),
        'a location after a read from STDIN';
    ok !$is->("boom at lib/A.pm line 404, <STDIN> line 409.\n", 404),
        '... its file line as well';

    ok $is->("Kubernetes API error (get): 404 Not Found\n", 404), 'a 404 in a plain message';
    ok $is->("409 Conflict at t/x.t line 3.\n", 409), 'and with a location after it';
    ok !$is->(undef, 404), 'undef is no status';

    {
        package NamedCode;
        sub new  { bless { c => $_[1] }, $_[0] }
        sub code { $_[0]{c} }
        use overload '""' => sub { 'not found: 404 at lib/X.pm line 7.' }, fallback => 1;
    }
    ok $is->(NamedCode->new('not_found'), 404),
        'an object whose code is no number is read as its text';
    ok !$is->(NamedCode->new(500), 404), 'an object with a numeric code: that code alone';

    my $node = OCP::Node->new(cr => { metadata => { name => 'w1' } }, k8s => FakeAPI->new);
    ok !$node->_api_status_is($LINE409, 409), 'OCP::Node::_api_status_is: line 409 is no 409';
    ok $node->_api_status_is($API409, 409),   'OCP::Node::_api_status_is: an APIError 409 is';
};

#### 2. every call site -------------------------------------------------------

sub node_with {
    my ($api, %cr) = @_;
    return OCP::Node->new(k8s => $api, cr => {
        apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
        metadata   => { name => 'w1', namespace => 'ocp-system', resourceVersion => 1,
                        finalizers => [ OCP::Node::TEARDOWN_FINALIZER() ] },
        spec       => { role => 'worker', %cr },
    });
}

subtest 'OCP::Node::_lease_holder_gone: only a Pod 404 is a robocop gone' => sub {
    my $lease = 'robocop@robocop-abc@2026-12-10T12:00:00Z@300';
    is node_with(FakeAPI->new(die => { get => $LINE404 }))->_lease_holder_gone($lease), 0,
        'line 404: not known gone';
    is node_with(FakeAPI->new(die => { get => $API404 }))->_lease_holder_gone($lease), 1,
        'APIError 404: gone';
};

subtest 'OCP::Node::_delete_object: only a 404 is already deleted' => sub {
    my $r = capture { node_with(FakeAPI->new(die => { delete => $LINE404 }))->_delete_object('Node', 'w1') };
    is $r->{rv}, 0, 'line 404: a failed delete';
    like $r->{err}, qr/delete of Node\/w1 failed/, '... warned';
    $r = capture { node_with(FakeAPI->new(die => { delete => $API404 }))->_delete_object('Node', 'w1') };
    is $r->{rv}, 1, 'APIError 404: gone already';
    is $r->{err}, '', '... silently';
};

subtest 'OCP::Node::_release_finalizer: only a 404 on the write is an OCPNode gone' => sub {
    my $cr = sub { { metadata => { name => 'w1', namespace => 'ocp-system', finalizers => [] } } };
    my $r = capture { node_with(FakeAPI->new(ret => { get => $cr }, die => { update => $LINE404 }))->_release_finalizer };
    is $r->{rv}, 0, 'line 404: not released';
    like $r->{err}, qr/could not remove the teardown finalizer/, '... warned';
    $r = capture { node_with(FakeAPI->new(ret => { get => $cr }, die => { update => $API404 }))->_release_finalizer };
    is $r->{rv}, 1, 'APIError 404: nothing left to release';
    is $r->{err}, '', '... silently';
};

subtest 'OCP::Node::_cordon: only a 404 is no Node to cordon' => sub {
    my $r = capture { node_with(FakeAPI->new(die => { patch => $LINE404 }))->_cordon('w1') };
    like $r->{died}, qr/\Acordon of Node\/w1 failed/, 'line 404: the teardown stops';
    $r = capture { node_with(FakeAPI->new(die => { patch => $API404 }))->_cordon('w1') };
    is $r->{died}, '', 'APIError 404: no death';
    is $r->{rv}, 0, '... no Node, nothing to cordon';
};

subtest 'OCP::Node::_converge_node_meta: only a 409 reads the Node again' => sub {
    my $node_hash = { metadata => { name => 'w1', resourceVersion => 1, labels => {} } };
    my $api = FakeAPI->new(die => { patch => $LINE409 }, ret => { get => sub { $node_hash } });
    my $r = capture { node_with($api, labels => { tier => 'gpu' })->_converge_node_meta($node_hash) };
    is $r->{rv}, 0, 'line 409: not applied';
    is calls($api, 'patch'), 1, '... patched once';
    is calls($api, 'get'), 0, '... no re-read';
    $api = FakeAPI->new(die => { patch => $API409 }, ret => { get => sub { $node_hash } });
    $r = capture { node_with($api, labels => { tier => 'gpu' })->_converge_node_meta($node_hash) };
    is calls($api, 'patch'), 3, 'APIError 409: retried, three patches';
    is calls($api, 'get'), 2, '... the Node read again between them';
};

subtest 'OCP::Cmd::Apply::K8s: poll_deployment_ready, resource_exists, read_or_why, read_or_absent' => sub {
    my $r = capture { OCP::Cmd::Apply::K8s::poll_deployment_ready(FakeSelf->new,
        FakeAPI->new(die => { get => $LINE404 }), 'robocop', 'ocp-system', 5) };
    like $r->{died}, qr/not ready within 5s; the last read failed/, 'poll, line 404: the failed read';
    $r = capture { OCP::Cmd::Apply::K8s::poll_deployment_ready(FakeSelf->new,
        FakeAPI->new(die => { get => $API404 }), 'robocop', 'ocp-system', 5) };
    is $r->{died}, '', 'poll, APIError 404: no death';
    is $r->{rv}, 0, '... not ready';

    $r = capture { OCP::Cmd::Apply::K8s->resource_exists(FakeAPI->new(die => { get => $LINE404 }), 'Deployment', 'x') };
    isnt $r->{died}, '', 'resource_exists, line 404: dies with the cause';
    $r = capture { OCP::Cmd::Apply::K8s->resource_exists(FakeAPI->new(die => { get => $API404 }), 'Deployment', 'x') };
    is $r->{died}, '', 'resource_exists, APIError 404: no death';
    is $r->{rv}, 0, '... absent';

    my (undef, $why) = OCP::Cmd::Apply::K8s::read_or_why('X', sub { die $LINE404 });
    like $why, qr/\Acould not read X: /, 'read_or_why, line 404: a failed read';
    (undef, $why) = OCP::Cmd::Apply::K8s::read_or_why('X', sub { die $API404 });
    is $why, 'X not found', 'read_or_why, APIError 404: not found';

    $r = capture { OCP::Cmd::Apply::K8s::read_or_absent('X', sub { die $LINE404 }) };
    like $r->{died}, qr/\Acould not read X: /, 'read_or_absent, line 404: dies';
    $r = capture { OCP::Cmd::Apply::K8s::read_or_absent('X', sub { die $API404 }) };
    is $r->{died}, '', 'read_or_absent, APIError 404: no death';
    is $r->{rv}, undef, '... absent';
};

subtest 'OCP::Drift: cluster_crd, nvidia_gpu_nodes, _unknown_drift' => sub {
    my $r = capture { OCP::Drift->cluster_crd(FakeAPI->new(die => { get => $LINE404 }), 'x') };
    isnt $r->{died}, '', 'cluster_crd, line 404: dies';
    $r = capture { OCP::Drift->cluster_crd(FakeAPI->new(die => { get => $API404 }), 'x') };
    is $r->{died}, '', 'cluster_crd, APIError 404: no death';
    is $r->{rv}, undef, '... no CRD';

    $r = capture { [ OCP::Drift->nvidia_gpu_nodes(FakeAPI->new(die => { list => $LINE404 })) ] };
    like $r->{died}, qr/\Acould not read Nodes labelled/, 'nvidia_gpu_nodes, line 404: dies';
    $r = capture { [ OCP::Drift->nvidia_gpu_nodes(FakeAPI->new(die => { list => $API404 })) ] };
    is $r->{died}, '', 'nvidia_gpu_nodes, APIError 404: no death';
    is_deeply $r->{rv}, [], '... no nodes';

    my %e = (in => 'probe', op => 'get', object => 'Deployment ns/x',
             component => 'c', label => 'l', expected => '1');
    $r = capture { [ OCP::Drift->_unknown_drift($LINE404, %e) ] };
    ok scalar @{ $r->{rv} }, '_unknown_drift, line 404: an unknown-drift entry';
    $r = capture { [ OCP::Drift->_unknown_drift($API404, %e) ] };
    is_deeply $r->{rv}, [], '_unknown_drift, APIError 404: none';
};

subtest 'OCP::Cmd::Status: _amd_gpu_slices, _amd_gpu_daemonset_status' => sub {
    my $status = bless {}, 'OCP::Cmd::Status';
    my $ds = { name => 'x', namespace => 'kube-system' };
    my $r = capture { $status->_amd_gpu_slices(FakeAPI->new(die => { list => $LINE404 })) };
    is $r->{rv}{state}, 'unknown', 'slices, line 404: unknown';
    $r = capture { $status->_amd_gpu_slices(FakeAPI->new(die => { list => $API404 })) };
    is $r->{rv}{state}, 'not-served', 'slices, APIError 404: not served';
    $r = capture { $status->_amd_gpu_daemonset_status(FakeAPI->new(die => { get => $LINE404 }), $ds) };
    is $r->{rv}{state}, 'unknown', 'DaemonSet, line 404: unknown';
    $r = capture { $status->_amd_gpu_daemonset_status(FakeAPI->new(die => { get => $API404 }), $ds) };
    is $r->{rv}{state}, 'not-deployed', 'DaemonSet, APIError 404: not deployed';
};

subtest 'OCP::Cmd::SSH::_get_or_undef' => sub {
    my $r = capture { OCP::Cmd::SSH->_get_or_undef(FakeAPI->new(die => { get => $LINE404 }), 'Node', name => 'x') };
    isnt $r->{died}, '', 'line 404: dies';
    $r = capture { OCP::Cmd::SSH->_get_or_undef(FakeAPI->new(die => { get => $API404 }), 'Node', name => 'x') };
    is $r->{died}, '', 'APIError 404: no death';
    is $r->{rv}, undef, '... undef';
};

subtest 'OCP::Cmd::Destroy::_stop_robocop' => sub {
    my $r = capture { TestDestroy->_stop_robocop(FakeAPI->new(die => { patch => $LINE404 })) };
    like $r->{err}, qr/could not stop robocop/, 'line 404: warned';
    $r = capture { TestDestroy->_stop_robocop(FakeAPI->new(die => { patch => $API404 })) };
    is $r->{err}, '', 'APIError 404: no robocop, silent';
};

my @KEEP;
sub pool_config {
    my $dir = Path::Tiny->tempdir;
    push @KEEP, $dir;
    $dir->child('ocp.yaml')->spew_utf8(YAML::XS::Dump({
        name           => 'k507',
        control_planes => { provider => 'ssh', host => 'police1.k507.test' },
        workers        => [ { name => 'lab', provider => 'ssh', host => 'w1.k507.test',
                              labels => { tier => 'gpu' } } ],
    }));
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

subtest 'OCP::Cmd::Apply::CR: sync_worker_meta (409), remove_robocop (404)' => sub {
    my $w1 = sub { {
        apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
        metadata   => { name => 'w1', namespace => 'ocp-system', resourceVersion => 1 },
        spec       => { role => 'worker', providerRef => 'ssh-default', host => 'w1.k507.test' },
        status     => { phase => 'Pending' },
    } };
    my $api = FakeAPI->new(die => { patch => $LINE409 },
        ret => { list => sub { FakeList->new($w1->()) }, get => $w1 });
    my $r = capture { OCP::Cmd::Apply::CR::sync_worker_meta(undef, $api, pool_config()) };
    is calls($api, 'patch'), 1, 'sync, line 409: patched once';
    is calls($api, 'get'), 0, '... no re-read';
    is scalar @{ $r->{rv}{failed} }, 1, '... a failure';
    $api = FakeAPI->new(die => { patch => $API409 },
        ret => { list => sub { FakeList->new($w1->()) }, get => $w1 });
    $r = capture { OCP::Cmd::Apply::CR::sync_worker_meta(undef, $api, pool_config()) };
    is calls($api, 'patch'), 3, 'sync, APIError 409: retried, three patches';
    is calls($api, 'get'), 2, '... read again between them';

    my $self = {};
    $r = capture { OCP::Cmd::Apply::CR::remove_robocop($self, FakeAPI->new(die => { delete => $LINE404 }), undef) };
    like $r->{err}, qr/\[!!\] Could not remove/, 'remove_robocop, line 404: a failed removal';
    ok scalar @{ $self->{_failed_components} // [] }, '... counted';
    $self = {};
    $r = capture { OCP::Cmd::Apply::CR::remove_robocop($self, FakeAPI->new(die => { delete => $API404 }), undef) };
    is $r->{err}, '', 'remove_robocop, APIError 404: nothing to say';
    ok !$self->{_failed_components}, '... nothing failed';
};

subtest 'OCP::Cmd::Node::Rm: only a 404 is an unknown node' => sub {
    my $rm = sub {
        my ($e) = @_;
        my $api = FakeAPI->new(die => { get => $e },
            ret => { list => sub { FakeList->new({ metadata => { name => 'worker-1' } }) } });
        capture { OCP::Cmd::Node::Rm->new(k8s => $api, name => 'crag')->execute([], []) };
    };
    like $rm->($LINE404)->{died}, qr/\ACould not read OCPNode 'crag'/, 'line 404: a failed read';
    like $rm->($API404)->{died}, qr/\AUnknown node 'crag'/, 'APIError 404: unknown node';
};

subtest 'OCP::Cmd::Robocop::Bundle::_ensure_liveness_lease: only a 409 is created in between' => sub {
    my $r = capture { OCP::Cmd::Robocop::Bundle->_ensure_liveness_lease(
        FakeAPI->new(die => { get => $API404, create => $LINE409 })) };
    like $r->{died}, qr/\Acould not create Lease\//, 'line 409: the create failed';
    $r = capture { OCP::Cmd::Robocop::Bundle->_ensure_liveness_lease(
        FakeAPI->new(die => { get => $API404, create => $API409 })) };
    is $r->{died}, '', 'APIError 409: there now, no death';
};

subtest 'OCP::Robocop::Controller::_reconcile_child: only a 404 is a CR gone' => sub {
    my $cr = { metadata => { name => 'w1', namespace => 'ocp-system' } };
    my $ctl = bless { kube => FakeAPI->new(die => { get => $LINE404 }) }, 'TestController';
    $ctl->_reconcile_child($cr);
    like join('', @{ $ctl->{error} // [] }), qr/ERROR re-reading w1/, 'line 404: a failed read, logged as an error';
    $ctl = bless { kube => FakeAPI->new(die => { get => $API404 }) }, 'TestController';
    $ctl->_reconcile_child($cr);
    like join('', @{ $ctl->{log} // [] }), qr/w1: gone/, 'APIError 404: gone';
    ok !$ctl->{error}, '... no error';
};

subtest 'OCP::ReadonlyKubeconfig->revoke: only a 404 is gone already' => sub {
    my $r = capture { [ OCP::ReadonlyKubeconfig->revoke(FakeAPI->new(die => { delete => $LINE404 }), 'leitstand') ] };
    like $r->{died}, qr/\ACannot delete /, 'line 404: dies';
    $r = capture { [ OCP::ReadonlyKubeconfig->revoke(FakeAPI->new(die => { delete => $API404 }), 'leitstand') ] };
    is $r->{died}, '', 'APIError 404: no death';
    is_deeply $r->{rv}, [], '... nothing deleted';
};

#### 3. the source pin --------------------------------------------------------

# A regex holding an HTTP status (4xx, 5xx) is how an error's status was read
# off its text. Allowed only with a reason here; api_status_is (or the error
# object's ->code) decides.
my %ALLOWED = (
    # 'lib/OCP/Foo.pm:12' => 'why',
);

subtest 'no lib/ or bin/ code matches an HTTP status in a regex' => sub {
    my @files = grep { -f } glob 'bin/*';
    my $iter = path('lib')->iterator({ recurse => 1 });
    while (my $p = $iter->()) { push @files, "$p" if $p =~ /\.pm\z/ }
    my @hits;
    for my $file (sort @files) {
        my ($pod, $n) = (0, 0);
        for my $line (path($file)->lines_utf8) {
            $n++;
            if ($line =~ /^=(\w+)/) { $pod = $1 ne 'cut'; next }
            next if $pod;
            last if $line =~ /^__END__/;
            next if $line =~ /^\s*#/;
            next unless $line =~ /(?:=~|!~|\bqr\s*\S|\bm\s*[\/{(!])(.*)/;
            next unless $1 =~ /(?<!\d)[45]\d\d(?!\d)/;
            push @hits, "$file:$n: $line" unless $ALLOWED{"$file:$n"};
        }
    }
    is_deeply \@hits, [], 'none' or diag join '', @hits;
};

done_testing;
