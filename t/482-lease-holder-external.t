#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use JSON::MaybeXS ();
use Time::Piece ();

use lib 'lib';
use OCP::Node;

#
# k482 (wave B, state): an external robocop (robocop.run: external) runs
# outside the cluster and leases an OCPNode as robocop-external@<host>. Before
# this card OCP::Node::_lease_holder_gone read every robocop@X holder as a
# pod; robocop-external@X has none, and a Pod lookup's 404 would have let the
# CLI or another robocop steal the lease of a live install.
#
# The claims here:
#   1. robocop-external@<host> is gone ONLY when its liveness Lease
#      ocp-system/robocop-external is absent (the API's 404) or stale
#      (renewTime + leaseDurationSeconds in the past); a fresh one keeps it.
#   2. a failed read of the liveness Lease (403, 500, a 500 that quotes
#      "404") is NOT gone -- fail safe, the TTL stays the only way out; so is
#      a Lease whose times cannot be read.
#   3. robocop-external@ is never judged by a Pod lookup, not even when a pod
#      of that name answers 404.
#   4. robocop@<pod> keeps the Pod lookup (k232) and never reads the liveness
#      Lease; 'cli' and 'robocop' still look nothing up.
#   5. the decision reaches _acquire_lease: a stale holder's live lease is
#      taken over under the taker's own id, a fresh holder's is refused as
#      "lease held by another reconciler".
#   6. the Lease name, namespace and holder prefix are the shared constants.
#
# Real Kubernetes::REST, only the HTTP call faked (the reason is at the top of
# t/16-node.t): the Lease and Pod reads are addressed by the shipped client.
#

package MockResponse {
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub status  { $_[0]{status} }
    sub content { $_[0]{content} }
    sub headers { {} }
}

package MockTransport {
    my $JSON = JSON::MaybeXS->new(utf8 => 1, canonical => 1, convert_blessed => 1);

    sub new { my ($c, %a) = @_; bless {%a}, $c }

    sub call {
        my ($self, $req) = @_;
        my $api  = $self->{api};
        my $path = $req->url;
        $path =~ s{^https?://[^/]+}{};
        push @{ $api->requests }, { method => $req->method, path => $path, body => $req->content };
        my ($status, $struct) = $self->_respond($api, $req->method, $path, $req->content);
        return MockResponse->new(status => $status, content => $JSON->encode($struct));
    }

    sub _respond {
        my ($self, $api, $method, $path, $body) = @_;
        return (200, $JSON->decode($body)) if $method eq 'PUT';

        if ($method eq 'GET' && $path =~ m{^/apis/coordination\.k8s\.io/v1/namespaces/([^/]+)/leases/([^/]+)$}) {
            my $answer = $api->lease;
            return @$answer if ref $answer eq 'ARRAY';      # [ status, body ]: an injected answer
            return $answer ? (200, $answer) : (404, { kind => 'Status', code => 404, reason => 'NotFound',
                message => "leases.coordination.k8s.io \"$2\" not found" });
        }
        if ($method eq 'GET' && $path =~ m{^/api/v1/namespaces/([^/]+)/pods/([^/]+)$}) {
            my ($found) = grep { $_->{metadata}{name} eq $2 } @{ $api->pods };
            return $found ? (200, $found) : (404, { message => "pods \"$2\" not found" });
        }
        if ($path =~ m{/ocpnodes/([^/]+)$}) {
            return (200, $api->cr);
        }
        return (404, { message => "unexpected path $path" });
    }
}

package StrictK8s {
    use Moo;
    use OCP::K8s;
    extends 'Kubernetes::REST';
    use namespace::clean;   # keep Moo's `with` off the inherited accessor (k132)

    has requests => (is => 'ro', default => sub { [] });
    has cr       => (is => 'rw');
    has lease    => (is => 'rw');                       # struct, undef (404) or [ status, body ]
    has pods     => (is => 'rw', default => sub { [] });

    sub build {
        my (%args) = @_;
        my $transport = MockTransport->new;
        my $self = StrictK8s->new(
            server                    => { endpoint => 'https://cluster.invalid:6443' },
            credentials               => { token => 'fake-token' },
            resource_map_from_cluster => 0,
            io                        => $transport,
            %args,
        );
        $transport->{api} = $self;
        OCP::K8s->register($self);
        return $self;
    }

    sub reqs_to {
        my ($self, $re) = @_;
        return grep { $_->{path} =~ $re } @{ $self->requests };
    }
}

package main;

my $LEASE_PATH = qr{^/apis/coordination\.k8s\.io/v1/namespaces/ocp-system/leases/robocop-external$};
my $POD_PATH   = qr{^/api/v1/namespaces/[^/]+/pods/};

sub stamp { Time::Piece::gmtime(shift)->strftime('%Y-%m-%dT%H:%M:%S') . '.123456Z' }

# The liveness Lease as robocop renews it: renewed $ago seconds ago, for $dur.
sub liveness {
    my ($ago, $dur) = @_;
    return { apiVersion => 'coordination.k8s.io/v1', kind => 'Lease',
        metadata => { name => 'robocop-external', namespace => 'ocp-system' },
        spec     => { holderIdentity => 'robocop-external@runner', leaseDurationSeconds => $dur,
                      renewTime => stamp(time - $ago) } };
}

# A live OCPNode lease (written now, 1200 s) of $holder.
sub node_lease { my ($holder) = @_; $holder . '@' . OCP::Node::_rfc3339_now() . '@1200' }

sub cr_held_by {
    my ($holder) = @_;
    return { apiVersion => 'ocp.internal/v1', kind => 'OCPNode',
        metadata => { name => 'w1', namespace => 'ocp-system', resourceVersion => '5',
                      annotations => { 'ocp.internal/reconciler-lease' => node_lease($holder) } },
        spec     => { role => 'worker', providerRef => 'hetzner-default' },
        status   => { phase => 'Installing', publicIP => '1.2.3.4' } };
}

sub node_for {
    my ($k, $id) = @_;
    return OCP::Node->from_cr($k->cr, k8s => $k, reconciler_id => $id);
}

sub gone {
    my (%args) = @_;
    my $holder = delete $args{holder} // 'robocop-external@runner';
    my $k = StrictK8s::build(cr => cr_held_by($holder), %args);
    my $g = node_for($k, 'cli')->_lease_holder_gone($k->cr->{metadata}{annotations}{'ocp.internal/reconciler-lease'});
    return ($g, $k);
}

subtest 'the shared names' => sub {
    is $OCP::Node::EXTERNAL_HOLDER_PREFIX,      'robocop-external', 'holder prefix';
    is $OCP::Node::EXTERNAL_LIVENESS_LEASE,     'robocop-external', 'liveness Lease name';
    is $OCP::Node::EXTERNAL_LIVENESS_NAMESPACE, 'ocp-system',       'liveness Lease namespace';
};

subtest 'robocop-external@: absent or stale liveness Lease is gone' => sub {
    my ($g, $k) = gone(lease => undef);
    is $g, 1, 'absent (404): gone';
    is scalar($k->reqs_to($LEASE_PATH)), 1, 'read the liveness Lease once';

    ($g) = gone(lease => liveness(100, 30));
    is $g, 1, 'renewed 100 s ago for 30 s: stale, gone';

    ($g) = gone(lease => liveness(31, 30));
    is $g, 1, 'one second past renewTime + leaseDurationSeconds: gone';

    my $no_renew = liveness(100, 30);
    $no_renew->{spec}{acquireTime} = delete $no_renew->{spec}{renewTime};
    ($g) = gone(lease => $no_renew);
    is $g, 1, 'no renewTime: acquireTime counts, stale';
};

subtest 'robocop-external@: a fresh liveness Lease is not gone' => sub {
    my ($g) = gone(lease => liveness(5, 30));
    is $g, 0, 'renewed 5 s ago for 30 s: alive';

    ($g) = gone(lease => liveness(29, 30));
    is $g, 0, 'one second before it runs out: alive';
};

subtest 'robocop-external@: what proves nothing is not gone (fail safe)' => sub {
    for my $case ([ 403, 'forbidden' ], [ 500, 'etcd timeout' ], [ 500, 'upstream said 404 not found' ],
                  [ 503, 'unavailable' ]) {
        my ($code, $msg) = @$case;
        my ($g) = gone(lease => [ $code, { kind => 'Status', code => $code, message => $msg } ]);
        is $g, 0, "read answered $code ($msg): not gone";
    }

    for my $bad ([ 'no times', sub { delete @{ $_[0]{spec} }{qw( renewTime acquireTime )} } ],
                 [ 'garbled renewTime', sub { $_[0]{spec}{renewTime} = 'yesterday' } ],
                 [ 'no leaseDurationSeconds', sub { delete $_[0]{spec}{leaseDurationSeconds} } ]) {
        my ($what, $mangle) = @$bad;
        my $l = liveness(100_000, 30);
        $mangle->($l);
        my ($g) = gone(lease => $l);
        is $g, 0, "a Lease with $what: not gone, even renewed long ago";
    }
};

subtest 'robocop-external@ is never judged by a Pod lookup' => sub {
    # A pod named like the host answers 404 -- the lookup that stole the lease
    # before this card. With a fresh liveness Lease it must stay held.
    my ($g, $k) = gone(lease => liveness(5, 30), pods => []);
    is $g, 0, 'fresh liveness Lease, no such pod: not gone';
    is scalar($k->reqs_to($POD_PATH)), 0, 'no Pod lookup';

    ($g, $k) = gone(lease => undef, pods => []);
    is scalar($k->reqs_to($POD_PATH)), 0, 'none for an absent Lease either';
};

subtest 'robocop@<pod> keeps the Pod lookup and never reads the liveness Lease' => sub {
    my ($g, $k) = gone(holder => 'robocop@robocop-old', lease => undef, pods => []);
    is $g, 1, 'no such pod: gone, as k232 has it';
    is scalar($k->reqs_to(qr{^/api/v1/namespaces/ocp-system/pods/robocop-old$})), 1, 'looked the pod up';
    is scalar($k->reqs_to($LEASE_PATH)), 0, 'not the liveness Lease';

    ($g, $k) = gone(holder => 'robocop@robocop-old', lease => undef,
        pods => [ { apiVersion => 'v1', kind => 'Pod', metadata => { name => 'robocop-old', namespace => 'ocp-system' },
                    status => { phase => 'Running' } } ]);
    is $g, 0, 'the pod runs: not gone, even with no liveness Lease';

    for my $holder ('cli', 'robocop') {
        ($g, $k) = gone(holder => $holder, lease => undef);
        is $g, 0, "$holder: not gone";
        is scalar(@{ $k->requests }), 0, "$holder: nothing looked up";
    }
};

subtest '_acquire_lease follows it: stale holder taken over, fresh holder refused' => sub {
    my $k = StrictK8s::build(cr => cr_held_by('robocop-external@runner'), lease => liveness(100, 30));
    ok eval { node_for($k, 'robocop@robocop-new')->_acquire_lease; 1 }, 'stale: the lease is taken'
        or diag $@;
    my ($put) = map { JSON::MaybeXS::decode_json($_->{body}) } grep { $_->{method} eq 'PUT' } @{ $k->requests };
    like $put->{metadata}{annotations}{'ocp.internal/reconciler-lease'}, qr/^robocop\@robocop-new\@/,
        'under the taker\'s own id';

    $k = StrictK8s::build(cr => cr_held_by('robocop-external@runner'), lease => liveness(5, 30));
    ok !eval { node_for($k, 'cli')->_acquire_lease; 1 }, 'fresh: refused';
    like $@, qr/^lease held by another reconciler: robocop-external\@runner\@/, 'as a lease held';
    is scalar(grep { $_->{method} eq 'PUT' } @{ $k->requests }), 0, 'no write';

    $k = StrictK8s::build(cr => cr_held_by('robocop-external@runner'), lease => [ 500, { message => 'boom' } ]);
    ok !eval { node_for($k, 'cli')->_acquire_lease; 1 }, 'liveness read failed: refused';
    like $@, qr/^lease held by another reconciler: /, 'as a lease held, not as the read error';

    # The external robocop's own lease is its own, whatever the liveness Lease says.
    $k = StrictK8s::build(cr => cr_held_by('robocop-external@runner'), lease => undef);
    ok eval { node_for($k, 'robocop-external@runner')->_acquire_lease; 1 }, 'the holder renews its own lease'
        or diag $@;
    is scalar($k->reqs_to($LEASE_PATH)), 0, 'without reading the liveness Lease';
};

done_testing;
