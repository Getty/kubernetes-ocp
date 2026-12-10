#!/usr/bin/env perl
# k478 (k480 step 6): robocop joins a control plane with the cluster's tls-san
# list, read from status.apiServer.tlsSans of the cluster object
# (ocp-system/cluster, through OCP::ClusterObject's reader).
#
# Before, robocop handed OCP::Node no tls_san at all: a control plane it joined
# carried only its own address in its serving certificate (k446 fixed the
# CLI's `ocp node add`, robocop had no ocp.yaml to take the list from).
#
# Three answers of the read, never merged:
#
#   1. the object carries a list: the join gets exactly that list
#   2. 404 (no object, no CRD) or an object without a list: the join runs as
#      before k478 (no tls_san), and one STDERR line says why
#   3. any other failed read: no join -- OCP::Node is never built -- but not
#      Failed either: the cause goes to STDERR, nothing is written, and the
#      next resync tries again (a transient API error must not force
#      `ocp node rm` + `ocp node add`; the CLI may hold the node's lease)
#
# A Joining/Ready control plane (k468: only its Node is read) reads nothing.
# A worker reads the object since k508 -- for spec.registry, the mirrors of its
# registries.yaml -- and gets no list; a failed read holds its join back like a
# control plane's (t/508 holds the registry side). Until k508 a worker read
# nothing and was never held back: it needed nothing from the object then. That robocop's ClusterRole grants get/list/watch on
# ocpclusters and no write is t/476 ('robocop reads the OCPCluster and cannot
# write it'); that OCP::Node puts tls_san (plus the node's address) on a
# control-plane install is t/08.
#
# A real Kubernetes::REST over a recording transport, as t/33 and t/468 do;
# never a live cluster.

use strict;
use warnings;
use Test::More;
use JSON::MaybeXS ();

use lib 'lib';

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
        my $api = $self->{api};

        my $path = $req->url;
        $path =~ s{^https?://[^/]+}{};
        $path =~ s{\?.*}{};
        push @{ $api->requests }, { method => $req->method, path => $path, body => $req->content };

        my ($status, $struct) = $self->_respond($api, $req->method, $path);
        return MockResponse->new(status => $status, content => $JSON->encode($struct));
    }

    sub _status_body {
        my ($code, $reason, $message) = @_;
        return { kind => 'Status', apiVersion => 'v1', status => 'Failure',
                 code => $code, reason => $reason, message => $message };
    }

    sub _respond {
        my ($self, $api, $method, $path) = @_;

        if ($method eq 'PATCH' && $path =~ m{/status$}) {
            my ($req) = grep { $_->{path} eq $path } reverse @{ $api->requests };
            return (200, JSON::MaybeXS::decode_json($req->{body}));
        }
        if ($path =~ m{/ocpnodes/([^/]+)$}) {
            return (200, $api->cr);
        }
        if ($path =~ m{/ocpnodeproviders/([^/]+)$}) {
            return (200, $api->provider_cr);
        }
        if ($path =~ m{^/apis/ocp\.internal/v1/namespaces/ocp-system/ocpclusters/cluster$}) {
            if (my $code = $api->cluster_status) {
                return ($code, _status_body($code, 'InternalError', 'etcdserver: request timed out'));
            }
            my $c = $api->cluster;
            return $c ? (200, $c)
                      : (404, _status_body(404, 'NotFound', 'ocpclusters.ocp.internal "cluster" not found'));
        }
        return (404, _status_body(404, 'NotFound', "unexpected path $path"));
    }
}

package StrictK8s {
    use Moo;
    use OCP::K8s;
    extends 'Kubernetes::REST';
    use namespace::clean;   # keeps Moo's `with` off the inherited accessor (k132)

    has requests       => (is => 'ro', default => sub { [] });
    has cr             => (is => 'rw');
    has provider_cr    => (is => 'rw');
    has cluster        => (is => 'rw');
    has cluster_status => (is => 'rw');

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

    sub cluster_gets {
        my ($self) = @_;
        return grep { $_->{method} eq 'GET' && $_->{path} =~ m{/ocpclusters/} } @{ $self->requests };
    }

    sub status_patches {
        my ($self) = @_;
        return map { JSON::MaybeXS::decode_json($_->{body})->{status} }
               grep { $_->{method} eq 'PATCH' && $_->{path} =~ m{/status$} } @{ $self->requests };
    }
}

package main;

use Future;
use OCP::Robocop::Controller;

# The reconcile child's body in-process (as t/33): the fork is t/92's business.
{
    no warnings 'redefine';
    *OCP::Robocop::Controller::_spawn = sub {
        my ($self, $cr) = @_;
        $self->_reconcile_child($cr);
        return Future->done(0);
    };
}

sub ocpnode {
    my (%opt) = @_;
    return {
        apiVersion => 'ocp.internal/v1',
        kind       => 'OCPNode',
        metadata   => { name => $opt{name} // 'police2', namespace => 'ocp-system',
                        resourceVersion => '1' },
        spec       => { role => $opt{role} // 'control-plane', providerRef => 'hetzner-a' },
        status     => { phase => $opt{phase} // 'Pending' },
    };
}

sub cluster_object {
    my (%status) = @_;
    return {
        apiVersion => 'ocp.internal/v1',
        kind       => 'OCPCluster',
        metadata   => { name => 'cluster', namespace => 'ocp-system' },
        spec       => { clusterName => 'lab', tlsSans => ['api.example'] },
        status     => { reconciler => 'cli', %status },
    };
}

# OCP::Node as from_cr hands it back, reduced to what _report_result asks.
package FakeNode {
    sub new               { my ($c, %a) = @_; bless {%a}, $c }
    sub name              { $_[0]{name} }
    sub phase             { 'Pending' }
    sub reconcile         { 1 }
    sub lease_conflict    { undef }
    sub host_key_mismatch { undef }
}

package main;

# One watch event through the controller. OCP::Node->from_cr is stubbed to
# record its arguments: what reaches it is the join's configuration.
# Returns (from_cr called?, its args, STDERR, the api).
sub run_event {
    my (%opt) = @_;
    my $k = StrictK8s::build(
        cr          => ocpnode(%{ $opt{node} // {} }),
        provider_cr => {
            apiVersion => 'ocp.internal/v1', kind => 'OCPNodeProvider',
            metadata   => { name => 'hetzner-a', namespace => 'ocp-system' },
            spec       => { type => 'ssh' },
        },
        (exists $opt{cluster} ? (cluster => $opt{cluster}) : ()),
        ($opt{cluster_status} ? (cluster_status => $opt{cluster_status}) : ()),
    );
    my $ctrl = OCP::Robocop::Controller->new(
        kube => $k, ssh_key => 'K', server_url => 'U', join_token => 'T',
        distribution => 'rke2', pod_cidr => '10.42.0.0/16',
        reconciler_id => 'robocop@pod-1');

    my ($called, %got);
    my ($out, $err) = ('', '');
    {
        no warnings 'redefine';
        local *OCP::Provider::from_cr = sub { bless {}, 'FakeProviderObj' };
        local *OCP::Node::from_cr = sub {
            my ($class, $cr, %args) = @_;
            $called = 1;
            %got = %args;
            return FakeNode->new(name => $cr->{metadata}{name});
        };
        open my $o, '>', \$out or die $!;
        open my $e, '>', \$err or die $!;
        local *STDOUT = $o;
        local *STDERR = $e;
        my $obj = $k->get('OCPNode', name => ocpnode(%{ $opt{node} // {} })->{metadata}{name},
            namespace => 'ocp-system');
        $ctrl->_handle_watch_object($obj);
    }
    return ($called, \%got, $err, $k);
}

#### 1. the object carries a list

subtest 'a list in the cluster object: the control-plane join carries it' => sub {
    my @sans = ('10.0.0.1', '10.0.0.2', 'api.example');
    my ($called, $got, $err, $k) = run_event(
        cluster => cluster_object(apiServer => { tlsSans => [@sans] }));

    ok $called, 'OCP::Node is built';
    is_deeply $got->{tls_san}, \@sans, 'tls_san is status.apiServer.tlsSans, entry by entry';
    is scalar($k->cluster_gets), 1, 'the object was read once';
    is_deeply [ map { $_->{path} } $k->cluster_gets ],
        ['/apis/ocp.internal/v1/namespaces/ocp-system/ocpclusters/cluster'], 'ocp-system/cluster';
    is_deeply [ $k->status_patches ], [], 'nothing was written: no Failed, no status of its own';
    unlike $err, qr/tls-san/, 'and no line about a missing list';
};

#### 2. no object / no list: as before, said once

subtest 'no cluster object (404): the join runs as before, and says why' => sub {
    my ($called, $got, $err, $k) = run_event(cluster => undef);

    ok $called, 'OCP::Node is still built: the join is not held back';
    ok !exists $got->{tls_san}, 'no tls_san: the node folds in its own address, as before k478';
    my @lines = grep { /tls-san/ } split /\n/, $err;
    is scalar(@lines), 1, 'one line on STDERR' or diag $err;
    like $lines[0], qr/police2: the cluster has no cluster object yet \(ocp apply writes it\)/,
        'naming the node and the reason';
    like $lines[0], qr/certificate names its own address only/, 'and what it means for the join';
    is_deeply [ grep { ($_->{phase} // '') eq 'Failed' } $k->status_patches ], [], 'not marked Failed';
};

subtest 'an object without a list: the join runs as before, and says why' => sub {
    for my $case (
        [ 'no apiServer',      cluster_object(release => { ocpVersion => '0.001' }) ],
        [ 'no tlsSans',        cluster_object(apiServer => {}) ],
        [ 'an empty tlsSans',  cluster_object(apiServer => { tlsSans => [] }) ],
        [ 'no status at all',  { %{ cluster_object() }, status => undef } ],
    ) {
        my ($label, $object) = @$case;
        delete $object->{status} unless defined $object->{status};
        my ($called, $got, $err, $k) = run_event(cluster => $object);

        ok $called, "$label: OCP::Node is built";
        ok !exists $got->{tls_san}, "$label: no tls_san";
        my @lines = grep { /tls-san/ } split /\n/, $err;
        is scalar(@lines), 1, "$label: one line on STDERR" or diag $err;
        like $lines[0], qr/police2: the cluster object records no tls-san list yet/,
            "$label: the object is there, the list is not";
        is_deeply [ grep { ($_->{phase} // '') eq 'Failed' } $k->status_patches ], [],
            "$label: not marked Failed";
    }
};

#### 3. a failed read: no blind join

subtest 'a read that fails: no join, not Failed, the cause logged once' => sub {
    my ($called, $got, $err, $k) = run_event(cluster_status => 500);

    ok !$called, 'OCP::Node is never built: no join without the list';
    is_deeply [ $k->status_patches ], [],
        'nothing written: not Failed (a transient error must not need node rm + add), phase untouched'
        or diag explain [ $k->status_patches ];
    my @lines = grep { /tls-san list/ } split /\n/, $err;
    is scalar(@lines), 1, 'one line on STDERR for this reconcile' or diag $err;
    like $lines[0],
        qr/police2: not joined this time, the tls-san list and registry settings a control-plane join carries could not be read: could not read OCPCluster ocp-system\/cluster: /,
        'naming the node and what could not be read';
    like $lines[0], qr/500/, 'with the cause';
    like $lines[0], qr/etcdserver: request timed out/, 'and the API message';
    like $lines[0], qr/the next resync tries again/, 'and what happens next';
    unlike $lines[0], qr/ line \d+/, 'one line, no Perl source location (k443)';
    unlike $err, qr/marking police2 Failed|ocp node rm/, 'no Failed, no retry hint';
    unlike $err, qr/certificate names its own address only/, 'not mistaken for a missing list';
};

subtest 'a 403 (a robocop without the ocpclusters grant) is a failed read too' => sub {
    my ($called, undef, $err, $k) = run_event(cluster_status => 403);
    ok !$called, 'no join';
    is_deeply [ $k->status_patches ], [], 'not Failed, nothing written';
    like $err, qr/police2: not joined this time.*403/, 'the 403 is logged';
};

subtest 'the next resync after the API recovered joins with the list' => sub {
    my ($called, undef, undef, $k) = run_event(cluster_status => 500);
    ok !$called, 'first pass: no join';
    is $k->cr->{status}{phase}, 'Pending', 'the node stays Pending, a phase the resync enqueues';

    $k->cluster_status(undef);
    $k->cluster(cluster_object(apiServer => { tlsSans => ['10.0.0.1', 'api.example'] }));
    my $ctrl = OCP::Robocop::Controller->new(
        kube => $k, ssh_key => 'K', server_url => 'U', join_token => 'T',
        distribution => 'rke2', pod_cidr => '10.42.0.0/16');
    my %got;
    {
        no warnings 'redefine';
        local *OCP::Provider::from_cr = sub { bless {}, 'FakeProviderObj' };
        local *OCP::Robocop::Controller::list_ocp_nodes = sub { [ $k->cr ] };
        local *OCP::Node::from_cr = sub {
            my ($class, $cr, %args) = @_;
            %got = (called => 1, %args);
            return FakeNode->new(name => $cr->{metadata}{name});
        };
        open my $o, '>', \my $out or die $!;
        open my $e, '>', \my $err or die $!;
        local *STDOUT = $o;
        local *STDERR = $e;
        $ctrl->_resync;
    }
    ok $got{called}, 'the resync reconciles it again';
    is_deeply $got{tls_san}, ['10.0.0.1', 'api.example'], 'and the join carries the list';
};

#### who reads nothing

subtest 'a worker gets no list' => sub {
    my ($called, $got, $err, $k) = run_event(
        node    => { name => 'worker-1', role => 'worker' },
        cluster => cluster_object(apiServer => { tlsSans => ['10.0.0.1'] }));

    ok $called, 'OCP::Node is built';
    ok !exists $got->{tls_san}, 'no tls_san for a worker';
    is scalar($k->cluster_gets), 1, 'the cluster object is read once, for its registry settings (k508)';
    unlike $err, qr/tls-san/, 'and nothing is said about a list';
};

subtest 'a worker held back by an unreadable cluster object is not Failed' => sub {
    my ($called, undef, $err, $k) = run_event(
        node => { name => 'worker-1', role => 'worker' }, cluster_status => 500);
    ok !$called, 'no join without the registry settings (k508)';
    is_deeply [ grep { ($_->{phase} // '') eq 'Failed' } $k->status_patches ], [], 'not marked Failed';
    unlike $err, qr/tls-san/, 'and no tls-san list is named: a worker takes none';
};

subtest 'a Joining control plane (node only, k468) reads nothing' => sub {
    my $k = StrictK8s::build(
        cr             => ocpnode(phase => 'Joining'),
        cluster_status => 500,
    );
    my $ctrl = OCP::Robocop::Controller->new(
        kube => $k, ssh_key => 'K', server_url => 'U', join_token => 'T',
        distribution => 'rke2', pod_cidr => '10.42.0.0/16');
    my $called;
    {
        no warnings 'redefine';
        local *OCP::Node::from_cr = sub { $called = 1; FakeNode->new(name => 'police2') };
        open my $o, '>', \my $out or die $!;
        open my $e, '>', \my $err or die $!;
        local *STDOUT = $o;
        local *STDERR = $e;
        $ctrl->_handle_watch_object($k->get('OCPNode', name => 'police2', namespace => 'ocp-system'));
    }
    ok $called, 'OCP::Node is built';
    is scalar($k->cluster_gets), 0, 'the cluster object is not read: no install follows';
};

done_testing;
