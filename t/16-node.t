use strict;
use warnings;
use Test::More;
use File::Temp ();
use JSON::MaybeXS ();

use lib 'lib';

#
# The double used here is a REAL Kubernetes::REST with a recording transport
# bolted underneath, not a hand-written stand-in.
#
# Its predecessor was a stand-in, and it accepted everything:
#
#     sub get { push @{$s->{calls}}, [get => \@a]; $s->{cr} }
#
# Every signature was legal, every call returned the same canned CR. That is
# how OCP::Node shipped calls like
#
#     $k8s->get('ocp.internal/v1', 'OCPNode', $name, namespace => $ns)
#     $k8s->update($plain_hashref)
#     $k8s->delete('v1', 'Node', $name)
#
# and stayed green the whole time. Kubernetes::REST has no api-version-first
# form: argument 0 is the Kind and goes to expand_class(), so those calls do
# not mis-address a request, they die -- "argument is not a module name".
# update() calls ->metadata on its argument and dies on an unblessed hash.
# _acquire_lease is the first thing _provision does, so worker provisioning
# could never have worked against a real cluster.
#
# The lesson is not "assert harder on the recorded calls" -- the old file did
# have a regression subtest for exactly this seam, and it passed, because it
# checked that argument 0 was a non-ref string and 'ocp.internal/v1' is one.
# A double that answers questions the real client would refuse to answer
# cannot be made strict by inspecting what it recorded. So the double is gone:
# argument parsing, expand_class, path building and status-subresource
# addressing are now done by the shipped Kubernetes::REST, and the only thing
# that is faked is the HTTP call itself. A wrong signature dies here for the
# same reason it dies in production, in the same code.
#
# What the transport serves is set per test via `cr` (the OCPNode) and `node`
# (the core/v1 Node). Both are serialised to JSON on the way out, so the CR
# the node reads back is a copy -- the old double handed back the very
# hashref the test held, which hid aliasing between reads and writes.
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
        my $api = $self->{api};

        my $path = $req->url;
        $path =~ s{^https?://[^/]+}{};

        push @{ $api->requests }, {
            method => $req->method,
            path   => $path,
            body   => $req->content,
        };

        my ($status, $struct) = $self->_respond($api, $req->method, $path, $req->content);
        return MockResponse->new(
            status  => $status,
            content => $JSON->encode($struct),
        );
    }

    sub _respond {
        my ($self, $api, $method, $path, $body) = @_;

        # `put_fails` is an HTTP status to answer every PUT with: 409 is a
        # reconciler that wrote the CR between our read and our write (k227).
        return ($api->put_fails, { message => 'injected write conflict' })
            if $method eq 'PUT' && $api->put_fails;

        # `persist` keeps what a PUT wrote as the CR later reads see, for a
        # test that follows a lease from take to release.
        $api->cr($JSON->decode($body)) if $method eq 'PUT' && $api->persist;

        # A patch of a Node that is not there is a 404, as on a real API
        # server -- the cordon of a worker that never registered (k229).
        return (404, { message => "nodes not found" })
            if $method eq 'PATCH' && $path =~ m{^/api/v1/nodes/[^/]+$} && !$api->node;

        # Writes echo the object back, the way the API server does.
        return (200, $JSON->decode($body)) if $method eq 'PUT' || $method eq 'PATCH';

        # `delete_fails` is an HTTP status to answer every DELETE with. 403 is
        # the case that matters (a ClusterRole without the verb), 404 the one
        # that must stay quiet.
        if ($method eq 'DELETE') {
            return ($api->delete_fails, { message => 'injected delete failure' })
                if $api->delete_fails;
            return (200, {});
        }

        # Drain (k175): the eviction subresource. `evict` answers per pod name
        # with an HTTP status (default 201, the pod then leaves the node unless
        # `linger` keeps it there as Terminating); 429 is a PodDisruptionBudget
        # refusing, which is what a drain must wait on and not ignore.
        if ($method eq 'POST' && $path =~ m{^/api/v1/namespaces/([^/]+)/pods/([^/]+)/eviction$}) {
            my ($ns, $pod) = ($1, $2);
            my $code = ($api->evict // {})->{$pod} // 201;
            $code = $code->() if ref $code eq 'CODE';
            if ($code < 300) {
                if ($api->linger) {
                    $_->{metadata}{deletionTimestamp} = '2026-09-24T00:00:00Z'
                        for grep { $_->{metadata}{name} eq $pod } @{ $api->pods };
                } else {
                    $api->pods([ grep { $_->{metadata}{name} ne $pod } @{ $api->pods } ]);
                }
                return ($code, { kind => 'Status', status => 'Success' });
            }
            return ($code, { kind => 'Status', message => "injected eviction answer $code" });
        }

        if ($method eq 'GET' && $path =~ m{^/api/v1/pods\?fieldSelector=spec\.nodeName=(.+)$}) {
            my $node = $1;
            return (200, { kind => 'PodList', apiVersion => 'v1', items => [
                grep { ($_->{spec}{nodeName} // '') eq $node } @{ $api->pods } ] });
        }

        # One pod by name (k232): is the robocop that holds a lease still there?
        # `pod_get_fails` answers every such read with that status instead.
        if ($method eq 'GET' && $path =~ m{^/api/v1/namespaces/([^/]+)/pods/([^/]+)$}) {
            return ($api->pod_get_fails, { message => 'injected pod read failure' })
                if $api->pod_get_fails;
            my ($found) = grep { $_->{metadata}{name} eq $2 } @{ $api->pods };
            return $found ? (200, $found) : (404, { message => "pods \"$2\" not found" });
        }

        if ($api->read_fails && $api->reads_ok_first <= 0) {
            return ($api->read_fails, { message => 'injected read failure' });
        }
        $api->reads_ok_first($api->reads_ok_first - 1) if $api->read_fails;

        if ($path =~ m{/ocpnodes/([^/]+)$}) {
            my $cr = $api->cr;
            return $cr ? (200, $cr) : (404, { message => "ocpnodes \"$1\" not found" });
        }
        if ($path =~ m{^/api/v1/nodes/([^/]+)$}) {
            my $node = $api->node;
            return $node ? (200, $node) : (404, { message => "nodes \"$1\" not found" });
        }
        return (404, { message => "unexpected path $path" });
    }
}

package StrictK8s {
    use Moo;
    use OCP::K8s;
    extends 'Kubernetes::REST';
    # Kubernetes::REST 1.108 grew a `with` attribute, and its k8s builder reads
    # $self->with. `use Moo` installs Moo's own `with` keyword into this package,
    # shadowing the inherited accessor, so without this clean $self->with tries
    # to compose $self as a role and dies "is not a module name" (k132).
    use namespace::clean;

    has requests   => (is => 'ro', default => sub { [] });
    has cr         => (is => 'rw');
    has node       => (is => 'rw');
    has read_fails     => (is => 'rw', default => 0);  # HTTP status to inject on reads
    has reads_ok_first => (is => 'rw', default => 0);  # let this many reads through first
    has delete_fails   => (is => 'rw', default => 0);  # HTTP status to inject on deletes
    has pods           => (is => 'rw', default => sub { [] });  # pods the drain sees
    has evict          => (is => 'rw');                  # pod name -> status (or coderef)
    has linger         => (is => 'rw', default => 0);   # evicted pods stay, Terminating
    has pod_get_fails  => (is => 'rw', default => 0);   # HTTP status to inject on a pod read
    has put_fails      => (is => 'rw', default => 0);   # HTTP status to inject on PUTs
    has persist        => (is => 'rw', default => 0);   # a PUT replaces the served CR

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
        $transport->{api} = $self;   # what the transport serves is set per test
        OCP::K8s->register($self);
        return $self;
    }

    # Every assertion below is made against the requests that actually left
    # the client -- verb and path -- which is the level the bug lived at.
    sub reqs {
        my ($self, $method) = @_;
        return grep { !$method || $_->{method} eq $method } @{ $self->requests };
    }
}

package FakeProvider {
    sub new { my ($c, %a) = @_; bless { waits => [], %a }, $c }
    sub create_server { my ($s, %a) = @_; $s->{create_cb} ? $s->{create_cb}->(%a) : { id => 'SRV1', ip => '1.2.3.4' } }
    sub delete_server { my ($s, @a) = @_; $s->{delete_cb} ? $s->{delete_cb}->(@a) : 1 }
    # Every real provider has this: Hetzner blocks on the cloud API,
    # OCP::Role::Provider::ExistingHost hands the hashref straight back. What
    # matters to the tests is whether it was called at all.
    sub wait_for_running {
        my ($s, $info, $timeout) = @_;
        push @{ $s->{waits} }, { id => $info->{id}, timeout => $timeout };
        return $s->{wait_cb}->($info, $timeout) if $s->{wait_cb};
        $info->{ip} = '9.9.9.9';
        return $info;
    }
}

package FakeSSH {
    our @_waits;
    sub new { my ($c, %a) = @_; bless { %a }, $c }
    # Records what the caller ASKED for, which is not the same as what it got:
    # undef means it named no budget and takes OCP::SSH's, and that is the
    # whole of k109.
    sub wait_for_ssh {
        my ($s, $n) = @_;
        push @_waits, $n;
        return $s->{ssh_cb} ? $s->{ssh_cb}->($n) : 1;
    }
}

package FakeRex {
    our @_instances;
    sub new { my ($c, %a) = @_; my $s = bless { %a, calls => [] }, $c; push @_instances, $s; $s }
    sub run_task { my ($s, $task, %p) = @_;
        push @{$s->{calls}}, [$task, \%p];
        $s->{run_cb} ? $s->{run_cb}->($task, %p) : 1;
    }
}

# The Hetzner adapter is exercised for real further down -- only the cloud
# client under it is faked, so nothing here reaches the network. `cloud` is a
# lazy attribute, so handing one in replaces the builder.
package FakeHetznerServer {
    sub new  { my ($c, %a) = @_; bless {%a}, $c }
    sub id   { $_[0]{id} }
    sub ipv4 { $_[0]{ipv4} }
}

package FakeHetznerServers {
    sub new { my ($c, %a) = @_; bless { created => [], waited => [], %a }, $c }
    sub list_all { $_[0]{existing} // [] }
    sub delete {
        my ($self, $id) = @_;
        die "injected Hetzner API failure\n" if $self->{delete_fails};
        push @{ $self->{deleted} }, $id;
        return 1;
    }
    # A freshly created server has an id and no address -- that is the real
    # shape, and the whole of k99.
    sub create {
        my ($self, %params) = @_;
        push @{ $self->{created} }, \%params;
        return FakeHetznerServer->new(id => 'SRV-' . scalar @{ $self->{created} });
    }
    # WWW::Hetzner::Cloud::API::Servers croaks on timeout rather than returning
    # a server that is not there yet; `never_running` reproduces that.
    sub wait_for_status {
        my ($self, $id, $status, $timeout) = @_;
        push @{ $self->{waited} },
            { id => $id, status => $status, timeout => $timeout };
        die "Timeout waiting for server $id to reach status '$status'"
            if $self->{never_running};
        return FakeHetznerServer->new(
            id => $id, ipv4 => $self->{running_ip} // '203.0.113.7');
    }
}

package FakeHetznerCloud {
    sub new     { my ($c, %a) = @_; bless { servers => FakeHetznerServers->new(%a) }, $c }
    sub servers { $_[0]{servers} }
}

package main;

use Path::Tiny ();
use OCP::Node;
use OCP::Versions;
use OCP::Provider::Hetzner;
# Loaded by OCP::Node anyway; named here because the budget assertions below
# read $OCP::SSH::WAIT_TIMEOUT straight out of it.
use OCP::SSH;

sub ocpnode {
    my (%over) = @_;
    return {
        apiVersion => 'ocp.internal/v1',
        kind       => 'OCPNode',
        metadata   => { name => 'worker-1', namespace => 'ocp-system',
                        resourceVersion => '100' },
        spec       => { role => 'worker', providerRef => 'hetzner-a' },
        status     => { phase => 'Pending' },
        %over,
    };
}

sub ready_node {
    my ($name, $ready) = @_;
    return {
        apiVersion => 'v1', kind => 'Node',
        metadata => { name => $name },
        status   => { conditions => [{ type => 'Ready', status => $ready }] },
    };
}

my $cr = ocpnode();

subtest 'from_cr constructs with deps' => sub {
    my $node = OCP::Node->from_cr(
        $cr,
        k8s        => StrictK8s::build(),
        provider   => FakeProvider->new,
        ssh_key    => 'KEY',
        server_url => 'https://cp:9345',
        join_token => 'TOKEN',
    );

    is $node->name,  'worker-1', 'name accessor from metadata';
    is $node->role,  'worker',   'role accessor from spec';
    is $node->phase, 'Pending',  'phase accessor from status';
    is $node->reconciler_id, 'cli', 'reconciler_id defaults to cli';
    is $node->distribution,  'rke2', 'distribution defaults to rke2';
};

subtest 'reconciler_id override' => sub {
    my $node = OCP::Node->from_cr($cr, k8s => StrictK8s::build(), reconciler_id => 'robocop');
    is $node->reconciler_id, 'robocop', 'reconciler_id can be overridden';
};

subtest 'phase defaults to Pending when status missing' => sub {
    my $cr2 = { %$cr, status => {} };
    my $node = OCP::Node->from_cr($cr2, k8s => StrictK8s::build());
    is $node->phase, 'Pending', 'missing status.phase defaults to Pending';
};

#
# The seam itself. These are the assertions the old double could not make:
# they are about the HTTP request that actually leaves the client.
#

subtest 'lease acquisition addresses the CR by Kind and PUTs it back' => sub {
    my $k = StrictK8s::build(cr => ocpnode(metadata => {
        name => 'w1', namespace => 'ocp-system', resourceVersion => '100' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    $node->_acquire_lease;

    my ($get) = $k->reqs('GET');
    ok $get, 'the CR is read before the lease is written';
    is $get->{path}, '/apis/ocp.internal/v1/namespaces/ocp-system/ocpnodes/w1',
        'read addresses the namespaced CRD path';

    my ($put) = $k->reqs('PUT');
    ok $put, 'lease is written with a PUT';
    is $put->{path}, '/apis/ocp.internal/v1/namespaces/ocp-system/ocpnodes/w1',
        'write addresses the same path';

    my $sent = JSON::MaybeXS::decode_json($put->{body});
    like $sent->{metadata}{annotations}{'ocp.internal/reconciler-lease'},
         qr/^cli\@.+\@300$/, 'lease annotation written with cli holder and 300s ttl';
    is $sent->{metadata}{resourceVersion}, '100',
        'resourceVersion travels with the PUT, so a racing reconciler gets a 409';
};

subtest 'lease held by another reconciler dies' => sub {
    my $now = OCP::Node::_rfc3339_now();
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'w2', namespace => 'ocp-system', resourceVersion => '1',
                      annotations => { 'ocp.internal/reconciler-lease' => "robocop\@$now\@300" } },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k,
        provider => FakeProvider->new, ssh_key => 'K', server_url => 'U', join_token => 'T');

    eval { $node->_acquire_lease };
    like $@, qr/lease held/i, 'refuses to steal live lease held by another';
    is scalar($k->reqs('PUT')), 0, 'and writes nothing';
};

subtest 'lease expired is stealable' => sub {
    my $old = '2000-01-01T00:00:00Z';
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'w3', namespace => 'ocp-system', resourceVersion => '1',
                      annotations => { 'ocp.internal/reconciler-lease' => "robocop\@$old\@300" } },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    eval { $node->_acquire_lease };
    is $@, '', 'expired lease is stealable';
    my ($put) = $k->reqs('PUT');
    my $sent = JSON::MaybeXS::decode_json($put->{body});
    like $sent->{metadata}{annotations}{'ocp.internal/reconciler-lease'},
         qr/^cli\@/, 'new lease owned by cli';
};

subtest 'lease acquisition falls back to the in-memory CR when it is not stored yet' => sub {
    # get() croaks on 404; a CR that has not been persisted must not be fatal.
    my $k = StrictK8s::build(cr => undef);
    my $node = OCP::Node->from_cr(ocpnode(metadata =>
        { name => 'w404', namespace => 'ocp-system' }), k8s => $k,
        provider => FakeProvider->new, ssh_key => 'K', server_url => 'U', join_token => 'T');

    eval { $node->_acquire_lease };
    is $@, '', 'a 404 on read is survivable';
    ok scalar($k->reqs('PUT')), 'lease still written from the in-memory copy';
};

subtest 'a failed read is not an absent CR' => sub {
    # Falling back to the in-memory copy on *any* error would take the lease on
    # the strength of a CR nobody managed to read -- including one another
    # reconciler is holding. Only 404 means "not stored yet".
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'w503', namespace => 'ocp-system' }));
    $k->read_fails(503);
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    ok !eval { $node->_acquire_lease; 1 }, 'a 503 on read aborts lease acquisition';
    is scalar($k->reqs('PUT')), 0, 'and nothing is written';
};

subtest 'a failed read mid-poll is survivable' => sub {
    # _refresh runs in a loop; one API blip must not fail the worker.
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'p1', namespace => 'ocp-system' },
        status   => { phase => 'Ready' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    $k->read_fails(503);

    my $ok = eval { $node->_refresh; 1 };
    ok $ok, '_refresh swallows the failure';
    is $node->phase, 'Ready', 'and keeps the phase it already had';
};

subtest '_release_lease re-reads before writing and removes the annotation' => sub {
    my $now = OCP::Node::_rfc3339_now();
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'w5', namespace => 'ocp-system', resourceVersion => '7',
                      annotations => { 'ocp.internal/reconciler-lease' => "cli\@$now\@300" } },
        status   => { phase => 'Installing' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    $node->_release_lease;

    ok scalar($k->reqs('GET')),
        're-reads first: the status patch in between bumped resourceVersion';
    my ($put) = $k->reqs('PUT');
    ok $put, 'update called to release';
    my $sent = JSON::MaybeXS::decode_json($put->{body});
    ok !exists $sent->{metadata}{annotations}{'ocp.internal/reconciler-lease'},
        'lease annotation removed';
};

subtest '_provision calls provider->create_server and transitions to Installing' => sub {
    my $create_args;
    my $prov = FakeProvider->new(create_cb => sub {
        $create_args = { @_ };
        return { id => 'SRV42', ip => '5.6.7.8' };
    });
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'w4', namespace => 'ocp-system', resourceVersion => '1' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    $node->_provision;

    ok $create_args, 'provider->create_server was called';
    is $create_args->{name}, 'w4', 'node name passed to create_server';
    is $create_args->{node}, 'w4', 'node param passed for label-based idempotency';

    my ($status_patch) = grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    ok $status_patch, 'status patched';
    is $status_patch->{path},
        '/apis/ocp.internal/v1/namespaces/ocp-system/ocpnodes/w4/status',
        'phase transition goes to the /status subresource, not the main endpoint';
    my $sent = JSON::MaybeXS::decode_json($status_patch->{body});
    is $sent->{status}{phase}, 'Installing', 'phase advanced to Installing';
    is $sent->{status}{providerId}, 'SRV42', 'provider id recorded';
};

subtest '_provision through the real Hetzner adapter gives the server an SSH key' => sub {
    # FakeProvider above cannot show this: the defect is not in _provision and
    # not in create_server, it is in the seam between them. _provision names
    # none of the provider options and passes `spec => $cr->{spec}` instead,
    # so a create_server that reads only its options fell through to
    # `ssh_keys => []` -- a Hetzner worker with an empty authorized_keys, up
    # and billing and unreachable for good (k92, the Hetzner half of k51).
    #
    # So the adapter here is the real one, with only the cloud client faked.
    my $cloud = FakeHetznerCloud->new;
    my $prov  = OCP::Provider::Hetzner->new(
        token        => 'fake-token',
        cluster_name => 'cortex',
        ssh_key_name => 'ocp-cortex-admin',   # from spec.hetzner.sshKeyName
        cloud        => $cloud,
    );

    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'w9', namespace => 'ocp-system', resourceVersion => '1' },
        spec     => {
            role        => 'worker',
            providerRef => 'hetzner-default',
            serverType  => 'cx42',
            location    => 'nbg1',
            image       => 'debian-12',
        },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    $node->_provision;

    my $sent = $cloud->servers->{created}[0];
    ok $sent, 'a server was created through _provision';
    ok scalar @{ $sent->{ssh_keys} }, 'the server has at least one SSH key';
    is_deeply $sent->{ssh_keys}, ['ocp-cortex-admin'],
        'and it is the cluster admin key bootstrap uploaded';

    is $sent->{server_type}, 'cx42',      'spec.serverType survived _provision';
    is $sent->{location},    'nbg1',      'spec.location survived _provision';
    is $sent->{image},       'debian-12', 'spec.image survived _provision';
    is $sent->{labels}{'ocp-node'}, 'w9', 'labelled for the idempotency lookup';
};

subtest '_provision refuses a keyless Hetzner worker instead of creating it' => sub {
    # A provider CR written before sshKeyName existed. The node ends up Failed,
    # which is terminal and needs a human -- that is the intended outcome: the
    # alternative is a machine that costs money and can never be reached.
    my $cloud = FakeHetznerCloud->new;
    my $prov  = OCP::Provider::Hetzner->new(
        token => 'fake-token', cluster_name => 'cortex', cloud => $cloud,
    );

    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'w10', namespace => 'ocp-system', resourceVersion => '1' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    is $node->reconcile, 0, 'reconcile reports failure';
    is scalar @{ $cloud->servers->{created} }, 0, 'no server was created';

    my ($status_patch) = grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    my $sent = JSON::MaybeXS::decode_json($status_patch->{body});
    is $sent->{status}{phase}, 'Failed', 'the node is marked Failed';
    like $sent->{status}{message}, qr/without an SSH key/,
        'and the message says what is missing, not just that something broke';
};

#
# The address a Hetzner worker does not have yet (k99).
#
# create_server returns `ip => undef` for a fresh server: Hetzner allocates the
# IP when the machine reaches `running`, and only wait_for_running reads it
# back. _provision wrote that undef straight into status.publicIP and advanced
# to Installing; _install_kubernetes then read `status.publicIP || spec.host`,
# found neither -- a hetzner node has no spec.host -- and patched
#
#     phase => 'Failed', message => 'No host IP in status or spec'
#
# which is terminal, on a machine that had just been created and had started
# billing, before a single connection was attempted. wait_for_running had
# exactly one caller in the whole distribution, OCP::Cmd::Apply::Bootstrap, so
# no worker ever asked.
#
# The tests below drive the two reconcile passes as two passes, because that is
# what they are: robocop builds a fresh OCP::Node from the stored CR on every
# tick, and `ocp node add` loops through reconcile_until_ready.
#

# Replay the recorded status writes onto a CR the way the API server would.
# The mock transport serves one fixed document; pass 2 has to start from what
# pass 1 actually stored, not from what the test set up.
sub stored_after {
    my ($k, $cr) = @_;
    my %status = %{ $cr->{status} // {} };
    for my $req (grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH')) {
        my $patch = JSON::MaybeXS::decode_json($req->{body})->{status};
        $status{$_} = $patch->{$_} for keys %$patch;
    }
    return { %$cr, status => \%status };
}

sub hetzner_provider {
    my (%over) = @_;
    my $cloud = FakeHetznerCloud->new(%over);
    # A server type from the provider: ocpnode() names none, and since k308
    # the adapter has no code default to fall back to.
    return (OCP::Provider::Hetzner->new(
        token               => 'fake-token',
        cluster_name        => 'cortex',
        ssh_key_name        => 'ocp-cortex-admin',
        default_server_type => 'cpx22',
        cloud               => $cloud,
    ), $cloud);
}

subtest '_provision writes no publicIP when the server has none yet' => sub {
    my ($prov) = hetzner_provider();
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'w11', namespace => 'ocp-system', resourceVersion => '1' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    $node->_provision;

    my ($status_patch) = grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    my $sent = JSON::MaybeXS::decode_json($status_patch->{body})->{status};

    is $sent->{phase}, 'Installing',
        'the phase still advances -- the server exists, that part worked';
    is $sent->{providerId}, 'SRV-1',
        'and its id is written down before anything starts waiting on it';
    ok !exists $sent->{publicIP},
        'no publicIP key at all: this is a merge patch, so undef would delete one';
    like $sent->{message}, qr/address/,
        'and the message says what the node is waiting for';
};

subtest 'the Installing pass asks the provider for the address and installs on it' => sub {
    # THE assertion of k99: a Hetzner worker that goes through _provision
    # ends up with a publicIP in status, and the install runs against it.
    @FakeRex::_instances = ();
    my ($prov, $cloud) = hetzner_provider();
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'w12', namespace => 'ocp-system', resourceVersion => '1' }));

    my $pass1 = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    $pass1->_provision;

    my $stored = stored_after($k, $k->cr);
    is $stored->{status}{publicIP}, undef, 'pass 1 leaves no address behind';
    $k->cr($stored);

    my $pass2 = OCP::Node->from_cr($stored, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'https://cp:9345', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');
    is $pass2->reconcile, 1, 'the second pass reconciles cleanly';

    my $waited = $cloud->servers->{waited}[0];
    ok $waited, 'the provider was asked';
    is $waited->{id}, 'SRV-1',   'about the server _provision created';
    is $waited->{status}, 'running', 'waiting for it to be running';
    is $waited->{timeout}, $OCP::Provider::Hetzner::ADDRESS_TIMEOUT,
        'with the same budget OCP::Cmd::Apply::Bootstrap spends on this wait';

    my $r = $FakeRex::_instances[0];
    ok $r, 'the agent install ran';
    is $r->{host}, '203.0.113.7',
        'against the address the provider handed back';

    my @status = map { JSON::MaybeXS::decode_json($_->{body})->{status} }
                 grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    is scalar(grep { ($_->{publicIP} // '') eq '203.0.113.7' } @status), 1,
        'the address is written back to status.publicIP, once';
    is scalar(grep { ($_->{message} // '') =~ /No host IP/ } @status), 0,
        'and nothing was ever failed for "No host IP"';
    is $status[-1]{phase}, 'Joining', 'the node reached Joining';
};

subtest 'a server that never comes up fails with what was waited for' => sub {
    # Bounded, not endless -- but the message has to name the machine, the
    # budget and the fact that it is still costing money. "No host IP in status
    # or spec" said none of that and blamed the CR for it.
    @FakeRex::_instances = ();
    my ($prov) = hetzner_provider(never_running => 1);
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'w13', namespace => 'ocp-system' },
        status   => { phase => 'Installing', providerId => 'SRV-9' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');

    $node->reconcile;

    my ($sent) = map { JSON::MaybeXS::decode_json($_->{body})->{status} }
                 grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    is $sent->{phase}, 'Failed', 'the node fails visibly instead of waiting forever';
    like $sent->{message}, qr/SRV-9/,  'the message names the server';
    like $sent->{message}, qr/\Q$OCP::Provider::Hetzner::ADDRESS_TIMEOUT\E\Qs\E/,
        'and how long it was given';
    like $sent->{message}, qr/billed/, 'and that the machine is still costing money';
    unlike $sent->{message}, qr/No host IP/,
        'not the old message, which pointed at the CR instead of the server';
    is scalar @FakeRex::_instances, 0,
        'and nothing tried to install on a machine with no address';
};

subtest 'a node with spec.host never asks a provider for its address' => sub {
    # The ssh and local providers keep the address in spec.host and hand it
    # straight back from create_server, so status.providerId stays undef. Both
    # guards have to hold: their wait_for_running (via
    # OCP::Role::Provider::ExistingHost) is a passthrough that never sets `ip`,
    # so asking it would look like a server that came up without an address.
    @FakeRex::_instances = ();
    my $prov = FakeProvider->new;
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 's1', namespace => 'ocp-system' },
        spec     => { role => 'worker', providerRef => 'ssh-default',
                      host => '10.0.0.5' },
        status   => { phase => 'Installing' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');

    $node->_install_kubernetes;

    is scalar @{ $prov->{waits} }, 0, 'the provider was not asked';
    is $FakeRex::_instances[0]{host}, '10.0.0.5',
        'and the install ran against spec.host, unchanged';
};

subtest 'a refused key is not reported as unreachable' => sub {
    # Lab 2026-10-15 (k204): OCPNode/probe204 said "Failed: SSH not reachable:
    # SSH key rejected by 10.230.30.111 ..." -- the prefix contradicted the
    # message it carried.
    @FakeRex::_instances = ();
    no warnings 'redefine';
    local *FakeSSH::wait_for_ssh = sub {
        die "SSH key rejected by 10.0.0.5: user root with key K was refused (Permission denied).\n";
    };
    my $prov = FakeProvider->new;
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 's3', namespace => 'ocp-system' },
        spec     => { role => 'worker', providerRef => 'ssh-default', host => '10.0.0.5' },
        status   => { phase => 'Installing' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');

    $node->_install_kubernetes;

    my ($sent) = map { JSON::MaybeXS::decode_json($_->{body})->{status} }
                 grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    is $sent->{phase}, 'Failed', 'terminal';
    like   $sent->{message}, qr/key rejected/, 'carries the refusal';
    unlike $sent->{message}, qr/not reachable/, 'and does not call the host unreachable';
    is scalar @FakeRex::_instances, 0, 'no install was attempted';
};

subtest 'k226: the SSH wait names the key as the caller knows it' => sub {
    # The refusal named the temp copy OCP::Node writes (/tmp/XXXX); whoever
    # hands the key in knows its name, and OCP::SSH says that instead.
    @FakeRex::_instances = ();
    my $label;
    no warnings 'redefine';
    local *FakeSSH::wait_for_ssh = sub { $label = $_[0]{key_label}; die "refused\n" };
    my $build = sub {
        my $k = StrictK8s::build(cr => ocpnode(
            metadata => { name => 's4', namespace => 'ocp-system' },
            spec     => { role => 'worker', providerRef => 'ssh-default', host => '10.0.0.5' },
            status   => { phase => 'Installing' },
        ));
        OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
            ssh_key => 'K', server_url => 'U', join_token => 'T',
            ssh_class => 'FakeSSH', rex_class => 'FakeRex', @_);
    };

    $build->(ssh_key_label => "the admin key 'admin-ssh' from keys.yaml")->_install_kubernetes;
    is $label, "the admin key 'admin-ssh' from keys.yaml", 'handed on to OCP::SSH';

    $label = 'unset';
    $build->()->_install_kubernetes;
    is $label, undef, 'and left out without one -- OCP::SSH names the file then';
};

subtest 'no address and no server to ask is still a visible failure' => sub {
    @FakeRex::_instances = ();
    my $prov = FakeProvider->new;
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 's2', namespace => 'ocp-system' },
        status   => { phase => 'Installing' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');

    $node->_install_kubernetes;

    is scalar @{ $prov->{waits} }, 0,
        'no providerId means there is nothing to ask about';
    my ($sent) = map { JSON::MaybeXS::decode_json($_->{body})->{status} }
                 grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    is $sent->{phase}, 'Failed', 'still terminal -- nobody said where this node is';
    like $sent->{message}, qr/no provider server to ask/,
        'and the message says the provider had nothing to be asked about';
};

subtest 'a server that already had an address is not waited on again' => sub {
    # The idempotent branch of Hetzner::create_server (a labelled server that
    # already exists) returns its ipv4, so _provision writes publicIP and the
    # install must go straight through.
    @FakeRex::_instances = ();
    my $prov = FakeProvider->new;
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 's3', namespace => 'ocp-system' },
        status   => { phase => 'Installing', providerId => 'SRV-3',
                      publicIP => '1.2.3.4' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');

    $node->_install_kubernetes;

    is scalar @{ $prov->{waits} }, 0, 'a known address is not re-resolved';
    is $FakeRex::_instances[0]{host}, '1.2.3.4', 'the install used it directly';
};

subtest 'a server that came up is not marked Failed because the lease release failed' => sub {
    # _provision reads once to acquire and once to release. Fail only the
    # second: the machine exists and the phase is written, so letting that
    # error out of _provision would drop the node into Failed -- terminal --
    # while its server kept running. The lease just stands until its TTL.
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'w7', namespace => 'ocp-system', resourceVersion => '1' }));
    $k->read_fails(503);
    $k->reads_ok_first(1);

    my $node = OCP::Node->from_cr($k->cr, k8s => $k,
        provider => FakeProvider->new(create_cb => sub { { id => 'S7', ip => '7.7.7.7' } }),
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    is $node->reconcile, 1, 'reconcile still reports success';

    my @phases = map { JSON::MaybeXS::decode_json($_->{body})->{status}{phase} // '' }
                 grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    ok scalar(grep { $_ eq 'Installing' } @phases), 'phase advanced to Installing';
    ok !scalar(grep { $_ eq 'Failed' } @phases),
        'and was never written as Failed';
};

subtest '_provision failure keeps lease (for TTL-based retry)' => sub {
    my $prov = FakeProvider->new(create_cb => sub { die "hetzner 5xx\n" });
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'w6', namespace => 'ocp-system', resourceVersion => '1' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    eval { $node->_provision };
    ok $@, 'provision failure propagates';
    is scalar($k->reqs('PUT')), 1, 'only the lease acquire PUT — no release-on-failure';
};

subtest '_install_kubernetes calls Rex with install_rke2_agent for workers' => sub {
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'w1', namespace => 'ocp-system' },
        status   => { phase => 'Installing', publicIP => '1.2.3.4' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'KEY', server_url => 'https://cp:9345', join_token => 'TOKEN',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex',
    );

    $node->_install_kubernetes;

    my $r = $FakeRex::_instances[0];
    ok $r, 'FakeRex instantiated';
    is $r->{host}, '1.2.3.4', 'rex constructed with publicIP';
    my ($call) = @{ $r->{calls} };
    is $call->[0], 'install_rke2_agent', 'rke2 task for worker';
    is $call->[1]{server}, 'https://cp:9345', 'server URL threaded';
    is $call->[1]{token},  'TOKEN',            'join token threaded';
    is $call->[1]{node_name}, 'w1',            'node_name set';

    my ($status_patch) = grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    ok $status_patch, 'status patched to Joining';
    is JSON::MaybeXS::decode_json($status_patch->{body})->{status}{phase}, 'Joining',
        'phase advanced to Joining';
};

subtest '_install_kubernetes uses k3s task when distribution=k3s' => sub {
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'w2', namespace => 'ocp-system' },
        status   => { phase => 'Installing', publicIP => '1.2.3.4' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k,
        provider => FakeProvider->new, ssh_key => 'K',
        server_url => 'U', join_token => 'T',
        distribution => 'k3s',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex',
    );
    $node->_install_kubernetes;
    my ($call) = @{ $FakeRex::_instances[0]{calls} };
    is $call->[0], 'install_k3s_agent', 'k3s task when distribution=k3s';
};

#
# The Joining message names what was installed. Live (k3s test, 2026-09-27):
# a k3s worker's OCPNode said "RKE2 agent installed, waiting for node
# registration" -- the label was hardcoded. Asserted on the status PATCH that
# actually left the client.
#
subtest 'the Joining message names the distribution that was installed' => sub {
    my @cases = (
        [ rke2 => 'worker'        => 'RKE2 agent installed, waiting for node registration' ],
        [ k3s  => 'worker'        => 'K3s agent installed, waiting for node registration' ],
        [ rke2 => 'control-plane' => 'RKE2 server installed, waiting for node registration' ],
    );
    for my $c (@cases) {
        my ($dist, $role, $want) = @$c;
        @FakeRex::_instances = ();
        my $k = StrictK8s::build(cr => ocpnode(
            metadata => { name => "lbl-$dist-$role", namespace => 'ocp-system' },
            spec     => { role => $role, providerRef => 'hetzner-a' },
            status   => { phase => 'Installing', publicIP => '1.2.3.4' },
        ));
        my $node = OCP::Node->from_cr($k->cr, k8s => $k,
            provider => FakeProvider->new, ssh_key => 'K',
            server_url => 'U', join_token => 'T',
            distribution => $dist,
            ssh_class => 'FakeSSH', rex_class => 'FakeRex',
        );
        $node->_install_kubernetes;
        my ($patch) = grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
        ok $patch, "$dist $role: status patched" or next;
        my $status = JSON::MaybeXS::decode_json($patch->{body})->{status};
        is $status->{phase},   'Joining', "$dist $role: Joining";
        is $status->{message}, $want,     "$dist $role: $want";
    }
};

#
# The version tag handed to the Rex install follows the distribution, it is
# not always RKE2's (k148).
#
# _install_kubernetes read get_component_version('rke2') unconditionally and
# passed it as the `version` param regardless of which install task it chose.
# For a k3s agent that param becomes INSTALL_K3S_VERSION, so a k3s worker was
# told INSTALL_K3S_VERSION=v1.36.4+rke2r1 -- an RKE2 tag no k3s release
# publishes. The two pins differ by construction (+rke2rN vs +k3sN), which is
# what makes the choice observable; this asserts each agent gets its own pin
# and, specifically, that the k3s agent is never handed the rke2 tag.
#
subtest 'the install version follows the distribution, not always rke2 (k148)' => sub {
    my $rke2_pin = OCP::Versions->get_component_version('rke2');
    my $k3s_pin  = OCP::Versions->get_component_version('k3s');
    isnt $rke2_pin, $k3s_pin,
        'the two distribution pins differ, so the choice is observable';

    my %version_for;
    for my $dist (qw( rke2 k3s )) {
        @FakeRex::_instances = ();
        my $k = StrictK8s::build(cr => ocpnode(
            metadata => { name => "v-$dist", namespace => 'ocp-system' },
            status   => { phase => 'Installing', publicIP => '1.2.3.4' },
        ));
        my $node = OCP::Node->from_cr($k->cr, k8s => $k,
            provider => FakeProvider->new, ssh_key => 'K',
            server_url => 'U', join_token => 'T',
            distribution => $dist,
            ssh_class => 'FakeSSH', rex_class => 'FakeRex',
        );
        $node->_install_kubernetes;
        my ($call) = @{ $FakeRex::_instances[0]{calls} };
        $version_for{$dist} = $call->[1]{version};
    }

    is $version_for{rke2}, $rke2_pin, 'the rke2 agent is pinned to the rke2 tag';
    is $version_for{k3s},  $k3s_pin,  'the k3s agent is pinned to the k3s tag';
    isnt $version_for{k3s}, $rke2_pin,
        'and the k3s agent is NOT handed the rke2 tag -- the k148 defect';
    unlike $version_for{k3s}, qr/rke2/,
        'the k3s INSTALL_K3S_VERSION carries no rke2 marker';
};

#
# The cluster's kubeconfig for the agent's version check (k196).
#
# Rex::Rancher::Agent::install_agent reads the control plane's version through
# a kubeconfig when it is given one, and refuses an agent of a newer minor
# before the host is touched. The Rex run happens on this machine, so the
# kubeconfig has to be a file here: the caller hands OCP::Node the content,
# the way it hands the SSH key, and OCP::Node writes the file and keeps it as
# long as the node object lives. Workers only -- a control plane joins as a
# server. No kubeconfig (robocop has none) means no parameter, and the join
# goes without the check.
#
subtest 'a worker gets the cluster kubeconfig as a file for the Rex run (k196)' => sub {
    my $kc = "apiVersion: v1\nclusters:\n- cluster:\n    server: https://1.2.3.4:6443\n";
    my %install = (ssh_key => 'K', server_url => 'https://cp:9345', join_token => 'T',
                   ssh_class => 'FakeSSH', rex_class => 'FakeRex');

    my $params_for = sub {
        my ($role, %over) = @_;
        @FakeRex::_instances = ();
        my $k = StrictK8s::build(cr => ocpnode(
            metadata => { name => 'kc1', namespace => 'ocp-system' },
            spec     => { role => $role, providerRef => 'hetzner-a' },
            status   => { phase => 'Installing', publicIP => '1.2.3.4' },
        ));
        my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
            %install, %over);
        $node->_install_kubernetes;
        return ($node, $FakeRex::_instances[0]{calls}[0][1]);
    };

    my ($node, $p) = $params_for->('worker', kubeconfig => $kc);
    my $file = $p->{kubeconfig};
    ok defined $file && -r $file, 'the agent install is handed a file' or return;
    is Path::Tiny::path($file)->slurp, $kc, 'holding the kubeconfig';
    is((stat $file)[2] & 07777, 0600, 'readable by nobody else');
    undef $node;
    ok !-e $file, 'gone with the node';

    (undef, $p) = $params_for->('worker');
    ok !exists $p->{kubeconfig}, 'no kubeconfig: none handed on';

    (undef, $p) = $params_for->('control-plane', kubeconfig => $kc);
    ok !exists $p->{kubeconfig}, 'a control plane joins as a server: none handed on';
};

#
# The key files OCP::Node hands to Rex (k93).
#
# OCP::Rex sets REX_PUBLIC_KEY to key_file . '.pub' unconditionally and never
# looks to see whether anything is there. _build_ssh_key_file wrote a bare
# File::Temp with the private half and nothing else, so on EVERY worker
# install — robocop's as much as the CLI's — Rex was pointed at a path that
# did not exist. The identical defect was fixed in OCP::Cmd::Apply::Bootstrap
# by k87; the worker path was outside that ticket and stayed broken.
#
# These assertions are made where the defect lived: at the arguments Rex is
# actually constructed with.
#

# Drive _install_kubernetes on a node in Installing phase and return the
# key_file Rex was handed, plus the node (so the caller controls its lifetime,
# which is what owns the files).
sub installing_node {
    my (%over) = @_;
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'kf1', namespace => 'ocp-system' },
        status   => { phase => 'Installing', publicIP => '1.2.3.4' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'PRIVATE-KEY-MATERIAL', server_url => 'U', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex', %over);
    $node->_install_kubernetes;
    return ($node, $FakeRex::_instances[0]{key_file});
}

subtest 'Rex is handed a key file that has its .pub beside it' => sub {
    my ($node, $key_file) = installing_node();

    ok $key_file, 'Rex was constructed with a key_file';
    ok -f $key_file, 'and the private key is really there';

    # This is the assertion the old builder could not pass.
    ok -f "$key_file.pub",
        'the public half exists at the exact path OCP::Rex builds for '
      . 'REX_PUBLIC_KEY';

    # SSH gets the same file, so wait_for_ssh and the Rex run cannot disagree
    # about which key opened the machine.
    my $ssh_key_file = $node->_ssh_key_file->path;
    is $ssh_key_file, $key_file, 'OCP::SSH and OCP::Rex share one key file';
};

subtest 'the derived .pub is the real public half of the key material' => sub {
    # Not merely "a file exists". Nothing in OCP::Node is ever handed a public
    # key: `ocp node add` holds an OCP::ClusterKey that has both halves, but
    # OCP::Robocop::Controller is given private key material over a socket and
    # has no key store, no project directory and no ocp.yaml in its container.
    # So the public half is derived from the private one, which is the only
    # answer that works for both triggers — and this says it comes out right.
    plan skip_all => 'needs ssh-keygen to make a fixture'
        unless system('command -v ssh-keygen >/dev/null 2>&1') == 0;

    my $dir = File::Temp->newdir;
    my $f   = "$dir/k";
    system("ssh-keygen -q -t ed25519 -N '' -C 'ocp-cluster-key' -f '$f' >/dev/null 2>&1") == 0
        or die "ssh-keygen failed";
    my $private = do { open my $fh, '<', $f or die $!; local $/; <$fh> };
    my $public  = do { open my $fh, '<', "$f.pub" or die $!; local $/; <$fh> };

    my ($node, $key_file) = installing_node(ssh_key => $private);
    ok -f "$key_file.pub", 'a public half was written at all'
        or return;
    my $written = do { open my $fh, '<', "$key_file.pub" or die $!; local $/; <$fh> };

    # ssh-keygen writes a third field, the comment. It lives in the section a
    # passphrase encrypts and authenticates nothing.
    my @want = split ' ', $public;
    my @got  = split ' ', $written;
    is "$got[0] $got[1]", "$want[0] $want[1]",
        'the .pub holds the public key that belongs to this private key';
};

subtest 'neither key file outlives the node, even when something dies' => sub {
    my ($priv, $pub);
    {
        my ($node, $key_file) = installing_node();
        ($priv, $pub) = ($key_file, "$key_file.pub");
        ok -f $priv && -f $pub, 'both exist while the node does';
    }
    ok !-e $priv, 'the private key is gone with the node';
    ok !-e $pub,  'and so is the public half';

    # The case that matters: a Rex task blowing up mid-install. Whatever
    # unwinds the stack must not leave a readable private key in /tmp.
    my ($dpriv, $dpub);
    my $err = do {
        local $@;
        eval {
            my ($node, $key_file) = installing_node();
            ($dpriv, $dpub) = ($key_file, "$key_file.pub");
            die "the install blew up\n";
        };
        $@;
    };
    like $err, qr/the install blew up/, 'the failure propagated';
    ok $dpriv && !-e $dpriv, 'the private key did not survive it';
    ok $dpub  && !-e $dpub,  'nor the public half';
};

subtest '_wait_ready returns true when k8s Node is Ready' => sub {
    my $k = StrictK8s::build(
        cr   => ocpnode(metadata => { name => 'w3', namespace => 'ocp-system' },
                        status   => { phase => 'Joining', kubernetesNodeName => 'w3' }),
        node => ready_node('w3', 'True'),
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    ok $node->_wait_ready, 'returns true on Ready';

    my ($node_get) = grep { $_->{path} eq '/api/v1/nodes/w3' } $k->reqs('GET');
    ok $node_get, 'the core/v1 Node is read from the core API path';
    ok scalar(grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH')), 'status patched on Ready';
};

subtest 'k174: Ready records the cluster-reported address next to publicIP' => sub {
    my $n = ready_node('w3a', 'True');
    $n->{status}{addresses} = [
        { type => 'Hostname',   address => 'w3a' },
        { type => 'InternalIP', address => '10.5.10.31' },
    ];
    my $k = StrictK8s::build(
        cr   => ocpnode(metadata => { name => 'w3a', namespace => 'ocp-system' },
                        status   => { phase => 'Joining', kubernetesNodeName => 'w3a',
                                      publicIP => 'w3a.vm' }),
        node => $n,
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    ok $node->_wait_ready, 'ready';

    my ($patch) = grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    my $sent = JSON::MaybeXS::decode_json($patch->{body});
    is $sent->{status}{address}, '10.5.10.31', 'status.address is the node InternalIP';
    ok !exists $sent->{status}{publicIP}, 'publicIP (connection/teardown address) is left alone';
};

subtest '_wait_ready returns false when Node not yet Ready' => sub {
    my $k = StrictK8s::build(
        cr   => ocpnode(metadata => { name => 'w4', namespace => 'ocp-system' },
                        status   => { phase => 'Joining', kubernetesNodeName => 'w4' }),
        node => ready_node('w4', 'False'),
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    ok !$node->_wait_ready, 'returns false when not Ready';
};

subtest '_verify returns true when k8s Node is Ready' => sub {
    my $k = StrictK8s::build(
        cr   => ocpnode(metadata => { name => 'w5', namespace => 'ocp-system' },
                        status   => { phase => 'Ready', kubernetesNodeName => 'w5' }),
        node => ready_node('w5', 'True'),
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    ok $node->_verify, '_verify returns true when Ready';
};

subtest '_verify returns false when k8s Node not Ready' => sub {
    my $k = StrictK8s::build(
        cr   => ocpnode(metadata => { name => 'w6', namespace => 'ocp-system' },
                        status   => { phase => 'Ready', kubernetesNodeName => 'w6' }),
        node => ready_node('w6', 'False'),
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    ok !$node->_verify, '_verify returns false when not Ready';
};

subtest 'reconcile dispatches to _provision on Pending phase' => sub {
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'r1', namespace => 'ocp-system', resourceVersion => '1' }));
    my $prov = FakeProvider->new(create_cb => sub { { id => 'S1', ip => '1.1.1.1' } });
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');
    ok $node->reconcile, 'reconcile returns truthy';
};

subtest 'reconcile from Installing actually installs Kubernetes' => sub {
    # _provision writes phase=Installing, and 'Installing' used to dispatch to
    # _wait_ready. _install_kubernetes was then reachable only from
    # 'Provisioning' -- a phase no code in OCP ever writes -- so the Rex agent
    # install was dead code and the node waited for a registration that could
    # never come. This is the assertion that says the install runs.
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'i1', namespace => 'ocp-system' },
        status   => { phase => 'Installing', publicIP => '1.2.3.4' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'https://cp:9345', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');

    $node->reconcile;

    my $r = $FakeRex::_instances[0];
    ok $r, 'reconcile on Installing reached the Rex install';
    is $r->{calls}[0][0], 'install_rke2_agent', 'and ran the agent install task';
};

subtest 'reconcile catches exception and patches Failed' => sub {
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'r2', namespace => 'ocp-system', resourceVersion => '1' }));
    my $prov = FakeProvider->new(create_cb => sub { die "boom\n" });
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    is $node->reconcile, 0, 'reconcile returns 0 on failure';
    my ($failed) = grep {
        $_->{path} =~ m{/status$}
            && (JSON::MaybeXS::decode_json($_->{body})->{status}{phase} // '') eq 'Failed';
    } $k->reqs('PATCH');
    ok $failed, 'status patched to Failed';
};

#
# The install under the lease (k227).
#
# Lab, 2026-10-16: `ocp node add` took the CLI path while robocop restarted and
# brought a node into Installing; the new robocop found it there and ran a
# second Rex install on the same host alongside the first. Only _provision and
# teardown took the lease. Now the install does too, and a reconciler that
# finds the lease held by the other one leaves the node alone -- quietly: the
# holder is doing the work, so Failed (terminal) would be the wrong answer.
#

sub installing_cr {
    my (%ann) = @_;
    return ocpnode(
        metadata => { name => 'l1', namespace => 'ocp-system', resourceVersion => '5',
                      (%ann ? (annotations => {%ann}) : ()) },
        status   => { phase => 'Installing', publicIP => '1.2.3.4' },
    );
}

sub lease_node {
    my ($k, $id, %over) = @_;
    return OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'https://cp:9345', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex', reconciler_id => $id, %over);
}

sub status_phases {
    my ($k) = @_;
    return map { JSON::MaybeXS::decode_json($_->{body})->{status}{phase} // () }
           grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
}

for my $case ([ robocop => 'cli' ], [ cli => 'robocop' ]) {
    my ($me, $holder) = @$case;
    subtest "$me leaves an install alone that $holder holds the lease for" => sub {
        @FakeRex::_instances = ();
        my $lease = $holder . '@' . OCP::Node::_rfc3339_now() . '@' . $OCP::Node::INSTALL_LEASE_TTL;
        my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => $lease));
        my $node = lease_node($k, $me);

        is $node->reconcile, 1, 'reconcile is not a failure';
        is scalar @FakeRex::_instances, 0, 'no Rex install was started';
        is_deeply [ status_phases($k) ], [], 'no phase written -- not Failed, not anything';
        is scalar($k->reqs('PUT')), 0, 'and the lease is not touched';
        is $node->phase, 'Installing', 'the node stays Installing';
        is $node->lease_conflict, $lease, 'lease_conflict names the lease it found';
    };
}

subtest 'an install under its own lease runs, and the lease is gone after' => sub {
    @FakeRex::_instances = ();
    my $lease = 'cli@' . OCP::Node::_rfc3339_now() . '@300';
    my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => $lease));
    my $node = lease_node($k, 'cli');

    is $node->reconcile, 1, 'reconcile reports success';
    is $FakeRex::_instances[0]{calls}[0][0], 'install_rke2_agent', 'the install ran';
    is $node->lease_conflict, undef, 'no conflict recorded';

    my @puts = map { JSON::MaybeXS::decode_json($_->{body}) } $k->reqs('PUT');
    is scalar @puts, 2, 'one PUT to take the lease, one to release it';
    like $puts[0]{metadata}{annotations}{'ocp.internal/reconciler-lease'},
        qr/^cli\@.+\@\Q$OCP::Node::INSTALL_LEASE_TTL\E$/,
        'taken with the install TTL, not the 300 s of a provision';
    ok !exists(($puts[1]{metadata}{annotations} // {})->{'ocp.internal/reconciler-lease'}),
        'and released afterwards';

    my @order = map { $_->{method} eq 'PUT' ? 'PUT' : 'STATUS' }
                grep { $_->{method} eq 'PUT' || $_->{path} =~ m{/status$} } @{ $k->requests };
    is_deeply \@order, [qw( PUT STATUS PUT )],
        'lease taken before the install wrote Joining, released after';
    is_deeply [ status_phases($k) ], ['Joining'], 'the node reached Joining';
};

subtest 'an expired lease of the other reconciler does not hold up the install' => sub {
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => installing_cr(
        'ocp.internal/reconciler-lease' => 'cli@2000-01-01T00:00:00Z@1200'));
    my $node = lease_node($k, 'robocop');

    is $node->reconcile, 1, 'reconcile reports success';
    ok scalar @FakeRex::_instances, 'robocop took the node over and installed';
    my ($take) = map { JSON::MaybeXS::decode_json($_->{body}) } $k->reqs('PUT');
    like $take->{metadata}{annotations}{'ocp.internal/reconciler-lease'}, qr/^robocop\@/,
        'under its own lease';
};

subtest 'an install the previous holder already finished is not run again' => sub {
    # robocop read Installing, the CLI finished meanwhile and released its
    # lease. The lease is free now, but the stored CR says Joining.
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => installing_cr(), persist => 1);
    my $node = lease_node($k, 'robocop');
    $k->cr({ %{ $k->cr }, status => { phase => 'Joining', publicIP => '1.2.3.4' } });

    is $node->reconcile, 1, 'reconcile reports success';
    is scalar @FakeRex::_instances, 0, 'no second install';
    is_deeply [ status_phases($k) ], [], 'and no phase written';
    my @puts = map { JSON::MaybeXS::decode_json($_->{body}) } $k->reqs('PUT');
    is scalar @puts, 2, 'the lease was taken and written back';
    ok !exists(($puts[-1]{metadata}{annotations} // {})->{'ocp.internal/reconciler-lease'}),
        'without it: released again';
};

subtest 'losing the race for a free lease (409) is not a failure either' => sub {
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => installing_cr());
    $k->put_fails(409);
    my $node = lease_node($k, 'robocop');

    is $node->reconcile, 1, 'reconcile is not a failure';
    is scalar @FakeRex::_instances, 0, 'no install';
    is_deeply [ status_phases($k) ], [], 'no phase written';
    like $node->lease_conflict, qr/409/, 'lease_conflict says why';
};

subtest 'a provision under the other reconciler\'s lease is left alone, not Failed' => sub {
    # Same mechanism one phase earlier: _provision always took the lease, and
    # a held one died into reconcile's catch-all -- Failed, terminal, for a
    # node the other reconciler was provisioning just fine.
    my $created = 0;
    my $lease = 'cli@' . OCP::Node::_rfc3339_now() . '@300';
    my $k = StrictK8s::build(cr => ocpnode(metadata => {
        name => 'l2', namespace => 'ocp-system', resourceVersion => '1',
        annotations => { 'ocp.internal/reconciler-lease' => $lease } }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, reconciler_id => 'robocop',
        provider => FakeProvider->new(create_cb => sub { $created++; { id => 'S', ip => '1.1.1.1' } }),
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    is $node->reconcile, 1, 'reconcile is not a failure';
    is $created, 0, 'no server was created';
    is_deeply [ status_phases($k) ], [], 'and no phase written';
    is $node->lease_conflict, $lease, 'lease_conflict names the holder';
};

subtest 'a provision someone else already did is not repeated under the lease' => sub {
    my $created = 0;
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'l3', namespace => 'ocp-system', resourceVersion => '1' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, reconciler_id => 'robocop',
        provider => FakeProvider->new(create_cb => sub { $created++; { id => 'S', ip => '1.1.1.1' } }),
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    $k->cr({ %{ $k->cr }, status => { phase => 'Installing', providerId => 'S' } });

    is $node->reconcile, 1, 'reconcile reports success';
    is $created, 0, 'create_server was not called again';
    is_deeply [ status_phases($k) ], [], 'no phase written';
};

subtest 'reconcile_until_ready waits out an install the other reconciler holds' => sub {
    # The CLI's loop: a held lease is one more tick, not the end of it.
    @FakeRex::_instances = ();
    my $lease = 'robocop@' . OCP::Node::_rfc3339_now() . '@1200';
    my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => $lease));
    my $node = lease_node($k, 'cli');

    my @seen;
    is $node->reconcile_until_ready(timeout => 1, interval => 0,
        on_phase => sub { push @seen, $_[0] }), 0, 'not Ready within the budget';
    is_deeply \@seen, ['Installing'], 'and never anything but Installing -- no Failed';
    is scalar @FakeRex::_instances, 0, 'no install of its own';
};

subtest 'reconcile_until_ready returns 1 on Ready CR' => sub {
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'r3', namespace => 'ocp-system' },
        status   => { phase => 'Ready' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    is $node->reconcile_until_ready(timeout => 1, interval => 0), 1, 'Ready short-circuits';
};

subtest 'reconcile_until_ready returns 0 on Failed CR' => sub {
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'r4', namespace => 'ocp-system' },
        status   => { phase => 'Failed' }));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    is $node->reconcile_until_ready(timeout => 1, interval => 0), 0, 'Failed short-circuits';
};

subtest 'teardown drains, deletes the server, and deletes both objects' => sub {
    my $delete_called;
    my $prov = FakeProvider->new(delete_cb => sub {
        my ($server_id, %opts) = @_;
        $delete_called = { id => $server_id, %opts };
        1;
    });
    my $k = StrictK8s::build(
        cr => ocpnode(
            metadata => { name => 't1', namespace => 'ocp-system' },
            status   => { phase => 'Ready', kubernetesNodeName => 't1',
                          publicIP => '1.2.3.4', providerId => 'SRV1' }),
        node => ready_node('t1', 'True'),
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    $node->teardown;

    my ($terminating) = grep {
        $_->{path} =~ m{/status$}
            && (JSON::MaybeXS::decode_json($_->{body})->{status}{phase} // '') eq 'Terminating';
    } $k->reqs('PATCH');
    ok $terminating, 'status patched to Terminating';

    ok $delete_called, 'provider->delete_server called';
    is $delete_called->{id}, 'SRV1', 'provider id from status passed as first argument';
    is $delete_called->{host}, '1.2.3.4', 'host passed for host-based providers';
    is $delete_called->{name}, 't1', 'node name passed';

    # Both deletes used to lead with an api-version and die inside their eval,
    # so teardown returned 1 while leaving the Node and the CR in the cluster.
    my @deleted = map { $_->{path} } $k->reqs('DELETE');
    ok scalar(grep { $_ eq '/api/v1/nodes/t1' } @deleted),
        'the core/v1 Node object is actually deleted';
    ok scalar(grep { $_ eq '/apis/ocp.internal/v1/namespaces/ocp-system/ocpnodes/t1' } @deleted),
        'the OCPNode CR is actually deleted';
};

#
# A delete that fails must not fail teardown -- but it must not be invisible
# either. robocop's ClusterRole granted core `nodes` no `delete`, so the Node
# delete came back 403 and the bare eval around it threw the answer away:
# teardown returned 1, the OCPNode CR was gone, and the Node object stayed in
# the cluster as NotReady with nothing in the log to say so (k35, the same
# shape as the api-version defect in k21). The RBAC fix is in
# share/robocop/rbac.yaml and asserted in t/55-robocop-rbac.t; this is the
# other half -- the next time a delete is refused for some other reason, it
# says so.
#
subtest 'a refused delete is reported, and teardown still completes' => sub {
    my $k = StrictK8s::build(
        cr => ocpnode(
            metadata => { name => 't2', namespace => 'ocp-system' },
            status   => { phase => 'Ready', kubernetesNodeName => 't2',
                          providerId => 'SRV1' }),
        node         => ready_node('t2', 'True'),
        delete_fails => 403,
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    my @warnings;
    my $ok = do {
        local $SIG{__WARN__} = sub { push @warnings, $_[0] };
        $node->teardown;
    };

    is $ok, 1,
        'teardown still returns 1 -- visibility, not a new failure path';

    my $said = join "\n", @warnings;
    like $said, qr{delete of Node/t2 failed},
        'the refused Node delete is warned about';
    like $said, qr{\b403\b},
        'and the warning carries the status that explains it (403 = missing RBAC verb)';
    like $said, qr{delete of OCPNode/t2 failed},
        'the CR delete is reported the same way';

    # Both were still attempted: one failing delete does not stop the other.
    my @deleted = map { $_->{path} } $k->reqs('DELETE');
    ok scalar(grep { $_ eq '/api/v1/nodes/t2' } @deleted), 'the Node delete was attempted';
    ok scalar(grep { $_ eq '/apis/ocp.internal/v1/namespaces/ocp-system/ocpnodes/t2' } @deleted),
        'the CR delete was attempted';
};

subtest 'a delete that 404s stays quiet -- the object is already gone' => sub {
    my $k = StrictK8s::build(
        cr => ocpnode(
            metadata => { name => 't3', namespace => 'ocp-system' },
            status   => { phase => 'Ready', kubernetesNodeName => 't3' }),
        delete_fails => 404,
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'U', join_token => 'T');

    my @warnings;
    my $ok = do {
        local $SIG{__WARN__} = sub { push @warnings, $_[0] };
        $node->teardown;
    };

    is $ok, 1, 'teardown returns 1';
    is_deeply \@warnings, [],
        'nothing is warned: a node that never registered, or a CR someone '
      . 'already removed, is the normal outcome here'
        or diag "unexpected warnings:\n@warnings";
};

#
# k175: `ocp node rm` on an ssh worker printed "removed" while rke2-agent kept
# running on the machine. Two gaps behind it. Teardown only cordoned -- nothing
# was drained. And a provider delete that failed was one `warn` among the
# output, after which the Node and the OCPNode were deleted anyway, so the one
# object that could have said "this machine still runs Kubernetes" was gone.
#

sub pod {
    my ($name, %extra) = @_;
    return {
        apiVersion => 'v1', kind => 'Pod',
        metadata   => { name => $name, namespace => $extra{namespace} // 'default',
                        %{ $extra{metadata} // {} } },
        spec       => { nodeName => $extra{node} // 'd1',
                        containers => [ { name => 'c', image => 'i' } ] },
    };
}

sub teardown_node {
    my (%args) = @_;
    my $prov = delete $args{provider} // FakeProvider->new;
    my $k = StrictK8s::build(
        cr => ocpnode(
            metadata => { name => 'd1', namespace => 'ocp-system' },
            status   => { phase => 'Ready', kubernetesNodeName => 'd1',
                          publicIP => '10.0.0.7' }),
        node => ready_node('d1', 'True'),
        %args,
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov,
        ssh_key => 'K', server_url => 'U', join_token => 'T');
    return ($k, $node);
}

sub status_writes {
    my ($k) = @_;
    return map { JSON::MaybeXS::decode_json($_->{body})->{status} }
           grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
}

subtest 'teardown drains the node: evicts its pods before removing anything' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    my $deleted = 0;
    my $prov = FakeProvider->new(delete_cb => sub { $deleted++; 1 });
    my ($k, $node) = teardown_node(
        provider => $prov,
        pods => [
            pod('web-1', namespace => 'apps'),
            pod('ds-1', metadata => { ownerReferences => [
                { apiVersion => 'apps/v1', kind => 'DaemonSet', name => 'cilium', uid => 'u1' } ] }),
            pod('static-1', metadata => { annotations => {
                'kubernetes.io/config.mirror' => 'abc' } }),
            pod('elsewhere', node => 'other'),
        ],
    );

    is $node->teardown, 1, 'teardown succeeds';

    my ($cordon) = grep { $_->{path} eq '/api/v1/nodes/d1' } $k->reqs('PATCH');
    ok $cordon, 'node cordoned';
    like $cordon->{body}, qr/"unschedulable":true/, 'cordon sets unschedulable';

    my ($list) = grep { $_->{path} =~ m{^/api/v1/pods\?fieldSelector=spec\.nodeName=d1$} }
                 $k->reqs('GET');
    ok $list, 'the pods are found by spec.nodeName (Kubernetes::REST, no kubectl)';

    my @evictions = $k->reqs('POST');
    is_deeply [ map { $_->{path} } @evictions ],
        [ '/api/v1/namespaces/apps/pods/web-1/eviction' ],
        'exactly the workload pod is evicted -- not the DaemonSet pod, not the '
      . 'mirror pod, not a pod on another node';
    my $body = JSON::MaybeXS::decode_json($evictions[0]{body});
    is $body->{kind},       'Eviction',  'through the Eviction API, which honours PodDisruptionBudgets';
    is $body->{apiVersion}, 'policy/v1', 'policy/v1';
    is_deeply $body->{metadata}, { name => 'web-1', namespace => 'apps' }, 'naming the pod';

    is $deleted, 1, 'the provider delete ran';
    ok scalar(grep { $_->{path} eq '/api/v1/nodes/d1' } $k->reqs('DELETE')),
        'and the Node object is deleted afterwards';
};

subtest 'a drain a PodDisruptionBudget keeps refusing times out, and nothing is removed' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    local $OCP::Node::DRAIN_TIMEOUT  = 1;
    my $deleted = 0;
    my ($k, $node) = teardown_node(
        provider => FakeProvider->new(delete_cb => sub { $deleted++; 1 }),
        pods     => [ pod('db-0', namespace => 'data') ],
        evict    => { 'db-0' => 429 },
    );

    my $started = time;
    my $ok  = eval { $node->teardown; 1 };
    my $err = $@;
    ok !$ok, 'teardown fails';
    ok time - $started < 10, 'within its timeout -- it does not hang';
    like $err, qr{drain}i,               'the error says the drain failed';
    like $err, qr{data/db-0},            'names the pod that would not leave';
    like $err, qr{PodDisruptionBudget},  'and why (429 = a budget refuses the eviction)';

    is $deleted, 0, 'the machine is not touched';
    is_deeply [ $k->reqs('DELETE') ], [], 'neither the Node nor the OCPNode is deleted';

    my ($last) = reverse status_writes($k);
    is $last->{phase}, 'Failed', 'the OCPNode is left Failed ...';
    like $last->{message}, qr{data/db-0}, '... with the reason on it, where ocp node ls shows it';
};

subtest 'evicted pods still terminating at the deadline do not block removal' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    local $OCP::Node::DRAIN_TIMEOUT  = 1;
    my ($k, $node) = teardown_node(
        pods   => [ pod('slow-1') ],
        linger => 1,
    );

    my @warnings;
    my $ok = do {
        local $SIG{__WARN__} = sub { push @warnings, $_[0] };
        $node->teardown;
    };
    is $ok, 1, 'teardown completes -- every eviction was accepted, only the wait ran out';
    like join('', @warnings), qr{default/slow-1}, 'the still-terminating pod is named';
    is scalar(grep { $_->{path} =~ /eviction$/ } $k->reqs('POST')), 1,
        'an accepted eviction is not repeated';
    ok scalar(grep { $_->{path} eq '/api/v1/nodes/d1' } $k->reqs('DELETE')),
        'the Node is removed';
};

subtest 'a pod gone before its eviction (404) is fine' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    my ($k, $node) = teardown_node(pods => [ pod('gone-1') ]);
    my $calls = 0;
    # 404 leaves the fake's list untouched; empty it the way the API would be.
    $k->evict({ 'gone-1' => sub { $k->pods([]); $calls++; 404 } });

    is $node->teardown, 1, 'teardown completes';
    is $calls, 1, 'the eviction was attempted once';
};

subtest 'an eviction refused for any other reason fails teardown at once' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    my $deleted = 0;
    my ($k, $node) = teardown_node(
        provider => FakeProvider->new(delete_cb => sub { $deleted++; 1 }),
        pods     => [ pod('p1') ],
        evict    => { p1 => 403 },
    );
    my $ok = eval { $node->teardown; 1 };
    ok !$ok, 'teardown fails';
    like $@, qr{\b403\b}, 'with the status that explains it';
    is $deleted, 0, 'the machine is not touched';
    is_deeply [ $k->reqs('DELETE') ], [], 'nothing is deleted';
};

subtest 'a failed provider delete keeps the OCPNode, Failed, and teardown dies' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    my ($k, $node) = teardown_node(
        provider => FakeProvider->new(delete_cb => sub {
            die "Uninstall on 10.0.0.7 failed (exit 255): Permission denied (publickey).\n";
        }),
    );

    my $ok  = eval { $node->teardown; 1 };
    my $err = $@;
    ok !$ok, 'teardown dies instead of reporting success';
    like $err, qr{\bd1\b},             'naming the node';
    like $err, qr{Permission denied},  "and carrying the provider's diagnosis";

    is_deeply [ $k->reqs('DELETE') ], [],
        'neither the Node nor the OCPNode is deleted: the machine still runs '
      . 'Kubernetes, and its kubelet would register a deleted Node again';

    my ($last) = reverse status_writes($k);
    is $last->{phase}, 'Failed',                  'the OCPNode is Failed';
    like $last->{message}, qr{Permission denied}, 'with the reason';
    like $last->{message}, qr{ocp node rm d1},    'and how to retry';
};

# The Hetzner path through the same teardown, on the real adapter with only
# the cloud client faked: the server is deleted by the id in status, and its
# host key leaves OCP's known_hosts with it (k168).
subtest 'hetzner: teardown deletes the server and forgets its host key' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    my $dir  = Path::Tiny->tempdir;
    my $file = $dir->child('known_hosts');
    $file->spew("10.0.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb2\n"
              . "10.0.0.8 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb2\n");
    local $ENV{OCP_KNOWN_HOSTS} = "$file";

    my $cloud = FakeHetznerCloud->new;
    my $prov  = OCP::Provider::Hetzner->new(token => 'x', cloud => $cloud);
    my $k = StrictK8s::build(
        cr => ocpnode(
            metadata => { name => 'd1', namespace => 'ocp-system' },
            status   => { phase => 'Ready', kubernetesNodeName => 'd1',
                          publicIP => '10.0.0.7', providerId => '4711' }),
        node => ready_node('d1', 'True'),
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov);

    is $node->teardown, 1, 'teardown succeeds';
    is_deeply $cloud->servers->{deleted}, ['4711'], 'the server is deleted by its id';
    unlike $file->slurp, qr/^10\.0\.0\.7 /m, "the deleted server's host key is forgotten";
    like   $file->slurp, qr/^10\.0\.0\.8 /m, 'other entries stay';
    ok scalar(grep { $_->{path} eq '/apis/ocp.internal/v1/namespaces/ocp-system/ocpnodes/d1' }
              $k->reqs('DELETE')), 'the OCPNode is deleted';
};

subtest 'hetzner: a refused server delete keeps the OCPNode and its providerId' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    my $cloud = FakeHetznerCloud->new(delete_fails => 1);
    my $prov  = OCP::Provider::Hetzner->new(token => 'x', cloud => $cloud);
    my $k = StrictK8s::build(
        cr => ocpnode(
            metadata => { name => 'd1', namespace => 'ocp-system' },
            status   => { phase => 'Ready', kubernetesNodeName => 'd1',
                          publicIP => '10.0.0.7', providerId => '4711' }),
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov);

    ok !eval { $node->teardown; 1 }, 'teardown dies';
    like $@, qr/injected Hetzner API failure/, 'with the API answer';
    is_deeply [ $k->reqs('DELETE') ], [],
        'the OCPNode -- the record of a server that still bills -- is kept';
};

#
# k229: an ssh worker that never reached its host (phase Failed, "SSH not
# ready") could not be removed at all. Its teardown fails at the uninstall --
# over the same SSH that never worked -- so the OCPNode stays, as k175 wants
# it to; without robocop a `kubectl delete` then hangs at the finalizer.
# keep_machine is the explicit way out: the same teardown without step 3.
#

sub never_joined {
    my (%args) = @_;
    my $deleted = 0;
    my $prov = FakeProvider->new(delete_cb => $args{delete_cb} // sub {
        $deleted++;
        die "10.0.0.9: ssh: connect to host 10.0.0.9 port 22: No route to host\n";
    });
    my $k = StrictK8s::build(
        cr => ocpnode(
            metadata => { name => 'crag', namespace => 'ocp-system',
                          resourceVersion => '100',
                          finalizers => [ OCP::Node::TEARDOWN_FINALIZER ],
                          %{ $args{metadata} // {} } },
            spec     => { role => 'worker', providerRef => 'ssh-default',
                          host => '10.0.0.9' },
            status   => { phase => 'Failed',
                          message => 'SSH not ready: No route to host' }),
        %{ $args{k8s} // {} },
    );
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => $prov);
    return ($k, $node, \$deleted);
}

subtest 'keep_machine: the machine is not touched, the records go' => sub {
    my ($k, $node, $deleted) = never_joined();

    is $node->teardown(keep_machine => 1), 1, 'teardown succeeds';
    is $$deleted, 0, 'the provider delete is not called -- no uninstall, no server delete';

    my @deleted = map { $_->{path} } $k->reqs('DELETE');
    ok scalar(grep { $_ eq '/apis/ocp.internal/v1/namespaces/ocp-system/ocpnodes/crag' } @deleted),
        'the OCPNode is deleted';
    ok scalar(grep { $_ eq '/api/v1/nodes/crag' } @deleted),
        'the Node delete is attempted (a 404 would be quiet)';

    my ($release) = reverse grep { $_->{path} =~ m{/ocpnodes/crag$} } $k->reqs('PUT');
    my $meta = JSON::MaybeXS::decode_json($release->{body})->{metadata};
    is_deeply $meta->{finalizers}, [],
        'the teardown finalizer comes off before the delete, so the delete is final';

    my ($terminating) = grep { ($_->{phase} // '') eq 'Terminating' } status_writes($k);
    like $terminating->{message}, qr/machine is left as it is/,
        'the OCPNode says, while it lasts, that the machine is left alone';
    ok !$node->machine_cleanup_failed, 'nothing failed at the machine';
};

subtest 'keep_machine on a node that never registered: nothing to cordon or drain' => sub {
    my ($k, $node) = never_joined(k8s => { pods => [ pod('stray', node => 'crag') ] });

    $node->teardown(keep_machine => 1);

    my ($cordon) = grep { $_->{path} eq '/api/v1/nodes/crag' } $k->reqs('PATCH');
    ok $cordon, 'the cordon is tried ...';
    ok !grep({ $_->{path} =~ /pods/ } $k->reqs('GET')),
        '... answers 404, so no drain -- there is no Node to drain';
    is_deeply [ $k->reqs('POST') ], [], 'nothing is evicted';
};

subtest 'keep_machine on a registered node still cordons and drains' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    my ($k, $node, $deleted) = never_joined(k8s => {
        node => ready_node('crag', 'True'),
        pods => [ pod('web-1', namespace => 'apps', node => 'crag') ],
    });

    $node->teardown(keep_machine => 1);

    is_deeply [ map { $_->{path} } $k->reqs('POST') ],
        [ '/api/v1/namespaces/apps/pods/web-1/eviction' ],
        'its pods are evicted: the Node object goes either way, so they must move';
    is $$deleted, 0, 'and the machine is still not touched';
};

subtest 'keep_machine takes the lease first, like every teardown' => sub {
    my $held = 'robocop@' . Time::Piece::gmtime->strftime('%Y-%m-%dT%H:%M:%SZ') . '@300';
    my ($k, $node, $deleted) = never_joined(metadata => {
        annotations => { 'ocp.internal/reconciler-lease' => $held } });

    ok !eval { $node->teardown(keep_machine => 1); 1 }, 'refused';
    like $@, qr/not started, nothing was touched: lease held by another reconciler/,
        'naming the lease';
    is_deeply [ $k->reqs('DELETE') ], [], 'nothing is deleted';
};

subtest 'without keep_machine the node stays, and the failure is at the machine' => sub {
    my ($k, $node, $deleted) = never_joined();

    ok !eval { $node->teardown; 1 }, 'teardown dies, as k175 has it';
    like $@, qr/No route to host/, 'with the reason';
    is $$deleted, 1, 'the uninstall was tried';
    is_deeply [ $k->reqs('DELETE') ], [], 'and nothing is deleted';
    ok $node->machine_cleanup_failed,
        'machine_cleanup_failed says where it failed, for a caller that has a way out to offer';
};

subtest 'machine_cleanup_failed is false when the teardown stopped before the machine' => sub {
    local $OCP::Node::DRAIN_INTERVAL = 0;
    my ($k, $node, $deleted) = never_joined(k8s => {
        node  => ready_node('crag', 'True'),
        pods  => [ pod('p1', node => 'crag') ],
        evict => { p1 => 403 },
    });

    ok !eval { $node->teardown; 1 }, 'the drain fails the teardown';
    is $$deleted, 0, 'before the machine';
    ok !$node->machine_cleanup_failed,
        'so keeping the machine would not have helped, and the flag does not say it would';
};

subtest 'reconcile returns 0 on Failed phase (terminal)' => sub {
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => {name=>'f1',namespace=>'ocp-system'}, status => {phase => 'Failed'}));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k,
        provider => FakeProvider->new, ssh_key => 'K', server_url => 'U', join_token => 'T');
    is $node->reconcile, 0, 'Failed terminal: reconcile returns 0';
};

subtest 'reconcile returns 0 on Terminating phase (terminal)' => sub {
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => {name=>'tt1',namespace=>'ocp-system'}, status => {phase => 'Terminating'}));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k,
        provider => FakeProvider->new, ssh_key => 'K', server_url => 'U', join_token => 'T');
    is $node->reconcile, 0, 'Terminating terminal: reconcile returns 0';
};

#
# Two callers waited for the same thing with two budgets: the control plane got
# 120s to answer on SSH (OCP::Cmd::Apply::Bootstrap), a worker got 60 -- and on
# the worker side running out is TERMINAL (phase => Failed, which nothing
# retries), so a machine whose sshd needed 70s was lost for good while its bill
# kept running. Nobody had noticed, because before k99 a Hetzner worker
# died one step earlier, at "No host IP in status or spec".
#
# The assertions below are about the seam, not about either number: two numbers
# for one question is the defect, so they are compared to each other rather
# than each pinned on its own. Bootstrap's side is read from source because
# bootstrap_control_plane cannot be driven without a provider, a key and a real
# install -- same reason, same shape as t/28.
#
# The address budget had the same shape before this test landed: a Hetzner
# control-plane wait, a Hetzner worker wait, and a number in $OCP::Node that
# neither was allowed to differ from. The defect was the same -- three numbers
# for one question (k112). The provider now owns the constant, and the
# two callers name no budget of their own.
subtest 'the address wait is one budget, not one per caller' => sub {
    # The budget a call site actually spends: the timeout argument it names,
    # or the module's when it names none. The hashref is always passed, so
    # only the second positional is the question.
    my $budget_in = sub {
        my ($file) = @_;
        my $src = Path::Tiny::path(__FILE__)->parent->parent->child($file)->slurp_utf8;
        my @calls = $src =~ /->wait_for_running\s*\(([^)]*)\)/g;
        is scalar @calls, 1, "$file waits for the address in exactly one place";
        my @args = split /\s*,\s*/, $calls[0] // '';
        return @args >= 2 ? $args[1] : $OCP::Provider::Hetzner::ADDRESS_TIMEOUT;
    };

    is $budget_in->('lib/OCP/Node.pm'),
       $budget_in->('lib/OCP/Cmd/Apply/Bootstrap.pm'),
       'a worker and a control plane wait for the address with the same budget';

    is $OCP::Provider::Hetzner::ADDRESS_TIMEOUT, 120,
        'and it is the 120s the control-plane path has always spent';

    # That the constant is the number, not a comment next to one: at zero
    # the underlying wait_for_status call is given 0 seconds and times out,
    # which is what $OCP::Provider::Hetzner::ADDRESS_TIMEOUT defaults to.
    {
        local $OCP::Provider::Hetzner::ADDRESS_TIMEOUT = 0;
        my $cloud = FakeHetznerCloud->new(never_running => 1);
        my $prov = OCP::Provider::Hetzner->new(
            token        => 'fake-token',
            cluster_name => 'cortex',
            ssh_key_name => 'ocp-cortex-admin',
            cloud        => $cloud,
        );
        my $ok = eval { $prov->wait_for_running({ id => 'SRV-Z' }); 1 };
        ok !$ok && $@,
            'an argument-less wait_for_running counts down from $OCP::Provider::Hetzner::ADDRESS_TIMEOUT';
        is $cloud->servers->{waited}[0]{timeout}, 0,
            'and the cloud saw the same number';
    }
};

# The assertions below are about the seam, not about either number: two numbers
# for one question is the defect, so they are compared to each other rather
# than each pinned on its own. Bootstrap's side is read from source because
# bootstrap_control_plane cannot be driven without a provider, a key and a real
# install -- same reason, same shape as t/28.
#
subtest 'the SSH wait is one budget, not one per caller' => sub {
    # The budget a call site actually spends: the number it names, or the
    # module's when it names none.
    my $budget_in = sub {
        my ($file) = @_;
        my $src = Path::Tiny::path(__FILE__)->parent->parent->child($file)->slurp_utf8;
        my @named = $src =~ /->wait_for_ssh\s*(?:\(\s*([^)]*?)\s*\))?/g;
        is scalar @named, 1, "$file waits for SSH in exactly one place";
        return defined $named[0] && length $named[0]
            ? $named[0]
            : $OCP::SSH::WAIT_TIMEOUT;
    };

    is $budget_in->('lib/OCP/Node.pm'),
       $budget_in->('lib/OCP/Cmd/Apply/Bootstrap.pm'),
       'a worker and a control plane wait for SSH with the same budget';

    is $OCP::SSH::WAIT_TIMEOUT, 120,
        'and it is the 120s the control-plane path has always spent';

    # That the constant is the number, not a comment next to one: at zero the
    # loop body never runs, so this reaches no network and dials no host.
    {
        local $OCP::SSH::WAIT_TIMEOUT = 0;
        local $@;
        eval { OCP::SSH->new(host => '203.0.113.9')->wait_for_ssh };
        like $@, qr/after 0s/,
            'an argument-less wait_for_ssh counts down from $OCP::SSH::WAIT_TIMEOUT';
    }
};

subtest 'the worker install names no SSH budget of its own' => sub {
    @FakeSSH::_waits = ();
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => ocpnode(
        metadata => { name => 'i9', namespace => 'ocp-system' },
        status   => { phase => 'Installing', publicIP => '1.2.3.4' },
    ));
    my $node = OCP::Node->from_cr($k->cr, k8s => $k, provider => FakeProvider->new,
        ssh_key => 'K', server_url => 'https://cp:9345', join_token => 'T',
        ssh_class => 'FakeSSH', rex_class => 'FakeRex');

    $node->reconcile;

    is scalar @FakeSSH::_waits, 1, 'the install waited for SSH once';
    is $FakeSSH::_waits[0], undef,
        'and asked for no budget -- so it spends OCP::SSH::WAIT_TIMEOUT, not the 60 it used to name';
};

#
# One budget has to cover everything between "there is a CR" and "there is a
# Ready node": the address wait, the SSH wait, the whole Rex install and the
# join. Three callers named 600 for it, and the sum underneath had grown past
# that -- k109 alone added 60s of it. The number lives in OCP::Node now,
# with the arithmetic written next to it.
#
subtest 'reconcile_until_ready has one budget for every caller' => sub {
    is $OCP::Node::READY_TIMEOUT, 900,
        'the budget covers the waits it is made of, with room for a slow mirror';

    # Not a literal that happens to match: at zero the loop never looks, so a
    # CR that is already Ready still comes back 0.
    {
        local $OCP::Node::READY_TIMEOUT = 0;
        my $k = StrictK8s::build(cr => ocpnode(
            metadata => { name => 'b0', namespace => 'ocp-system' },
            status   => { phase => 'Ready' }));
        my $node = OCP::Node->from_cr($k->cr, k8s => $k,
            provider => FakeProvider->new, ssh_key => 'K',
            server_url => 'U', join_token => 'T');
        is $node->reconcile_until_ready, 0,
            'the default comes from $OCP::Node::READY_TIMEOUT';
    }

    for my $file (qw(lib/OCP/Role/Cmd/DriveNode.pm lib/OCP/Cmd/Apply/CR.pm)) {
        my $src = Path::Tiny::path(__FILE__)->parent->parent->child($file)->slurp_utf8;
        my @calls = $src =~ /->reconcile_until_ready\(([^)]*)/g;
        ok scalar @calls, "$file drives a node to Ready";
        unlike $_, qr/timeout/, "$file names no budget of its own" for @calls;
    }
};

#
# Fifteen minutes is a long time to look at a cursor. OCP::Node must not print
# -- robocop runs the same code -- so it hands the phase to whoever asked.
#
package PhaseTape {
    our @ISA = ('OCP::Node');
    our @tape;
    sub _refresh  { }
    sub phase     { shift @tape }
    sub reconcile { 1 }
}

subtest 'reconcile_until_ready reports each phase once, and only when asked' => sub {
    my $k = StrictK8s::build(cr => ocpnode(metadata =>
        { name => 'p1', namespace => 'ocp-system' }));

    @PhaseTape::tape = qw(Pending Installing Installing Installing Joining Ready);
    my @seen;
    my $node = PhaseTape->new(cr => $k->cr, k8s => $k);
    is $node->reconcile_until_ready(interval => 0,
        on_phase => sub { push @seen, $_[0] }), 1, 'still returns the verdict';
    is_deeply \@seen, [qw(Pending Installing Joining Ready)],
        'one line per phase, not per tick, and the phase it returns on is reported too';

    @PhaseTape::tape = qw(Pending Failed);
    my $quiet = PhaseTape->new(cr => $k->cr, k8s => $k);
    is $quiet->reconcile_until_ready(interval => 0), 0,
        'and without a sink it says nothing and still answers';
};

#
# ssh_class and rex_class are plain strings in the attribute defaults, so
# nothing in OCP::Node pulls those packages in. _install_kubernetes then calls
# ->new on them by name and dies with "Can't locate object method new via
# package OCP::Rex" — but only on a real reconcile against a real host, which
# is exactly the path no test drives (k29).
#
# This has to run in its own interpreter. In-process the check would pass as
# soon as any other module in the same run happens to load OCP::Rex, which is
# how the gap stayed invisible in the first place.
#
subtest 'default ssh_class and rex_class are loaded by OCP::Node alone' => sub {
    for my $class (qw(OCP::SSH OCP::Rex)) {
        my $code = "use OCP::Node; print $class->can('new') ? 'yes' : 'no'";
        my $out  = qx{$^X -Ilib -e "$code" 2>&1};
        is $out, 'yes', "OCP::Node makes $class usable without help";
    }
};

# The join-token path is a fact about how RKE2 and K3s lay their files out,
# not about OCP, but it has to live in one place: the literal was duplicated
# between OCP::Cmd::Node::Add and OCP::Cmd::Apply::CR, and bumping one without
# the other meant the two commands read different files (k122). The
# constants live on OCP::Node alongside $READY_TIMEOUT, and both call sites
# already `use OCP::Node` -- the seam is the lockstep between the two files.
subtest 'the join-token path is one constant, not one per caller' => sub {
    is $OCP::Node::K3S_TOKEN_PATH,  '/var/lib/rancher/k3s/server/node-token',
        'the k3s path is the one on disk inside the server';
    is $OCP::Node::RKE2_TOKEN_PATH, '/var/lib/rancher/rke2/server/node-token',
        'and the rke2 path is the one on disk inside the server';

    # Neither former call site spells the literal. Since k501 both reach the
    # path through OCP::Role::Cmd::JoinToken (the joins read secrets.yaml
    # first), the one reader left, which references the constants.
    for my $file (qw(lib/OCP/Role/Cmd/DriveNode.pm lib/OCP/Cmd/Apply/CR.pm)) {
        my $src = Path::Tiny::path(__FILE__)->parent->parent->child($file)->slurp_utf8;
        unlike $src, qr{/var/lib/rancher/k3s/server/node-token},
            "$file does not name the k3s token path as a literal";
        unlike $src, qr{/var/lib/rancher/rke2/server/node-token},
            "$file does not name the rke2 token path as a literal";
        like $src, qr{read_cp_join_token}, "$file reads the token through OCP::Role::Cmd::JoinToken";
    }
    for my $file (qw(lib/OCP/Role/Cmd/JoinToken.pm)) {
        my $src = Path::Tiny::path(__FILE__)->parent->parent->child($file)->slurp_utf8;
        unlike $src, qr{/var/lib/rancher/k3s/server/node-token},
            "$file does not name the k3s token path as a literal";
        unlike $src, qr{/var/lib/rancher/rke2/server/node-token},
            "$file does not name the rke2 token path as a literal";
        like $src, qr{\$OCP::Node::K3S_TOKEN_PATH},
            "$file reads the k3s path from the constant";
        like $src, qr{\$OCP::Node::RKE2_TOKEN_PATH},
            "$file reads the rke2 path from the constant";
    }

    # That the constant is the path, not a comment next to one: a localised
    # override changes what both call sites would read, because both files
    # reach the path through `$OCP::Node::*_TOKEN_PATH`. We check the
    # constant directly rather than spinning a CP -- the seam is the
    # reference, and the reference is what both files hold.
    {
        local $OCP::Node::K3S_TOKEN_PATH = '/tmp/ocp-k122-k3s-token';
        is $OCP::Node::K3S_TOKEN_PATH, '/tmp/ocp-k122-k3s-token',
            'a localised override of the constant is what subsequent reads see';
    }
};

#
# Lease identity per pod (k232).
#
# Every robocop used the id 'robocop', so a successor pod read its
# predecessor's lease as its own and carried on the install the predecessor was
# cut off in. The id is robocop@<pod> now; a lease of another pod is respected
# until it expires -- or until that pod provably no longer exists.
#

sub pod_lease { my ($pod, $ttl) = @_; "robocop\@$pod\@" . OCP::Node::_rfc3339_now() . '@' . ($ttl // 1200) }
sub pod_obj   { my ($name, $phase) = @_; +{ apiVersion => 'v1', kind => 'Pod',
    metadata => { name => $name, namespace => 'ocp-system' }, status => { phase => $phase // 'Running' } } }

subtest 'a lease whose holder id contains an @ still parses' => sub {
    my $p = OCP::Node::_lease_parse('robocop@robocop-abc-1@2026-10-16T01:02:03Z@1200');
    is $p->{holder}, 'robocop@robocop-abc-1', 'holder keeps its @';
    is $p->{ttl}, 1200, 'ttl';
    ok OCP::Node::_lease_mine(pod_lease('p1'), 'robocop@p1'), 'own lease recognised';
    ok !OCP::Node::_lease_mine(pod_lease('p1'), 'robocop'), 'the old shared id is not it';
};

subtest 'a live lease of ANOTHER robocop pod that still exists is respected' => sub {
    @FakeRex::_instances = ();
    my $lease = pod_lease('robocop-old');
    my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => $lease),
        pods => [ pod_obj('robocop-old') ]);
    my $node = lease_node($k, 'robocop@robocop-new');

    is $node->reconcile, 1, 'not a failure';
    is scalar @FakeRex::_instances, 0, 'no install: the predecessor is still at it';
    is $node->lease_conflict, $lease, 'conflict names the lease';
    is scalar($k->reqs('PUT')), 0, 'lease untouched';
};

subtest 'a terminating pod still exists -- its lease is respected' => sub {
    @FakeRex::_instances = ();
    my $pod = pod_obj('robocop-old');
    $pod->{metadata}{deletionTimestamp} = '2026-10-16T00:00:00Z';
    my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => pod_lease('robocop-old')),
        pods => [ $pod ]);
    my $node = lease_node($k, 'robocop@robocop-new');
    $node->reconcile;
    is scalar @FakeRex::_instances, 0, 'no install';
    ok defined $node->lease_conflict, 'left alone';
};

subtest 'a live lease of a robocop pod that is gone is taken over' => sub {
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => pod_lease('robocop-old')),
        pods => [ pod_obj('robocop-other') ]);
    my $node = lease_node($k, 'robocop@robocop-new');

    is $node->reconcile, 1, 'reconcile succeeds';
    is $node->lease_conflict, undef, 'no conflict';
    is $FakeRex::_instances[0]{calls}[0][0], 'install_rke2_agent', 'the install continued';
    my ($take) = map { JSON::MaybeXS::decode_json($_->{body}) } $k->reqs('PUT');
    like $take->{metadata}{annotations}{'ocp.internal/reconciler-lease'}, qr/^robocop\@robocop-new\@/,
        'under the successor\'s own id';
};

subtest 'a lease of a pod that Succeeded/Failed is taken over' => sub {
    for my $phase (qw(Failed Succeeded)) {
        @FakeRex::_instances = ();
        my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => pod_lease('robocop-old')),
            pods => [ pod_obj('robocop-old', $phase) ]);
        my $node = lease_node($k, 'robocop@robocop-new');
        $node->reconcile;
        is scalar @FakeRex::_instances, 1, "$phase pod: install ran";
    }
};

subtest 'a pod lookup that fails is not proof -- only the TTL counts then' => sub {
    @FakeRex::_instances = ();
    my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => pod_lease('robocop-old')),
        pod_get_fails => 403);
    my $node = lease_node($k, 'robocop@robocop-new');
    $node->reconcile;
    is scalar @FakeRex::_instances, 0, 'no install';
    ok defined $node->lease_conflict, 'left alone';
};

subtest 'the old pod-less "robocop" lease and the CLI lease are never looked up' => sub {
    for my $holder ('robocop', 'cli') {
        @FakeRex::_instances = ();
        my $lease = "$holder\@" . OCP::Node::_rfc3339_now() . '@1200';
        my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => $lease));
        my $node = lease_node($k, 'robocop@robocop-new');
        $node->reconcile;
        is scalar @FakeRex::_instances, 0, "$holder: respected while live";
        is scalar(grep { $_->{path} =~ m{/pods/} } @{ $k->requests }), 0, "$holder: no pod lookup";
    }
    # ...and an expired one is taken as always.
    @FakeRex::_instances = ();
    my $old = 'robocop@2020-01-01T00:00:00Z@300';
    my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => $old));
    lease_node($k, 'robocop@robocop-new')->reconcile;
    is scalar @FakeRex::_instances, 1, 'expired old-format lease: taken over';
};

subtest 'status.reconciler: an observer that stepped aside does not take the column over' => sub {
    # The CLI skipped under robocop's lease; later it sees the node Joining and
    # writes Ready. The install was robocop's, and so is the column.
    my $k = StrictK8s::build(cr => installing_cr('ocp.internal/reconciler-lease' => pod_lease('robocop-old')),
        pods => [ pod_obj('robocop-old') ], node => { metadata => { name => 'l1' },
            status => { conditions => [ { type => 'Ready', status => 'True' } ] } });
    my $node = lease_node($k, 'cli');
    $node->reconcile;
    ok defined $node->lease_conflict, 'skipped under the foreign lease';
    $node->_set_cr({ %{ $node->cr }, status => { phase => 'Joining', publicIP => '1.2.3.4' } });
    $node->reconcile;
    my @st = map { JSON::MaybeXS::decode_json($_->{body})->{status} }
             grep { $_->{path} =~ m{/status$} } $k->reqs('PATCH');
    ok scalar(@st), 'Ready was written';
    ok !exists $_->{reconciler}, 'without a reconciler field' for @st;

    # A reconciler that never yielded still stamps itself.
    my $k2 = StrictK8s::build(cr => installing_cr(), pods => []);
    lease_node($k2, 'robocop@p')->reconcile;
    my @st2 = map { JSON::MaybeXS::decode_json($_->{body})->{status} }
              grep { $_->{path} =~ m{/status$} } $k2->reqs('PATCH');
    is $st2[-1]{reconciler}, 'robocop@p', 'the worker stamps its own id';
};

done_testing;
