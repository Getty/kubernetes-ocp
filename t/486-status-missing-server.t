#!/usr/bin/env perl
# karr k486 step 5 -- `ocp status` reports a Hetzner server that no longer
# exists at the provider. robocop does no monitoring; status only reports.
#
# The claims:
#   * one provider lookup per Hetzner OCPNode that stands on a server, by its
#     ocp-cluster/ocp-node labels (OCP::Provider::Hetzner::server_exists);
#   * a server that is there: no line, nothing on STDERR;
#   * a server that is gone: one line on STDOUT under "=== Missing servers
#     ===", naming the node, its role, the server id when one was recorded,
#     the provider, and the way out there is (ocp node rm; ocp node rebuild
#     is not built yet, and the line names no command that is not there) -- the
#     first control plane too, whose OCPNode records no providerId;
#   * a lookup that fails is said on STDERR with its cause, never as missing,
#     and the report goes on; one WARNING per cause, naming every node it hit;
#   * a provider that cannot be built, an OCPNode list that fails, an
#     OCPNodeProvider that is gone: STDERR, never missing;
#   * ssh and local nodes: no provider is built, no lookup is made;
#   * a node that stands on no server yet (Pending, Provisioning), one on its
#     way out (Terminating), a Failed one without a providerId: no lookup;
#   * none of it changes the exit code.
#
# Network-free: the real OCP::Provider::from_cr and OCP::Provider::Hetzner
# over OCPTest::HetznerIO (WWW::Hetzner without HTTP), an inline fake api.

use strict;
use warnings;
use Test::More;

use File::Temp qw(tempdir);
use JSON::MaybeXS qw( decode_json );
use MIME::Base64 qw( encode_base64 );
use Path::Tiny qw(path);

use lib 'lib', 't/lib';

use OCP;
use OCP::Cmd::Status;
use OCP::Drift;
use OCP::ErrorLine;
use OCP::Kubernetes;
use OCP::Provider;
use OCP::Provider::Hetzner;
use OCPTest::HetznerIO;

OCP::ErrorLine::set_cluster_endpoint(undef);

#### fakes

package Local::FakeOCP {
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub config  { $_[0]{config} }
    sub verbose { 0 }
}

# hetzner_token: the token in secrets.yaml, for hetzner-default when its
# Secret is not in the cluster (robocop off, k482).
package Local::FakeSecrets {
    sub new             { bless {}, shift }
    sub has_kubeconfig  { 1 }
    sub read_kubeconfig { "apiVersion: v1\nkind: Config\n" }
    sub hetzner_token   { 'local-token' }
}

# An API error with a code, as Kubernetes::REST::APIError: OCP reads 404 off
# the code (OCP::ErrorLine::api_status_is, OCP::Provider::_is_not_found).
package Local::APIError {
    use overload '""' => sub { $_[0]{message} }, fallback => 1;
    sub new     { my ($c, $code, $msg) = @_; bless { code => $code, message => $msg }, $c }
    sub code    { $_[0]{code} }
    sub message { $_[0]{message} }
}

package Local::FakeList    { sub new { bless { items => $_[1] }, $_[0] } sub items { $_[0]{items} } }
package Local::FakeK8sStruct { sub new { bless {}, shift } sub object_to_struct { $_[1] } }

# list: OCPNode and OCPNodeProvider from {lists}, a code ref there dies;
# get: the Secrets in {secrets}, everything else a 404.
package Local::FakeApi {
    sub new { my ($c, %a) = @_; bless { lists => {}, secrets => {}, calls => [], %a }, $c }
    sub k8s { Local::FakeK8sStruct->new }
    sub list {
        my ($self, $kind, %a) = @_;
        push @{ $self->{calls} }, "list $kind";
        my $items = $self->{lists}{$kind} // [];
        $items->() if ref $items eq 'CODE';
        return Local::FakeList->new($items);
    }
    sub get {
        my ($self, $kind, %a) = @_;
        push @{ $self->{calls} }, "get $kind $a{name}";
        return $self->{secrets}{ $a{name} }
            if $kind eq 'Secret' && $self->{secrets}{ $a{name} };
        die Local::APIError->new(404, "$kind $a{name} not found (404)");
    }
}

package Local::FakeK8s {
    sub new              { my ($c, $api) = @_; bless { api => $api }, $c }
    sub api              { $_[0]{api} }
    sub list_nodes       { die "connection refused\n" if $main::NODES_DOWN; [ { metadata => { name => 'police1' } } ] }
    sub node_name        { $_[1]{metadata}{name} }
    sub node_ready       { 1 }
    sub node_roles       { 'control-plane' }
    sub node_version     { 'v1.32.1+rke2r1' }
    sub node_internal_ip { '10.0.0.10' }
    sub gpu_nodes        { [] }
    sub node_gpu_count   { 0 }
    sub node_gpu_capacity { undef }
}

# A Hetzner API that refuses every request, as one with a revoked token.
package Local::RefusingIO {
    use Moo;
    extends 'OCPTest::HetznerIO';
    around call => sub {
        my ($orig, $self, $req) = @_;
        push @{ $self->requests }, { method => $req->method, path => $req->url };
        return $self->_respond(401, { error => {
            code => 'unauthorized', message => 'unable to authenticate' } });
    };
}

package main;

our ($API, $IO, %TOKENS, $FROM_CR, $NODES_DOWN);

my $real_from_cr = \&OCP::Provider::from_cr;

no warnings 'redefine';
local *OCP::Secrets::new                    = sub { Local::FakeSecrets->new };
local *OCP::Kubernetes::new                 = sub { Local::FakeK8s->new($API) };
local *OCP::Cmd::Status::reach_cluster_api  = sub { $_[1] };
local *OCP::Drift::detect                   = sub { [] };
local *OCP::Cmd::Status::rex_prober         = sub { undef };
local *OCP::Cmd::Status::_ocp_release       = sub { { state => 'recorded', version => $OCP::VERSION } };
# The real adapter, its client on the offline IO; the token it was built
# with is counted.
local *OCP::Provider::Hetzner::_build_cloud = sub { $TOKENS{ $_[0]->token }++; $IO->cloud };
local *OCP::Provider::from_cr               = sub { $FROM_CR++; goto &$real_from_cr };
use warnings 'redefine';

my $ocp = OCP->new;
my $tmp = tempdir(CLEANUP => 1);

sub project {
    my ($name) = @_;
    my $dir = path($tmp)->child($name);
    $dir->mkpath;
    my $file = $dir->child('ocp.yaml');
    $ocp->dump_file("$file", {
        name           => 'demo',
        control_planes => [{ provider => 'hetzner', server_type => 'cx32' }],
    });
    $dir->child('kubeconfig.yaml')->spew("encrypted-placeholder\n");
    return $file;
}

sub ocpnode {
    my ($name, %o) = @_;
    return {
        metadata => { name => $name, namespace => 'ocp-system' },
        spec     => { role => $o{role} // 'worker', providerRef => $o{ref} // 'hetzner-default' },
        status   => {
            phase => $o{phase} // 'Ready',
            (defined $o{id} ? (providerId => $o{id}) : ()),
        },
    };
}

sub provider {
    my ($name, $type, %o) = @_;
    return {
        metadata => { name => $name, namespace => 'ocp-system' },
        spec     => {
            type => $type,
            ($type eq 'hetzner' ? (
                clusterName => 'demo',
                hetzner     => { tokenSecretRef => { name => $o{secret} // "hetzner-api-token-$name" } },
            ) : ()),
        },
    };
}

sub server {
    my ($id, $node) = @_;
    return { id => $id, name => $node, status => 'running',
             labels => { 'ocp-cluster' => 'demo', 'ocp-node' => $node } };
}

# Runs ocp status as MooX::Cmd does. Returns (rc, stdout, stderr, died).
sub run_status {
    my ($file, %opt) = @_;
    local $FROM_CR = 0;
    my $cmd = OCP::Cmd::Status->new(%opt, command_chain => [ Local::FakeOCP->new(config => "$file") ]);
    my ($out, $err) = ('', '');
    open my $o, '>', \$out or die;
    open my $e, '>', \$err or die;
    my $rc;
    my $ok = do { local *STDOUT = $o; local *STDERR = $e; eval { $rc = $cmd->execute([], []); 1 } };
    return ($rc, $out, $err, $ok ? undef : $@, $FROM_CR);
}

sub lookups { [ map { $_->{query}{label_selector} // $_->{path} } @{ $IO->requests } ] }

my $REMEDY = sub { "remove it: ocp node rm $_[0]" };

#### a server that is there: no line

subtest 'server present: no line, one label lookup' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [ server(4711, 'worker-1') ] });
    local $API = Local::FakeApi->new(lists => {
        OCPNode         => [ ocpnode('worker-1', id => '4711') ],
        OCPNodeProvider => [ provider('hetzner-default', 'hetzner') ],
    });

    my ($rc, $out, $err, $died) = run_status(project('present'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    unlike $out, qr/Missing servers/, 'no missing-server section';
    unlike $out, qr/worker-1/, 'the node is not named';
    is $err, '', 'nothing on STDERR';
    is_deeply lookups(), [ 'ocp-cluster=demo,ocp-node=worker-1' ],
        'one lookup, by the cluster and node labels';
    is_deeply \%TOKENS, { 'local-token' => 1 },
        'hetzner-default without its Secret: the token from secrets.yaml (k482)';
    like $out, qr/Kubeconfig: ocp kubeconfig -e\n\z/, 'the report ends as before';
};

#### a server that is gone: the line on STDOUT

subtest 'server missing: the line on STDOUT, the control plane too' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [ server(1, 'worker-2') ] });
    local $API = Local::FakeApi->new(
        lists => {
            OCPNode => [
                ocpnode('police1', role => 'control-plane'),     # apply records no providerId
                ocpnode('worker-1', id => '4711'),
                ocpnode('worker-2', id => '1'),
            ],
            OCPNodeProvider => [ provider('hetzner-default', 'hetzner') ],
        },
        secrets => { 'hetzner-api-token-hetzner-default' => { data => { token => encode_base64('cluster-token', '') } } },
    );

    my ($rc, $out, $err, $died) = run_status(project('missing'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0: the report says it, the command did not fail';
    is $err, '', 'nothing on STDERR: a missing server is part of the report';

    my $section = "\n=== Missing servers ===\n"
        ."  police1 (control-plane): its Hetzner server no longer exists at provider hetzner-default; "
        .$REMEDY->('police1')."\n"
        ."  worker-1 (worker): its Hetzner server 4711 no longer exists at provider hetzner-default; "
        .$REMEDY->('worker-1')."\n";
    ok index($out, $section) >= 0, 'one line per missing server, under its heading'
        or diag $out;
    unlike $out, qr/worker-2 \(/, 'the server that is there is not named';
    unlike $out, qr/rebuild/, 'no ocp node rebuild named: the command is not built yet';
    is_deeply lookups(), [
        'ocp-cluster=demo,ocp-node=police1',
        'ocp-cluster=demo,ocp-node=worker-1',
        'ocp-cluster=demo,ocp-node=worker-2',
    ], 'one lookup per Hetzner node';
    is_deeply \%TOKENS, { 'cluster-token' => 1 },
        'the Secret in the cluster wins; one adapter for the provider';
    like $out, qr/Missing servers.*Kubeconfig: ocp kubeconfig -e\n\z/s, 'the report goes on after it';
};

#### a lookup that fails: STDERR, never missing

subtest 'lookup fails: STDERR with the cause, not missing' => sub {
    local %TOKENS;
    local $IO  = Local::RefusingIO->new;
    local $API = Local::FakeApi->new(lists => {
        OCPNode         => [ ocpnode('worker-1', id => '4711'), ocpnode('worker-2', id => '4712') ],
        OCPNodeProvider => [ provider('hetzner-default', 'hetzner') ],
    });

    my ($rc, $out, $err, $died) = run_status(project('refused'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0: the exit code is left alone, as for the other reads';
    unlike $out, qr/Missing servers/, 'nothing reported missing';
    is scalar(@{ $IO->requests }), 2, 'each node was looked up';
    my @lines = split /\n/, $err;
    is scalar(@lines), 1, 'one WARNING for the one cause' or diag $err;
    like $lines[0], qr/\AWARNING: Cannot check whether the Hetzner server of worker-1, worker-2 still exists: .*unable to authenticate/,
        'it names both nodes and the cause';
    unlike $err, qr/local-token/, 'the token is masked';
    unlike $err, qr/ at \S+ line \d+/, 'no Perl source location';
    like $out, qr/Kubeconfig: ocp kubeconfig -e\n\z/, 'the report goes on';
};

#### ssh and local nodes: no lookup at all

subtest 'ssh and local nodes: no provider built, no lookup' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [] });
    local $API = Local::FakeApi->new(lists => {
        OCPNode => [
            ocpnode('raichu', ref => 'ssh-default'),
            ocpnode('police1', role => 'control-plane', ref => 'local-default'),
        ],
        OCPNodeProvider => [ provider('ssh-default', 'ssh'), provider('local-default', 'local') ],
    });

    my ($rc, $out, $err, $died, $from_cr) = run_status(project('ssh'));
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    is $from_cr, 0, 'no provider adapter built';
    is_deeply $IO->requests, [], 'no Hetzner request';
    unlike $out, qr/Missing servers/, 'no missing-server section';
    is $err, '', 'nothing on STDERR';
};

#### a node that stands on no server: not looked up

subtest 'phases without a server: not looked up' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [] });
    local $API = Local::FakeApi->new(lists => {
        OCPNode => [
            ocpnode('w-pending',      phase => 'Pending'),
            ocpnode('w-provisioning', phase => 'Provisioning'),
            ocpnode('w-terminating',  phase => 'Terminating', id => '1'),
            ocpnode('w-failed-early', phase => 'Failed'),
            ocpnode('w-failed-built', phase => 'Failed', id => '2'),
            ocpnode('w-installing',   phase => 'Installing', id => '3'),
            ocpnode('w-joining',      phase => 'Joining', id => '4'),
        ],
        OCPNodeProvider => [ provider('hetzner-default', 'hetzner') ],
    });

    my ($rc, $out, $err) = run_status(project('phases'));
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    is_deeply lookups(), [
        'ocp-cluster=demo,ocp-node=w-failed-built',
        'ocp-cluster=demo,ocp-node=w-installing',
        'ocp-cluster=demo,ocp-node=w-joining',
    ], 'only the nodes built on a server are looked up';
    my @named = $out =~ /^  (\S+) \(worker\): its Hetzner server/mg;
    is_deeply \@named, [qw( w-failed-built w-installing w-joining )],
        'and only they are reported';
};

#### nothing could be asked

subtest 'provider that cannot be built: STDERR, not missing' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [] });
    # Not hetzner-default: no token from secrets.yaml stands in (k181).
    local $API = Local::FakeApi->new(lists => {
        OCPNode         => [ ocpnode('w-nbg', id => '9', ref => 'hetzner-nbg1') ],
        OCPNodeProvider => [ provider('hetzner-nbg1', 'hetzner') ],
    });

    my ($rc, $out, $err) = run_status(project('nobuild'));
    is $rc, 0, 'exit 0';
    unlike $out, qr/Missing servers/, 'nothing reported missing';
    is_deeply $IO->requests, [], 'no lookup without an adapter';
    like $err, qr/\AWARNING: Cannot check whether the Hetzner server of w-nbg still exists: provider hetzner-nbg1: .*not found/,
        'the cause on STDERR, naming the provider';
};

subtest 'OCPNodeProvider gone: STDERR for a node with a server id only' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [] });
    local $API = Local::FakeApi->new(lists => {
        OCPNode => [
            ocpnode('w-cloud', id => '9', ref => 'gone-provider'),
            ocpnode('w-host',             ref => 'gone-provider'),
        ],
        OCPNodeProvider => [],
    });

    my ($rc, $out, $err) = run_status(project('noprov'));
    is $rc, 0, 'exit 0';
    unlike $out, qr/Missing servers/, 'nothing reported missing';
    is $err, "WARNING: Cannot check whether the Hetzner server of w-cloud still exists: "
            ."its OCPNodeProvider gone-provider does not exist\n",
        'the node that recorded a server is said; the other is left alone';
};

subtest 'OCPNode list fails: STDERR, the report goes on' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [] });
    local $API = Local::FakeApi->new(lists => {
        OCPNode => sub { die Local::APIError->new(500, 'etcdserver: request timed out (500)') },
    });

    my ($rc, $out, $err) = run_status(project('listfail'));
    is $rc, 0, 'exit 0';
    unlike $out, qr/Missing servers/, 'nothing reported missing';
    like $err, qr/\AWARNING: Cannot check whether the Hetzner servers of the cluster still exist: could not list OCPNode in ocp-system: .*timed out/,
        'the cause on STDERR';
    like $out, qr/Kubeconfig: ocp kubeconfig -e\n\z/, 'the report goes on';
    is_deeply $API->{calls}, [ 'list OCPNode' ], 'no provider read after it';
};

subtest 'no OCPNode CRD (404): nothing to check, nothing said' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [] });
    local $API = Local::FakeApi->new(lists => {
        OCPNode => sub { die Local::APIError->new(404, 'the server could not find the requested resource (404)') },
    });

    my ($rc, $out, $err) = run_status(project('nocrd'));
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    unlike $out, qr/Missing servers/, 'no section';
};

#### --json: missing_servers (k486, the maintainer's option a)

# The fixture of 'server missing' above, with a third node whose lookup is
# refused: on a provider whose token the API refuses.
sub missing_fixture {
    return (
        lists => {
            OCPNode => [
                ocpnode('worker-1', id => '4711'),
                ocpnode('police1', role => 'control-plane'),
                ocpnode('worker-2', id => '1'),
                ocpnode('w-ssh', ref => 'ssh-default'),
            ],
            OCPNodeProvider => [ provider('hetzner-default', 'hetzner'), provider('ssh-default', 'ssh') ],
        },
    );
}

subtest '--json: the missing servers, sorted, server_id null when none' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [ server(1, 'worker-2') ] });
    local $API = Local::FakeApi->new(missing_fixture());

    my ($rc, $out, $err, $died) = run_status(project('json-missing'), json => 1);
    is $died, undef, 'does not die';
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    my $d = decode_json($out);
    is_deeply $d->{missing_servers}, [
        { name => 'police1',  role => 'control-plane', provider => 'hetzner-default', server_id => undef },
        { name => 'worker-1', role => 'worker',        provider => 'hetzner-default', server_id => '4711' },
    ], 'one entry per missing server, by name; the one that is there and the ssh node are not in it';
    is scalar(@{ $IO->requests }), 3, 'one lookup per Hetzner node, as the text form';
    unlike $out, qr/Missing servers|ocp node rm/, 'no text section in the JSON';
};

subtest '--json: nothing missing is []' => sub {
    local %TOKENS;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [ server(1, 'worker-1') ] });
    local $API = Local::FakeApi->new(lists => {
        OCPNode         => [ ocpnode('worker-1', id => '1'), ocpnode('w-ssh', ref => 'ssh-default') ],
        OCPNodeProvider => [ provider('hetzner-default', 'hetzner'), provider('ssh-default', 'ssh') ],
    });

    my ($rc, $out, $err) = run_status(project('json-none'), json => 1);
    is $rc, 0, 'exit 0';
    is $err, '', 'nothing on STDERR';
    my $d = decode_json($out);
    ok exists $d->{missing_servers}, 'the key is there';
    is_deeply $d->{missing_servers}, [], 'an empty list';
};

subtest '--json: a lookup that fails is not in it, its WARNING on STDERR' => sub {
    local %TOKENS;
    local $IO  = Local::RefusingIO->new;
    local $API = Local::FakeApi->new(missing_fixture());

    my ($rc, $out, $err) = run_status(project('json-refused'), json => 1);
    is $rc, 0, 'exit 0, as the text form';
    is_deeply decode_json($out)->{missing_servers}, [], 'no node reported missing';
    like $err, qr/\AWARNING: Cannot check whether the Hetzner server of worker-1, police1, worker-2 still exists: .*unable to authenticate.*\n\z/,
        'one WARNING on STDERR, as the text form';
    ok !exists decode_json($out)->{error}, 'no error field: the report is complete, the check is not';
};

subtest '--json: no missing_servers when the cluster API did not answer' => sub {
    local %TOKENS;
    local $NODES_DOWN = 1;
    local $IO  = OCPTest::HetznerIO->new(collections => { servers => [] });
    local $API = Local::FakeApi->new(missing_fixture());

    my ($rc, $out) = run_status(project('json-down'), json => 1);
    is $rc, 1, 'exit 1, as before';
    my $d = decode_json($out);
    ok exists $d->{error}, 'the error field says why';
    ok !exists $d->{missing_servers}, 'no missing_servers: nothing was checked';
    is_deeply $IO->requests, [], 'and no Hetzner request';
};

# The provider path must not pull OCP::Rex in (t/391, t/395).
ok !exists $INC{'Rex.pm'}, 'ocp status loaded no Rex';

done_testing;
