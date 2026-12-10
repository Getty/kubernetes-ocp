#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use MIME::Base64 qw( encode_base64 );
use Path::Tiny qw( path );
use Kubernetes::REST::APIError;

use OCP;
use OCP::Cmd::Destroy;
use OCP::Config;
use OCP::ClusterObject ();

#
# k482: the Hetzner token Secret is in the cluster only while robocop runs
# there; robocop is off by default, so a Hetzner cluster may have none.
# `ocp destroy` builds the provider of hetzner-default -- the CR `ocp apply`
# derives from secrets.yaml -- with the local token when its Secret is
# absent (OCP::Provider->from_cr's token fallback, a 404 only). What this
# file holds Destroy to:
#
#   * hetzner-default without its Secret: its servers are deleted, through
#     that CR's adapter, with the local token;
#   * hetzner-default with its Secret: the Secret's token, not the local one;
#   * a CR from `ocp provider add` without its Secret is never handed the
#     local token (k181): it gives no adapter, as before k482;
#   * no local token: a CR without its Secret is refused with the API's 404
#     as one line (k396), nothing deleted.
#
# Which adapter deletes is observable: the factory hands from_cr's adapters
# the k8s client, for_spec's (the local one) none. The user-visible token is
# the same either way for hetzner-default -- Destroy fell back to the local
# adapter before k482 too (_hetzner_for) -- so the adapter is what tells the
# fallback ran.
#
# Real OCP::Provider::for_spec and from_cr run (Secret lookup and 404 test
# included); only _build, the cluster lock and the release check are
# replaced. The Secret read dies with the real
# Kubernetes::REST::APIError, which is what from_cr tells a 404 by.
#

{
    package FakeOcp;
    sub new     { my ($c, %a) = @_; bless {%a}, $c }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

my @events;

{
    package FakeHetzner;
    sub new   { my ($c, %a) = @_; bless {%a}, $c }
    sub token { $_[0]{token} }
    sub list_servers_by_cluster { [] }
    sub delete_server {
        my ($self, $id, %opts) = @_;
        push @events, [ delete => 'hetzner', $id, $self->{token}, $self->{via} ];
        return;
    }
}
{
    package FakeKey;
    sub new            { bless {}, shift }
    sub path           { '/nonexistent/admin-key' }
    sub migration_hint { "hint\n" }
}
{
    package FakeList;
    sub new   { my ($c, @i) = @_; bless { items => [@i] }, $c }
    sub items { $_[0]{items} }
}
{
    package FakeK8s;
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub k8s { $_[0] }
    sub object_to_struct { $_[1] }
    sub list {
        my ($self, $kind) = @_;
        return FakeList->new(@{ $self->{$kind} // [] });
    }
    sub get {
        my ($self, $kind, %a) = @_;
        if ($kind eq 'Secret') {
            return $self->{Secret}{ $a{name} }
                // die Kubernetes::REST::APIError->new(
                    code    => 404,
                    context => 'get',
                    body    => qq({"kind":"Status","apiVersion":"v1","status":"Failure",)
                             . qq("message":"secrets \\"$a{name}\\" not found",)
                             . qq("reason":"NotFound","code":404}),
                );
        }
        die "404 \L$kind\E \"$a{name}\" not found\n";
    }
    sub patch {
        my ($self, $kind, $name) = @_;
        push @events, [ patch => $kind, $name ];
        return 1;
    }
}

sub secret {
    my ($token) = @_;
    return { data => { token => encode_base64($token, '') } };
}

sub hetzner_cr {
    my ($name) = @_;
    return {
        metadata => { name => $name, namespace => 'ocp-system' },
        spec     => {
            type        => 'hetzner',
            clusterName => 'prod',
            hetzner     => { tokenSecretRef => { name => "tok-$name", key => 'token' } },
        },
    };
}

sub ocpnode {
    my ($name, %a) = @_;
    return {
        metadata => { name => $name, namespace => 'ocp-system' },
        spec     => { role => 'worker', providerRef => $a{ref} },
        status   => { phase => 'Ready', providerId => $a{id}, publicIP => $a{ip} },
    };
}

sub project {
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8(<<'YAML');
name: prod
control_planes:
  provider: hetzner
  location: fsn1
  server_type: cx32
  nodes: 1
YAML
    $dir->child('.ocp', 'status.yaml')->spew_utf8(<<'YAML');
nodes:
  - name: police1
    provider: hetzner
    providerId: "111"
    public_ip: 1.1.1.1
YAML
    return OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
}

sub run_destroy {
    my ($config, %a) = @_;
    @events = ();
    my $cmd = OCP::Cmd::Destroy->new(
        command_chain => [ FakeOcp->new(config => $config->file) ],
        force         => 1,
        k8s           => $a{k8s},
    );
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die;
    open my $efh, '>', \$err or die;
    my @ret = do {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        no warnings 'redefine';
        local *OCP::Provider::_build = sub {
            my ($class, $args) = @_;
            die "only hetzner here\n" unless $args->{type} eq 'hetzner';
            return FakeHetzner->new(
                token => $args->{token},
                via   => $args->{k8s} ? 'cr' : 'local',
            );
        };
        local *OCP::Secrets::hetzner_token = sub { $a{token} };
        local *OCP::Cmd::Destroy::cluster_ssh_key = sub { FakeKey->new };
        # The cluster lock and the release check are t/481's and t/487's.
        local *OCP::Cmd::Destroy::_lock_cluster    = sub { return };
        local *OCP::Cmd::Destroy::_release_refusal = sub { return };
        eval { $cmd->execute([], []) };
    };
    return { out => $out, err => $err, ex => $@, ret => $ret[0],
             events => [@events] };
}

# id => [ token, adapter ] for every Hetzner delete.
sub deleted {
    my ($r) = @_;
    return { map { ($_->[2] => [ $_->[3], $_->[4] ]) }
             grep { $_->[0] eq 'delete' && $_->[1] eq 'hetzner' } @{ $r->{events} } };
}

subtest 'hetzner-default without its Secret: deleted with the local token' => sub {
    my $config = project();
    my $k8s = FakeK8s->new(
        OCPNodeProvider => [ hetzner_cr('hetzner-default') ],
        OCPNode         => [ ocpnode('hw-1', ref => 'hetzner-default',
                                     id => '999', ip => '9.9.9.9') ],
    );
    my $r = run_destroy($config, k8s => $k8s, token => 'local-tok');

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is_deeply deleted($r),
        { 999 => [ 'local-tok', 'cr' ], 111 => [ 'local-tok', 'local' ] },
        'the worker through the hetzner-default adapter, built with the local'
      . ' token; the control plane with the local adapter';
    is $r->{ret}, 0, 'exit 0' or diag $r->{err};
    is $r->{err}, '', 'no STDERR: the missing Secret is no error';
    like $r->{out}, qr/Cluster destroyed/, 'the success line';
};

subtest 'hetzner-default with its Secret: the Secret\'s token wins' => sub {
    my $config = project();
    my $k8s = FakeK8s->new(
        OCPNodeProvider => [ hetzner_cr('hetzner-default') ],
        Secret          => { 'tok-hetzner-default' => secret('secret-tok') },
        OCPNode         => [ ocpnode('hw-1', ref => 'hetzner-default',
                                     id => '999', ip => '9.9.9.9') ],
    );
    my $r = run_destroy($config, k8s => $k8s, token => 'local-tok');

    is_deeply deleted($r),
        { 999 => [ 'secret-tok', 'cr' ], 111 => [ 'local-tok', 'local' ] },
        'the worker with the Secret\'s token, not the local one';
    is $r->{ret}, 0, 'exit 0' or diag $r->{err};
};

subtest 'a hand-added CR without its Secret is not handed the local token' => sub {
    my $config = project();
    my $k8s = FakeK8s->new(
        OCPNodeProvider => [ hetzner_cr('hz-other') ],
        OCPNode         => [ ocpnode('hw-b', ref => 'hz-other',
                                     id => '202', ip => '2.0.0.2') ],
    );
    my $r = run_destroy($config, k8s => $k8s, token => 'local-tok');

    # No adapter from hz-other: the node takes the local adapter, as it did
    # before k482 (_hetzner_for, k181) -- never one built from hz-other's
    # CR with the local token.
    is_deeply deleted($r),
        { 202 => [ 'local-tok', 'local' ], 111 => [ 'local-tok', 'local' ] },
        'no hz-other adapter was built with the local token';
};

subtest 'no local token: a missing Secret is refused, the 404 in one line' => sub {
    for my $name ('hetzner-default', 'hz-other') {
        my $config = project();
        my $k8s = FakeK8s->new(
            OCPNodeProvider => [ hetzner_cr($name) ],
            OCPNode         => [ ocpnode('hw-b', ref => $name,
                                         id => '202', ip => '2.0.0.2') ],
        );
        my $r = run_destroy($config, k8s => $k8s);

        is $r->{ex}, '', "$name: ran without dying" or diag $r->{ex};
        is $r->{ret}, 1, "$name: exit 1";
        is_deeply $r->{events}, [], "$name: nothing deleted";
        like $r->{err}, qr/hw-b.*202.*2\.0\.0\.2/, "$name: name, id and address on STDERR";
        like $r->{err}, qr{OCPNodeProvider/\Q$name\E gave none: [^\n]*404[^\n]*\n},
            "$name: the reason is the API's 404, on one line (k396)";
        unlike $r->{err}, qr/"kind":"Status"/, "$name: no raw JSON body";
        unlike $r->{out}, qr/Cluster destroyed/, "$name: no success line";
    }
};

done_testing;
