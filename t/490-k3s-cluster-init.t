#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use JSON::MaybeXS ();

use lib 'lib';
use lib 't/lib';
use OCPTest::Rexfile;
use OCP::Rex;

no warnings 'once';   # the stub package is filled by a string eval

#
# k490: kubernetes.etcd. RKE2 always runs on embedded etcd; a K3s cluster
# does only when its first server starts with cluster-init, and OCP set none,
# so every OCP K3s cluster ran on SQLite. OCP::Config->etcd (step 1) says what
# the cluster should run on; this is the host side (Rex::Rancher 0.005,
# rex-rancher k126):
#
#   1. the first K3s server gets cluster_init => 1 when etcd is true and the
#      host has no server yet, or one on etcd already; etcd false or absent
#      passes none; RKE2 and a joining server never get one, whatever etcd says;
#   2. an install never converts: a K3s server on SQLite with etcd true gets no
#      cluster_init (install_server would convert it), and the run says so in
#      a [WARN]; no task parameter makes an install task convert;
#   3. detect_server_datastore reports the host's datastore, read only, and
#      OCP::Rex->server_datastore / datastore_from_output read its answer;
#   4. convert_k3s_datastore is the one path that converts: the server install
#      with cluster_init => 1 against a SQLite server, refusing a join or a
#      host without a K3s server, leaving one on etcd alone, and failing when
#      the host does not run on etcd afterwards; OCP::Rex->convert_server_datastore
#      hands it the parameters the install task gets, with the sealed token.
#
# Network-free: the Rexfile runs against recorders (t/lib/OCPTest/Rexfile.pm),
# OCP::Rex with run_task replaced.
#

my $SERVER  = 'Rex::Rancher::Server::install_server';
my $PRE     = 'Rex::Rancher::Server::preflight_server';
my $JOIN    = 'https://10.0.0.1:6443';

sub install {
    my ($task, $params, %host) = @_;
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::DATASTORE = $host{datastore};
    my $out = OCPTest::Rexfile->run_task($task, { token => 't', %$params });
    return {
        out       => $out,
        install   => OCPTest::Rexfile->lib_opts($SERVER),
        preflight => OCPTest::Rexfile->lib_opts($PRE),
        asked     => [ @OCPTest::Rexfile::DATASTORE_ASKED ],
    };
}

# --- 1. who gets cluster-init ------------------------------------------------

subtest 'a fresh first K3s server with etcd: cluster_init => 1, to the checks and the install' => sub {
    my $r = install('install_k3s_server', { etcd => 1 });
    ok $r->{install}, 'install_server called' or return;
    is $r->{install}{cluster_init}, 1, 'install_server: cluster_init => 1';
    is $r->{preflight}{cluster_init}, 1, 'preflight_server: the same, so its datastore check sees it';
    is_deeply $r->{asked}, [ { distribution => 'k3s' } ], 'the datastore asked once, for k3s';
    unlike $r->{out}, qr/\[WARN\]/, 'nothing to warn about';
};

subtest 'a JSON true from REX_TASK_PARAMS counts as true' => sub {
    my $r = install('install_k3s_server', { etcd => JSON::MaybeXS::true });
    is $r->{install}{cluster_init}, 1, 'cluster_init => 1';
};

for my $case (
    [ 'etcd false'       => { etcd => 0 } ],
    [ 'etcd JSON false'  => { etcd => JSON::MaybeXS::false } ],
    [ 'etcd absent'      => {} ],
) {
    my ($name, $params) = @$case;
    subtest "K3s, $name: no cluster_init (SQLite, as before k490)" => sub {
        for my $ds (undef, 'sqlite', 'etcd') {
            my $label = $ds // 'no server';
            my $r = install('install_k3s_server', $params, datastore => $ds);
            ok $r->{install}, "$label: install_server called" or next;
            ok !exists $r->{install}{cluster_init}, "$label: install_server gets no cluster_init "
                . '(one on etcd keeps what config.yaml holds)';
            ok !exists $r->{preflight}{cluster_init}, "$label: nor preflight_server";
            is scalar @{ $r->{asked} }, 0, "$label: the datastore is not even asked";
        }
    };
}

subtest 'RKE2 never gets cluster_init, though OCP::Config->etcd is 1 there' => sub {
    for my $ds (undef, 'etcd') {
        my $r = install('install_rke2_server', { etcd => 1 }, datastore => $ds);
        ok $r->{install}, 'install_server called' or next;
        ok !exists $r->{install}{cluster_init}, 'no cluster_init (Rex::Rancher dies on one for rke2)';
        ok !exists $r->{preflight}{cluster_init}, 'nor for the checks';
        is scalar @{ $r->{asked} }, 0, 'the datastore is not asked';
    }
};

subtest 'a joining server never gets cluster_init' => sub {
    for my $dist (qw( k3s rke2 )) {
        my $r = install("install_${dist}_server", { etcd => 1, server => $JOIN });
        ok $r->{install}, "$dist: install_server called" or next;
        ok !exists $r->{install}{cluster_init}, "$dist: it takes the datastore of the cluster it joins";
        is scalar @{ $r->{asked} }, 0, "$dist: the datastore is not asked";
    }
};

subtest 'a first K3s server on etcd already: cluster_init => 1 (what it holds), no warning' => sub {
    my $r = install('install_k3s_server', { etcd => 1 }, datastore => 'etcd');
    is $r->{install}{cluster_init}, 1, 'cluster_init => 1';
    unlike $r->{out}, qr/\[WARN\]/, 'nothing to warn about';
};

# --- 2. an install never converts ------------------------------------------------

subtest 'a first K3s server on SQLite with etcd true: not converted, and said' => sub {
    my $r = install('install_k3s_server', { etcd => 1 }, datastore => 'sqlite');
    ok $r->{install}, 'the install still runs' or return;
    ok !exists $r->{install}{cluster_init},
        'no cluster_init: install_server would convert the server with it';
    ok !exists $r->{preflight}{cluster_init}, 'nor for the checks';
    like $r->{out}, qr/^\[WARN\] kubernetes\.etcd is true, but the K3s server here runs on sqlite; not converted/m,
        'a [WARN] (OCP::Rex puts it in the narrative)';
    like $r->{out}, qr/cannot be undone/, '-- naming why it is not done here';
    is_deeply [ OCP::Rex::_task_warnings($r->{out}) ], [ $r->{out} =~ /^\[WARN\] (.*\S)/m ],
        'OCP::Rex reads it as a task warning';
};

subtest 'no task parameter makes an install task convert' => sub {
    my $r = install('install_k3s_server',
        { etcd => 1, convert => 1, convert_datastore => 1, cluster_init => 1 }, datastore => 'sqlite');
    ok !exists $r->{install}{cluster_init}, 'still no cluster_init on a SQLite server';
};

# --- 3. reading the datastore ------------------------------------------------------

subtest 'detect_server_datastore: one marker line, read only' => sub {
    for my $case ([ 'etcd', 'etcd' ], [ 'sqlite', 'sqlite' ], [ undef, 'none' ]) {
        my ($ds, $word) = @$case;
        for my $dist (qw( k3s rke2 )) {
            OCPTest::Rexfile->reset;
            local $OCPTest::Rexfile::DATASTORE = $ds;
            my $out = OCPTest::Rexfile->run_task('detect_server_datastore', { distribution => $dist });
            is $out, "OCP-DATASTORE $word\n", "$dist, " . ($ds // 'no server') . ": says $word";
            is_deeply \@OCPTest::Rexfile::DATASTORE_ASKED, [ { distribution => $dist } ],
                "$dist: asked Rex::Rancher for $dist";
            is scalar @OCPTest::Rexfile::CALLS, 0, "$dist: nothing else touched the host";
            is(OCP::Rex->datastore_from_output("Running Rex task: x\n$out"), $ds,
                "$dist: OCP::Rex reads it back as " . ($ds // 'undef'));
        }
    }

    OCPTest::Rexfile->reset;
    ok !eval { OCPTest::Rexfile->run_task('detect_server_datastore', {}); 1 }, 'no distribution: dies';
    like $@, qr/distribution required/, '-- saying so';
    is scalar @OCPTest::Rexfile::DATASTORE_ASKED, 0, '-- before asking the host';

    ok !eval { OCP::Rex->datastore_from_output("Running Rex task: x\n"); 1 },
        'OCP::Rex: output without the marker dies, never reads as "no server"';
    like $@, qr/no OCP-DATASTORE line/, '-- naming the marker';
    is $OCP::Rex::DATASTORE_MARKER, 'OCP-DATASTORE', 'the marker the Rexfile prints';
};

# --- 4. the conversion --------------------------------------------------------------

# A host that answers sqlite until the install ran, etcd after it.
sub converting_host {
    return sub { scalar(OCPTest::Rexfile->calls($SERVER)) ? 'etcd' : 'sqlite' };
}

subtest 'convert_k3s_datastore: a SQLite server is installed again with cluster_init => 1' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::DATASTORE = converting_host();
    my $out = OCPTest::Rexfile->run_task('convert_k3s_datastore',
        { token => 't', tls_san => [ '10.0.0.5', 'cp.example' ], node_name => 'police1' });

    my $o = OCPTest::Rexfile->lib_opts($SERVER);
    ok $o, 'install_server called' or return;
    is $o->{distribution}, 'k3s', 'the K3s server';
    is $o->{cluster_init}, 1, 'cluster_init => 1: K3s converts at the restart';
    is(OCPTest::Rexfile->lib_opts($PRE)->{cluster_init}, 1, 'the checks get it too (Rex::Rancher warns there)');
    is $o->{token}, 't', 'the install options are the install task\'s: token';
    is_deeply $o->{tls_san}, [ '10.0.0.5', 'cp.example' ], '-- tls_san';
    is $o->{node_name}, 'police1', '-- node_name';
    is $o->{hold_running}, 1, '-- hold_running (the version is not touched)';
    ok scalar(OCPTest::Rexfile->calls('Rex::Rancher::K8s::wait_for_api')), 'waits for the API afterwards';
    like $out, qr/^\[STEP\] Converting the K3s server from SQLite to embedded etcd/m, 'says it converts';
    like $out, qr/^\[STEP\] The K3s server runs on embedded etcd$/m, 'and that it is done';
    unlike $out, qr/\[WARN\] kubernetes\.etcd/, 'not the install\'s not-converted warning';
    is scalar @OCPTest::Rexfile::DATASTORE_ASKED, 3, 'asked before, inside the install, and after';
};

subtest 'convert_k3s_datastore: a server that is not on etcd afterwards fails the task' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::DATASTORE = 'sqlite';
    ok !eval { OCPTest::Rexfile->run_task('convert_k3s_datastore', { token => 't' }); 1 }, 'dies';
    like $@, qr/runs on sqlite, not embedded etcd/, 'naming what the host runs on';
};

subtest 'convert_k3s_datastore: a server on etcd already is left alone' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::DATASTORE = 'etcd';
    my $out = OCPTest::Rexfile->run_task('convert_k3s_datastore', { token => 't' });
    is scalar(OCPTest::Rexfile->calls($SERVER)), 0, 'no install';
    is scalar(OCPTest::Rexfile->calls('do_task')), 0, 'no prepare_node';
    like $out, qr/^\[STEP\] .*embedded etcd already; nothing to convert/m, 'says so';
};

subtest 'convert_k3s_datastore refuses a host without a K3s server, and a joining server' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::DATASTORE = undef;
    ok !eval { OCPTest::Rexfile->run_task('convert_k3s_datastore', { token => 't' }); 1 },
        'no server here: dies';
    like $@, qr/No K3s server is set up on this host/, '-- saying so';
    is scalar @OCPTest::Rexfile::CALLS, 0, '-- before anything touches the host';

    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::DATASTORE = 'sqlite';
    ok !eval { OCPTest::Rexfile->run_task('convert_k3s_datastore', { token => 't', server => $JOIN }); 1 },
        'a joining server: dies';
    like $@, qr/takes the datastore of the cluster it joins/, '-- saying why';
    is scalar @OCPTest::Rexfile::DATASTORE_ASKED, 0, '-- before the host is read';
    is scalar @OCPTest::Rexfile::CALLS, 0, '-- or touched';
};

# --- OCP::Rex ---------------------------------------------------------------------------

my @RUN;
my %STDOUT;   # task => what it prints
{
    no warnings 'redefine';
    *OCP::Rex::run_task = sub {
        my ($self, $task, %params) = @_;
        push @RUN, [ $task, \%params ];
        return { stdout => $STDOUT{$task} // '', stderr => '', exit => 0, warnings => [], steps => [] };
    };
    *OCP::Rex::fetch_kubeconfig_ssh = sub { "kubeconfig\n" };
    *OCP::Rex::_generate_token      = sub { 'fresh-token' };
}
our $SEALED;
{
    no warnings 'redefine';
    *OCP::Rex::_existing_server_token = sub { $SEALED };
}

sub rex { OCP::Rex->new(host => '10.0.0.5', key_file => '/nonexistent/key') }

my %INSTALL = (
    distribution => 'k3s',
    version      => 'v1.36.4+k3s1',
    tls_san      => [ '10.0.0.5', 'cp.example' ],
    node_name    => 'police1',
    node_ip      => '10.0.0.5',
    pod_cidr     => '10.42.0.0/16',
    gpu          => 0,
);

subtest 'OCP::Rex->install_server: etcd as 1 or 0 when given, nothing when not' => sub {
    for my $case ([ 1, 1 ], [ JSON::MaybeXS::true, 1 ], [ 0, 0 ], [ JSON::MaybeXS::false, 0 ], [ undef, undef ]) {
        my ($given, $want) = @$case;
        @RUN = ();
        rex()->install_server(%INSTALL, token => 't', (defined $given ? (etcd => $given) : ()));
        my ($task, $p) = @{ $RUN[0] };
        is $task, 'install_k3s_server', 'the server task first';
        my $label = defined $given ? "etcd => $given" : 'no etcd';
        if (defined $want) {
            ok exists $p->{etcd} && !ref $p->{etcd} && $p->{etcd} eq $want, "$label: etcd => $want";
        }
        else {
            ok !exists $p->{etcd}, "$label: no etcd parameter";
        }
    }
};

subtest 'OCP::Rex->server_datastore' => sub {
    for my $case ([ 'etcd', 'etcd' ], [ 'sqlite', 'sqlite' ], [ 'none', undef ]) {
        my ($word, $want) = @$case;
        @RUN = ();
        local $STDOUT{detect_server_datastore} = "OCP-DATASTORE $word\n";
        is rex()->server_datastore(distribution => 'k3s'), $want, "$word: " . ($want // 'undef');
        is_deeply \@RUN, [ [ 'detect_server_datastore', { distribution => 'k3s' } ] ],
            '-- by detect_server_datastore, with the distribution';
    }

    local $STDOUT{detect_server_datastore} = '';
    ok !eval { rex()->server_datastore(distribution => 'k3s'); 1 }, 'no answer: dies';
    @RUN = ();
    ok !eval { rex()->server_datastore; 1 }, 'no distribution: dies';
    is scalar @RUN, 0, '-- before running anything';
};

subtest 'OCP::Rex->convert_server_datastore: the install task\'s parameters, the sealed token' => sub {
    local $SEALED = 'sealed-token';

    @RUN = ();
    rex()->install_server(%INSTALL, etcd => 1);
    my ($install_task, $install) = @{ $RUN[0] };
    is $install->{token}, 'sealed-token', 'the install reuses the sealed token (k150)';

    @RUN = ();
    is rex()->convert_server_datastore(%INSTALL), 1, 'returns 1';
    is scalar @RUN, 1, 'one task, no Cilium';
    my ($task, $p) = @{ $RUN[0] };
    is $task, 'convert_k3s_datastore', 'convert_k3s_datastore';
    my %want = %$install;
    delete $want{etcd};
    is_deeply $p, \%want, 'with what install_k3s_server gets (config.yaml is written whole)';

    @RUN = ();
    rex()->convert_server_datastore(%INSTALL, token => 'given');
    is $RUN[0][1]{token}, 'given', 'a given token is passed';

    # The parameters OCP::Rex sends, through the JSON blob, into the real task.
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::DATASTORE = converting_host();
    my $json = JSON::MaybeXS->new(utf8 => 1, canonical => 1);
    OCPTest::Rexfile->run_task('convert_k3s_datastore', $json->decode($json->encode($p)));
    my $o = OCPTest::Rexfile->lib_opts($SERVER);
    is $o->{cluster_init}, 1, 'end to end: the task converts with them';
    is $o->{node_name}, 'police1', '-- node_name kept';
    is $o->{node_ip}, '10.0.0.5', '-- node_ip kept';
};

subtest 'OCP::Rex->convert_server_datastore refuses before running anything' => sub {
    local $SEALED;
    @RUN = ();
    ok !eval { rex()->convert_server_datastore(%INSTALL); 1 }, 'no token anywhere: dies';
    like $@, qr/No cluster token on 10\.0\.0\.5/, '-- never with a fresh one';
    is scalar @RUN, 0, '-- before any task';

    ok !eval { rex()->convert_server_datastore(%INSTALL, token => 't', distribution => 'rke2'); 1 },
        'rke2: dies';
    like $@, qr/Only a K3s server converts/, '-- saying so';
    ok !eval { rex()->convert_server_datastore(%INSTALL, token => 't', distribution => undef); 1 },
        'no distribution (rke2, the default): dies';
    ok !eval { rex()->convert_server_datastore(%INSTALL, token => 't', server => $JOIN); 1 },
        'a joining server: dies';
    like $@, qr/first K3s server/, '-- saying so';
    is scalar @RUN, 0, 'nothing ran';
};

done_testing;
