#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use Cwd qw( getcwd );
use File::Temp qw( tempdir );
use Path::Tiny qw( path );

BEGIN { $ENV{ANSI_COLORS_DISABLED} = 1 }

use lib 'lib';
use lib 't/lib';

# Rex first: it puts <cwd>/lib at the front of @INC, and the asserts on %INC
# below are what show which tree this ran against.
use Rex ();

use OCPTest::Rexfile;
use OCPTest::FakeClusterLock;   # k481: no Lease on the fake api
use OCPTest::FakeClusterObject;
use OCP;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Update;
use OCP::Config;
use OCP::Rex;
use OCP::Secrets;
use OCP::SSH;

no warnings 'once';

#
# k490, apply lane: kubernetes.etcd from ocp.yaml to the K3s server.
#
#   1. the bootstrap hands install_server etcd => OCP::Config->etcd: 1 for a
#      K3s config with etcd: true, 0 without the key, 1 under rke2 -- and
#      OCP::Rex puts it on the install task;
#   2. `ocp update` converts a K3s server that runs on SQLite under
#      kubernetes.etcd: true (maintainer decision 2026-12-15): only after a
#      yes at a terminal or --yes; without either it reads nothing from STDIN,
#      names --yes on STDERR and converts nothing. The plan and the question
#      say the API is down briefly and that it cannot be undone. It converts
#      under the cluster lock, before any component; a --dry-run converts
#      nothing and asks nothing;
#   3. the conversion gets exactly the options the bootstrap installed the
#      server with: one builder, server_install_opts;
#   4. kubernetes.etcd false against a server on embedded etcd: `ocp update`
#      refuses in one line, nothing read from STDIN, nothing converted;
#   5. the datastore is read on K3s only, and not with --component;
#   6. `ocp apply` against a SQLite server with etcd: true converts nothing
#      and says the way out, `ocp update`, in the warning OCP::Rex puts in
#      the narrative.
#
# Mock-based: no SSH, no cluster. OCP::Rex's host side is t/490-k3s-cluster-init.t.
#

my $CWD = getcwd();
for my $mod ('OCP/Cmd/Update.pm', 'OCP/Cmd/Apply/Bootstrap.pm') {
    like $INC{$mod}, qr{^(?:\Q$CWD\E/)?lib/}, "$mod from ./lib";
}

my $CURRENT = $OCP::VERSION;
my %PINS    = %{ OCP::Versions->get_versions($CURRENT)->{components} };

{
    package FakeOcp;
    sub new     { my ($class, %args) = @_; bless {%args}, $class }
    sub verbose { 0 }
    sub config  { $_[0]{config} }
}

{
    package BootProv;
    sub new                { bless {}, shift }
    sub upload_ssh_key     { }
    sub create_server      { my ($s, %o) = @_; { ip => $o{host}, newly_created => 0 } }
    sub wait_for_running   { $_[1] }
    sub advertised_host    { my ($s, %o) = @_; $o{host} }
    sub cleanup_on_failure { }
}

# A dev-mode project: the bootstrap key on disk, kubeconfig.yaml (the cluster
# exists for ocp update), and a cluster object stamped with $a{from}.
my %OBJECT;
sub project {
    my ($yaml, %a) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('.ocp')->mkpath;
    $dir->child('.ocp', 'id_ed25519')->spew_utf8("-----BEGIN OPENSSH PRIVATE KEY-----\nBOOT\n");
    $dir->child('.ocp', 'id_ed25519.pub')->spew_utf8("ssh-ed25519 AAAAboot boot\n");
    $dir->child('ocp.yaml')->spew_utf8($yaml);
    $dir->child('kubeconfig.yaml')->spew_utf8("encrypted-placeholder\n") if $a{deployed};
    my $file = $dir->child('ocp.yaml')->stringify;
    $OBJECT{$file} = OCPTest::FakeClusterObject->new(release => $a{from} // $CURRENT);
    return $file;
}

# K3s on an ssh host, with every option the install reads from ocp.yaml set.
sub k3s_yaml {
    my ($etcd) = @_;
    return "name: lab\n"
         . "kubernetes:\n  dist: k3s\n"
         . (defined $etcd ? "  etcd: $etcd\n" : '')
         . "control_planes:\n"
         . "  provider: ssh\n"
         . "  host: cp1.lab.example\n"
         . "  node_ip: 10.0.0.5\n"
         . "  tls_san: [ api.lab.example ]\n"
         . "registry:\n  name: registry.lab\n"
         . "system:\n  timezone: Europe/Berlin\n"
         . "network:\n  pod_cidr: 10.44.0.0/16\n";
}

# bootstrap_control_plane up to the install: the options install_server got.
sub bootstrap_install_opts {
    my ($file) = @_;
    my $config = OCP::Config->new(file => $file);
    my $apply  = OCP::Cmd::Apply->new(command_chain => [ FakeOcp->new(config => $file) ]);
    my %opts;
    my ($out, $err) = ('', '');
    {
        no warnings 'redefine';
        local *STDOUT; local *STDERR;
        open STDOUT, '>', \$out or die;
        open STDERR, '>', \$err or die;
        local *OCP::Provider::for_spec      = sub { BootProv->new };
        local *OCP::Secrets::ensure_age_key = sub { 1 };
        local *OCP::SSH::new                = sub { bless {}, 'OCP::SSH' };
        local *OCP::SSH::wait_for_ssh       = sub { 1 };
        local *OCP::Rex::new                = sub { my ($c, %a) = @_; bless {%a}, $c };
        local *OCP::Rex::install_server     = sub { shift; %opts = @_; die "STOP\n" };
        eval { OCP::Cmd::Apply::Bootstrap::bootstrap_control_plane(
            $apply, $config, OCP::Secrets->new(project_dir => $config->project_dir),
            admin_key => { name => 'admin-ssh', public => 'ssh-ed25519 AAAAadmin admin' }) };
    }
    is $@, "STOP\n", 'the bootstrap reached install_server' or diag "$@\n$err";
    return \%opts;
}

# --- 1. the bootstrap ----------------------------------------------------------

subtest 'the bootstrap hands install_server kubernetes.etcd' => sub {
    for my $case ([ 'true', 1 ], [ undef, 0 ], [ 'false', 0 ]) {
        my ($etcd, $want) = @$case;
        my $label = defined $etcd ? "etcd: $etcd" : 'no etcd key';
        my $file = project(k3s_yaml($etcd));
        is_deeply [ OCP::Config->new(file => $file)->validate ], [], "k3s, $label: a valid ocp.yaml";
        my $opts = bootstrap_install_opts($file);
        ok exists $opts->{etcd}, "k3s, $label: etcd is handed over";
        is $opts->{etcd}, $want, "k3s, $label: etcd => $want";
    }

    my $rke2 = project("name: lab\ncontrol_planes:\n  provider: ssh\n  host: cp1.lab.example\n");
    is bootstrap_install_opts($rke2)->{etcd}, 1, 'rke2: etcd => 1 (it always runs on etcd)';
};

subtest 'OCP::Rex puts it on the install task' => sub {
    my $opts = bootstrap_install_opts(project(k3s_yaml('true')));
    my @tasks;
    {
        no warnings 'redefine';
        local *OCP::Rex::run_task = sub { my ($s, $t, %p) = @_; push @tasks, [ $t, \%p ]; { stdout => '' } };
        local *OCP::Rex::fetch_kubeconfig_ssh  = sub { "apiVersion: v1\n" };
        local *OCP::Rex::_existing_server_token = sub { 'SEALED' };
        open my $null, '>', \my $sink or die;
        my $old = select $null;
        OCP::Rex->new(host => 'cp1.lab.example', key_file => '/nonexistent')->install_server(%$opts);
        select $old;
    }
    is $tasks[0][0], 'install_k3s_server', 'the K3s server task';
    is $tasks[0][1]{etcd}, 1, 'with etcd => 1';
};

# --- the ocp update harness ------------------------------------------------------

# Runs `ocp update` on $file. The first server's datastore is $a{datastore};
# the conversion is recorded (with whether the cluster lock was held), Rex
# component tasks too. STDIN is $a{stdin} (undef: closed); what is left on it
# comes back as {rest}.
sub run_update {
    my ($file, %a) = @_;
    my (@asked, @converted, @tasks);
    local @OCPTest::FakeClusterLock::EVENTS;

    my $cmd = OCP::Cmd::Update->new(
        command_chain => [ FakeOcp->new(config => $file) ],
        map({ exists $a{$_} ? ($_ => $a{$_}) : () } qw( yes dry_run component force )),
        (exists $a{interactive} ? (_interactive => $a{interactive}) : ()),
    );

    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die;
    open my $efh, '>', \$err or die;
    my $in;
    if (defined $a{stdin}) { open $in, '<', \$a{stdin} or die }
    else                   { open $in, '<', \'' or die; close $in }
    my ($ret, $rest);
    {
        local *STDIN  = $in;
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        no warnings 'redefine';
        local *OCP::Rex::new = sub { my ($c, %r) = @_; bless {%r}, $c };
        local *OCP::Rex::server_datastore = sub {
            my ($s, %o) = @_;
            push @asked, { host => $s->{host}, %o };
            return $a{datastore};
        };
        local *OCP::Rex::convert_server_datastore = sub {
            my ($s, %o) = @_;
            push @converted, { host => $s->{host}, opts => \%o,
                               locked => $cmd->{_cluster_lock} ? 1 : 0, after => [ @tasks ] };
            die "k3s did not come back\n" if $a{fail};
            return 1;
        };
        local *OCP::Rex::run_task = sub { push @tasks, $_[1]; 1 };
        local *OCP::Cmd::Update::_update_via_api = sub { push @tasks, $_[4]; 1 };
        local *OCP::Cmd::Update::_cluster_object = sub { $OBJECT{ $_[1]->file } };
        # ocp.yaml names the control plane's host: cluster_status needs no API.
        local *OCP::Cmd::Update::_k8s_api = sub { undef };
        $ret = eval { $cmd->execute([], []) };
        $rest = defined $a{stdin} ? do { local $/; <STDIN> } : undef;
    }
    return { out => $out, err => $err, ex => $@, ret => $ret, rest => $rest,
             asked => \@asked, converted => \@converted, tasks => \@tasks,
             lock => [ @OCPTest::FakeClusterLock::EVENTS ] };
}

my $OUTAGE   = qr/the API is down briefly while it does, and the conversion cannot be undone/;
my $QUESTION = qr/The K3s server cp1 runs on SQLite; kubernetes\.etcd: true converts it to embedded etcd\.\n.*cannot be undone\.\nConvert it now\? \[y\/N\] /s;
my $NO_TERM  = qr/^No terminal to confirm on: converting the K3s server cp1 to embedded etcd needs a person at a terminal, or --yes\.$/m;
my $ABORTED  = qr/Aborted; nothing was changed\.\n/;

# --- 2. the conversion, after a yes --------------------------------------------

subtest 'SQLite + etcd: true, a yes at a terminal: converted, under the lock' => sub {
    my $file = project(k3s_yaml('true'), deployed => 1);
    my $r = run_update($file, datastore => 'sqlite', interactive => 1, stdin => "y\n");

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is $r->{ret}, 0, 'exit 0' or diag "OUT:\n$r->{out}\nERR:\n$r->{err}";
    is_deeply $r->{asked}, [ { host => 'cp1.lab.example', distribution => 'k3s' } ],
        'the datastore was read once, on the first server, for k3s';
    like $r->{out}, qr/^Datastore conversion planned \(kubernetes\.etcd: true\):\n\s+cp1\s+SQLite -> embedded etcd$/m,
        'the plan names the conversion';
    like $r->{out}, $OUTAGE, 'and says the API is down briefly and it cannot be undone';
    like $r->{err}, $QUESTION, 'the question, on STDERR, says it too';
    is $r->{rest} // '', '', 'the answer was read';
    is scalar @{ $r->{converted} }, 1, 'converted once' or return;
    is $r->{converted}[0]{host}, 'cp1.lab.example', 'on the first server';
    is $r->{converted}[0]{locked}, 1, 'under the cluster lock';
    is_deeply $r->{lock}, [ [ acquire => 'update' ], [ release => 'update' ] ], 'the lock: taken, released';
    like $r->{out}, qr/^✓ The K3s server cp1 runs on embedded etcd\.$/m, 'said once done';
    like $r->{out}, qr/^✓ Components already up to date\.$/m, 'the components were up to date';
    is_deeply $r->{tasks}, [], 'no component task';
    is $OBJECT{$file}->release, $CURRENT, 'the stamp is unchanged';
};

subtest '--yes converts without a terminal, reading nothing' => sub {
    my $file = project(k3s_yaml('true'), deployed => 1);
    my $r = run_update($file, datastore => 'sqlite', interactive => 0, yes => 1, stdin => "n\n");

    is $r->{ret}, 0, 'exit 0' or diag "OUT:\n$r->{out}\nERR:\n$r->{err}\n$r->{ex}";
    is $r->{rest}, "n\n", 'STDIN was not read';
    unlike $r->{err}, qr/\[y\/N\]/, 'nothing asked';
    is scalar @{ $r->{converted} }, 1, 'converted';
    like $r->{out}, $OUTAGE, 'the plan still says what it costs';
};

subtest 'no terminal, no --yes: refused with the --yes hint, STDIN not read, nothing converted' => sub {
    my $file = project(k3s_yaml('true'), deployed => 1);
    my $r = run_update($file, datastore => 'sqlite', interactive => 0, stdin => "y\n");

    is $r->{ex}, '', 'ran without dying' or diag $r->{ex};
    is $r->{ret}, 1, 'exit 1';
    is $r->{rest}, "y\n", 'STDIN was not read: a piped y is no yes';
    like $r->{err}, $NO_TERM, 'STDERR names a terminal or --yes';
    like $r->{err}, $ABORTED, 'and that nothing was changed';
    unlike $r->{err}, qr/\[y\/N\]/, 'no question nobody can answer';
    is_deeply $r->{converted}, [], 'nothing converted';
    is_deeply $r->{lock}, [], 'no lock taken';
};

subtest 'at a terminal, anything but y/yes is a no' => sub {
    for my $answer ("n\n", "\n", "yep\n", '') {
        (my $shown = $answer) =~ s/\n/\\n/;
        my $file = project(k3s_yaml('true'), deployed => 1);
        my $r = run_update($file, datastore => 'sqlite', interactive => 1, stdin => $answer);
        is $r->{ret}, 1, "'$shown': exit 1";
        like $r->{err}, $ABORTED, "'$shown': aborted";
        is_deeply $r->{converted}, [], "'$shown': nothing converted";
    }
};

subtest '--dry-run: planned, not asked, not converted' => sub {
    my $file = project(k3s_yaml('true'), deployed => 1);
    my $r = run_update($file, datastore => 'sqlite', interactive => 1, dry_run => 1, stdin => "y\n");

    is $r->{ret}, 0, 'exit 0' or diag $r->{err};
    like $r->{out}, qr/Datastore conversion planned/, 'the plan names it';
    like $r->{out}, qr/Dry-run mode\. No changes made\./, 'a dry run';
    is $r->{rest}, "y\n", 'nothing asked, STDIN not read';
    is_deeply $r->{converted}, [], 'nothing converted';
};

subtest 'with component updates: the conversion first, then the components' => sub {
    local $OCP::Versions::VERSIONS = { %$OCP::Versions::VERSIONS,
        '0.000' => { components => { %PINS, cilium => '1.0.0' } } };
    my $file = project(k3s_yaml('true'), deployed => 1, from => '0.000');
    my $r = run_update($file, datastore => 'sqlite', yes => 1);

    is $r->{ret}, 0, 'exit 0' or diag "OUT:\n$r->{out}\nERR:\n$r->{err}\n$r->{ex}";
    is scalar @{ $r->{converted} }, 1, 'converted';
    is_deeply $r->{converted}[0]{after}, [], 'before any component task';
    ok( (grep { $_ eq 'upgrade_cilium' } @{ $r->{tasks} }), 'and the components after it' );
    is $OBJECT{$file}->release, $CURRENT, 'stamped';
};

subtest 'a failed conversion stops the run before any component' => sub {
    local $OCP::Versions::VERSIONS = { %$OCP::Versions::VERSIONS,
        '0.000' => { components => { %PINS, cilium => '1.0.0' } } };
    my $file = project(k3s_yaml('true'), deployed => 1, from => '0.000');
    my $r = run_update($file, datastore => 'sqlite', yes => 1, fail => 1);

    is $r->{ret}, 1, 'exit 1';
    like $r->{err}, qr/^✗ Failed to convert the K3s server cp1 to embedded etcd: k3s did not come back\nNo component was updated\.$/m,
        'said on STDERR, with its cause';
    is_deeply $r->{tasks}, [], 'no component task';
    is $OBJECT{$file}->release, '0.000', 'not stamped';
};

# --- 3. one set of install options ---------------------------------------------

subtest 'the conversion gets the options the bootstrap installed the server with' => sub {
    my $file = project(k3s_yaml('true'), deployed => 1);
    my $boot = bootstrap_install_opts($file);
    my $r = run_update($file, datastore => 'sqlite', yes => 1);
    is scalar @{ $r->{converted} }, 1, 'converted' or return;

    my $conv = $r->{converted}[0]{opts};
    is_deeply $conv, $boot, 'the same options, key for key' or diag explain [ $conv, $boot ];
    # Not only equal: the ones ocp.yaml set reached both.
    is $conv->{etcd}, 1, 'etcd => 1';
    is $conv->{node_ip}, '10.0.0.5', 'the node-ip';
    is_deeply $conv->{tls_san}, [ 'api.lab.example', 'cp1.lab.example' ], 'the tls-san';
    is $conv->{node_name}, 'cp1', 'the node name';
    is $conv->{registry_name}, 'registry.lab', 'registry:';
    is $conv->{timezone}, 'Europe/Berlin', 'system:';
    is $conv->{pod_cidr}, '10.44.0.0/16', 'network.pod_cidr';
    ok !exists $conv->{clean_cilium_residue}, 'no --clean_cilium_residue';
};

# --- 4. no way back ----------------------------------------------------------------

subtest 'etcd false against a server on embedded etcd: one line, nothing changed' => sub {
    for my $etcd ('false', undef) {
        my $label = defined $etcd ? "etcd: $etcd" : 'no etcd key';
        my $file = project(k3s_yaml($etcd), deployed => 1);
        my $r = run_update($file, datastore => 'etcd', interactive => 1, yes => 1, stdin => "y\n");

        is $r->{ex}, "kubernetes.etcd is false, but the K3s server cp1 runs on embedded etcd, and a cluster"
                   . " cannot go back to SQLite: set kubernetes.etcd: true in ocp.yaml. Nothing was changed.\n",
            "$label: refused in one line";
        is $r->{rest}, "y\n", "$label: STDIN not read";
        is_deeply $r->{converted}, [], "$label: nothing converted";
        is_deeply $r->{tasks}, [], "$label: no component task";
        is_deeply $r->{lock}, [], "$label: no lock taken";
    }
};

subtest 'datastore and ocp.yaml agree, or no server: nothing to do' => sub {
    for my $case ([ 'true', 'etcd' ], [ 'false', 'sqlite' ], [ undef, 'sqlite' ], [ 'true', undef ]) {
        my ($etcd, $ds) = @$case;
        my $label = (defined $etcd ? "etcd: $etcd" : 'no etcd key') . ', ' . ($ds // 'no server');
        my $file = project(k3s_yaml($etcd), deployed => 1);
        my $r = run_update($file, datastore => $ds, interactive => 0);
        is $r->{ex}, '', "$label: ran" or diag $r->{ex};
        is $r->{ret}, 0, "$label: exit 0";
        like $r->{out}, qr/^✓ Already up to date\.$/m, "$label: already up to date";
        is_deeply $r->{converted}, [], "$label: nothing converted";
    }
};

# --- 5. who reads the datastore ---------------------------------------------------

subtest 'RKE2 and --component: the datastore is not read' => sub {
    my $rke2 = project("name: lab\ncontrol_planes:\n  provider: ssh\n  host: cp1.lab.example\n", deployed => 1);
    my $r = run_update($rke2, datastore => 'sqlite');
    is $r->{ret}, 0, 'rke2: exit 0' or diag $r->{err};
    is_deeply $r->{asked}, [], 'rke2: not read';

    my $file = project(k3s_yaml('true'), deployed => 1);
    $r = run_update($file, datastore => 'sqlite', component => 'cilium', force => 1, yes => 1);
    is $r->{ret}, 0, '--component: exit 0' or diag $r->{err};
    is_deeply $r->{asked}, [], '--component: not read';
    is_deeply $r->{converted}, [], '--component: nothing converted';
};

subtest 'ocp update on K3s checks what the conversion reads of ocp.yaml' => sub {
    my $config = OCP::Config->new(file => project(k3s_yaml('true')));
    my %paths = map { $_ => 1 } OCP::Cmd::Update->new(command_chain => [ FakeOcp->new ])->spec_paths($config);
    ok $paths{$_}, "declares $_" for 'control_planes[*]', 'registry', 'system', 'api_endpoint';

    my $rke2 = OCP::Config->new(file => project("name: lab\ncontrol_planes:\n  provider: ssh\n  host: cp1.lab.example\n"));
    %paths = map { $_ => 1 } OCP::Cmd::Update->new(command_chain => [ FakeOcp->new ])->spec_paths($rke2);
    ok !$paths{registry}, 'not on rke2, where update installs nothing';
};

# --- 6. ocp apply on a SQLite server ------------------------------------------------

subtest 'ocp apply on a SQLite server with etcd: true: not converted, and told the way out' => sub {
    OCPTest::Rexfile->reset;
    local $OCPTest::Rexfile::DATASTORE = 'sqlite';
    my $out = OCPTest::Rexfile->run_task('install_k3s_server', { token => 't', etcd => 1 });
    ok !exists OCPTest::Rexfile->lib_opts('Rex::Rancher::Server::install_server')->{cluster_init},
        'the install converts nothing';
    my @warnings = OCP::Rex::_task_warnings($out);
    my ($warn) = grep { /kubernetes\.etcd/ } @warnings;
    ok defined $warn, 'a task warning, which OCP::Rex prints in the apply narrative' or return;
    like $warn, qr/runs on sqlite; not converted/, 'says it was not converted';
    like $warn, qr/\bocp update\b/, 'and names the way out, ocp update';
};

done_testing;
