#!/usr/bin/env perl
# karr k503 -- every command that reads the cluster join token over SSH,
# because secrets.yaml has none, stores it there.
#
# The claims, for each reader -- ocp apply's robocop-credentials write,
# ocp deploy-robocop, ocp robocop bundle, ocp node add and the workers
# ocp apply joins itself:
#
#   * secrets.yaml without the token: police1 is read once, the token is
#     stored, the rest of secrets.yaml kept, and one line says so:
#     "  [ok] Stored the cluster join token in secrets.yaml" -- on STDOUT,
#     but on STDERR for ocp robocop bundle, whose STDOUT is the payload
#     with --output -
#   * secrets.yaml with the token: not read over SSH, not rewritten (byte for
#     byte), no line
#   * no path asks a PIN it did not ask before: the PIN prompt is a fake that
#     fails the test, and the key for the SSH read is asked for exactly when
#     it was before (once without a stored token, never with one)
#   * a store that fails is a [WARN] on STDERR; the command goes on with the
#     token it read
#   * the dry run (the robocop-credentials check and the join-token step of
#     ocp apply --dry-run) stores nothing and reads nothing over SSH
#   * the token is on neither STDOUT nor STDERR
#
# Network-free and cluster-free: SSH, the provider and the K8s API are fakes;
# the age key and secrets.yaml are real.

use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use Path::Tiny qw( path );
use JSON::MaybeXS ();

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::Config;
use OCP::Password;
use OCP::Secrets;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Apply::Drift;
use OCP::Cmd::Apply::JoinToken;
use OCP::Cmd::DeployRobocop;
use OCP::Cmd::Node::Add;
use OCP::Cmd::Robocop::Bundle;
use OCPTest::FakeClusterLock;

local @ARGV = ();
my $ocp = OCP->new;

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{OCP_OPERATOR_KEY};
delete local $ENV{HETZNER_API_TOKEN};

my $TOKEN  = 'K10' . ('5e03' x 16) . '::server:' . ('d00d' x 8);
my $OTHER  = 'K10' . ('a503' x 16) . '::server:' . ('f00d' x 8);
my $HZ     = 'hz-k503-keep-me';
my $STORED = "  [ok] Stored the cluster join token in secrets.yaml\n";

my $RKE2_PATH = '/var/lib/rancher/rke2/server/node-token';

sub capture (&) {
    my ($code) = @_;
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die;
    open my $efh, '>', \$err or die;
    my ($rv, $died);
    {
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        $rv = eval { $code->() };
        $died = $@;
    }
    return { rv => $rv, out => $out, err => $err, died => $died };
}

{
    package BootOcp;
    sub new { bless {}, shift } sub verbose { 0 }
    sub config { $_[0]{config} }
    package BootProv;
    sub new { bless {}, shift }

    # OCPNode/OCPNodeProvider reads, Secret/Deployment 404s, ensure recorded.
    package FakeApi;
    sub new { my ($c, %o) = @_; bless { objects => { %o }, ensured => [] }, $c }
    sub get {
        my ($s, $kind, @a) = @_;
        my $name = @a % 2 ? $a[0] : {@a}->{name};
        return $s->{objects}{"$kind/$name"} // die "404 Not Found: $kind/$name\n";
    }
    sub ensure { my ($s, $o) = @_; push @{ $s->{ensured} }, "$o->{kind}/$o->{metadata}{name}"; $o }
    sub k8s { $_[0] }
    sub object_to_struct { $_[1] }

    package FakeKey;
    sub new { my ($c, $p) = @_; bless { path => $p }, $c }
    sub path    { $_[0]{path} }
    sub content { "-----BEGIN OPENSSH PRIVATE KEY-----\nK\n" }
    sub label   { 'admin-ssh' }
    sub origin  { 'admin' }
    sub migration_hint { '' }
}

# A dev-mode project with a real age key and a secrets.yaml holding a Hetzner
# token -- and the join token, with stored => $token. robocop runs external,
# which the bundle insists on; the other readers do not look.
sub project {
    my (%opt) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8(
        "name: k503\ncontrol_planes:\n  provider: ssh\n  host: otho.lab\n  public_ip: 10.0.0.1\n"
      . "robocop: { run: external }\n");
    my $secrets = OCP::Secrets->new(project_dir => $dir, ocp => $ocp);
    $secrets->generate_age_key;
    $secrets->set_hetzner_token($HZ);
    $secrets->set_join_token($opt{stored}) if defined $opt{stored};
    my $config = OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
    return ($config, $secrets);
}

# SSH as a recorder: a cat of the node-token file answers $TOKEN when $allow,
# and fails the read otherwise.
sub fake_ssh {
    my ($runs, $allow) = @_;
    return (
        sub { my ($c, %o) = @_; push @$runs, "connect $o{host}"; bless {}, 'OCP::SSH' },
        sub {
            my ($s, $cmd) = @_;
            push @$runs, $cmd;
            die "SSH must not be used\n" unless $allow;
            return { stdout => "$TOKEN\n", exit => 0 };
        },
    );
}

my %JOIN_OBJECTS = (
    'OCPNode/w1'        => { metadata => { name => 'w1' }, spec => { role => 'worker', providerRef => 'p' } },
    'OCPNodeProvider/p' => { metadata => { name => 'p' }, spec => { type => 'ssh' } },
);

# Each reader: runs it against $secrets, with SSH and the key it asks for
# counted. Returns the capture plus { runs, keys }; $r->{token} is the token
# the reader went on with.
my %READER = (
    'ocp apply, robocop credentials' => sub {
        my ($config, $secrets, $seen) = @_;
        no warnings 'redefine';
        local *OCP::Cmd::Apply::cluster_ssh_key = sub { $seen->{keys}++; FakeKey->new('/tmp/k503-key') };
        local *OCP::Cmd::Apply::_robo_key_entry = sub { ('robo-ssh-key' => 'ROBO') };
        my $api   = FakeApi->new;
        my $apply = OCP::Cmd::Apply->new(command_chain => [ BootOcp->new ]);
        my $r = capture { $apply->_ensure_robocop_credentials($api, $config, $secrets, 'secret', host => '10.0.0.1') };
        $r->{ensured} = $api->{ensured};
        return $r;
    },
    'ocp deploy-robocop' => sub {
        my ($config, $secrets, $seen) = @_;
        no warnings 'redefine';
        local *OCP::Cmd::DeployRobocop::cluster_ssh_key = sub { $seen->{keys}++; FakeKey->new('/tmp/k503-key') };
        local *OCP::Cmd::DeployRobocop::_robo_key_entry = sub { ('robo-ssh-key' => 'ROBO') };
        my $api = FakeApi->new;
        my $cmd = OCP::Cmd::DeployRobocop->new(command_chain => [ BootOcp->new ]);
        my $r = capture { $cmd->_apply_credentials_secret($api, $config, $secrets, 'secret', host => '10.0.0.1') };
        $r->{ensured} = $api->{ensured};
        return $r;
    },
    'ocp robocop bundle' => sub {
        my ($config, $secrets, $seen) = @_;
        my $B = 'OCP::Cmd::Robocop::Bundle';
        no warnings 'redefine';
        no strict 'refs';
        local *{"${B}::cluster_ssh_key"}     = sub { $seen->{keys}++; FakeKey->new('/tmp/k503-key') };
        local *{"${B}::_robo_key_entry"}     = sub { ('robo-ssh-key' => 'ROBO') };
        local *{"${B}::cluster_api"}         = sub { FakeApi->new };
        local *{"${B}::_cluster_lock_class"} = sub { 'OCPTest::FakeClusterLock' };
        local *{"${B}::_secrets"}            = sub { $secrets };
        local *{"${B}::_stdout_is_terminal"} = sub { 0 };
        local *{"${B}::_apply_rbac"}            = sub { };
        local *{"${B}::_ensure_liveness_lease"} = sub { };
        local *{"${B}::_service_account_token"} = sub { { token => 'sa', ca => 'ca' } };
        local *{"${B}::_kubeconfig"}            = sub { 'kubeconfig' };
        local *OCP::Cmd::Apply::CR::ensure_system_namespace = sub { };
        local *OCP::Cmd::Apply::CR::refuse_other_release    = sub { };
        my $cmd = $B->new(command_chain => [ bless { config => $config->file }, 'BootOcp' ], output => '-');
        my $r = capture { $cmd->execute([], []) };
        # execute selects STDERR and back; under capture's localized STDOUT
        # "back" is the capture's handle, which every later print would hit.
        select STDOUT;
        $r->{token} = eval { JSON::MaybeXS::decode_json($r->{out})->{rke2Token} };
        return $r;
    },
    'ocp node add' => sub {
        my ($config, $secrets, $seen) = @_;
        no warnings 'redefine';
        local *OCP::Secrets::read_kubeconfig = sub { "apiVersion: v1\n" };
        local *OCP::Provider::from_cr = sub { BootProv->new };
        local *OCP::Cmd::Node::Add::cluster_ssh_key = sub { $seen->{keys}++; FakeKey->new('/tmp/k503-key') };
        local *OCP::Node::from_cr = sub { my ($c, $cr, %o) = @_; $seen->{token} = $o{join_token}; die "stop here\n" };
        my $add = bless { command_chain => [ BootOcp->new ] }, 'OCP::Cmd::Node::Add';
        my $r = capture { $add->_cli_reconcile($JOIN_OBJECTS{'OCPNode/w1'}, FakeApi->new(%JOIN_OBJECTS), $config, $secrets) };
        $r->{died} = '' if $r->{died} =~ /^stop here/;
        $r->{token} = $seen->{token};
        return $r;
    },
    'ocp apply, workers it joins' => sub {
        my ($config, $secrets, $seen) = @_;
        no warnings 'redefine';
        local *OCP::Secrets::read_kubeconfig = sub { "apiVersion: v1\n" };
        local *OCP::Provider::from_cr = sub { BootProv->new };
        local *OCP::Node::from_cr = sub { my ($c, $cr, %o) = @_; $seen->{token} = $o{join_token}; die "stop here\n" };
        # The key is handed in as a path: this reader asks for none.
        my $r = capture { [ OCP::Cmd::Apply::CR::cli_reconcile_workers(
            OCP::Cmd::Apply->new(command_chain => [ BootOcp->new ]), FakeApi->new(%JOIN_OBJECTS),
            $config, [ 'w1' ], { ssh_key_path => '/nonexistent', cp_ip => '10.0.0.1', secrets => $secrets }) ] };
        $r->{died} = '' if $r->{died} =~ /^stop here/;
        $r->{token} = $seen->{token};
        return $r;
    },
);

# Runs reader $name against a project; SSH, the key and the PIN prompt counted.
sub run_reader {
    my ($name, %opt) = @_;
    my ($config, $secrets) = project(%opt);
    my $before = $secrets->secrets_file->slurp_raw;
    my (@runs, %seen);
    my $prompts = 0;
    my ($new, $run) = fake_ssh(\@runs, !defined $opt{stored});
    no warnings 'redefine';
    local *OCP::SSH::new = $new;
    local *OCP::SSH::run = $run;
    local *OCP::Password::prompt_password = sub { $prompts++; die "unexpected PIN prompt: $_[0]\n" };
    local *OCP::Secrets::set_join_token = $opt{set_join_token} // \&OCP::Secrets::set_join_token;
    my $r = $READER{$name}->($config, $secrets, \%seen);
    $r->{runs}    = \@runs;
    $r->{keys}    = $seen{keys} // 0;
    $r->{prompts} = $prompts;
    $r->{before}  = $before;
    $r->{after}   = $secrets->secrets_file->slurp_raw;
    $r->{fresh}   = OCP::Secrets->new(project_dir => $secrets->project_dir, ocp => $ocp);
    return $r;
}

sub no_token_printed {
    my ($r, $what) = @_;
    unlike $r->{out}, qr/\Q$_\E/, "$what: no token on STDOUT" for $TOKEN, $OTHER;
    unlike $r->{err}, qr/\Q$_\E/, "$what: no token on STDERR" for $TOKEN, $OTHER;
}

# The bundle's STDOUT is the JSON document with --output -, which carries
# the token by design; every other channel must not.
sub no_token_outside_payload {
    my ($r, $name) = @_;
    if ($name eq 'ocp robocop bundle') {
        unlike $r->{err}, qr/\Q$_\E/, "$name: no token on STDERR" for $TOKEN, $OTHER;
        return;
    }
    no_token_printed($r, $name);
}

sub count_stored { my ($text) = @_; scalar(() = $text =~ /^\Q$STORED\E/mg) }

for my $name (sort keys %READER) {
    my $bundle = $name eq 'ocp robocop bundle';

    subtest "$name: a missing token is read once and stored once" => sub {
        my $r = run_reader($name);
        is $r->{died}, '', 'ran' or return diag $r->{died};
        is $r->{token}, $TOKEN, "went on with police1's token" if exists $r->{token};
        is_deeply [ grep { /^cat / } @{ $r->{runs} } ], [ "cat $RKE2_PATH" ], 'police1 read once';
        is $r->{fresh}->join_token, $TOKEN, 'stored in secrets.yaml';
        is $r->{fresh}->hetzner_token, $HZ, 'the rest of secrets.yaml kept';
        my ($said, $quiet) = $bundle ? qw( err out ) : qw( out err );
        is count_stored($r->{$said}), 1, "one line on STDOUT" . ($bundle ? ' -- no: on STDERR' : '');
        is count_stored($r->{$quiet}), 0, 'and not on the other channel';
        unlike $r->{err}, qr/\[WARN\] Join token/, 'no [WARN] about the token';
        is $r->{prompts}, 0, 'no PIN prompt';
        is $r->{keys}, ($name =~ /workers/ ? 0 : 1), 'the key asked for as before';
        no_token_outside_payload($r, $name);
    };

    subtest "$name: a stored token is not rewritten" => sub {
        my $r = run_reader($name, stored => $OTHER);
        is $r->{died}, '', 'ran' or return diag $r->{died};
        is $r->{token}, $OTHER, 'went on with the stored token' if exists $r->{token};
        is_deeply $r->{runs}, [], 'nothing over SSH';
        is $r->{after}, $r->{before}, 'secrets.yaml byte for byte as it was';
        is count_stored($r->{out} . $r->{err}), 0, 'no line';
        is $r->{prompts}, 0, 'no PIN prompt';
        is $r->{keys}, ($name =~ /node add/ ? 1 : 0), 'the key asked for as before (node add installs with it)';
        no_token_outside_payload($r, $name);
    };
}

subtest 'a store that fails is a [WARN]; the command goes on with the token' => sub {
    for my $name ('ocp deploy-robocop', 'ocp node add', 'ocp apply, workers it joins') {
        my $r = run_reader($name, set_join_token => sub { die "secrets.yaml: disk full\n" });
        is $r->{died}, '', "$name: ran" or next;
        is $r->{token}, $TOKEN, "$name: went on with the token" if exists $r->{token};
        like $r->{err}, qr/^  \[WARN\] Join token not saved to secrets\.yaml: secrets\.yaml: disk full$/m,
            "$name: a [WARN] with the cause";
        is count_stored($r->{out}), 0, "$name: no [ok] line";
        is $r->{after}, $r->{before}, "$name: secrets.yaml as it was";
    }
    my $r = run_reader('ocp deploy-robocop', set_join_token => sub { die "x\n" });
    is_deeply $r->{ensured}, [ 'Namespace/ocp-system', 'Secret/robocop-credentials' ],
        'deploy-robocop: the Secret still written';
};

# --- the dry run ---------------------------------------------------------------

subtest 'ocp apply --dry-run stores nothing and reads nothing over SSH' => sub {
    my ($config, $secrets) = project();
    my $before = $secrets->secrets_file->slurp_raw;
    my @runs;
    my $prompts = 0;
    my ($new, $run) = fake_ssh(\@runs, 1);
    no warnings 'redefine';
    local *OCP::SSH::new = $new;
    local *OCP::SSH::run = $run;
    local *OCP::Password::prompt_password = sub { $prompts++; die "unexpected PIN prompt\n" };
    local *OCP::Cmd::Apply::_robo_key_entry = sub { ('robo-ssh-key' => 'ROBO') };
    local *OCP::Cmd::Apply::_k8s_api = sub { FakeApi->new };
    local *OCP::Cmd::Apply::CR::robocop_mode = sub { 'cluster' };
    my $apply = OCP::Cmd::Apply->new(command_chain => [ BootOcp->new ]);

    my $r = capture { OCP::Cmd::Apply::Drift::robocop_dry_run($apply, $config, '10.0.0.1', $secrets) };
    is $r->{died}, '', 'the robocop check ran' or diag $r->{died};
    like $r->{out}, qr/Secret\/robocop-credentials is missing\n\s+would write it/, 'a write named as a would'
        or diag "$r->{out}$r->{err}";

    my $j = capture { OCP::Cmd::Apply::JoinToken::dry_run($apply, $config, $secrets, name => 'otho') };
    is $j->{died}, '', 'the join-token check ran';

    is_deeply \@runs, [], 'nothing over SSH';
    is $secrets->secrets_file->slurp_raw, $before, 'secrets.yaml as it was';
    ok !defined(OCP::Secrets->new(project_dir => $secrets->project_dir, ocp => $ocp)->join_token), 'no token stored';
    is count_stored("$r->{out}$r->{err}$j->{out}$j->{err}"), 0, 'no [ok] line';
    is $prompts, 0, 'no PIN prompt';
};

# --- the apply [WARN] names the commands ----------------------------------------

subtest 'the apply [WARN] without a key names the commands that store it' => sub {
    my ($config, $secrets) = project();
    no warnings 'redefine';
    local *OCP::Cmd::Apply::JoinToken::key_at_hand = sub { undef };
    my $r = capture { OCP::Cmd::Apply::JoinToken::sync(OCP::Cmd::Apply->new(command_chain => [ BootOcp->new ]),
        $config, $secrets, name => 'otho', host => '10.0.0.1') };
    like $r->{err}, qr/^  \[WARN\] secrets\.yaml has no join token/, 'the [WARN]';
    like $r->{err}, qr/'ocp node add', 'ocp deploy-robocop' or 'ocp robocop bundle' stores it/,
        'names the three commands';
};

done_testing;
