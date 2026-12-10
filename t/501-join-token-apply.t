#!/usr/bin/env perl
# karr k501, part 2 -- ocp apply keeps the cluster join token in secrets.yaml,
# and every join reads it from there first.
#
# The claims:
#
#   * the first deploy stores police1's node-token in secrets.yaml, read
#     over SSH with the key the install used, and says so in one line; the
#     k3s path reads k3s' file
#   * ocp apply against an existing cluster, with a key it holds without a
#     prompt: a missing token is read on police1 and stored ("Stored the
#     cluster join token in secrets.yaml"); the same token leaves
#     secrets.yaml byte for byte alone, without a line; a different one is
#     stored over the old one, with a line saying so
#   * without such a key: a stored token is left alone, silently; a missing
#     one is a [WARN] on STDERR; police1 is not contacted either way
#   * the dry run reads secrets.yaml only: nothing written, nobody contacted;
#     it says it would store a missing token, and counts that
#   * the joins -- workers the CLI drives, ocp node add, the robocop
#     credentials and the robocop bundle -- take the stored token without
#     an SSH read and without a key; without a stored one they read police1
#   * the token is on neither STDOUT nor STDERR, anywhere above
#
# Network-free and cluster-free: SSH, the provider and the K8s API are
# fakes; the age key and secrets.yaml are real.

use strict;
use warnings;
use Test::More;
use File::Temp qw( tempdir );
use Path::Tiny qw( path );

use lib 'lib';

use OCP;
use OCP::Config;
use OCP::Secrets;
use OCP::Cmd::Apply;
use OCP::Cmd::Apply::Bootstrap;
use OCP::Cmd::Apply::CR;
use OCP::Cmd::Apply::JoinToken;
use OCP::Cmd::Node::Add;

local @ARGV = ();
my $ocp = OCP->new;

delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{OCP_OPERATOR_KEY};

# The node-token form RKE2/K3s write, and a second one for a rotation.
my $TOKEN = 'K10' . ('3f9a' x 16) . '::server:' . ('c0de' x 8);
my $OTHER = 'K10' . ('77ab' x 16) . '::server:' . ('beef' x 8);

my $RKE2_PATH = '/var/lib/rancher/rke2/server/node-token';
my $K3S_PATH  = '/var/lib/rancher/k3s/server/node-token';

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

sub no_token_printed {
    my ($r, $what) = @_;
    unlike $r->{out}, qr/\Q$_\E/, "$what: no token on STDOUT" for $TOKEN, $OTHER;
    unlike $r->{err}, qr/\Q$_\E/, "$what: no token on STDERR" for $TOKEN, $OTHER;
}

{
    package BootOcp;
    sub new { bless {}, shift } sub verbose { 0 }
    package BootProv;
    sub new                { bless {}, shift }
    sub upload_ssh_key     { }
    sub create_server      { { ip => 'otho.lab', newly_created => 0 } }
    sub wait_for_running   { $_[1] }
    sub advertised_host    { my ($s, %o) = @_; $o{host} }
    sub cleanup_on_failure { }
    package BootCond;
    sub new { bless {}, shift } sub type { 'Ready' } sub status { 'True' }
    sub reason { } sub message { }
    package BootStatus;
    sub new { bless {}, shift } sub conditions { [ BootCond->new ] }
    package BootMeta;
    sub name { 'otho' }
    package BootNode;
    sub new { bless {}, shift } sub status { BootStatus->new } sub metadata { bless {}, 'BootMeta' }
    package BootList;
    sub new { bless {}, shift } sub items { [ BootNode->new ] }
    package BootApi;
    sub new  { bless {}, shift }
    sub get  { +{ metadata => { name => $_[2] } } }
    sub list { BootList->new }

    # A K8s API for the worker joins: OCPNode and OCPNodeProvider reads.
    package JoinApi;
    sub new { my ($c, %o) = @_; bless { objects => { %o } }, $c }
    sub get {
        my ($s, $kind, @a) = @_;
        my $name = @a % 2 ? $a[0] : {@a}->{name};
        return $s->{objects}{"$kind/$name"} // die "404 Not Found: $kind/$name\n";
    }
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

# A dev-mode ssh project with a real age key; $dist k3s or rke2 (default).
sub project {
    my (%opt) = @_;
    my $dir = path(tempdir(CLEANUP => 1));
    $dir->child('.ocp')->mkpath;
    $dir->child('ocp.yaml')->spew_utf8(
        "name: amdlab\ncontrol_planes:\n  provider: ssh\n  host: otho.lab\n  public_ip: 10.0.0.1\n"
      . ($opt{dist} ? "kubernetes:\n  dist: $opt{dist}\n" : ''));
    unless ($opt{no_disk_key}) {
        $dir->child('.ocp', 'id_ed25519')->spew_utf8("-----BEGIN OPENSSH PRIVATE KEY-----\nK\n");
        $dir->child('.ocp', 'id_ed25519.pub')->spew_utf8("ssh-ed25519 AAAAboot boot\n");
    }
    my $secrets = OCP::Secrets->new(project_dir => $dir, ocp => $ocp);
    $secrets->generate_age_key;
    $secrets->set_join_token($opt{stored}) if defined $opt{stored};
    my $config = OCP::Config->new(file => $dir->child('ocp.yaml')->stringify);
    return ($config, $secrets);
}

sub apply_cmd { OCP::Cmd::Apply->new(command_chain => [ BootOcp->new ]) }

# SSH as a recorder: each command run, answered with $answer for a cat of a
# node-token file (a code ref: called, may die).
sub fake_ssh {
    my ($runs, $answer) = @_;
    no warnings 'redefine';
    return (
        sub { my ($c, %o) = @_; push @$runs, "connect $o{host} $o{key_file}"; bless {}, 'OCP::SSH' },
        sub {
            my ($s, $cmd) = @_;
            push @$runs, $cmd;
            return { stdout => ref $answer eq 'CODE' ? $answer->() : "$answer\n", exit => 0 }
                if $cmd =~ m{^cat /var/lib/rancher/\w+/server/node-token$};
            return { stdout => '', exit => 0 };
        },
    );
}

# --- 1. the first deploy --------------------------------------------------------

sub bootstrap {
    my (%opt) = @_;
    my ($config, $secrets) = project(%opt);
    my $apply = apply_cmd();
    my @runs;
    my ($new, $run) = fake_ssh(\@runs, $opt{answer} // $TOKEN);
    no warnings 'redefine';
    local *OCP::Provider::for_spec       = sub { BootProv->new };
    local *OCP::Cmd::Apply::_k8s_api     = sub { BootApi->new };
    local *OCP::Secrets::save_kubeconfig = sub { 1 };
    local *OCP::SSH::new                 = $new;
    local *OCP::SSH::wait_for_ssh        = sub { 1 };
    local *OCP::SSH::run                 = $run;
    local *OCP::Rex::new                 = sub { bless {}, 'OCP::Rex' };
    # install_server's own token is the config.yaml form; what is stored is
    # the node-token file, the form every join is handed.
    local *OCP::Rex::install_server      = sub { { kubeconfig => "apiVersion: v1\n", token => 'shortform0123456789' } };
    local *OCP::Cmd::Apply::wait_seconds = sub { };
    my $r = capture { OCP::Cmd::Apply::Bootstrap::bootstrap_control_plane(
        $apply, $config, $secrets,
        admin_key => { name => 'admin-ssh', public => 'ssh-ed25519 AAAAadmin admin' },
    ) };
    @$r{qw( runs secrets apply )} = (\@runs, $secrets, $apply);
    return $r;
}

subtest 'the first deploy stores police1 node-token in secrets.yaml' => sub {
    my $r = bootstrap();
    is $r->{died}, '', 'bootstrap ran' or return diag $r->{died};
    is_deeply [ grep { /^cat / } @{ $r->{runs} } ], [ "cat $RKE2_PATH" ], 'the RKE2 node-token read once';
    is(OCP::Secrets->new(project_dir => $r->{secrets}->project_dir, ocp => $ocp)->join_token, $TOKEN,
        'stored in secrets.yaml: the node-token, not install_server\'s short form');
    like $r->{out}, qr/^  \[ok\] Join token saved \(encrypted to secrets\.yaml\)$/m, 'said in one line';
    is $r->{err}, '', 'nothing on STDERR';
    no_token_printed($r, 'bootstrap');

    $r = bootstrap(dist => 'k3s');
    is_deeply [ grep { /^cat / } @{ $r->{runs} } ], [ "cat $K3S_PATH" ], 'k3s: the k3s node-token read';
    is $r->{secrets}->join_token, $TOKEN, 'k3s: stored';

    $r = bootstrap(answer => '');
    is $r->{died}, '', 'an empty node-token: the bootstrap goes on';
    ok !$r->{secrets}->has_secrets_file, 'an empty node-token: nothing stored';
    like $r->{err}, qr/^  \[WARN\] Join token not saved to secrets\.yaml: could not read it on otho: \Q$RKE2_PATH\E is empty$/m,
        'an empty node-token: a [WARN] that says why';
    is_deeply $r->{apply}{_apply_warnings}, [ 'join token' ], 'an empty node-token: counted as a warning';
};

# --- 2. ocp apply against an existing cluster ----------------------------------

sub sync {
    my (%opt) = @_;
    my ($config, $secrets) = project(%opt);
    my $apply = apply_cmd();
    my @runs;
    my ($new, $run) = fake_ssh(\@runs, $opt{answer} // $TOKEN);
    my $before = $secrets->has_secrets_file ? $secrets->secrets_file->slurp_raw : undef;
    no warnings 'redefine';
    local *OCP::SSH::new = $new;
    local *OCP::SSH::run = $run;
    my $r = capture { OCP::Cmd::Apply::JoinToken::sync($apply, $config, $secrets,
        name => 'otho', host => '10.0.0.1') };
    @$r{qw( runs secrets apply before )} = (\@runs, $secrets, $apply, $before);
    $r->{after} = $secrets->has_secrets_file ? $secrets->secrets_file->slurp_raw : undef;
    return $r;
}

subtest 'apply backfills a missing token, with one line' => sub {
    my $r = sync();
    is $r->{died}, '', 'ran' or return diag $r->{died};
    is_deeply $r->{runs}, [ 'connect 10.0.0.1 ' . $r->{secrets}->project_dir->child('.ocp', 'id_ed25519'), "cat $RKE2_PATH" ],
        'police1 read with the key on disk';
    is $r->{secrets}->join_token, $TOKEN, 'stored';
    is $r->{out}, "  [ok] Stored the cluster join token in secrets.yaml\n", 'one line on STDOUT';
    is $r->{err}, '', 'nothing on STDERR';
    no_token_printed($r, 'backfill');
};

subtest 'the same token: no rewrite, no line' => sub {
    my $r = sync(stored => $TOKEN);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    is_deeply [ grep { /^cat / } @{ $r->{runs} } ], [ "cat $RKE2_PATH" ], 'police1 read';
    is $r->{after}, $r->{before}, 'secrets.yaml byte for byte as it was';
    is $r->{out}, '', 'no line';
    is $r->{err}, '', 'nothing on STDERR';
};

subtest 'a token police1 no longer carries is updated, with a line' => sub {
    my $r = sync(stored => $OTHER);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    is $r->{secrets}->join_token, $TOKEN, "police1's token stored";
    is $r->{out}, "  [ok] The join token on otho differs from the one in secrets.yaml: updated secrets.yaml\n",
        'one line saying so';
    is $r->{err}, '', 'nothing on STDERR';
    no_token_printed($r, 'rotation');
};

subtest 'no key without a prompt: police1 is not contacted' => sub {
    my $r = sync(no_disk_key => 1);
    is $r->{died}, '', 'ran' or return diag $r->{died};
    is_deeply $r->{runs}, [], 'missing: nothing run over SSH';
    ok !$r->{secrets}->has_secrets_file, 'missing: nothing written';
    is $r->{out}, '', 'missing: nothing on STDOUT';
    like $r->{err}, qr/^  \[WARN\] secrets\.yaml has no join token, and this run holds no key for otho\n/,
        'missing: a [WARN] on STDERR';
    ok !$r->{apply}{_apply_warnings}, 'missing: not counted -- the run cannot act on it';

    $r = sync(no_disk_key => 1, stored => $OTHER);
    is_deeply $r->{runs}, [], 'stored: nothing run over SSH';
    is $r->{after}, $r->{before}, 'stored: secrets.yaml as it was';
    is "$r->{out}$r->{err}", '', 'stored: not a word';
};

subtest 'police1 cannot be read: a counted [WARN], nothing written' => sub {
    my $r = sync(answer => sub { die "Connection refused\n" });
    is $r->{died}, '', 'ran' or return diag $r->{died};
    ok !$r->{secrets}->has_secrets_file, 'nothing written';
    like $r->{err}, qr/^  \[WARN\] Could not read the join token on otho: Connection refused$/m, 'said with the cause';
    is_deeply $r->{apply}{_apply_warnings}, [ 'join token' ], 'counted';
};

# --- 3. the dry run -------------------------------------------------------------

subtest 'the dry run reads secrets.yaml only' => sub {
    my ($config, $secrets) = project();
    my @runs;
    my ($new, $run) = fake_ssh(\@runs, $TOKEN);
    no warnings 'redefine';
    local *OCP::SSH::new = $new;
    local *OCP::SSH::run = $run;
    my $r = capture { OCP::Cmd::Apply::JoinToken::dry_run(apply_cmd(), $config, $secrets, name => 'otho') };
    is $r->{rv}, 1, 'a missing token with a key at hand: one difference';
    is $r->{out}, "  [secrets] secrets.yaml has no join token\n          would read it on otho and store it\n",
        'said as a would';
    is_deeply \@runs, [], 'police1 not contacted';
    ok !$secrets->has_secrets_file, 'nothing written';

    ($config, $secrets) = project(stored => $TOKEN);
    my $before = $secrets->secrets_file->slurp_raw;
    $r = capture { OCP::Cmd::Apply::JoinToken::dry_run(apply_cmd(), $config, $secrets, name => 'otho') };
    is $r->{rv}, 0, 'stored: no difference';
    is "$r->{out}$r->{err}", '', 'stored: not a word';
    is $secrets->secrets_file->slurp_raw, $before, 'stored: secrets.yaml as it was';
    is_deeply \@runs, [], 'stored: police1 not contacted';

    ($config, $secrets) = project(no_disk_key => 1);
    $r = capture { OCP::Cmd::Apply::JoinToken::dry_run(apply_cmd(), $config, $secrets, name => 'otho') };
    is $r->{rv}, 0, 'no key: not counted as a difference a real run acts on';
    like $r->{out}, qr/would not store it/, 'no key: said so';
};

# --- 4. the joins read the stored token -----------------------------------------

# Every reader below: SSH dies when it is used at all, unless $allow.
sub ssh_guard {
    my ($runs, $allow) = @_;
    return fake_ssh($runs, $allow ? $TOKEN : sub { die "SSH must not be used\n" });
}

my %JOIN_OBJECTS = (
    'OCPNode/w1' => { metadata => { name => 'w1' }, spec => { role => 'worker', providerRef => 'p' } },
    'OCPNodeProvider/p' => { metadata => { name => 'p' }, spec => { type => 'ssh' } },
);

subtest 'workers the CLI joins take the stored token' => sub {
    for my $case ([ stored => $OTHER, 0 ], [ missing => undef, 1 ]) {
        my ($label, $stored, $ssh) = @$case;
        my ($config, $secrets) = project(defined $stored ? (stored => $stored) : ());
        my (@runs, %seen);
        my ($new, $run) = ssh_guard(\@runs, $ssh);
        no warnings 'redefine';
        local *OCP::SSH::new = $new;
        local *OCP::SSH::run = $run;
        local *OCP::Secrets::read_kubeconfig = sub { "apiVersion: v1\n" };
        local *OCP::Provider::from_cr = sub { bless {}, 'BootProv' };
        local *OCP::Node::from_cr = sub { my ($c, $cr, %o) = @_; %seen = %o; die "stop here\n" };
        my $r = capture { [ OCP::Cmd::Apply::CR::cli_reconcile_workers(apply_cmd(), JoinApi->new(%JOIN_OBJECTS),
            $config, [ 'w1' ], { ssh_key_path => '/nonexistent', cp_ip => '10.0.0.1', secrets => $secrets }) ] };
        if ($ssh) {
            is $seen{join_token}, $TOKEN, "$label: police1's token, read over SSH";
            is_deeply [ grep { /^cat / } @runs ], [ "cat $RKE2_PATH" ], "$label: one read";
        } else {
            is $seen{join_token}, $OTHER, "$label: the token from secrets.yaml";
            is_deeply \@runs, [], "$label: no SSH";
        }
        no_token_printed($r, "workers, $label");
    }
};

subtest 'ocp node add takes the stored token' => sub {
    for my $case ([ stored => $OTHER, 0 ], [ missing => undef, 1 ]) {
        my ($label, $stored, $ssh) = @$case;
        my ($config, $secrets) = project(defined $stored ? (stored => $stored) : ());
        my (@runs, %seen);
        my ($new, $run) = ssh_guard(\@runs, $ssh);
        no warnings 'redefine';
        local *OCP::SSH::new = $new;
        local *OCP::SSH::run = $run;
        local *OCP::Secrets::read_kubeconfig = sub { "apiVersion: v1\n" };
        local *OCP::Provider::from_cr = sub { bless {}, 'BootProv' };
        local *OCP::Cmd::Node::Add::cluster_ssh_key = sub { FakeKey->new('/tmp/k501-key') };
        local *OCP::Node::from_cr = sub { my ($c, $cr, %o) = @_; %seen = %o; die "stop here\n" };
        my $add = bless { command_chain => [ BootOcp->new ] }, 'OCP::Cmd::Node::Add';
        my $r = capture { $add->_cli_reconcile($JOIN_OBJECTS{'OCPNode/w1'}, JoinApi->new(%JOIN_OBJECTS), $config, $secrets) };
        like $r->{died}, qr/^stop here/, "$label: reached the join" or diag $r->{died};
        if ($ssh) {
            is $seen{join_token}, $TOKEN, "$label: police1's token, read over SSH";
            is_deeply [ grep { /^cat / } @runs ], [ "cat $RKE2_PATH" ], "$label: one read";
        } else {
            is $seen{join_token}, $OTHER, "$label: the token from secrets.yaml";
            is_deeply \@runs, [], "$label: no SSH";
        }
        no_token_printed($r, "node add, $label");
    }
};

# The robocop-credentials Secret and the robocop bundle both take the token
# through _cp_join_token (OCP::Role::Cmd::RobocopCredentials).
subtest 'the robocop credentials and bundle take the stored token, without a key' => sub {
    for my $case ([ stored => $OTHER, 0 ], [ missing => undef, 1 ]) {
        my ($label, $stored, $ssh) = @$case;
        my ($config, $secrets) = project(defined $stored ? (stored => $stored) : ());
        my @runs;
        my $keys = 0;
        my ($new, $run) = ssh_guard(\@runs, $ssh);
        no warnings 'redefine';
        local *OCP::SSH::new = $new;
        local *OCP::SSH::run = $run;
        local *OCP::Cmd::Apply::cluster_ssh_key = sub { $keys++; FakeKey->new('/tmp/k501-key') };
        my $r = capture { [ apply_cmd()->_cp_join_token($config, $secrets, undef, '10.0.0.1', undef) ] };
        is $r->{died}, '', "$label: ran" or diag $r->{died};
        is $r->{rv}[0], '10.0.0.1', "$label: the control plane named";
        if ($ssh) {
            is $r->{rv}[1], $TOKEN, "$label: police1's token, read over SSH";
            is $keys, 1, "$label: the key asked for";
        } else {
            is $r->{rv}[1], $OTHER, "$label: the token from secrets.yaml";
            is $keys, 0, "$label: no key asked for -- no PIN2";
            is_deeply \@runs, [], "$label: no SSH";
        }
        no_token_printed($r, "robocop credentials, $label");
    }
};

subtest 'a robocop-credentials Secret with another token than secrets.yaml is outdated' => sub {
    my ($config, $secrets) = project(stored => $TOKEN);
    my $apply = apply_cmd();
    no warnings 'redefine';
    local *OCP::Cmd::Apply::_robo_key_entry = sub { ('robo-ssh-key' => 'ROBO') };
    my $secret = sub {
        my ($token) = @_;
        my $url = $config->join_url('10.0.0.1');
        return { kind => 'Secret', metadata => { name => 'robocop-credentials' },
                 stringData => { 'robo-ssh-key' => 'ROBO', 'server-url' => $url, 'rke2-token' => $token } };
    };
    for my $case ([ $TOKEN, 'current' ], [ $OTHER, 'outdated' ]) {
        my ($token, $want) = @$case;
        my $api = JoinApi->new('Secret/robocop-credentials' => $secret->($token));
        is $apply->_robocop_credentials_state($api, $config, $secrets, 'secret', host => '10.0.0.1'), $want,
            $token eq $TOKEN ? 'the stored token: current' : 'another token: outdated, rewritten';
    }
};

# --- 5. where apply calls it ------------------------------------------------------

subtest 'reconcile and dry run call the step; not with --only workers' => sub {
    my $src = path('lib/OCP/Cmd/Apply/Drift.pm')->slurp_utf8;
    my ($reconcile) = $src =~ /^sub reconcile_components \{(.*?)^\}/ms;
    like $reconcile, qr/JoinToken::sync\(.*?\n\s+unless \(\$self->only \/\/ ''\) eq 'workers';/s,
        'reconcile syncs it, gated as the control-plane checks';
    ok index($reconcile, 'JoinToken::sync') < index($reconcile, 'robocop_step('),
        'before robocop and the workers, which read it';
    my ($dry) = $src =~ /^sub dry_run_report \{(.*?)^\}/ms;
    like $dry, qr/JoinToken::dry_run/, 'the dry run asks it';
    like $dry, qr/\+ \$join_token;/, 'and counts it';
};

done_testing;
