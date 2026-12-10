#!/usr/bin/env perl
# karr k482 -- `ocp robocop bundle`: what an external robocop needs, as one
# JSON document.
#
# Claims:
#   1. It refuses, before the cluster is reached, unless ocp.yaml says
#      robocop: { run: external } -- robocop: true, false and no block each
#      name why; a bundle file that is there without --force; --output - onto a
#      terminal. Nothing is written, the file left as it was.
#   2. It refuses a cluster of another OCP release under the cluster lock,
#      before any secret is read or anything of its own is written.
#   3. The happy path: share/robocop/external/rbac.yaml applied object by
#      object, the token Secret created only when it is absent (a write over it
#      would revoke a running robocop's token), the liveness Lease
#      ocp-system/robocop-external created when absent (no holder, 60s) and
#      left alone when present, the lock taken and released.
#   4. The file: exactly the frozen keys, the values from secrets.yaml, the
#      control plane and the token Secret, a kubeconfig for the ServiceAccount
#      against the CLI's API server, mode 0600, readable by robocop's own
#      read_bundle; --force replaces a file and leaves it 0600.
#   5. STDOUT is empty with a file, and the JSON document alone with
#      --output -; no STDERR line carries a secret.
#   6. hetzner-default's token goes in only with a hetzner provider, and a
#      hetzner provider without a token is refused.
#
# Network-free and cluster-free: the API is a fake that keeps objects by
# kind/name; SSH and the robo key are stubbed at the role's seams.

use strict;
use warnings;
use Test::More;

use JSON::MaybeXS ();
use MIME::Base64 ();
use Path::Tiny ();
use YAML::XS ();

use lib 'lib';
use lib 't/lib';

use OCP;
use OCP::ClusterObject;
use OCP::Cmd::Robocop::Bundle;
use OCP::ErrorLine;
use OCP::Robocop::Controller;
use OCP::Versions;
use OCPTest::FakeClusterLock;

OCP::ErrorLine::set_cluster_endpoint(undef);
delete local $ENV{SOPS_AGE_KEY_FILE};
delete local $ENV{HETZNER_API_TOKEN};

my $HZ_TOKEN  = 'hz-token-k482-bundle-secret';
my $JOIN      = 'K10joinsecret::server:abcdef0123456789';
my $ROBO_KEY  = "-----BEGIN OPENSSH PRIVATE KEY-----\nroboKEYbodyk482secret\n-----END OPENSSH PRIVATE KEY-----\n";
my $SA_TOKEN  = 'eyJhbGciOiJSUzI1NiJ9.sa-token-k482-secret';
my $CA_B64    = MIME::Base64::encode_base64("-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n", '');
my $ENDPOINT  = 'https://203.0.113.10:6443';
my @SECRETS   = ($HZ_TOKEN, $JOIN, 'roboKEYbodyk482secret', $SA_TOKEN);
my @FROZEN    = sort qw( kind version cluster ocpRelease image namespace kubeconfig
                         serverUrl rke2Token roboSshKey providers );

# --- Fakes ----------------------------------------------------------------

package FakeServer { sub new { bless {}, shift } sub endpoint { $ENDPOINT } }

# Objects by "Kind/name". The token controller is played by ensure: a
# robocop-external-token Secret it writes gets its token and CA at once.
package FakeApi {
    sub new { my ($c, %a) = @_; bless { objects => {}, calls => [], %a }, $c }
    sub k8s    { $_[0] }
    sub server { FakeServer->new }
    sub object_to_struct { $_[1] }
    sub expand_class     { "IO::K8s::$_[1]" }
    sub struct_to_object { $_[2] }
    sub get {
        my ($s, $kind, $name) = @_;
        push @{ $s->{calls} }, [ get => "$kind/$name" ];
        return $s->{objects}{"$kind/$name"} // die "404 Not Found: $kind/$name\n";
    }
    sub ensure {
        my ($s, $obj) = @_;
        my $key = "$obj->{kind}/$obj->{metadata}{name}";
        push @{ $s->{calls} }, [ ensure => $key ];
        $obj = { %$obj, data => { token => MIME::Base64::encode_base64($SA_TOKEN, ''), 'ca.crt' => $CA_B64 } }
            if $key eq 'Secret/robocop-external-token';
        $s->{objects}{$key} = $obj;
        return $obj;
    }
    sub create {
        my ($s, $obj) = @_;
        my $key = "$obj->{kind}/$obj->{metadata}{name}";
        push @{ $s->{calls} }, [ create => $key ];
        $s->{objects}{$key} = $obj;
        return $obj;
    }
    sub calls { my ($s, $what) = @_; [ map { $_->[1] } grep { $_->[0] eq $what } @{ $s->{calls} } ] }
}

package FakeSecrets {
    # k501: no join token in secrets.yaml -- the joins read it over SSH, as before
    sub join_token        { undef }
    # k503: what the command read off the control plane is stored; records it
    sub set_join_token    { my ($s, $t) = @_; push @{ $s->{stored} }, $t; 1 }
    sub new               { my ($c, %a) = @_; bless { token => $HZ_TOKEN, stored => [], %a }, $c }
    sub hetzner_token     { $_[0]{token} }
    sub ensure_age_key    { 1 }
    sub sops_age_key_file { undef }
}

package FakeKey  { sub new { bless {}, shift } sub path { '/nonexistent/admin-key' } }
package FakeRoot { sub new { my ($c, %a) = @_; bless { %a }, $c } sub config { $_[0]{config} } sub verbose { 0 } }

package main;

my @KEEP;

# A project dir with ocp.yaml; $robocop is the robocop: value, undef for none.
sub project {
    my (%o) = @_;
    my $dir = Path::Tiny->tempdir;
    push @KEEP, $dir;
    my $provider = $o{provider} // 'hetzner';
    $dir->child('ocp.yaml')->spew_utf8("name: k482\ncontrol_planes:\n  provider: $provider\n"
        . ($provider eq 'ssh' ? "  host: 203.0.113.10\n" : "  public_ip: 203.0.113.10\n")
        . (exists $o{robocop} ? (defined $o{robocop} ? "robocop: $o{robocop}\n" : '')
                              : "robocop: { run: external }\n"));
    return $dir;
}

# Runs the command in $dir with @argv's options; returns what it did.
sub run_bundle {
    my ($dir, %o) = @_;
    my $api     = $o{api} // FakeApi->new;
    my $secrets = $o{secrets} // FakeSecrets->new;
    my %seen;
    @OCPTest::FakeClusterLock::EVENTS = ();

    my $cmd = OCP::Cmd::Robocop::Bundle->new(
        command_chain => [ FakeRoot->new(config => $dir->child('ocp.yaml')->stringify) ],
        %{ $o{opts} // {} },
    );

    my ($out, $err) = ('', '');
    my ($rv, $died);
    {
        no warnings 'redefine';
        local *OCP::Cmd::Robocop::Bundle::cluster_api         = sub { $seen{api}++; $api };
        local *OCP::Cmd::Robocop::Bundle::_cluster_lock_class = sub { 'OCPTest::FakeClusterLock' };
        local *OCP::Cmd::Robocop::Bundle::_secrets            = sub { $secrets };
        local *OCP::Cmd::Robocop::Bundle::_stdout_is_terminal = sub { $o{tty} ? 1 : 0 };
        local *OCP::Cmd::Robocop::Bundle::wait_seconds        = sub { $seen{waits}++ };
        local *OCP::Cmd::Robocop::Bundle::_cp_ssh_access      = sub { $seen{ssh}++; ('203.0.113.10', FakeKey->new) };
        local *OCP::Cmd::Robocop::Bundle::_read_join_token    = sub { $JOIN };
        local *OCP::Cmd::Robocop::Bundle::_robo_key_entry     = sub { ('robo-ssh-key' => $ROBO_KEY) };
        local *OCP::ClusterObject::recorded_release = sub {
            $seen{release}++;
            return { state => 'recorded', version => $o{release} // $OCP::VERSION };
        };
        open my $ofh, '>', \$out or die;
        open my $efh, '>', \$err or die;
        local *STDOUT = $ofh;
        local *STDERR = $efh;
        $rv = eval { $cmd->execute([], []) };
        $died = $@;
    }
    return { rv => $rv, died => $died, out => $out, err => $err, api => $api,
             seen => \%seen, lock => [ @OCPTest::FakeClusterLock::EVENTS ] };
}

sub no_secret_in {
    my ($text, $what) = @_;
    my @leaked = grep { index($text, $_) >= 0 } @SECRETS;
    ok !@leaked, "$what carries no secret" or diag "leaked: @leaked";
}

my $DEFAULT = '.ocp/robocop-bundle.json';

# --- 1. refusals before the cluster --------------------------------------------

subtest 'not external: refused before the cluster, naming why' => sub {
    for my $case ([ 'true', qr/says robocop runs in the cluster/ ],
                  [ 'false', qr/turns robocop off/ ],
                  [ undef, qr/has no robocop: block, and robocop is off by default/ ]) {
        my ($robocop, $why) = @$case;
        my $dir = project(robocop => $robocop);
        my $r = run_bundle($dir);
        my $label = defined $robocop ? "robocop: $robocop" : 'no block';
        like $r->{died}, qr/\Aocp robocop bundle is for a robocop outside the cluster, but /, "$label: refused";
        like $r->{died}, $why, "$label: says why";
        like $r->{died}, qr/robocop: \{ run: external \}/, "$label: names the block to write";
        ok !$r->{seen}{api}, "$label: the cluster is not reached";
        ok !-e $dir->child($DEFAULT), "$label: no file";
        is $r->{out}, '', "$label: STDOUT empty";
    }
};

subtest 'a bundle file that is there: refused without --force, kept as it was' => sub {
    my $dir = project();
    my $file = $dir->child($DEFAULT);
    $file->parent->mkpath;
    $file->spew('old');
    my $r = run_bundle($dir);
    like $r->{died}, qr/\Q$file\E exists\. Nothing was written\. Pass --force/, 'refused, naming the file and --force';
    ok !$r->{seen}{api}, 'the cluster is not reached';
    is $file->slurp, 'old', 'the file is unchanged';

    my $other = $dir->child('elsewhere.json');
    $other->spew('mine');
    $r = run_bundle($dir, opts => { output => "$other" });
    like $r->{died}, qr/\Q$other\E exists/, '--output PATH that is there: refused too';
    is $other->slurp, 'mine', 'and left as it was';
};

subtest '--output - onto a terminal: refused' => sub {
    my $dir = project();
    my $r = run_bundle($dir, opts => { output => '-' }, tty => 1);
    like $r->{died}, qr/STDOUT is a terminal, and the bundle holds\nsecrets in clear text\. Nothing was written\./,
        'refused, saying why';
    like $r->{died}, qr/umask 077; ocp robocop bundle --output - >/, 'and how to redirect it';
    ok !$r->{seen}{api}, 'the cluster is not reached';
    is $r->{out}, '', 'STDOUT empty';
};

# --- 2. another release ---------------------------------------------------------

subtest 'a cluster of a newer release: refused under the lock, nothing of its own written' => sub {
    my $dir = project();
    my $r = run_bundle($dir, release => '999.0');
    is $r->{died}, OCP::Versions->newer_cluster_refusal('999.0'), 'the refusal ocp apply gives';
    is_deeply $r->{lock}, [ [ acquire => 'robocop bundle' ], [ release => 'robocop bundle' ] ],
        'the lock was taken first, and released on the way out';
    is_deeply $r->{api}->calls('ensure'), [ 'Namespace/ocp-system' ], 'only ocp-system, where the lock lives';
    is_deeply $r->{api}->calls('create'), [], 'no Lease';
    ok !$r->{seen}{ssh}, 'the control plane is not reached for the join token';
    ok !-e $dir->child($DEFAULT), 'no file';
};

# --- 3.-5. the happy path -------------------------------------------------------

my $RBAC = [ map { "$_->{kind}/$_->{metadata}{name}" }
             grep { ref $_ eq 'HASH' && $_->{kind} }
             YAML::XS::LoadFile('share/robocop/external/rbac.yaml') ];

subtest 'happy path: objects applied, Lease created, file with exactly the frozen keys' => sub {
    my $dir = project();
    my $secrets = FakeSecrets->new;
    my $r = run_bundle($dir, secrets => $secrets);
    is $r->{died}, '', 'no death' or diag $r->{died};
    is $r->{rv}, 0, 'exit 0';
    is $r->{out}, '', 'STDOUT empty: the bundle went to the file';
    no_secret_in($r->{err}, 'STDERR');
    is_deeply $secrets->{stored}, [ $JOIN ], 'the join token it read is stored in secrets.yaml (k503)';
    unlike $r->{err}, qr/\[WARN\] Join token not saved/, 'no unsaved-token warning on STDERR';

    is_deeply $r->{api}->calls('ensure'), [ 'Namespace/ocp-system', @$RBAC ],
        'ocp-system, then every object of rbac.yaml in order (the token Secret was absent)';
    is_deeply $r->{api}->calls('create'), [ 'Lease/robocop-external' ], 'the liveness Lease created';
    my $lease = $r->{api}{objects}{'Lease/robocop-external'};
    is_deeply $lease->{spec}, { holderIdentity => '', leaseDurationSeconds => 60 }, 'no holder, 60s';
    is $lease->{metadata}{namespace}, 'ocp-system', 'in ocp-system';
    is_deeply $r->{lock}, [ [ acquire => 'robocop bundle' ], [ release => 'robocop bundle' ] ], 'lock taken and released';
    like $r->{err}, qr/^\[ok\] robocop bundle written to \Q$dir\E\/\.ocp\/robocop-bundle\.json \(mode 0600\): .*provider tokens: hetzner-default$/m,
        'the summary on STDERR';

    my $file = $dir->child($DEFAULT);
    ok -f $file, 'written to .ocp/robocop-bundle.json';
    is +(stat $file)[2] & 07777, 0600, 'mode 0600';
    is +(stat $file->parent)[2] & 07777, 0700, '.ocp/ made 0700';
    ok -f $file->parent->child('.gitignore'), '.ocp/ ignores itself';

    my $b = JSON::MaybeXS->new(utf8 => 1)->decode($file->slurp_raw);
    is_deeply [ sort keys %$b ], \@FROZEN, 'exactly the frozen keys';
    is $b->{kind}, 'ocp-robocop-bundle', 'kind';
    is $b->{version}, 1, 'version 1';
    is $b->{cluster}, 'k482', 'cluster: ocp.yaml name';
    is $b->{ocpRelease}, $OCP::VERSION, 'ocpRelease: this ocp';
    is $b->{image}, OCP::Robocop::Manifest->image(OCP::Config->new(file => $dir->child('ocp.yaml')->stringify)),
        'image: the robocop image';
    is $b->{namespace}, 'ocp-system', 'namespace';
    is $b->{serverUrl}, 'https://203.0.113.10:9345', 'serverUrl: the join URL';
    is $b->{rke2Token}, $JOIN, 'rke2Token: the join token';
    is $b->{roboSshKey}, $ROBO_KEY, 'roboSshKey: the robo private key';
    is_deeply $b->{providers}, { 'hetzner-default' => { token => $HZ_TOKEN } }, 'providers: hetzner-default';

    my $kc = YAML::XS::Load($b->{kubeconfig});
    my ($ctx) = grep { $_->{name} eq $kc->{'current-context'} } @{ $kc->{contexts} };
    ok $ctx, 'the kubeconfig has its current context';
    my ($cl) = grep { $_->{name} eq $ctx->{context}{cluster} } @{ $kc->{clusters} };
    my ($us) = grep { $_->{name} eq $ctx->{context}{user} } @{ $kc->{users} };
    is $cl->{cluster}{server}, $ENDPOINT, 'kubeconfig server: the API server the CLI uses';
    is $cl->{cluster}{'certificate-authority-data'}, $CA_B64, 'kubeconfig CA: the token Secret\'s';
    is $us->{user}{token}, $SA_TOKEN, 'kubeconfig token: the ServiceAccount\'s';
    is $ctx->{context}{namespace}, 'ocp-system', 'namespace ocp-system';

    my $read = eval { OCP::Robocop::Controller->read_bundle("$file") };
    ok $read, 'robocop reads it' or diag $@;
};

subtest 'a token Secret and a Lease that are there are left alone' => sub {
    my $dir = project();
    my $api = FakeApi->new;
    $api->{objects}{'Secret/robocop-external-token'} = { kind => 'Secret', metadata => { name => 'robocop-external-token' },
        data => { token => MIME::Base64::encode_base64($SA_TOKEN, ''), 'ca.crt' => $CA_B64 } };
    my $held = { kind => 'Lease', metadata => { name => 'robocop-external' },
                 spec => { holderIdentity => 'robocop-external@box', leaseDurationSeconds => 60 } };
    $api->{objects}{'Lease/robocop-external'} = $held;

    my $r = run_bundle($dir, api => $api);
    is $r->{died}, '', 'no death' or diag $r->{died};
    is_deeply $r->{api}->calls('ensure'), [ 'Namespace/ocp-system', grep { $_ ne 'Secret/robocop-external-token' } @$RBAC ],
        'every object but the token Secret written';
    is_deeply $r->{api}->calls('create'), [], 'no Lease created';
    is $api->{objects}{'Lease/robocop-external'}, $held, 'the Lease is the one that was there';
    like $r->{err}, qr{^  \[ok\] Secret/robocop-external-token is there, left as it is$}m, 'said for the Secret';
    like $r->{err}, qr{^  \[ok\] Lease/robocop-external is there, left as it is$}m, 'said for the Lease';
};

subtest '--output -: STDOUT is the JSON document and nothing else' => sub {
    my $dir = project();
    my $r = run_bundle($dir, opts => { output => '-' });
    is $r->{died}, '', 'no death' or diag $r->{died};
    my $b = eval { JSON::MaybeXS->new(utf8 => 1)->decode($r->{out}) };
    ok $b, 'STDOUT parses as one JSON document' or diag $r->{out};
    is_deeply [ sort keys %{ $b // {} } ], \@FROZEN, 'with exactly the frozen keys';
    ok !-e $dir->child($DEFAULT), 'no file';
    like $r->{err}, qr/^\[ok\] robocop bundle written to STDOUT: /m, 'the summary on STDERR';
    no_secret_in($r->{err}, 'STDERR');
};

subtest 'secret_approved: the approval asked, and what the shared helper prints stays off STDOUT' => sub {
    my $dir = project(robocop => '{ run: external, security_level: secret_approved }');
    my $asked = 0;
    no warnings 'redefine';
    # An admin key this run already holds: the role says on the selected
    # handle that the PIN2 given earlier approves it.
    local *OCP::Cmd::Robocop::Bundle::cluster_ssh_key_if_known = sub { $asked++; FakeAdmin->new };
    my $r = run_bundle($dir, opts => { output => '-' });
    is $r->{died}, '', 'no death' or diag $r->{died};
    ok $asked, 'the secret_approved approval was asked for';
    like $r->{err}, qr/^  \[ok\] secret_approved: approved by the PIN2 given earlier in this run$/m,
        'its line went to STDERR';
    ok eval { JSON::MaybeXS->new(utf8 => 1)->decode($r->{out}) }, 'STDOUT is still the JSON document alone'
        or diag $r->{out};
};

package FakeAdmin { sub new { bless {}, shift } sub origin { 'admin' } }
package main;

subtest '--force replaces a file, mode 0600 again' => sub {
    my $dir = project();
    my $file = $dir->child('bundle.json');
    $file->spew('old');
    chmod 0644, "$file";
    my $r = run_bundle($dir, opts => { output => "$file", force => 1 });
    is $r->{died}, '', 'no death' or diag $r->{died};
    is +(stat $file)[2] & 07777, 0600, 'mode 0600';
    like $file->slurp_raw, qr/"kind"\s*:\s*"ocp-robocop-bundle"/, 'the bundle is in it';
};

# --- 6. provider tokens ---------------------------------------------------------

subtest 'providers: hetzner-default only with a hetzner provider; a missing token refused' => sub {
    my $r = run_bundle(project(provider => 'ssh'));
    is $r->{died}, '', 'ssh: no death' or diag $r->{died};
    my $file = $KEEP[-1]->child($DEFAULT);
    is_deeply(JSON::MaybeXS->new(utf8 => 1)->decode($file->slurp_raw)->{providers}, {}, 'ssh: providers empty');
    like $r->{err}, qr/provider tokens: none$/m, 'ssh: said so';

    my $dir = project();
    $r = run_bundle($dir, secrets => FakeSecrets->new(token => undef));
    like $r->{died}, qr/ocp\.yaml has a hetzner provider, but no Hetzner API token/, 'hetzner without a token: refused';
    is_deeply $r->{api}->calls('ensure'), [ 'Namespace/ocp-system' ], 'before anything of its own was written';
    ok !-e $dir->child($DEFAULT), 'no file';
};

done_testing;
