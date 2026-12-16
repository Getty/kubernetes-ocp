package OCP::Cmd::Init;
# ABSTRACT: Initialize OCP project

use Moo;
use MooX::Cmd;
use MooX::Options;
use Path::Tiny qw(path);
use File::Copy qw(copy move);
use JSON::MaybeXS ();

use OCP;
use OCP::Choices;
use OCP::Config;
use OCP::ErrorLine ();
use OCP::Hetzner::Picker;
use OCP::Keys;
use OCP::Password;
use OCP::Provider;
use OCP::Secrets;
use OCP::StateDir;

with 'OCP::Role::Cmd';

option hetzner => (
    is    => 'ro',
    doc   => 'Prompt for a Hetzner Cloud API token and store it encrypted',
);

option force => (
    is    => 'ro',
    short => 'f',
    doc   => 'Overwrite existing files',
);

option nogit => (
    is    => 'ro',
    doc   => 'Skip git initialization',
);

option name => (
    is     => 'ro',
    format => 's',
    doc    => 'Cluster name',
);

option dist => (
    is     => 'ro',
    format => 's',
    doc    => 'Kubernetes distribution: rke2 (default) or k3s',
);

option provider => (
    is     => 'ro',
    format => 's',
    doc    => 'Infrastructure provider: hetzner (default), ssh, or local',
);

option nopassword => (
    is    => 'ro',
    doc   => 'Dev mode: no PINs, one unencrypted key (ocp keys secure switches later)',
);

option host => (
    is     => 'ro',
    format => 's',
    doc    => 'SSH host (for --provider=ssh)',
);

option ssh_key => (
    is     => 'ro',
    format => 's',
    doc    => 'Use existing SSH private key (e.g. ~/.ssh/id_ed25519)',
);

# Where robocop runs (k482): the answer the --hetzner question asks for, as a
# flag for a run with no terminal. Off is the default, as an ocp.yaml without
# a robocop: block means.
our @ROBOCOP_PLACES = qw( none cluster external );

option robocop => (
    is     => 'ro',
    format => 's',
    doc    => 'Where robocop runs: none (default), cluster or external',
);

# The provider that lands in ocp.yaml. Hetzner is the default because that is
# what the spec means everywhere else: OCP::Config's _default_spec, write_spec
# and validation all read an absent provider as hetzner. It is also the only
# default under which a bare `ocp init` can do its job — scaffolding a project
# it cannot know the answers for yet — instead of dying on a missing --host.
# The token is a separate, later step (--hetzner), so init stays offline.
has _provider => (
    is      => 'lazy',
    builder => sub { $_[0]->provider // 'hetzner' },
);

# Whether it is safe to ask the user anything. A pipe, a CI job or the test
# suite has no one to answer, so every prompt below has to fall back to its
# default rather than block. Kept as an attribute so tests can set it.
has _interactive => (
    is      => 'lazy',
    builder => sub { -t STDIN ? 1 : 0 },
);

# Catalogue wrapper for the location/server-type pickers. Built from the
# stored token when it is needed; injectable so tests stay network-free.
has _picker => (is => 'rw');

# What the pickers settled on. Undef means "never asked" — write_spec then
# applies OCP::Config's defaults exactly as before.
has _location    => (is => 'rw');
has _server_type => (is => 'rw');

# Where robocop runs, from --robocop or the --hetzner question; undef writes
# no robocop: block.
has _robocop_place => (is => 'rw');

# What init reads of an ocp.yaml it keeps, declared as its spec_paths: the
# first control plane's provider (_effective_provider), which decides whether
# it makes the bootstrap key. OCP::Role::Cmd refuses their lines, validate()'s
# own, before init changes anything (k400). With --force init writes
# ocp.yaml anew and reads nothing of the old one.
sub spec_paths {
    my ($self) = @_;
    return () if $self->force;
    return ('control_planes', 'control_planes[1]', 'control_planes[1].provider');
}

sub execute {
    my ($self, $args, $chain) = @_;

    # Validate enum-shaped options before any side effect. The doc strings on
    # these options already advertise the valid set; refusing a typo at the
    # option boundary is the same discipline k67, k89 and k103 applied
    # elsewhere -- the rejection names what would have worked. A typo here
    # used to sail through CLI parsing and die far downstream (k124):
    # `ocp init --dist rke3` reached write_spec, `ocp init --provider
    # hetzner-cloud` wrote a spec with no control_planes block, and
    # `ocp init --ssh-key ~/.ssh/id_ed25519.pub` copied the public half into
    # the private slot.
    if (defined $self->dist && !grep { $_ eq $self->dist } @OCP::Config::DISTRIBUTIONS) {
        die OCP::Choices::unknown('dist', $self->dist, [ @OCP::Config::DISTRIBUTIONS ]);
    }

    if (defined $self->provider && !OCP::Provider->known_type($self->provider)) {
        die OCP::Choices::unknown('provider', $self->provider,
            [ OCP::Provider->types ]);
    }

    # --ssh-key takes the PRIVATE half: the .pub convention is universal
    # enough that "ends in .pub" catches the mistake the field exists for
    # (copying the public key into the private slot). No Available: line
    # here -- there is no second valid value, only a shape.
    if (defined $self->ssh_key && $self->ssh_key =~ /\.pub\z/) {
        die OCP::Choices::unknown('SSH key', $self->ssh_key, [],
            hint => "--ssh-key takes the PRIVATE key (no .pub extension);"
                  . " the public half is ssh_key + '.pub'.\n",
        );
    }

    # --host is only meaningful with --provider ssh. The converse -- ssh
    # without --host -- is the existing check further down; this one is the
    # silent counterpart k124 flagged: --host with any non-ssh provider
    # is dropped on the floor by write_spec (only the ssh branch reads it).
    if (defined $self->host && $self->_provider ne 'ssh') {
        die OCP::Choices::unknown('--host target', $self->host, [],
            hint => "--host is only used with --provider ssh; this init"
                  . " writes provider: " . $self->_provider
                  . " and --host would be ignored.\n",
        );
    }

    if (defined $self->robocop && !grep { $_ eq $self->robocop } @ROBOCOP_PLACES) {
        die OCP::Choices::unknown('robocop place', $self->robocop, [ @ROBOCOP_PLACES ]);
    }

    my $project_dir = path('.');
    my $config_file = $self->ocp->config;

    # --robocop writes the robocop: block of a NEW ocp.yaml. One that is kept
    # is never changed by init (_augment_existing_config adds no block), so
    # the flag would do nothing: said before anything is done.
    die "--robocop: $config_file exists and init keeps it, so the flag would be\n"
      . "ignored. Nothing was done. Write the robocop: block into $config_file\n"
      . "yourself, or pass --force to write the file anew.\n"
        if defined $self->robocop && -f $config_file && !$self->force;
    $self->_robocop_place($self->robocop);

    print "Initializing OCP project...\n\n";

    # Determine cluster name (--name flag or directory basename)
    my $name = $self->name // $project_dir->realpath->basename;

    # Check what already exists
    my $has_git       = -d '.git';
    my $has_config    = -f $config_file;
    my $has_gitignore = -f '.gitignore';
    my $has_ocp_dir   = -d '.ocp';

    my $secrets = OCP::Secrets->new(project_dir => $project_dir);

    #
    # Step 1: Git
    #
    if ($self->nogit) {
        print "[--] Skipping git (--nogit)\n";
    } elsif ($has_git) {
        print "[ok] Git repository exists\n";
    } else {
        print "[..] Initializing git repository\n";
        system('git', 'init', '--quiet');
        print "[ok] Git repository initialized\n";
    }

    #
    # Step 2: .gitignore
    #
    # Written with --nogit too (k215): --nogit is how a project lives in a
    # subdirectory of another repository, and there .ocp/ -- plaintext
    # age.key, decrypted SSH keys -- would otherwise be committed by the
    # next `git add .` in the surrounding repo.
    if ($has_gitignore) {
        # .ocp/ is the only thing OCP needs ignored — see _gitignore_content.
        my $content = path('.gitignore')->slurp;

        if ($content =~ /\.ocp\//) {
            print "[ok] .gitignore exists (has .ocp/)\n";
        } else {
            print "[..] Updating .gitignore\n";
            path('.gitignore')->append("\n# OCP\n.ocp/\n");
            print "[ok] Updated .gitignore\n";
        }
    } else {
        print "[..] Creating .gitignore\n";
        path('.gitignore')->spew(_gitignore_content());
        print "[ok] Created .gitignore\n";
    }

    #
    # Step 3: .ocp directory
    #
    if ($has_ocp_dir) {
        print "[ok] .ocp/ directory exists\n";
    } else {
        print "[..] Creating .ocp/ directory\n";
        OCP::StateDir::make_dir(path('.ocp'));    # 0700 (k372)
        print "[ok] Created .ocp/\n";
    }

    # .ocp/ ignores itself (k215): holds whatever rules the project or a
    # surrounding repository has, and survives a lost project .gitignore.
    # Written before any key lands in .ocp/ -- here, and by whatever else
    # makes .ocp/ first on a clone (OCP::StateDir, k371).
    print "[ok] Created .ocp/.gitignore\n"
        if OCP::StateDir::write_gitignore(path('.ocp'));

    #
    # Step 4: Age key
    #
    $self->_ensure_age_key($secrets);

    #
    # Step 4.5: Password-protect age.key (DEFAULT unless --nopassword)
    #
    unless ($self->nopassword) {
        if ($secrets->has_age_key_enc) {
            print "[ok] age.key.enc exists (password-protected)\n";
        } else {
            print "\n";
            print "Security Setup (Defense in Depth)\n";
            print "═" x 60, "\n";
            print "PIN1: Encrypts age.key (cluster access)\n";
            print "PIN2: Encrypts admin SSH key (server access)\n";
            print "Share PINs securely with team (NOT in git!)\n";
            print "═" x 60, "\n\n";


            my $pin1 = OCP::Password::prompt_new_pin('PIN1', 'cluster access');

            print "[..] Encrypting age.key with PIN1\n";
            $secrets->encrypt_age_key_with_password($pin1);
            print "[ok] age.key.enc created (git this!)\n";
            print "\n";
        }
    }

    #
    # Step 5a: Bootstrap SSH key (.ocp/id_ed25519)
    #
    $self->_ensure_bootstrap_key($secrets);

    #
    # Step 5b: Two-Tier SSH keys (robocop + admin) — secure mode only
    #
    my $keys_mgr = OCP::Keys->new(project_dir => $project_dir);

    unless ($self->nopassword) {
        # Secure mode (default): Two-tier SSH keys in keys.yaml
        my $existing = $keys_mgr->list_keys;

        if (@$existing && grep { $_->{purpose} eq 'automation' } @$existing) {
            print "[ok] SSH keys exist in keys.yaml\n";
        } else {
            print "[..] Generating two-tier SSH keys\n";

            # PIN2 before the keys: the admin key is born under it. The pair
            # itself comes from OCP::Keys, where `ocp keys secure` (k96) gets
            # the very same pair when it moves a dev-mode project over.
            my $pin2 = OCP::Password::prompt_new_pin('PIN2', 'admin SSH access');

            my $made = $keys_mgr->add_cluster_keys(pin2 => $pin2, datestamp => _datestamp());

            print "[ok] Generated SSH keys:\n";
            print "     - $made->{automation}{name} (automation, age encrypted)\n";
            print "     - $made->{admin}{name} (admin, age+PIN2 encrypted)\n";
            print "     Stored in keys.yaml (encrypted)\n";
        }
    }

    #
    # Step 6: Hetzner token
    #
    if ($self->hetzner) {
        my $token = $secrets->hetzner_token;
        if ($token) {
            print "[ok] Hetzner token configured\n";
        } else {
            print "\n";
            print "Hetzner Cloud API Token required.\n";
            print "Get one at: https://console.hetzner.cloud/ -> Project -> Security -> API tokens\n\n";
            # A credential — read it the way every PIN is read
            # (OCP::Password::prompt_password): echo OFF, prompt on STDERR.
            # A bare <STDIN> echoed the token into scrollback / tmux / a
            # `script` capture (k141) — the one secret in this file that was
            # not hidden, and the most powerful of them (it creates and
            # deletes paid servers and reads the whole Hetzner project).
            my $input = OCP::Password::prompt_password("Enter Hetzner API token: ");

            if ($input) {
                $secrets->set_hetzner_token($input);
                print "[ok] Hetzner token saved (encrypted)\n";
            } else {
                print STDERR "[!!] No token provided. Run 'ocp init --hetzner' again.\n";
            }
        }
    }

    #
    # Step 6.5: Hetzner location and server type
    #
    # The catalogue is only readable once the token is in hand, so the pickers
    # sit directly behind the token step — and only on the path that asked for
    # a token in the first place. Whatever is not answered stays at the
    # defaults OCP::Config writes anyway, so a run without a terminal, without
    # a token or with the API unreachable produces the same ocp.yaml as before.
    if ($self->hetzner && $self->_provider eq 'hetzner' && (!$has_config || $self->force)) {
        $self->_prompt_hetzner_control_plane($secrets);
    }

    #
    # Step 6.6: where robocop runs (k482)
    #
    # Recommended with Hetzner, so the --hetzner path asks; off stays the
    # default, and a run with no terminal or --robocop asks nothing.
    if ($self->hetzner && $self->_provider eq 'hetzner' && (!$has_config || $self->force)
        && !defined $self->robocop) {
        $self->_prompt_robocop;
    }

    #
    # Step 7: ocp.yaml
    #
    if ($has_config && !$self->force) {
        print "[ok] $config_file exists\n";

        # Augment: add missing sections to existing config
        my $augmented = $self->_augment_existing_config($config_file);
        if ($augmented) {
            print "     Added missing config: $augmented\n";
        }
    } else {
        print "[..] Creating $config_file\n";

        my $dist = $self->dist // 'rke2';

        my %opts = (
            name             => $name,
            dist             => $dist,
        );

        # Detect system settings (timezone, locale) from current machine
        my $system = _detect_system_settings();
        $opts{system} = $system if $system && %$system;

        $opts{ssh_private_key} = '.ocp/id_ed25519';
        $opts{ssh_public_key}  = '.ocp/id_ed25519.pub';

        my $provider = $self->_provider;

        # Validate: SSH provider requires --host
        if ($provider eq 'ssh' && !$self->host) {
            die "ERROR: SSH provider requires --host parameter.\n\n" .
                "Did you mean:\n" .
                "  ocp init --provider ssh --host yourserver.com\n" .
                "  ocp init --provider local (for localhost)\n" .
                "  ocp init (for Hetzner Cloud, the default provider)\n";
        }

        $opts{provider} = $provider;
        $opts{host}     = $self->host;

        # Only set when a picker actually ran; write_spec falls back to
        # OCP::Config's defaults for anything left undef.
        $opts{location}    = $self->_location    if $self->_location;
        $opts{server_type} = $self->_server_type if $self->_server_type;

        OCP::Config->write_spec($config_file, %opts);
        $self->_write_robocop_block($config_file);
        print "[ok] Created $config_file\n";
        if ($system && %$system) {
            my @parts;
            push @parts, "timezone: $system->{timezone}" if $system->{timezone};
            push @parts, "locale: $system->{locale}" if $system->{locale};
            print "     System: ", join(', ', @parts), " (detected from host)\n" if @parts;
        }
    }

    #
    # Summary
    #
    print "\n";
    print "=" x 50, "\n";
    print "OCP project initialized: $name\n";
    print "=" x 50, "\n\n";

    print "Files created:\n";
    print "  ocp.yaml        - Cluster specification (edit this)\n";
    print "  keys.yaml       - Encrypted SSH keys (git ✓)\n" unless $self->nopassword;
    print "  secrets.yaml    - Encrypted secrets (git ✓)\n" if $secrets->has_secrets_file;
    if ($secrets->has_age_key_enc) {
        print "  age.key.enc     - Password-protected age key (git ✓)\n";
    }
    print "  .ocp/           - Keys & cache (gitignored)\n";
    print "  .gitignore      - Git ignore rules\n";
    print "\n";

    if ($secrets->has_age_key_enc) {
        print "🔐 Security (Defense in Depth - Two-Tier SSH Keys):\n";
        print "  PIN1: Encrypts age.key (cluster access)\n";
        print "  PIN2: Encrypts admin SSH key (control plane deployment)\n";
        print "\n";
        print "  admin-key:\n";
        print "    - Control plane deployment (ocp apply)\n";
        print "    - Manual SSH access (ocp ssh)\n";
        print "    - Protected with age+PIN2 encryption\n";
        print "\n";
        print "  robo-key:\n";
        print "    - Worker node automation ONLY (used by robocop controller)\n";
        print "    - Protected with age encryption (no PIN2)\n";
        print "    - Injected into robocop memory (never on disk!)\n";
        print "    - CANNOT access control planes!\n";
        print "\n";
        # A bootstrap key in a secure-mode project is a leftover from before
        # the two-tier decision. It is kept — machines may still have it in
        # authorized_keys — but nothing in OCP reaches for it here any more,
        # and saying so is the difference between a smooth migration and an
        # operator wondering why their key stopped working.
        if (-f '.ocp/id_ed25519') {
            print "  bootstrap-key (.ocp/id_ed25519) — LEGACY:\n";
            print "    - Secure mode no longer uses it: every machine, on every\n";
            print "      provider, is reached with the admin key\n";
            print "    - Kept, not deleted: machines set up earlier still have\n";
            print "      its public half in authorized_keys\n";
            print "    - Migrate by adding the admin key there as well:\n";
            print "      ocp keys show --purpose admin\n";
            print "\n";
        }
        print "  Team sharing: Repo (git) + PIN1 + PIN2 (via 1Password/Signal)\n";
    } elsif (!$self->nopassword) {
        print "🔐 Security Notes:\n";
        print "  Two-tier SSH keys stored in keys.yaml (encrypted)\n";
        print "  Admin key: every machine, every provider (PIN2)\n";
        print "  Robocop key: workers only (automation, no PIN2)\n";
        print "  .ocp/id_ed25519 is a LEGACY bootstrap key — unused in secure\n"
            . "  mode; add the admin key to authorized_keys to migrate\n"
            if -f '.ocp/id_ed25519';
    } else {
        print "⚠️  Dev Mode (--nopassword):\n";
        print "  Single SSH key in .ocp/id_ed25519 (NOT encrypted)\n";
        print "  For development only! Use default mode for production.\n";
        print "  Switch this project to secure mode later: ocp keys secure\n";
    }

    # SSH provider instructions: which public keys does a human have to put on
    # the machines? Which ones follows the mode -- and, in secure mode, the
    # machine's role.
    #
    #   secure  -> the control plane (--host) needs the ADMIN key: `ocp
    #              apply`, `ocp ssh`, `ocp update` and `ocp destroy` reach it
    #              with that. Every ssh WORKER needs the admin key AND the robo
    #              key: robocop joins and tears workers down with the robo
    #              key, while `ocp node rm`, `ocp ssh` and a CLI join use the
    #              admin key (k209). Hetzner gets both through the API; here a
    #              human carries them, and `ocp keys authorized-keys` prints
    #              them. This block used to say "that one key is all of it",
    #              which held for the control plane and locked workers out.
    #   dev     -> the bootstrap key, the only key material a --nopassword
    #              project has.
    #
    # The bootstrap key is never among them in secure mode: naming it next to
    # the admin key (as this block did while it still existed there) is how an
    # operator ends up authorising the wrong one.
    # _effective_provider, not _provider: a bare `ocp init` re-run inside an
    # existing ssh project passes no --provider, and that re-run is exactly
    # how an operator asks "what do I have to do now?" during the migration.
    my $init_provider = $self->_effective_provider($has_config);
    if ($init_provider eq 'ssh') {
        my $pubkey_path = path('.ocp/id_ed25519.pub');

        # Print the key itself where we can — it is what gets pasted, and the
        # public half needs no PIN2 (OCP::Keys, ENCRYPTION LAYERS). Falling
        # back to naming `ocp keys show` keeps init from ever failing here.
        my ($pubkey, $label);
        if ($self->nopassword) {
            if (-f $pubkey_path) {
                $pubkey = $pubkey_path->slurp;
                $label  = 'bootstrap';
            }
        }
        else {
            $pubkey = eval {
                my ($admin) = grep { ($_->{purpose} // '') eq 'admin' && !$_->{deprecated} }
                              @{ $keys_mgr->list_keys };
                $admin && $admin->{public};
            };
            $label = 'admin';
        }
        chomp $pubkey if defined $pubkey;

        if (!$self->nopassword || defined $pubkey) {
            print "\n";
            print "!" x 50, "\n";
            print "SSH PROVIDER - Manual Setup Required\n";
            print "!" x 50, "\n\n";

            print "You supplied this key with --ssh-key; skip if it is already\n"
                . "deployed.\n\n" if $self->ssh_key && $self->nopassword;

            print "Add the $label public key to your server:\n\n";
            if (defined $pubkey && length $pubkey) {
                print "  $pubkey\n\n";
            }
            else {
                print "  ocp keys authorized-keys --purpose admin\n\n";
            }

            print "Commands to run as root on your server";
            print " (${\($self->host)})" if $self->host;
            print ":\n";
            print "  mkdir -p ~/.ssh\n";
            print "  echo '"
                . (defined $pubkey && length $pubkey ? $pubkey : '<the key above>')
                . "' >> ~/.ssh/authorized_keys\n";
            print "  chmod 700 ~/.ssh\n";
            print "  chmod 600 ~/.ssh/authorized_keys\n";

            unless ($self->nopassword) {
                print "\n";
                print "That is the control plane. Two keys reach this cluster's\n";
                print "machines in secure mode:\n";
                print "  admin  'ocp apply', 'ocp ssh', 'ocp update', 'ocp node add/rm'\n";
                print "         and 'ocp destroy' -- the control plane needs this one.\n";
                print "  robo   robocop, which joins and tears down workers with it.\n";
                print "Every ssh worker needs BOTH in root's authorized_keys: robocop\n";
                print "joins it with the robo key, 'ocp node rm', 'ocp ssh' and a join\n";
                print "from the CLI use the admin key. Print them any time with:\n";
                print "  ocp keys authorized-keys                  # admin + robo: a worker\n";
                print "  ocp keys authorized-keys --purpose admin  # admin: a control plane\n";
                print "e.g. ocp keys authorized-keys | ssh root\@WORKER 'cat >> ~/.ssh/authorized_keys'\n";
                print "\n";
                print "Nothing checks this in advance. The first command that\n";
                print "opens an SSH connection is what finds out whether the keys\n";
                print "arrived.\n";

                # The migration case, stated where the operator is already
                # looking at authorized_keys.
                if (-f $pubkey_path) {
                    print "\n";
                    print "NOTE: .ocp/id_ed25519 exists in this project. If your\n";
                    print "      machines were set up with it, ADD the admin key\n";
                    print "      above — do not replace anything yet. Secure mode\n";
                    print "      does not use the bootstrap key any more.\n";
                }
            }
        }
    }

    # Local provider: OCP still installs the control plane over SSH, it just
    # connects to 127.0.0.1 (self-ssh-local). So the SAME one key has to sit in
    # THIS machine's own authorized_keys, or `ocp apply` cannot open the local
    # connection and fails as "SSH not reachable" against localhost -- exactly
    # the pikachu stumble. Which key follows the mode, like the ssh block above:
    # secure distributes the admin key (`ocp keys show --purpose admin`), dev the
    # bootstrap key that is the only credential a --nopassword project has.
    if ($init_provider eq 'local') {
        my ($pubkey, $label);
        if ($self->nopassword) {
            my $pubkey_path = path('.ocp/id_ed25519.pub');
            if (-f $pubkey_path) {
                $pubkey = $pubkey_path->slurp;
                $label  = 'bootstrap';
            }
        }
        else {
            $pubkey = eval {
                my ($admin) = grep { ($_->{purpose} // '') eq 'admin' && !$_->{deprecated} }
                              @{ $keys_mgr->list_keys };
                $admin && $admin->{public};
            };
            $label = 'admin';
        }
        chomp $pubkey if defined $pubkey;

        # The same guard the ssh block above uses. In dev mode a project can
        # have no .ocp/id_ed25519.pub (e.g. --ssh-key named a private key with
        # no public half), which leaves $label/$pubkey undef. Printing then
        # produced "Add the  public key" with an empty label and an
        # `ocp keys show --purpose admin` fallback a --nopassword project has no
        # keys.yaml to answer. Stay silent instead (k141), exactly as the ssh
        # sibling does. Secure mode always has an admin key, so the guard is
        # only ever false in that dev-mode edge.
        if (!$self->nopassword || defined $pubkey) {
            print "\n";
            print "!" x 50, "\n";
            print "LOCAL PROVIDER - Self-SSH Setup Required\n";
            print "!" x 50, "\n\n";

            print "OCP installs the control plane over SSH to 127.0.0.1, so the\n";
            print "$label public key must be in THIS machine's own authorized_keys\n";
            print "(self-ssh-local) for `ocp apply` to reach localhost.\n\n";

            print "Add the $label public key to root's authorized_keys:\n\n";
            if (defined $pubkey && length $pubkey) {
                print "  $pubkey\n\n";
            }
            else {
                print "  ocp keys show --purpose admin\n\n";
            }

            print "Commands to run as root on this machine:\n";
            print "  mkdir -p ~/.ssh\n";
            print "  echo '"
                . (defined $pubkey && length $pubkey ? $pubkey : '<the key above>')
                . "' >> ~/.ssh/authorized_keys\n";
            print "  chmod 700 ~/.ssh\n";
            print "  chmod 600 ~/.ssh/authorized_keys\n";

            unless ($self->nopassword) {
                print "\n";
                print "Print it again any time with:\n";
                print "  ocp keys show --purpose admin\n";
                print "\n";
                print "Nothing checks this in advance. `ocp apply` is what finds out\n";
                print "whether self-ssh to 127.0.0.1 works.\n";
            }
        }
    }

    # Hetzner is the default provider, so a bare `ocp init` can land here
    # without the user ever having been asked for a token. Say so now rather
    # than letting `ocp apply` be the one to find out.
    if ($init_provider eq 'hetzner' && !$secrets->hetzner_token) {
        print "\n";
        print "!" x 50, "\n";
        print "HETZNER PROVIDER - API Token Required\n";
        print "!" x 50, "\n\n";
        print "ocp.yaml uses the Hetzner provider (the default).\n";
        print "Store a token before deploying:\n\n";
        print "  ocp init --hetzner\n\n";
        print "Or switch to a machine you already have:\n";
        print "  ocp init --force --provider ssh --host yourserver.com\n";
        print "  ocp init --force --provider local\n";
    }

    print "\n";
    print "Next steps:\n";
    unless ($self->nopassword) {
        print "  1. Review and edit ocp.yaml\n";
        print "  2. Deploy control plane: ocp apply (requires PIN2)\n";
        print "  3. Inspect cluster: ocp status\n";
        print "  4. Export kubeconfig: ocp kubeconfig -e\n";
    } else {
        # Dev mode
        print "  1. Review and edit ocp.yaml\n";
        print "  2. Deploy cluster: ocp apply\n";
        print "  3. Inspect cluster: ocp status\n";
        print "  4. Export kubeconfig: ocp kubeconfig -e\n";
    }
    print "\n";

    return 0;
}

# Only .ocp/ belongs here. Everything OCP writes outside it — keys.yaml,
# secrets.yaml, age.key.enc, kubeconfig.yaml — is encrypted and MUST stay
# committable; an entry that swallows one of those only shows up when a
# colleague clones the project and finds the cluster unreachable.
sub _gitignore_content {
    return <<'GITIGNORE';
# OCP - Omni Control Plane
# Decrypted state and cache. The encrypted files (keys.yaml, secrets.yaml,
# age.key.enc, kubeconfig.yaml) belong in git — do not ignore them.
.ocp/

# Editor
*~
*.swp
.idea/
.vscode/

# OS
.DS_Store
Thumbs.db
GITIGNORE
}

sub _datestamp {
    my @t = gmtime;
    return sprintf('%04d%02d%02d', $t[5]+1900, $t[4]+1, $t[3]);
}

# Which provider this project actually deploys with. Deliberately not the same
# question as _provider, which answers "what should a NEW ocp.yaml say" and
# defaults to hetzner. A bare `ocp init` re-run inside an existing ssh project
# passes no --provider, so _provider would report hetzner and Step 5a would
# skip the bootstrap key — which is exactly the case of someone switching
# ocp.yaml over to provider: ssh and re-running init to pick the key up.
sub _effective_provider {
    my ($self, $has_config) = @_;

    # Step 7 is about to (over)write ocp.yaml, so the flags are the answer.
    return $self->_provider if !$has_config || $self->force;

    # Otherwise the file that will survive this run is the authority. Read
    # raw: this is reached only without --force, where spec_paths declares
    # the first entry and its provider, so a control_planes: [ foo ] or a
    # provider that is a list was refused before execute ran (k400, k401).
    my $cps = eval { OCP::Config->new(file => $self->ocp->config)->control_planes };
    return $self->_provider unless $cps && @$cps;
    return $cps->[0]{provider} // 'hetzner';
}

# Step 4, the age key — and the one place in init where asking the wrong
# question destroys the project.
#
# `has_age_key` answers "is there a key on this machine". That is not the
# question here. .ocp/ is gitignored (ADR 0004), while keys.yaml, secrets.yaml
# and age.key.enc are committed on purpose, so the second person to clone the
# repo has all the encrypted material and none of the key. Init used to ask
# has_age_key, hear "no", and generate a fresh keypair over .ocp/age.pub — and
# from that point keys.yaml was bound to a recipient whose private half no
# longer existed anywhere. `ocp init`, the documented first command, was how
# you lost the project (k86).
#
# The question is whether this PROJECT already has a key. age.key.enc and the
# plaintext `sops: age: - recipient:` block of the committed files answer it
# without holding any key at all, which is what project_has_age_key reads.
#
# OCP::Cmd::Apply's dev-mode branch runs the same has_age_key check and is
# right to: it states that it deliberately does not touch age.key.enc, so in
# that mode there is no committed key material a fresh key could devalue. This
# is the same reasoning with the answer secure mode needs — the boundary that
# was drawn there and not here.
sub _ensure_age_key {
    my ($self, $secrets) = @_;

    if ($secrets->has_age_key) {
        # Having a key is not the same as having THE key. A clone that ran an
        # older `ocp init` is left holding a minted one, and its only symptom
        # is a SOPS error from wherever the next run reaches first. Say it
        # here, with the way out.
        #
        # Not OCP::ErrorLine::one_line (k363), here or at the unlock below:
        # OCP::Secrets' refusal is a block of lines -- the recipients the key
        # opens and the ones each file needs, in aligned columns (k375) --
        # that this refusal indents under its own words. one_line would fold
        # it into one line and its columns into single spaces.
        unless (eval { $secrets->check_local_age_key; 1 }) {
            my $why = $@ || "unknown error\n";
            $why =~ s/ at \S+ line \d+\.?\s*\z//;
            chomp $why;
            die "ERROR: The age key in .ocp/ does not open this project.\n\n"
              . join('', map { "  $_\n" } split /\n/, $why) . "\n"
              . "Nothing committed was changed. Remove .ocp/age.key and\n"
              . ".ocp/age.pub and run 'ocp init' again — it will unlock the\n"
              . "project's own key from age.key.enc with PIN1.\n";
        }

        print "[ok] Age encryption key exists\n";
        # A checkout can hold the private key without the public one; the
        # recipient file is what every encrypt path reads.
        $secrets->restore_age_recipient;
        return;
    }

    unless ($secrets->project_has_age_key) {
        # Genuinely new project: nothing committed, nothing to devalue.
        print "[..] Generating age encryption key\n";
        my $keys = $secrets->generate_age_key;
        print "[ok] Generated age key: $keys->{public_key}\n";
        return;
    }

    # From here on the project has a key and this checkout does not. Generating
    # is off the table; the only question is whether we can unlock it.
    my $bindings = $secrets->age_key_bindings;
    my $bound    = join ', ', map { $_->{file} } @$bindings;

    # No age.key.enc: reaching here at all means a SOPS file named a recipient,
    # so there is always something to name back.
    unless ($secrets->has_age_key_enc) {
        die "ERROR: This project is encrypted, and its age key is not in this\n"
          . "       checkout.\n\n"
          . "  Encrypted here: $bound\n"
          . "  Missing:        .ocp/age.key — and there is no age.key.enc to\n"
          . "                  unlock it with.\n\n"
          . ".ocp/ is gitignored, so a clone never carries the key. Copy\n"
          . ".ocp/age.key from whoever created the project.\n\n"
          . "Not generating a new one: it would replace .ocp/age.pub and leave\n"
          . "$bound unreadable for good.\n";
    }

    if ($self->nopassword) {
        die "ERROR: --nopassword cannot be applied to a project that is already\n"
          . "       set up in secure mode.\n\n"
          . "  Found: age.key.enc" . ($bound ? " (and $bound)" : '') . "\n\n"
          . "Unlocking that key needs PIN1, and --nopassword promises never to\n"
          . "ask for a PIN. Re-run 'ocp init' without --nopassword.\n";
    }

    print "[..] This project already has an age key — unlocking it\n";
    print "     .ocp/ is gitignored, so this checkout has no copy of it.\n";
    print "     Bound to it: $bound\n" if $bound;

    my $pin1 = OCP::Password::prompt_password("Enter PIN1 (cluster access): ");

    # Kept as lines, not one_line, as the refusal above is (k363).
    unless (eval { $secrets->decrypt_age_key_with_password($pin1); 1 }) {
        my $why = $@ || "unknown error\n";
        $why =~ s/ at \S+ line \d+\.?\s*\z//;
        chomp $why;
        die "ERROR: Could not unlock this project's age key from age.key.enc.\n\n"
          . join('', map { "  $_\n" } split /\n/, $why) . "\n"
          . "Wrong PIN1, or age.key.enc does not belong to this project.\n"
          . "Nothing was written — "
          . ($bound ? "$bound is untouched and still opens for\nwhoever holds the key.\n"
                    : "the project is untouched.\n");
    }

    printf "[ok] Age key unlocked: %s\n", $secrets->age_recipient // '(unknown)';

    return;
}

# The bootstrap key: .ocp/id_ed25519, dev mode's single credential.
#
# It is created under exactly the condition that makes something read it, and
# since the two-tier decision that condition is `--nopassword` and nothing
# else. OCP::ClusterKey reaches for this file in dev mode only; secure mode
# opens every machine on every provider with the admin key from keys.yaml.
#
# Why not for `provider: ssh` in secure mode any more: the difference between
# the ssh provider and Hetzner was never which key the machine trusts, only
# who puts it there — the Hetzner API before the server exists, or a human
# with `ocp keys show --purpose admin`. Keeping a third, PIN-less key alive
# for one provider bought nothing and cost the model its shape. A secure-mode
# ssh project is told to distribute the ADMIN public key instead (see the
# report block in execute).
#
# The idempotency guard below sits in FRONT of this gate and stays there: a
# project that already has a bootstrap key has machines authorised with it,
# and `ocp init` must never be the command that removes it. Migrating is
# adding the admin key to authorized_keys, not deleting anything locally.
#
# It is deliberately NOT behind PIN2: dev mode promises never to prompt.
sub _ensure_bootstrap_key {
    my ($self, $secrets) = @_;

    my $target = '.ocp/id_ed25519';

    # --ssh-key was previously read only on the dev-mode branch, so in secure
    # mode it was accepted and then silently dropped. It is evaluated in both
    # modes now, and wherever it cannot be honoured it says so out loud.
    my $source = $self->ssh_key;
    if (defined $source) {
        $source =~ s/\A~/$ENV{HOME}/;
        undef $source if $source eq $target;
    }

    # Maintaining a key that already exists is provider-agnostic on purpose.
    # A project that has one has it for a reason, whatever its provider says
    # today, and this branch is the whole guard between a key already in
    # service and OCP::Secrets::generate_ssh_key, which unlinks before it
    # generates. Regenerating it would lock the operator out of machines whose
    # authorized_keys already carry its public half.
    if (-f $target) {
        unless ($source && $self->force) {
            print "[ok] SSH bootstrap key exists ($target)\n";
            if ($source) {
                print "     Keeping it — --ssh-key $source was NOT used.\n";
                print "     Your machines already trust the existing key;\n";
                print "     replacing it would lock you out. Use --force to\n";
                print "     replace it anyway.\n";
            }
            return;
        }
        # --force with an explicit --ssh-key: an operator asking for the
        # replacement by name. Fall through to the copy below.
    }
    elsif (!$self->nopassword) {
        # Nothing reads a bootstrap key in secure mode, on any provider.
        if (defined $self->ssh_key) {
            print STDERR "[!!] --ssh-key is not used in secure mode.\n";
            print "     Only a --nopassword project authenticates with the\n";
            print "     bootstrap key .ocp/id_ed25519. Here every machine is\n";
            print "     reached with the admin key from keys.yaml, whatever the\n";
            print "     provider. No key was created from --ssh-key.\n";
            print "     Distribute this instead: ocp keys show --purpose admin\n";
        }
        return;
    }

    if ($source) {
        die "SSH key not found: $source\n" unless -f $source;
        copy($source, $target) or die "Failed to copy private key: $!\n";
        copy("$source.pub", "$target.pub") if -f "$source.pub";
        chmod 0600, $target;
        print "[ok] Copied SSH bootstrap key from $source\n";
        return;
    }

    # --ssh-key pointed at $target itself and $target does not exist: that is
    # a typo worth reporting, not a reason to generate something else.
    die "SSH key not found: " . $self->ssh_key . "\n" if defined $self->ssh_key;

    print "[..] Generating SSH bootstrap key ($target)\n";
    my $ssh_keys = $secrets->generate_ssh_key;
    print "[ok] Generated SSH bootstrap key: $ssh_keys->{public_key}\n";

    return;
}

# Ask which location and which server type the control plane should use.
# Every exit before the prompts leaves _location/_server_type undef, which is
# how "keep the defaults" is expressed — this must never be the step that
# makes `ocp init` hang or fail.
sub _prompt_hetzner_control_plane {
    my ($self, $secrets) = @_;

    return unless $self->_interactive;

    my $picker = $self->_picker;
    unless ($picker) {
        my $token = $secrets && $secrets->hetzner_token
            or return;
        $picker = OCP::Hetzner::Picker->new(token => $token);
    }

    # Whether a server type can be ordered is a per-location fact (k246), so
    # the type list is cut for the location just chosen (k260). Both
    # catalogues are read here, before the first question: the Picker caches
    # them, so nothing between the two prompts goes back to the network, and
    # an unreadable catalogue still means nothing is asked. A location where
    # no server type can be ordered is no answer, so it is not offered.
    my $locations = eval {
        [ grep { @{ $picker->server_type_options(location => $_->{value}) } }
            @{ $picker->location_options } ]
    };
    my $why = $@;

    unless ($locations && @$locations) {
        print STDERR $locations
            ? "[!!] No Hetzner location offers a server type that can be ordered — keeping the defaults\n"
            : '[!!] Could not read the Hetzner catalogue: '
              . $self->_catalogue_error($why, $picker->token)
              . " — keeping the defaults\n";
        return;
    }

    my %default = %OCP::Config::HETZNER_DEFAULTS;

    print "\n";
    print "Control plane placement (Enter keeps the default)\n";

    my $location = _pick('Location:', $locations, $default{location});
    my $type     = defined $location
        ? _pick("Server type (orderable in $location):",
            $picker->server_type_options(location => $location),
            $default{server_type})
        : undef;

    # Only reachable when the default was not on a list and STDIN closed
    # before a choice: half a placement is not written.
    unless (defined $type) {
        printf STDERR "[!!] No %s chosen — keeping the defaults (%s in %s)\n",
            (defined $location ? 'server type' : 'location'),
            $default{server_type}, $default{location};
        return;
    }

    $self->_location($location);
    $self->_server_type($type);

    printf "[ok] Control plane: %s in %s\n", $type, $location;

    return;
}

# Why the catalogue could not be read, as one line for STDERR (k265): what
# WWW::Hetzner raised -- the API's message, or the status and body text when
# the body has none; a transport failure arrives as LWP's reason -- without
# the Perl source locations croak and LWP append, and with the token masked
# should an answer ever echo it back. OCP::ErrorLine, shared with the keys
# commands since k342.
# The --hetzner question: where robocop runs. Only at a terminal; Enter, a
# closed STDIN or an answer not on the list keeps none.
sub _prompt_robocop {
    my ($self) = @_;
    return unless $self->_interactive;

    print "\n";
    print "robocop replaces failed workers and brings new ones up while this machine\n";
    print "is off. Recommended with Hetzner. Without it, ocp apply brings every node up.\n";

    my $place = _pick('Where should robocop run?', [
        { value => 'none',     label => 'none      -- no robocop, no provider token in the cluster' },
        { value => 'cluster',  label => 'cluster   -- in the cluster, installed by ocp apply' },
        { value => 'external', label => 'external  -- anywhere else, from `ocp robocop bundle`' },
    ], 'none');

    $self->_robocop_place($place);
    printf "[ok] robocop: %s\n", $place // 'none';
    return;
}

# The robocop: block of a new ocp.yaml: robocop: true for the cluster,
# robocop: { run: external } outside it, none at all for none -- off is what
# an ocp.yaml without the block means. Added to the file write_spec wrote.
sub _write_robocop_block {
    my ($self, $config_file) = @_;
    my $place = $self->_robocop_place // 'none';
    return if $place eq 'none';

    my $ocp  = OCP->instance;
    my $spec = $ocp->load_file($config_file);
    $spec->{robocop} = $place eq 'cluster' ? JSON::MaybeXS::true() : { run => 'external' };
    $ocp->dump_file($config_file, $spec);
    return;
}

sub _catalogue_error {
    my ($self, $err, $token) = @_;
    return OCP::ErrorLine::one_line($err, mask => $token);
}

# Print a { label, value } list and read one choice from STDIN. Accepts the
# number from the list or the value itself. With $wanted on the list it is
# the default: a bare Enter, a closed STDIN or an answer that is not on the
# list keeps it. A $wanted that is not on the list -- the default server type
# where the chosen location cannot order it -- is not offered at all: only a
# choice from the list counts, anything else asks again, and a closed STDIN
# returns undef.
sub _pick {
    my ($prompt, $options, $wanted) = @_;

    my $default = (defined $wanted && grep { $_->{value} eq $wanted } @$options)
        ? $wanted
        : undef;

    print "\n$prompt\n";
    my $n = 0;
    for my $opt (@$options) {
        $n++;
        printf "  %2d) %s%s\n", $n, $opt->{label},
            (defined $default && $opt->{value} eq $default ? '  [default]' : '');
    }
    print "  No default: $wanted is not on this list\n"
        if defined $wanted && !defined $default;

    while (1) {
        print defined $default ? "Choice [$default]: " : 'Choice: ';

        my $input = <STDIN>;
        return $default unless defined $input;
        chomp $input;
        $input =~ s/\A\s+//;
        $input =~ s/\s+\z//;

        unless (length $input) {
            return $default if defined $default;
            next;
        }

        return $options->[$input - 1]{value}
            if $input =~ /\A[0-9]+\z/ && $input >= 1 && $input <= @$options;

        for my $opt (@$options) {
            return $opt->{value} if $opt->{value} eq $input;
        }

        unless (defined $default) {
            print "  '$input' is not on the list\n";
            next;
        }

        print "  '$input' is not on the list — keeping $default\n";
        return $default;
    }
}

sub _augment_existing_config {
    my ($self, $config_file) = @_;

    my $ocp = OCP->instance;
    my $spec = $ocp->load_file($config_file);
    return unless $spec && ref $spec eq 'HASH';

    my @added;

    # system section: detect and add if missing
    unless (exists $spec->{system}) {
        my $system = _detect_system_settings();
        if ($system && %$system) {
            $spec->{system} = $system;
            my @parts;
            push @parts, "timezone=$system->{timezone}" if $system->{timezone};
            push @parts, "locale=$system->{locale}" if $system->{locale};
            push @added, "system (" . join(', ', @parts) . ")" if @parts;
        }
    }

    # Future: add more missing sections here
    # e.g. unless (exists $spec->{registry}) { ... }

    if (@added) {
        $ocp->dump_file($config_file, $spec);
        return join(', ', @added);
    }

    return;
}

sub _detect_system_settings {
    my %system;

    # Detect timezone
    my $tz = _detect_timezone();
    $system{timezone} = $tz if $tz && $tz ne 'UTC';

    # Detect locale
    my $locale = _detect_locale();
    $system{locale} = $locale if $locale && $locale ne 'en_US.UTF-8';

    # NTP defaults to true, only write if different
    # (always enabled by default, no need to detect)

    return \%system;
}

sub _detect_timezone {
    # Method 0: TZ environment variable (Docker pass-through)
    my $tz = $ENV{TZ} // '';
    return $tz if $tz =~ m{/};

    # Method 1: timedatectl (systemd)
    $tz = `timedatectl show -p Timezone --value 2>/dev/null`;
    chomp $tz if defined $tz;
    return $tz if $tz && $tz =~ m{/};

    # Method 2: /etc/timezone (Debian/Ubuntu)
    if (-f '/etc/timezone') {
        $tz = path('/etc/timezone')->slurp;
        chomp $tz;
        return $tz if $tz && $tz =~ m{/};
    }

    # Method 3: readlink /etc/localtime
    if (-l '/etc/localtime') {
        my $link = readlink('/etc/localtime') // '';
        if ($link =~ m{/zoneinfo/(.+)$}) {
            return $1;
        }
    }

    return 'UTC';
}

sub _detect_locale {
    # Method 1: localectl (systemd)
    my $locale = `localectl show-locale 2>/dev/null | grep '^LANG=' | sed 's/LANG=//'`;
    chomp $locale if defined $locale;
    return $locale if $locale && $locale =~ /\./;

    # Method 2: environment variable
    $locale = $ENV{LANG} // '';
    return $locale if $locale && $locale =~ /\./;

    # Method 3: /etc/default/locale
    if (-f '/etc/default/locale') {
        my $content = path('/etc/default/locale')->slurp;
        if ($content =~ /^LANG=["']?([^"'\s]+)/m) {
            return $1;
        }
    }

    return 'en_US.UTF-8';
}


1;

__END__

=head1 SYNOPSIS

    # Basic init (Hetzner Cloud, the default provider)
    ocp init

    # With name
    ocp init --name mycluster

    # Full Hetzner setup (interactive)
    ocp init --hetzner

    # A machine you already have
    ocp init --provider ssh --host yourserver.com
    ocp init --provider local

    # Without git initialization
    ocp init --nogit

    # Where robocop runs (asked by --hetzner at a terminal)
    ocp init --robocop external

=head1 DESCRIPTION

Initializes an OCP project with intelligent defaults. Checks what already
exists and only creates what's missing.

An F<ocp.yaml> it keeps (no C<--force>) is read for its first control
plane's provider; a value L<OCP::Config/validate> refuses there stops init
with that line before it changes anything
(L<OCP::Role::Cmd/refuse_spec_errors>).

The provider defaults to C<hetzner>, which is what an absent provider means
everywhere else in the spec (see L<OCP::Config>). C<--provider ssh> needs
C<--host>; C<--provider local> targets the machine C<ocp> runs on.

With --hetzner, prompts for Hetzner API token and stores it encrypted
using SOPS/age. Without it, init stays offline and only warns that a token
is still missing.

Once the token is stored, C<--hetzner> also offers the live Hetzner
catalogue (L<OCP::Hetzner::Picker>) as a numbered list and asks where the
control plane should run and on which server type. Whether a server type can
be ordered depends on the location, so the location comes first and the
server type list then offers only what can be ordered there; a location where
nothing can be ordered is not offered. Both lists preselect the values
C<OCP::Config> would have written anyway, so pressing Enter twice produces the
same F<ocp.yaml> as a non-interactive run. When the default server type cannot
be ordered in the chosen location, nothing is preselected and only a choice
from the list is taken. The step is skipped altogether when STDIN is not a
terminal, when no token is available, or when the catalogue cannot be read —
it never blocks a batch run and never fails an init.

When the catalogue cannot be read at a terminal, init says why on STDERR in
one line, C<[!!] Could not read the Hetzner catalogue: ... -- keeping the
defaults>: the message the Hetzner API returned, or the HTTP status and body
text when the answer has none, or the reason the connection failed. The Perl
source locations are left out, and the API token is masked should an answer
ever echo it back. The init then continues with the defaults C<OCP::Config>
writes. A catalogue that was read, but in which no location offers a server
type that can be ordered, gets a line of its own and the same outcome.

=head2 Where robocop runs

C<--robocop none|cluster|external> writes the C<robocop:> block of a new
F<ocp.yaml>: C<cluster> writes C<robocop: true> (L<OCP::Cmd::Apply> installs
it in the cluster), C<external> writes C<< robocop: { run: external } >>
(L<OCP::Cmd::Robocop::Bundle> hands it what it needs), C<none> writes no block
-- robocop is off by default, and C<ocp apply> brings every node up itself.
Any other value is refused naming the three. An F<ocp.yaml> that init keeps
(no C<--force>) is never changed, so C<--robocop> is refused there, before
anything is done.

Without the flag, C<--hetzner> on a new F<ocp.yaml> asks the same at a
terminal, after the control-plane placement: robocop is recommended with
Hetzner, and C<none> stays the default -- Enter, a closed STDIN or an answer
not on the list keep it. With no terminal nothing is asked and no block is
written.

=head2 The project age key

F<.ocp/> is gitignored; F<keys.yaml>, F<secrets.yaml> and F<age.key.enc> are
committed. A clone therefore has everything the project encrypted and none of
the key, and C<ocp init> is the command that clone is documented to run.

So init does not ask whether there is an age key on this machine — it asks
whether this B<project> has one, which F<age.key.enc> and the plaintext
C<recipient> of the committed SOPS files answer without holding any key.

=over 4

=item * Nothing committed: a keypair is generated, as before.

=item * F<age.key.enc> present: it is unlocked with PIN1, and F<.ocp/age.pub>
is rebuilt from the private half so the checkout can encrypt again.

=item * Encrypted material but no F<age.key.enc>, a wrong PIN1, or
C<--nopassword> against a project already in secure mode: init aborts, names
what is missing and where it comes from, and writes nothing.

=back

A new key is never generated over an existing recipient. The refusal lives in
L<OCP::Secrets/generate_age_key> rather than here, so it covers any other
route to generation too.

=head2 SSH keys

Secure mode — the default — writes B<two> keys into F<keys.yaml> and no
others: a robo key (C<purpose: automation>, age-encrypted, for robocop's
unattended work) and an admin key (C<purpose: admin>, age + PIN2, for
everything a human triggers: C<ocp apply>, C<ocp update>, C<ocp node add>,
C<ocp destroy>, C<ocp ssh>). Print the admin public key with C<ocp keys show
--purpose admin>.

The admin key is what every machine of the cluster trusts, on every provider.
On Hetzner OCP uploads it through the API before the server exists; with
C<provider: ssh> the operator pastes it into F<authorized_keys>, and the
report at the end of C<ocp init> prints it for exactly that. C<provider: local>
is the same paste, into I<this> machine's own F<authorized_keys>: OCP installs
the control plane over SSH to C<127.0.0.1> (self-ssh-local), so the report
prints the key for the local box too. The provider decides who distributes the
key, not which key gets distributed.

Workers need one key more. robocop joins and tears down workers with the robo
key, while C<ocp node rm>, C<ocp ssh> and a join from the CLI use the admin
key, so in secure mode every C<provider: ssh> worker needs B<both> public keys
in F<authorized_keys> (Hetzner gets both through the API). The report
says so, and C<ocp keys authorized-keys> prints the pair
(C<--purpose admin> for a control plane alone).

The B<bootstrap key> F<.ocp/id_ed25519> therefore exists only under
C<--nopassword>, where there is no F<keys.yaml> and it is the single piece of
key material the project has. It carries no PIN, because dev mode promises
never to prompt. C<--ssh-key> supplies it instead of generating it; in secure
mode the flag is reported as not applicable rather than silently dropped.

C<--nopassword> is not a one-way door. C<ocp keys secure> moves a dev-mode
project into secure mode later: it sets PIN1 and PIN2, generates the two keys
above, puts both public halves onto every machine of the cluster while the
bootstrap key still opens them, checks the admin key on each, and only then
writes F<keys.yaml> (see L<OCP::Cmd::Keys::Secure>).

An existing F<.ocp/id_ed25519> is never regenerated, never silently replaced,
and never deleted — its public half may still be in F<authorized_keys> on a
running cluster's machines. That guard runs before the mode is even
consulted. C<--ssh-key> against an existing key is reported and ignored
unless C<--force> is given.

B<Migrating an ssh-provider cluster built before this:> its machines carry
the bootstrap public key and have never seen the admin one. Add the admin key
to F</root/.ssh/authorized_keys> on every machine (C<ocp keys show --purpose
admin>) B<before> running any other C<ocp> command against it. Init says so
when it finds a bootstrap key in a secure-mode project.

With --nogit, skips git repository initialization -- the way to keep a
project in a subdirectory of another repository. The F<.gitignore> is written
either way. It ignores F<.ocp/> only: the encrypted files (F<keys.yaml>,
F<secrets.yaml>, F<age.key.enc>, F<kubeconfig.yaml>) are meant to be
committed.

F<.ocp/> additionally carries its own F<.gitignore> (C<*>), so the decrypted
state stays out of git whatever the project's or a surrounding repository's
rules are, and even when the project F<.gitignore> is lost. An existing one is
never overwritten.

=cut
