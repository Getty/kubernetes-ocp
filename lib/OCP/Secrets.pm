package OCP::Secrets;
# ABSTRACT: Secret management for OCP using Crypt::Age and File::SOPS

use Moo;
use OCP;
use OCP::ErrorLine ();
use OCP::Password;
use OCP::StateDir;
use Path::Tiny qw(path);
use Carp qw(croak);
use Fcntl qw(O_WRONLY O_CREAT O_EXCL);
use Crypt::Age;
use Crypt::Age::Keys;
use File::SOPS;
use YAML::XS ();

has ocp => (
    is      => 'lazy',
    default => sub { OCP->instance },
);

has project_dir => (
    is       => 'ro',
    required => 1,
);

has secrets_file => (
    is      => 'lazy',
    builder => sub { shift->project_dir->child('secrets.yaml') },
);

has age_key_file => (
    is      => 'lazy',
    builder => sub { shift->project_dir->child('.ocp', 'age.key') },
);

has age_recipient_file => (
    is      => 'lazy',
    builder => sub { shift->project_dir->child('.ocp', 'age.pub') },
);

has kubeconfig_file => (
    is      => 'lazy',
    builder => sub { shift->project_dir->child('kubeconfig.yaml') },
);

has age_key_enc_file => (
    is      => 'lazy',
    builder => sub { shift->project_dir->child('age.key.enc') },
);

# The project key in hand (k349): AGE-SECRET-KEY-1..., held in memory and
# read instead of .ocp/age.key. unlock_age_key fills it from age.key.enc with
# PIN1 and writes nothing; OCP::Keys hands its own age_key in here.
has age_key => (
    is => 'rwp',
);

#
# Secure file write
#

# Write private key material / a decrypted kubeconfig to $path, created 0600
# before a single byte lands. Path::Tiny's spew is not usable here: it stages
# the content through a sibling temp file opened at the umask default (~0644)
# and only then renames it into place — so a `spew` followed by `chmod 0600`
# leaves a real, if brief, world-readable window on the inode that ends up as
# the key. Create-then-write is what
# OCP::TempKeyPair and OCP::ClusterKey already do (via File::Temp, which opens
# 0600 with O_EXCL); this is the same pattern for a named file. Callable as a
# class method: `ocp kubeconfig -o` and OCP::Kubeconfig->export write the
# decrypted kubeconfig, and the export its backup, through it (k423).
#
# The directory is made here when it is missing (k360): a clone has no .ocp/
# (it is gitignored), and the first PIN1 unlock caches .ocp/age.key through
# this sub -- sysopen alone died "No such file or directory" after PIN1. A
# new .ocp/ is made 0700 by OCP::StateDir (k372), as by every other writer of
# .ocp/ (ocp init, generate_age_key, known_hosts...), so its mode
# does not depend on which command ran first; each secret in it is 0600 on
# its own as well. A directory that is there keeps its mode.
sub spew_secure {
    my ($self, $path, $content) = @_;

    $path = path($path);
    OCP::StateDir::make_parent($path);    # and .ocp/.gitignore (k371)
    $path->remove;    # clear the way for an O_EXCL create (no-op if absent)

    sysopen my $fh, $path->stringify, O_WRONLY | O_CREAT | O_EXCL, 0600
        or croak "Cannot create ".$path." securely: ".$!;
    print {$fh} $content
        or do { my $err = $!; close $fh; croak "Cannot write ".$path.": ".$err };
    close $fh
        or croak "Cannot write ".$path.": ".$!;

    # Force the exact mode: sysopen's 0600 is masked by umask, which cannot add
    # bits but a pathological umask could clear the owner ones.
    $path->chmod(0600);

    return;
}

#
# Age key management
#

sub has_age_key {
    my ($self) = @_;
    return -f $self->age_key_file;
}

#
# The age identity this run decrypts with (k216)
#
# sops' own variable first: SOPS_AGE_KEY_FILE, set and not empty, names the
# file the identity is read from, as it does for the sops CLI. That is how a
# Leitstand -- another recipient of the project's SOPS files, added with
# `ocp keys operator add` or `ocp keys recipients add` -- runs OCP with its
# own key: no PIN1, nothing unlocked into .ocp/. Without it, the project key
# in .ocp/age.key (unlocked from age.key.enc with PIN1) -- or, when this
# object holds one, the project key in hand (age_key, k349) in its place.
#
# The variable's file is read, never copied: age_key_file stays .ocp/age.key,
# the project key's cache, and age.key.enc stays the project key behind PIN1.
# Nor is the project's recipient ever derived from it -- see age_recipient.

sub sops_age_key_file {
    my ($self) = @_;
    my $file = $ENV{SOPS_AGE_KEY_FILE};
    return (defined $file && length $file) ? path($file) : undef;
}

# Every decrypt in OCP::Secrets and OCP::Keys takes its identities from here.
# A file as age-keygen writes it: comments, then AGE-SECRET-KEY-1... lines;
# sops reads every one of them, and so does this.
sub identities {
    my ($self) = @_;

    my $file = $self->sops_age_key_file;
    unless ($file) {
        my $identity = $self->age_key // $self->age_key_file->slurp;
        chomp $identity;
        return ($identity);
    }

    die "SOPS_AGE_KEY_FILE is set to ".$file.", and there is no such file.\n"
      . "Point it at the age identity this machine decrypts the project with, or\n"
      . "unset it to use the project key (.ocp/age.key, age.key.enc behind PIN1).\n"
        unless -f $file;

    my $content = eval { $file->slurp };
    unless (defined $content) {
        my $why = "$@";
        $why =~ s/\s+\z//;
        die "SOPS_AGE_KEY_FILE is set to ".$file.", which cannot be read: ".$why."\n";
    }

    my @ids = grep { /\AAGE-SECRET-KEY-1/ }
              map  { s/\A\s+|\s+\z//gr } split /\n/, $content;
    die "SOPS_AGE_KEY_FILE is set to ".$file.", which holds no age identity\n"
      . "(no AGE-SECRET-KEY-1... line, as age-keygen writes it).\n"
        unless @ids;

    for my $id (@ids) {
        die "SOPS_AGE_KEY_FILE is set to ".$file.", and a line in it is not a valid age identity.\n"
            unless eval { $self->_recipient_of_key($id); 1 };
    }

    return @ids;
}

# The identities a read of the project's own files decrypts with (k370):
# identities, after the project key is unlocked the way ensure_age_key does
# it -- PIN1, from age.key.enc, cached in .ocp/age.key -- when that key is the
# one this run reads and this checkout has no copy of it. A clone has none:
# .ocp/ is gitignored, and `ocp status`, `ocp kubeconfig`, `ocp node ls` and
# the rest read kubeconfig.yaml or secrets.yaml as their first decrypt. With
# no age.key.enc to unlock either, a refusal that says where the key comes
# from, in place of Path::Tiny's "Error open (<) on '.ocp/age.key'".
#
# Only the reads -- read_all_secrets, read_kubeconfig, decrypt_file.
# identities itself never prompts: repair_sops_lastmodified,
# _derive_project_recipient and OCP::Keys (under _robo_probe_key) try it
# under eval because it does not.
sub _read_identities {
    my ($self, $file) = @_;

    unless ($self->sops_age_key_file || defined $self->age_key || $self->has_age_key) {
        die $self->_no_age_key_refusal($file) unless $self->has_age_key_enc;
        $self->ensure_age_key;
    }
    $self->check_cached_age_key;    # k428
    return $self->identities;
}

# $file is encrypted, there is no .ocp/age.key, and no age.key.enc to unlock
# it from. Not "run ocp init": a new key opens none of the committed files.
sub _no_age_key_refusal {
    my ($self, $file) = @_;

    return "ERROR: ".$file." is encrypted, and this checkout has no age key to open it:\n"
         . "       no .ocp/age.key, and no age.key.enc to unlock it from with PIN1.\n\n"
         . ".ocp/ is gitignored, so a clone never carries the key. Either\n"
         . "  - check out age.key.enc, which a secure-mode project commits, and run\n"
         . "    again: PIN1 unlocks it;\n"
         . "  - copy .ocp/age.key from whoever set the project up: a dev-mode project\n"
         . "    (ocp init --nopassword) has the key nowhere else; or\n"
         . "  - point SOPS_AGE_KEY_FILE at your own age identity, if the project's\n"
         . "    files are encrypted to it as well.\n";
}

# The recipients (public keys) of those identities.
sub identity_recipients {
    my ($self) = @_;
    return map { $self->_recipient_of_key($_) } $self->identities;
}

# Do the identities open the private SSH keys inside keys.yaml? Those carry an
# age layer of their own for the project key alone (OCP::Keys), so this is the
# one test that tells the project key from another recipient without knowing
# the project's recipient first. 1 or 0; undef when there is nothing to try
# it on (no keys.yaml, none of it readable, or no private half in it).
sub identity_opens_private_keys {
    my ($self) = @_;
    return $self->_opens_private_keys([ $self->identities ]);
}

sub _opens_private_keys {
    my ($self, $ids) = @_;

    my $data = $self->_keys_yaml_data($ids) or return undef;
    my ($entry) = grep { ref $_ eq 'HASH' && defined $_->{private} && length $_->{private} }
                  @{ $data->{keys} // [] };
    return undef unless $entry;

    my $private = $entry->{private};
    return eval { Crypt::Age->decrypt(ciphertext => $private, identities => $ids); 1 } ? 1 : 0;
}

# keys.yaml without its SOPS layer, or undef. Read here rather than through
# OCP::Keys, which builds on this class.
sub _keys_yaml_data {
    my ($self, $ids) = @_;

    my $file = $self->project_dir->child('keys.yaml');
    return undef unless -f $file;

    my $data = eval {
        File::SOPS->decrypt(encrypted => $file->slurp, identities => $ids, format => 'yaml');
    };
    return ref $data eq 'HASH' ? $data : undef;
}

# The SOPS files OCP writes. Every one of them records, in plaintext, the age
# recipient its data key is wrapped for:
#
#     sops:
#       age:
#       - enc: |
#           -----BEGIN AGE ENCRYPTED FILE-----
#         recipient: age1...
#
# That block is readable without holding any key, which makes it the honest
# answer to "which age key does this project belong to" — as opposed to
# has_age_key, which only answers "is there one on this machine".
sub _sops_files {
    my ($self) = @_;
    return map { $self->project_dir->child($_) } $self->sops_file_names;
}

# The names of the SOPS-encrypted project files, in the order they are listed
# everywhere (k241): the one list reencrypt's [ok] line and the rotation
# message are both ordered by.
sub sops_file_names { qw(keys.yaml secrets.yaml kubeconfig.yaml) }

# Which committed files are bound to which recipient. Returns a list of
# { file => 'keys.yaml', recipient => 'age1...' } — names, not a boolean,
# because every caller is about to tell a human what stands in the way.
sub age_key_bindings {
    my ($self) = @_;

    my @bindings;
    for my $file ($self->_sops_files) {
        next unless -f $file;

        my $data = eval { $self->ocp->load($file->slurp) };
        next unless $data && ref $data eq 'HASH';

        my $age = $data->{sops} && $data->{sops}{age};
        next unless $age && ref $age eq 'ARRAY';

        for my $entry (@$age) {
            next unless ref $entry eq 'HASH';
            my $recipient = $entry->{recipient};
            next unless defined $recipient && length $recipient;
            push @bindings, {
                file      => $file->basename,
                recipient => $recipient,
            };
        }
    }

    return \@bindings;
}

sub project_age_recipients {
    my ($self) = @_;

    my %seen;
    return [ grep { !$seen{$_}++ }
             map  { $_->{recipient} } @{ $self->age_key_bindings } ];
}

# Does this PROJECT already have an age key — even one this checkout does not
# hold? .ocp/ is gitignored (ADR 0004), so a clone has age.key.enc and the
# encrypted files but never .ocp/age.key. Asking has_age_key there and
# generating on "no" is what k86 was: a fresh key written over
# .ocp/age.pub, and keys.yaml bound to a recipient nobody has any more.
sub project_has_age_key {
    my ($self) = @_;

    return 1 if $self->has_age_key;
    return 1 if $self->has_age_key_enc;
    return @{ $self->age_key_bindings } ? 1 : 0;
}

# Everything a new key would orphan. A lone .ocp/age.pub is deliberately not
# on this list: nothing is encrypted to it, so replacing it costs nothing.
sub _age_key_blockers {
    my ($self) = @_;

    my %seen;
    my @blockers;
    push @blockers, 'age.key.enc' if $self->has_age_key_enc;
    push @blockers, grep { !$seen{$_}++ }
                    map  { $_->{file} } @{ $self->age_key_bindings };

    return \@blockers;
}

sub generate_age_key {
    my ($self) = @_;

    my $key_file = $self->age_key_file;
    my $pub_file = $self->age_recipient_file;

    # The safety net for k86, placed here rather than in the caller so it
    # holds for any path to generation — present or added later. A generated
    # keypair is always new, so it can never be the recipient the committed
    # files already name; writing .ocp/age.pub from it is therefore always the
    # damaging move whenever anything is bound.
    my $blockers = $self->_age_key_blockers;
    if (@$blockers) {
        croak
            "Refusing to generate a new age key: this project already has one.\n"
          . "  Bound to it: " . join(', ', @$blockers) . "\n"
          . "A new key would replace .ocp/age.pub, and none of those files could\n"
          . "be decrypted again. Unlock the existing key with PIN1 (age.key.enc),\n"
          . "or copy .ocp/age.key from whoever set the project up — .ocp/ is\n"
          . "gitignored, so a clone never carries it.";
    }

    # Ensure .ocp directory exists: 0700, with its .gitignore (k371, k372)
    OCP::StateDir::make_parent($key_file);

    # Generate key using Crypt::Age
    my ($public_key, $secret_key) = Crypt::Age->generate_keypair;

    # Write files. The secret half is created 0600 from the start (see
    # spew_secure); the public half is public, so plain spew is fine.
    $self->spew_secure($key_file, $secret_key . "\n");

    $pub_file->spew($public_key . "\n");

    return {
        public_key => $public_key,
        secret_key => $secret_key,
    };
}

# The project key's recipient: .ocp/age.pub. Under SOPS_AGE_KEY_FILE without
# one -- a Leitstand's checkout never held the project key -- it is read off
# the committed files instead (_derive_project_recipient), never taken from
# the identity in use. undef when there is no answer, or no unambiguous one.
sub age_recipient {
    my ($self) = @_;

    if (-f $self->age_recipient_file) {
        my $recipient = $self->age_recipient_file->slurp;
        chomp $recipient;
        return $recipient;
    }
    return undef unless $self->sops_age_key_file;

    my ($recipient) = $self->_derive_project_recipient;
    return $recipient;
}

# Which of the recipients the SOPS files are encrypted for is the project
# key? Returns ($recipient or undef, [ the candidates ]).
#
#   1. An identity that opens the private keys inside keys.yaml IS the
#      project key -- no other recipient can (their own age layer).
#   2. Otherwise the recipients the files are bound to (age_key_bindings),
#      minus those the governing .sops.yaml lists: OCP's own .sops.yaml lists
#      the project key too, so when nothing is left, all bound ones remain.
#   3. Still more than one: minus the operators' recipients in keys.yaml, and
#      minus this run's own identities once (1) said they are not the key.
#
# Exactly one left is the answer; anything else is no answer, and the write
# paths refuse instead of guessing (project_recipient).
sub _derive_project_recipient {
    my ($self) = @_;

    my @ids = eval { $self->identities };
    for my $id (@ids) {
        return ($self->_recipient_of_key($id), [])
            if $self->_opens_private_keys([$id]);
    }
    my $opens = @ids ? $self->_opens_private_keys(\@ids) : undef;

    my @bound  = @{ $self->project_age_recipients };
    my %listed = map { $_ => 1 }
                 eval { $self->sops_recipients_for($self->project_dir->child('keys.yaml')) };
    my @candidates = grep { !$listed{$_} } @bound;
    @candidates = @bound unless @candidates;

    if (@candidates > 1) {
        my %other = map { $_ => 1 } $self->_operator_recipients(\@ids);
        if (defined $opens && !$opens) {
            $other{ $self->_recipient_of_key($_) } = 1 for @ids;
        }
        @candidates = grep { !$other{$_} } @candidates;
    }

    return (@candidates == 1 ? $candidates[0] : undef, \@candidates);
}

# The age recipients of the operator entries in keys.yaml (k216).
sub _operator_recipients {
    my ($self, $ids) = @_;

    my $data = $self->_keys_yaml_data($ids) or return ();
    return map  { $_->{age} }
           grep { ref $_ eq 'HASH' && ($_->{purpose} // '') eq 'operator'
                  && defined $_->{age} && length $_->{age} }
           @{ $data->{keys} // [] };
}

# The project's recipient for a write, or a refusal that says why there is
# none. Without SOPS_AGE_KEY_FILE that is the old "no recipient" -- a project
# that never had a key. With it, the files could not tell (see
# _derive_project_recipient), and encrypting on a guess could leave the
# project key out of every file this run writes.
sub project_recipient {
    my ($self) = @_;

    my $recipient = $self->age_recipient;
    return $recipient if defined $recipient;

    my $file = $self->sops_age_key_file
        or croak "No age recipient found. Run generate_age_key first.";

    my (undef, $candidates) = $self->_derive_project_recipient;
    die "ERROR: Which age recipient is this project's own key? This run decrypts\n"
      . "       with SOPS_AGE_KEY_FILE (".$file."), and this checkout has no\n"
      . "       .ocp/age.pub to say.\n"
      . (@$candidates
          ? "       The encrypted files leave these open:\n"
            . join('', map { "         $_\n" } @$candidates)
          : "       The encrypted files name no recipient that could be it.\n")
      . "       Writing on a guess could encrypt them without the project key, so\n"
      . "       nothing was written. Put the project key's recipient -- the first\n"
      . "       line of 'ocp keys recipients ls' where the project key is -- into\n"
      . "       .ocp/age.pub, and run again.\n";
}

# The public half of an age secret key. X25519, so it is derivable — there is
# never a reason to guess at a recipient or to mint a new key just because
# .ocp/age.pub is missing.
sub _recipient_of_key {
    my ($self, $secret_key) = @_;

    my $secret = $secret_key;
    chomp $secret;

    return Crypt::Age::Keys->public_key_from_secret($secret);
}

# Does this secret key open what the project is bound to? Called before any
# write that would act on the key's authority, so a stale or foreign
# age.key.enc fails here — with the two recipients named — instead of later,
# as an opaque "could not decrypt data key with any of the provided
# identities" from three commands down.
#
# Several keys (SOPS_AGE_KEY_FILE may hold more than one, k216): one of them
# opening the files is enough, as for sops.
sub _assert_key_matches_project {
    my ($self, @secret_keys) = @_;

    my $bound = $self->age_key_bindings;
    return 1 unless @$bound;

    my @public = map { $self->_recipient_of_key($_) } @secret_keys;
    my %bound  = map { $_->{recipient} => 1 } @$bound;
    return 1 if grep { $bound{$_} } @public;

    # A user error (k375): the key is the wrong one, not the code.
    my $from = $self->sops_age_key_file;
    die "This age key does not belong to this project.\n"
      . join('', map { "  The key opens:   $_\n" } @public)
      . ($from ? "  (read from SOPS_AGE_KEY_FILE=$from)\n" : '')
      . join('', map { sprintf "  %-16s %s\n", "$_->{file} needs:", $_->{recipient} }
                 @$bound)
      . "Nothing was done. Use the key those files name.\n";
}

# Does the key in this checkout open what the project is bound to? Dies
# with both recipients named when it does not. That is the state an old
# `ocp init` left a fresh clone in — a minted key sitting next to committed
# files it cannot read — and without this the only symptom is "could not
# decrypt data key with any of the provided identities" from wherever the run
# happens to reach first.
sub check_local_age_key {
    my ($self) = @_;

    return $self->_assert_key_matches_project($self->identities)
        if $self->sops_age_key_file;
    return 0 unless $self->has_age_key;
    return $self->_assert_key_matches_project($self->age_key_file->slurp);
}

# Is the cached .ocp/age.key -- when it is the key this run reads -- one the
# project's files are encrypted to (k428)? Every reader trusted a key that
# was there: one left from another project, or from before a re-key, went on
# to the first SOPS read and died "Could not decrypt data key with any of the
# provided identities at lib/OCP/Keys.pm line N." -- an internal error, from
# OCP::Keys, which asks nothing of the key before reading keys.yaml. Checked
# where the cache is taken as the key (_unlock_age_key, _read_identities) and
# by OCP::Keys before keys.yaml is read.
#
# Not check_local_age_key's refusal: that one serves `ocp init`, which wraps
# it in its own advice. This one says what fits a cache: with age.key.enc it
# is a copy, moved aside and unlocked anew with PIN1; without one (dev mode)
# it may be the only copy of some key, so it is never offered for removal.
# Returns 1 when it fits or is not what this run reads; dies otherwise.
sub check_cached_age_key {
    my ($self) = @_;

    return 1 if $self->sops_age_key_file || defined $self->age_key;
    return 1 unless $self->has_age_key;

    my $bound = $self->age_key_bindings;
    return 1 unless @$bound;

    my $public = eval { $self->_recipient_of_key($self->age_key_file->slurp) };
    return 1 if defined $public && grep { $_->{recipient} eq $public } @$bound;

    die "ERROR: The cached .ocp/age.key does not belong to this project.\n"
      . (defined $public ? "  The key opens:   $public\n" : "  It holds no valid age key.\n")
      . join('', map { sprintf "  %-16s %s\n", "$_->{file} needs:", $_->{recipient} } @$bound)
      . "Nothing was done.\n\n"
      . ($self->has_age_key_enc
          ? ".ocp/ is a local cache (gitignored); the project key itself is in\n"
          . "age.key.enc. Move the stale cache aside and run the command again --\n"
          . "PIN1 then unlocks the project key from age.key.enc:\n"
          . "  mv .ocp/age.key .ocp/age.key.stale\n"
          . "  mv .ocp/age.pub .ocp/age.pub.stale\n"
          : "This project has no age.key.enc, so .ocp/age.key may be the only copy\n"
          . "of the key it holds: keep a copy of it. Then put the project's key in\n"
          . "its place -- a dev-mode project (ocp init --nopassword) has it only on\n"
          . "the machine that set it up -- or point SOPS_AGE_KEY_FILE at an identity\n"
          . "the files above are encrypted to.\n");
}

# Rebuild .ocp/age.pub from .ocp/age.key when it is missing. Every encrypt
# path reads it — create_secrets, save_kubeconfig, OCP::Keys::add_key — so a
# checkout that unlocked age.key.enc but has no recipient file can decrypt
# everything and encrypt nothing.
#
# It never overwrites an existing recipient file: that file is what the
# committed material is bound to, and replacing it is the whole failure mode
# this guards against.
#
# Never under SOPS_AGE_KEY_FILE (k216): that identity may be another
# recipient, and an age.pub written from it would make the next write encrypt
# kubeconfig.yaml, secrets.yaml and keys.yaml without the project key.
sub restore_age_recipient {
    my ($self) = @_;

    return 0 if $self->sops_age_key_file;
    return 0 if -f $self->age_recipient_file;
    return 0 unless $self->has_age_key;

    my $secret = $self->age_key_file->slurp;
    $self->_assert_key_matches_project($secret);

    my $public = $self->_recipient_of_key($secret);

    OCP::StateDir::make_parent($self->age_recipient_file);    # k372
    $self->age_recipient_file->spew($public . "\n");

    return $public;
}

#
# Recipients (k212)
#
# The project key -- .ocp/age.key, age.key.enc behind PIN1 -- is a recipient of
# every SOPS file OCP writes, always. Further recipients (a Leitstand machine,
# a second operator) come from the .sops.yaml that governs the files, the way
# sops itself decides: the nearest one at or above the project directory, its
# first creation rule whose path_regex matches. Only the rule's age
# recipients are taken; what gets encrypted stays OCP's business (everything).
#
# Every write path asks recipients_for, so an `ocp apply` that rewrites
# kubeconfig.yaml keeps the extra recipients instead of silently dropping
# them. A recipient only ever hands over its public key.
#
# Not covered: the private halves inside keys.yaml carry a second age layer
# of their own (OCP::Keys::_single_encrypt / _double_encrypt) for the project
# key alone. Another recipient reads keys.yaml, not the project's SSH keys.

# The rule OCP writes into a .sops.yaml it creates.
our $SOPS_RULE_REGEX = '^(keys|secrets|kubeconfig)\.yaml$';

sub sops_config_file { $_[0]->project_dir->child('.sops.yaml') }

# The .sops.yaml sops would read for the project's files, or undef: the
# nearest one at or above the project directory, up to the filesystem root.
sub governing_sops_config {
    my ($self) = @_;

    my $dir = $self->project_dir->absolute;
    while (1) {
        my $candidate = $dir->child('.sops.yaml');
        return $candidate->stringify if -f $candidate;
        last if $dir->is_rootdir;
        $dir = $dir->parent;
    }
    return undef;
}

# Is the governing .sops.yaml the project's own (the one OCP may rewrite)?
sub sops_config_is_ours {
    my ($self) = @_;

    my $config = $self->governing_sops_config // return 0;
    return 0 unless -f $self->sops_config_file;
    return path($config)->realpath eq $self->sops_config_file->realpath ? 1 : 0;
}

# The age recipients the governing .sops.yaml names for $file; empty without
# a .sops.yaml or without a rule matching the file -- a .sops.yaml further up
# that is about other files must not break OCP. Anything else wrong with the
# config dies, as it does for sops.
sub sops_recipients_for {
    my ($self, $file) = @_;

    my $config = $self->governing_sops_config // return ();
    my %args = eval {
        File::SOPS->creation_rules_for(file => path($file)->absolute->stringify, config => $config);
    };
    if (my $err = $@) {
        return () if $err =~ /\ANo creation rule in /;
        die $err;
    }
    return @{ $args{recipients} // [] };
}

# Everyone $file is encrypted for: the project key first, then the
# .sops.yaml recipients.
sub recipients_for {
    my ($self, $file) = @_;

    my $project = $self->project_recipient;
    my %seen;
    return [ grep { !$seen{$_}++ } $project, $self->sops_recipients_for($file) ];
}

# The recipients besides the project key, as the governing .sops.yaml has
# them for the project's files (keys.yaml stands for all three).
sub extra_recipients {
    my ($self) = @_;

    my $project = $self->age_recipient // '';
    return grep { $_ ne $project } $self->sops_recipients_for($self->project_dir->child('keys.yaml'));
}

# May OCP write the recipient list into the project's own .sops.yaml? Yes
# when that is the governing one, or when there is none, or when the one
# further up has no rule for the project's files. A rule further up that does
# match is somebody else's file: OCP reads it and leaves it alone.
sub sops_config_editable {
    my ($self) = @_;

    my $config = $self->governing_sops_config // return 1;
    return 1 if $self->sops_config_is_ours;
    my $ok = eval {
        File::SOPS->creation_rules_for(
            file   => $self->project_dir->child('keys.yaml')->absolute->stringify,
            config => $config);
        1;
    };
    return 1 if !$ok && $@ =~ /\ANo creation rule in /;
    return 0;
}

# Write the project's .sops.yaml so the OCP files go to the project key plus
# @$extras. An existing file keeps every rule but the one matching the OCP
# files, which gets the new list; without one a rule is put first. Rewritten
# through YAML, so comments in an existing file do not survive.
sub set_sops_recipients {
    my ($self, $extras) = @_;

    croak "The project's SOPS files take their recipients from "
        . $self->governing_sops_config . ", outside this project; OCP does not rewrite it"
        unless $self->sops_config_editable;

    my $project = $self->project_recipient;
    my %seen;
    my $age = join ',', grep { !$seen{$_}++ } $project, @$extras;

    my $file = $self->sops_config_file;
    my $conf = -f $file ? do {
        local $YAML::XS::Boolean = 'JSON::PP';
        YAML::XS::LoadFile($file->stringify);
    } : undef;
    $conf = {} unless ref $conf eq 'HASH';
    my $rules = $conf->{creation_rules} = ref $conf->{creation_rules} eq 'ARRAY'
        ? $conf->{creation_rules} : [];

    my %index;
    for my $name (qw( keys.yaml secrets.yaml kubeconfig.yaml )) {
        my $i = 0;
        for my $rule (@$rules) {
            my $re = ref $rule eq 'HASH' ? $rule->{path_regex} : undef;
            last if !defined $re || !length $re || $name =~ /$re/;
            $i++;
        }
        $index{$i}++ if $i < @$rules;
    }
    croak "The creation rules in ".$file." split keys.yaml, secrets.yaml and kubeconfig.yaml"
        . " over several rules; give them one rule so they share one recipient list"
        if keys %index > 1;

    if (my ($i) = keys %index) {
        $rules->[$i]{age} = $age;
    } else {
        unshift @$rules, { path_regex => $SOPS_RULE_REGEX, age => $age };
    }

    my $header = -f $file ? '' :
        "# Who the OCP files (keys.yaml, secrets.yaml, kubeconfig.yaml) are\n"
      . "# encrypted for: the project key first, then the others. Kept by\n"
      . "# `ocp keys recipients add|rm`, which also re-encrypts the files.\n";
    my $yaml = do {
        local $YAML::XS::Boolean = 'JSON::PP';
        YAML::XS::Dump($conf);
    };
    $file->spew($header . $yaml);
    return 1;
}

# Re-encrypt every SOPS file of the project whose recipients are not the ones
# recipients_for names now, with a new data key (File::SOPS rotate, sops
# updatekeys + rotate). Needs the project key; returns the files it rewrote.
sub rotate_sops_files {
    my ($self) = @_;

    my @identities = $self->identities;
    $self->_assert_key_matches_project(@identities);

    my %have;
    push @{ $have{ $_->{file} } }, $_->{recipient} for @{ $self->age_key_bindings };

    my @done;
    for my $file ($self->_sops_files) {
        next unless -f $file;
        my $want = $self->recipients_for($file);
        next if join(',', sort @$want) eq join(',', sort @{ $have{ $file->basename } // [] });

        File::SOPS->rotate(
            file       => $file->stringify,
            identities => \@identities,
            recipients => $want,
            format     => 'yaml',
        );
        push @done, $file->basename;
    }
    return @done;
}

#
# A bare sops lastmodified (k259)
#
# File::SOPS 0.001 and 0.002 wrote `lastmodified` as a PLAIN scalar, and OCP
# images from 0219cfa to 80f3b36 carried 0.002. go-yaml resolves a bare
# RFC3339 scalar to a time.Time where sops wants a string, so `sops -d`
# refuses such a file (exit 1), and File::SOPS warns on every read of one
# (0.006, the pinned release, still does -- rotate's own read included).
# Every write since 0.003 quotes it -- but OCP rewrites a file only when its
# content or its recipients change, so a project at rest stays bare.
#
# This rewrites those files: File::SOPS->rotate with the document's own
# recipients, so the values, their types, the recipients and the encryption
# rules come out as they went in, with a new data key and a quoted timestamp.
# A file that is already quoted is never touched, so a second run is a no-op.
#
# Only with the key this run already holds (.ocp/age.key, or
# SOPS_AGE_KEY_FILE): a cosmetic repair is no reason to ask for PIN1. A key
# that cannot be read or does not open the project is skipped without a word,
# because the run's own decrypt reports exactly that, by name (k118), and an
# earlier line about a cosmetic repair would only bury it. A file that fails
# to rewrite is said on STDERR and left as it was (rotate writes temp file +
# rename): the run goes on.
#
# Prints one progress line per repaired file on STDOUT; returns their names.

my $PLAIN_LASTMODIFIED_WARNING = qr/\Asops:lastmodified: this timestamp is written as a PLAIN scalar/;

sub repair_sops_lastmodified {
    my ($self) = @_;

    my @bare = map { $self->project_dir->child($_) } $self->bare_sops_lastmodified_files;
    return () unless @bare;

    my @identities = eval {
        my @ids = $self->identities;
        $self->_assert_key_matches_project(@ids);
        @ids;
    };
    return () unless @identities;

    my @done;
    for my $file (@bare) {
        my $name = $file->basename;
        my $ok = eval {
            # The read inside rotate warns about the very scalar it is fixing.
            local $SIG{__WARN__} = sub { warn @_ unless $_[0] =~ $PLAIN_LASTMODIFIED_WARNING };
            File::SOPS->rotate(
                file       => $file->stringify,
                identities => \@identities,
                format     => 'yaml',
            );
            1;
        };
        if ($ok) {
            print '[ok] Repaired '.$name.': sops lastmodified quoted, as sops -d needs it'
                . " (re-encrypted, values and recipients unchanged)\n";
            push @done, $name;
            next;
        }
        my $err = $@;
        $err =~ s/\s+\z//;
        print STDERR '[!!] Could not repair '.$name.': '.$err."\n"
          . '     Its sops lastmodified is a bare timestamp (File::SOPS 0.002), which'."\n"
          . '     sops -d refuses; OCP itself is not affected by that. The file is'."\n"
          . '     unchanged, and the next run tries again. Quoting the timestamp on'."\n"
          . '     its lastmodified line by hand repairs it as well.'."\n";
    }
    return @done;
}

# The project's SOPS files whose lastmodified is still bare, by name, in
# sops_file_names order (k266): the selection repair_sops_lastmodified rewrites,
# read off the text -- no key, no decrypt, no write -- so that
# ocp apply --dry-run can name them.
sub bare_sops_lastmodified_files {
    my ($self) = @_;
    return map  { $_->basename }
           grep { -f $_ && $self->_sops_lastmodified_bare($_->slurp_raw) } $self->_sops_files;
}

# Does this SOPS document carry its lastmodified as a bare timestamp? Asked of
# File::SOPS->has_bare_lastmodified (k416): the check File::SOPS's read-side
# warning makes, over the same load, so 1 here is exactly "File::SOPS warns on
# reading this" -- no regex of our own to drift from it. It reads the style
# off the YAML parser, so the shapes a hand edit produces (flow style, the
# value on the next line, `? lastmodified`) count; a quoted or !!str value
# does not, which is what keeps a second run a no-op; and only the root
# `sops:` mapping is asked about, so a user's own `lastmodified` never counts.
#
# A document YAML::XS cannot read makes it croak, and here that answers 0.
# The repair is cosmetic: an unreadable file cannot be rotated either, and
# the run's own read of it is where that failure belongs. A croak here would
# put the same YAML::XS message ahead of that read, as a repair failure, and
# end a dry run (bare_sops_lastmodified_files) over a repair it only names.
sub _sops_lastmodified_bare {
    my ($self, $raw) = @_;

    my $bare = eval { File::SOPS->has_bare_lastmodified(encrypted => $raw, format => 'yaml') };
    return $bare ? 1 : 0;
}

#
# Password-encrypted age.key (Defense in Depth!)
#

sub has_age_key_enc {
    my ($self) = @_;
    return -f $self->age_key_enc_file;
}

sub encrypt_age_key_with_password {
    my ($self, $password) = @_;

    unless ($self->has_age_key) {
        croak "No age.key found. Run generate_age_key first.";
    }


    my $age_key = $self->age_key_file->slurp;
    my $encrypted = OCP::Password::encrypt_age_key($age_key, $password);

    $self->age_key_enc_file->spew($encrypted);
    return 1;
}

sub decrypt_age_key_with_password {
    my ($self, $password) = @_;

    my $age_key = $self->_open_age_key_enc($password);

    # Write to .ocp/age.key (cached), created 0600 without a world-readable
    # staging file (see spew_secure).
    $self->spew_secure($self->age_key_file, $age_key);

    # ...and the recipient half, which a clone has no other source for.
    $self->restore_age_recipient;

    return $age_key;
}

# age.key.enc opened with PIN1 and checked against the project, written
# nowhere: the key, or a user error -- no PIN1, an empty age.key.enc, a PIN1
# that does not open it, or a key the project's files are not bound to (k375).
# No age.key.enc at all is the caller's to check first, and croaks.
sub _open_age_key_enc {
    my ($self, $password) = @_;

    unless ($self->has_age_key_enc) {
        croak "No age.key.enc found.";
    }

    die "No PIN1 given, so age.key.enc stays locked. Nothing was written.\n"
      . "Run the command again and enter PIN1.\n"
        unless defined $password && length $password;

    my $encrypted = $self->age_key_enc_file->slurp;
    chomp $encrypted;

    die "age.key.enc is empty: there is no key in it for PIN1 to open.\n"
      . "It is committed with the project -- restore it from git\n"
      . "(git checkout -- age.key.enc).\n"
        unless length $encrypted;

    # With both PIN1 and age.key.enc there, the one way decrypt_age_key fails
    # is a PIN1 that does not authenticate against the file.
    my $age_key = eval { OCP::Password::decrypt_age_key($encrypted, $password) };
    die $self->_wrong_pin1_refusal unless defined $age_key;

    # Before caching it: is this the key the project's files are bound to?
    # Caching a mismatched key would make has_age_key say yes from then on,
    # and every later run would fail at the SOPS layer instead of here.
    $self->_assert_key_matches_project($age_key);

    return $age_key;
}

sub ensure_age_key {
    my ($self, $password) = @_;
    return $self->_unlock_age_key($password, cache => 1);
}

# PIN1 into memory only (k349), for a run that must leave the project
# directory as it found it -- `ocp apply --dry-run`. Asks what ensure_age_key
# asks and refuses what it refuses, but age.key.enc is opened into age_key,
# not .ocp/age.key, and .ocp/age.pub is not restored. Every decrypt on this
# object reads the key from then on (identities); an OCP::Keys that is to
# read with it takes it as its age_key.
sub unlock_age_key {
    my ($self, $password) = @_;
    return $self->_unlock_age_key($password, cache => 0);
}

# The one body behind both: with cache, the project key goes to .ocp/
# (age.key, and age.pub restored); without, nothing is written.
sub _unlock_age_key {
    my ($self, $password, %opt) = @_;

    # SOPS_AGE_KEY_FILE (k216): that file is the identity. No PIN1, nothing
    # written to .ocp/ -- checked that it opens this project, and done.
    if ($self->sops_age_key_file) {
        $self->_assert_key_matches_project($self->identities);
        return 1;
    }

    # The project key in hand (k349): unlocked already, nothing to ask.
    return 1 if defined $self->age_key;

    # .ocp/age.key exists: the cache, if it is the project's (k428).
    if ($self->has_age_key) {
        $self->check_cached_age_key;
        $self->restore_age_recipient if $opt{cache};
        return 1;
    }

    # Try to decrypt from age.key.enc
    if ($self->has_age_key_enc) {
        unless (defined $password && length $password) {
            $password = OCP::Password::prompt_password("Enter PIN1 (cluster access): ");
        }
        if ($opt{cache}) {
            $self->decrypt_age_key_with_password($password);
        } else {
            $self->_set_age_key($self->_open_age_key_enc($password));
        }
        return 1;
    }

    # No key anywhere (k375). Committed files encrypted to one: a clone of a
    # dev-mode project, where a new key from `ocp init` would open none of
    # them. Nothing encrypted yet: a project `ocp init` has not set up.
    my ($bound) = map { $_->{file} } @{ $self->age_key_bindings };
    die $self->_no_age_key_refusal($bound) if defined $bound;
    die "ERROR: This project has no age key: no .ocp/age.key, no age.key.enc,\n"
      . "       and nothing encrypted to one yet.\n"
      . "Run 'ocp init' to set it up.\n";
}

# PIN1 did not open age.key.enc (k375). What failed and what to do, as a user
# error: a mistyped PIN is the commonest failure there is, and not internal.
sub _wrong_pin1_refusal {
    return "PIN1 does not open age.key.enc. Nothing was unlocked, nothing written.\n\n"
         . "Run the command again and retype PIN1 (with --pins-stdin: the line that\n"
         . "answers \"Enter PIN1\"). If PIN1 is right, age.key.enc has changed since it\n"
         . "was set -- git log age.key.enc shows by what. A forgotten PIN1 cannot be\n"
         . "recovered: nothing opens age.key.enc without it (docs/security.md,\n"
         . "\"Losing a PIN\").\n";
}

# Commands that reach the cluster API read kubeconfig.yaml first. read_kubeconfig
# unlocks or refuses for the key itself (k370), so undef from it means one
# thing: there is no kubeconfig.yaml (k375).
sub no_kubeconfig_refusal {
    return "ERROR: This project has no kubeconfig.yaml, so there is no cluster API to reach.\n"
         . "       'ocp apply' writes it when it brings the cluster up. It is committed\n"
         . "       with the project: on a clone, pull the commit that has it.\n";
}

#
# SOPS operations
#

sub has_secrets_file {
    my ($self) = @_;
    return -f $self->secrets_file;
}

sub create_secrets {
    my ($self, %secrets) = @_;

    # Encrypt with File::SOPS, for every recipient of the project (k212)
    my $encrypted = File::SOPS->encrypt(
        data       => \%secrets,
        recipients => $self->recipients_for($self->secrets_file),
        format     => 'yaml',
    );

    $self->secrets_file->spew($encrypted);
    return 1;
}

sub read_secret {
    my ($self, $key) = @_;

    return undef unless $self->has_secrets_file;

    my $secrets = $self->read_all_secrets;
    return $secrets->{$key};
}

sub read_all_secrets {
    my ($self) = @_;

    return {} unless $self->has_secrets_file;

    my @identities = $self->_read_identities($self->secrets_file->basename);
    # The same guard the write paths use: a foreign key in .ocp/age.key
    # must surface as the named-recipients error, not as File::SOPS's
    # opaque "could not decrypt data key" line (k118).
    $self->_assert_key_matches_project(@identities);

    my $encrypted = $self->secrets_file->slurp;

    return File::SOPS->decrypt(
        encrypted  => $encrypted,
        identities => \@identities,
        format     => 'yaml',
    );
}

sub update_secret {
    my ($self, $key, $value) = @_;

    my $secrets = $self->read_all_secrets;
    $secrets->{$key} = $value;

    $self->create_secrets(%$secrets);
}

#
# SSH key management
#

sub has_ssh_key {
    my ($self) = @_;
    my $key_path = $self->project_dir->child('.ocp', 'id_ed25519');
    return -f $key_path;
}

sub generate_ssh_key {
    my ($self, %opts) = @_;

    my $name = $opts{name} // 'id_ed25519';
    my $key_path = $self->project_dir->child('.ocp', $name);
    my $pub_path = $self->project_dir->child('.ocp', "$name.pub");

    # Ensure .ocp directory exists, with its .gitignore (k371)
    OCP::StateDir::make_parent($key_path);

    # Remove existing file to avoid ssh-keygen "Overwrite?" prompt
    unlink $key_path->stringify if -f $key_path;
    unlink $pub_path->stringify if -f $pub_path;

    # Generate ED25519 key. List-form exec, not a shell string: a project_dir
    # whose absolute path carries a single quote or a shell metacharacter would
    # break out of the quotes in an interpolated command line and write the key
    # somewhere else (or run whatever the path spells). Same failure-report
    # shape as the other exec sites, e.g. OCP::SSH's scp helpers.
    #
    # -q (k461): ssh-keygen prints the key pair's file names, the fingerprint
    # and the randomart on STDOUT, which during `ocp init` and `ocp keys
    # secure` is the command's narrative -- noise there, and against the
    # output-channel rule. -q silences exactly that; its errors still go to
    # STDERR. A plain system() because -q leaves nothing to capture. Since
    # k465, OCP::Exec::capture_command spawns its child on file descriptors
    # rather than on the caller's handles, so the in-memory STDOUT that kept
    # it away from here once is no reason any more: it could be used, should
    # the errors ever need to be part of the croak.
    system('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', $key_path->stringify,
        '-C', 'ocp-cluster-key') == 0
        or croak "Failed to generate SSH key: $?";

    $key_path->chmod(0600);

    return {
        private_key => $key_path->stringify,
        public_key  => $pub_path->stringify,
    };
}

#
# Hetzner token helpers
#

sub hetzner_token {
    my ($self) = @_;

    # First check environment, then the secrets file. Whichever it came from,
    # it is masked in whatever OCP prints from now on (k398).
    my $token = $ENV{HETZNER_API_TOKEN} || $self->read_secret('hetzner_token');
    OCP::ErrorLine::add_secret($token);
    return $token;
}

sub set_hetzner_token {
    my ($self, $token) = @_;

    if ($self->has_secrets_file) {
        $self->update_secret('hetzner_token', $token);
    } else {
        $self->create_secrets(hetzner_token => $token);
    }
}

#
# Cluster join token (k501)
#

# The RKE2/K3s token every server and agent joins with, and the one the
# datastore is sealed with at bootstrap. Until k501 it lived only in
# config.yaml on the first control plane; the files are the whole access, so
# a restore onto new machines needs it here. Named join_token, not rke2_token:
# the same key serves K3s. Masked like the Hetzner token (k398) from the
# moment this process holds it, whichever way it came.
sub join_token {
    my ($self) = @_;

    my $token = $self->read_secret('join_token');
    OCP::ErrorLine::add_secret($token);
    return $token;
}

# Stores $token unless secrets.yaml holds it already: a SOPS rewrite always
# takes a new data key and a new lastmodified, and a token that did not
# change must not churn the committed file on every apply. 1 when written,
# 0 when it was there.
sub set_join_token {
    my ($self, $token) = @_;

    croak __PACKAGE__ . "->set_join_token needs a non-empty string"
        if !defined $token || ref $token || $token !~ /\S/;
    croak __PACKAGE__ . "->set_join_token: a token is one line"
        if $token =~ /[\r\n]/;

    OCP::ErrorLine::add_secret($token);

    my $stored = $self->read_secret('join_token');
    return 0 if defined $stored && $stored eq $token;

    if ($self->has_secrets_file) {
        $self->update_secret('join_token', $token);
    } else {
        $self->create_secrets(join_token => $token);
    }
    return 1;
}

#
# Kubeconfig management (encrypted file)
#

sub has_kubeconfig {
    my ($self) = @_;
    return -f $self->kubeconfig_file;
}

sub save_kubeconfig {
    my ($self, $kubeconfig_yaml) = @_;

    # Encrypt kubeconfig with SOPS
    my $encrypted = File::SOPS->encrypt(
        data       => $self->ocp->load($kubeconfig_yaml),
        recipients => $self->recipients_for($self->kubeconfig_file),
        format     => 'yaml',
    );

    $self->kubeconfig_file->spew($encrypted);
    return 1;
}

sub read_kubeconfig {
    my ($self) = @_;

    return undef unless $self->has_kubeconfig;

    my @identities = $self->_read_identities($self->kubeconfig_file->basename);
    # Same guard as the write paths — k118.
    $self->_assert_key_matches_project(@identities);

    my $encrypted = $self->kubeconfig_file->slurp;

    my $decrypted = File::SOPS->decrypt(
        encrypted  => $encrypted,
        identities => \@identities,
        format     => 'yaml',
    );

    return $self->ocp->dump($decrypted);
}

sub decrypt_kubeconfig_to_file {
    my ($self, $target_file) = @_;

    my $kubeconfig = $self->read_kubeconfig
        or croak "No kubeconfig found";

    # Ensure parent directory exists: a .ocp/ 0700, with its .gitignore (k372)
    my $target = path($target_file);
    OCP::StateDir::make_parent($target);

    $self->spew_secure($target, $kubeconfig);

    return $target->stringify;
}

#
# Generic encrypted file helper
#

sub encrypt_file {
    my ($self, $content, $file) = @_;

    # If content is YAML string, parse it first
    my $data = ref($content) ? $content : $self->ocp->load($content);

    my $file_path = $self->project_dir->child($file);

    my $encrypted = File::SOPS->encrypt(
        data       => $data,
        recipients => $self->recipients_for($file_path),
        format     => 'yaml',
    );

    $file_path->spew($encrypted);

    return 1;
}

sub decrypt_file {
    my ($self, $file) = @_;

    my $file_path = $self->project_dir->child($file);
    return undef unless -f $file_path;

    my @identities = $self->_read_identities($file);
    # Same guard as the write paths — k118.
    $self->_assert_key_matches_project(@identities);

    my $encrypted = $file_path->slurp;

    my $decrypted = File::SOPS->decrypt(
        encrypted  => $encrypted,
        identities => \@identities,
        format     => 'yaml',
    );

    return $self->ocp->dump($decrypted);
}

1;

__END__

=head1 SYNOPSIS

    use OCP::Secrets;

    my $secrets = OCP::Secrets->new(project_dir => path('.'));

    # Generate encryption key
    $secrets->generate_age_key;

    # Store Hetzner token
    $secrets->set_hetzner_token('xxx');

    # Read token
    my $token = $secrets->hetzner_token;

=head1 DESCRIPTION

OCP::Secrets manages encrypted secrets using File::SOPS with Crypt::Age encryption.
Secrets are stored in C<secrets.yaml> (encrypted) and the age key is
stored in C<.ocp/age.key>.

This module uses pure Perl implementations (Crypt::Age and File::SOPS)
and does not require any external CLI tools.

=head1 CLUSTER JOIN TOKEN

=head2 join_token

    my $token = $secrets->join_token;    # PIN1 when this checkout has no key

The RKE2/K3s join token from F<secrets.yaml> (key C<join_token>), or C<undef>
when the file or the key is not there. The token every server and agent joins
with, and the one the cluster's datastore is sealed with: a restore onto new
machines needs it. From the moment it is read it is masked in whatever OCP
prints (L<OCP::ErrorLine/add_secret>). Never print it.

=head2 set_join_token

    my $written = $secrets->set_join_token($token);

Stores C<$token> as C<join_token> in F<secrets.yaml>, keeping every other
entry, and creates the file when there is none. Returns 1 when it wrote, 0
when F<secrets.yaml> held exactly this token already -- nothing is rewritten
then, so calling it on every C<ocp apply> does not churn the committed file.
A different stored token is replaced. Croaks on an undefined, empty, multi-line
or reference value. Reads (and may ask PIN1) before it writes; the write is
encrypted for L</recipients_for> and lands atomically.

=head1 WHICH IDENTITY DECRYPTS

Every decrypt -- C<read_all_secrets>, C<read_kubeconfig>, C<decrypt_file>,
C<rotate_sops_files>, C<repair_sops_lastmodified>, and L<OCP::Keys> -- takes
its age identities from
C<identities>:

=over 4

=item * C<SOPS_AGE_KEY_FILE>, when set and not empty: every
C<AGE-SECRET-KEY-1...> line of that file, as sops reads it. No PIN1 is asked,
and nothing is written to F<.ocp/> -- the file is never copied to
F<.ocp/age.key>, and F<.ocp/age.pub> is never derived from it. A missing,
unreadable or empty file dies naming the variable. This is how an operator (a
Leitstand, C<ocp keys operator add>) runs OCP with its own identity.

=item * otherwise F<.ocp/age.key>, the project key, unlocked from
F<age.key.enc> with PIN1. F<age.key.enc> holds the project key only, always.
An object holding the project key in memory (L</age_key>) reads that
in its place.

=back

The reads of the project's files -- C<read_all_secrets> (and through it
C<read_secret> and C<hetzner_token>), C<read_kubeconfig>, C<decrypt_file> --
unlock the project key first when this checkout has none, as
L</ensure_age_key> does: PIN1, and the key cached in F<.ocp/age.key>.
A clone has none, since F<.ocp/> is gitignored. With no F<age.key.enc> to
unlock either, they die with a message that names the file and the ways to
the key. C<identities> itself never asks for PIN1.

Under another identity the project's recipient (L</age_recipient>) is read
off the committed files, never taken from that identity: a write must stay
encrypted for the project key. The private SSH keys inside F<keys.yaml> stay
closed to such an identity; L<OCP::Keys> says so by name.

=head2 sops_age_key_file

The path C<SOPS_AGE_KEY_FILE> names, as a L<Path::Tiny>, or C<undef>.

=head2 identities / identity_recipients

The age identities this run decrypts with, and their recipients.

=head2 ensure_age_key

    $secrets->ensure_age_key;            # PIN1 asked when needed
    $secrets->ensure_age_key($pin1);

Makes the project key available: C<SOPS_AGE_KEY_FILE> is checked against the
project; a key in hand (L</age_key>) or F<.ocp/age.key> is used (and
F<.ocp/age.pub> restored when missing); otherwise F<age.key.enc> is opened
with PIN1 and cached to F<.ocp/age.key> and F<.ocp/age.pub>. Dies on a wrong
or empty PIN1, an empty F<age.key.enc>, a key the project's files are not
bound to, and when there is no key at all -- each a message for the user that
says what failed and what to do, not a Perl error. With no key and
committed files encrypted to one, that message is the read refusal above;
with nothing encrypted yet, it says to run C<ocp init>.

=head2 spew_secure

    $secrets->spew_secure($path, $content);
    OCP::Secrets->spew_secure($path, $content);

Writes C<$content> to C<$path>, created mode C<0600> before the first byte
lands: for private key material and decrypted kubeconfigs, where a C<spew>
followed by a C<chmod> leaves the file readable by others for a moment.
Whatever is at C<$path> is removed first, a symlink included (a caller that
means to write through one resolves it). The directory is made as
L<OCP::StateDir/make_parent> makes it. Croaks when the file cannot be created
or written.

=head2 no_kubeconfig_refusal

    my $kc = $secrets->read_kubeconfig
        or die OCP::Secrets->no_kubeconfig_refusal;

The message for a command that needs the cluster API and finds no
F<kubeconfig.yaml>: C<read_kubeconfig> returns C<undef> for that alone.

=head2 unlock_age_key

    $secrets->unlock_age_key;            # PIN1 asked when needed
    my $keys = OCP::Keys->new(project_dir => $dir, age_key => $secrets->age_key);

C<ensure_age_key> that writes nothing, for a run that has to leave the
project directory as it found it (C<ocp apply --dry-run>). The same PIN1 and
the same refusals, but F<age.key.enc> is opened into L</age_key> instead of
F<.ocp/age.key>, and F<.ocp/age.pub> is not restored. A key already on disk
or in C<SOPS_AGE_KEY_FILE> is used as it is, and C<age_key> stays C<undef>.

=head2 age_key

The project key in hand (C<AGE-SECRET-KEY-1...>), or C<undef>. Set by
L</unlock_age_key>, or given to C<new>. When set, L</identities> returns it
instead of reading F<.ocp/age.key> (C<SOPS_AGE_KEY_FILE> still comes first),
and L</ensure_age_key> neither asks for PIN1 nor writes. It serves decrypts:
a write still needs the project's recipient, F<.ocp/age.pub>.

=head2 identity_opens_private_keys

1 when the identities open the private keys inside F<keys.yaml> (their inner
age layer is the project key's alone -- so this identity is the project
key), 0 when they do not, C<undef> when there is nothing to try.

=head2 age_recipient / project_recipient

The project key's recipient: F<.ocp/age.pub>. Under C<SOPS_AGE_KEY_FILE>
without one: the identity's own recipient when it opens the private keys in
F<keys.yaml>; otherwise the recipients the SOPS files are bound to, less the
ones the governing F<.sops.yaml> lists (unless that leaves none), less the
operators' recipients from F<keys.yaml> and the run's own identities. Exactly
one left is the answer. C<age_recipient> returns C<undef> without one;
C<project_recipient>, which every write path uses, dies -- naming the
candidates and the way out (the project key's recipient into
F<.ocp/age.pub>) -- rather than encrypt on a guess.

=head1 WHOSE KEY IS IT

F<.ocp/> is gitignored; F<keys.yaml>, F<secrets.yaml>, F<kubeconfig.yaml> and
F<age.key.enc> are committed. So "is there an age key on this machine" and
"does this project have an age key" are B<different questions>, and a checkout
that confuses them mints a new key over F<.ocp/age.pub> and orphans everything
the project ever encrypted.

=over 4

=item C<has_age_key> — is F<.ocp/age.key> here? Machine-local.

=item C<project_has_age_key> — does the project have one at all, held or not?

=back

=head2 age_key_bindings

Returns an arrayref of C<< { file => 'keys.yaml', recipient => 'age1...' } >>
for every committed SOPS file. SOPS records its recipient in plaintext, so
this reads without any key — which is what makes it usable I<before> deciding
whether to generate.

=head2 project_age_recipients

The deduplicated recipients from L</age_key_bindings>.

=head2 project_has_age_key

True when F<.ocp/age.key> or F<age.key.enc> exists, or when any committed SOPS
file names a recipient. This is the question to ask before generating.

=head2 generate_age_key

Generates a keypair into F<.ocp/age.key> and F<.ocp/age.pub>.

B<Croaks> when anything is already bound to a recipient (F<age.key.enc> or a
SOPS file). A generated keypair is always new, so it can never be the
recipient those files name — writing F<.ocp/age.pub> from it would always be
the destructive move. The guard sits here, below every command, so it holds
for paths added later as well.

=head2 recipients_for

    my $recipients = $secrets->recipients_for($secrets->secrets_file);

Everyone a SOPS file of the project is encrypted for: the project key
first, then the age recipients of the first creation rule matching the file in
the governing F<.sops.yaml> -- the nearest one at or above the project
directory, as sops finds it. A F<.sops.yaml> without a rule for the file adds
nothing. Every write path (C<create_secrets>, C<save_kubeconfig>,
C<encrypt_file>, L<OCP::Keys>) encrypts for this list.

=head2 governing_sops_config / sops_config_is_ours / sops_config_editable

Which F<.sops.yaml> governs the project's files, whether it is the project's
own, and whether OCP may write the list there (its own file, none at all, or
one further up without a rule for the project's files).

=head2 extra_recipients

The recipients besides the project key.

=head2 set_sops_recipients

    $secrets->set_sops_recipients([ 'age1...' ]);

Writes the project key plus these recipients into the project's
F<.sops.yaml>: into the rule matching F<keys.yaml>, F<secrets.yaml> and
F<kubeconfig.yaml>, or as a new first rule. Other rules stay; comments do
not. Refuses a F<.sops.yaml> outside the project that has the rule.

=head2 rotate_sops_files

Re-encrypts every SOPS file whose recipients differ from L</recipients_for>
with a new data key (L<File::SOPS/rotate>). Needs an identity that opens the
files (F<.ocp/age.key>, or C<SOPS_AGE_KEY_FILE>). Returns the file names it
rewrote.

=head2 repair_sops_lastmodified

Rewrites every SOPS file of the project whose C<sops> section carries
C<lastmodified> as a bare timestamp, as File::SOPS 0.002 wrote it:
C<sops -d> refuses such a file, and File::SOPS warns on every read. The
rewrite is L<File::SOPS/rotate> with the document's own recipients, so values,
types and recipients stay as they are; a file that is already quoted is never
touched. Runs only with the key the run already holds (F<.ocp/age.key>, or
C<SOPS_AGE_KEY_FILE>), and never asks for PIN1. Prints an C<[ok]> line per
repaired file on STDOUT, and a failure with its diagnosis on STDERR without
dying. Returns the file names it repaired.

=head2 bare_sops_lastmodified_files

    my @names = $secrets->bare_sops_lastmodified_files;

The names of the project's SOPS files whose C<lastmodified> is still a bare
timestamp, in C<sops_file_names> order: the files
L</repair_sops_lastmodified> rewrites. Read off the text alone -- it
needs no key, decrypts nothing and writes nothing -- so
C<ocp apply --dry-run> can name them.

=head2 check_cached_age_key

    $secrets->check_cached_age_key;

When this run reads the cached F<.ocp/age.key> (no C<SOPS_AGE_KEY_FILE>, no
L</age_key> in hand), dies unless the project's SOPS files are encrypted to
it: a user error naming the recipient the key opens and the one each file
needs, with the way out that fits -- moving the cache aside for PIN1 to
unlock F<age.key.enc> anew, or, without F<age.key.enc>, keeping it and
putting the project's key in its place. Returns 1 otherwise, also when
nothing is encrypted yet. L</ensure_age_key>, L</unlock_age_key>, every
decrypting read and L<OCP::Keys> check it before the first SOPS read.

=head2 restore_age_recipient

Never under C<SOPS_AGE_KEY_FILE>. Rebuilds F<.ocp/age.pub> from
F<.ocp/age.key> when it is missing — the public
half is derivable (X25519), so a clone that unlocked F<age.key.enc> does not
need a stored copy in order to encrypt again. It never overwrites an existing
recipient file, and refuses outright when the local key does not open what the
project is bound to.

=cut
