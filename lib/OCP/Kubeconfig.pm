package OCP::Kubeconfig;
# ABSTRACT: Rename and merge kubeconfig entries

use strict;
use warnings;
use MIME::Base64 qw( encode_base64 );
use Path::Tiny qw(path);

use OCP;
use OCP::Secrets;

# Named entry lists in a kubeconfig, and the key holding their payload.
my %SECTIONS = (
    clusters => 'cluster',
    users    => 'user',
    contexts => 'context',
);

sub parse {
    my ($class, $yaml) = @_;

    my $struct = eval { OCP->load($yaml) };
    die "Not a valid kubeconfig: $@" if $@;
    die "Not a valid kubeconfig: expected a YAML mapping\n"
        unless ref $struct eq 'HASH';

    return $struct;
}

=head1 METHODS

=method parse

    my $struct = OCP::Kubeconfig->parse($yaml);

Parses kubeconfig YAML into a hashref. Dies on anything that is not a mapping.

=cut

# Rename clusters/users/contexts to the OCP cluster name so a merge into a
# shared kubeconfig cannot clobber unrelated entries. RKE2 and K3s both ship
# everything named 'default', which would collide with every other cluster.
#
# Returns the new current-context name.
sub rename_entries {
    my ($class, $kc, $name) = @_;

    die "rename_entries: name required\n" unless defined $name && length $name;

    my %map;
    for my $section (qw(clusters users)) {
        my $entries = $kc->{$section} || [];
        for my $entry (@$entries) {
            my $old = $entry->{name} // '';
            my $new = @$entries == 1 ? $name : "$name-$old";
            $map{$section}{$old} = $new;
            $entry->{name} = $new;
        }
    }

    my $contexts = $kc->{contexts} || [];
    my $current;
    for my $ctx (@$contexts) {
        my $old = $ctx->{name} // '';
        $ctx->{name} = @$contexts == 1 ? $name : "$name-$old";
        $current //= $ctx->{name};

        my $body = $ctx->{context} || {};
        for my $ref (['cluster', 'clusters'], ['user', 'users']) {
            my ($field, $section) = @$ref;
            my $old_ref = $body->{$field} // '';
            $body->{$field} = $map{$section}{$old_ref}
                if exists $map{$section}{$old_ref};
        }
    }

    $kc->{'current-context'} = $current if defined $current;

    return $current;
}

=method rename_entries

    my $context = OCP::Kubeconfig->rename_entries($struct, 'mycluster');

Renames clusters, users and contexts in place and rewires the context
references. A single entry takes the name as-is, multiple entries get it as
a prefix. Sets and returns C<current-context>.

=cut

# Merge $incoming into $base. Entries with the same name are replaced in
# place, everything else is kept. current-context follows $incoming.
sub merge {
    my ($class, $base, $incoming) = @_;

    $base     = {} unless ref $base eq 'HASH';
    $incoming = {} unless ref $incoming eq 'HASH';

    my %out = %$base;
    $out{apiVersion} ||= $incoming->{apiVersion} || 'v1';
    $out{kind}       ||= $incoming->{kind}       || 'Config';

    for my $section (sort keys %SECTIONS) {
        my @merged = @{ $out{$section} || [] };

        for my $entry (@{ $incoming->{$section} || [] }) {
            my $name = $entry->{name} // next;
            my ($idx) = grep { ($merged[$_]{name} // '') eq $name } 0 .. $#merged;
            if (defined $idx) {
                $merged[$idx] = $entry;
            } else {
                push @merged, $entry;
            }
        }

        $out{$section} = \@merged;
    }

    $out{'current-context'} = $incoming->{'current-context'}
        if defined $incoming->{'current-context'};

    return \%out;
}

=method merge

    my $merged = OCP::Kubeconfig->merge($base, $incoming);

Merges named entries, replacing same-named ones and appending the rest.
C<current-context> follows C<$incoming>.

=cut

# Whether any cluster entry of the kubeconfig skips verifying the API server
# (k500): an older OCP dropped the CA for insecure-skip-tls-verify. A
# kubeconfig that does not parse is not called skipping.
sub skips_tls_verify {
    my ($class, $yaml) = @_;
    my $kc = eval { $class->parse($yaml) } or return 0;
    my @skipping = grep { ref $_ eq 'HASH' && ref $_->{cluster} eq 'HASH'
                          && $_->{cluster}{'insecure-skip-tls-verify'} }
                        @{ $kc->{clusters} || [] };
    return @skipping ? 1 : 0;
}

=method skips_tls_verify

    warn "unverified\n" if OCP::Kubeconfig->skips_tls_verify($yaml);

True when a cluster entry carries a true C<insecure-skip-tls-verify>, which
a kubeconfig written by an OCP before k500 does.

=cut

# The kubeconfig with $ca_pem (the cluster CA, PEM) as every cluster entry's
# certificate-authority-data, and nothing left that skips verification or
# points at another CA file. Everything else is kept as it is.
sub with_cluster_ca {
    my ($class, $yaml, $ca_pem) = @_;
    die "with_cluster_ca: CA certificate required\n"
        unless defined $ca_pem && $ca_pem =~ /-----BEGIN CERTIFICATE-----/;

    my $kc = $class->parse($yaml);
    for my $entry (@{ $kc->{clusters} || [] }) {
        my $cluster = ref $entry eq 'HASH' && ref $entry->{cluster} eq 'HASH'
            ? $entry->{cluster} : next;
        delete @{$cluster}{ 'insecure-skip-tls-verify', 'certificate-authority' };
        $cluster->{'certificate-authority-data'} = encode_base64($ca_pem, '');
    }
    return OCP->dump($kc);
}

=method with_cluster_ca

    my $yaml = OCP::Kubeconfig->with_cluster_ca($yaml, $ca_pem);

The kubeconfig with C<$ca_pem> (PEM) as every cluster's
C<certificate-authority-data>, and C<insecure-skip-tls-verify> and a
C<certificate-authority> file reference removed. Dies when C<$ca_pem> holds
no certificate.

=cut

# api_endpoint (k137): kubeconfig.yaml names the operator's endpoint as the
# server, and keeps the control-plane address OCP talks to in an extension of
# its own on the cluster entry -- kubectl carries extensions it does not know
# and ignores them. OCP's own client goes to that address (for_ocp), so an
# apply works before the name resolves; the operator's copy goes without it
# (for_user).
my $EXTENSION = 'ocp.internal/control-plane';

# The cluster entries' payloads, each a hashref, skipping what is no entry.
sub _cluster_bodies {
    my ($class, $kc) = @_;
    return map { ref $_ eq 'HASH' && ref $_->{cluster} eq 'HASH' ? $_->{cluster} : () }
        @{ ref $kc->{clusters} eq 'ARRAY' ? $kc->{clusters} : [] };
}

# Takes OCP's extension off a cluster entry (and an extensions list left
# empty with it). Returns nothing when the entry has none, else the
# control-plane server it kept (undef when it kept none that is a string).
sub _take_extension {
    my ($class, $cluster) = @_;
    my $list = $cluster->{extensions};
    return unless ref $list eq 'ARRAY';
    my $ours = sub { ref $_[0] eq 'HASH' && ($_[0]{name} // '') eq $EXTENSION };
    my ($found) = grep { $ours->($_) } @$list or return;
    my @rest = grep { !$ours->($_) } @$list;
    @rest ? ($cluster->{extensions} = \@rest) : delete $cluster->{extensions};
    my $server = ref $found->{extension} eq 'HASH' ? $found->{extension}{server} : undef;
    return (defined $server && !ref $server && length $server ? $server : undef);
}

# The server URL with its host replaced by $host (an IPv6 address bracketed),
# the scheme and port kept; https and 6443 when the URL has none.
sub _server_at {
    my ($class, $server, $host) = @_;
    my ($port) = ($server // '') =~ m{\A[A-Za-z][\w+.-]*://(?:\[[^\]]*\]|[^/:]*):(\d+)};
    $host = "[$host]" if $host =~ /:/;
    return 'https://' . $host . ':' . ($port // 6443);
}

sub with_api_endpoint {
    my ($class, $yaml, $endpoint) = @_;
    return $class->for_ocp($yaml) unless defined $endpoint && length $endpoint;
    my $kc = $class->parse($class->for_ocp($yaml));
    for my $cluster ($class->_cluster_bodies($kc)) {
        my $server = $cluster->{server};
        next unless defined $server && !ref $server && length $server;
        $cluster->{server} = $class->_server_at($server, $endpoint);
        next if $cluster->{server} eq $server;
        push @{ $cluster->{extensions} }, { name => $EXTENSION, extension => { server => $server } };
    }
    return OCP->dump($kc);
}

=method with_api_endpoint

    my $stored = OCP::Kubeconfig->with_api_endpoint($yaml, 'api.example.com');

The kubeconfig as F<kubeconfig.yaml> keeps it for an F<ocp.yaml> with
C<api_endpoint> (k137): every cluster entry's C<server> is
C<https://ENDPOINT:PORT> (the port kept), and the control-plane server it
named before is kept in the entry's extension C<ocp.internal/control-plane>
(C<< { server => URL } >>), where L</for_ocp> finds it. C<$yaml> may carry
that extension already: it is read through L</for_ocp> first, so the result
holds one. Without an endpoint the result is L</for_ocp>'s: the control
plane's server, no extension.

=cut

sub for_ocp {
    my ($class, $yaml) = @_;
    return $yaml unless defined $yaml && length $yaml;
    my $kc = eval { $class->parse($yaml) } or return $yaml;
    my $changed;
    for my $cluster ($class->_cluster_bodies($kc)) {
        my ($server) = my @taken = $class->_take_extension($cluster) or next;
        $cluster->{server} = $server if defined $server;
        $changed = 1;
    }
    return $changed ? OCP->dump($kc) : $yaml;
}

=method for_ocp

    my $kubeconfig = OCP::Kubeconfig->for_ocp($stored);

The kubeconfig OCP's own client is built from: every cluster entry that
keeps a control-plane server in C<ocp.internal/control-plane> has it as its
C<server> again, the extension dropped. A kubeconfig without one, or one
that does not parse, comes back as it is.

=cut

sub for_user {
    my ($class, $yaml) = @_;
    return $yaml unless defined $yaml && length $yaml;
    my $kc = eval { $class->parse($yaml) } or return $yaml;
    my $changed;
    for my $cluster ($class->_cluster_bodies($kc)) {
        my @taken = $class->_take_extension($cluster) or next;
        $changed = 1;
    }
    return $changed ? OCP->dump($kc) : $yaml;
}

=method for_user

    print OCP::Kubeconfig->for_user($stored);

The kubeconfig C<ocp kubeconfig> hands the operator: as stored, the
C<server> the API endpoint when F<ocp.yaml> sets one, without OCP's
C<ocp.internal/control-plane> extension.

=cut

# Where `ocp kubeconfig -e` writes: $KUBECONFIG (first entry) or ~/.kube/config.
sub default_target {
    my ($class) = @_;

    if (defined $ENV{KUBECONFIG} && length $ENV{KUBECONFIG}) {
        my ($first) = split /:/, $ENV{KUBECONFIG};
        return $first if defined $first && length $first;
    }

    my $home = $ENV{HOME} // eval { (getpwuid($<))[7] } // '';
    die "Cannot determine home directory. Use 'ocp kubeconfig -o FILE' instead.\n"
        unless length $home;

    return path($home)->child('.kube', 'config')->stringify;
}

=method default_target

    my $path = OCP::Kubeconfig->default_target;

The first path in C<$KUBECONFIG>, or F<~/.kube/config>.

=cut

# True when we are inside a container, where $HOME is usually not persistent.
sub in_container {
    my ($class) = @_;

    return 1 if -e '/.dockerenv' || -e '/run/.containerenv';

    my $cgroup = eval { path('/proc/1/cgroup')->slurp } // '';
    return 1 if $cgroup =~ m{(?:docker|containerd|kubepods|podman)};

    return 0;
}

=method in_container

    warn "..." if OCP::Kubeconfig->in_container;

True inside Docker/Podman/Kubernetes, where C<$HOME> is usually throwaway.

=cut

# Merge a kubeconfig into $target (default: default_target), backing up the
# previous file first. Returns a hashref: target, backup, context.
sub export {
    my ($class, %args) = @_;

    my $yaml = $args{kubeconfig};
    die "export: kubeconfig required\n" unless defined $yaml && length $yaml;

    my $name   = $args{name} // 'ocp';
    my $target = path($args{target} // $class->default_target);

    # A symlinked kubeconfig (dotfiles) is written through, as spew did.
    my $file = -l $target ? $target->realpath : $target;

    my $incoming = $class->parse($yaml);
    my $context  = $class->rename_entries($incoming, $name);

    # The backup and the merged file hold credentials: both are created 0600
    # before a byte lands, never spew/copy-then-chmod (k423). A plain copy
    # left the backup at the umask default for good.
    my ($base, $backup) = ({}, undef);
    if (-f $file) {
        my $previous = $file->slurp_raw;
        $base = $class->parse($previous);
        $backup = path("$target.ocp-bak");
        OCP::Secrets->spew_secure($backup, $previous);
    }

    my $merged = $class->merge($base, $incoming);

    # Its directory made as make_parent makes it, a .ocp/ 0700 (k372).
    OCP::Secrets->spew_secure($file, OCP->dump($merged));

    return {
        target  => "$target",
        backup  => defined $backup ? "$backup" : undef,
        context => $context,
    };
}

=method export

    my $result = OCP::Kubeconfig->export(kubeconfig => $yaml, name => 'mycluster');

Renames, merges and writes the target file, backing up an existing file as
F<< <target>.ocp-bak >>. Both are created mode 0600 (L<OCP::Secrets/spew_secure>);
a symlinked target is written through to the file it points at. Returns a hashref with C<target>,
C<backup> and C<context>.

=cut

1;

__END__

=head1 SYNOPSIS

    use OCP::Kubeconfig;

    my $result = OCP::Kubeconfig->export(
        kubeconfig => $decrypted_yaml,
        name       => $config->name,
        # target   => '/path/to/config',   # default: $KUBECONFIG or ~/.kube/config
    );

    print "context $result->{context} merged into $result->{target}\n";

=head1 DESCRIPTION

RKE2 and K3s hand out kubeconfigs whose cluster, user and context are all
named C<default>. Writing one of those straight into a shared
F<~/.kube/config> would overwrite the entries of any other cluster. This
module renames the entries to the OCP cluster name first, then merges them
into the existing file, leaving unrelated entries untouched.
