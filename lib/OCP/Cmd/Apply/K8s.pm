package OCP::Cmd::Apply::K8s;
# ABSTRACT: K8s API helpers used by the in-cluster apply phases

use strict;
use warnings;

use JSON::MaybeXS qw( decode_json );
use Kubernetes::REST::APIError;
use Path::Tiny qw(path);
use YAML::XS ();

use OCP::Drift ();
use OCP::ErrorLine ();

=head1 SYNOPSIS

    my $api = OCP::Cmd::Apply::K8s::api($apply, $kubeconfig);
    OCP::Cmd::Apply::K8s::server_side_apply($apply, $api, $resource);

=head1 DESCRIPTION

Small helpers that the in-cluster components share: build a L<Kubernetes::REST>
api from a kubeconfig string (through L<OCP::Role::Cmd/connect_cluster_api>, so
the command handed in consumes that role), server-side apply a hash, parse and
apply a multi-document YAML, poll a Deployment until ready, raw C<GET> on a
custom resource's path, read a C<CustomResourceDefinition> as the drift check
does (C<crd_read>, through L<OCP::Drift/cluster_crd>),
and the reads a readiness wait and a single lookup make, which tell a 404 from
a read that failed. C<read_or_why>, C<read_or_absent>, C<crd_get>, C<crd_read>,
C<resource_exists> and C<poll_deployment_ready> say the cause of a failed read
in one line, without a Perl source location, an API error as the line naming
the server and the reason that C<ocp status> and C<ocp destroy> say
(L<OCP::ErrorLine/cause_line>), so whatever prints their words prints none.
L<OCP::Cmd::Apply> keeps a C<_method> thin forwarder for C<api> (as
C<_k8s_api>), C<server_side_apply>, C<server_side_apply_all>,
C<apply_yaml_string>, C<apply_yaml_file>, C<poll_deployment_ready>,
C<resource_exists>, C<crd_get> and C<crd_read>, so the existing test surface
(C<local *OCP::Cmd::Apply::_server_side_apply = ...>) keeps working.
C<pluralize_kind> and C<build_resource_path> are used only in this module.
The newer C<kubeconfig_path>, C<read_or_why>, C<read_or_absent> and
C<crd_declares_spec_field> have no forwarder; callers use their full name,
C<OCP::Cmd::Apply::K8s::read_or_absent(...)>.

C<crd_declares_spec_field($crd, $field)> says whether a CRD as C<crd_read>
returns it declares C<spec.$field> in the schema of its served C<v1>: the
API server drops an undeclared field without an error, so C<ocp node add>
and C<ocp apply> ask it before they write a field they need stored.

=cut

sub api {
    my ($self, $kubeconfig) = @_;

    # Return cached API if available and no new kubeconfig given
    return $self->{_k8s_api} if $self->{_k8s_api} && !$kubeconfig;

    if ($kubeconfig) {
        # The one build every command shares (OCP::Role::Cmd's
        # connect_cluster_api): the CRD providers and OCP's own Kinds on the
        # `with` list, so they survive a rebuild of the inner IO::K8s cache
        # (design D12, k131/k132), and the renderer told the server. It sends
        # no request: right after bootstrap the API may not answer yet, and
        # Bootstrap checks that itself (k399).
        $self->{_k8s_api} = $self->connect_cluster_api($kubeconfig);

        # Keep the kubeconfig file alive on $self: kubeconfig_path hands it on.
        $self->{_kc_temp} = $self->{_cluster_kubernetes}->temp_kubeconfig;

        return $self->{_k8s_api};
    }

    die "No kubeconfig available and no cached API\n";
}

# The kubeconfig api() wrote, as a local path: what a library that takes a
# kubeconfig file (Rex::Rancher::K8s) reads. The same cluster, the same
# credentials, decrypted once. Dies when no kubeconfig was handed to api().
sub kubeconfig_path {
    my ($self) = @_;
    my $kc = $self->{_kc_temp} or die "No kubeconfig file at hand for the cluster\n";
    return $kc->filename;
}

sub pluralize_kind {
    my ($self, $kind) = @_;
    my $plural = lc($kind);

    # Standard pluralization rules (matches Kubernetes conventions)
    if ($plural =~ /(?:s|x|z|sh|ch)$/) {
        return "${plural}es";
    } elsif ($plural =~ /[^aeiou]y$/) {
        $plural =~ s/y$/ies/;
        return $plural;
    } else {
        return "${plural}s";
    }
}

sub build_resource_path {
    my ($self, $resource) = @_;

    my $api_version = $resource->{apiVersion};
    my $kind = $resource->{kind};
    my $name = $resource->{metadata}{name};
    my $ns = $resource->{metadata}{namespace};

    my $plural = pluralize_kind($self, $kind);

    my $base;
    if ($api_version =~ m{/}) {
        $base = "/apis/$api_version";
    } else {
        $base = "/api/$api_version";
    }

    if ($ns) {
        return "$base/namespaces/$ns/$plural/$name";
    } else {
        return "$base/$plural/$name";
    }
}

sub server_side_apply {
    my ($self, $api, $resource) = @_;

    my $kind = $resource->{kind};
    my $name = $resource->{metadata}{name};
    my $ns   = $resource->{metadata}{namespace};

    # Use API's path building when the kind is registered (correct resource_plural)
    my $class = eval { $api->expand_class($kind) };
    my $path;
    if ($class) {
        # May fail if class lacks api_version() (e.g. auto-generated CRD classes)
        $path = eval { $api->build_path($class, name => $name, ($ns ? (namespace => $ns) : ())) };
    }
    if (!$path) {
        # Fallback: build path from resource hash (works for all resources)
        $path = build_resource_path($self, $resource);
    }

    my $response = $api->_request('PATCH', $path, $resource,
        content_type => 'application/apply-patch+yaml',
        parameters   => { fieldManager => 'ocp', force => 'true' },
    );

    # _request is the raw transport: it returns whatever the API answered and
    # never inspects the status (only the typed methods run _check_response).
    # Without this check every failed apply was silent — a 404 for a CRD the
    # API server had not registered yet looked exactly like success, and the
    # run reported resources it had not created.
    my $status = eval { $response->status };
    if (defined $status && $status >= 400) {
        my $body = eval { $response->content } // '';
        $body =~ s/\s+/ /g;
        $body = substr($body, 0, 400);
        die "apply $kind/$name failed: HTTP $status $body\n";
    }

    return $response;
}

sub server_side_apply_all {
    my ($self, $api, @resources) = @_;

    for my $resource (@resources) {
        server_side_apply($self, $api, $resource);
    }
}

sub apply_yaml_string {
    my ($self, $api, $yaml_string) = @_;

    my @resources = do {
        local $YAML::XS::Boolean = 'JSON::PP';
        grep { $_ && ref $_ eq 'HASH' && $_->{kind} }
            YAML::XS::Load($yaml_string);
    };

    for my $resource (@resources) {
        server_side_apply($self, $api, $resource);
    }
}

# Bytes, not characters: YAML::XS::Load decodes UTF-8 itself and dies on a
# decoded string with anything outside Latin-1 in it ("Wide character in
# YAML::XS::Load()"). apply_yaml_string gets bytes from YAML::XS::Dump already;
# the file has to arrive the same way. NVIDIA's ClusterPolicy CRD carries a
# typographic apostrophe in two descriptions, which slurp_utf8 turned into an
# apply that could never run.
sub apply_yaml_file {
    my ($self, $api, $file_path) = @_;
    apply_yaml_string($self, $api, path($file_path)->slurp_raw);
}

# 1 once the Deployment has an available replica, 0 when it has none within
# $timeout -- one that is not there (a 404) included: the caller says "not
# ready" in its words. A read that fails otherwise is polled again; when the
# last one failed too, this dies with its cause instead (k277).
sub poll_deployment_ready {
    my ($self, $api, $name, $namespace, $timeout) = @_;
    $timeout //= 120;

    my $polls = int($timeout / 5) || 1;
    my $read_err;
    for my $i (1..$polls) {
        my $deploy = eval { $api->get('Deployment', $name, namespace => $namespace) };
        $read_err = $@;
        $read_err = undef if $read_err && OCP::ErrorLine::api_status_is($read_err, 404);
        if ($deploy && $deploy->status && ($deploy->status->availableReplicas // 0) > 0) {
            return 1;
        }
        $self->wait_seconds(5);
    }
    if ($read_err) {
        # In one line, without a Perl source location (k435); an API error
        # as status and destroy say it (k437).
        my $reason = OCP::ErrorLine::cause_line($read_err);
        die "Deployment $namespace/$name not ready within ${timeout}s; the last read failed: $reason\n";
    }
    return 0;
}

# Whether the cluster has $kind $name. Only a 404 says it has not: the client
# dies on every error status, and an RBAC denial, an apiserver 5xx or a TLS
# error says nothing about the object. Those die with their cause instead of
# reading as absent -- which made apply redeploy what it could not see, or
# remove it (k269, the class of k256). The caller's step reports the death.
sub resource_exists {
    my ($self, $api, $kind, $name, %opts) = @_;
    my $obj = eval { $api->get($kind, $name, %opts) };
    if (my $err = $@) {
        return 0 if OCP::ErrorLine::api_status_is($err, 404);
        # In one line, without a Perl source location (k435); an API error
        # as status and destroy say it (k437).
        my $reason = OCP::ErrorLine::cause_line($err);
        my $where = join '/', grep { defined } $opts{namespace}, $name;
        die "could not read $kind $where: $reason\n";
    }
    return defined $obj;
}

# A read for a readiness wait (the AMD GPU stack's not_ready, the NVIDIA
# allocatable wait in OCP::Cmd::Apply::Workloads): what $read returns, or
# undef and why not -- "<what> not found" for a 404, "could not read <what>:
# <cause>" for any other failure, which is no verdict on the object (k269).
# Not a death: the wait reads again, and says the last why when it runs out.
#
# The cause is OCP::ErrorLine::one_line of the error (k403): one line, no
# Perl source location. Kubernetes::REST's APIError carries the caller's
# " at FILE line N.", and a 599 LWP's text, which says its reason twice;
# flattened as it came, every [WARN] and [!!] that prints these words
# printed both. one_line is handed the object, not its text, so a 599 is
# said once (k395).
#
# k437: an API error is said as ocp status, drift and destroy say it --
# OCP::ErrorLine::cause_line, which is api_error_line for an APIError: "The
# cluster API at <server> denied the request (403 Forbidden): <message>"
# instead of "Kubernetes API error (get): 403" and the raw JSON body.
sub read_or_why {
    my ($what, $read) = @_;
    my $object = eval { $read->() };
    my $err = $@ or return ($object, undef);
    return (undef, OCP::ErrorLine::api_status_is($err, 404) ? "$what not found"
        : "could not read $what: ".OCP::ErrorLine::cause_line($err));
}

# A read asked once: what $read returns, or undef for a 404 -- and only for
# one. Any other failure says nothing about the object and dies "could not
# read <what>: <cause>"; the step it is part of reports it (k277). A wait
# that reads again takes read_or_why. The cause in one line, as there (k403,
# k437).
sub read_or_absent {
    my ($what, $read) = @_;
    my $object = eval { $read->() };
    my $err = $@ or return $object;
    return undef if OCP::ErrorLine::api_status_is($err, 404);
    die "could not read $what: ".OCP::ErrorLine::cause_line($err)."\n";
}

# The cluster's CustomResourceDefinition $name as a plain struct
# (OCP::Drift::cluster_crd, the read the drift check makes too, k471), or
# undef for a 404 -- and only for one. Any other failure dies "could not read
# CustomResourceDefinition <name>: <cause>", the cause in one line
# (read_or_absent).
sub crd_read {
    my ($self, $api, $name) = @_;
    return read_or_absent("CustomResourceDefinition $name",
        sub { OCP::Drift->cluster_crd($api, $name) });
}

# Whether $crd, a CustomResourceDefinition as a plain struct (crd_read's
# answer), declares spec.$field in the schema of its v1, which must be
# served: 1 or 0. The API server drops a field its structural schema does not
# declare without an error, so a command that must have a field stored asks
# this first -- `ocp node add` for spec.nodeIP and spec.cleanCiliumResidue
# (k290, k422), `ocp apply` for spec.cleanCiliumResidue (k506). v1 is the
# only version OCP's CRDs ever had and the one ocp writes.
sub crd_declares_spec_field {
    my ($crd, $field) = @_;
    my $versions = ref $crd eq 'HASH' && ref $crd->{spec} eq 'HASH'
        ? $crd->{spec}{versions} : undef;
    my ($v1) = grep { ref $_ eq 'HASH' && ($_->{name} // '') eq 'v1' }
        @{ ref $versions eq 'ARRAY' ? $versions : [] };
    return 0 unless $v1 && $v1->{served};

    my $at = $v1;
    for my $key (qw( schema openAPIV3Schema properties spec properties ), $field) {
        return 0 unless ref $at eq 'HASH';
        $at = $at->{$key};
    }
    return ref $at eq 'HASH' ? 1 : 0;
}

# The raw GET for custom resources without an IO::K8s class OCP reads (the
# Gateway, the ClusterPolicy, the ResourceSlice list, the LB-IPAM pools):
# $resource_path's body, decoded. The CRDs themselves go through crd_read.
# undef only for a 404; a failed request, any other error status and a body
# that is no JSON die with the cause (k269), in one line
# without a Perl source location (k403): a request that died, LWP's text in
# a 599's body and decode_json's complaint each carry one. An error status
# is said as the APIError the typed calls die with would be (k437): the raw
# transport hands back the response, which is made one here.
sub crd_get {
    my ($self, $api, $resource_path) = @_;
    my $response = eval { $api->_request('GET', $resource_path) };
    unless ($response) {
        die "GET $resource_path failed: "
            .OCP::ErrorLine::cause_line($@, empty => 'no response')."\n";
    }
    my $status = $response->status;
    return undef if $status == 404;
    if ($status >= 400) {
        # api_error_line says a 599 by the first line of LWP's text, which
        # says its reason twice (k436), and an answer by its Status reason
        # and message.
        my $err = Kubernetes::REST::APIError->new(
            code    => $status,
            context => 'get',
            body    => eval { $response->content } // '',
        );
        die "GET $resource_path failed: ".OCP::ErrorLine::cause_line($err)."\n";
    }
    my $object = eval { decode_json($response->content) };
    unless ($object) {
        die "GET $resource_path: the answer is no JSON: "
            .OCP::ErrorLine::one_line($@, empty => 'empty body')."\n";
    }
    return $object;
}

1;

__END__

=head1 SEE ALSO

L<OCP::Cmd::Apply>, L<OCP::K8s>, L<OCP::Role::Cmd/connect_cluster_api>.

=cut
