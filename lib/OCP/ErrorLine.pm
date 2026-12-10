package OCP::ErrorLine;
# ABSTRACT: An exception as one line for STDERR

use strict;
use warnings;
use Scalar::Util ();

# k342: where a command names a failure in one line -- "[!!] w1: could not
# add the keys: <why>", "Could not read the Hetzner catalogue: <why>" -- the
# <why> is an exception: croak's and die's text with Perl's " at FILE line
# N." on it, LWP's reason with its own, a message over several lines. Two
# helpers each made one line of it, OCP::Role::Cmd::Machines' _oneline (k96)
# and OCP::Cmd::Init's _catalogue_error (k265), and said the same failure two
# ways. This is the one they both are now.
#
# Every source location goes, not only a last one: a die that wraps another
# carries both, and LWP puts its own inside the message it hands on (k265).
# _oneline took only one at the very end; it says it as Init does now.
# The location is Perl's whole one (k436): once a line was read from a
# filehandle -- the PINs --pins-stdin reads -- Perl appends ", <STDIN> line
# N." (or "chunk N."), and only the " at FILE line N" before it went, so
# every WARN and !! line after a PIN read ended in that remnant. OCP.pm's
# _clean_message takes the same whole location (k403).
# A secret the caller holds -- the token a request went out with -- is masked
# before anything else, should an answer ever echo it back, and so is every
# secret the registry below holds (k398). Nothing left is 'unknown error',
# unless the caller says what nothing is (empty).
#
# k395: a Kubernetes::REST::APIError of code 599 carries LWP's text as its
# body, and LWP says its reason there twice -- "Can't connect to H:P
# (Connection refused)", a blank line, then "Connection refused" again with
# its own location. Folded whole, the reason read twice in every one_line
# caller that holds such an error (ocp apply's CR steps, ocp destroy). So
# the body's first line stands for the body, as api_error_line says a 599
# (k387); the rest of the object's text is kept as it is. Keyed on the
# object, not on the shape of the text: a plain refusal of several lines --
# ClusterKey's, validate()'s -- is folded whole, as before. WWW::Hetzner
# (ocp init, the Hetzner adapter) keeps only that first line itself.
sub one_line {
    my ($err, %opt) = @_;

    my $text = defined $err ? "$err" : '';
    if (_is_transport_error($err)) {
        my $body = $err->body;
        my ($first) = $body =~ /^(.*\S.*)$/m;
        $text =~ s/\Q$body\E/$first/ if defined $first;
    }

    my $line = _masked($text, $opt{mask});
    $line =~ s/ at \S+ line \d+(?:, <[^>]*> (?:line|chunk) \d+)?\.?//g;
    $line =~ s/\s+/ /g;
    $line =~ s/\A | \z//g;

    return length $line ? $line : $opt{empty} // 'unknown error';
}

=head1 FUNCTIONS

=func one_line

    my $line = OCP::ErrorLine::one_line($err, %opt);

C<$err> as a string (an exception object stringified), with every Perl
source location (C< at FILE line N.>, and the C<, E<lt>STDINE<gt> line N.> Perl
adds to it once a line was read from a filehandle) taken out, each run of whitespace --
newlines too -- folded into one space, and none at either end.  For a
L<Kubernetes::REST::APIError> of code C<599> (no answer) only the first line
of its body is kept: the lines after it are LWP's, saying the same reason
again.  Options:

=over

=item mask

A secret to replace with C<********> wherever it appears, before anything
else is done -- the API token a request went out with.  Every secret
L</add_secret> was given is masked as well, without being named here.

=item empty

What to return when nothing is left (C<undef>, an empty or blank C<$err>, a
bare source location). C<'unknown error'> when not given.

=back

=cut

sub _is_transport_error {
    my ($err) = @_;
    return Scalar::Util::blessed($err)
        && $err->isa('Kubernetes::REST::APIError')
        && $err->code == 599;
}

# k395: the error field of a --json command's object -- ocp status, ocp
# health, and through OCP.pm's renderer ocp node ls and every other: the
# message as one line, without the label it may carry. A refusal such as
# OCP::Secrets' no_kubeconfig_refusal is written for STDERR, "ERROR: " and
# indented lines below; a script reads the field as one string. Status did
# this on its own (k391); this is the one place for the three. The label is
# any of the spellings OCP.pm's renderer takes off (_clean_message).
sub json_error {
    my ($err) = @_;
    (my $line = one_line($err, empty => '')) =~ s/\A(?:ERROR|Error|error):\s*//;
    return length $line ? $line : 'unknown error';
}

=func json_error

    my $field = OCP::ErrorLine::json_error($err);
    # This project has no kubeconfig.yaml, so there is no cluster API to reach. 'ocp apply' writes ...

The C<error> field of a C<--json> command's object: L</one_line> of C<$err>,
without a leading C<ERROR:> (or C<Error:>, C<error:>) label, so a refusal
written for STDERR over several indented lines is one string a script can
read.  C<unknown error> when nothing is left.  L<OCP::Cmd::Status> and
L<OCP::Cmd::Health> fill their field with it, and L<OCP>'s renderer the
object of every other C<--json> command that dies, C<ocp node ls --json>
among them.

=cut

# k431: the errors field beside error: the same message, one entry per line
# of it, so a refusal written for STDERR with a list below it keeps its
# layout in the JSON. Each line as one_line makes it -- masked, no source
# location, no indentation -- and a line nothing is left of (a blank, a bare
# location) is no entry. The label goes off the first, as json_error takes it
# off the whole, so the entries joined by one space are the error field. A
# 599 is its one line as json_error says it: the lines of its body after the
# first are LWP saying the reason again.
sub json_errors {
    my ($err) = @_;
    return [ json_error($err) ] if _is_transport_error($err);
    (my $text = defined $err ? "$err" : '') =~ s/\A\s*(?:ERROR|Error|error):\s*//;
    my @lines = grep { length } map { one_line($_, empty => '') } split /\n/, $text;
    return @lines ? \@lines : [ 'unknown error' ];
}

=func json_errors

    my $entries = OCP::ErrorLine::json_errors($err);
    # [ 'This project has no kubeconfig.yaml, so there is no cluster API to reach.',
    #   "'ocp apply' writes it when it brings the cluster up. It is committed",
    #   'with the project: on a clone, pull the commit that has it.' ]

The C<errors> field of a C<--json> command's object, beside L</json_error>'s
C<error>: an array reference holding C<$err> one entry per line, each line as
L</one_line> makes it (secrets masked, no source location, no indentation),
a line nothing is left of left out, and the leading C<ERROR:> (or C<Error:>,
C<error:>) label off the first.  Joined by one space, the entries are
L</json_error>'s string.  A L<Kubernetes::REST::APIError> of code C<599> is
one entry, L</json_error>'s line.  C<['unknown error']> when nothing is left.

=cut

# k398: every secret this process has read -- a Hetzner token, from the
# environment, secrets.yaml or a provider CR's Secret -- for the life of the
# process. The code that reads one adds it; one_line, and OCP.pm's renderer
# through mask_secrets, put ******** where it stands, so no message names it,
# whichever way it took to the terminal. Process-wide on purpose, as
# OCP::Password's $PINS_STDIN is: a secret read anywhere is a secret
# everywhere, and the code that prints holds no handle on the code that read.
#
# A value shorter than 8 characters is no secret here: an empty or a short
# one (a "0", a test's "tok") would mask unrelated text, every number with a
# 0 in it. Longest first, the mask one_line is given among them, so a secret
# inside a longer one never leaves the longer one half masked.
my %SECRET;

sub add_secret {
    my ($value) = @_;
    $SECRET{$value} = 1 if defined $value && length $value >= 8;
    return;
}

=func add_secret

    OCP::ErrorLine::add_secret($token);

Remembers C<$token> as a secret for the life of the process: from then on
L</one_line> and L</mask_secrets> replace it with C<********> wherever it
appears.  C<undef> and any value shorter than 8 characters are ignored, so an
empty or a short value does not mask unrelated text.  Returns nothing.
L<OCP::Secrets/hetzner_token>, L<OCP::Provider::Hetzner> and
L<OCP::Hetzner::Picker> add the Hetzner token they read or are built with.

=cut

sub mask_secrets { _masked($_[0]) }

=func mask_secrets

    print STDERR OCP::ErrorLine::mask_secrets($text);

C<$text> with every secret L</add_secret> was given replaced by C<********>,
the longest first, so a secret inside a longer one never leaves part of the
longer one standing.  C<undef> comes back as C<''>.  Nothing else about the
text changes: no folding, no source locations taken out.

=cut

sub _masked {
    my ($text, @also) = @_;
    return '' unless defined $text;
    $text = "$text";
    for my $secret (sort { length $b <=> length $a || $a cmp $b }
                    keys %SECRET, grep { defined $_ && length $_ } @also) {
        $text =~ s/\Q$secret\E/********/g;
    }
    return $text;
}

# k384, k387, moved here from OCP::Role::Cmd::cluster_api_error (k398), so
# the one renderer in OCP.pm can say it too: what became of a request to the
# API server, as one line. Kubernetes::REST dies with an APIError: for an
# answer of 400 and up, and with code 599 for no answer at all (its "Error
# contract"). Its text carries the caller's source location, and a 599's
# body LWP's own as well, so where it reached OCP.pm it read "This is an
# internal error". By the code:
#   599       no answer (refused, no route, TLS, a timeout): "could not be
#             reached", and the first line of the transport reason. LWP says
#             it there whole; the lines after it say it again, with LWP's
#             own location ("Connection refused" twice, k387). No line at
#             all is 'unknown error', never an empty reason.
#   401       "refused the credentials in the kubeconfig": a token or a client
#             certificate it does not know, or no longer.
#   403       "denied the request": the credentials are good, RBAC says no.
#   500-598   "failed": the API server could not do it.
#   any other "answered" -- a 404 too: an answer, never "could not be
#             reached", and nothing here makes it "absent".
# Behind the words the status, with the reason of a Kubernetes Status body in
# words ("403 Forbidden", "500 Internal Error"), then the API's message, unless
# it only repeats that reason (a 401 says "Unauthorized" twice). A body that
# is no Status object (a proxy's page, Go's "404 page not found") is the
# message, as one line; no body, no message.
#
# The server is named when the caller knows it: "The cluster API at
# <endpoint>"; without one, "The cluster API".
sub api_error_line {
    my ($err, $endpoint) = @_;
    return unless Scalar::Util::blessed($err)
        && $err->isa('Kubernetes::REST::APIError');
    my $at   = 'The cluster API'.(defined $endpoint ? ' at '.$endpoint : '');
    my $code = $err->code;
    if ($code == 599) {
        my ($why) = $err->body =~ /^(.*\S.*)$/m;
        return "$at could not be reached: ".one_line($why);
    }
    my $what = $code == 401 ? 'refused the credentials in the kubeconfig'
             : $code == 403 ? 'denied the request'
             : $code >= 500 ? 'failed'
             :                'answered';
    (my $reason = $err->reason // '') =~ s/(?<=[a-z])(?=[A-Z])/ /g;
    # The body only when it is no Status object (k437): a Status without a
    # message is said by its code and reason, never as its raw JSON.
    my $status  = defined $err->reason || defined $err->message;
    my $message = one_line($status ? $err->message : $err->body, empty => '');
    $message = '' if lc $message eq lc $reason;
    return "$at $what (".join(' ', $code, length $reason ? $reason : ())
        .')'.(length $message ? ": $message" : '');
}

=func api_error_line

    my $line = OCP::ErrorLine::api_error_line($err, $endpoint);
    # The cluster API at https://10.0.0.1:6443 could not be reached: Can't connect to 10.0.0.1:6443 (Connection refused)

For a L<Kubernetes::REST::APIError>, one line saying what became of the
request and why; for anything else nothing (C<undef>).  C<$endpoint> is the
API server the client talks to: given, the line starts C<The cluster API at
$endpoint>; C<undef>, it starts C<The cluster API>.  By the status:

=over

=item HTTP 599, no answer

C<could not be reached:> and the first line of the transport reason;
C<unknown error> when the body has none.

=item HTTP 401

C<refused the credentials in the kubeconfig>.

=item HTTP 403

C<denied the request>.

=item HTTP 500 and up

C<failed>.

=item any other HTTP status

C<answered>; a C<404> too, which is an answer, never "could not be reached".

=back

Behind the words, for an answer: the status in brackets, with the C<reason>
of a Kubernetes C<Status> body in words (C<403 Forbidden>), then the API's
C<message> -- or the body, when it is no C<Status> object -- as one line by
L</one_line>, left out when it only repeats the reason.
L<OCP::Role::Cmd/cluster_api_error> says it with the client's endpoint.

=cut

# k399: the API server of the last cluster client this process built
# (OCP::Role::Cmd::connect_cluster_api), for user_line. Process-wide, as the
# secret registry is: when a command's execute dies, the renderer in OCP.pm
# holds no command object to ask -- MooX::Cmd built it inside new_with_cmd.
# The last one, so a client rebuilt on a new kubeconfig (ocp apply after
# bootstrap) names the new server, never the stale one. Undef: none.
my $CLUSTER_ENDPOINT;

sub set_cluster_endpoint {
    my ($endpoint) = @_;
    $CLUSTER_ENDPOINT = $endpoint;
    return;
}

=func set_cluster_endpoint

    OCP::ErrorLine::set_cluster_endpoint($api->server->endpoint);
    OCP::ErrorLine::set_cluster_endpoint(undef);

Remembers the API server of the cluster client built last, for the life of
the process, so L</user_line> names it.  C<undef> forgets it.  Returns
nothing.  L<OCP::Role::Cmd/connect_cluster_api> sets it for every client a
command builds: a command's object is gone by the time L<OCP>'s
renderer says its error, so the server cannot be asked of it there.

=cut

# k398: the foreign exceptions OCP.pm's renderer knows, as the line the user
# reads instead of "This is an internal error". Each carries a source
# location -- the caller's line, as croak puts it -- and none is a bug in OCP:
#   Kubernetes::REST::APIError  the cluster API did not answer, or answered
#                               with an error: api_error_line, with the
#                               server set_cluster_endpoint was last given
#                               (k399), without one before any client.
#   Path::Tiny::Error           a file OCP could not read or write: "cannot
#                               read FILE: why". The verb is read for what
#                               opens or reads a file, write for what creates
#                               or writes one, else the op's own first word
#                               ("cannot close", "cannot chmod").
# Anything else is undef: the renderer decides by its location, as before.
sub user_line {
    my ($err) = @_;
    return unless Scalar::Util::blessed($err);
    return api_error_line($err, $CLUSTER_ENDPOINT) if $err->isa('Kubernetes::REST::APIError');
    return unless $err->isa('Path::Tiny::Error');
    my $op   = $err->{op} // '';
    my $verb = $op =~ /\A(?:open \(<|opendir|read|slurp|lines|stat)/             ? 'read'
             : $op =~ /\A(?:open \(>|sysopen|spew|append|mkpath|mkdir|touch)/ ? 'write'
             : (split ' ', $op)[0] // 'access';
    return 'cannot '.$verb.' '.($err->{file} // '?').': '.one_line($err->{err});
}

=func user_line

    my $line = OCP::ErrorLine::user_line($@);
    # The cluster API at https://10.0.0.1:6443 could not be reached: Connection refused
    # cannot read /srv/project/ocp.yaml: Permission denied

The line a user reads for a foreign exception OCP knows, or nothing
(C<undef>) for anything else.  L<OCP>'s C<run_cli> says it as C<Error: $line>,
without the internal-error hint:

=over

=item L<Kubernetes::REST::APIError>

L</api_error_line> with the endpoint L</set_cluster_endpoint> was last
given; without one before any cluster client was built.

=item L<Path::Tiny::Error>

C<cannot VERB FILE: REASON>.  VERB is C<read> for an operation that opens or
reads a file (C<open (E<lt>>, C<opendir>, C<read>, C<slurp>, C<lines>, C<stat>),
C<write> for one that creates or writes one (C<open (E<gt>>, C<sysopen>,
C<spew>, C<append>, C<mkpath>, C<mkdir>, C<touch>), else the operation's
first word.

=back

=cut

# k436: the cause of a failure a command names in one line: the line
# user_line has for a foreign exception it knows -- an API error naming the
# server -- else one_line of it. The pattern stood written out in OCP::Drift
# (_failed_line) and in ocp destroy; it is said here once.
sub cause_line {
    my ($err, %opt) = @_;
    return user_line($err) // one_line($err, %opt);
}

=func cause_line

    my $why = OCP::ErrorLine::cause_line($@, empty => 'no answer');
    # The cluster API at https://10.0.0.1:6443 denied the request (403 Forbidden): ...

The cause of a failure as one line: L</user_line> of C<$err> when it has one
(a L<Kubernetes::REST::APIError>, a L<Path::Tiny::Error>), else L</one_line>
of it.  C<%opt> goes to L</one_line> (C<mask>, C<empty>).

=cut

# k507: whether a failure is the API's answer $code -- the one place OCP
# decides a 404 (absent), a 409 (conflict) from an error. k422 found
# OCP::Node reading /\b409\b/ off the text, which matched the Perl source
# location a die appends: a fake API without update() died "... at
# lib/OCP/Node.pm line 409.", read as a lost lease race, and node add waited
# 900 s on a lease it could never take. Every call site matched that way.
#
# An error object with a numeric code (Kubernetes::REST::APIError, a test's
# fake) is its code, and only its code: a 500 whose message quotes "404" is
# no 404. Anything else -- a plain die, a wrapper's text -- is its text with
# every source location taken out as one_line takes them (a wrapping die
# carries two, a read from STDIN adds ", <STDIN> line N.", a string eval
# says "(eval N)" for the file), then the code as
# a word. An object whose code is no number (WWW::Hetzner's 'not_found') is
# read as text too.
sub api_status_is {
    my ($err, $code) = @_;
    return 0 unless defined $err;
    if (Scalar::Util::blessed($err) && $err->can('code')) {
        my $got = $err->code;
        return $got == $code ? 1 : 0 if defined $got && $got =~ /\A\d+\z/;
    }
    (my $text = "$err") =~ s/ at (?:\(eval \d+\)|\S+) line \d+(?:, <[^>]*> (?:line|chunk) \d+)?\.?//g;
    return $text =~ /\b\Q$code\E\b/ ? 1 : 0;
}

=func api_status_is

    return undef if OCP::ErrorLine::api_status_is($@, 404);   # absent
    redo         if OCP::ErrorLine::api_status_is($@, 409);   # conflict

True (C<1>) when C<$err> is the cluster API's answer C<$code>, else C<0>.
An error object with a numeric C<code> (a L<Kubernetes::REST::APIError>) is
read by that code alone.  Anything else is read as text, with every Perl
source location (C< at FILE line N.>, and C<, E<lt>STDINE<gt> line N.> after
it) taken out first, so a C<die> on source line 404 or 409 is never read as
that status.  Every status decision on an error in OCP goes through this.

=cut

1;

__END__

=head1 SYNOPSIS

    use OCP::ErrorLine;

    print STDERR "[!!] $label: could not add the keys: "
        . OCP::ErrorLine::one_line($@) . "\n";

    # The token the request went out with never reaches the terminal.
    my $why = OCP::ErrorLine::one_line($@, mask => $token);

=head1 DESCRIPTION

What a command prints after "could not ...": the exception, as one line.
Shared by L<OCP::Role::Cmd::Machines> (and through it L<OCP::Cmd::Keys::Secure>
and the operator commands) and L<OCP::Cmd::Init>, so a failure reads
the same wherever it is named.

It also holds what the one error renderer in L<OCP> (C<run_cli>) says with:
the cluster API's wording (L</api_error_line>), the foreign
exceptions it says as a line of their own (L</user_line>), the server of the
last cluster client built (L</set_cluster_endpoint>), and the registry
of secrets it masks in everything it prints (L</add_secret>,
L</mask_secrets>).
