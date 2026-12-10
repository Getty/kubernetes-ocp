#!/usr/bin/env perl
# karr k487 step 1 -- OCP::Versions: how a cluster's release stands to this
# ocp's, the breaking changes between two releases, and the refusal lines.
#
#   1. release_relation compares decimal releases as versions, not as text:
#      0.01 is 0.010, 0.010 is after 0.009; anything that is no decimal
#      release (dotted, v-prefixed, whitespace, empty, undef, a ref) is invalid
#   2. known_versions is sorted as versions
#   3. breaks_between collects every release after $from up to and including
#      $to that records a break, oldest first, with copies of the entries;
#      none for from >= to; dies for a non-release
#   4. the refusal texts name what to run: ocp update and the cluster's own
#      image for an older cluster, the cluster's image for a newer one, the
#      value for an invalid stamp
#
# Network-free: the manifest is replaced per test with local.

use strict;
use warnings;
use Test::More;

use lib 'lib';

use OCP;
use OCP::Robocop::Manifest ();
use OCP::Versions;

my $REPO = $OCP::Robocop::Manifest::IMAGE_REPO;

# A manifest of several releases. 10.000 sorts before 9.000 as text: the one
# place a decimal release's text order differs from its version order is an
# integer part of another length (0.009 and 0.010 sort alike both ways).
my %MANIFEST = (
    '0.001' => { components => {}, breaks => [] },
    '0.002' => { components => {}, breaks => [
        { what => 'two-a', steps => [ 'step 2a' ] },
        { what => 'two-b', steps => [] },
    ] },
    '0.003' => { components => {} },    # no breaks key at all
    '0.009' => { components => {}, breaks => [ { what => 'nine', steps => [ 'step 9' ] } ] },
    '0.010' => { components => {}, breaks => [ { what => 'ten' } ] },    # no steps key
    '9.000'  => { components => {}, breaks => [ { what => 'nine-major', steps => [] } ] },
    '10.000' => { components => {}, breaks => [ { what => 'ten-major',  steps => [] } ] },
);

sub with_manifest(&) {
    my ($code) = @_;
    local $OCP::Versions::VERSIONS = { %MANIFEST };
    return $code->();
}

#### release_relation

subtest 'release_relation: same, older, newer as versions' => sub {
    my $V = 'OCP::Versions';
    is $V->release_relation('0.001', '0.001'), 'same',  '0.001 = 0.001';
    is $V->release_relation('0.01',  '0.010'), 'same',  '0.01 = 0.010 (not text)';
    is $V->release_relation('0.010', '0.01'),  'same',  '0.010 = 0.01';
    is $V->release_relation('0.001', '0.002'), 'older', 'a cluster on 0.001 is behind 0.002';
    is $V->release_relation('0.009', '0.010'), 'older', '0.009 before 0.010 (text says after)';
    is $V->release_relation('0.010', '0.009'), 'newer', '0.010 after 0.009';
    is $V->release_relation('0.003', '0.002'), 'newer', 'a cluster on 0.003 is ahead of 0.002';
    is $V->release_relation('1.000', '0.999'), 'newer', 'across the integer part';
    is $V->release_relation('1',     '1.000'), 'same',  'an integer release';
    is $V->release_relation('0.000', '0.001'), 'older', '0.000 is a release (a false version object)';
    is $V->release_relation('0',     '0.000'), 'same',  '0 = 0.000';
};

subtest 'release_relation: the image defaults to this ocp' => sub {
    is(OCP::Versions->release_relation($OCP::VERSION), 'same', 'this release is the same');
    {
        no warnings 'once';
        local $OCP::VERSION = '0.005';
        is(OCP::Versions->release_relation('0.004'), 'older', 'against the local $OCP::VERSION');
        is(OCP::Versions->release_relation('0.006'), 'newer', 'and newer');
    }
};

subtest 'release_relation: no release is invalid, on either side' => sub {
    for my $bad ('0.2.0', 'v0.001', '0.001_01', ' 0.001', "0.001\n", '0.', '.1',
                 '', 'latest', '01.0', '-0.001', '1e3', undef, [ '0.001' ], { v => 1 }) {
        my $shown = !defined $bad ? 'undef' : ref $bad ? ref($bad).' ref' : "'$bad'";
        $shown =~ s/\n/\\n/g;
        is(OCP::Versions->release_relation($bad, '0.001'), 'invalid', "cluster $shown");
        is(OCP::Versions->release_relation('0.001', $bad), 'invalid', "image $shown")
            if defined $bad;
    }
};

#### known_versions

subtest 'known_versions is sorted as versions' => sub {
    with_manifest {
        is_deeply [ OCP::Versions->known_versions ],
                  [ qw( 0.001 0.002 0.003 0.009 0.010 9.000 10.000 ) ],
                  '10.000 after 9.000 (text says before)';
    };
    is_deeply [ OCP::Versions->known_versions ], [ sort keys %$OCP::Versions::VERSIONS ],
        'the real manifest: every entry, nothing else';
};

#### breaks_between

subtest 'breaks_between: across several releases, oldest first' => sub {
    with_manifest {
        is_deeply [ OCP::Versions->breaks_between('0.001', '0.010') ], [
            { release => '0.002', breaks => [
                { what => 'two-a', steps => [ 'step 2a' ] },
                { what => 'two-b', steps => [] },
            ] },
            { release => '0.009', breaks => [ { what => 'nine', steps => [ 'step 9' ] } ] },
            { release => '0.010', breaks => [ { what => 'ten',  steps => [] } ] },
        ], 'every release after 0.001 up to 0.010 that breaks something; none without';
    };
};

subtest 'breaks_between: the bounds' => sub {
    with_manifest {
        my @r = map { $_->{release} } OCP::Versions->breaks_between('0.002', '0.009');
        is_deeply \@r, [ '0.009' ], '$from excluded, $to included';

        @r = map { $_->{release} } OCP::Versions->breaks_between('0.000', '0.002');
        is_deeply \@r, [ '0.002' ], 'from 0.000 (a version object that is false)';

        @r = map { $_->{release} } OCP::Versions->breaks_between('0.001', '0.002');
        is_deeply \@r, [ '0.002' ], 'one release';

        @r = map { $_->{release} } OCP::Versions->breaks_between('0.0015', '0.01');
        is_deeply \@r, [ qw( 0.002 0.009 0.010 ) ], 'bounds compared as versions (0.01 = 0.010)';

        @r = map { $_->{release} } OCP::Versions->breaks_between('0.010', '10.000');
        is_deeply \@r, [ qw( 9.000 10.000 ) ], 'oldest first across integer parts of another length';

        is_deeply [ OCP::Versions->breaks_between('0.002', '0.003') ], [],
            'none: the release between breaks nothing';
        is_deeply [ OCP::Versions->breaks_between('0.009', '0.009') ], [], 'none: from = to';
        is_deeply [ OCP::Versions->breaks_between('0.010', '0.001') ], [], 'none: from > to';
    };
};

subtest 'breaks_between: copies, not the manifest' => sub {
    with_manifest {
        my ($first) = OCP::Versions->breaks_between('0.001', '0.002');
        push @{ $first->{breaks}[0]{steps} }, 'injected';
        $first->{breaks}[0]{what} = 'changed';
        is_deeply $MANIFEST{'0.002'}{breaks}[0], { what => 'two-a', steps => [ 'step 2a' ] },
            'the manifest is untouched';
    };
};

subtest 'breaks_between: dies for a non-release' => sub {
    for my $args ([ '0.2.0', '0.001' ], [ '0.001', 'latest' ], [ undef, '0.001' ]) {
        my $ok = eval { OCP::Versions->breaks_between(@$args); 1 };
        ok !$ok, 'dies for '.join(', ', map { $_ // 'undef' } @$args);
        like $@, qr/is no OCP release/, 'and says so';
    }
};

#### refusal texts

subtest 'older_cluster_refusal names ocp update and the cluster image' => sub {
    with_manifest {
        my $text = OCP::Versions->older_cluster_refusal('0.001', '0.003');
        like $text, qr/^This cluster records OCP 0\.001; this ocp is 0\.003\.$/m, 'both releases';
        like $text, qr/^Run 'ocp update' first: it moves the cluster to 0\.003 and lists the 2 breaking changes between the two, with their manual steps\.$/m,
            'ocp update, and the number of breaks between';
        like $text, qr/^Or keep working on it at its release with \Q$REPO\E:0\.001\.$/m,
            'the image of the cluster release';
        like $text, qr/^Nothing was changed\.\n\z/m, 'ends with nothing changed';

        like(OCP::Versions->older_cluster_refusal('0.002', '0.009'),
            qr/and lists the breaking change between the two/, 'one break: singular');
        like(OCP::Versions->older_cluster_refusal('0.002', '0.003'),
            qr/^Run 'ocp update' first: it moves the cluster to 0\.003\.$/m, 'no breaks: not mentioned');
    };
    no warnings 'once';
    local $OCP::VERSION = '0.001';
    like(OCP::Versions->older_cluster_refusal('0.000'), qr/this ocp is 0\.001\./,
        'the image defaults to this ocp');
};

subtest 'newer_cluster_refusal names the cluster image' => sub {
    my $text = OCP::Versions->newer_cluster_refusal('0.003', '0.002');
    is $text, "This cluster records OCP 0.003, newer than this ocp (0.002).\n"
            . "An older ocp would misread it. Use $REPO:0.003.\n"
            . "Nothing was changed.\n", 'the whole refusal';
};

subtest 'invalid_release_refusal names the value' => sub {
    my $text = OCP::Versions->invalid_release_refusal('0.2.0');
    like $text, qr/records OCP release '0\.2\.0', which is no release this ocp can compare/,
        'the value, quoted';
    like $text, qr/status\.release\.ocpVersion/, 'and where it is recorded';
    like $text, qr/^Nothing was changed\.\n\z/m, 'ends with nothing changed';
};

#### get_versions

subtest 'get_versions finds a release by version, not by text' => sub {
    with_manifest {
        my $V = 'OCP::Versions';
        is $V->get_versions('0.0010'), $MANIFEST{'0.001'}, '0.0010 finds 0.001\'s manifest';
        is $V->get_versions('0.001'),  $MANIFEST{'0.001'}, '0.001 finds its own';
        is $V->get_versions('0.01'),   $MANIFEST{'0.010'}, '0.01 finds 0.010\'s manifest';
        is $V->get_versions('10'),     $MANIFEST{'10.000'}, '10 finds 10.000\'s manifest';
        is $V->get_versions('0.004'),  undef, 'a release the manifest lacks finds none';
        for my $bad ('0.2.0', 'v0.001', '0.001_1', ' 0.001', 'abc', '', [ '0.001' ]) {
            my $name = ref $bad ? 'a reference' : "'$bad'";
            is $V->get_versions($bad), undef, $name.' is no release and finds none';
        }
    };
    # No release is not release 0: with a 0.000 in the manifest, a value that
    # is no release must still find nothing.
    local $OCP::Versions::VERSIONS = { %MANIFEST, '0.000' => { components => {} } };
    is(OCP::Versions->get_versions('0.2.0'), undef, 'no release does not find 0.000');
    is(OCP::Versions->get_versions('0'), $OCP::Versions::VERSIONS->{'0.000'}, '0 finds 0.000');
};

done_testing;
