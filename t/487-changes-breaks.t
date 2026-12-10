#!/usr/bin/env perl
# karr k487 step 7 -- Changes and OCP::Versions tell the same story about
# breaking changes: per release, the number of Changes bullets marked
# "Breaking:" equals the number of breaks OCP::Versions records for it.
#
# Decisions (ADR 0037, "Changes bullet"):
#
#   Marker.  A bullet carries the marker when it contains "Breaking:" anywhere,
#   case-insensitively (Changes spells it "Breaking:", sometimes mid-bullet:
#   "...issuers. Breaking: an ..."). A bullet is a line starting with
#   "    - " plus its indented continuation lines; counted once however often
#   the marker repeats. "breaking changes" without the colon is prose, no marker.
#
#   Section -> release.  A heading is a Changes line that starts in column 0
#   (not the title line). "{{$NEXT}}" is the unreleased section and maps to
#   $OCP::VERSION: [@Author::GETTY] keeps lib/OCP.pm at the NEXT, unreleased
#   number (dist.ini version_finder = :MainModule), so the checkout and its
#   unreleased section are the same release. A dated heading ("0.001
#   2026-12-31", what dzil leaves after a release) maps to its leading number,
#   compared as a version (0.01 is 0.010). If both a dated heading and
#   {{$NEXT}} map to one release the mapping is ambiguous and the safe reading
#   is a failure: the number was released and not bumped. A release the
#   manifest knows with no section also fails. Sections of releases the
#   manifest does not know are not checked.
#
#   First release exempt.  OCP::Versions can only record what a cluster of the
#   release BEFORE has to go through; the first release has no predecessor, so
#   no cluster can be older than it and it records no breaks. Its "Breaking:"
#   bullets are against the unreleased tree and are history, not migration
#   (today {{$NEXT}} carries five, the manifest none). Its section must exist;
#   its count is not compared. From the second release on the check bites.
#
#   Release r's recorded breaks are breaks_between(predecessor, r).
#
# Mutation checks below run the same checker on literal Changes text and a
# replaced manifest: a recorded break without a bullet, a count mismatch in
# either direction, and a mis-mapped section each fail.
#
# Network-free: reads only Changes and OCP::Versions.

use strict;
use warnings;
use Test::More;

use lib 'lib';

use OCP;
use OCP::Versions;

# --- the checker -----------------------------------------------------------

# { release-as-version-string => { name => heading, bullets => [text, ...] } }
# plus a list of ambiguity problems.
sub sections {
  my ( $text, $next ) = @_;
  my ( %by, @problems, $cur, $bullet );
  my @lines = split /\n/, $text;
  shift @lines;    # title line
  for my $line (@lines) {
    if ( $line =~ /^(\S.*?)\s*$/ ) {
      my $head = $1;
      undef $bullet;
      undef $cur;
      my $release = $head eq '{{$NEXT}}' ? $next : $head =~ /^(\d+(?:\.\d+)?)(?:\s|$)/ ? $1 : undef;
      next unless defined $release;
      my $key = 'v'.version->parse($release)->numify;
      if ( $by{$key} ) {
        push @problems, 'release '.$release.' has two Changes sections ('.$by{$key}{name}.' and '.$head.')';
        next;
      }
      $cur = $by{$key} = { name => $head, bullets => [] };
    }
    elsif ( $cur && $line =~ /^\s+-\s/ ) {
      push @{ $cur->{bullets} }, $line;
      $bullet = \$cur->{bullets}[-1];
    }
    elsif ( $bullet && $line =~ /\S/ ) {
      $$bullet .= "\n".$line;
    }
  }
  return ( \%by, @problems );
}

# Returns the list of problems; empty means Changes and the manifest agree.
sub problems {
  my ( $text, $next ) = @_;
  my ( $by, @problems ) = sections( $text, $next );
  my @known = OCP::Versions->known_versions;
  for my $i ( 0 .. $#known ) {
    my $release = $known[$i];
    my $section = $by->{ 'v'.version->parse($release)->numify };
    unless ($section) {
      push @problems, 'release '.$release.' has no section in Changes';
      next;
    }
    next if $i == 0;    # no predecessor: exempt, see header
    my $bullets  = grep { /breaking:/i } @{ $section->{bullets} };
    my $recorded = 0;
    $recorded += @{ $_->{breaks} } for OCP::Versions->breaks_between( $known[ $i - 1 ], $release );
    push @problems, 'release '.$release.': Changes has '.$bullets.' "Breaking:" bullet(s), '
      .'OCP::Versions records '.$recorded.' break(s)'
      if $bullets != $recorded;
  }
  return @problems;
}

sub manifest {
  my ( %breaks ) = @_;
  return { map { ( $_ => { components => {}, breaks => [ map { +{ what => $_, steps => [] } } @{ $breaks{$_} } ] } ) } keys %breaks };
}

# --- the real Changes ------------------------------------------------------

open my $fh, '<', 'Changes' or BAIL_OUT('cannot read Changes: '.$!);
my $changes = do { local $/; <$fh> };
close $fh;

{
  my ( $by ) = sections( $changes, $OCP::VERSION );
  my $unreleased = $by->{ 'v'.version->parse($OCP::VERSION)->numify };
  ok( $unreleased, '{{$NEXT}} maps to the release this checkout carries ('.$OCP::VERSION.')' );
  ok( $unreleased && @{ $unreleased->{bullets} } > 0, 'the parser finds bullets in that section' );
}

my @real = problems( $changes, $OCP::VERSION );
is_deeply( \@real, [], 'Changes: per known release, Breaking: bullets match the recorded breaks' )
  or diag join "\n", @real;

# --- the checker itself, on literal text and a replaced manifest -----------

my $head = "Revision history for OCP\n\n";
my $first = "0.001 2026-01-01\n    - Breaking: old thing\n    - Breaking: another\n";

sub second { # a Changes text whose 0.002 section carries the given bullet lines
  return $head."{{\$NEXT}}\n".join( '', map { "    - $_\n" } @_ ).$first;
}

{
  local $OCP::Versions::VERSIONS = manifest( '0.001' => [], '0.002' => ['workers: gone'] );

  is_deeply( [ problems( second( 'Breaking: workers: is no longer read', 'plain fix' ), '0.002' ) ], [],
    'one recorded break, one bullet: ok (first release with 2 bullets and no breaks is exempt)' );

  is_deeply( [ problems( second( 'Fixed: mid-bullet. BREAKING: it moved' ), '0.002' ) ], [],
    'marker mid-bullet, any case, counts' );

  is_deeply( [ problems( second( "Reworked a thing\n      and, Breaking: it moved\n      Breaking: again" ), '0.002' ) ], [],
    'a continuation line counts for its bullet, once however often the marker repeats' );

  my @missing = problems( second( 'a plain fix', 'breaking changes are listed by ocp update' ), '0.002' );
  is( scalar @missing, 1, 'a recorded break without a bullet fails' );
  like( $missing[0], qr/release 0\.002.*0 "Breaking:".*records 1 break/, '... naming the release and both counts' );

  my @extra = problems( second( 'Breaking: a', 'Breaking: b' ), '0.002' );
  is( scalar @extra, 1, 'more bullets than recorded breaks fails' );
  like( $extra[0], qr/release 0\.002.*2 "Breaking:".*records 1 break/, '... naming the release and both counts' );

  my @mismapped = problems( second( 'Breaking: workers' ), '0.003' );
  ok( scalar( grep { /release 0\.002 has no section/ } @mismapped ),
    'mis-mapped: {{$NEXT}} mapped to another release leaves 0.002 without a section' );

  my @both = problems( $head."{{\$NEXT}}\n    - Breaking: x\n0.002 2026-02-02\n    - Breaking: y\n".$first, '0.002' );
  ok( scalar( grep { /two Changes sections/ } @both ), 'ambiguous: dated heading and {{$NEXT}} for one release fails' );


  my $unrelated = $head."{{\$NEXT}}\n    - Breaking: x\n0.001 2026-01-01\n    - something\n";
  my @one = problems( $unrelated, '0.002' );
  is( scalar @one, 0, 'the first release stays exempt whatever its section says' );
}

{
  local $OCP::Versions::VERSIONS = manifest( '0.009' => [], '0.010' => ['x'] );
  my $text = $head."{{\$NEXT}}\n    - Breaking: x\n0.009 2026-01-01\n    - y\n";
  is_deeply( [ problems( $text, '0.01' ) ], [], '{{$NEXT}} 0.01 maps to release 0.010 (version compare, not text)' );
}

done_testing;
