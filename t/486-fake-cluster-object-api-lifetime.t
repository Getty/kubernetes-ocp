use strict;
use warnings;

use Test::More;
use Scalar::Util ();
use FindBin;
use lib "$FindBin::Bin/lib";

use OCPTest::FakeClusterObject;

# The fake cluster object is kept per fake api. Keyed by the api's address, a
# new api that Perl allocates where a freed one lived inherited that api's
# hashes, and a test that builds a fresh cluster per case saw a component as
# recorded (t/40: 'restored' instead of 'deployed', k480). The object has to
# follow the api's lifetime, not its address.

my $CLASS = 'OCPTest::FakeClusterObject';

{
    my $api = bless {}, 'FakeApi';
    $CLASS->for_api($api)->set_hash(registry => 'abc');
    is_deeply $CLASS->for_api($api)->hashes, { registry => 'abc' },
        'the same api finds what was recorded on it';
}

# Perl hands a freed address to the next allocation of the same size, so
# allocate until an api lands on the address of the one just freed -- the
# situation the flake needs -- and ask what it inherited there.
my ($reused, $inherited) = (0, 0);
for my $round (1 .. 200) {
    my $addr;
    {
        my $api = bless {}, 'FakeApi';
        $addr = Scalar::Util::refaddr($api);
        $CLASS->for_api($api)->set_hash(registry => 'abc');
    }
    for (1 .. 50) {
        my $fresh = bless {}, 'FakeApi';
        next unless Scalar::Util::refaddr($fresh) == $addr;
        $reused++;
        $inherited++ if %{ $CLASS->for_api($fresh)->hashes };
        last;
    }
}
diag('no api landed on a freed address this run; the check below is vacuous') unless $reused;
is $inherited, 0, 'a new api on a freed address inherits no hashes ('.$reused.' of 200 rounds reused one)';

my ($a, $b) = (bless({}, 'FakeApi'), bless({}, 'FakeApi'));
$CLASS->for_api($a)->set_hash(x => 1);
is_deeply $CLASS->for_api($b)->hashes, {}, 'two live apis do not share an object';
is $CLASS->for_api(undef), $CLASS->for_api(undef), 'no api: one shared object';

done_testing;
