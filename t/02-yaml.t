#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin;
use Path::Tiny qw(path);

use OCP;
use JSON::MaybeXS ();

# Create OCP instance for testing
local @ARGV = ();
my $ocp = OCP->new;
isa_ok($ocp, 'OCP');

# A global assignment during OCP's load would overwrite this before callers can
# scope their own YAML boolean mode. Run the load in a fresh Perl process: this
# test's already-loaded OCP must not hide that regression.
{
    my $sentinel = 'OCP_CALLER_BOOLEAN_SENTINEL';
    my $script = path(tempdir(CLEANUP => 1))->child('load-ocp.pl');
    $script->spew_utf8(join "\n",
        'use strict;',
        'use warnings;',
        q{$YAML::XS::Boolean = 'OCP_CALLER_BOOLEAN_SENTINEL';},
        'require OCP;',
        q{print $YAML::XS::Boolean, "\n";},
        '',
    );
    my $lib = "$FindBin::Bin/../lib";
    open my $child, '-|', $^X, '-I'.$lib, $script->stringify or die "open child: $!";
    my $out = do { local $/; <$child> };
    close $child;
    is $?, 0, 'fresh OCP load ran' or diag($out // '');
    is $out, "$sentinel\n", 'fresh OCP load preserves the caller YAML boolean sentinel';
}

#
# dump + load round-trip
#

{
    my $data = { name => 'test', count => 42 };
    my $yaml = $ocp->dump($data);
    ok($yaml, 'dump returns YAML string');
    like($yaml, qr/^---/, 'YAML starts with document marker');
    like($yaml, qr/name: test/, 'YAML contains expected key');

    my $loaded = $ocp->load($yaml);
    is_deeply($loaded, $data, 'load round-trips correctly');
}

#
# dump with multiple resources (multi-document YAML)
#

{
    my @resources = (
        { apiVersion => 'v1', kind => 'Namespace', metadata => { name => 'test-ns' } },
        { apiVersion => 'v1', kind => 'ConfigMap', metadata => { name => 'test-cm' } },
    );

    my $yaml = $ocp->dump(@resources);
    my @docs = split(/^---\n/m, $yaml);
    # First split element is empty (before first ---)
    shift @docs while @docs && $docs[0] eq '';
    is(scalar @docs, 2, 'Multi-document YAML has 2 documents');

    like($yaml, qr/kind: Namespace/, 'First resource present');
    like($yaml, qr/kind: ConfigMap/, 'Second resource present');
}

#
# dump_file + load_file round-trip
#

{
    my $tmpdir = tempdir(CLEANUP => 1);
    my $file = path($tmpdir)->child('test.yaml')->stringify;

    my $data = {
        name    => 'mycluster',
        workers => [
            { name => 'w1', provider => 'hetzner' },
            { name => 'w2', provider => 'ssh' },
        ],
    };

    $ocp->dump_file($file, $data);
    ok(-f $file, 'dump_file creates file');

    my $loaded = $ocp->load_file($file);
    is_deeply($loaded, $data, 'load_file round-trips correctly');
}

#
# Nested structures
#

{
    my $data = {
        spec => {
            containers => [{
                name  => 'app',
                image => 'nginx:latest',
                ports => [{ containerPort => 80 }],
            }],
        },
    };

    my $yaml = $ocp->dump($data);
    my $loaded = $ocp->load($yaml);
    is_deeply($loaded, $data, 'Nested structures round-trip');
}

#
# Booleans (JSON booleans for proper YAML true/false)
#

{
    my $data = {
        enabled  => JSON::MaybeXS::true(),
        disabled => JSON::MaybeXS::false(),
    };

    my $yaml = $ocp->dump($data);
    like($yaml, qr/enabled: true/, 'Boolean true serialized');
    like($yaml, qr/disabled: false/, 'Boolean false serialized');

    my $loaded = $ocp->load($yaml);
    ok($loaded->{enabled}, 'Boolean true round-trips as true');
    ok(!$loaded->{disabled}, 'Boolean false round-trips as false');
}

#
# OCP YAML wrappers scope the caller's boolean mode
#

{
    my $data = {
        enabled  => JSON::MaybeXS::true(),
        disabled => JSON::MaybeXS::false(),
    };
    my $caller_boolean = '';
    my $tmpdir = tempdir(CLEANUP => 1);
    my $file = path($tmpdir)->child('booleans.yaml');
    my $boolean_yaml = "---\nenabled: true\ndisabled: false\n";

    {
        local $YAML::XS::Boolean = $caller_boolean;
        my $yaml = $ocp->dump($data);
        like($yaml, qr/^enabled: true$/m, 'dump writes JSON true as YAML true');
        like($yaml, qr/^disabled: false$/m, 'dump writes JSON false as YAML false');
        is($YAML::XS::Boolean, $caller_boolean, 'dump preserves caller YAML boolean mode');
    }

    {
        local $YAML::XS::Boolean = $caller_boolean;
        my $loaded = $ocp->load($boolean_yaml);
        ok(JSON::MaybeXS::is_bool($loaded->{enabled}), 'load returns a JSON boolean true');
        ok($loaded->{enabled}, 'load JSON true is true');
        ok(JSON::MaybeXS::is_bool($loaded->{disabled}), 'load returns a JSON boolean false');
        ok(!$loaded->{disabled}, 'load JSON false is false');
        is($YAML::XS::Boolean, $caller_boolean, 'load preserves caller YAML boolean mode');
    }

    {
        local $YAML::XS::Boolean = $caller_boolean;
        $ocp->dump_file($file, $data);
        my $yaml = $file->slurp_utf8;
        like($yaml, qr/^enabled: true$/m, 'dump_file writes JSON true as YAML true');
        like($yaml, qr/^disabled: false$/m, 'dump_file writes JSON false as YAML false');
        is($YAML::XS::Boolean, $caller_boolean, 'dump_file preserves caller YAML boolean mode');
    }

    {
        $file->spew_utf8($boolean_yaml);
        local $YAML::XS::Boolean = $caller_boolean;
        my $loaded = $ocp->load_file($file);
        ok(JSON::MaybeXS::is_bool($loaded->{enabled}), 'load_file returns a JSON boolean true');
        ok($loaded->{enabled}, 'load_file JSON true is true');
        ok(JSON::MaybeXS::is_bool($loaded->{disabled}), 'load_file returns a JSON boolean false');
        ok(!$loaded->{disabled}, 'load_file JSON false is false');
        is($YAML::XS::Boolean, $caller_boolean, 'load_file preserves caller YAML boolean mode');
    }
}

#
# Empty data
#

{
    my $yaml = $ocp->dump({});
    ok($yaml, 'dump handles empty hash');
    my $loaded = $ocp->load($yaml);
    is_deeply($loaded, {}, 'Empty hash round-trips');
}

#
# Singleton access
#

{
    my $same = OCP->instance;
    is($same, $ocp, 'OCP->instance returns same object');
    is($same->dump({x => 1}), $ocp->dump({x => 1}), 'Singleton produces same output');
}

done_testing;
