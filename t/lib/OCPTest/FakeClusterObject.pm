package OCPTest::FakeClusterObject;
# ABSTRACT: In-memory stand-in for OCP::ClusterObject in apply tests

use strict;
use warnings;

use Hash::Util::FieldHash ();
use OCP::ClusterObject ();

# What OCP::Cmd::Apply::_cluster_object hands back in a test that drives an
# apply path without a cluster (k480): status.hashes and the release stamp in
# memory, every call recorded. legacy_files is the real one -- the paths a
# dry run reads -- and adopt_local adopts nothing unless told what to return.
#
#   my $object = OCPTest::FakeClusterObject->new(hashes => { registry => $h });
#   no warnings 'redefine';
#   local *OCP::Cmd::Apply::_cluster_object = sub { $object };
#
# install() does it for the whole file, in one line, and stands in for
# _ensure_cluster_object as well (recorded as ensure_spec on the object, no
# CRD, namespace or API call): for a test whose claim is not the start of the
# apply paths. t/290 and t/480 drive the real one.
#
# The object lives in the cluster, so install() keeps one per fake api (the
# apply's {_k8s_api}): a test that builds a fresh cluster per case starts with
# no hashes, one that runs apply again on the same cluster finds what the run
# before recorded. An apply with no api gets one shared object, the one
# install() returns.
#
#   my $object = OCPTest::FakeClusterObject->install;
#   my $theirs = OCPTest::FakeClusterObject->for_api($api);

sub new {
    my ($class, %arg) = @_;
    return bless {
        hashes  => {},
        release => undef,
        calls   => [],
        adopted => { adopted => [], removed => [], kept => [], lines => [], warnings => [] },
        %arg,
    }, $class;
}

sub calls   { $_[0]{calls} }
sub release { $_[0]{release} }

sub called {
    my ($self, $name) = @_;
    return grep { $_->[0] eq $name } @{ $self->{calls} };
}

sub _log { my ($self, @call) = @_; push @{ $self->{calls} }, \@call; return }

sub hashes {
    my ($self) = @_;
    $self->_log('hashes');
    die $self->{hashes_dies} if $self->{hashes_dies};
    return { %{ $self->{hashes} } };
}

sub set_hash {
    my ($self, $component, $hash) = @_;
    $self->_log(set_hash => $component, $hash);
    die $self->{write_dies} if $self->{write_dies};
    $self->{hashes}{$component} = $hash;
    return;
}

sub forget_hash {
    my ($self, $component) = @_;
    $self->_log(forget_hash => $component);
    die $self->{write_dies} if $self->{write_dies};
    delete $self->{hashes}{$component};
    return;
}

sub stamp_release {
    my ($self, $version) = @_;
    $version //= OCP->VERSION;
    $self->_log(stamp_release => $version);
    die $self->{write_dies} if $self->{write_dies};
    $self->{release} = $version;
    return;
}

# What ocp update reads (k480 step 4): the object as OCP::ClusterObject->read
# returns it -- undef with absent => 1 (a 404), dies with read_dies (a read
# that failed otherwise). The stamp is release, the components what
# set_component recorded.
sub read {
    my ($self) = @_;
    $self->_log('read');
    die $self->{read_dies} if $self->{read_dies};
    return if $self->{absent};
    return { status => {
        hashes  => { %{ $self->{hashes} } },
        release => {
            (defined $self->{release} ? (ocpVersion => $self->{release}) : ()),
            components => { %{ $self->{components} // {} } },
        },
    } };
}

# The release the object records (k487), through the real
# OCP::ClusterObject->recorded_release over the read above, so the states
# and the shape cannot drift from it: recorded (release set), absent
# (absent => 1), unstamped (release undef, '' or a ref), dies with read_dies.
# Logged as recorded_release, then as the read it makes.
sub recorded_release {
    my ($self) = @_;
    $self->_log('recorded_release');
    return OCP::ClusterObject::recorded_release($self);
}

sub set_component {
    my ($self, $component, $version) = @_;
    $self->_log(set_component => $component, $version);
    die $self->{write_dies} if $self->{write_dies};
    $self->{components}{$component} = $version;
    return;
}

# The control-plane record (k480 step 6): kept as given, 1 for a write, 0 when
# the same lists were recorded already. record_dies makes it fail on its own,
# apart from write_dies, so a test of a failed hash write sees no second
# failure here.
sub set_control_planes {
    my ($self, $cps, $sans) = @_;
    $self->_log(set_control_planes => $cps, $sans);
    die $self->{record_dies} if $self->{record_dies};
    my $key = join "\0", (map { ($_->{name}, $_->{address} // '') } @$cps), '|', @$sans;
    return 0 if defined $self->{control_planes_key} && $self->{control_planes_key} eq $key;
    @$self{qw(control_planes tls_sans control_planes_key)} = ([ @$cps ], [ @$sans ], $key);
    return 1;
}

sub control_planes { $_[0]{control_planes} }
sub tls_sans       { $_[0]{tls_sans} }

sub ensure_spec {
    my ($self, $config) = @_;
    $self->_log('ensure_spec');
    die $self->{ensure_dies} if $self->{ensure_dies};
    return;
}

sub adopt_local {
    my ($self, $config, %opt) = @_;
    $self->_log(adopt_local => $opt{dry_run} ? 'dry_run' : ());
    return $self->{adopted};
}

sub legacy_files { shift; return OCP::ClusterObject->legacy_files(@_) }

# A field hash follows the api's lifetime: the entry goes when the api is freed,
# so an api Perl allocates at a freed one's address starts with a new object.
Hash::Util::FieldHash::fieldhash my %BY_API;    # fake api => its object
my $SHARED;    # the object of an apply with no api

sub for_api {
    my ($class, $api) = @_;
    return $SHARED unless ref $api;
    return $BY_API{$api} //= $class->new;
}

sub install {
    my ($class, %arg) = @_;
    $SHARED = $class->new(%arg);
    no warnings 'redefine';
    *OCP::Cmd::Apply::_cluster_object        = sub { __PACKAGE__->for_api($_[0]{_k8s_api}) };
    *OCP::Cmd::Apply::_ensure_cluster_object = sub {
        my $object = __PACKAGE__->for_api($_[0]{_k8s_api});
        $object->ensure_spec($_[2]);
        return $object->{adopted};
    };
    return $SHARED;
}

1;
