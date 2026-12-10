package OCP::Cmd::Robocop;
# ABSTRACT: Commands for running robocop

use Moo;
# Subcommands live directly under OCP::Cmd::Robocop, not the default
# OCP::Cmd::Robocop::Cmd.
use MooX::Cmd base => 'OCP::Cmd::Robocop';
use MooX::Options;

with 'OCP::Role::Cmd';

sub execute {
    my ($self, $args, $chain) = @_;
    die "subcommand required: ocp robocop [bundle]\n";
}

1;

__END__

=head1 SYNOPSIS

    ocp robocop bundle                    # .ocp/robocop-bundle.json
    ocp robocop bundle --output -         # the bundle on STDOUT

=head1 DESCRIPTION

Entry point for the C<ocp robocop> subcommand group. Dispatches to
L<OCP::Cmd::Robocop::Bundle>.

=head1 SEE ALSO

L<OCP::Cmd::Robocop::Bundle>, L<OCP::Cmd::DeployRobocop>

=cut
