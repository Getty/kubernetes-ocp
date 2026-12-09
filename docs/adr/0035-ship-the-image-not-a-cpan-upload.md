# 0035. Ship OCP as its Docker image, and do not upload it to CPAN

Date: 2026-12-09
Status: accepted

## Context

OCP is built as a Perl distribution: `dist.ini` with `[@Author::GETTY]`,
`cpanfile`, POD in the house format, `dzil build`. Every sibling it depends on
— WWW::Hetzner, Crypt::Age, File::SOPS, IO::K8s, Kubernetes::REST,
Net::Async::Kubernetes, Rex::GPU, Rex::LibSSH — is on CPAN, and the bundle's
default for a distribution of that shape is to upload it there.

But the Perl modules are not what makes OCP work. A run needs the exact
environment the image provides: the Perl patch release pinned across image,
snapshot and runtime (ADR 0025), the module versions in `cpanfile.snapshot`
(ADR 0013), the system libraries behind LibSSH, the `share/` tree with the
Rexfile, the robocop manifests and the GPU and registry templates, and the
`lib/` tree the Rexfile's own child process is pointed at (`$OCP_LIB`). The
toolchain is Docker-first for the same reason: a host install produces
results that are not the ones the image produces (ADR 0013).

## Decision

`dist.ini` sets `no_cpan = 1` (since `4aa92cf`, 2026-08-15). With it the
bundle drops `UploadToCPAN`, so `dzil release` uploads nothing; the shipped
artifact is the Docker image, published from a release tag (ADR 0013,
amendment 2026-11-06).

The maintainer's reason, stated on 2026-12-09: OCP runs in one exact
environment — the image, with its pinned tools, the Rexfile and `share/`. The
Perl modules alone are not usable, so a CPAN upload would only distract.

### Alternatives rejected

Neither was weighed as a separate option on the record; both follow from the
maintainer's reason above.

- **Upload to CPAN as well as shipping the image** — the CPAN install would
  be an unsupported, untested second way to run OCP, and the first support
  question would be about an environment nobody tests (ADR 0013).
- **Split the reusable parts into their own CPAN distributions** — that is
  what the siblings already are. What stays here is OCP's own logic, which is
  not useful without the rest of the image. Anything that turns out to be
  reusable goes to a sibling through a ticket on its board, not to a CPAN
  upload of OCP.

## Consequences

- Getting OCP means getting the image (or a checkout and `make build`). There
  is no `cpanm OCP`.
- The CPAN-shaped parts stay, because they are the build and documentation
  toolchain, not a publishing promise: `dzil build`, POD in the house format,
  `cpanfile` as the source of truth for dependencies, and `$VERSION` kept only
  in `lib/OCP.pm` (`no_cpan` makes `:MainModule` the version finder, which is
  why `4aa92cf` dropped the per-module `$VERSION` lines).
- `OCP::Share` still has a third fallback, `File::ShareDir::dist_dir('OCP')`
  for an installed-from-CPAN layout (ADR 0023). No supported install produces
  that layout; the fallback is harmless and was kept, not built for.
- Project text that calls OCP "a CPAN distribution" means the packaging
  format, not a place to get it from.
- Publishing is still behind the maintainer's go-ahead: `dzil release` now
  tags rather than uploads, and the tag is what makes CI publish the image
  (ADR 0013).
