# 0001. Split the ocp CLI from the robocop controller, and keep the controller opt-in

Date: 2026-08-12
Status: accepted

## Context

Bootstrapping a control plane and keeping worker nodes alive look like the same
job, but they need opposite things.

Bootstrap needs the operator's secrets: the age key, the PIN-protected admin SSH
key, the provider API token, and a kubeconfig that does not exist yet. It runs
once per cluster, from outside, against a machine that has no Kubernetes on it.
Worker reconciliation needs none of that; it needs to run continuously, react to
node loss, and reach the API server it already lives next to.

Putting both in one long-running in-cluster process would mean shipping the
admin key and the provider token into the cluster and keeping them there.
Putting both in the CLI would mean a laptop has to be online for a node to be
replaced.

The cost of a controller is not free either: it is a Deployment, an RBAC
surface, a robo-key inside the cluster, and an image that has to exist for the
node's architecture. A single-node cluster on an existing SSH host — the shape
`ocp init --provider ssh --host …` produces — has no worker to reconcile and no
provider that can create one.

## Decision

Ship two components.

- **`ocp`** (CLI, external) bootstraps control planes once: provisions or
  adopts the machine, installs RKE2/K3s and the stack, applies the CRDs,
  and deploys robocop. *(amended 2026-12-10, see below)*
- **`robocop`** (`Deployment` in `ocp-system`) reconciles worker `OCPNode`
  CRs from inside the cluster. *(amended 2026-12-10, see below)*

`robocop` is off unless asked for: `robocop: true` in `ocp.yaml`, and
`OCP::Config::robocop_enabled` turns it on automatically as soon as any control
plane or worker pool uses the `hetzner` provider — the only configuration in
which a controller can actually create a machine on its own. *(see the note
of 2026-12-09 below: decided to be reversed, not yet built)* *(amended
2026-12-10, see below)*

When robocop is enabled but not ready within 60s, `ocp apply` falls back to
reconciling the worker CRs itself, through the same state machine (ADR 0003).

### Alternatives rejected

- **One in-cluster agent for everything** — would require the admin key and the
  provider token to live in the cluster permanently, which is exactly what the
  two-tier key model (ADR 0006) exists to avoid, and cannot bootstrap the
  cluster it would live in.
- **CLI only, no controller** — a lost worker then waits for a human with the
  project directory and the PINs.
- **robocop on by default** — costs a Deployment, an in-cluster key and an
  architecture-matched image on clusters that have nothing for it to do.

## Consequences

- Two entry points (`bin/ocp`, `bin/robocop`), two Dockerfiles, two release
  artifacts. A published image that exists only for amd64 makes robocop
  undeployable on an arm64 cluster while the CLI is unaffected (k10) — the
  split turns one packaging gap into a partial outage rather than a total one.
- The worker path only ever runs where robocop runs. *(amended 2026-12-10,
  see below)* That is why seven broken
  calls and a dead dispatch branch survived in `OCP::Node` for months
  (k21): nobody had provisioned a real worker (k29).
- `ocp apply` has to be able to do robocop's job as a fallback, so the
  reconcile logic cannot live in the controller. See ADR 0003.
- Anything the controller needs must be reachable from inside the cluster: the
  robo-key, the join token and the server URL are passed in, not read from the
  project directory. *(amended 2026-12-10, see below)*

## Note 2026-12-09 — decided, not built

On 2026-12-09 the maintainer decided to reverse the automatic switch-on
described above (k482). robocop is to be **off by default and on only when
asked for** — no `hetzner` provider turns it on any more. When asked for, it
runs either in the cluster, as today, or anywhere else, started by the user
from what `ocp` hands out. With Hetzner it is the recommended setup, not the
default.

None of this is built. Today `OCP::Config::robocop_enabled` still returns true
for any `hetzner` control plane or worker pool when `robocop:` is absent, and
everything this ADR says about that holds until k482 lands. The full
amendment of this ADR comes with k482, together with its own ADR for robocop
running outside the cluster.

Recorded under k489.

## Amendment 2026-12-10

k482 built what the note of 2026-12-09 recorded as decided. Five sentences
above are corrected here, three of them in full and two in part.

> `OCP::Config::robocop_enabled` turns it on automatically as soon as any
> control plane or worker pool uses the `hetzner` provider — the only
> configuration in which a controller can actually create a machine on its own.

Since 0f31c7b robocop is off unless `ocp.yaml` has a `robocop:` block. A
`hetzner` provider turns nothing on, and `_any_hetzner_provider` is gone.
`robocop_enabled` now means only that `robocop_run` is defined. The maintainer
decided this in the product grilling of 2026-12-09 and recorded it on k482.
With Hetzner, robocop is the recommended setup, not the default.

> `robocop` (`Deployment` in `ocp-system`) reconciles worker `OCPNode` CRs
> from inside the cluster.

> […] and deploys robocop.

robocop now runs in one of two places, and `robocop.run` names it.
`robocop: true` or `{ run: cluster }` is the Deployment in `ocp-system`
described above. `{ run: external }` runs the same `bin/robocop` on a host the
operator picks, started from a bundle that `ocp robocop bundle` writes. `ocp`
deploys robocop only for `run: cluster`. ADR 0038 records where robocop runs
and how an external robocop is identified and trusted.

> The worker path only ever runs where robocop runs.

That sentence explained the k21 history, and it stays true of that history.
It does not hold for the present. With robocop off, which is now the default,
`ocp apply` and `ocp node add` drive every worker through `OCP::Node`
themselves. They do the same with `run: external`, unless `ocp node add`
finds the liveness Lease fresh. `OCP::Node`'s lease keeps the CLI and a
running robocop off the same node (ADR 0003). The CLI is the usual driver of
the worker path, not the fallback.

> Anything the controller needs must be reachable from inside the cluster: the
> robo-key, the join token and the server URL are passed in, not read from the
> project directory.

An in-cluster robocop still gets them through Secret `robocop-credentials`.
An external robocop gets them from the bundle file, together with a
ServiceAccount kubeconfig and the provider token. Neither of them reads the
project directory, so the second half of the sentence holds. The first half
holds only for `run: cluster`. There is also a third case that the sentence
did not foresee: with robocop off, Secret `robocop-credentials` does not
exist. The join token then lives only in `config.yaml` on the first control
plane, and the CLI reads it over SSH. Losing that machine loses the token
(k501 plans to store it in `secrets.yaml`).

What did not move: the split into a CLI that bootstraps and a controller that
reconciles workers, and the opt-in. The opt-in is now complete. The
`hetzner` switch-on was the one way robocop came on without being asked for,
and it is gone. Rejected alternative 3 ("robocop on by default") is now true
for every provider. This file is amended, not superseded, because the
decision in its title stands. What changed is the exception to it and the
single place the controller could run, and ADR 0038 records the decision
about that place.

The automatic switch-on from earlier releases is not undone silently. A
cluster that still runs that Deployment without a `robocop:` block keeps it,
and every `ocp apply` prints a `[WARN]` until the block is written (ADR 0038).

Recorded under k482 (waves A–D, 1bba6a7..3400156).
