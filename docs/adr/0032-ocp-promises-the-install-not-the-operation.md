# 0032. Promise a complete cluster from one install, on a fixed stack, on any machine — and watch nothing

Date: 2026-12-09
Status: accepted

## Context

OCP grew for most of a year without its scope written down. The pieces were
in the code and on the board — a fixed stack (ADR 0010, 0011, 0012), a
controller that only builds what is missing (ADR 0001, 0003), Hetzner as the
one provider that creates machines next to `ssh` and `local` (ADR 0002) — but
no record said which of them were the product and which were accidents of the
order things were built in. The product grilling of 2026-12-09 asked the
maintainer for the scope directly, because several open cards (k480–k488)
could not be decided without it: whether `ocp status` should watch servers,
whether a second operator is a supported case, whether a Hetzner Load
Balancer may appear in front of several control planes.

The forces, in this repo's terms:

- **RKE2 and Cilium have to be studied to be set up well.** OCP's code is
  largely that study written down: the Cilium handover after the
  distribution, the Gateway API CRD lock-step, LB-IPAM's ARP hazard, CoreDNS's
  two names, the containerd runtime path. Someone who does not want to learn
  those is the user OCP is for.
- **Operating a cluster is a different job.** Monitoring, alerting and
  capacity planning have mature tools of their own, and every cluster's
  answer to them differs.
- **The maintainers need a cloud they can use under the GDPR.** That is
  Hetzner. But the same people also run OCP on their own machines (`provider:
  ssh`, `provider: local`: a DGX Spark, a box under a desk), and those must
  not be second-class.
- **Keys are already the access model.** SOPS/age recipients decide who can
  decrypt the project (ADR 0005, k212), and an operator's own identity can run
  `ocp apply` unattended (ADR 0033). There is no user database to consult.

## Decision

The maintainer stated the scope in the grilling of 2026-12-09. The bold
sentences are his; what follows each is this ADR's reading of it against the
code and the board.

- **OCP's promise is the install.** One command and one config file produce a
  complete cluster — distribution, Cilium, Gateway, cert-manager, registries,
  GPU stack where there are GPUs — without the user studying RKE2 or Cilium
  first. "No prior knowledge needed" is a statement about installing, not
  about operating.
- **OCP does no monitoring.** It reports when asked (`ocp status`, drift) and
  watches nothing between runs. robocop is not a monitor either: it builds a
  node that is missing and leaves a node that is there alone (k486). That a
  server disappeared is something the user says, not something OCP notices on
  its own.
- **One fixed stack is the base for everyone.** OCP does not offer a choice of
  CNI, ingress or certificate manager. Every cluster starts from the same
  components at the same pins (ADR 0014), so what OCP has tested is what a
  user runs. Beyond the base, the user adds what they need with their own
  tools; for OCP's own components there are pass-throughs such as
  `cilium.helm_values` (ADR 0010), which OCP carries but does not test.
- **Whoever holds the keys may operate the cluster.** There is no role model
  beyond the keys: a person or machine that can decrypt the project and holds
  an SSH key the nodes accept may operate the cluster, and which keys it holds
  decides what it can do (an operator machine cannot approve what needs PIN2,
  ADR 0033). The consequence for concurrent runs is k481 (decided, not
  built).
- **Hetzner first, own machines the same.** Hetzner is the first provider
  because it is the GDPR-compliant cloud the maintainers can use. A cluster on
  machines reached over SSH, or on the local machine, must work the same way.
  So **OCP builds nothing that exists only at Hetzner**: no Hetzner Load
  Balancer, no Hetzner-only path in front of the API or the Gateway. Where a
  Hetzner feature is used at all, the user names an existing one — a network,
  firewalls — and OCP creates none of them (`OCP::Provider::Hetzner`).

### Alternatives rejected

These follow from the scope above; the grilling did not weigh each of them as
a separate option, and the reasons are the scope's, not a separate statement
by the maintainer.

- **An operations platform with monitoring and alerting** — a different
  product, against mature tools that already do it, and a promise OCP could
  not keep on every user's cluster.
- **A configurable stack (pick a CNI, an ingress controller)** — every choice
  multiplies what has to be tested, and the user then has to know enough to
  choose, which is the study OCP exists to spare them.
- **Cloud-native extras at Hetzner (Load Balancer, Hetzner-only HA paths)** —
  the same cluster on `ssh` or `local` machines would then be a lesser one, or
  would need a second mechanism for the same job.
- **A role or permission model inside OCP** — a second answer to "who may do
  this" beside the keys, which already decide it.

## Consequences

- A feature request is first a scope question: does it make the install
  complete, or does it operate the cluster? The second kind is out, or is a
  user's own tool on top.
- `ocp status` reports and stops. k486 lets it *report* a Hetzner server that
  no longer exists, on request; it will not page anyone.
- A highly available API endpoint for several control planes cannot be a
  Hetzner Load Balancer. Whatever k137 decides has to work on `ssh` machines
  too. Until then several control planes are reached through one address.
  *(amended 2026-12-10, see below)*
- Not encrypting pod traffic (ADR 0010, amendment 2026-12-09) is consistent
  with this scope: the base is fixed and minimal; encryption is a user's
  `cilium.helm_values` and untested by OCP.
- "Whoever holds the keys" makes revocation a key operation: removing a
  recipient and rotating what it could read (k212's rotation hint), removing
  an operator's SSH key from the nodes (`ocp keys operator rm`). A forgotten
  recipient is a working operator.
- OCP ships GPU metrics exporters: the NVIDIA ClusterPolicy it writes enables
  DCGM and the DCGM exporter, and `gpu.amd.metrics` adds ROCm's
  device-metrics-exporter. Those are endpoints a user's monitoring can
  scrape, not monitoring OCP does; the line drawn above is that OCP itself
  watches nothing.
- Hetzner-first shows in what exists: `hetzner` is the only provider that
  creates and deletes machines, and robocop is recommended with it (ADR 0001,
  note of 2026-12-09). An `ssh` or `local` cluster gets every other part of
  the stack the same way.

## Amendment 2026-12-10 (k137)

The API endpoint for several control planes is a name the operator keeps:
`api_endpoint` at the top of `ocp.yaml`, a host name or address, optional,
allowed with one control plane too (maintainer, 2026-12-09 and 2026-12-10).
Round-robin DNS or an own load balancer stand behind it; OCP creates neither,
on Hetzner and on `ssh` machines alike, which is what the consequence above
asked for. OCP puts the name into every control plane's certificate (the
tls-san list of each install and join) and into `kubeconfig.yaml` as the
server, and keeps talking to a control plane's own address itself. Joins stay
on the first control plane: a round-robin name can land a join on a control
plane that is not up yet. A running cluster's certificates are not reissued
by OCP; the missing name is reported as drift with the rotation step, as ADR
0022 reports a gap rather than mending it with a second mechanism.
