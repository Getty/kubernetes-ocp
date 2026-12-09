# 0010. Let Cilium be the whole network layer

Date: 2026-08-12
Status: accepted

## Context

A cluster needs a CNI, network policy, ingress, and — on bare metal — some way
to answer for LoadBalancer addresses. The default assembly is a stack: a CNI,
plus an ingress controller, plus kube-proxy, plus a service mesh when L7 policy
or mTLS is wanted, plus something like MetalLB for L2.

Each layer is a separate upstream, a separate version to track, a separate
failure mode, and on small clusters a meaningful amount of RAM. OCP's target is
a handful of nodes, sometimes exactly one, sometimes an appliance whose memory
is spoken for.

Cilium covers the whole list in one component: CNI, L3/L4/L7 network policy,
kube-proxy replacement via eBPF, WireGuard encryption, Gateway API ingress,
service-mesh features, DNS policy and Hubble observability. *(amended
2026-12-09, see below)*

*Rationale partly reconstructed:* the code and commit history record the moves
(Traefik removed in favour of Cilium Gateway API, `a5a598d`, 2026-02-16; Cilium
1.17 → 1.19.2 with the Gateway API CRD bump, `9e410ae`). The rejection of Istio
and Canal is recorded only as a statement in the project's own documentation,
not in any commit or ticket.

## Decision

Cilium is the only network component OCP installs. Ingress is Cilium's Gateway
API implementation. There is no Istio, no Canal, and no separate ingress
controller — Traefik was removed rather than kept as an option.

Cilium's version and the Gateway API CRD bundle are version-locked to each
other in `OCP::Versions` and bumped together, because Cilium refuses to start
its Gateway controller unless the CRD bundle matches what its docs name for
that release. The CRDs are installed before Cilium.

LB-IPAM plus L2 announcements is **opt-in** (`lbipam: true`, default off). Its
natural default — a pool consisting of the host's public IP, announced over L2 —
makes Cilium hijack ARP for that address and takes down host-bound ports such as
sshd and the apiserver.

### Alternatives rejected

- **Istio (or any sidecar mesh)** for L7 policy and mTLS — overkill for the
  target cluster size and it costs memory per pod; Cilium answers the same
  questions in the datapath.
- **Canal / Flannel + Calico** — two components for what one does, and no
  Gateway API story.
- **A separate ingress controller (Traefik)** — was present and was removed; a
  second thing to version and a second place to configure ingress.
- **LB-IPAM on by default** — the default pool takes over the host IP, which
  breaks the machine OCP just installed.

## Consequences

- Cilium upgrades are cluster-wide events touching the datapath, and OCP owns
  them: `OCP::Drift` probes `cilium-operator` and carries `upgrade_cilium` as
  an automatic remedy.
- Gateway API CRD schema changes are OCP's problem, not an add-on's. The
  v1.1 → v1.2 bump required bouncing `cilium-operator` to refresh its schema
  cache.
- Anyone who wants an ingress controller OCP does not ship is on their own; the
  supported path is a `Gateway`.
- On bare metal without `lbipam`, LoadBalancer services have no address. That
  is the deliberate default, and NodePort plus the Gateway is the answer.
- The `cilium` CLI is downloaded per architecture, which is one of the places
  ADR 0020 has to hold.

## Amendment 2026-12-09

The context above counted two features among the reasons for Cilium:

> Cilium covers the whole list in one component: CNI, L3/L4/L7 network policy,
> kube-proxy replacement via eBPF, WireGuard encryption, Gateway API ingress,
> service-mesh features, DNS policy and Hubble observability.

OCP enables neither of them. Nothing in `lib/` or `share/` turns on WireGuard
or Hubble: `_cilium_opts` in `share/Rexfile` passes no encryption and no
Hubble values, and `Rex::Rancher::Cilium` adds none of its own. What runs is
the Cilium chart's default. That default has transparent encryption off
(`encryption.enabled: false`) and leaves the agent's own Hubble server on
(`hubble.enabled: true`) but Hubble Relay and the UI off, so there is no
cluster-wide flow view and nothing in OCP reads one (Cilium Helm reference,
checked 2026-12-09). Both words came from the planning document of the first
commit (`392ddb1`, 2026-02-15), which listed them as part of the target
picture. They were never built, and they are not part of why OCP chose Cilium.
The maintainer confirmed this on 2026-12-09.

The decision does not move: Cilium is still the only network component OCP
installs, for the reasons that remain (CNI, network policy, kube-proxy
replacement, Gateway API, LB-IPAM).

What follows from it, and was not written down:

- **Pod traffic between nodes is not encrypted.** A packet from a pod on one
  node to a pod on another crosses the network in the clear unless the
  application speaks TLS itself.
- **Whoever needs encryption or Hubble sets it themselves** through
  `cilium.helm_values` in `ocp.yaml` (k210). Those values are deep-merged over
  what `Rex::Rancher::Cilium` generates and travel with every
  `upgrade_cilium`. OCP does not test any such setting: nothing in `t/` or
  `xt/smoke.sh` enables WireGuard, Relay or the Hubble UI.

Recorded under k489.
