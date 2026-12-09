# 0011. Keep Helm off the runtime path

Date: 2026-08-12
Status: accepted

## Context

Helm is the default answer for installing anything into Kubernetes, so not
using it is the decision that needs recording.

Helm brings a release-state machine: a stored release record, a revision
history, and an upgrade path that OCP would neither own nor be able to
reconcile against. OCP already has a convergence model — Server-Side Apply plus
a manifest hash (ADR 0008) — and it is a different one. Running both means two
answers to "what is installed", and the Helm one is authoritative for the
resources Helm owns.

It also collides in practice. RKE2 and k3s ship their own `helm-controller` and
install their own add-ons through it; that is why the CoreDNS ConfigMap on RKE2
belongs to the `rke2-coredns` Helm release and is called
`rke2-coredns-rke2-coredns`, and why a `helm-install` job can CrashLoopBackOff
against a cluster whose CNI is already Cilium-owned. Every resource OCP shares
with a Helm release is a resource with two owners (ADR 0016).

*Rationale partly reconstructed:* the collisions above are documented in the
code and in k15 and k23. The original decision to avoid Helm is recorded
in the project's own documentation as a fact, with no commit or ticket stating
the reasoning.

## Decision

Helm is never the default path. OCP installs from plain manifests and Kustomize,
applied through the one Server-Side Apply helper. `helm template` is acceptable
as a build-time renderer — turning a chart into a manifest that OCP then owns —
but no Helm release is created at runtime. *(amended 2026-12-09, see below)*

Helm is not forbidden; it is simply never how OCP itself installs something.

### Alternatives rejected

- **Helm as the install mechanism** — a second convergence model beside the
  hash/SSA one, with its own state, and it collides with the distributions'
  own helm-controller.
- **Helm for third-party components only** — the split is exactly where
  ownership disputes live; the GPU operator's ClusterPolicy and Cilium's CRDs
  are precisely the objects OCP needs to own. *(amended 2026-12-09, see
  below)*

## Consequences

- Upstream chart values have to be translated into manifests by hand, and the
  translation goes stale. The GPU operator Deployment is hand-written and
  carries none of the `*_IMAGE` environment variables the chart sets — which is
  why an enabled ClusterPolicy component without an explicit image pin is an
  ImagePullBackOff rather than a sane default (ADR 0014), and why the
  `toolkit.env` block is still the recipe from an archived operator version
  (k30).
- Chart defaults have to be mirrored deliberately when they matter, with a
  comment saying that is what is happening.
- Where a distribution *does* own a resource through Helm, OCP has to find the
  Helm-mangled name rather than the obvious one — the CoreDNS ConfigMap is
  looked up under both names.
- Upgrading a third-party component means diffing its manifests, not bumping a
  chart version.

## Amendment 2026-12-09

Two sentences above are false for one component, and were false on the day
they were written:

> `helm template` is acceptable as a build-time renderer — turning a chart
> into a manifest that OCP then owns — but no Helm release is created at
> runtime.

> the GPU operator's ClusterPolicy and Cilium's CRDs are precisely the objects
> OCP needs to own.

Cilium is a Helm release. Today `install_cilium` and `upgrade_cilium` in
`share/Rexfile` go through `Rex::Rancher::Cilium` (k155, `6e420c8`,
2026-09-25), which reads the release in `kube-system` and installs, upgrades
or purges a stale one; the values OCP adds (`_cilium_opts`, plus
`cilium.helm_values` from `ocp.yaml`, k210) are Helm values. Before k155 the
Rexfile ran `cilium install` from the `cilium` CLI, which installs the same
chart as a Helm release too. The removed code said so itself: it cleaned
"stale Helm release records" first, because otherwise `cilium install` exited
0 without installing anything. So when this ADR was written on 2026-08-12,
Cilium was already the exception it did not name.

The maintainer's account, confirmed on 2026-12-09: Cilium is the one forced
exception. Upstream offers no other supported way to install and upgrade it,
neither a plain manifest nor a Kustomize base, only the chart (directly or
through the `cilium` CLI). OCP follows that rather than rendering the chart
and owning the output, which would make every Cilium upgrade a diff of a
rendered chart that upstream does not support.

The decision does not move for anything else. Helm stays off every other
path: cert-manager, the registries, NFD, the GPU stacks and robocop are plain
manifests applied through Server-Side Apply, and the reasons against Helm
above (a second convergence model, collisions with the distributions'
`helm-controller`) stand. A second Helm release needs a reason of the same
kind — no supported install without it — and an amendment here naming it.

What the exception costs, and was not written down:

- **For Cilium the Helm release is the record of what is installed**, not the
  manifest hash of ADR 0008. `OCP::Drift` probes the running
  `cilium-operator` for its version, and `upgrade_cilium` refuses a release
  with no deployed revision or with a Helm operation still pending, naming
  the command that clears it (k206).
- **Values must travel on every upgrade.** A Helm upgrade drops what the
  install set unless it is passed again, which is why `cilium.helm_values`
  goes to every `upgrade_cilium` and not only to the install (k210).
- **Cilium's CRDs belong to Cilium**, not to OCP. What OCP owns in that area
  is the Gateway API CRD bundle, which it applies before Cilium.

Recorded under k489.
