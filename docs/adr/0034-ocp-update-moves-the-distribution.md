# 0034. Leave Kubernetes distribution upgrades to a human for now, and make them part of `ocp update`

Date: 2026-12-09
Status: accepted

## Context

OCP pins RKE2 and k3s in `OCP::Versions` beside Cilium, cert-manager and the
GPU stack (ADR 0014), and it notices when the cluster runs something else.
For every other component that gap has a remedy: `ocp apply` and `ocp update`
run `upgrade_cilium`, re-apply cert-manager's manifest, and so on. For the
distribution it never had one.

The reason was written into the code on the day drift detection arrived
(`c364058`, 2026-08-08): "Upgrading it is a node-by-node dance, so this is
reported but never auto-remedied." Unlike a Cilium upgrade, which is one Helm
release moving, a distribution upgrade replaces the kubelet and — on a
control plane — the API server and etcd member of every node in turn. The
order matters (control planes before workers), the skew between them is
bounded, and a single control plane being restarted is the whole cluster
being down for that time. OCP had no drain policy, no order and no way back,
so it reported and stopped.

`ocp update` used to pretend otherwise. It carried `_update_rke2` and
`_update_k3s`, ran both regardless of the cluster's distribution, and both
died; `--force` therefore always failed (k165). k165 (`79a7bc9`, 2026-09-24)
replaced them with an explicit refusal, decided before anything changes.

The product grilling of 2026-12-09 asked what that means for a cluster kept
for years. The answer: it needs exactly this upgrade, regularly, and leaving
it to a human with the RKE2 documentation contradicts what OCP promises
(ADR 0032).

## Decision

**Today (built):** a distribution upgrade is manual.

- `OCP::Drift::distribution_drift` reports every node whose kubelet differs
  from `kubernetes.version` or the manifest pin, and never carries a
  `remedy` (`lib/OCP/Drift.pm`, its POD: "distribution upgrades are a manual,
  node-by-node operation"). `ocp apply` prints it and goes on.
- `ocp update` plans every component before it runs anything
  (`OCP::Cmd::Update::_plan_component`). When the pin of the cluster's own
  distribution moved and `ocp.yaml` does not set `kubernetes.version`, it
  refuses on STDERR before any change, points at the upstream upgrade guide
  (`%DIST_UPGRADE_DOCS`) and tells the user to upgrade the nodes by hand and
  record the version they run as `kubernetes.version`. A `kubernetes.version`
  in `ocp.yaml` wins over the pin, so a cluster that names its version is not
  refused.

**Decided 2026-12-09, not built (k485):** `ocp update` becomes the one command
everything above the cluster aligns to, and that includes the distribution.
It upgrades one node after another, control planes first, then workers. There
is no rollback; a snapshot is taken before the first node (`ocp snapshot`,
k483), and `ocp restore` (k484) is the way back. The release stamp moves only
when the last node is done. k485 depends on k479 (the lab), k480 (the cluster
object that carries the stamp), k483 and k484; the supported upgrade path
(version skew, one minor at a time or not) is to be checked against the RKE2
and k3s documentation on the card before any code.

### Alternatives rejected

- **A drift `remedy` for the distribution, run by `ocp apply`** — apply
  would then restart every node's kubelet and control plane as a side effect
  of an unrelated run. ADR 0018 admits only cheap, idempotent work into the
  reconcile path; this is neither.
- **Leave it manual for good** — rejected on 2026-12-09: a long-lived cluster
  needs it regularly, and the knowledge of how is exactly what OCP is for.
- **Upgrade with a rollback per node** — not chosen; the way back is the
  snapshot taken before the first node (k485's decision).
- **Silently skip a moved distribution pin in `ocp update`** — the state
  before k165 was worse than that (both updaters died); a silent skip would
  stamp a release whose pins the cluster does not run.

## Consequences

- Until k485 lands, a new OCP release that moves the RKE2 or k3s pin makes
  `ocp update` refuse on every cluster that does not name `kubernetes.version`.
  The user upgrades by hand, writes the version into `ocp.yaml`, and runs
  `ocp update` again — and from then on the cluster's version is the one in
  `ocp.yaml`, not the pin, until they remove the line.
- `ocp status` shows the gap as drift without a fix; that is correct, not a
  missing feature, until k485.
- When k485 is built, it carries the obligations a node-by-node upgrade
  brings: a drain policy (which nodes, and never draining a single control
  plane dead), a stop on the first failure with the cluster in a described
  state, and a real multi-node run in the lab before it is called done. None
  of these is decided in detail yet; they are on k485.
- The `OCP::Versions` manifest has one release entry today (`0.001`); k485
  plans to add the second with this work.
