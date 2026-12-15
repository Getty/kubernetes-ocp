# 0037. Refuse a cluster of another OCP release, and make `ocp update` the only bridge between releases

Date: 2026-12-10
Status: accepted

## Context

Before 1.0, both the `ocp.yaml` format and the state OCP keeps about a
cluster will change between releases. A run with one release over a cluster
left by another did one of three things, and none of them was "refuse".

- **`ocp apply` bridged releases without saying so.** Its reconcile path ran
  the drift remedies against this image's pins. `Health::finish` then stamped
  this release into the cluster object, whatever release the cluster recorded
  before. A moved RKE2 or k3s pin is report-only in apply (ADR 0034). So the
  stamp could claim a release whose distribution never moved, and `ocp update`
  then said "Already up to date" (k487, finding F2).
- **`ocp update` downgraded a newer cluster.** It compared the stamp with
  `eq`. For a stamp this image has no manifest for, `get_versions` returned
  nothing, every component read "not installed", the plan rolled the older
  pins out, and `stamp_release` wrote the older release (F1).
- **Breaking changes were not data.** `has_breaking_changes`,
  `get_breaking_changes` and `get_manual_steps` existed in `OCP::Versions`,
  but no release entry set the fields they read. They read only the target
  release's entry, so going from 0.001 to 0.003 skipped 0.002's breaks.
  `known_versions` sorted as text (F3).

Since k480 (ADR 0036), the release the cluster runs is recorded in the
cluster: `status.release.ocpVersion` of `OCPCluster ocp-system/cluster`. Every
checkout with the keys sees the same stamp, and so it can be compared.

## Decision

**The maintainer's decision** (product grilling, 2026-12-09, k487): before
1.0, the `ocp.yaml` format and the stored state may change, but never
silently. When ocp sees a project or cluster from an older release, it
refuses with a clear line and names the steps. `Changes` lists every break.
The plan recorded on the card with that decision adds three points:

- The release stamp in the cluster object is the one thing compared.
  `ocp.yaml` gets no version key unless a break needs one.
- The breaking changes and manual steps that `OCP::Versions` showed only in
  POD become real data, and they are printed.
- A cluster newer than the image is refused, and the refusal names the image
  to use.

How that is built follows. The marked points are the **main agent's
choices** on the design pass of 2026-12-10 (Q1 to Q7 on the card). They are
not maintainer requirements.

### What is compared

The stamp is read through `OCP::ClusterObject->recorded_release`. It returns
one of three states: `recorded` (with the stamp as written), `absent` (a 404,
so no object or no CRD), or `unstamped` (an object with an empty stamp or
one that is not a scalar). A read that fails otherwise dies with its cause.
That is the fourth answer, and it is never merged with the other three.
`ocp.yaml` carries no version. It is read fresh on every run, and
`validate()` refuses unknown keys, so a renamed key is caught by its own
line.

A legacy `.ocp/status.yaml` stamp from before k480 is not compared *(main
agent, Q2)*. No release before k480 exists, so any such stamp is this release
or a dev build.

**Releases are compared as versions, not as text.**
`OCP::Versions->release_relation($cluster[, $image])` answers `same`,
`older`, `newer` or `invalid`. It uses `version->parse` on decimal releases,
so `0.01` is `0.010` and `0.010` is newer than `0.009`. A dotted `0.2.0`, a
`v` prefix, an underscore, whitespace, an empty value or a reference is
`invalid`. `get_versions` and `known_versions` match and sort the same way.
So a stamp written `0.0010` finds 0.001's manifest.

### Per command

| Command | older cluster | newer cluster | stamp that is no release | no object / no stamp |
|---|---|---|---|---|
| `ocp apply` (and `--dry-run`) | refuses, names `ocp update` | refuses, names the image | refuses, names the value | proceeds, stamps at the end |
| `ocp node add` | refuses, names `ocp update` | refuses, names the image | refuses, names the value | proceeds |
| `ocp update` | **bridges** | refuses, also with `--force` | refuses, also with `--force` | refuses: run `ocp apply` once |
| `ocp destroy` | proceeds | refuses, no `--force` override | refuses, no `--force` override | proceeds |
| `ocp status` / `ocp version` | report only | report only | report only | report only |

- **`ocp apply` refuses an older cluster every time** *(main agent, Q1)*.
  `OCP::Cmd::Apply::CR::refuse_other_release` runs in
  `ensure_cluster_object`, after the cluster lock (k481) and before the
  CRDs, the spec and the adoption, so nothing of the run's own has been
  written. It does not run on the fresh path, because that cluster was just
  made by the bootstrap. The dry run makes the same read and gives the same
  refusal with exit 1, but takes no lock. A dry run that says "fine" over a
  cluster the real run refuses would tell another story. The wording comes
  from `OCP::Versions`: the older refusal names `ocp update` and counts the
  breaking changes between the two releases. It also names the cluster's
  own image, `raudssus/ocp:<release>`, for anyone who wants to stay on that
  release. The newer refusal names that image. The image repository comes
  from `$OCP::Robocop::Manifest::IMAGE_REPO`, not from a new literal.
- **`ocp node add` uses the same check and the same words** *(main agent,
  Q4)*. It runs right after the API handle, before the `Failed` check and
  before any write. node add does not move a cluster between releases.
- **`ocp update` is the only bridge.** It refuses a newer cluster or an
  invalid stamp before the plan, and `--force` does not get past that
  refusal: an older ocp would roll the cluster back to older pins and stamp
  it older. For an older cluster it plans as before and prints
  `breaks_between` grouped by release, with each break's manual steps under
  it. When any step exists, it asks the terminal question of k303. After the
  cluster lock it reads the stamp once more *(main agent, Q7)*. If another
  run moved the stamp since the plan, update stops with nothing changed.
- **`ocp destroy` refuses only a newer cluster or an invalid stamp**
  *(main agent, Q3)*. It reads the stamp once after the cluster lock, and
  only when the API answers. A failed read is one `[WARN]` line on STDERR,
  and the teardown goes on, as it does for the lock. `--force` confirms the
  teardown and does not override the refusal, as with the lock.
  - Why a newer cluster is refused: an older ocp may misread the OCPNodes
    and provider records a newer one wrote. A server it does not find then
    keeps running and billing, with nothing left that records it.
  - Why an older cluster is torn down by a newer image: refusing it would
    send someone looking for an old image while its servers bill, and
    nothing in today's record format differs between releases.
- **`ocp status` and `ocp version` only report.** Their exit codes do not
  depend on the relation. Status's release line says older ("run
  'ocp update'"), newer ("use raudssus/ocp:X") or invalid. Its `--json` gains
  `ocp_release.relation`. `ocp version` names the image for a newer cluster.
  Before k487 it offered an "update" to that cluster, which would have been
  a downgrade.

### Breaks are data, and `Changes` lists them

Each release entry in `$OCP::Versions::VERSIONS` carries
`breaks => [ { what, steps } ]`. `steps` is empty when `ocp update` migrates
the break on its own. 0.001 records `[]`: its "Breaking:" bullets in
`Changes` are against the unreleased tree. `breaks_between($from, $to)`
returns every release `r` with `from < r <= to` that records a break, oldest
first. This replaces the old three methods and their one-release view. The
data lives in `OCP::Versions`, beside the pins it belongs to. The refusal
texts live there as well *(main agent, Q6)*, not in a new `OCP::Release`.

Each break has a `Changes` bullet marked `Breaking:`, the spelling `Changes`
already uses *(main agent, 2026-12-10: the existing convention over the
design's `BREAKING:`)*. The design adds a
test (card step 7, `t/487-changes-breaks.t`) that, for each release section,
compares the number of those bullets with the breaks `OCP::Versions` records.
The worker writes the data and the release manager writes the bullet.

### Alternatives rejected

- **`ocp apply` crosses releases when no break lies between** (Q1). That
  keeps two bridges. It bypasses update's plan, its question for manual
  steps and its distribution refusal (ADR 0034). The stamp moves past a
  distribution that did not move (F2), and k485 has nothing to hang on. The
  cost of refusing is one `ocp update` per release, which is the intended
  path anyway.
- **A version key in `ocp.yaml`.** It would be a second thing to compare. It
  would also go stale against the cluster as soon as a second checkout
  updates the cluster. The key is added only if a break of the format needs
  it.
- **Comparing the stamp as text.** `0.01` against `0.010` would plan a
  pointless update, and an older stamp written differently would find no
  manifest and plan every component as not installed (k487's state fix).
- **`ocp destroy` warns about a newer cluster and goes on** (Q3). The
  failure is paid machines without a record, discovered only on the bill.
- **An environment override for dev builds such as `OCP_IGNORE_RELEASE`**
  *(main agent, Q5)*. The check is per release. A checkout carries the next
  release's number, so it stamps the same string as that release. A dev
  build that stamped an unreleased number makes the previous released image
  refuse "newer" and name an image that does not exist yet. That is true,
  and the remedy is the checkout, not a switch that turns the check off for
  everyone.

## Consequences

- One extra `ocp update` per release on every cluster. A release that moves
  the RKE2 or k3s pin keeps update refusing until the distribution is
  upgraded by hand (ADR 0034, until k485). Until then `ocp apply` also
  refuses that cluster, so the manual upgrade blocks every command that
  writes, not only update.
- `ocp apply` no longer moves a cluster to this image's pins. Its drift
  remedies restore the pins of the cluster's own release, which is now
  always this image's release (or a cluster with no stamp yet, which the
  run then stamps).
- Every write path now makes one GET more on the cluster object (apply's
  reconcile path, its dry run, node add, destroy). Update makes two (one
  before the plan and one under the lock). `ocp version` reads the object
  twice when a release is recorded, because `recorded_release` does not
  return the components.
- A cluster from before k480, with no object or no stamp, keeps today's
  behaviour: apply stamps it, update says to run apply once, and destroy
  and node add proceed.
- **A newer image can tear down an older cluster only while the record format
  stays readable.** A future break that changes the shape of the OCPNode or
  provider records must keep `ocp destroy` reading the old shape, or destroy
  must consult `breaks_between`. Otherwise a newer image misses an older
  cluster's servers. Nothing enforces this today. It is an obligation on
  whoever writes such a break.
- Not covered by this decision, and on their own cards: `ocp deploy-robocop`,
  `deploy-image` and `node rm` against a newer cluster (an older image
  downgrades the controller today), and the cluster lock for `ocp node add`
  (k487 finding F5).
  2026-12-10: closed by k494 (node add/rm take the lock) and k495
  (deploy-robocop, deploy-image, node rm refuse a newer cluster).
- Open for the maintainer and the release manager (Q8, F6):
  `OCP::Robocop::Manifest` treats `0.001` as the dev placeholder, while
  `dist.ini` uses `version_finder :MainModule`, so the checkout carries the
  next release. Which of the two holds decides what a dev build stamps.
  2026-12-15: decided by the maintainer (k496): a checkout carries the next
  release from `dist.ini`. The placeholder and the `:latest` fallback are
  gone, and the default image is always `raudssus/ocp:<$OCP::VERSION>`.
- Verified against fake APIs only (`make test`: t/487-versions-release,
  t/487-cluster-object-release, t/487-apply-release, t/487-update-release,
  t/487-node-add-release, t/487-destroy-release, t/487-status-release, with
  mutation runs recorded on k487). No live cluster has been taken across two
  releases. The manifest still has one release entry, so `breaks_between`
  has never returned a real break.

Related: [ADR 0034](0034-ocp-update-moves-the-distribution.md) (`ocp update`
as the command everything aligns to, k485), [ADR 0036](0036-cluster-state-lives-in-one-cluster-object.md)
(the cluster object that carries the stamp), ADR 0014 (pins in
`OCP::Versions`).
