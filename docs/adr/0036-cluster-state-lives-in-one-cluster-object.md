# 0036. Keep the cluster's state in one custom resource, `OCPCluster ocp-system/cluster`, not in `.ocp/`

Date: 2026-12-09
Status: accepted

## Context

ADR 0004 split what the user could have set (`ocp.yaml`, in git) from what
the user could not (`.ocp/status.yaml` and `.ocp/deployed.yaml`, gitignored).
The split was right; the place it put the second half was not. Both files were
local to one checkout, and that broke four things:

- `ocp update` refused without the `ocpVersion` stamp in `.ocp/status.yaml`
  (`lib/OCP/Cmd/Update.pm:71-77` before k480). A second operator who has the
  keys and a fresh checkout does not have that file, so the cluster could be
  updated only from the machine that last applied it.
- `.ocp/deployed.yaml` was apply's hash gate (ADR 0008) and had the same
  problem. A stale copy also made apply skip components it had never rolled
  out (k43).
- The `nodes:` list in `status.yaml` had no writer any more (k476). The
  OCPNodes hold the nodes (ADR 0002).
- robocop has no `ocp.yaml` and no channel for facts about the whole cluster.
  A control plane it joined got no tls-san list (k478).

## Decision

**The chain is `ocp.yaml` → cluster → cluster object.** `ocp.yaml` is what the
human wants, and OCP never writes it after `ocp init` (ADR 0004, amendment
2026-12-09). What exists only once the cluster does lives in one custom resource
in that cluster, not in `.ocp/`. Anyone with the keys and a fresh checkout sees
the same state. The maintainer decided this in the product grilling of
2026-12-09 (k480).

The object is `OCPCluster` (`ocp.internal/v1`, plural `ocpclusters`),
namespaced in `ocp-system`, with exactly one instance named `cluster`. The
CRD's `x-kubernetes-validations` rule refuses any other name, and it has a
status subresource. `OCP::ClusterObject` is the only code that reads or writes
it.

### Spec and status

- **spec** is what a run aims for, and what the user could have set:
  `clusterName`, `release.ocpVersion` and `release.pins` (the release this ocp
  carries), and `tlsSans`, the extra names from `ocp.yaml`'s `tls_san`. It is
  written with Server-Side Apply, `fieldManager: ocp`, `force: true`
  (ADR 0008).
- **status** is what was rolled out:
  - `release.ocpVersion`, the stamp `ocp update` starts from, and
    `release.components`
  - `hashes`, which held `deployed.yaml` until k480
  - `apiServer.tlsSans`, the effective list: the spec's extras plus the
    control planes' addresses
  - `controlPlanes` (`[{name, address}]`)
  - `reconciler` and `lastApplyTime`

  It is written only through `OCP::K8s->patch_status` (ADR 0009). A gap
  between `spec.release` and `status.release` is an apply or update that did
  not finish.
- **Read live, not stored:** the component versions running now. The
  difference between them and the object is what `ocp update` has to do.

### Writers and readers

- **The `ocp` CLI is the only writer**, and only through the rules of
  ADR 0008 (spec) and ADR 0009 (status):
  - `ocp apply`: CRDs, namespace and spec first, right after the API handle
    exists, then hashes, the control-plane record and the release stamp at
    the end
  - `ocp update`: one `set_component` per component, and `stamp_release`
    once all of them are done
  - `ocp node add --role control-plane`: rebuilds the control-plane record
    from the cluster, the same write apply makes

  Nobody edits the object by hand: the next run overwrites it.
- **robocop reads it and writes nothing to it.** Its RBAC on `ocpclusters` is
  get/list/watch and does not include `/status`. It still writes only OCPNode
  status. It reads `status.apiServer.tlsSans` for one purpose: before it
  installs a control-plane OCPNode, so that the join carries the cluster's
  tls-san list (k478). Workers, and control planes already in `Joining` or
  `Ready`, read nothing.
- **Readers keep three states apart and never merge them.**
  `OCP::ClusterObject->read` answers in one of three ways:
  - **present:** the object comes back
  - **404:** nothing comes back. This covers a missing object and a missing
    CRD alike, and means "not recorded yet". `ocp update` and `ocp version`
    then say to run `ocp apply` once.
  - **unreachable:** any other failure dies with its cause, which goes to
    STDERR. "Could not look" never reads as "not there" (k277), and it never
    reads as "no stamp" either.

  `cluster_exists` still decides from the committed `kubeconfig.yaml`, the one
  way to reach the object. `ocp version` makes that decision without an API
  call. It asks the API only once it knows that a cluster exists.

### Where the control-plane address comes from

The address comes from `ocp.yaml` (a pinned `public_ip` or `private_ip`,
`host`, or a local provider's advertised host). Without one, it is the host of
the kubeconfig's API server URL (`OCP::Config::api_server_host`, through
`cluster_status(api => $api)`). Bootstrap wrote that URL from the same address
it handed on. So every existing cluster already has the value: no migration,
no new writer, no network call. The only step that needs the address before
the API exists is bootstrap, and bootstrap has the address from
`create_server`.

A finding on k480 made this a user-visible fix, not only a refactor. Since
a5a598d (2026-02-16), `status.yaml` had recorded no control-plane addresses.
A Hetzner control plane with no `public_ip` in `ocp.yaml` therefore had no
address on the reconcile paths. Reconcile, `ocp update`, `ocp node add` and
robocop's credentials all failed or skipped work.

### Migration

- **Reconcile adopts.** Before the first hash read, `ocp apply` on an existing
  cluster moves `.ocp/status.yaml`'s `ocpVersion` and `components`, and
  `.ocp/deployed.yaml`'s hashes, into the object's status. It moves only what
  the object does not already record, because a second operator's stale copy
  must not win. It reads the values back, because a dropped status write
  answers 2xx (ADR 0009). Only after that read-back does it delete the files.
  A failure at any step keeps both files. A dry run adopts nothing. What was
  adopted is reported on STDOUT, and what was kept on STDERR.
- **A fresh deploy drops.** On the bootstrap path, leftover files belong to
  an earlier cluster, not to this one. They are removed with one STDOUT line
  each, and nothing is adopted.
- **`status.yaml` is kept while it is the only record of a machine.** That is
  the case on both paths when its `nodes:` list names a `providerId` that no
  OCPNode carries, because `ocp destroy` needs the file to delete that machine
  (k480 Q6). Reconcile has one exception: a control-plane entry counts as
  carried when a control-plane OCPNode with its name exists. The file is kept
  with a counted `[WARN]` on STDERR.
- **For one release,** `ocp destroy` reads a leftover file's `nodes:` itself
  (`OCP::ClusterObject->legacy_files`) and removes the leftovers.
  `--keep_status` keeps them, with a STDERR note that the option goes away and
  that the state now lives in the object, which goes with the cluster. Destroy
  does not touch the object itself.

### What `.ocp/` still holds

Only plaintext that belongs to this machine:

- the decrypted key cache: `age.key`, `age.pub` and `keys/`
- `id_ed25519` in dev mode
- `known_hosts` (ADR 0030)

None of it describes the cluster.

### Who decided what

The maintainer decided these points (grilling, 2026-12-09):

- the chain and the single custom resource
- its content: control-plane addresses and tls-san list, the release and its
  pins, the component hashes
- the CLI as the only writer, through ADR 0008/0009
- robocop as a reader that keeps writing only OCPNode status
- nobody edits the object by hand
- the running versions are read live and not stored

The **main agent** chose these points on k480. They are not maintainer
requirements:

- the migration rules: adopt on reconcile, drop on a fresh deploy, keep a
  `status.yaml` that names a `providerId`, and the control-plane exception
  for "carried"
- `--keep_status` and destroy's handling of leftover files for one release
- the control-plane address source and the two alternatives rejected for it
- the effective SAN list in status with the extras in spec
- `ocp node add` writing the control-plane record
- robocop retrying a failed read instead of marking the node `Failed`

The main agent also accepted three points that the state lane designed on
the card:

- the kind and singleton name
- the field list
- the three reader states

### Alternatives rejected

- **Keep the two files in `.ocp/`.** That is the problem described above: a
  second checkout has no state, and a stale copy is believed (k43).
- **Commit the state in git.** That fills the repository with machine churn,
  which is ADR 0004's reason against one file for everything. Two checkouts
  would also race to push it, and git would still hold only a copy of the
  cluster's state, not the state itself.
- **A ConfigMap, or annotations on the `ocp-system` Namespace.** These give
  no schema, no status subresource and no RBAC split between spec and status.
  ADR 0002 rejected a bespoke ConfigMap or annotation protocol for the same
  reasons.
- **robocop as a writer.** robocop has no `ocp.yaml` and is opt-in
  (ADR 0001). The object has to be right on clusters without robocop.
- **Storing the running versions in the object.** They would go stale the
  moment someone upgrades a component by hand. They are read live instead.
- **Address source: the control-plane OCPNode's `status.publicIP`**
  (main agent). That field is the Node's ExternalIP, or else its InternalIP.
  Under `address: private` or behind NAT, it is a private or LAN address, not
  the one OCP reaches the machine at.
- **Address source: `status.controlPlanes`** (main agent). It needs a writer,
  adoption, and a fallback for clusters not written yet, and that fallback is
  the kubeconfig host anyway. `controlPlanes` is now written as a record next
  to the tls-san list, but no code reads an address from it.
- **robocop marks the OCPNode `Failed` when the object cannot be read**
  (main agent). That was the first implementation, and it was reverted. A
  500, a 403 or a timeout says nothing about the node. A status write would
  also come back as a watch event. Now robocop logs one STDERR line, writes
  nothing, does not build `OCP::Node`, and leaves the phase where it was, so
  the next resync tries again. A 404, or an object without a list, is
  different: the join goes ahead without the list, as before k478, and
  robocop logs one STDERR line saying why.

## Consequences

- A fresh checkout with the keys can run `ocp update` and `ocp version`.
- A stale local record is gone as a class of problem. The record dies with
  the cluster, because it lives in the cluster, so `ocp destroy` has nothing
  to clean up. ADR 0004's rule "every locally held fact about the cluster
  owes an entry in destroy's cleanup loop" now has no subject once the legacy
  files are gone.
- `ocp version`, `ocp status`'s release line and `ocp update` (including
  `--dry-run`) now need the key (PIN1 where the project is encrypted) and an
  API that answers. `ocp version` on a deployed project no longer works
  offline. When the API does not answer, it says so on STDERR and exits 1.
- A cluster from before k480 shows the missing `OCPCluster` CRD as
  self-healing drift in `ocp status`, and the release as "no record yet",
  until its next `ocp apply`.
- The reconcile path now stops when it cannot set up the CRDs, the namespace
  or the object's spec. Before k480 that step was a counted `[!!]` and the
  run went on, but every later hash read depends on the object. The two
  later writes fail differently. A failed release stamp is a failed
  component, `OCP release record`, and fails the run: without the stamp,
  `ocp update` cannot tell what is deployed. A failed control-plane record
  is only a counted warning: the cluster is up, and only its record is
  missing.
- Until an apply writes `status.apiServer.tlsSans`, every control plane that
  robocop joins takes the 404 or no-list branch and gets no list beyond its
  own address. That is the behaviour before k478.
- The legacy readers in `ocp destroy`, the `legacy_files` names and the
  `--keep_status` option exist for one release. Removing them is owed.
- Every new fact about the cluster now has one place to go: a field in the
  CRD, written by the CLI through ADR 0008/0009. A new file under `.ocp/`
  that describes the cluster is now forbidden.
- Verified against fake APIs only: t/477, t/478, t/480-*, t/482, t/484 and
  t/485 (`make test`). The card records no run against a live cluster.
