# 0004. Keep the spec in git and the status out of it

Date: 2026-08-12
Status: accepted; where the status lives superseded by [ADR 0036](0036-cluster-state-lives-in-one-cluster-object.md) (2026-12-09, k480)

## Context

A deployment run produces two kinds of fact, and they want opposite treatment.

Some facts are answers to questions the user *could* have decided but did not:
which public IP the control plane ended up on, which server type was used, what
the cluster is called. If those are thrown away, the next `ocp apply` re-derives
them and may derive them differently — and nothing can then detect that the
control plane moved.

Other facts are things the user could never have set: the provider's internal
server ID, the node join token, the kubeconfig, phase and timestamps. Putting
those in the file the human edits turns every apply into a diff of machine
churn, and invites someone to hand-edit a join token.

## Decision

Split them by that exact question — *could the user have set this?*

- **`ocp.yaml` (spec, git-tracked)** holds everything the user could have set.
  Computed defaults flow back into it and are pinned after the first apply, so
  the repository alone describes the cluster it built. Written by `OCP::Config`.
  *(amended 2026-12-09, see below)*
- **`.ocp/status.yaml` (transient, gitignored)** holds only what the user could
  not have set: provider IDs, join tokens, phases, timestamps, and the
  `ocpVersion` stamp. *(superseded by ADR 0036, see below)*
- **`.ocp/deployed.yaml` (transient, gitignored)** holds the manifest hash of
  every component OCP last rolled out (ADR 0008). Same question, same answer:
  nobody could have set it, it describes this cluster and no other, and it dies
  with the cluster. `OCP::Config->deployed_file` names the path — once —
  `ocp destroy` removes it in the same loop as `status.yaml` under the same
  condition, and `--keep_status` keeps both *(amended 2026-08-15, see below)*
  *(superseded by ADR 0036, see below)*.

`.ocp/` itself is not the rule. The same directory holds decrypted key material
— `age.key`, `age.pub`, `keys/`, and in dev mode the `id_ed25519` pair — which
is gitignored for a different reason (ADR 0005: commit the ciphertext, ignore
the plaintext copy) and has to *outlive* the cluster: the age key is what
decrypts the committed files that remain after it. `ocp destroy` therefore
removes `status.yaml` and `deployed.yaml` and touches nothing else in there. *(superseded by ADR 0036, see below)*
The rule is "cluster status is transient", not "everything under `.ocp/` is". *(amended 2026-09-24, see below)*

`OCP::Drift` is the consequence of the split, not an addition to it: it compares
the pinned spec values against recorded and live state. A pinned `public_ip`
that no longer matches reality is *reported*, never silently corrected — a moved
control plane is a fact a human has to look at. Component version drift
(Cilium, cert-manager) carries a Rex `remedy` and is fixed automatically;
distribution upgrades never do.

There is no key normalisation and there are no camelCase aliases:
`YAML::XS::LoadFile` reads `ocp.yaml` as written, and the keys are snake_case.

### Alternatives rejected

- **One state file for everything** — either the git-tracked file fills with
  machine churn, or the reproducible parts are lost on `rm -rf`.
- **Silently rewriting a drifted pin** — makes "the control plane moved" and
  "someone edited the spec" indistinguishable, and destroys the only evidence
  that something happened.
- **Accepting camelCase aliases alongside snake_case** — two spellings for one
  key means the file no longer says what it means, and validation has to guess.

## Consequences

- `.ocp/` is disposable by construction; losing it costs a re-fetch, not the
  cluster. Losing `ocp.yaml` costs the cluster's definition.
- Every new computed value has to be classified on the way out. Getting it
  wrong is not obvious: a token in the spec is a leak, an IP only in the status
  is undetectable drift. *(amended 2026-12-09, see below)*
- Drift can only compare what was pinned. A value the spec never pinned cannot
  drift, which is the tradeoff for keeping `ocp.yaml` small.
- `ocp update` and `ocp version` refuse to work without `status.ocpVersion`,
  which apply stamps at the end — deliberately, so a run that could not reach
  the cluster does not claim to manage it. *(superseded by ADR 0036, see below)*
- Every locally held fact about the cluster owes an entry in destroy's cleanup
  loop, and a missing entry fails silently by construction: what is left behind
  is not wrong-looking, it is stale, and the next apply reads it as truth about
  a cluster that no longer exists (k43, ADR 0008). A second file therefore
  costs a line in that loop, not a second mechanism. *(amended
  2026-09-24, see below)* *(superseded by ADR 0036, see below)*
- A new file has to be classified in both places that carry the classification:
  ADR 0005's table decides whether it is plaintext and gets gitignored, this ADR
  decides whether it is cluster status and therefore dies with the cluster.
  `.ocp/deployed.yaml` was in the first and missing from the second, and the
  second is the one `ocp destroy` acts on.

## Amendment 2026-08-15

`.ocp/deployed.yaml` was covered by this rule from the start; only
`.ocp/status.yaml` was written down under it. `ocp destroy` removed the file
that was named and left the file that was not, and the next `ocp apply` on a
freshly built cluster reported components it had never rolled out — the karr
k43 bug on cortex, described in full in ADR 0008.

The rule did not change and nothing here is reversed. The file it always
applied to is now named where a reader looks for it, and the paragraph
separating cluster status from decrypted key material under the same directory
was added in the same pass, because "it is under `.ocp/`" was the reasoning
that made the omission look harmless. Recorded under k47.

## Amendment 2026-09-24

`.ocp/known_hosts` (ADR 0030, k168) is a third file under `.ocp/` that is
gitignored and not committed, and it is the first one that `ocp destroy`
deliberately does *not* remove. Two sentences above read as though they cover
it:

> The rule is "cluster status is transient", not "everything under `.ocp/` is".

> Every locally held fact about the cluster owes an entry in destroy's cleanup
> loop […] A second file therefore costs a line in that loop, not a second
> mechanism.

Neither sentence was wrong, and the decision here does not move. What they left
unsaid is that "local and not committed" and "dies with the cluster" are two
separate classifications. A host key passes the first test: the user could not
have set it, so it stays out of the spec and out of git. It fails the second:
it is a fact about a machine behind an address, not about the cluster, and
machines and addresses live on their own schedules. A `provider: ssh` host
survives the destroy with the same key. A Hetzner address is cleared by
`OCP::Provider::Hetzner` at the moment a server receives it and when a server
is deleted through `OCP::Node`. So `.ocp/known_hosts` is managed per machine,
and adding it to destroy's loop would be the second mechanism that the
consequence above warns against.

A new file under `.ocp/` therefore has to answer three questions, not two:

- Is it plaintext (ADR 0005)?
- Is it something the user could have set (this ADR)?
- Does it describe the cluster, and therefore die with it, or does it describe
  something that outlives the cluster?

Recorded under k172.

## Amendment 2026-12-09

Two sentences describe a write-back that OCP does not do:

> Computed defaults flow back into it and are pinned after the first apply, so
> the repository alone describes the cluster it built. Written by `OCP::Config`.

> Every new computed value has to be classified on the way out. Getting it
> wrong is not obvious: a token in the spec is a leak, an IP only in the status
> is undetectable drift.

Nothing in `lib/` writes `ocp.yaml` after an apply. It is written by
`ocp init` alone: `OCP::Config->write_spec` and the `dump_file` in
`OCP::Cmd::Init` are its only writers, both called from `ocp init`, and a search of
the git history finds no writer of it outside `ocp init` and the tests. No computed value —
not a Hetzner-assigned IP, not a server type, not a component version — is
pinned into it. The maintainer confirmed on 2026-12-09 that `ocp.yaml` is
what the human wants and that OCP never writes it after `ocp init`.

What that means for the rest of this ADR:

- The split itself stands: the spec holds only what the user could have set,
  and it holds only what the user (or `ocp init`) actually wrote.
- **A value the user did not write is not pinned, so it cannot drift.**
  `OCP::Drift::spec_drift` compares a control plane's `public_ip` only when
  `ocp.yaml` names one. A Hetzner-assigned address that nobody wrote down
  lives in the status alone, and a moved control plane is then the
  "undetectable drift" the second sentence warned of — not as a
  classification mistake, but as the normal case. The consequence "Drift can
  only compare what was pinned" was right; "pinned" means written by a human.
- The Rex `remedy` and the component pins are `OCP::Versions`', not
  `ocp.yaml`'s (ADR 0014).

### Decided, not built: status moves into the cluster

On 2026-12-09 the maintainer decided that what this ADR puts in
`.ocp/status.yaml` and `.ocp/deployed.yaml` moves into one custom resource in
the cluster (k480). The chain becomes **`ocp.yaml` → cluster → cluster
object**: `ocp.yaml` is what the human wants and OCP never writes it after
`ocp init`; what only comes into being in the cluster (the control planes'
real addresses and tls-san list, the OCP release and its pins, the hashes of
the rolled-out components) lives in that object. The reason is the one this
ADR's split cannot answer: both files are gitignored and local, so a second
operator with the keys and a fresh checkout does not have them, and
`ocp update` refuses without `status.ocpVersion`.

Nothing of that is built. *(built since: ADR 0036, see below)* Today both files are where the decision above puts
them, and every consequence above that names them still holds. The ADR for
the cluster object, and the amendment of this one that retires the two files,
come with k480.

Recorded under k489.

## Superseded in part 2026-12-09

ADR 0036 supersedes this ADR's answer to *where* the status lives. It does
not supersede the split. The question "could the user have set this?" still
decides between spec and status, and the no-aliases rule and drift's
report-only rule are untouched. Until 0036, the two bullets above put the
answer "no" into two gitignored files:

> **`.ocp/status.yaml` (transient, gitignored)** holds only what the user could
> not have set: provider IDs, join tokens, phases, timestamps, and the
> `ocpVersion` stamp.

> **`.ocp/deployed.yaml` (transient, gitignored)** holds the manifest hash of
> every component OCP last rolled out (ADR 0008).

Since k480 that answer lives in the cluster, in one custom resource:
`OCPCluster` `ocp-system/cluster`. Its spec holds the release and the tls-san
extras that a run aims for. Its status holds the release stamp, the component
versions, the hashes, the effective tls-san list and the control planes. The
CLI writes it through ADR 0008/0009, and robocop only reads it. The
`nodes:` list was not carried over, because the OCPNodes hold the nodes
(ADR 0002). Neither file is written any more. Reconcile adopts and removes
leftovers, and a fresh deploy drops them. `ocp destroy` and `--keep_status`
handle leftovers for one more release. All of this is in ADR 0036.

What that does to the marked sentences:

- `ocp update` and `ocp version` still refuse without a stamp *(amended
  2026-12-10, see below)*, but now the
  stamp is `status.release.ocpVersion` in the object. They tell three cases
  apart: an object exists, a 404 ("run `ocp apply` once"), and an API that
  does not answer (the cause, on STDERR). A run that cannot reach the cluster
  cannot write the stamp at all.
- Destroy's cleanup loop has no cluster facts left to hold. The record dies
  with the cluster because it lives in the cluster. The loop survives for one
  release, for the legacy files only.
- `.ocp/` now holds only plaintext that belongs to this machine: the
  decrypted key cache, the dev-mode key and `known_hosts`. "Cluster status is
  transient" no longer describes any file in it.

Recorded under k480.

## Amendment 2026-12-10

The section above said:

> `ocp update` and `ocp version` still refuse without a stamp

That holds for `ocp update`. It never held for `ocp version`: without an
object or without a stamp, `ocp version` said so, told the user to run
`ocp apply`, and exited 0, both before and after k480. Since k487,
[ADR 0037](0037-refuse-a-cluster-of-another-release.md) records it as a
command that only reports: `ocp version` and `ocp status` never refuse on the
release a cluster records, and their exit codes do not depend on it. The
decision of this ADR did not move. Recorded under k487.
