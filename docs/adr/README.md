# Architecture Decision Records

One file per architecturally significant decision: `NNNN-kebab-title.md`,
numbered monotonically from `0001`. Numbers are never reused. A decision that is
later reversed gets a new ADR that supersedes the old one; the old file stays,
with its `Status:` changed.

## Format

**Nygard** — title as a sentence, then `Date` / `Status`, then `Context`,
`Decision`, `Consequences`.

Chosen over MADR because the value here is prose, not comparison tables. Most of
these decisions were forced by a specific state of the world — a dead CoreDNS, a
404 on an image tag, a whitelist that could not match its own hardware — and the
thing worth preserving is that state and the reasoning out of it. MADR's option
matrix is at its best when several candidates were weighed evenly, which is not
what happened in most of these.

Rejected alternatives are mandatory and live as a subsection under `## Decision`,
each with the reason it was rejected. An ADR that only describes what the code
does is worthless; the code already says that. What the code cannot say is what
was tried, what was ruled out, and what got worse as a result.

`## Consequences` names the unpleasant ones too — what became harder, what is now
forbidden, and what remains unverified.

An ADR whose **decision** stops holding is superseded, not edited into shape: a
new ADR, and `Status:` changed on the old one. An ADR whose decision still holds
but whose account of its own consequences turned out to be wrong is **amended**
— the file keeps its number, its `Date` and its status, and gains a
`## Amendment YYYY-MM-DD` section at the end that quotes what it used to say,
says why that was wrong, and names the karr ticket. Each corrected sentence
carries an inline `*(amended YYYY-MM-DD, see below)*` marker, so the reader
meets the correction where the claim is and not only at the bottom of the file.
That boundary is the whole point: a wrong prediction about the consequences is
an amendment, a decision that fell is a supersession, and neither is a silent
rewrite. An ADR is a record — it never gets edited to read as though it had
always said the right thing.

## What belongs here

Decisions that constrain future work: the shape of the system, an invariant, a
rejected class of solution, a deliberate keep. Not local style, not naming, not
single-use code. A decision owned by a sibling distribution (IO::K8s,
Kubernetes::REST, WWW::Hetzner, …) is a ticket on that repository's board, not an
ADR here.

## Index

| # | Title |
|---|---|
| [0001](0001-split-cli-from-in-cluster-controller.md) | Split the ocp CLI from the robocop controller, and keep the controller opt-in |
| [0002](0002-nodes-and-providers-as-crds.md) | Model nodes and providers as CRDs and let the cluster hold node-lifecycle state |
| [0003](0003-one-trigger-neutral-node-state-machine.md) | Drive nodes from one trigger-neutral state machine, arbitrated by a lease |
| [0004](0004-spec-in-git-status-out-of-it.md) | Keep the spec in git and the status out of it *(where the status lives superseded by 0036)* |
| [0005](0005-commit-the-encrypted-files.md) | Commit the encrypted files; gitignore only the decrypted state |
| [0006](0006-two-tier-ssh-keys.md) | Split SSH access into a robo-key and a PIN-protected admin-key |
| [0007](0007-no-kubectl-in-any-code-path.md) | Reach Kubernetes only through Kubernetes::REST and IO::K8s |
| [0008](0008-server-side-apply-and-hash-convergence.md) | Write every resource with Server-Side Apply and converge components by manifest hash |
| [0009](0009-status-only-through-the-status-subresource.md) | Write CR status only through the /status subresource, and record who wrote it |
| [0010](0010-cilium-is-the-whole-network-layer.md) | Let Cilium be the whole network layer |
| [0011](0011-helm-is-never-the-default-path.md) | Keep Helm off the runtime path |
| [0012](0012-support-rke2-and-k3s-as-equals.md) | Support RKE2 and k3s as equals |
| [0013](0013-docker-first-toolchain.md) | Run the toolchain inside Docker |
| [0014](0014-pin-every-artifact-exactly-once.md) | Pin every upstream artifact exactly once, in OCP::Versions |
| [0015](0015-decide-about-gpus-from-the-machine.md) | Decide about GPUs from the machine, not from a model of it |
| [0016](0016-leave-distribution-generated-config-to-the-distribution.md) | Leave distribution-generated config to the distribution; merge, never replace |
| [0017](0017-success-is-a-statement-about-the-cluster.md) | Make the success banner a statement about the cluster, not about the run |
| [0018](0018-what-belongs-on-the-reconcile-path.md) | Admit only drift-capable, idempotent, cheap work into the reconcile path |
| [0019](0019-test-against-the-shipped-client.md) | Test against the shipped client, never against a permissive double |
| [0020](0020-arm64-is-a-first-class-target.md) | Treat arm64 as a first-class target |
| [0021](0021-robocop-polls-instead-of-watching.md) | Keep robocop polling, and hold the watch dependency as dated debt *(superseded by 0029)* |
| [0022](0022-report-the-gap-instead-of-a-second-mechanism.md) | Report the gap instead of building a second mechanism to close it |
| [0023](0023-resolve-share-directory-next-to-running-code.md) | Resolve the share directory next to the running code, and reject overrides that do not point at a directory |
| [0024](0024-register-io-k8s-resource-providers-defensively.md) | Register IO::K8s resource providers defensively, and live with raw YAML where they are absent |
| [0025](0025-pin-perl-baseline-across-image-and-snapshot.md) | Pin the same Perl patch release in image, snapshot and runtime |
| [0026](0026-robocop-is-a-criu-and-tcp-9999-stub-pending-ticket-1.md) | Robocop is a CRIU / TCP-9999 key-injection stub pending ticket k1 *(superseded by 0028)* |
| [0027](0027-one-admin-key-reaches-every-machine.md) | Reach every machine with the admin key, and keep the bootstrap key to dev mode |
| [0028](0028-inject-the-robo-key-in-memory-over-a-port-forward.md) | Inject the robo key into robocop in memory over a port-forward, and make a restart ask for it again |
| [0029](0029-robocop-watches-ocpnode-through-net-async-kubernetes.md) | Trigger robocop's reconcile from an OCPNode watch through Net::Async::Kubernetes |
| [0030](0030-trust-machine-host-keys-on-first-use.md) | Trust a machine's host key on first use, record it in a local known_hosts, and verify it on every later connection |
| [0031](0031-one-place-per-concern.md) | Render errors, reach the cluster and check the ocp.yaml shape in one place each, not per command |
| [0032](0032-ocp-promises-the-install-not-the-operation.md) | Promise a complete cluster from one install, on a fixed stack, on any machine — and watch nothing |
| [0033](0033-an-operator-machine-runs-ocp-on-its-own-identity.md) | Let an operator machine run ocp unattended on its own age identity and its own SSH key |
| [0034](0034-ocp-update-moves-the-distribution.md) | Leave Kubernetes distribution upgrades to a human for now, and make them part of `ocp update` |
| [0035](0035-ship-the-image-not-a-cpan-upload.md) | Ship OCP as its Docker image, and do not upload it to CPAN |
| [0036](0036-cluster-state-lives-in-one-cluster-object.md) | Keep the cluster's state in one custom resource, `OCPCluster ocp-system/cluster`, not in `.ocp/` |
| [0037](0037-refuse-a-cluster-of-another-release.md) | Refuse a cluster of another OCP release, and make `ocp update` the only bridge between releases |
| [0038](0038-robocop-runs-where-ocp-yaml-says.md) | Run robocop only when ocp.yaml asks for it, in the cluster or on a host the operator picks, and trust an external robocop through a Lease it may renew but not create |

## Provenance

0001–0021 are a backfill: the decisions already existed in the code, this
directory did not. The rationale in each was confirmed from the code itself, from
git history, and from the karr board — the tickets carry the verified *why*,
including the alternatives that were tested and refuted. 0022 is the first ADR
written alongside its decision rather than after it.

0023–0025 are also backfills — decisions in the code or the toolchain that
were not yet written down — driven by k63. 0026 is a snapshot, not a
decision: it records what `OCP::Robocop` currently ships (CRIU checkpoint,
TCP-9999 key injection, `sleep(60)` in place of reconciliation) and names
k1 / ticket k1 as the work that supersedes it. 0020 was tightened against
reality in the same pass — the "Where first-class" / "Where not yet" split is
the kind of precision k62 demanded (k10 and k58).

0004 and 0008 were amended on 2026-08-15 under k47 — the first use of the
amendment form described above, and the reason it is written down. Neither
decision moved. What moved was 0008's account of what the manifest hash proves:
k43 found `ocp destroy` leaving `.ocp/deployed.yaml` behind, and the next
apply announcing a registry it had never rolled out. The registry has since
gained the existence check the other three components already had, which makes
0008's old consequence false and shows that 0004 named `.ocp/status.yaml` but
not `.ocp/deployed.yaml`, a file obeying the same rule. Both files carry an
`## Amendment 2026-08-15` section quoting what they used to claim.

0006 was amended on 2026-08-15 under k87. The decision did not move; its
enumeration of where PIN2 is prompted did. Three of the commands it listed as
"do not prompt" did not prompt because they reached for a key that never
existed on the machines in question — the ADR had written breakage down as
policy. `OCP::ClusterKey` makes the same decision apply consistently, so those
commands now prompt where they used to fail. The amendment quotes the old
sentence and separates what was corrected from what was added alongside it (the
point-of-use / once-per-command / no-terminal rules, and the
access-versus-identity distinction under PIN1 that k86 forced).

0027 is the second ADR written alongside its decision rather than after it, and
the first written *ahead* of the code: the maintainer decided on 2026-08-15 to
drop the unencrypted bootstrap key from secure mode, leaving two tiers — robo
for unattended automation, admin behind PIN2 for everything a human does. It is
not a supersession of 0006, and 0006 keeps its status: what 0027 removes was
never 0006's decision but a third credential that accumulated under k85 and
k87 without one. It carries a migration that had to be written down before a
running cluster met it — every existing `provider: ssh` machine holds the
bootstrap public key and must be handed the admin public key *first* — and it
names, as consequences rather than as solved cases, the teardown loop in
`ocp destroy`, the `ocp init` output that still prints the wrong key to paste,
and the absence of any preflight that would make a skipped migration legible.

0030 records the host-key trust model from k168. The model was forced by an
upstream security fix: `Rex::LibSSH` / `Net::LibSSH` 0.004 (CWE-322, snapshot
bump 80f3b36) made libssh refuse unknown host keys. The same pass amended 0004
under k172: `.ocp/known_hosts` is local and not committed, but `ocp destroy`
deliberately leaves it in place, and 0004 now says that these are two separate
classifications.

0031 was written after its decision was built, from records rather than by
reconstruction. Its sources are an approved design
(`docs/superpowers/specs/2026-10-31-one-place-per-concern-design.md`, approved
2026-11-01), the three part plans with their amendments made during execution,
and the k398–k400 commits. It names as the maintainer's only what the design's
"Decided by the maintainer" section names. The other choices were the
orchestrator's, approved with the design. Where a plan was amended during
execution (Part C's accessor wording and its read-around rule), the ADR records
what shipped, not the first draft.

0008 and 0017 were amended on 2026-11-03, under k369 and k285. Neither
decision moved. 0008 named one of the two workloads NFD's manifest runs as its
witness. Since k369 `setup_nfd` also asks for the `nfd-worker` DaemonSet and
reads its image against the pin. A worker deleted by hand is `restored`, and
one whose image was changed in the cluster is re-applied, where before both
were called up to date. The same amendment records the image read that k351
added and 0008 had not written down. 0017's amendment of 2026-10-31 left
NVIDIA and AMD asymmetric, as a provisional call open on k285. An NVIDIA node
without `nvidia.com/gpu` in allocatable is now a failed component, as an AMD
node has been since k251. The call is the main agent's, not the maintainer's.
It rests on a live check on 2026-11-03: OCP's own ClusterPolicy publishes
`nvidia.com/gpu`, so the renamed resources that kept k273 at a warning come
only from settings OCP does not write. The failing direction has not been seen
live, and the amendment says so.

0013 was amended on 2026-11-06 under k405. The decision did not move. Its
account of one consequence did: publishing never runs without explicit
permission. That bullet named the Make targets and `dzil release` and was
false for CI twice. The first time was the day the ADR was written, until
df5b0cf removed the old publish workflow. The second began on 2026-09-18,
when k134's scripts reached `main` with a policy that publishes every push
there. The maintainer then decided that only release tags publish. What counts
as a release tag, the bare-version tag `dzil release` writes, is the main
agent's call, not the maintainer's, and the amendment says so.

0017 was amended again on 2026-11-06, under k336. The decision did not move.
Its account of a pod stuck `Pending` did: nothing judged the node such a pod
waits for. A first control plane that the bootstrap's wait never saw Ready did
not count for the exit code, though a further control plane and a worker had
since k226. The maintainer then decided that a node that never got Ready is a
failure, and so is an NVIDIA or AMD node without its GPU in allocatable. That
makes k285's parity his rule as well. The amendment records one gap as open,
not decided: the reconcile path does not judge control-plane readiness.

0020 was amended on 2026-11-07 under k408. The decision did not move. The
2026-08-17 amendment's "no CI for any architecture" has been stale since
k134's CI reached `main` on 2026-09-18. That CI builds the image on amd64
runners and runs neither the suite nor the reconcile path, so the "NOT yet
first-class" header stands. The published `latest` is still amd64 only, now
CI's push of 2026-11-03.

0022 was amended on 2026-11-07 under k392. The decision did not move. Its
account of how the probe reads the record did. `corefile_host_address` took
the first record anywhere in the Corefile, not the one in the block CoreDNS
answers from. And a `coredns-custom` snippet, which the ADR counted as solved,
was read by neither side. k338 and k348 made both true. The amendment records
what they read, and that `*.override` files are not read.

0016 was amended on 2026-11-26 under k426. The decision did not move. One
name in it did: `_corefile_drop_added_hosts` was a forwarder in
`OCP::Cmd::Apply` that k406 removed because nothing called it. The repair it
named is `OCP::Cmd::Apply::Network::corefile_drop_added_hosts`. The amendment
says so and leaves the old sentence as it was written.

0017 was amended a third time on 2026-11-26, under k417. The decision did
not move. The 2026-11-06 amendment had left one gap open: the reconcile path
did not judge the control planes' readiness. On 2026-11-08 the maintainer
decided that it judges every control plane once, with the bootstrap's proof,
and counts one not seen Ready. Two things the 2026-11-06 amendment said no
longer hold. A first deploy that dies in the registry step over a NotReady
control plane no longer ends `Error: …`: it ends `— APPLY INCOMPLETE` with the
control plane named. The first control plane's OCPNode is no longer `Ready`
regardless of its Node. The amendment also records what that did to robocop.
A `local` control plane's OCPNode, now `Joining`, named an OCPNodeProvider
that does not exist, and robocop's resync marked it `Failed`. k468 reproduced
that and fixed it the same day: robocop no longer loads a provider for a
control plane in `Joining` or `Ready`.

0022 was amended again on 2026-11-26, under k440. The decision did not move.
The 2026-11-07 amendment counted a snippet that maps the name to the control
plane as solved. Since k393 that holds only for a Corefile CoreDNS loads: a
`hosts` plugin doubled in any server block is reported first. The amendment
also says that such a Corefile stops resolving the name only after a CoreDNS
restart, because a reload keeps the previous configuration. k440 brought the
wording in `lib/` in line, and made two server blocks that share a key a
rejected Corefile as well, refused by the writer and reported by the probe.

0022 was amended a third time on 2026-12-10, under k439. The decision did not
move. The 2026-11-07 amendment said that `*.override` files are not read, and
for one purpose that is superseded: the snippets k3s imports inside the root
block are read to count `hosts` plugins in that block, and never to answer
`registry.local`. The maintainer decided that on 2026-11-08 and confirmed the
build on 2026-12-10. The amendment also records where the build departs from
the card's plan: the import is not expanded into the parsed Corefile, where
record lookup would see override records. A separate count does the job.

The product grilling of 2026-12-09 brought one pass under k489, and no
decision of an existing ADR moved in it. Five ADRs were amended where the code
had contradicted them. 0010 no longer counts WireGuard and Hubble among the reasons for Cilium:
OCP enables neither, so pod traffic between nodes is unencrypted unless the
user sets it through `cilium.helm_values`. 0011 names Cilium as the one Helm
release OCP runs. It was one when 0011 was written, through `cilium install`,
and it still is through `Rex::Rancher::Cilium`. 0012 says what "equals" means:
k3s for one control plane, RKE2 for several, and k3s with several planned
under k488. 0002 adds `local` to the provider types. 0004 drops the pin
write-back into `ocp.yaml`, which nothing in `lib/` ever did. These five carry
`## Amendment 2026-12-09`. Two decisions of that day are not built yet: status
moving into a cluster object (k480) and robocop going from auto-enabled to on
request (k482). 0004 (inside its amendment) and 0001 carried only a dated
note on them, and the amendments that retire what they describe came with
those cards: 0004's with k480 (0036), 0001's with k482 (2026-12-10, below). A
note is not an amendment: it says what is decided and that the code does not
do it yet.

0032–0035 record decisions that were in the code, or stated in the grilling,
without an ADR: the product scope, the operator machine (built under k216 in
October 2026, decided 2026-10-01), distribution upgrades (manual today, part
of `ocp update` once k485 lands), and no CPAN upload. 0032 and 0035 rest on
the maintainer's statements of 2026-12-09. Their rejected alternatives follow
from those statements and say that they were not weighed one by one.

0036 was written alongside the decision it records (k480). The maintainer
made that decision in the grilling of 2026-12-09, and 0004's amendment of
the same day noted it as decided but not built. Its rationale comes from
k480's card and from commits 4e12f30 to 138ac9a. The card names three sets
of choices, and 0036 lists each under "Who decided what":

- the maintainer's: the chain, the one object, its content, the writers and
  the reader
- the main agent's: migration, `--keep_status`, the control-plane address
  source, and robocop retrying a failed read
- the state lane's design, accepted by the main agent: kind, fields and the
  three reader states

0004 is superseded in part: the split stands, and where the status lives
does not. 0004 carries a `## Superseded in part 2026-12-09` section and a
status line that points at 0036. 0005, 0008, 0017 and 0030 named
`.ocp/status.yaml` or `.ocp/deployed.yaml` as current. Each carries an
`## Amendment 2026-12-09` pointer to 0036, and none of their decisions moved.

0037 was written alongside its decision (k487), from the card and from the
uncommitted tree that builds it. It keeps two sets of choices apart:

- the maintainer's (grilling, 2026-12-09): no silent change before 1.0, a
  refusal that names the steps, every break in `Changes`, and the plan
  recorded with it: the stamp as the one thing compared, breaks as real data,
  and a newer cluster refused with its image named
- the main agent's (design pass, 2026-12-10, Q1 to Q7): apply refuses an older
  cluster always, no legacy `status.yaml` comparison, destroy refuses only a
  newer cluster with no `--force` override, node add in scope, no environment
  override for dev builds, refusal texts in `OCP::Versions`, and update's
  re-read under the lock

No decision of 0034 or 0036 moved. 0004 carries an `## Amendment 2026-12-10`.
Its 2026-12-09 section said that `ocp version` refuses without a stamp, but it
only ever reported.

0038 was written alongside its decision (k482), from the card and from
commits 1bba6a7 to 3400156. The card records every decision in it as the
maintainer's, dated 2026-12-09/10 without saying which day. The code calls
the release check of an external robocop "Q7 on k482", an answer of the
design pass. 0038 says so where it records that check. Where the card states
a decision without its reason (the removal of an in-cluster robocop, the
frozen bundle format, the external mode itself), 0038 gives what follows from
the code and does not claim it as the maintainer's reason. The same day 0001
gained an `## Amendment 2026-12-10`. Its split and its opt-in stand. The
`hetzner` switch-on and the Deployment as the only place to run are gone, and
"the worker path only ever runs where robocop runs" no longer describes the
present.

Two ADRs carry rationale that could only be reconstructed, and say so inline:
[0010](0010-cilium-is-the-whole-network-layer.md) (the rejection of Istio and
Canal is recorded only as a statement, not in any commit or ticket) and
[0011](0011-helm-is-never-the-default-path.md) (the collisions with Helm are
documented, the original decision is not). Everything else is traceable to a
commit, a ticket, or the code.

Where a decision is only partly verified — the RKE2 arm64 path, the
`gpu.driver: operator` path, the worker path end to end, the lease's 409
collision, the RKE2 half of 0022 — the ADR says so rather than implying a green
test suite proves it. 0020 splits this explicitly into "where first-class
today" and "where not yet", so the verification obligation and the artifact
claim do not get averaged into a smooth-sounding "support".

One area is deliberately absent: how robocop is constructed and reaches its
credentials in-cluster. 0026 names the ticket (k1, "ticket k1" in
upstream language) that will redesign that surface; until it lands, the stub
is the snapshot and the snapshot is not the goal.
