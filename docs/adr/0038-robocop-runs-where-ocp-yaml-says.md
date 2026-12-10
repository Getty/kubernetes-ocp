# 0038. Run robocop only when ocp.yaml asks for it, in the cluster or on a host the operator picks, and trust an external robocop through a Lease it may renew but not create

Date: 2026-12-10
Status: accepted

## Context

Until k482 robocop had one place to run and one way to come on. It ran as the
Deployment `ocp-system/robocop`. `OCP::Config::robocop_enabled` turned it on
for any `hetzner` control plane or worker pool, whether or not `ocp.yaml` said
anything about robocop (ADR 0001).

A robocop in the cluster has a price. It means a Deployment, an image that has
to exist for a control plane's architecture (only amd64 is published), and
Secret `robocop-credentials` holding the robo key and the join token. It also
puts the Hetzner API token into the cluster as Secret
`hetzner-api-token-hetzner`. That last point is why the docs ask for one
Hetzner project per cluster (k489). A cluster that is compromised reaches as
far as the token in it.

Without robocop nothing reconciles a worker while the CLI is not running. The
reconcile lives in `OCP::Node`, and the CLI drives it as well (ADR 0003).
robocop exists for the times when no laptop is open.

The maintainer decided in the product grilling of 2026-12-09 to reverse the
automatic switch-on (the note in ADR 0001). The decisions that came with it are
recorded on k482 as the maintainer's: the default, the two places and the
external mode on 2026-12-09; the removal of an in-cluster robocop when
ocp.yaml says off or external on 2026-12-10, in the session that built it. The
card records the external mode as
decided but does not say why. The costs above are what the code and the docs
show, not a reason the maintainer gave.

A robocop outside the cluster changes the problem of identity. In the cluster,
`OCP::Node` judges a node lease held by `robocop@POD` by looking the Pod up.
When the Pod answers 404, its holder is gone and the lease can be taken over
(k232). An external robocop has no Pod. A Pod lookup for it always answers 404,
and the lease of a live install would be taken.

## Decision

### Where robocop runs

- **robocop is off unless `ocp.yaml` has a `robocop:` block.** A `hetzner`
  provider turns nothing on (0f31c7b). `robocop: true`, `{ run: cluster }` or a
  mapping without `run` mean the Deployment in `ocp-system`, as before.
  `{ run: external }` means a host the operator picks. `robocop: false`,
  `{ enabled: false }` and no block at all mean off. With robocop off, `ocp
  apply` and `ocp node add` drive the workers through `OCP::Node` themselves.
- **`robocop.run` takes `cluster` or `external`, and nothing else** (1bba6a7).
  The plain string `robocop: external` is refused, and the message names the
  mapping. `run: external` together with `security_level: inject` is refused:
  inject hands the key to a robocop pod over a port-forward (ADR 0028), and an
  external robocop has no pod.
- **A cluster that an older OCP turned robocop on for keeps it, with a
  `[WARN]`.** That cluster has no `robocop:` block but does have Deployment
  `ocp-system/robocop`. `OCP::Cmd::Apply::CR::robocop_mode` calls this case
  `legacy`. It is maintained as `run: cluster` would be (Deployment, credentials,
  token Secret), and every `ocp apply` prints one `[WARN]` on STDERR, counted
  for the banner, until the block is written. Nothing is removed. The reason is
  in the code (849ef9c): an apply that dropped the robocop would leave an old
  image running against a newer cluster (k487). A Deployment that cannot be
  read is `unknown`. The robocop step then fails with the cause, and nothing is
  written or removed for robocop.
- **`robocop: false`, `enabled: false` or `run: external` removes an in-cluster
  robocop.** `ocp apply` deletes Deployment `robocop`, Secret
  `robocop-credentials` and Secret `hetzner-api-token-hetzner`, in that order,
  with one STDOUT line each. The dry run says `would remove` instead. The token
  stays in `secrets.yaml`. The card records this as the maintainer's decision
  (in the code: "maintainer decision on k482") without a stated reason. What
  the removal prevents follows from the code: once ocp.yaml says robocop does
  not run in the cluster, nothing maintains the Deployment's image any more, and
  the robo key and the provider token would stay in the cluster for no
  controller.
- **The provider token Secret is written only when robocop runs in the
  cluster** (`cluster` and `legacy`). Otherwise the CLI uses the token in
  `secrets.yaml`, and only for `hetzner-default`, the provider CR that `ocp
  apply` derives from `secrets.yaml`. `OCP::Provider->from_cr` takes the local
  token only when the referenced Secret answers 404. Any other read failure
  dies as before (6dad1f2). A provider added with `ocp provider add` never gets
  the local token. Its token is its own Secret, possibly for another Hetzner
  project. Since k181, `ocp destroy` takes a node's token from that node's
  provider CR and refuses when it has none, instead of reaching for the wrong
  one (1582ab1).
- **`ocp deploy-robocop` refuses** a project with no block, with robocop off or
  with `run: external`, before it touches the cluster, and names the setting to
  change.

### How an external robocop is identified and trusted

- **Holder `robocop-external@HOST`** (the host name from `Sys::Hostname`),
  next to `robocop@POD` in the cluster.
- **A liveness Lease, never a Pod lookup** (cc18ec7). The external robocop
  renews `coordination.k8s.io/v1` Lease `ocp-system/robocop-external` every
  15 s, with a duration of 60 s. `OCP::Node` takes over a node lease held by
  `robocop-external@…` only when that Lease is absent (a 404, read from the
  API error's code and not from its text) or stale (`renewTime` plus
  `leaseDurationSeconds` is in the past). A failed read, or a Lease whose
  times cannot be parsed, counts as alive. The comment in `OCP::Node` gives the
  reason: taking over the lease of a live install is the one outcome this must
  never produce, and waiting out the TTL is the cost of not knowing.
- **robocop starts no reconcile unless it renewed the Lease in the last 30 s**
  (`live`: half the duration). One renewal may fail before robocop stops
  starting new work. `OCP::Node` takes a lease over only after the whole 60 s,
  so a robocop that cannot renew stops starting new work before anyone else may
  take its nodes.
- **The external ServiceAccount may not create Leases** (09e8225). Its Role
  grants `get` and `update` on `leases`, limited to `resourceNames:
  [robocop-external]`. Kubernetes RBAC cannot limit `create` to a name, so a
  create grant would let that token make any Lease in `ocp-system`. One of
  those is the `ocp-run` cluster lock (k481). So `ocp robocop bundle` creates
  the liveness Lease with the admin kubeconfig. `t/55-robocop-rbac.t` checks
  that no rule creates leases and that every leases grant names its resource.
  The rest of the external role is narrower than the in-cluster one: Secret
  `get` only in `ocp-system`, OCPNodeProviders and the cluster object read
  only.
  2026-12-10: k497 gave the in-cluster role the same Secret grant (`get`,
  only in `ocp-system`), so that is no longer a difference. k499 cut the
  external role to the calls bundle mode makes: no OCPNode `create`,
  OCPNodeProviders and the cluster object `get` only, core Nodes without
  `watch` and `update`. `t/55-robocop-rbac.t` holds it to exactly these verbs.

### The bundle

- **`ocp robocop bundle` hands an external robocop everything it needs, in
  one file** (21eeb90). It works only with `run: external`. It takes the
  cluster lock and refuses a cluster of another release, as `ocp apply` does
  (ADR 0037). It applies `share/robocop/external/rbac.yaml`, creates the
  liveness Lease, and writes one JSON document.
- **Format v1, frozen** (the card, and the comments in `OCP::Robocop::Controller`
  and `OCP::Cmd::Robocop::Bundle`). The keys are `kind` `ocp-robocop-bundle`,
  `version` 1, `cluster`, `ocpRelease`, `image`, `namespace`, `kubeconfig`
  (ServiceAccount `robocop-external`, with the cluster CA), `serverUrl`,
  `rke2Token`, `roboSshKey`, and `providers.NAME.token`. An unknown kind or
  version is refused, and so is a missing key, with the key named. Extra keys
  are ignored. A bundle readable by group or others gets a warning. The bundle
  is the only source: robocop refuses the environment variables of the
  in-cluster mode when they are set next to it, so no value can come from two
  places.
- **Written mode 0600 to `.ocp/robocop-bundle.json`**, never over an existing
  file without `--force`. `--output PATH` and `--output -` are allowed, and
  `--output -` is refused at a terminal. `.ocp/` is gitignored (ADR 0005), and
  the bundle holds the provider token, the robo key, the join token and a
  ServiceAccount token in clear text. There is no `--provider` flag and no
  `--rotate`: to revoke the bundle, delete Secret `robocop-external-token` and
  run the command again.
- **An external robocop refuses a cluster of another OCP release**, and it
  takes the distribution and pod CIDR from `OCPCluster ocp-system/cluster`
  (`spec.distribution`, `spec.podCidr`, added in d396328 and 541f33d). With no
  cluster object it does not start, because it does not guess the
  distribution. An in-cluster robocop is rolled to the release of the CLI on
  every `ocp apply`. An external robocop is rolled by nothing, so it checks the
  release itself (ADR 0037). The code marks the release check as "Q7 on k482",
  an answer of the design pass. The card lists it among the maintainer's
  decisions.

### Alternatives rejected

- **Keep the `hetzner` switch-on.** robocop and the provider token then come
  into the cluster without being asked for, on every Hetzner cluster.
- **Switch a legacy robocop off silently.** The Deployment of an older release
  would keep running, with an image no apply maintains any more (k487). Removing
  it silently would turn off worker automation the operator relies on.
- **Judge an external robocop by a Pod lookup.** It has no Pod. The 404 would
  take over the lease of a live install.
- **Treat an unreadable liveness Lease as gone.** A blip in the API server
  would then hand a live install to a second driver.
- **Give the external ServiceAccount `create` on leases.** That cannot be
  limited to one name, and the token could create the cluster lock.
- **Pass the external robocop's settings as separate environment variables.**
  A value could then come from two places. The bundle is one source with a
  versioned format.
- **Put distribution and pod CIDR into the bundle.** The cluster object
  already mirrors `ocp.yaml` (ADR 0036), and a bundle cut before a change would
  carry a stale value.

## Consequences

- **Breaking for every Hetzner cluster.** A new one has no robocop unless
  asked for, so its workers come up only while a CLI runs. An existing one
  keeps its robocop and gets a `[WARN]` on every apply until the block is
  written. `Changes` lists this as `Breaking:`.
- **With robocop off, the join token lives only on the first control plane**,
  in its `config.yaml`. The CLI reads it over SSH when it needs it. Secret
  `robocop-credentials` used to hold a second copy, and that copy is gone.
  Losing police1 means no further control plane can join and no restore is
  possible. k501 (open) stores the token in `secrets.yaml`.
  2026-12-10: k501 stores it in `secrets.yaml`.
- **An external robocop is outside OCP's reach.** After `ocp update` it
  refuses the cluster and has to be restarted with the new image and a new
  bundle. `ocp keys secure` cannot reach it either: it rolls no Secret and
  prints a `[WARN]` to cut a new bundle (59692a3). Nothing restarts it, and
  nothing tells the CLI it is still running the old robo key.
- **The bundle is a secret file outside the encrypted project files.** OCP
  writes it 0600 into a gitignored directory. After that, keeping it safe is up
  to the operator. A group- or world-readable bundle only gets a warning.
- **`ocp node add` and `OCP::Node` read the same Lease to different ends.** To
  node add, an absent or unreadable Lease means "not fresh", and it drives the
  node from the CLI. To `OCP::Node`, an unreadable Lease means "alive", and it
  does not take over a node that robocop holds. So the CLI may start work while
  it does not know whether robocop is alive, but it cannot take a node away
  from robocop. Node add parses the lease time with its own copy of
  `OCP::Node`'s private helper. Making it one shared helper is on k482's list
  of follow-ups, with no card yet.
- **The external role still grants more than bundle mode uses** (k499).
  The in-cluster role still reads Secrets cluster-wide (k497).
  2026-12-10: closed by k499 (the external role grants only the verbs bundle
  mode uses) and k497 (the in-cluster role reads Secrets with `get` only, in
  a Role in `ocp-system`).
- **Verified against fakes only** (`t/482-*`, `t/55-robocop-rbac.t`,
  `make test`). The external-mode run in the lab has not happened yet (k479).
  That run cuts a bundle, starts robocop outside, joins a worker through it,
  and has the liveness Lease taken over after robocop stops. Until then the
  takeover has been seen only in tests.

Related: [ADR 0001](0001-split-cli-from-in-cluster-controller.md) (the split,
amended 2026-12-10), [ADR 0003](0003-one-trigger-neutral-node-state-machine.md)
(the lease this builds on), [ADR 0028](0028-inject-the-robo-key-in-memory-over-a-port-forward.md)
(inject, refused with `run: external`), [ADR 0036](0036-cluster-state-lives-in-one-cluster-object.md)
(the cluster object an external robocop reads), [ADR 0037](0037-refuse-a-cluster-of-another-release.md)
(the release check).
