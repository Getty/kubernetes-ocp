# OCP — Omni Control Plane

![OCP — Omni Control Plane: come quietly, or there will be reconciliation](assets/github.jpg)

**One command, one config file, a complete Kubernetes cluster.**

OCP is a CLI that builds and looks after Kubernetes clusters — on Hetzner Cloud
servers it creates for you, or on machines you already own. You describe the
cluster you want in one YAML file; `ocp apply` makes it real, and keeps it
that way.

It is not a wrapper that leaves you with a bare cluster and a reading list.
What comes up is a cluster you can put a workload on: networking, ingress,
certificates, an image registry and — if there is an NVIDIA card in the machine
— the whole GPU stack, all at versions this release has pinned and tested
together.

There are two pieces. **`ocp`** is what you run from your laptop or CI: it
bootstraps the control plane and reconciles the cluster. **`robocop`** is a
small controller that manages worker nodes, so nodes can come and go while your
laptop is closed. It is off unless `ocp.yaml` has a `robocop:` block: it runs
in the cluster (`robocop: true`), or on a host you pick (`robocop: { run:
external }`, see [robocop](docs/robocop.md)).

This README takes you from nothing to a running cluster and back, with
copy-paste commands. You do not have to study RKE2 or Cilium to install the
cluster. OCP does no monitoring, and it does not replace Kubernetes knowledge:
running workloads on the cluster and debugging them is still yours.

---

## What you get

`ocp apply` installs all of this, in this order, because each piece depends on
the one before it:

| | Component | What it is for |
|---|---|---|
| **1** | **RKE2** (or K3s) | The Kubernetes distribution itself. Pinned version, not "whatever is newest". RKE2 is the default and the choice for a live cluster; K3s is the alternative for a small or dev setup and runs one control plane. Several control planes need RKE2. |
| **2** | **Registry cache + local registry** | `ocp-cache` pulls through to docker.io so image pulls stop hammering the internet; `ocp-registry` is an in-cluster store for your own images. CoreDNS is patched so `registry.local` resolves; a `coredns-custom` snippet of your own for that name on K3s is respected and reported if it points elsewhere, but OCP does not maintain it. Comes up first — everything else pulls through it. |
| **3** | **Node Feature Discovery** | Labels each node with what the hardware actually is. Always installed; the GPU step reads its labels. |
| **4** | **NVIDIA GPU stack** | GPU Operator, container toolkit, device plugin and DCGM exporter — installed **only** when NFD reports an NVIDIA card. No card, no GPU pods, no noise. |
| **5** | **cert-manager** | Issues TLS certificates. Self-signed out of the box; add `ssl.email` to `ocp.yaml` and you get Let's Encrypt issuers too. |
| **6** | **Cilium** | The entire network layer: eBPF CNI, kube-proxy *replaced* (not supplemented), Gateway API for ingress, and LB-IPAM to hand out LoadBalancer IPs. Installed as a Helm release, because upstream offers nothing else; Helm is used nowhere else. Pod traffic between nodes is not encrypted by OCP; if you need that, set it through `cilium.helm_values` in `ocp.yaml` (OCP does not test it). |
| **7** | **CRDs + `robocop`** | `OCPNode` and `OCPNodeProvider` resources. With a `robocop:` block, also the controller that reconciles them, so the cluster can grow and shrink on its own; without one, the CLI does that work. |

At the end, `ocp apply` does not just report that its own steps finished. It
asks the cluster whether it is actually healthy and tells you the truth either
way.

## What OCP takes care of

The things you would otherwise have to remember yourself:

- **Every version is pinned, exactly once.** Kubernetes, Cilium, the Gateway
  API CRD bundle, cert-manager, every GPU component. `ocp version` prints the
  set in effect. Components that must move together (Cilium and its Gateway API
  CRDs, for instance) are pinned together.
- **It notices when reality drifts.** `ocp status` compares the running cluster
  against your spec and the pinned versions, and says what diverged. `ocp
  update` closes the gap for what can be fixed in place. A Kubernetes
  (RKE2/K3s) version upgrade is not one of those: it is manual today, and
  `ocp update` only reports it.
- **Your spec lives in git; the cluster's status does not.** `ocp.yaml` is what
  you want. What *is* gets read back from the cluster, never cached into your
  config behind your back.
- **Secrets are encrypted and meant to be committed.** Keys, tokens and
  kubeconfig are age/SOPS-encrypted in the project directory. You commit them.
  Two PINs stand in front — see [the security model](docs/security.md).
- **Re-running is safe.** `ocp apply` is idempotent. Run it again after editing
  `ocp.yaml`, or when you are not sure what state something is in.
- **No `kubectl` anywhere in OCP.** Every Kubernetes call goes through the Perl
  API client. `kubectl` ships in the image purely so *you* can poke around.

---

## Before you start

You need three things.

**1. Docker.** OCP's toolchain is Docker-first. The image bundles everything —
Perl, every CPAN dependency, and `kubectl` for manual debugging. There is
nothing else to install.

**2. Somewhere to put a cluster.** Either:

- a **Hetzner Cloud API token** — Hetzner Cloud console → your project →
  Security → API tokens. OCP creates and destroys the servers for you. The
  token is also stored in the cluster as a Kubernetes Secret when robocop runs
  in the cluster, readable by any cluster admin: use one Hetzner project per
  cluster
  ([details](docs/security.md#the-hetzner-api-token-in-the-cluster)); or
- **a server you can SSH into as root** — bare metal, a VM, or your own
  laptop. OCP installs Kubernetes onto it but never creates or deletes the
  machine itself.

**3. An empty directory.** Everything OCP writes — `ocp.yaml`, encrypted keys,
local state — lives there, and it becomes a git repository:

```bash
mkdir mycluster && cd mycluster
```

> **Note:** OCP is deliberately not published on CPAN. `cpanm OCP` will not
> find it. Use the Docker image, or a git checkout for
> [development](docs/development.md).

---

## Step 1 — Make `ocp` a command

Everything below is one Docker container run with your project directory
mounted at `/ocp`. Rather than typing that every time, set an alias for your
shell session:

**Linux:**

```bash
alias ocp='docker run --rm -it --net=host -v $(pwd):/ocp \
  -v ~/.ssh:/home/ocp/.ssh:ro \
  -e TZ=${TZ:-$(cat /etc/timezone 2>/dev/null || echo UTC)} -e LANG \
  -e OCP_LOCK_HOLDER="$USER@$(hostname)" \
  raudssus/ocp'
```

**macOS / Windows:**

```bash
alias ocp='docker run --rm -it -v $(pwd):/ocp \
  -v ~/.ssh:/home/ocp/.ssh:ro \
  -e OCP_LOCK_HOLDER="$USER@$(hostname)" raudssus/ocp'
```

What each part is doing, so you can adjust it with confidence:

| Flag | Why |
|---|---|
| `-v $(pwd):/ocp` | Your project directory. The alias uses `$(pwd)` at *call* time, so `ocp` always acts on the directory you are standing in. |
| `-v ~/.ssh:...:ro` | Read-only, so commands can reach an `ssh`/`local` provider host. Not needed for a pure Hetzner cluster. |
| `--net=host` (Linux) | Lets the container reach your host's own localhost — needed for `--provider local`. On macOS and Windows, `host.docker.internal` handles this without the flag. |
| `-e TZ` / `-e LANG` | So the cluster gets your timezone and locale rather than the container's. |
| `-e OCP_LOCK_HOLDER` | The name `ocp apply`, `update`, `destroy`, `robocop bundle`, `node add`, `node rm`, `deploy-robocop` and `deploy-image` put on the cluster-wide lock, so a second operator is told who is working. Without it the lock names the container (`ocp@<container id>`). |
| `--rm -it` | Throw the container away afterwards; keep an interactive terminal for the PIN prompts. |

Check that it works:

```bash
ocp --help
```

To make it permanent, put the alias in your `~/.bashrc` or `~/.zshrc`.
`latest` is the newest release; to pin one, use its version as the tag:
`raudssus/ocp:0.001`.

The same image is also published to GitHub's registry, built from the same
release tag. The rest of this guide uses the Docker Hub name:

```bash
docker pull raudssus/ocp                    # Docker Hub — the default
docker pull ghcr.io/getty/kubernetes-ocp    # GitHub Container Registry
```

## Step 2 — Create your project

```bash
ocp init --hetzner
```

This asks for your Hetzner API token, then lets you pick a location and server
type from Hetzner's live catalogue (pressing Enter keeps a sensible default).
It also asks where robocop runs: `none` (the default), `cluster` or `external`.
`ocp init --robocop none|cluster|external` answers that without the question.
Then it asks you to choose **PIN1** and **PIN2** — two separate PINs, and it is
worth understanding what they protect before you invent them:
[the security model](docs/security.md). Short version: PIN1 unlocks the
project, PIN2 unlocks SSH access to your machines. Neither can be recovered.

When it finishes, the directory contains:

```
ocp.yaml            your cluster spec — commit this
keys.yaml           SSH keys, encrypted — commit this
secrets.yaml        API token, encrypted — commit this
age.key.enc         the master key, PIN1-protected — commit this
.ocp/               local cache and state — gitignored, never commit
```

Using your own server instead of Hetzner:

```bash
ocp init --provider ssh --host yourserver.example.com
ocp init --provider local                            # this very machine
```

Both need OCP's admin public key in the target's `authorized_keys`. Print it
with `ocp keys authorized-keys --purpose admin`. A worker you add over SSH needs
the robo key as well, because robocop joins and tears it down with that one:
`ocp keys authorized-keys` prints both. No `--hetzner` and no `--provider` gives
you the same `ocp.yaml` offline, with a reminder to add a token before you
deploy.

## Step 3 — Look at `ocp.yaml`

```bash
vim ocp.yaml
```

The generated file is already valid and deployable as-is, so this step is
optional — but it is the file the whole tool revolves around, so it is worth
thirty seconds. Confirm the cluster `name`, the distribution (`rke2` or `k3s`),
and the control plane's size and location.

Two things that catch people out:

- **Keys are snake_case only.** `control_planes`, not `controlPlanes`. There is
  no aliasing — a misspelled key is silently ignored, not corrected.
- **An empty `version:` means OCP's pinned version**, not "latest upstream".
  That is the point: you get the combination that was tested together.

Every field is documented in the [`ocp.yaml` reference](docs/configuration.md).

## Step 4 — Deploy

```bash
ocp apply
```

> **This creates real, billed servers** (or installs Kubernetes onto the server
> you named). Only run it in a project you actually intend to deploy.

In secure mode this prompts once for **PIN2** — bringing up a control plane
always needs the admin key. Then it works through the list from
[What you get](#what-you-get), narrating each step as it goes. **Expect several
minutes**; most of it is waiting for the machine to boot and for images to pull
the first time.

At the end you get a health verdict about the *cluster*, not about the run: if
CoreDNS is crash-looping, `ocp apply` says so and exits non-zero, even though
every one of its own steps succeeded.

Something went wrong? Run it again. `ocp apply` is idempotent and picks up
where reality actually is.

## Step 5 — See what you got

```bash
ocp status
```

Prints your spec summary, the live node table (name, Ready/NotReady, roles,
kubelet version, IP), the GPUs each node can hand out (allocatable, with a stale
capacity beside it) if there are any, and a drift report if the
running cluster has diverged from `ocp.yaml` or the pinned versions.

A Hetzner node whose server is gone at the provider, deleted in the Hetzner
console or by another tool, shows up under `=== Missing servers ===`, with the
ways out: `ocp node rebuild NAME` where that takes the node, and `ocp node rm
NAME`, after which `ocp apply` builds a worker of `ocp.yaml`'s pools again and
`ocp node add` a control plane. OCP cannot build the first control plane again
yet, and `ocp node rm` refuses it. Nothing watches for a vanished server on its
own, and `ocp status` only reports it. A lookup that failed is a `WARNING` on
STDERR and never reported as missing. In `ocp status --json` it is the `missing_servers` list.

`ocp status --json` prints the same facts as one canonical JSON object
(sorted keys, no timestamps) on STDOUT, diagnostics on STDERR, so two runs can
be compared byte for byte. `ocp health [--json]` scans all pods once (no
waiting) and lists the critical / warning / starting ones; it exits 1 when a
`kube-system` pod is broken.

This command is read-only. It never prompts for a PIN, opens no SSH connection
and changes nothing — so it is always safe to run.

## Step 6 — Get a kubeconfig

```bash
ocp kubeconfig -e
```

Merges the cluster's credentials into `$KUBECONFIG` (first path) or
`~/.kube/config`, keeps any other clusters already in there, and backs up the
previous file.

> **Careful with the alias:** run inside the container, this merges into the
> *container's* home directory, which disappears the moment the command exits.
> To get the kubeconfig onto your actual machine, print it to STDOUT instead:
>
> ```bash
> ocp kubeconfig > ~/.kube/config
> ```

### Read-only access for someone else

```bash
ocp kubeconfig --readonly [--name NAME] > readonly.yaml   # default NAME: leitstand
ocp kubeconfig --readonly --revoke --name NAME            # take it back
```

Creates a ServiceAccount `ocp-readonly-NAME` in `ocp-system` (ClusterRole
`view` plus get/list/watch on Nodes, OCPNodes and OCPNodeProviders) and prints a
kubeconfig with its token to STDOUT. The recipient needs no SSH and not the
encrypted admin kubeconfig. The token is a secret; it is read-only (`view` has
no Secrets), nothing is stored in the project, and a repeated call returns the
same token. `--revoke` deletes the token, bindings and account; the shared
ClusterRole `ocp-readonly` stays.

Now your own tools can talk to the cluster:

```bash
kubectl get nodes
```

## Step 7 — Run something on it

There is a complete example in [`eg/simple-webserver.yaml`](eg/simple-webserver.yaml)
— an nginx Deployment, a Service, and an `HTTPRoute` that publishes it through
the Cilium Gateway:

```bash
kubectl apply -f eg/simple-webserver.yaml
kubectl get pods
```

Then open `http://<your-node-ip>/` in a browser. If you see "It works!", your
CNI, your Gateway and your image pulls are all working — which is most of the
cluster proven in one shot.

More examples in [`eg/`](eg/), including HTTPS with Let's Encrypt.

## Step 8 — Add a worker node

Your control plane can run workloads on its own, but a real cluster grows.
Adding a node does not involve editing `ocp.yaml`:

```bash
ocp node add worker-1 --role worker --server-type cpx22
```

`--server-type` is the Hetzner machine the node gets; `cpx22` is what `ocp init`
gives the control plane. A Hetzner worker has no default type: without the
flag, and unless its provider names one (`ocp provider add --server-type`),
the node goes `Failed` with a line that says what to add, and no server is
created. ssh and local nodes take no server type, so leave it off there.

This writes an `OCPNode` custom resource and then waits, printing each phase as
the node passes through it: the machine is created, Kubernetes is installed, it
joins, it goes Ready. On Hetzner that is a few minutes. If `robocop` is running
(in the cluster, or outside it with a current liveness Lease) it does the work
and the command just watches; if not, the CLI drives it directly (and prompts
once for PIN2, since it needs SSH to the new machine). With the default,
robocop off, the CLI drives it.

Check the result:

```bash
ocp node ls
```

Columns: NAME, ROLE, PHASE, PROVIDER, IP, AGE.

For scripts, `ocp node ls --json` prints the inventory as canonical JSON
(name, role, pool, host, address, publicIP, phase, labels, GPU count,
container runtime, kubelet, OS, kernel). It reads the Kubernetes API, plus
`ocp.yaml` for the pool names. `pool` is the named `workers:` pool that
produced the node. It is `null` for a control plane, for a worker that
`ocp node add` created under its own name, and when there is no readable
`ocp.yaml`. An `ocp.internal/pool` annotation on the OCPNode takes precedence,
but OCP never writes one. When the nodes cannot be listed (the cluster API
does not answer or answers with an error) it prints `{"error": "..."}` instead
of the array and exits 1, as `ocp status --json` and `ocp health --json` do.

Useful variations:

```bash
ocp node add gpu-1 --role worker --provider hetzner-default --server-type TYPE --gpu
ocp node add ssh-1 --role worker --provider ssh-default --host 10.0.0.5
ocp node add worker-2 --role worker --server-type cpx22 --nowait   # write the CR, don't wait
```

With `--gpu`, the command also makes sure of the GPU Operator once the node is
Ready (the same check `ocp apply` runs), so a GPU worker added after the last
apply gets `nvidia.com/gpu` without another `ocp apply`. With `--nowait` it
cannot wait for that and tells you to run `ocp apply` instead.

Note that `--provider` takes the **name** of a provider resource
(`hetzner-default`), not a provider type (`hetzner`). `ocp provider ls` lists
what exists. With only one provider you can leave the flag off entirely.

> **`workers:` in `ocp.yaml` is input, not state.** It seeds the node
> resources on the *first* `ocp apply` and is never read again. After that,
> nodes are managed here, with `ocp node`.

## Step 9 — Remove a node

```bash
ocp node rm worker-1
```

This is a real teardown, in order and without shortcuts: the node is marked
`Terminating`, cordoned in Kubernetes, the provider's server is deleted, the
Kubernetes node object is removed, and finally the custom resource goes.

Get the name wrong and nothing happens — it refuses and lists the names that
do exist:

```
Unknown node 'wroker-1'.
Available: cp-lab, otho-gpu, worker-1
```

The first control plane (`police1`, or the node name of an `ssh` first control
plane's host) is refused, changing nothing, `--keep-machine` or not: every node
joins the cluster through it, OCP reaches the cluster API at its address, and
no OCP command can build it again yet. Any other control plane is removed like
a worker.

### Build a node again

```bash
ocp node rebuild worker-1
ocp node rebuild worker-1 --yes   # delete a Hetzner server that still stands, without asking
```

For a node whose machine is gone or broken. Nothing watches for that, not even
`robocop`: you say so. A `Ready` or a `Failed` node is put back to `Pending` and
built again the way `ocp node add` builds it: by `robocop` when one runs, else
by the command itself, which then waits for `Ready`. Back to `Pending` deletes
the node's Kubernetes Node object and clears what the old machine left in the
node's status, its pinned SSH host keys included, so the new machine is trusted
on first use. The node is not drained.

A Hetzner server that still stands is deleted first, with everything on it, and
a new one is created. That is asked at the terminal; `--yes` answers it from a
script, and without either the command deletes nothing and exits 1. A server
that is already gone is simply created again. An `ssh` or `local` node is
installed again on the same host.

It refuses, changing nothing: the first control plane (every node joins through
it), a control plane while no other control plane is `Ready`, and an
observational node, one `ocp apply` only records because it joined outside OCP.
Any other control plane is rebuilt as a rejoin.

`ocp status` names the Hetzner nodes whose server no longer exists at the
provider (see [Step 5](#step-5--see-what-you-got)), and the line says whether
`ocp node rebuild` takes that node.

## Step 10 — Tear it down

```bash
ocp destroy
```

> **This deletes the real servers this project created** (or uninstalls
> Kubernetes from an `ssh`/`local` host). It asks first, at the terminal;
> from a script or a pipe it refuses unless you pass `--force`, which also
> skips the question. Never point this at a cluster you still need.

If destroy has to leave something standing, it says what on STDERR and exits
1 instead of printing "Cluster destroyed.".

`ocp apply` and `ocp destroy` are the only two commands in this guide that
touch paid infrastructure or a live install. Everything else is safe to run
while you are finding your way around.

---

## What else you can do

**Update components to the versions this release pins:**

```bash
ocp status              # what has drifted, and how much of it is fixable
ocp update --dry-run    # preview the changes
ocp update              # apply them
```

**SSH into a node,** with the key it already trusts:

```bash
ocp ssh --node police1
```

**Register another provider** without editing `ocp.yaml`:

```bash
ocp provider add --name hetzner-fsn1 --type hetzner --token-file token.txt --default
ocp provider ls
```

**Print the public keys a machine needs** — this is how you authorise OCP on a
machine you own. A control plane needs the admin key, an SSH worker the admin
and the robo key. Only the keys go to STDOUT, so it pipes cleanly:

```bash
ocp keys authorized-keys | ssh root@yourworker 'cat >> ~/.ssh/authorized_keys'
ocp keys authorized-keys --purpose admin | ssh root@yourserver 'cat >> ~/.ssh/authorized_keys'
```

**Put the PIN2 layer back on an admin key that was stored without it** (an
older `ocp init` or `ocp keys secure` with a PIN2 of `"0"` stored it under PIN1
alone). `ocp keys add-pin2` asks a new PIN2 twice and re-encrypts the same key
under both layers, so no machine needs anything. When every admin key has its
PIN2 layer it changes nothing; without a terminal (or `--pins-stdin`) it
refuses. Commit `keys.yaml` afterwards:

```bash
ocp keys add-pin2
```

**Let another machine run `ocp apply` unattended** (a Leitstand) — it brings
its own age identity and SSH key, and only the public halves enter the project:

```bash
ocp keys operator add --name leitstand --ssh-pubkey leitstand.pub --age age1...
# on the Leitstand: no PIN1, no PIN2
SOPS_AGE_KEY_FILE=~/.config/ocp/age.key OCP_OPERATOR_KEY=~/.ssh/ocp_leitstand ocp apply
ocp keys operator rm leitstand   # off every machine, out of keys.yaml and .sops.yaml
```

OCP reads `SOPS_AGE_KEY_FILE` the way sops does. Set globally in your shell for
other sops projects, it makes OCP refuse this one ("does not belong to this
project"); unset it for `ocp`.

**Deploy or roll out `robocop`:**

```bash
ocp deploy-robocop            # deploy the controller and its CRDs (robocop: true only)
ocp deploy-image --tag v1.2.3 # new controller image, without a full apply
ocp robocop bundle            # robocop: { run: external }: the file it starts from
```

An OCPNode or OCPNodeProvider CRD that a newer `ocp` installed stays as it is
(`[skip]`), as with `ocp apply`; a CRD that cannot be read stops the command
with its cause.

**See every version in play:**

```bash
ocp version
```

## What OCP can't do yet

Stated plainly, so nothing surprises you halfway through:

- **Several control planes share one API name only if you keep it.**
  `ocp apply` bootstraps all of them (embedded-etcd join: the first as
  cluster-init, the rest joining as servers), and every control plane's
  address is in every control plane's TLS SANs — so etcd quorum survives one
  going down. `api_endpoint` in `ocp.yaml` names the endpoint clients use and
  puts it in the certificates and `kubeconfig.yaml`, but OCP creates no load
  balancer, VIP or DNS record: pointing the name at the control planes is
  yours. Without it, the kubeconfig names the first control plane. Joins
  always go to the first control plane, and a running cluster's certificates
  get a newly added name only by the manual rotation `ocp apply` reports.
- **k3s runs one control plane.** Several control planes with k3s are planned,
  not built: configure more than one and `ocp apply` prints a loud warning and
  bootstraps only the first.
- **No backup that leaves the machine.** RKE2 keeps its own scheduled etcd
  snapshots on each control plane's disk (its default: every 12 hours, five
  kept); OCP changes nothing about that, copies none of them off the machine and
  has no restore yet. A K3s cluster from OCP runs without etcd and has no such
  snapshots. Several control planes protect against a dead server, not against
  a mistake.
- **A Kubernetes version upgrade is manual.** `ocp update` only reports it.
- **`robocop.security_level: inject` does not survive a pod restart.** The
  key lives only in robocop's memory; after a restart robocop is not Ready
  and holds back the OCPNodes that need SSH until you run `ocp inject-key`
  again. Use `secret` or `secret_approved` if workers must come up unattended.
- **Moving a dev-mode project to secure mode needs every machine reachable.**
  `ocp keys secure` puts the new keys on each machine over the bootstrap key
  and only switches once the admin key works on all of them; a host that
  fails is named and the project stays in dev mode until a re-run gets it.
- **Not on CPAN, ever.** This distribution builds with `no_cpan = 1`. Docker
  image or git checkout.

### Planned, not built

Decided, but none of this exists yet: `ocp snapshot` and `ocp restore`, and an
RKE2 upgrade through `ocp update`.

## Where to read more

| Document | What is in it |
|---|---|
| [`ocp.yaml` reference](docs/configuration.md) | Every configuration field, provider modes, version pinning |
| [Security model](docs/security.md) | PIN1/PIN2, the key layout, what belongs in git, what losing a PIN costs |
| [robocop](docs/robocop.md) | The in-cluster controller, and how credentials reach it |
| [Developing OCP](docs/development.md) | Build, test, the live smoke run (incl. the worker path), the Docker-first toolchain, CI, releasing |
| [Architecture decisions](docs/adr/) | Why OCP is shaped the way it is, one decision per file |

## Links

- **Repository:** https://github.com/Getty/kubernetes-ocp
- **Container image:** `raudssus/ocp`
  ([Docker Hub](https://hub.docker.com/r/raudssus/ocp)), mirrored to
  `ghcr.io/getty/kubernetes-ocp`
- **License:** Perl 5
