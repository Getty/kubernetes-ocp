# robocop — the worker controller

`robocop` reconciles worker `OCPNode` custom resources: it provisions the
machine, installs Kubernetes on it, and joins it to the cluster. It is the
half of OCP that keeps working when your laptop is closed. It runs in the
cluster, in the `ocp-system` namespace, or outside it on a host you pick.

`ocp` (the CLI) bootstraps control planes. `robocop` manages workers. Neither
does the other's job.

## Where robocop runs

robocop is **off unless `ocp.yaml` has a `robocop:` block**. A Hetzner provider
no longer turns it on.

| `ocp.yaml` | robocop |
|---|---|
| no `robocop:` block | off |
| `robocop: false`, `robocop: { enabled: false }` | off |
| `robocop: true`, `robocop: { run: cluster }` | in the cluster |
| `robocop: { run: external }` | on a host you pick |

A mapping without `run` (`{ image: ... }`, `{ enabled: true }`) means the
cluster.

```yaml
robocop: true                    # in the cluster
```

```yaml
robocop:
  run: external                  # outside: see "Running it outside the cluster"
```

`robocop:` takes only `true` or `false` (`1` and `0` too, as a spec written
from Perl spells them), or a mapping of `enabled`, `security_level`, `image`
and `run`. Anything else is refused, with the line `robocop: must be true,
false or a mapping (enabled, security_level, image, run), not '...'`. That
includes a string such as `no`, `off` or `yes`: YAML::XS reads only a bare
`true` and `false` as booleans, and Perl calls the string `no` true, so it
would have turned robocop on. For a string that spells a boolean the line ends
with the fix (`; write robocop: false`). `robocop: external` as a plain string
is refused too, with the fix `write robocop: { run: external }`. Inside the
mapping, `enabled` takes the same true or false, `run` takes `cluster` or
`external`, and a key other than those four is refused.

`run: external` with `security_level: inject` is refused: inject hands the key
to a robocop pod in the cluster, and an external robocop has none. Use
`secret` or `secret_approved`, or `run: cluster`.

### With robocop off

`ocp apply` and `ocp node add` drive the worker reconciliation themselves from
the CLI. Same state machine, different driver. Nothing runs in the cluster
when your laptop is closed.

The join token for new nodes is in `secrets.yaml` (`join_token`, k501), and
the CLI reads it from there. Only a project whose `secrets.yaml` has none yet
reads it over SSH from the first control plane. `ocp apply` stores it. See
[the join token](security.md#the-join-token).

### A cluster from an older OCP

Older OCP turned robocop on for a Hetzner provider. When `ocp.yaml` has no
`robocop:` block and that robocop's Deployment is in the cluster, `ocp apply`
keeps it and prints a `[WARN]` on STDERR on every run, until you write the
block: `robocop: true` to keep it, `robocop: { run: external }` to move it out.
Nothing is removed.

### Switching robocop off or out

When robocop is off (`false` or `enabled: false`) or external, and robocop is
still in the cluster, `ocp apply` removes it: the Deployment `robocop`, the
Secret `robocop-credentials` and the Secret `hetzner-api-token-hetzner`, all in
`ocp-system`, one line each. It removes nothing else. `ocp apply --dry-run`
says `would remove` instead. The Hetzner token stays in `secrets.yaml`.

## Running it in the cluster

Prerequisite: the robocop image is published for amd64 only. At least one
control plane has to be amd64 (Hetzner `cpx`/`cx`, not `cax`), or the robocop
pod stays Pending and no worker joins through robocop. When every control
plane is a `cax` server, `ocp apply` warns (`[WARN]`, banner WITH WARNINGS)
at the start and again after the health check, if the cluster's Nodes confirm
it; it does not refuse. Way out: robocop off or an amd64 control plane.

The Hetzner API token goes into the cluster, as the Secret
`hetzner-api-token-hetzner`, only when robocop runs in the cluster. With
robocop off or external the CLI uses the token from `secrets.yaml`, for the
`hetzner-default` provider only.

`ocp apply` deploys it when it runs in the cluster — on every run, on a fresh
cluster and an existing one alike, whether or not `ocp.yaml` lists workers: its
credentials Secret first (left alone when already current, so a re-apply asks
for no PIN2), then its Deployment. It counts as part of the worker side:
`ocp apply --only workers` includes it, `--only control-planes` leaves it
alone, and `--dry-run` names a missing or outdated Secret and a missing
Deployment. You can also deploy or redeploy it on its own:

```bash
ocp deploy-robocop
```

`ocp deploy-robocop` refuses, and deploys nothing, unless robocop runs in the
cluster: with robocop off, external, or no `robocop:` block it says so and
names the line to write into `ocp.yaml`.

When robocop is *not* running in the cluster, `ocp node add` does not wait for
a Deployment. With robocop off it drives the reconciliation itself from the
CLI. With `run: external` it looks at the liveness Lease (below): current, it
waits for robocop; otherwise it drives the node itself.

## Running it outside the cluster

`robocop: { run: external }` runs robocop on a host you pick: a server, a VM, a
container. The cluster then has no robocop Deployment, no `robocop-credentials`
Secret and no Hetzner token Secret. `ocp apply` removes those when it finds
them.

### The bundle

`ocp robocop bundle` hands the external robocop what it needs, as one JSON
file:

```bash
ocp robocop bundle                          # .ocp/robocop-bundle.json
ocp robocop bundle --output /srv/robocop/bundle.json
ocp robocop bundle --force                  # replace the file
(umask 077; ocp robocop bundle --output - > bundle.json)
```

- It works only with `run: external`. With anything else it refuses and writes
  nothing.
- It takes the cluster lock (the one `ocp apply`, `update`, `destroy`,
  `node add`, `node rm`, `deploy-robocop` and `deploy-image` take too) and refuses a cluster of another OCP
  release, as `ocp apply` does.
- It applies `share/robocop/external/rbac.yaml`: a ServiceAccount
  `robocop-external` in `ocp-system` with its ClusterRole, Role and bindings.
  It creates the Secret `robocop-external-token` only when it is not there, and
  the liveness Lease `ocp-system/robocop-external`.
- It writes the file mode 0600 and never over an existing file without
  `--force`. `--output -` writes the bundle to STDOUT and is refused at a
  terminal. Every other line goes to STDERR.
- The bundle holds the provider token (`hetzner-default`, from `secrets.yaml`),
  the robo SSH key, the join token and URL, and a ServiceAccount token, in clear
  text. See [Security model](security.md#the-robocop-bundle).
- A provider you added with `ocp provider add` is not copied into the bundle.
  Its token Secret is in `ocp-system`, and the external role may read it there.
- The run's age identity has to open the robo key: use the project key (PIN1),
  not an operator identity. With `security_level: secret_approved` it asks PIN2.

The format is in the POD of `OCP::Robocop::Controller` (`read_bundle`): `kind`
`ocp-robocop-bundle`, `version` 1, `cluster`, `ocpRelease`, `image`,
`namespace`, `kubeconfig`, `serverUrl`, `rke2Token`, `roboSshKey` and
`providers`.

To revoke the bundle's access, delete the Secret `robocop-external-token` and
run `ocp robocop bundle` again (with `--force`, or to another path).

### Starting it

```bash
ROBOCOP_BUNDLE=/srv/robocop/bundle.json robocop controller
```

With `ROBOCOP_BUNDLE` set, robocop takes the kubeconfig, join URL and token,
robo key, namespace and provider tokens from the bundle. The distribution and
pod CIDR come from the cluster object `ocp-system/cluster`, not from the
bundle. The other robocop environment variables are refused next to it, except
`ROBOCOP_RESYNC_INTERVAL` and `ROBOCOP_MAX_RECONCILES`. A bundle of an unknown
kind or version, or without a required key, is fatal. A bundle readable by
group or others gets a warning on STDERR.

The image is the same, `raudssus/ocp`; the bundle names the one that matches
the cluster.

### Identity and liveness

An external robocop holds its OCPNode leases as `robocop-external@HOST`; an
in-cluster one as `robocop@POD`.

It renews the Lease `ocp-system/robocop-external` every 15 seconds (the Lease
lasts 60). It starts no reconcile unless it renewed the Lease in the last 30
seconds. `ocp node add` and the lease check in `OCP::Node` read that Lease: a
Lease that is current means robocop is alive, and `ocp node add` writes the
OCPNode and waits for robocop to do it. A Lease that is gone or has run out
means robocop is gone, and `ocp node add` drives the node from the CLI, as with
robocop off.

### After `ocp update`

An external robocop refuses to run against a cluster of another OCP release.
After `ocp update`, restart it with the new image and a fresh
`ocp robocop bundle`.

### `ocp keys secure`

With `run: external`, `ocp keys secure` writes nothing to the cluster. The
bundle still carries the robo key from before the switch, so it warns you to
cut a new one with `ocp robocop bundle` and restart robocop with it.

## Which image runs

`ocp apply` and `ocp deploy-robocop` write the robocop Deployment on every
run, so the image comes from `ocp.yaml`:

```yaml
robocop:
  image: registry.example/ocp:1.2.3   # optional; repo:tag or repo@sha256:<digest>
```

Without it, robocop runs `raudssus/ocp:<version of the ocp you run>` -- CLI and
controller match, and nothing moves with `:latest`. A development checkout
carries the version it releases next, so it names an image that does not exist
until that release: robocop sits in `ImagePullBackOff`. Set `robocop.image` to
the image you built.

`ocp deploy-image` is a one-off override of the live Deployment: it says so,
and the next `ocp apply` sets the image back to the one above (and prints
`robocop image <live> -> <spec>`). To keep an image, put it in `robocop.image`.

## How credentials reach it

To join workers, robocop needs the cluster's join token and the private
automation (robo) SSH key. The join token comes from `secrets.yaml`, or off
the first control plane over SSH when `secrets.yaml` has none. With a stored
token, `ocp deploy-robocop` and `ocp robocop bundle` need no SSH and no PIN2
for it. `robocop.security_level` decides how the material gets to robocop:

```yaml
robocop:
  enabled: true
  security_level: secret   # secret (default) | secret_approved | inject
```

- **`secret`** (default) — `ocp deploy-robocop` decrypts the credentials with
  PIN1 and writes them into a `robocop-credentials` Kubernetes Secret. A pod
  restart self-heals from that Secret.
- **`secret_approved`** — same as `secret`, but writing the Secret
  additionally requires an explicit PIN2 approval prompt.
- **`inject`** — the private robo key is never stored in the cluster.
  `ocp deploy-robocop` writes only the join URL, the token and the key's
  *public* half into the Secret; then you hand robocop the private key:

  ```bash
  ocp inject-key     # PIN1 if needed, then PIN2 as the admin approval
  ```

  It travels through a Kubernetes port-forward straight into the running
  pod's memory (robocop listens on `127.0.0.1:9999` inside the pod and only
  accepts the key whose public half it was deployed with). robocop's `/tmp`,
  where the key is handed to the installer, is a tmpfs.

  There is no checkpoint: **after a pod restart the key is gone** and you run
  `ocp inject-key` again. Until then robocop says so instead of pretending —
  the pod is not Ready, and every OCPNode that needs SSH (`Pending`,
  `Provisioning`, `Installing`) keeps its phase and carries the condition
  `SSHKeyAvailable=False` (reason `KeyInjectionRequired`). Nothing is
  provisioned without the key. `ocp apply` sees a not-Ready robocop and
  reconciles the workers from the CLI instead.

## What it knows about the cluster

robocop never reads `ocp.yaml`. The two cluster-wide settings it cannot do
without travel in its Deployment, as plain environment variables that
`ocp apply` and `ocp deploy-robocop` write from `ocp.yaml` on every run:

| Variable           | From                   | Used for                                          |
|--------------------|------------------------|---------------------------------------------------|
| `OCP_DISTRIBUTION` | `kubernetes.dist`      | which agent it installs (`rke2` or `k3s`)         |
| `OCP_POD_CIDR`     | `network.pod_cidr`     | the `cluster-cidr` a joining control plane repeats |

Neither has a default. A robocop that finds one missing or unknown exits with
the reason on STDERR — the pod goes into `CrashLoopBackOff` — rather than
join nodes with a guessed distribution or pod network. The shipped
`share/robocop/deployment.yaml` carries neither, so a Deployment applied any
other way than through `ocp` fails the same way. The fix is always to roll
the Deployment out again with `ocp apply`, `ocp deploy-robocop` or
`ocp deploy-image`. Changing either setting in `ocp.yaml` changes the pod
template, so the next apply restarts robocop with the new value.

The startup line in the pod log names both:

```
robocop 0.001 starting: security_level=secret namespace=ocp-system distribution=k3s pod_cidr=10.42.0.0/16
```

The registry mirrors of a node it joins come from the cluster object
`ocp-system/cluster`, which `ocp apply` writes from `ocp.yaml`: its
`spec.registry` carries `registry.cache`, `registry.upstream` and
`registry.name`. robocop reads it before each install, for a worker and a
control plane alike, so the node's `registries.yaml` names the same mirrors
as police1's. A control plane's tls-san list comes from the same read.

- A cluster object written by an older `ocp` has no `spec.registry`: the node
  joins with the built-in mirrors (`ocp-cache` and `ocp-registry` on their
  NodePorts) and robocop logs one line saying so. The next `ocp apply` adds
  the field.
- A read that fails joins nothing: robocop logs the cause and tries again on
  the next resync. The node is not marked `Failed`. robocop does not join
  with a guessed mirror, because a node keeps the mirrors it was installed
  with.

## Cilium leftovers on a machine it joins

A machine that was a node of an earlier cluster and was uninstalled without a
reboot can still carry Cilium's datapath state, and the install refuses it.
`ocp node add NAME --clean_cilium_residue` on a node robocop joins writes
`spec.cleanCiliumResidue: true` into its OCPNode; robocop's install reads it
and clears that state without a reboot, as `ocp apply --clean_cilium_residue`
does for the nodes the CLI joins. Once the node is Ready the field is removed
from the OCPNode (under the node lease), so it reaches no later install; a
robocop that stops between the two writes removes it on its next pass over
the Ready node. The cluster's OCPNode CRD has to declare the field: on one an
older `ocp` installed, `ocp node add` refuses the switch and asks for
`ocp apply` first. `ocp apply --clean_cilium_residue` writes the same field
on the worker OCPNodes it creates for robocop to bring up, on a fresh deploy
and for workers a later apply creates; if the CRD does not store the field,
those workers are not written and the run says why.

## Rolling out a new image

```bash
ocp deploy-image --tag v1.2.3
```

Replaces robocop's container image without a full `ocp apply`. The same
patch sets `OCP_DISTRIBUTION` and `OCP_POD_CIDR` from `ocp.yaml`, so image
and settings reach the pod in one rollout and every other part of the
Deployment stays as it is.

**Upgrading a cluster from before these variables:** its Deployment has
neither, and a robocop image that needs them exits at startup. Roll the new
image with `ocp deploy-image` (or `ocp apply` / `ocp deploy-robocop`) rather
than letting the pod pull `:latest` on a restart — until one of them has run,
the pod stays in `CrashLoopBackOff` with the reason in its log.

## See also

- [Security model](security.md) — where PIN1 and PIN2 fit, and the bundle
- [`ocp.yaml` reference](configuration.md)
- ADRs [0001](adr/0001-split-cli-from-in-cluster-controller.md),
  [0002](adr/0002-nodes-and-providers-as-crds.md),
  [0003](adr/0003-one-trigger-neutral-node-state-machine.md),
  [0028](adr/0028-inject-the-robo-key-in-memory-over-a-port-forward.md),
  [0029](adr/0029-robocop-watches-ocpnode-through-net-async-kubernetes.md),
  [0038](adr/0038-robocop-runs-where-ocp-yaml-says.md)
