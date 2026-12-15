# Developing OCP

This is for hacking on OCP itself. If you only want to run a cluster, the
[README](../README.md) is the whole story.

## Getting a checkout running

```bash
git clone git@github.com:Getty/kubernetes-ocp.git
cd kubernetes-ocp
cpanm --installdeps .
perl -Ilib bin/ocp --help
```

That is enough to poke at the CLI. It is **not** the toolchain the test suite
uses — see below.

## The toolchain is Docker-first

Not "Docker-recommended". The binding test suite, dependency installation and
snapshot regeneration all run **inside the Docker image**, against
`cpanfile.snapshot`. Running `carton install` or `cpm` on the host pollutes
host CPAN state and produces results that do not match what ships.

```bash
make test          # binding suite, in Docker, against cpanfile.snapshot
make test-v        # same, verbose
make test TESTS=t/33-registry-manifests.t   # a single file
make test-host     # fast, NOT binding — host CPAN, may drift from the image
make build         # build the Docker image
make snapshot      # regenerate cpanfile.snapshot (in Docker; never on host)
make docker-test   # confirm the built image starts and its entrypoint answers
```

If a target you need is missing, it gets added to the Makefile — it does not
get worked around on the host.

## Vendoring unreleased sibling dists

Only the local state counts: when OCP needs a fix that sits in a sibling dist
(`io-k8s-p5`, `rex-gpu`, `p5-crypt-age`, …) but is not on CPAN yet, the image
gets it from `vendor/` instead of waiting for the release.

```bash
make vendor                              # the default list (Makefile VENDOR), next to the main checkout
make vendor VENDOR="io-k8s-p5 rex-gpu"   # a different list, in install order
make vendor SIBLINGS_DIR=~/src           # siblings somewhere else
make vendor VENDOR=                      # CPAN-only: empty vendor/
```

The siblings are looked for in the directory that holds the main checkout:
`~/dev` for `~/dev/kubernetes-ocp`, and for every worktree of it under
`.claude/worktrees/` too, as the Makefile reads it off git's common dir. Without
git, it is `..`. A `SIBLINGS_DIR` given on the command line or in the
environment wins; CI sets one.

`make vendor` dzil-builds each repo in `VENDOR` from its **committed HEAD**, in
a throwaway clone (uncommitted work is not vendored; it warns), into `vendor/`
and writes the install order to `vendor/ORDER`. The Dockerfile installs those
tarballs in that order before the `cpanfile.snapshot` pass, into the same
local-lib, so the snapshot pass finds them already satisfied. List a dist
before the ones that depend on it. `make build` runs `make vendor` once on a
fresh checkout; after that, refresh `vendor/` yourself when a sibling moves.

When to vendor: whenever `cpanfile` asks for a version that only exists in a
sibling checkout (the floor names the sibling's next release, e.g. IO::K8s
1.110 for the k196 fix). The vendored dist may be newer than the version
`cpanfile.snapshot` pins; the snapshot is regenerated (`make snapshot`) after
the release.

The default `VENDOR` is exactly that set, and `t/222-vendor.t` holds it there.
`cpanfile` pins every sibling at the version its tree releases next, while
`cpanfile.snapshot` pins only what CPAN has. Each sibling whose pin the snapshot
does not reach must be in `VENDOR`, once, and nothing else may be. The Makefile
comment above `VENDOR` names the pending versions.

On a sibling's release day: run `make snapshot`, which moves exactly the pins
the snapshot no longer meets, then drop that sibling from `VENDOR`. If only some
siblings are released, lower the unreleased pins to their CPAN version for the
`make snapshot` run and restore them after, so the snapshot moves only the
released ones.

Back to CPAN-only: once every floor is satisfiable from CPAN and the snapshot
pins it, `VENDOR` is empty in the Makefile (t/222 demands it then) and
`vendor/` holds only `.keep` and an empty `ORDER`; the Dockerfile installs
nothing from it, and CI follows, with no workflow edit. `make vendor VENDOR=`
gives the same for a single build.

CI builds the same list in its `vendor` job and hands `vendor/` to both image
jobs as an artifact. The job reads the list from the Makefile
(`make vendor-list`) and keeps no copy of its own: with `VENDOR` empty it
clones nothing and installs no Dist::Zilla, otherwise `make vendor-siblings`
clones exactly those siblings from their GitHub homes. A sibling that has never
been vendored needs its home in the Makefile's `SIBLING_HOMES`. CI clones what
is **pushed** to the siblings: a fix that is only committed locally reaches a
local `make build`, not CI.

## `make smoke` is not a test

```bash
SMOKE_HOST=... make smoke
```

This bootstraps a full cluster against a **real machine** and wipes whatever is
on it. Human-triggered only. It is never part of normal development, and its
concerns deliberately never move into `t/` — everything in `t/` is
network-free and cluster-free, running against inline mock packages
(`FakeK8s`, `FakeProvider`, `FakeRex`) and `File::Temp` fixtures.

For multi-node runs there is a plan, not yet built: a six-VM Proxmox lab,
described in [test-lab.md](test-lab.md).

### What smoke covers

| Always | |
|---|---|
| provenance | `share/` really comes from the working tree |
| `init`, `apply` | single-node control plane, API endpoint on 6443 |
| `status`, `kubeconfig`, `node ls` | Ready, IP, kubectl reaches the cluster |
| workloads | Cilium and the registry run, no pod in CrashLoopBackOff/Error |
| lease | `xt/lease-409.t` against the live API server (see below) |
| `update --dry-run`, `destroy` | |

| Optional: the worker path | Switch | Costs |
|---|---|---|
| ssh worker on an existing machine | `OCP_SMOKE_WORKER_HOST=<host>` | nothing; its Kubernetes is wiped like `SMOKE_HOST`'s, +3–6 min |
| Hetzner worker | `OCP_SMOKE_HETZNER_WORKER=1` (+ `HETZNER_API_TOKEN`, `OCP_SMOKE_HETZNER_SERVER_TYPE`) | one paid server for the length of the run, +5–10 min |

Both do the same, in this order: a worker pool (`smoke-workers`) is written
into the `ocp.yaml` `ocp init` made, so `ocp apply` joins it after the control
plane; smoke waits for its OCPNode to be `Ready`
(`OCP_SMOKE_WORKER_TIMEOUT`, default 900 s); reads
`status.kubernetesNodeName` (empty is a failure — the name is not guessed) and
checks `kubectl get node` under exactly that name; schedules a pod pinned to it
by `kubernetes.io/hostname` (`OCP_SMOKE_POD_IMAGE`, default
`registry.k8s.io/pause:3.10`, which every node already has); runs
`ocp node rm`; and checks the machine is clean afterwards:

- ssh worker: the OCPNode and the Kubernetes node are gone and `rke2-agent`
  (`k3s-agent` for `SMOKE_DIST=k3s`) is no longer active on the host;
- Hetzner worker: the OCPNode and the Kubernetes node are gone and no server
  labelled `ocp-cluster=smoke-<dist>` is left at Hetzner (counted through
  `OCP::Provider::Hetzner`). If a run fails with the paid worker up, the exit
  trap calls `ocp destroy --force` unless `SMOKE_KEEP` is set.

```bash
# free: an ssh worker. root@<worker> must accept SMOKE_SSH_KEY (the cluster's
# admin key is that same key).
OCP_SMOKE_WORKER_HOST=crag.lab SMOKE_HOST=reuben.cihq make smoke

# paid: SMOKE_HOST needs an address the Hetzner server can reach (public), and
# robocop (switched on by the hetzner pool) must be able to pull its image.
HETZNER_API_TOKEN=... OCP_SMOKE_HETZNER_WORKER=1 \
  OCP_SMOKE_HETZNER_SERVER_TYPE=cpx22 OCP_SMOKE_HETZNER_LOCATION=fsn1 \
  SMOKE_HOST=cp.example.org make smoke
```

The Hetzner worker needs `OCP_SMOKE_HETZNER_SERVER_TYPE`: a Hetzner worker
pool has no default server type, so the helper refuses to write one without
it, before anything is ordered.

The helper `xt/smoke-worker.pl` holds the parsing (the pool in `ocp.yaml`, the
`ocp node ls --json` lookup, the pod, the server count); `t/229-smoke-worker.t`
tests it without a cluster. The shell around it — the machines — is the part
only a run can test.

### The lease against a real API server

`xt/lease-409.t` creates a throwaway OCPNode (`lease-409-<pid>`, control-plane,
phase `Failed` so robocop leaves it alone), then proves with two `OCP::Node`
instances of different `reconciler_id` that (1) a write from a stale read is
answered `409` by the API server and does not overwrite the holder, and (2) in
`OCP_SMOKE_LEASE_ROUNDS` (default 8) simultaneous races for the lease, forked
processes with a common start time, exactly one wins and the other is told the
lease is held. The node is deleted at the end whatever happened. `smoke.sh`
runs it every time; on its own:

```bash
OCP_SMOKE_KUBECONFIG=/path/to/kubeconfig prove -l xt/lease-409.t
```

Without the variable it skips.

## Output channels: STDOUT vs STDERR

Every `ocp` command has two output channels with separate jobs, and mixing them
breaks the pipe:

- **STDOUT is the payload** (the result) or the **progress narrative** (rollout,
  apply) that a human reads or a machine consumes.
- **STDERR is everything that went wrong**, with its diagnosis. An error
  without diagnosis is as much a violation as diagnosis noise on STDOUT.
- **Machine-readable commands** (`ocp keys show`, `ocp kubeconfig`) put
  *only* the requested material on STDOUT. That is what makes this work:

```bash
ocp keys show --purpose admin >> ~/.ssh/authorized_keys
```

## CI

`.github/workflows/ci.yml` runs this repository's own `.cicd/` jobs through
[SimpiCI](https://github.com/Getty/simpici)'s action. What gets built, which
registries exist, and that only a release tag publishes at all is decided in
those scripts — in this repository, under review. Not in workflow YAML.

### How SimpiCI picks the jobs

SimpiCI reads the plan off the **file names** in `.cicd/`. There is no config
file and no step graph:

```
.cicd/<image-expression>+<phase>[.<job>].sh
```

Ours:

| Script | Runs in | Phase | Job |
|---|---|---|---|
| `docker+29+build.image.sh` | `docker.io/library/docker:29` | `build` | `image` |
| `docker+29+publish.image.sh` | `docker.io/library/docker:29` | `publish` | `image` |

The phase order is fixed: `prepare build test package publish deploy`. Jobs in
one phase run concurrently; the next phase starts only once every job in the
current one has finished, so nothing publishes an image that failed to build.
Aliases (`linux`, `perl`, `node`, `python`) resolve to the official latest
images; anything else splits on `+` with the last field as the tag.

Rename a script and you have changed the plan. A name SimpiCI cannot parse
fails the whole run with exit 64 before anything executes — worth knowing
before renaming one. You can check a change without pushing:

```bash
SIMPICI_PLAN_ONLY=true GITHUB_WORKSPACE=$PWD ~/dev/simpici/action/run.sh
```

### What the container gets

Each job runs in its own container with the workspace mounted **read-only** at
`/workspace`, plus writable `/output` and `/artifacts`. Only a fixed set of
`CICD_*` variables crosses into it — an arbitrary environment variable from the
workflow does **not**, which is why nothing here reads an `OCP_*` secret.

Two things are handed out by phase rather than to everyone:

- the host's **Docker socket**, in `build` and `publish` only;
- the **registry credentials** (`CICD_REGISTRY`, `_USER`, `_PASSWORD`,
  `CICD_PUBLISH_IMAGE`), in `publish` and `deploy` only.

Because the socket is the host's, the image the build phase produces is still
in the daemon when the publish phase looks for it.

### One job per registry

SimpiCI passes exactly **one** registry triple into a container, so one run
publishes to one registry. We want the image in two places, so `ci.yml` defines
two independent jobs:

| Job | Registry | Image | Credentials |
|---|---|---|---|
| `dockerhub` | `docker.io` | `raudssus/ocp` | repo variable `DOCKERHUB_USER` + secret `DOCKERHUB_TOKEN` |
| `ghcr` | `ghcr.io` | `ghcr.io/getty/kubernetes-ocp` | the run's own `GITHUB_TOKEN`, no secret needed |

Docker Hub is primary because `raudssus/ocp` is the name the rest of the
project already agrees on — the Makefile's `IMAGE`, `OCP::Cmd::DeployImage`'s
`$DEFAULT_REPO`, the robocop manifests and `xt/smoke.sh`.
`t/66-image-registry-consistency.t` guards that agreement; it deliberately
excludes `README.md`, which gets a manual pass whenever the image moves.

The two jobs are independent: Docker Hub being down, or its secrets missing,
does not stop the GHCR publish. The cost is that the image is built twice, once
per runner.

### Publish policy

Only a release tag publishes: the bare version the release writes (`0.001`),
which is also the tag robocop of a released `ocp` pulls. Everything else —
pushes to `main`, other tags, pull requests, feature branches — builds the
image and pushes nothing, because the build is the test. A release tag is
pushed only with the maintainer's go, so `latest` is always the newest release,
never `main` (ADR 0013, amendment 2026-11-06). The publish
job reports a skip with **exit 78**, which SimpiCI counts as a skip rather than a
failure. Missing credentials on a release tag are
also a skip, on stderr: runner configuration must never turn a green build red.

### Two Alpine details

The official `docker` image is Alpine, and both scripts have to work around it:

- it ships **no bash**, and `share/bin/ocp-build-image` is a bash script, so
  each job does `apk add --no-cache bash` first. Cheaper and more honest than
  rewriting a tested tool in POSIX sh or maintaining a CI image just for this;
- `/workspace` is bind-mounted and owned by another uid, which git refuses to
  read as "dubious ownership" — and `ocp-build-image` asks git for the version
  and the short sha. Without `git config --global --add safe.directory`, the
  image would quietly be tagged `develop`/`unknown`.

The same script also runs from the standalone `simpicid` daemon, which invokes
the very same `action/run.sh`. There is one contract, not two.

## Releasing

`make test`, `make build`, `make build-image` and `dzil build` are fine at any
time. `make build-image` and `share/bin/ocp-build-image` only build; the script
pushes only when it is given `--push`.

The script tags the image `latest`, the version (`./VERSION`, `--tag=` or
`git describe`) and the short git sha, and `--push` pushes exactly those three.
The build also tags it with the `$VERSION` in `lib/OCP.pm`, the coming
release, which is the image a checkout without `robocop.image` deploys
(`raudssus/ocp:<version>`, k496). That tag is never pushed: an image built
here and imported into a node's containerd matches robocop's default as it is.
Run the script from the checkout root; without a readable `$VERSION` in
`./lib/OCP.pm` it exits 4 before building anything.

`dzil release`, `make docker-push`, `make docker-release` and
`share/bin/ocp-build-image --push` require the maintainer's explicit go-ahead,
every time, even when a plan lists "release" as the obvious next step.

Note that this distribution builds with `no_cpan = 1`: it is deliberately not
published to CPAN, and `cpanm OCP` will never find it.

## Architecture

Decisions and their reasoning are recorded as ADRs in [`adr/`](adr/) — start
with [0001, splitting the CLI from the in-cluster controller](adr/0001-split-cli-from-in-cluster-controller.md)
and [0004, spec in git, status out of it](adr/0004-spec-in-git-status-out-of-it.md).

One rule worth repeating here because it constrains every code path:
**no `kubectl`, anywhere in OCP.** All Kubernetes access goes through
`Kubernetes::REST`/`IO::K8s`. The `kubectl` binary in the Docker image is for
humans to debug with ([ADR 0007](adr/0007-no-kubectl-in-any-code-path.md)).
