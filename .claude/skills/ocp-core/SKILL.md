---
name: ocp-core
description: Load for any work on OCP lib/, bin/ or share/ — the CLI vs robocop split, stack decisions, spec/status separation, CRDs, reconciliation states.
---

# OCP Core — Architecture & Invariants

OCP (Omni Control Plane) is a Perl CLI managing Kubernetes clusters (RKE2/K3s),
shipped as a CPAN distribution with Docker as the primary install method.

## The split: ocp CLI vs robocop

```
ocp CLI (extern: Laptop/CI)              robocop (im Cluster)
────────────────────────────             ─────────────────────────────
Bootstrap Control Plane(s), EINMALIG     Deployment in ocp-system
Installiert RKE2/K3s, Cilium, Stack      Watched OCPNode/OCPNodeProvider CRDs
Deployt robocop + CRDs                   Reconciliation: Provision→Install→Ready
```

Naming (RoboCop theme): CLI `ocp`, Controller `robocop`, Control Planes
`police1`, `police2`, … ("Serve the public trust").

**robocop is opt-in and default off** (k482): it runs only when ocp.yaml has a
`robocop:` block. `true` or `{ run: cluster }` = a Deployment in `ocp-system`;
`{ run: external }` = on a host the operator picks, started from the bundle
`ocp robocop bundle` writes (`ROBOCOP_BUNDLE`); `false`, `enabled: false` or no
block = off, and the CLI drives the node reconcile. A hetzner provider turns
nothing on. Lease holders: `robocop@POD` (in the cluster) and
`robocop-external@HOST` (external, which also renews the liveness Lease
`ocp-system/robocop-external`). Off or external removes an in-cluster robocop
on `ocp apply`; no block plus an older Deployment keeps it with a `[WARN]`.

## Stack decisions — and why

- **RKE2/K3s** — both supported as distribution (`--dist`). RKE2 is the
  default and the choice for live clusters; K3s is the alternative for a
  small/dev setup and runs ONE control plane (several need RKE2; K3s with
  several is planned, not built).
- **Cilium does almost everything**: CNI, Network Policies (L3/L4/L7),
  kube-proxy replacement (eBPF), Ingress via Gateway API, LB-IPAM. **No
  Istio** — overkill, eats RAM. No Canal. OCP does not encrypt pod traffic
  between nodes; `cilium.helm_values` can set it (untested by OCP).
- **Helm only for Cilium.** Cilium is installed as a Helm release (via
  Rex::Rancher::Cilium) because upstream offers nothing else; Helm is used
  nowhere else. Everything else is Kustomize or plain manifests.

## Hard invariants

1. **No kubectl in code — ever.** Every K8s access goes through
   Kubernetes::REST / IO::K8s (Server-Side Apply patterns: skill `k8s`).
   kubectl exists in the Docker image for human debugging only; no code path
   may shell out to it.
2. **Docker-first toolchain.** `carton install`, `cpm`, snapshot regeneration
   and running `ocp` itself happen inside the Docker image, never on the host
   (`make snapshot`, `make docker-test`). Host runs produce inconsistent
   results and pollute host CPAN state. Missing a Docker-ized Make target?
   Add one — don't fall back to host execution.
3. **cpanfile is the source of truth** for dependencies. Getty-authored deps
   are pinned (WWW::Hetzner, Crypt::Age, File::SOPS, IO::K8s,
   Kubernetes::REST, Net::Async::Kubernetes, Rex::Interface::Connection::LibSSH).
4. **Every true/false ocp reads is a `JSON::PP::Boolean`, and `eq` against one
   is safe only after `OCP` is loaded.** Cpanel::JSON::XS (the image's JSON
   backend, 4.40 pinned, still in 4.80) re-overloads `eq`/`ne` on that class and
   swaps the operands when the boolean is on the right, so `'hetzner' eq $true`
   was true. `OCP::BooleanEq` (`lib/OCP/BooleanEq.pm`, k316) corrects this when
   it is loaded: it loads JSON::PP, then JSON::MaybeXS (so Cpanel's overload is
   in place first), and wraps Cpanel's `eq`/`ne` handlers on
   `JSON::PP::Boolean` to pass the boolean first with the swap flag dropped, so
   it compares the same on either side. Class, truth, `is_bool` and JSON/YAML
   output are unchanged; it exports nothing. `OCP.pm` loads it, so `bin/ocp`
   and robocop's controller have it. The Rexfile loads it itself (`use
   OCP::BooleanEq ()`): that rex child loads no `OCP.pm` and cannot see `lib/`
   in the image, so `OCP::Rex::run_task` puts the `lib/` tree it was loaded from
   first on the child's `PERL5LIB` (`$OCP_LIB`). Never test a choice
   with a bare `eq` against a value that may be a reference: refuse refs first,
   as `OCP::Config::_is_choice` does (k305, k314).

## Output channels — STDOUT vs STDERR

Every `ocp` command has two output channels with separate jobs. Mixing them
breaks the pipe — that is exactly why the rule exists.

- **STDOUT is the payload** (the result) or the **progress report** (rollout,
  apply narrative) that a human reads or a machine processes further.
- **STDERR is everything that went wrong**, with its diagnosis. An error
  message without a diagnosis violates the rule just as much as a diagnosis
  without an error (maintenance noise on STDOUT).
- **Machine-readable commands** (`keys show`, `kubeconfig`, future machine
  interfaces) print **only** the payload on STDOUT; diagnostics strictly on
  STDERR. Otherwise the output cannot be piped cleanly into `authorized_keys`
  or a parser.

Precedent: since k84 `ocp keys show` deliberately separates them — key
material on STDOUT, everything else on STDERR. This rule generalizes that.
Exceptions and disputed cases belong in a ticket, not in a silent exception.
Every deviation needs a justification.

## Spec vs Status separation

- **ocp.yaml (spec, git-versioned)** — everything the user *could* have set.
  Written by `ocp init` only; `ocp apply` does not write pins, versions or
  computed defaults back into it.
- **OCPCluster `ocp-system/cluster` (status, in the cluster)** — only what the
  user could *not* set: the OCP release + components, component hashes, API
  server tls-sans, control planes, `lastApplyTime`; its spec mirrors ocp.yaml
  (`clusterName`, `release`, `tlsSans`). Read/written only through
  `OCP::ClusterObject`; the CLI writes it (apply, update, node add), robocop
  only reads it (tls-san for a control-plane join). Provider-internal IDs
  and phases live on the OCPNode CRs. No local state file: `.ocp/` holds only
  the decrypted key cache and known_hosts. An older cluster's
  `.ocp/status.yaml` / `deployed.yaml` are adopted on the next `ocp apply`
  and removed (`ocp destroy --keep_status` keeps them one more release).
- **Drift detection (`OCP::Drift`)** compares pinned spec values and component
  versions against the live cluster. `ocp apply` runs the Rex task for every
  drift entry with a `remedy` (Cilium/cert-manager upgrades); distribution
  upgrades and moved IPs are report-only — a human decides.

Minimal spec — ocp.yaml keys are **snake_case, no camelCase aliases** (plain
`YAML::XS::LoadFile`, no normalization). A `workers:` list is still read, but
apply turns it into Pending OCPNode CRs (CR-first) rather than deploying
directly:

```yaml
name: mycluster
control_planes:
  provider: hetzner
  location: fsn1
  server_type: cx32
  nodes: 1        # → police1
robocop: true     # optional; no block = off. true = in the cluster; { run: external } = outside
```

## Module map

| Module | Owns |
|---|---|
| `OCP::Config` | spec/status split, validation, GPU config |
| `OCP::ClusterObject` | the `OCPCluster` object (cluster state, replaces status.yaml/deployed.yaml) |
| `OCP::Secrets` / `OCP::Keys` / `OCP::Password` | SOPS/age wrapper; two-tier SSH keys (admin-key + robo-key); PIN prompting, AES-256-GCM |
| `OCP::SSH` | SSH connections + remote commands (LibSSH) |
| `OCP::Rex` | Rex task executor (RKE2/K3s install via share/Rexfile) |
| `OCP::Hetzner` | Hetzner Cloud API helper (WWW::Hetzner) |
| `OCP::Provider` | provider factory; `->from_cr` builds from an OCPNodeProvider CR (resolves Secret refs) |
| `OCP::Provider::Hetzner` | server lifecycle, idempotent, label-based |
| `OCP::Role::Provider::ExistingHost` | shared behavior of non-provisioning providers; consumers supply `resolve_host`, `host_reachable`, `run_command` |
| `OCP::Provider::SSH` / `::Local` | ExistingHost via SSH / localhost (install still runs via Rex/SSH on 127.0.0.1) |
| `OCP::Kubernetes` | typed K8s helpers (node status, GPU detection) |
| `OCP::Kubeconfig` | rename/merge kubeconfig (`ocp kubeconfig -e`) |
| `OCP::Drift` / `OCP::Versions` | drift detection; version manifest incl. GPU stack |
| `OCP::Node` | trigger-neutral node reconcile state machine, used by both `ocp apply` (one-shot) and robocop (watch loop); owns lease mechanics |
| `OCP::NodeMeta` | OCPNode spec.labels/spec.taints: syntax, join labels the kubelet may set, merge patch converging the Node (managed-* annotations), pool → existing OCPNode spec patch (pool-* annotations) |
| `OCP::K8s` (+ `::OCPNode`, `::OCPNodeProvider`) | registers the CRDs as IO::K8s typed classes on a Kubernetes::REST api |
| `OCP::Robocop` (+ `::Controller`) | in-cluster controller + reconciliation logic |
| `OCP::Robocop::KeyInjection` | OCP-INJECT-KEY protocol over a port-forward: robocop's in-memory key listener + the CLI's sender, for `robocop.security_level: inject` |
| `OCP::Robocop::Manifest` | shapes the shipped robocop Deployment per `robocop.security_level` (the `inject` variant: no private key, tmpfs `/tmp`, readiness probe on the key-held file) |
| `OCP::Cmd::InjectKey` | `ocp inject-key` — hands the robo private key to a running robocop pod (PIN1 + PIN2) |

## CRDs (ocp.internal/v1, namespace ocp-system)

**OCPNodeProvider** — infrastructure provider config:

```yaml
spec:
  type: hetzner            # or: ssh
  hetzner:
    tokenSecretRef: { name: hetzner-api-token }
    location: fsn1
    serverType: cx32
    image: debian-13
```

**OCPNode** — a single node:

```yaml
spec:
  role: worker             # or: control-plane
  providerRef: hetzner-fsn1
  serverType: cx23         # override
  gpu: true               # optional; absent follows ocp.yaml gpu.enabled
status:
  phase: Ready
  providerId: "12345678"
  publicIP: 1.2.3.4
```

Reconciliation states: `Pending → Provisioning → Installing → Joining → Ready`,
plus `Failed` (retry with backoff). Manifests live in `share/robocop/`
(crds/, rbac.yaml, deployment.yaml, kustomization.yaml).

## Repo layout

```
bin/ocp, bin/robocop       # entry points
lib/OCP/…                  # modules (map above)
share/                     # templates, Rexfile, nfd/, gpu-operator/, patches/, bin/
share/robocop/             # CRDs, RBAC, deployment (kustomize root)
t/NN-topic.t               # flat, numbered, mock-based tests
xt/smoke.sh                # real-machine smoke test (make smoke) — destructive
```

Related sibling distributions (each its own repo + board):
`p5-www-hetzner`, `p5-crypt-age`, `p5-file-sops`, `p5-net-async-kubernetes`,
`io-k8s-p5`, `kubernetes-rest`.

CLI command surface, provider modes, PIN1/PIN2 security model, project file
layout (ocp.yaml, keys.yaml, .ocp/): skill `ocp-usage`. Server-Side Apply and
hash-reconciliation patterns: skill `k8s`.
