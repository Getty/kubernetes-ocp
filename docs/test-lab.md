# Test lab — six throwaway VMs on Proxmox

**Status: the lab is not built yet; the test that runs against it is
(`xt/test-lab.t`, see "The automated run").** None of the Proxmox commands
below have been run from this repository — the lab host cannot be reached from
the development machine, so a person builds it by hand from these instructions
and provides access through the environment contract below. Correct the
document where reality disagrees.

## Why

Everything in `t/` runs against mocks. `make smoke` is the only run against a
real machine, and it covers one control plane plus at most one worker. The
things OCP promises next cannot be verified by either:

| What | Why one machine is not enough |
|---|---|
| Several control planes (RKE2) | a second and third etcd member have to join and stay healthy |
| A stable API endpoint (k137) | needs a control plane to fail while the others keep serving |
| RKE2 upgrade through `ocp update` | node by node, control planes first, with workloads running |
| `ocp snapshot` / `ocp restore` | restore in place, and restore onto fresh machines |
| `ocp node rebuild` | a worker whose machine is gone |
| K3s with several control planes | planned, not built — the lab is where it gets proven |

A feature in this table counts as done only after it has run green in the lab.

## Rules

- **Runs only when the environment opts in** (`OCP_LAB=1`): a person, or CI on
  `main` once the lab side provides the access (maintainer's decision,
  2026-12-09). Never part of `make test`, never moved into `t/`.
- **The VMs are disposable.** Every run starts from the same clean snapshot.
  Nothing else lives on them.
- **OCP reaches them through the `ssh` provider.** The lab tests OCP, not
  Proxmox: OCP never creates or deletes these machines.

## Layout

Six VMs, Debian 13 (the image OCP defaults to on Hetzner), on one bridge:

| VM | Role in the default run | vCPU | RAM | Disk |
|---|---|---|---|---|
| `lab-cp1` | control plane | 4 | 8 GB | 40 GB |
| `lab-cp2` | control plane | 4 | 8 GB | 40 GB |
| `lab-cp3` | control plane | 4 | 8 GB | 40 GB |
| `lab-w1` | worker | 2 | 4 GB | 40 GB |
| `lab-w2` | worker | 2 | 4 GB | 40 GB |
| `lab-w3` | worker | 2 | 4 GB | 40 GB |

36 GB of RAM in total, which fits a 64 GB budget with room to spare. With
128 GB available, raise the workers to 8 GB before adding machines: six is
enough for every scenario above (3 + 3, or 1 + 5, or two small clusters).

Network:

- one Proxmox bridge all six share, with outbound internet (image pulls);
- a fixed IPv4 address per VM, set through cloud-init;
- one DNS name (or `/etc/hosts` entry on the machine running `ocp`) that
  resolves to all three control planes — the stable API endpoint under test;
- the machine that runs `ocp` must reach every VM on port 22 and 6443.

## Building it

Placeholders: `STORAGE` (the Proxmox storage for disks), `vmbr1` (the bridge),
`10.90.0.0/24` (the lab subnet), VM ids `9000` (template) and `9101`–`9106`.

1. **Template.** Download the Debian 13 cloud image and turn it into a
   template with a cloud-init drive:

   ```bash
   wget https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2
   qm create 9000 --name ocp-lab-template --memory 4096 --cores 2 \
     --net0 virtio,bridge=vmbr1 --scsihw virtio-scsi-pci --agent 1
   qm set 9000 --scsi0 STORAGE:0,import-from=$PWD/debian-13-genericcloud-amd64.qcow2
   qm set 9000 --ide2 STORAGE:cloudinit --boot order=scsi0 --serial0 socket
   qm template 9000
   ```

2. **Six clones**, each with its size, address and the SSH key root accepts.
   For `lab-cp1`:

   ```bash
   qm clone 9000 9101 --name lab-cp1 --full
   qm set 9101 --cores 4 --memory 8192
   qm resize 9101 scsi0 40G
   qm set 9101 --ciuser root --sshkeys lab-admin.pub \
     --ipconfig0 ip=10.90.0.11/24,gw=10.90.0.1
   qm start 9101
   ```

   `lab-admin.pub` holds the public keys OCP will use. Take them from the lab
   project directory: `ocp keys authorized-keys --purpose admin` for control
   planes, `ocp keys authorized-keys` for workers (see the README, "machines you
   own").

3. **Check** that `ssh root@10.90.0.11 true` works for all six from the machine
   that runs `ocp`.

4. **Clean snapshot.** Shut all six down and take the snapshot every run
   returns to:

   ```bash
   for id in 9101 9102 9103 9104 9105 9106; do qm snapshot $id clean; done
   ```

## Running a scenario

Before every run, roll all six back and start them:

```bash
for id in 9101 9102 9103 9104 9105 9106; do qm rollback $id clean && qm start $id; done
```

The rollback gives every VM its old SSH host key back, so OCP's
trust-on-first-use record (`.ocp/known_hosts`) stays valid as long as the same
lab project directory is used. A fresh project directory starts clean anyway.

Then, in a lab project directory, an `ocp.yaml` along these lines — a sketch,
check the exact keys against `docs/configuration.md`:

```yaml
name: lab
kubernetes:
  dist: rke2
control_planes:
  - { provider: ssh, host: 10.90.0.11, tls_san: [api.lab.example] }
  - { provider: ssh, host: 10.90.0.12 }
  - { provider: ssh, host: 10.90.0.13 }
workers:
  - name: lab
    provider: ssh
    nodes: [10.90.0.21, 10.90.0.22, 10.90.0.23]
```

`ocp apply`, then the scenario. "A machine is gone" is simulated from Proxmox:
`qm stop` for an outage, `qm rollback … clean` for a machine that came back
empty.

## The automated run: `xt/test-lab.t`

`xt/test-lab.t` holds every scenario the lab has to prove, one subtest each.
It never runs in `make test`; it runs through

```bash
make test-lab            # in the Docker image, --network host
```

and is driven entirely by environment variables, so whoever owns the lab (a
person, or CI on `main`) provides the access and this repository never needs
to reach the lab host itself. Without `OCP_LAB=1` the whole file skips with one
line. With `OCP_LAB=1` and a required variable missing, or a mistyped filter,
it bails out instead of going green by running nothing.

### Environment contract

| Variable | Required | Example | Meaning |
|---|---|---|---|
| `OCP_LAB` | opt-in | `1` | Without it nothing runs. |
| `OCP_LAB_CP_HOSTS` | yes | `10.90.0.11,10.90.0.12,10.90.0.13` | Control-plane addresses, comma or blank separated. Position N is the VM `<prefix>-cpN`. |
| `OCP_LAB_WORKER_HOSTS` | yes | `10.90.0.21,10.90.0.22,10.90.0.23` | Worker addresses. Position N is the VM `<prefix>-wN`. |
| `OCP_LAB_API_NAME` | yes | `api.lab.example` | The stable API name; goes into `tls_san` of the first control plane, and every control plane's API certificate must carry it. |
| `OCP_LAB_SSH_KEY` | yes | `/ci/lab_ed25519` | Private key root on the VMs accepts. Mounted read-only into the container at the same path; must be readable by uid 1000 (the image's `ocp` user). |
| `OCP_LAB_RESET_CMD` | yes | `ssh pve /root/lab-reset.sh` | Called as `sh -c '<cmd> "$@"' x NAME...` with the VM names a scenario uses; exits 0 once they are back on the clean snapshot and reachable. The test then checks root ssh itself. |
| `OCP_LAB_STOP_CMD` | optional | `ssh pve /root/lab-stop.sh` | Stops one VM (name as argument). Scenarios that need it skip without it. |
| `OCP_LAB_START_CMD` | optional | `ssh pve /root/lab-start.sh` | Starts one VM (name as argument). |
| `OCP_LAB_DIST` | optional | `rke2,k3s` | Only these distributions. Anything but `rke2`/`k3s` is an error. |
| `OCP_LAB_ONLY` | optional | `rke2-reapply,k3s-1cp-3w` | Only these scenario ids. An unknown id is an error. |
| `OCP_LAB_KEEP` | optional | `1` | Keep the project directory of a failed scenario and print its path. |
| `OCP_LAB_VM_PREFIX` | optional | `lab` | Prefix of the VM names handed to the hooks (default `lab` → `lab-cp1`, `lab-w1`). |
| `OCP_LAB_TIMEOUT` | optional | `1800` | Seconds per apply, destroy or update, and for workers to become Ready (default 1800). |
| `LAB_DOCKER_ARGS` | optional | `-v $PWD/lab:/lab:ro` | Extra `docker run` arguments, e.g. to mount what the hooks need (their scripts, the credentials to reach Proxmox). The hooks run inside the container. |

No PIN variables: the scenario that needs a PIN generates a random one per run
and feeds it through `--pins-stdin`. OCP itself never talks to Proxmox — the
three hooks are the only place the lab's own tooling appears.

### Scenarios

Each starts with the reset hook, a fresh temporary project (`ocp init`, an
`ocp.yaml` on the `ssh` provider) and `ocp apply`, then checks the result
through OCP's own commands (`ocp status --json`, `ocp version`, `ocp
kubeconfig`, `ocp node ls --json`) and over ssh: deployed successfully,
`ocp.yaml` unchanged by the apply, every node Ready, the API name in every
control plane's certificate.

| Id | What it proves |
|---|---|
| `rke2-1cp-3w` | RKE2, one control plane, three workers |
| `rke2-3cp-3w` | RKE2 with three control planes joining, tls-san on all three |
| `k3s-1cp-3w` | K3s, one control plane, three workers |
| `rke2-reapply` | a second `ocp apply` changes nothing and restarts no service |
| `rke2-fresh-checkout` | a checkout of only the committed files (no `.ocp/`) runs `ocp version` and `ocp update` (k480) |
| `rke2-destroy-reapply` | `ocp destroy`, then a clean apply in the same directory |
| `rke2-stable-endpoint` | skipped until k137 |
| `rke2-snapshot` / `rke2-restore` | skipped until k483 / k484 |
| `rke2-upgrade` | skipped until k485 |
| `rke2-node-rebuild` | skipped until k486 |
| `k3s-3cp-3w` | skipped until k488 |

Dev-mode projects use the lab key as the bootstrap key, so the VMs only need
to trust `OCP_LAB_SSH_KEY`; `lab-admin.pub` in "Building it" is that key's
public half. The fresh-checkout scenario runs in secure mode and pushes the
keys it generates over ssh first.

## Not decided yet

- Hetzner-only behaviour (server creation, networks, firewalls, robocop
  creating machines) is out of the lab's reach; that stays with the paid smoke
  worker path in `docs/development.md`.
