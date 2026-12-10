# Security model — PIN1 and PIN2

OCP's premise is that a cluster project should be safe to commit to git,
including its secrets. That works because every secret is encrypted at rest
with age/SOPS, and two independent PINs stand in front of the key material.

Which mode a project uses is chosen at `ocp init`. A dev-mode project can be
moved into secure mode later with `ocp keys secure` (below); there is no way
back.

## Secure mode (the default)

Every secret — `age.key.enc`, `keys.yaml`, `secrets.yaml`, `kubeconfig.yaml` —
is encrypted and safe in a public repository. Two PINs protect it:

- **PIN1 unlocks `age.key.enc`**, the master key behind every encrypted file in
  the project. Without it nothing is readable. This is the outer gate, by
  design.
- **PIN2 unlocks the private half of the admin SSH key** inside `keys.yaml`.
  That admin key is the *only* key any `ocp` command uses to reach a machine —
  on Hetzner, over SSH, or locally; control plane or worker. The one exception
  is a registered operator (a Leitstand, below), which brings an age identity
  and an SSH key of its own and runs without either PIN.

There is also a `robo-ssh` automation key, protected by PIN1 alone. It is
robocop's key: robocop joins and tears down workers with it. So its public
half **is** on machines, and it is a second way in: every worker carries it,
and on Hetzner the control plane does too, because OCP uploads it next to the
admin key and creates every server with both. Whoever has PIN1 can reach those
machines as root without PIN2. On the `ssh` provider you put it there
yourself, on the workers.

Which machine needs which public key, in secure mode:

| Machine | Needs | Why |
|---|---|---|
| control plane (`ssh`/`local`) | admin | every `ocp` command reaches it with the admin key |
| worker (`ssh` provider) | admin **and** robo | robocop joins and tears it down with robo; `ocp node rm`, `ocp ssh` and a join from the CLI use admin |
| any Hetzner server | admin and robo | uploaded through the API for you |

A worker with only one of the two works until the other one is needed: a
robocop join goes through on robo alone, then `ocp node rm` is refused and
leaves the node `Failed` with RKE2 still running on it.

Which commands prompt for what:

| Command | Prompts |
|---|---|
| `ocp status`, anything `--dry-run` | nothing — no SSH connection is opened |
| `ocp apply`, `ocp ssh`, `ocp update`, `ocp node add` | PIN2 (the admin key) |
| `ocp destroy` | PIN2 when an `ssh`/`local` node is involved |
| `ocp deploy-robocop` | PIN1 (credentials come out of the encrypted files); PIN2 only when `secrets.yaml` holds no join token, because it is then read over SSH from the first control plane with the admin key; with `secret_approved` also the PIN2 approval |
| `ocp robocop bundle` | PIN1 (the robo key, the join token and the Hetzner token come out of the encrypted files), run with the project key; PIN2 only when `secrets.yaml` holds no join token (read over SSH from the first control plane, as for `ocp deploy-robocop`); with `secret_approved` also the PIN2 approval |
| `ocp keys secure` | sets PIN1 and PIN2 (each twice); PIN2 once when it continues, or for `--drop-bootstrap` on a secure project |
| `ocp keys add-pin2` | PIN1 if `age.key` is not already unlocked, then a new PIN2 (twice); nothing when every admin key already has its PIN2 layer |
| `ocp keys operator add` / `rm` | PIN1, and PIN2 when there are machines to reach |
| anything, as an operator (`SOPS_AGE_KEY_FILE` + `OCP_OPERATOR_KEY`) | nothing — see below |

## Dev mode (`ocp init --nopassword`)

A single unencrypted SSH key at `.ocp/id_ed25519` and no PIN prompts, ever.
`kubeconfig.yaml` is still encrypted even in this mode. Use it for local
experiments and nothing you would mind losing.

## From dev mode to secure mode (`ocp keys secure`)

A dev-mode project's machines trust `.ocp/id_ed25519` and nothing else, and
secure mode never offers that key. Creating `keys.yaml` by hand would
therefore lock OCP out of every machine. `ocp keys secure` makes the switch in
the one order that cannot:

1. It sets PIN1 (unless `age.key.enc` exists already) and PIN2, and generates
   the admin and robo keys into `.ocp/keys.yaml.pending` — not `keys.yaml`,
   because `keys.yaml` is what makes a project secure for every other command.
2. It appends both public keys to `/root/.ssh/authorized_keys` on every
   machine of the cluster, logged in with the bootstrap key that still works:
   the control planes, and every worker an OCPNode names. A key that is
   already there is not added twice.
3. It logs in to every machine with the admin key, and with nothing else.
4. Only when every machine passed: `age.key.enc` and `keys.yaml` are written.
   Commit both.

```bash
ocp keys secure                     # PIN1, PIN1, PIN2, PIN2
ocp keys secure --drop-bootstrap    # and remove the bootstrap key afterwards
```

Before it asks for a PIN, the command checks `ocp.yaml`. A migration runs the
whole check `ocp apply` runs and lists every error at once on STDERR. On a
project that is already secure, `--drop-bootstrap` checks only the shape of
what it reads to find the machines (`control_planes`, `workers`, their hosts
and a pool's `nodes`), with the same lines. Either way a mistake exits 1
before PIN1, the cluster or any machine is touched.

If a machine fails, the command names it on STDERR and exits 1; the project
stays in dev mode, the staged keys stay in `.ocp/`. Fix the machine and run it
again: it continues with the same keys (PIN2 once, to unlock them).

After the switch it does what `ocp apply` would: on Hetzner it stores both
public keys in the project under `ocp-<name>-admin` / `ocp-<name>-robo`, where
dev mode had stored the bootstrap key, so servers created later get them; and
with robocop enabled it writes robocop's credentials Secret with the new robo
key and restarts a running robocop. When there is no cluster yet, robocop gets
them with the first `ocp apply`.

Workers listed in `ocp.yaml` that have not joined yet are not machines yet:
the command names them, and they need both keys before they join
(`ocp keys authorized-keys`).

The bootstrap key stays in `authorized_keys` until you remove it:
`ocp keys secure --drop-bootstrap` deletes its lines on every machine, logged
in with the admin key, and only where the admin key has just been accepted.
It never deletes `.ocp/id_ed25519` itself — it tells you when nothing it
reaches still trusts the key, and the rest is yours.

## A Leitstand: an operator that runs `ocp apply` unattended

A Leitstand — a control machine that reconciles the cluster on its own — cannot
answer a PIN prompt. It runs as an **operator** with two keys of its own, and
hands over only their public halves:

- an **age identity**, which it decrypts the project's SOPS files with. OCP
  reads it from `SOPS_AGE_KEY_FILE`, as sops does;
- an **SSH key**, which every machine of the cluster trusts and which OCP
  reaches them with when the run's age identity is the operator's. OCP reads
  the private half from the file `OCP_OPERATOR_KEY` names.

The human with the project key registers it once:

```bash
# on the Leitstand
age-keygen -o ~/.config/ocp/age.key          # prints its recipient, age1...
ssh-keygen -t ed25519 -f ~/.ssh/ocp-leitstand

# where the project key is (PIN1, PIN2)
ocp keys operator add --name leitstand \
    --ssh-pubkey ocp-leitstand.pub --age age1...
```

Before PIN1, `add` and `rm` check the shape of what they read of `ocp.yaml` to
find the machines (`control_planes`, `workers`, their hosts and a pool's
`nodes`). A mistake there is listed on STDERR with the same lines `ocp apply`
gives, exit 1, and nothing is asked or touched.

`add` first appends the SSH public key to `/root/.ssh/authorized_keys` on every
machine of the cluster — the control planes and every worker an OCPNode names —
logged in with the admin key. Only when every machine took it does it record
the operator: an entry in `keys.yaml` (purpose `operator`, the public key and
the age recipient, **no private key**) and the age recipient in `.sops.yaml`,
with `keys.yaml`, `secrets.yaml` and `kubeconfig.yaml` re-encrypted for it. A
machine that refuses is named and nothing is recorded; run the same command
again once it is fixed — it adds nothing twice. Commit the result.

From then on the Leitstand runs without a prompt:

```bash
SOPS_AGE_KEY_FILE=~/.config/ocp/age.key \
OCP_OPERATOR_KEY=~/.ssh/ocp-leitstand \
ocp apply
```

What changes under `SOPS_AGE_KEY_FILE` (set and not empty):

- That file is the age identity of every decrypt. PIN1 is never asked, and
  nothing lands in `.ocp/`: the identity is not copied to `.ocp/age.key`, and
  `.ocp/age.pub` is never derived from it. `age.key.enc` stays the project
  key behind PIN1. A missing or unreadable file is an error naming the
  variable.
- What OCP writes stays encrypted for the project key. Without `.ocp/age.pub`
  it reads the project's recipient off the committed files; when they cannot
  tell (several recipients, none of them known as an operator's), the write
  stops and says so — put the project's recipient (the first line of
  `ocp keys recipients ls` where the project key is) into `.ocp/age.pub`.
- With an operator's identity, `OCP_OPERATOR_KEY` must be set and hold the
  private half of exactly the key `keys.yaml` has for that operator; otherwise
  the run stops by name. An identity that is a recipient but no operator is
  refused when a machine has to be reached.

What an operator **cannot** do, by design:

- open the admin or robo private key: their inner age layer belongs to the
  project key alone. It reads `keys.yaml`, not the keys inside;
- give the PIN2 approval of `robocop.security_level: secret_approved` or
  `ocp inject-key` — refused, never prompted;
- make the first `ocp apply` of a cluster (no `kubeconfig.yaml` yet) — that
  one builds the machines with the admin and robo keys and is the project key
  holder's;
- write robocop's credentials Secret for the `secret` levels (it holds the
  robo private key). An existing Secret is left as it is with a `[WARN]`; a
  missing one fails the run until the project key holder runs `ocp apply` or
  `ocp deploy-robocop` once. `security_level: inject` needs only the public
  half and works as usual.

New machines: `ocp keys authorized-keys` (`all`) prints the operator keys
with the admin and robo key, so an `ssh`-provider host set up from it admits
the operators too. Hetzner servers created later get the admin and robo keys
only — run `ocp keys operator add` with the same arguments again after they
joined.

### Revoking an operator

```bash
ocp keys operator rm leitstand        # PIN1, PIN2
```

It removes every `authorized_keys` line carrying the operator's SSH key from
every machine, logged in with the admin key, then the `keys.yaml` entry and
the age recipient, and re-encrypts the files (`keys.yaml` is named among them)
— and, like
`ocp keys recipients rm`, says on STDERR what the operator could read until
now and what to rotate. A machine that cannot be reached does not hold up the
revocation: it is named, with the line to remove there by hand, the exit code
is 1, and the entry and the recipient go anyway.

## The Hetzner API token in the cluster

On a Hetzner cluster **with robocop in the cluster** (`robocop: true` or
`run: cluster`) `ocp apply` also stores the Hetzner API token in the cluster,
as the Kubernetes Secret `hetzner-api-token-hetzner` in `ocp-system` (key
`token`), because robocop reads it from there to create servers. Any cluster
admin can read that Secret, and the token can create and delete every server in
its Hetzner project.

With robocop off or external that Secret is not written, and `ocp apply`
removes one an earlier run left. The CLI then uses the token from
`secrets.yaml`, for the `hetzner-default` provider only. With an external
robocop the token is in its bundle instead (next section).

Use **one Hetzner project per cluster**. Then a compromised cluster reaches no
further than itself. `ocp.yaml` and the committed files do not hold the token
in the clear; the Secret (or, with an external robocop, the bundle) is the one
place it is.

## The kubeconfig checks the API server

`kubeconfig.yaml` holds the cluster CA (`certificate-authority-data`), and
every client OCP builds from it checks the API server's certificate against
that CA. The kubeconfig's server address is always in the certificate: it is
one of the control plane's tls-san entries, or `127.0.0.1`, which RKE2 and K3s
always include. A server that cannot show a certificate from the cluster CA
gets no request, so it never sees the admin client certificate.

Before k500, OCP removed the CA and set `insecure-skip-tls-verify: true`.
On the next `ocp apply`, an older project's `kubeconfig.yaml` gets the CA. The
CA is read from the ConfigMap `kube-system/kube-root-ca.crt` and is saved only
after a request that checks the certificate against it succeeds. One line on
STDOUT says so. If the CA cannot be added, a `[WARN]` on STDERR gives the
reason and the old file stays as it was. Until that apply, `ocp kubeconfig`
prints a `[WARN]` on STDERR. A kubeconfig you already merged with `ocp
kubeconfig -e` keeps the old settings until you export it again.

## The join token

`secrets.yaml` holds the cluster's join token as `join_token` (k501). It is
the `node-token` file of the first control plane, in the form
`K10<CA hash>::server:<secret>`, encrypted like every other value in the file.
It does not matter whether robocop runs. The token is never printed.

- `ocp apply` stores it at bootstrap: `[ok] Join token saved (encrypted to
  secrets.yaml)`.
- On an existing cluster, `ocp apply` stores a missing token and replaces one
  that differs from the control plane's. It does this only with a key the run
  already holds, so it never asks for a PIN2 just for this. Without such a
  key a missing token stays missing and a `[WARN]` says so.
- Joins read it from `secrets.yaml` first and from the control plane over SSH
  only when it is not there. With a stored token, the robocop credentials
  Secret and the bundle need no SSH and no PIN2 for the token.

What it grants: whoever can read the token can join a machine to the cluster,
as a node or as a control plane. That is every holder of the project key and
every operator, because an operator is a recipient of `secrets.yaml`. The
token is also in the Secret `robocop-credentials` when robocop runs in the
cluster, and in the bundle in clear text.

Why it is stored: the project files alone can then join another control plane
after the first one is gone, and restore the cluster onto new machines.

Rotation: `ocp keys recipients rm` and `ocp keys operator rm` name
`join_token` among the secrets to rotate, because a removed recipient could
read it. `ocp apply` stores the control plane's token when it differs from
the stored one. The other commands that join machines read the token but do
not store it yet (k503 plans that).

## The robocop bundle

`ocp robocop bundle` (with `robocop: { run: external }`) writes a JSON file
for the external robocop. It holds, in **clear text**: the provider token, the
robo SSH key, the cluster's join token and URL, and a ServiceAccount token. Treat
it like a decrypted `secrets.yaml`.

- It is written mode 0600, by default to `.ocp/robocop-bundle.json`. `.ocp/`
  is gitignored and stays out of git; never commit the bundle, and keep it out
  of any other path git sees. With `--output -` the bundle goes to STDOUT and
  the command refuses at a terminal.
- A robocop that reads a bundle readable by group or others warns on STDERR.
- The bundle's kubeconfig is the token of the ServiceAccount
  `ocp-system/robocop-external`. To revoke it, delete the Secret
  `robocop-external-token` and run `ocp robocop bundle` again.
- After `ocp keys secure` the bundle still has the old robo key. Cut a new one
  and restart robocop.

### robocop's RBAC

Secrets are the same for both robocop variants (k497): `get` only, and only in
`ocp-system`. No list, no watch, no other namespace. The in-cluster ClusterRole
`robocop` (`share/robocop/rbac.yaml`) does not name Secrets at all. A Role
`robocop` in `ocp-system` grants `secrets: get`, and a RoleBinding binds it to
the ServiceAccount `ocp-system/robocop`. The external role does the same for
`robocop-external` (a Role in `ocp-system`). The one Secret read is the token
Secret of an OCPNodeProvider, by name. The Deployment's `robocop-credentials`
env is resolved by the kubelet, not through this ServiceAccount.

The external RBAC (`share/robocop/external/rbac.yaml`, k499) is narrower than
the in-cluster one in everything else:

- OCPNodes: no `create`. The CLI writes OCPNodes, robocop only reconciles them.
- OCPNodeProviders and the cluster object (`ocpclusters`): `get` only, one by
  name. The in-cluster ClusterRole has `get`, `list` and `watch` on
  `ocpclusters` (read only, no write verb) and the full verb set on
  OCPNodeProviders.
- Core Nodes: `get`, `list`, `patch` and `delete`, without `watch` and
  `update`. The in-cluster role has both.
- Leases: `get` and `update` on the one Lease `robocop-external`, and no
  `create`. RBAC cannot restrict a create to a name, so a create grant would
  let the token make any Lease in `ocp-system`, the cluster lock's among them.
  `ocp robocop bundle` creates the Lease with the admin kubeconfig.

## What goes into git

**Commit these** — all encrypted, safe in a public repo:

```
ocp.yaml          keys.yaml         secrets.yaml
age.key.enc       kubeconfig.yaml
```

**Never commit `.ocp/`.** It is local, gitignored state: the decrypted key
cache and the learned SSH host keys. The cluster's own state lives in the
cluster, not here. `ocp init` sets the ignore rule up for you.

## Getting the public keys out

To authorise OCP on a machine you own (the `ssh` and `local` providers), put
its public keys into its `authorized_keys`. `ocp keys authorized-keys` prints
exactly those lines:

```bash
ocp keys authorized-keys                    # admin + robo: an ssh worker
ocp keys authorized-keys --purpose admin    # admin: a control plane
ocp keys authorized-keys --purpose automation   # robo alone
ocp keys authorized-keys --purpose operator     # the operators' keys alone
```

`all` includes every operator key (see the Leitstand section above); a
project without operators is complete without them.

It puts **only** `authorized_keys` lines on STDOUT and every diagnostic (key
names, what each key is for) on STDERR, so it pipes cleanly:

```bash
ocp keys authorized-keys | ssh root@worker 'cat >> ~/.ssh/authorized_keys'
ocp keys authorized-keys --purpose admin | ssh root@controlplane 'cat >> ~/.ssh/authorized_keys'
```

It needs PIN1 at most, never PIN2, and works before any cluster exists. In a
`--nopassword` project it prints `.ocp/id_ed25519.pub`, the only key there is.
`ocp keys show --purpose admin` prints the admin key alone, as before.

When a machine refuses a key, the error names which one is missing and the
`ocp keys authorized-keys --purpose …` line that adds it. `ocp ssh` gives the
same diagnosis: it probes the target once before handing over the terminal, for
every target, and if the key is refused it prints that text and then lets ssh
run anyway. An unreachable host or a name that does not resolve is not a
refused key and gets no such text.

## Losing a PIN

Stated plainly, because there is no support channel that can undo it:

- **Lost PIN1** — everything in the project is unreadable. No recovery inside
  OCP. By design.
- **Lost PIN2** — the admin key is gone, and with it SSH access to every
  machine in the cluster. No recovery inside OCP either; out-of-band console
  access (Hetzner's web console, a KVM) is the only way back onto the machines.
- **A PIN2 that was never set** — a project made before the fix for a PIN2 of
  `"0"` can hold an admin key stored under PIN1 alone. That one is recoverable:
  with PIN1, `ocp keys add-pin2` re-encrypts the same key under a new PIN2
  (asked twice) and no machine changes. It touches only keys without the
  layer; it cannot bring back a PIN2 that was set and lost. Commit `keys.yaml`
  afterwards.
- **Lost `.ocp/`** — harmless. A fresh `git clone` plus PIN1 regenerates it.

## See also

- [`ocp.yaml` reference](configuration.md)
- [robocop](robocop.md) — where it runs, and how join token and automation key reach the controller
- ADRs [0005](adr/0005-commit-the-encrypted-files.md),
  [0006](adr/0006-two-tier-ssh-keys.md),
  [0027](adr/0027-one-admin-key-reaches-every-machine.md)
