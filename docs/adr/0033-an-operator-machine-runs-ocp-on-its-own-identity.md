# 0033. Let an operator machine run ocp unattended on its own age identity and its own SSH key

Date: 2026-12-09
Status: accepted

## Context

Until October 2026 every `ocp` run that changed a cluster needed a human: PIN1
opens `.ocp/age.key.enc`, the project's one age identity, and PIN2 opens the
admin SSH key in `keys.yaml` (ADR 0006, ADR 0027). That is right for a person
at a terminal and wrong for a machine that is meant to keep a cluster in
line on its own — a control station ("Leitstand") that runs `ocp apply` from a
job, with nobody there to type a PIN.

Two shortcuts were at hand and both were bad:

- Give the station the project's age key. Then it can open every inner key
  layer in `keys.yaml`, the admin key included, and revoking it means
  re-keying the whole project.
- Give it the admin key without PIN2. That brings back exactly the
  unencrypted credential with root on every node that ADR 0027 removed.

k212 (decided 2026-10-01) made the first half possible: `.sops.yaml` can list
further age recipients, and `ocp keys recipients add|rm` re-encrypts
`keys.yaml`, `secrets.yaml` and `kubeconfig.yaml` for them. Its open question
F4 — may such a recipient run `ocp apply` unattended, or does PIN2 stay with
the person? — was answered by the maintainer the same day: **yes**, the
station works unattended with a key of its own, the person's admin key keeps
PIN2, and revoking the station also takes its SSH key off the nodes. That
became k216.

## Decision

An operator is a machine with its own age identity and its own SSH key pair,
both generated on the operator and never leaving it. The project learns only
the public halves.

- **`ocp keys operator add --name NAME --ssh-pubkey FILE --age AGE1`**, run
  by whoever holds the project key, puts the SSH public key onto every
  machine first (using the admin key), then writes a `keys.yaml` entry with
  `purpose: operator` and no private half, and adds `AGE1` as a SOPS
  recipient. Secure mode only; idempotent; a collision in name, SSH key or
  age key is an error.
- **`ocp keys operator rm NAME`** takes the SSH key off every machine, the
  entry out of `keys.yaml` and the recipient out of `.sops.yaml`, re-encrypts,
  and prints which secrets to rotate — what the operator could read before
  stays readable to it.
- **On the operator**, `SOPS_AGE_KEY_FILE` is the identity for every decrypt
  in `OCP::Secrets` and `OCP::Keys`: no PIN1, nothing written to `.ocp/`.
  `OCP_OPERATOR_KEY` names the private SSH key; `OCP::ClusterKey` checks it
  against the entry and uses it without PIN2.
- **The inner layers stay the project key's.** The operator decrypts
  `keys.yaml` but opens neither the admin nor the robo private key in it.
  So it cannot do what needs them: a first deploy is refused (no kubeconfig
  yet, robocop would need the robo private key), and every PIN2 approval —
  `ocp inject-key`, approving a secret — is refused before any prompt, naming
  the operator. An apply that finds the `robocop-credentials` Secret in place
  leaves it alone with a `[WARN]`; one that finds it missing fails.

Built in `d6dc7cb` (2026-10-16), argument handling fixed in `c8f4d9d`, and
verified live on 2026-10-18: `ocp apply` and `ocp ssh` on the operator without
any PIN prompt, `ocp inject-key` refused naming the operator, and after
`ocp keys operator rm` SSH refused on all three nodes.

### Alternatives rejected

- **Share the project age key with the operator** — opens the admin and robo
  private keys, and revocation means re-keying everything.
- **An admin key without PIN2 for automation** — the unencrypted root-on-all-
  nodes credential ADR 0027 removed, under a new name.
- **Keep PIN2 with the person and let the operator only read** (k212 F4's
  other option) — then the operator cannot run `ocp apply`, which was the
  point.
- **Select the operator key by a command-line option** — it would be needed on
  every command; an environment variable set once on the station is what the
  station has (k216's note).

## Consequences

- **ADR 0027's "two tiers, and only two" no longer describes every key on a
  machine.** The robo key and the admin key are still the project's only two
  tiers, and nothing about them changed. An operator key is a third kind of
  key in `authorized_keys`: not the project's, held by another machine, named,
  and removable one by one. Root on every node without a PIN is exactly what
  ADR 0027 refused for the bootstrap key; it is accepted here because the
  private half never sits in the project or on the person's disk, and because
  `operator rm` revokes it everywhere.
- Revocation is two acts that must both happen: `operator rm` removes access
  to future content and to the nodes, and the rotation it names — the Hetzner
  token, the kubeconfig credentials — covers what the operator already read,
  including git history.
- Some actions stay human by construction: a first deploy and every PIN2
  approval. An unattended operator cannot inject robocop's key after a
  restart (ADR 0028).
- An operator added later than a machine reaches that machine only through
  `operator add`'s own distribution step. k216 recorded at its close that a
  Hetzner server created *after* `operator add` does not get the operator key
  (workaround: run `add` again); this ADR has not re-checked whether that is
  still so.
- A globally set `SOPS_AGE_KEY_FILE` makes OCP treat the person's own run as
  a foreign identity and refuse the project; the README says so.
- With several people and stations holding keys, two runs can start at once.
  That is k481's cluster-wide lock (decided 2026-12-09, not built); ADR 0032
  records that whoever holds the keys may operate the cluster.
