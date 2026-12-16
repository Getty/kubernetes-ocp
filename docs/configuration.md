# `ocp.yaml` reference

`ocp.yaml` is the spec: what you want the cluster to be. It lives in your
project directory, it is meant to be committed, and `ocp apply` reconciles the
real cluster towards it. Cluster *status* never goes in here — that is read
back from the cluster itself (`ocp status`).

Keys are **snake_case only**. There is no key normalisation, so a stray
`controlPlanes:` or `k8s:` is silently ignored rather than aliased. If a
setting seems to have no effect, check its spelling first.

## Annotated example

```yaml
name: mycluster                # cluster name; also the "ocp-cluster" label

api_endpoint: api.example.com  # optional: the one name (or address) clients
                               # reach the API at -- see "One API endpoint
                               # for several control planes" below

kubernetes:
  dist: rke2                   # rke2 (default) or k3s
  version: ''                  # empty = OCP::Versions' pinned default,
                               # not "latest upstream"
  etcd: false                  # k3s only: true = embedded etcd, false (default)
                               # = SQLite -- see "K3s: etcd or SQLite" below

control_planes:                # Hash (1 CP), Hash + `nodes: N` (N identical
  provider: hetzner            # CPs), or an Array of hashes (mixed).
  server_type: cx32            # rke2 deploys every entry; k3s only the first.
                               # At most 7 either way (etcd): `nodes:` and the
                               # list both. An even count gets a [WARN].
  location: fsn1               # One name for all of them: api_endpoint above.
  image: debian-13
  network: cai-live            # optional, hetzner only: an EXISTING Hetzner
                               # network (name or id) the server joins. OCP
                               # creates and deletes no network
  firewalls: [cai-live-cluster] # optional, hetzner only: EXISTING firewalls
                               # (names or ids) attached at creation
  address: private             # public (default) or private: which address OCP
                               # uses -- private is the server's address in
                               # `network` (needs it), see "A Hetzner cluster
                               # on a private network" below
  tls_san: [api.hz.example]    # optional, any provider: extra names or
                               # addresses for the API server certificate
  routes:                      # optional, hetzner only: static routes the
    - to: 10.230.30.0/24       # node's OS gets; via: gateway is the first
      via: gateway             # address of `network`'s ip_range (needs it),
                               # or an IPv4 next hop. See "Static routes
                               # through the network gateway" below

workers:                       # optional pools; each becomes Pending OCPNode
  - name: pool1                # CRs on `ocp apply` (CR-first — see below)
    provider: hetzner
    server_type: cpx22         # required on a hetzner pool: no default
    nodes: 3                   # a count, at most 10; an ssh pool lists its
                               # hosts instead
    network: cai-live          # optional, as on the control plane: every
    firewalls: [cai-live-cluster] # worker of the pool gets them (robocop too,
    address: private           # through its OCPNode)
    routes: [{ to: 10.230.30.0/24, via: gateway }]   # as on the control plane

ssh:
  private_key: .ocp/id_ed25519
  public_key: .ocp/id_ed25519.pub

robocop: true                  # optional; off without a robocop: block, whatever
                               # the provider. true/false (or 1/0) or a
                               # mapping, never a string like no or off
                               # true = { run: cluster }: in the cluster
                               # run: external = on a host you pick, started
                               # from `ocp robocop bundle` (docs/robocop.md)
                               # mapping form: robocop: { image: repo:tag }
                               # pins the robocop image (default: raudssus/ocp:
                               # <version of this ocp>, see docs/robocop.md)

network:                       # optional; Cilium LB-IPAM + L2 announcement
  pod_cidr: 10.42.0.0/16       # default; cluster-cidr + Cilium pod pool, set at
                               # install only (a running cluster keeps its pool;
                               # ocp status reports a difference). Must be /23 or
                               # wider and stay clear of 10.43.0.0/16 (services),
                               # node addresses and lb_pool
  lb_pool:
    cidr: 10.0.0.240/28        # or: start / stop
  l2:
    interfaces: ['^eth[0-9]+$']  # anchored regexes; default covers eth*/en*

lbipam: false                  # optional, default false; the default LB pool
                               # takes over the host IP via ARP, breaking
                               # sshd/apiserver — opt in only with a plan

gateway:                       # optional; how the Cilium Gateway is reached
  mode: load_balancer          # load_balancer (default): a LoadBalancer
                               # Service, addressed by LB-IPAM (lbipam: true).
                               # host_network: Envoy listens on 80/443 of the
                               # nodes node_selector picks -- for Hetzner
                               # Cloud, see "The Cilium Gateway on Hetzner"
  # node_selector:             # host_network only, and required there: the
  #   ocp.io/gateway: "true"   # labels of those nodes (e.g. a pool's labels:)

gpu:
  enabled: true                # default true; false skips GPU entirely
  driver: host                 # host (Rex installs it) | operator (GPU
                               # Operator's driver DaemonSet)
  toolkit: true                # default true: the GPU Operator runs its
                               # container toolkit, which writes the CDI
                               # specs. false (a host bringing its own
                               # toolkit, e.g. DGX/GB10): the operator runs
                               # none, and OCP writes the CDI specs on every
                               # node with a GPU (via the provider CR on
                               # workers) -- only those that do not resolve
  amd:                         # optional; absent = the defaults below. An
                               # unknown key or value is refused
    allocation: device-plugin  # device-plugin | dra | none
    resource_naming: single    # single | mixed, for the device plugin
    labeller: true             # AMD's node labeller
    metrics: false             # AMD's device-metrics-exporter
    integrated: false          # set up an integrated AMD GPU on every node
                               # (set at a node's install, like toolkit:
                               # a change reaches a joined node only when it
                               # is joined again)

ssl:
  email: admin@example.com     # enables Let's Encrypt issuers; omit for
                               # self-signed only (avoids ACME rate limits)

registry:
  name: ocp.internal           # local registry hostname (default)
  cache: ''                    # external docker.io pull-through cache URL
  upstream: ''                 # external registry served under `name`,
                               # instead of the built-in ocp-registry

system:                        # detected from the host at `ocp init`; every
                               # node gets it, workers via the provider CR
  timezone: Europe/Berlin
  locale: de_DE.UTF-8
  ntp: true

nocert: false                  # true disables cert-manager entirely
```

## `workers:` is input, not state

This one surprises people, so it is worth stating plainly. On the **first**
`ocp apply`, each worker pool is translated into `OCPNodeProvider`/`OCPNode`
custom resources in the cluster. After that, `ocp.yaml`'s `workers:` section is
never read again.

From then on you manage nodes either imperatively:

```bash
ocp node add worker-1 --role worker
ocp node rm worker-1
```

…or by editing the CRs directly. The robocop controller — or the CLI when
robocop is off — reconciles them. Editing `workers:` in `ocp.yaml`
on an existing cluster changes nothing.

## The address a node registers by

A node registers by one InternalIP, the RKE2/K3s `node-ip`. `node_ip:` on a
control plane, or `ocp node add NAME --node_ip ADDRESS` for a node, sets it.
Without it, a joining node registers the address of its route to the join
server (`ip route get`), not that of its default route: every worker and
every control plane after the first. The first control plane has nothing to
join and registers its default route's address. On a host with several
networks, set `node_ip:` when that is not the address the other nodes reach
it by.

## One API endpoint for several control planes

`api_endpoint` is the host name or address your clients use for the API
server. You keep it pointed at the control planes: round-robin DNS, your own
load balancer, whatever fits. OCP creates no load balancer and no VIP, on
Hetzner and on your own machines alike. One control plane may set it too.

```yaml
api_endpoint: api.example.com
```

- Every control plane's API server certificate carries the name: it joins
  the tls-san list each one is installed or joined with, as a `tls_san:`
  name does.
- `kubeconfig.yaml` and `ocp kubeconfig` name `https://api.example.com:6443`.
  The cluster CA stays in them, so kubectl verifies the name.
- OCP itself keeps talking to the first control plane's address, so
  `ocp apply` works before the name resolves. `kubeconfig.yaml` keeps that
  address in an extension of its own (`ocp.internal/control-plane`) that
  kubectl ignores, and `ocp kubeconfig` leaves it out.
- `ocp apply` prints a `[WARN]` on STDERR when the name does not resolve,
  does not answer on 6443, or answers with a certificate that lacks it.
- Workers and further control planes still join at the first control plane,
  not at the name.

Setting it on a running cluster rewrites `kubeconfig.yaml` on the next
`ocp apply`, and removing it gives the first control plane's address back.
The certificates of the running control planes do not get the name by
themselves: RKE2 and K3s keep a certificate once they issued it. `ocp apply`
and `ocp status` report it as drift, one entry per control plane, with the
manual step: add the name under `tls-san:` in `/etc/rancher/rke2/config.yaml`
(`k3s` for K3s), then `systemctl stop rke2-server && rke2 certificate rotate
&& systemctl start rke2-server`, one control plane at a time. The same check
reports a first control plane whose certificate lacks the addresses of
control planes that came later, as on a fresh Hetzner cluster, where the
others had no address yet when the first was installed.

`api_endpoint` is one host name or IP address, without a port and without
`https://`: `api_endpoint: must be a host name or IP address (what clients
reach the API server at, without a port), not 'api.example.com:6443'`.

## A Hetzner cluster on a private network

A Hetzner control plane and a Hetzner worker pool can join a network and get
firewalls that already exist in the Hetzner project:

```yaml
control_planes:
  provider: hetzner
  server_type: cpx32
  location: fsn1
  network: cai-live            # name or id
  firewalls: [cai-live-cluster] # names or ids
  address: private
  tls_san: [api.hz.example]

workers:
  - name: w
    provider: hetzner
    server_type: cpx32
    nodes: 2
    network: cai-live
    firewalls: [cai-live-cluster]
    address: private
```

OCP uses what is already there. It creates, changes and deletes no network
and no firewall, and `ocp destroy` leaves them alone. A name is looked up in
the project, and an id is taken as it is. A network or firewall that does not
exist stops the server before it is ordered: `Hetzner server 'hz-police1':
there is no Hetzner network 'cai-live' in this project. OCP uses an existing
network and creates none: …`. The network needs a subnet in the location's
network zone (`eu-central` for `fsn1`), or Hetzner gives the server no
address in it. Firewalls are attached when the server is created. A server
that already exists is not moved into a network, and it gets no firewalls.

`address: private` makes the server's address in `network` the one OCP uses
for everything:

- SSH and the install connect there, so the machine that runs `ocp apply`
  must reach the network, for example through a WireGuard tunnel to it.
- The first control plane registers there (its `node-ip`), unless `node_ip:`
  names another address. RKE2 then advertises the API and etcd on it.
- The tls-san holds that address and every `tls_san:` name. It does not hold
  the public address.
- The kubeconfig `server:` and the URL the workers and further control planes
  join at use that address. A worker that joins there registers its own
  private address.
- robocop reaches the workers it creates at their private address.
  `status.publicIP` on the OCPNode is the address OCP connects to, so here it
  holds the private one.

On later `ocp apply` runs OCP finds the control plane by `private_ip:`, where
it would read `public_ip:` with the public address. Set `private_ip:` to the
first control plane's private address once it is known. `public_ip:` is not
read under `address: private`.

Without `address:` (or with `address: public`) a server in a network is
still reached at its public address, as before.

The servers keep their public IPv4, so they can reach the internet. The API
(6443) and the supervisor (9345) still listen on every address. OCP does not
bind them to the private one, so what keeps them off the public address is
the firewall: give it no inbound rule for 6443 or 9345 from outside the
network. Hetzner firewalls drop inbound traffic that no rule allows, and a
firewall applies to the public interface only.

Give the cluster nodes a firewall of their own, never the one of an edge
machine. An edge firewall opens the edge's public ports (80/443, a WireGuard
port), and on a cluster node those would reach the API or, with
`gateway.mode: host_network`, Envoy directly, past the edge. A firewall that
is attached through a label selector reaches a cluster node too if the node
carries that label, so check the labels as well as `firewalls:`. A cluster
firewall allows SSH inbound from the machine that runs `ocp` and nothing else
from outside. Traffic to 6443, 9345 and 80/443 comes from the network only
(for example 10.200.0.0/16), and the firewall does not filter that traffic
anyway.

Workers that robocop creates get `network`, `firewalls` and `address` through
their OCPNode (`spec.network`, `spec.firewalls`, `spec.address`). The OCPNode
CRD has to declare those fields before the OCPNodes are written; `ocp apply`
applies it first. `ocp node add` has no flags for them yet. On a node added
that way, set the fields in its spec.

## Static routes through the network gateway

A server in a Hetzner network keeps its public default route. It reaches the
network itself through the private interface, but nothing that lies behind
the network, such as a lab that a gateway machine in the network routes to.
`routes:` on a Hetzner control plane or worker pool gives the nodes' OS a
route for each such range:

```yaml
control_planes:
  provider: hetzner
  server_type: cpx32
  location: fsn1
  network: cai-live            # ip_range 10.200.0.0/16
  address: private
  routes:
    - to: 10.230.30.0/24       # the lab
      via: gateway             # 10.200.0.1

workers:
  - name: w
    provider: hetzner
    server_type: cpx32
    nodes: 2
    network: cai-live
    address: private
    routes: [{ to: 10.230.30.0/24, via: gateway }]
```

Each node then has `10.230.30.0/24 via 10.200.0.1`. For the traffic to
arrive, the Hetzner network needs a route of its own for that range, to the
machine that forwards it (`hcloud network add-route`). OCP does not set that
route; whoever runs that machine sets it.

`via: gateway` is the network's gateway: the first address of the
network's `ip_range`, which Hetzner reserves for it (10.200.0.0/16 gives
10.200.0.1). OCP reads the `ip_range` from the Hetzner API when it installs
the node, so `via: gateway` needs `network:`. `via:` can also be an IPv4
address, the next hop itself.

The install writes the routes before RKE2 or K3s starts, so the API server,
etcd and Cilium come up with them in place. If a route cannot be set,
because the gateway is not reachable on the private interface, the install
fails and names that route. The node keeps the routes:

- `/etc/ocp/routes` lists them, and `/usr/local/sbin/ocp-routes` sets them
  with `ip route replace`, which changes nothing when a route is already
  there.
- `ocp-routes.service` runs it at every boot, after `network-online.target`
  and before the RKE2/K3s service. It waits up to 60 seconds for the gateway,
  because the private interface can come up after `network-online.target`.
- `ocp-routes.timer` runs the service every minute. When the private
  interface goes down and comes back, its routes are gone. Whatever manages
  the interface on the image (cloud-init with ifupdown or netplan, Hetzner's
  `hc-utils`, dhclient or dhcpcd), the timer sets them again within a minute.
- A dhclient exit hook and, where ifupdown is installed, an `if-up.d` script
  set them again as soon as a lease is bound or the interface is up.

Routes are written when a node is installed, and only then. Once
`kubeconfig.yaml` exists, `ocp apply` reconciles the cluster and does not
install the first control plane again, so a changed `routes:`, a dropped route
or `routes: []` does not reach it. A worker or a further control plane gets
its routes when it is installed. Its OCPNode carries them as `spec.routes`,
with `via: gateway` as written, and the provider resolves the gateway at that
install. A node that is already Ready is not installed again, so it does not
get a changed `routes:`. The same holds for a control plane that is already
running: set the routes on it by hand (edit `/etc/ocp/routes`, then run
`/usr/local/sbin/ocp-routes`), or replace the node. On an `ssh` or `local`
machine OCP does not touch the routes, and `routes:` is refused there.

## The Cilium Gateway on Hetzner: host-network mode

The Cilium Gateway (`cilium-gateway` in `kube-system`) normally gets its
address from a LoadBalancer Service: LB-IPAM hands out an address from
`network.lb_pool` and an L2 announcement answers ARP for it. On Hetzner Cloud
that address is unreachable. A Hetzner network delivers only the addresses
Hetzner assigned, so an announced address goes nowhere, publicly or in the
private network.

`gateway: { mode: host_network }` puts Cilium's Gateway API in host-network
mode instead. Envoy listens on the Gateway's listener ports, 80 and 443,
directly on the nodes that `node_selector` picks. Something in front sends the
traffic to those nodes' private addresses. In the setup this was built for, an
edge machine outside the cluster holds the only public IP, and its Traefik
forwards the components' host names to a gateway worker at its private
address. No node needs a public IP and no hcloud Load Balancer is involved.

```yaml
gateway:
  mode: host_network
  node_selector:
    ocp.io/gateway: "true"

workers:
  - name: gw                   # a pool of one: the gateway worker
    provider: hetzner
    server_type: cpx32
    nodes: 1
    network: cai-live
    firewalls: [cai-live-cluster]
    address: private
    labels:
      ocp.io/gateway: "true"   # what node_selector picks
```

Any label works, and so does any node that carries it, a control plane
included. A pool's `labels:` go on every worker of that pool, so a pool of one
labels exactly one machine. Quote `"true"`: a label value is a string.

OCP passes the mode to Cilium as Helm values: `gatewayAPI.hostNetwork.enabled`,
`gatewayAPI.hostNetwork.nodes.matchLabels` from `node_selector`, and
`NET_BIND_SERVICE` for the `cilium-envoy` DaemonSet
(`envoy.securityContext.capabilities.keepCapNetBindService` plus that
capability in its list). Cilium's Envoy starter drops every capability before
Envoy starts unless it is told to keep that one, and without it Envoy cannot
bind ports below 1024. The values reach the Cilium install and every Cilium
upgrade. `cilium.helm_values` is merged over them, so it can still override
the `envoy` part.

`ocp apply` sets up the Gateway as before and waits until Cilium accepts it.
Then it names the nodes Envoy listens on:
`Gateway host network: Envoy listens on 80/443 of w1 (10.200.0.3)`. It does not
wait for a LoadBalancer address, because none comes. On a first apply the
Gateway is set up before the workers exist, so the line reads `no node carries
ocp.io/gateway=true yet` and is no error. `lbipam: true` still works next to
it, for other LoadBalancer Services.

### Trade-offs

- **One node unless you label more.** Traffic reaches the cluster only through
  the labelled nodes. With one gateway node, losing it means losing ingress
  until another node is labelled. For failover, label two or more workers and
  list all of their private addresses as backends in the edge proxy, with a
  health check.
- **Envoy binds every address of the node.** That includes the node's public
  IPv4. Keep the public side closed with the Hetzner firewall: give it no
  inbound rule for 80 or 443. A firewall applies to the public interface only,
  so the edge proxy still reaches the node through the network.
- **The mode is cluster-wide.** Cilium applies host-network mode to every
  Gateway of the cluster, not just `cilium-gateway`. Two Gateways with the
  same listener port on the same node collide.
- **Envoy has to run in its own DaemonSet**, Cilium's default since 1.16.
  `cilium.helm_values.envoy.enabled: false` runs Envoy inside the Cilium agent,
  where OCP grants no `NET_BIND_SERVICE`, so that combination is refused.
- **A running cluster changes mode only with a Cilium upgrade.** `ocp apply`
  does not re-run the Cilium Helm release. After changing `gateway:` on a
  running cluster, run `ocp update --component cilium --force`, as for
  `cilium:`. `ocp status` reports a mode that differs from `ocp.yaml` as
  drift: `Gateway mode: Cilium runs the Gateway in load_balancer mode,
  ocp.yaml expects host_network (gateway.mode)`, with that command as the
  step. It reads the mode from Cilium's `cilium-config` and reports a
  differing `node_selector` the same way, as `Gateway node selector`.

### What was not chosen

- **LB-IPAM with a private address.** Hetzner delivers an address it did not
  assign only through a route in the network (`destination` → a server). OCP
  would have to write that route into a network it does not own, and it creates
  and changes no network.
- **NodePort.** The edge proxy would have to target high ports that Kubernetes
  picks per Service, instead of 80 and 443.
- **A Primary IP on a worker.** You can still assign one by hand: a Hetzner
  Primary IP on the gateway worker makes that worker publicly reachable, and
  with `mode: host_network` Envoy answers on it. In that case the firewall must
  allow 80/443 from outside, and every trade-off above applies to the public
  address. OCP does not create or assign a Primary IP. Where an edge machine
  holds the public IP, it is not needed.

## What `ocp apply` refuses in these keys

`ocp apply` checks `ocp.yaml` first and lists every error at once on STDERR.
These shapes used to be read wrongly and are refused:

- **`robocop:`** takes only `true` or `false` (`1` and `0` too) or a mapping of
  `enabled`, `security_level`, `image` and `run`. A string like `no` or `off`
  is refused: `robocop: must be true, false or a mapping (enabled,
  security_level, image, run), not 'no'; write robocop: false`. So is
  `robocop: external`, with the hint `write robocop: { run: external }`.
  `run` is `cluster` or `external` (`robocop.run: must be cluster or external,
  not 'x'`). `run: external` with `security_level: inject` is refused, because
  inject hands the key to a robocop pod and an external robocop has none.
- **A worker pool's `nodes:`** depends on its provider. An `ssh` pool lists its
  hosts, each a host name or IP address or a mapping with `host`:
  `nodes: [w1.example, { host: 10.0.0.7 }]`. Every other provider counts its
  machines: `nodes: 3`, a whole number, at most 10 per pool. The 10 is OCP's
  own limit for now, not Hetzner's or Kubernetes', and it will be raised when
  someone needs bigger pools. An ssh pool's list is not counted and has no
  such limit. Above it: `worker pool 'big': nodes must be at most 10, not
  '11'; 10 machines is OCP's limit for a pool for now (see
  docs/configuration.md)`. `ocp status`, `ocp keys operator add|rm`,
  `ocp keys secure --drop-bootstrap` and `ocp node ls --json` read the count
  too and refuse the same line; `ocp destroy` does not read it.
- **`control_planes:`** holds at most 7 control planes, as a list just as with
  `nodes: N`: every control plane is an etcd member, and etcd advises no more
  than 7. An even count (2, 4 or 6) is not refused, but on rke2 `ocp apply`
  prints a `[WARN]` on STDERR and ends WITH WARNINGS: etcd needs a majority
  of its members up, so 4 control planes tolerate no more failures than 3 do;
  add one or remove one. k3s gets no such line: it deploys only the first
  control plane.
- **The other on/off switches** take only `true` or `false` (`1` and `0` too),
  as `robocop:` does: `gpu.enabled`, `gpu.toolkit`, `gpu.amd.labeller`,
  `gpu.amd.metrics`, `gpu.amd.integrated`, `lbipam`, `nocert` and `system.ntp`.
  A string such as `no` or `off` is refused, because it used to count as true
  (`gpu: { enabled: no }` left the GPU stack on, `nocert: no` left cert-manager
  out). The line names the key and, for a string that spells a boolean, what
  was meant: `gpu.enabled: must be true or false, not 'no'; write enabled:
  false`. Any other string, a list or a mapping gets the same line without the
  hint.
- **An ssh pool names its machines with `host:` or with `nodes:`**, not with
  neither and not with both. `host:` is one machine and `nodes:` a list of
  them. With neither, the pool got no worker and nothing said so; with both,
  `nodes:` is read and `host:` is not. `nodes: []` is allowed and means the
  pool has no machines yet. The lines read `an ssh pool needs host (one
  machine) or nodes (a list of machines); with neither it gets no worker --
  nodes: [] says it has none yet` and `an ssh pool takes host (one machine) or
  nodes (a list of machines), not both; beside nodes, host is not read`. A
  `host:` that is `0` or empty names no machine, so it counts as none.
- **`host:`, `server_type:`, `location:` and `image:`** are one name each, in
  a control plane and in a worker pool: a string. A list, a mapping or a
  boolean is refused (`worker pool 'p': location must be a string (a Hetzner
  location like fsn1), not a list`) instead of becoming the name of a machine.
- **`host:` belongs to an ssh pool only.** On a `hetzner` or `local` worker
  pool it names no machine: Hetzner creates its servers at the addresses it
  hands out, and a `local` pool is the machine `ocp` runs on. It is refused
  whatever it holds (`host is read for an ssh pool only, and names no machine
  of a hetzner pool, … -- remove host`; for `local` the line adds `or name
  another machine in an ssh pool`).
- **A `hetzner` worker pool names its `server_type:`.** A worker has no
  default server type: a pool without one used to get `cx32`, which nothing in
  `ocp.yaml` said. The line is `worker pool 'pool1': server_type required for
  hetzner -- a worker pool has no default; add one, e.g. server_type: cpx22`.
  A Hetzner control plane needs `server_type:` and `location:` as before;
  `ocp init` writes both, `cpx22` and `fsn1` unless you pick others.
- **An unknown key in a control plane or a worker pool** is refused, so a
  misspelt key cannot leave its default in force. A control plane takes
  `provider`, `host`, `public_ip`, `private_ip`, `node_ip`, `server_type`,
  `location`, `image`, `name`, `network`, `firewalls`, `address` and
  `tls_san` (and `nodes` on the mapping form); a worker pool takes `name`,
  `provider`, `nodes`, `host`, `server_type`, `location`, `image`, `labels`,
  `taints`, `network`, `firewalls` and `address`. `count:` gets a hint
  (`count is read by nothing -- how many control planes there are is nodes:
  N`), and so does `service:`, which `ocp init --provider local --service
  systemd` used to write and nothing read (`control_planes[1].service: unknown
  key (must be …); service is gone (ocp init wrote it, nothing read it) --
  delete it`). `network_interface:`, which nothing has read since k138, is
  refused like any other unknown key.
- **An unknown key under `gpu:` or `system:`** is refused, because a
  misspelt key left its default in force (`system: { time_zone: Europe/Berlin
  }` left every node on UTC). `gpu:` takes `enabled`, `driver`, `toolkit` and
  `amd`; `system:` takes `timezone`, `locale` and `ntp`. The line is
  `system.time_zone: unknown key (must be timezone, locale, or ntp)`. A
  `system:` that is not a mapping is refused too: `system: must be a mapping
  (timezone, locale, or ntp), not 'UTC'`.
- **An unknown key under `kubernetes:` or `ssh:`, or on an ssh pool's
  machine** is refused the same way, so `ocp apply` stops on it instead of
  leaving a default in force. `kubernetes:` takes `dist`, `version` and `etcd`; `ssh:`
  takes `private_key` and `public_key`; a mapping in an ssh pool's `nodes:`
  list takes `host` and nothing else (`node_ip` there has a line of its own:
  set it per node with `ocp node add NAME --node_ip ADDRESS`). The line is
  `ssh.privat_key: unknown key (must be private_key or public_key)`.
  `kubernetes: { distribution: k3s }` -- the name the install tasks and
  robocop use -- was read by nothing and left the cluster on RKE2; it gets a
  hint, `kubernetes.distribution: unknown key (must be dist, version, or etcd); write
  kubernetes: { dist: k3s }` (for `rke2` or `k3s` as the value).
- **`kubernetes.version:` and a control plane's `name:`** are one string each:
  a list, a mapping or a boolean is refused (`kubernetes.version: must be a
  string (a release like v1.36.4+rke2r1 or v1.36.4+k3s1; empty for the one OCP
  pins), not a list`). Empty or absent `version` still means the pinned one.
  A release of the other distribution is refused too, `v1.36.4+k3s1` under
  `dist: rke2` (or under no `dist`, which is `rke2`) and `v1.36.4+rke2r1` under
  `dist: k3s` (`kubernetes.version: 'v1.36.4+k3s1' is a release of k3s, but
  kubernetes.dist is rke2; write a release of rke2 (like v1.36.4+rke2r1), or
  set kubernetes.dist to k3s`), while a version without a suffix, such as
  `v1.31.3`, passes as before.
- **An unknown key under `network:`, `network.lb_pool`, `network.l2`,
  `cilium:` or `robocop:`** is refused, so a misspelt key cannot leave its
  default in force. `network:` takes `pod_cidr`, `lb_pool` and `l2`; `lb_pool`
  takes `cidr`, `start` and `stop`; `l2` takes `node_selector` and `interfaces`;
  `cilium:` takes `devices` and `helm_values`; `robocop:` takes `enabled`,
  `security_level`, `image` and `run`. The lines read `network.lb_pols: unknown key
  (must be pod_cidr, lb_pool, or l2)`, `network.lb_pool.cidrs: unknown key
  (must be cidr, start, or stop)`, `network.l2.interface: unknown key (must be
  node_selector or interfaces)`, `cilium.device: unknown key (must be devices
  or helm_values)` and `robocop.enable: unknown key (must be enabled,
  security_level, image, or run)`.
- **An unknown key under `registry:` or `ssl:`** is refused the same way:
  `ssl: { emial: … }` left the cluster without Let's Encrypt issuers, and
  `registry: { cahce: … }` left docker.io on the built-in cache. `registry:`
  takes `cache`, `upstream` and `name`; `ssl:` takes `email`. The lines read
  `registry.cahce: unknown key (must be cache, upstream, or name)` and
  `ssl.emial: unknown key (must be email)`.
- **`kubernetes.dist:` and the two `ssh:` paths.** `dist` is `rke2` or `k3s`;
  anything else is refused (`kubernetes.dist: invalid value 'rke3' (must be
  rke2 or k3s)`) instead of installing RKE2 under that name. `ssh.private_key`
  and `ssh.public_key` are one path each: a list, a mapping or a boolean is
  refused (`ssh.private_key: must be a string (a path like .ocp/id_ed25519),
  not a list`).
- **`node_ip:` names one machine**, so it is refused wherever it would stand
  for several. On a worker pool: `worker pool 'p': node_ip cannot be set on a
  pool, one address cannot be every machine's; set it per node: ocp node add
  NAME --node_ip ADDRESS, or spec.nodeIP on its OCPNode`. On an entry of a
  pool's `nodes:` list: `worker pool 'p': nodes[1].node_ip is not read from a
  pool's nodes; set it per node: …` (same ending). On a `control_planes`
  mapping with `nodes:` above 1: `control_planes: node_ip with nodes: 3 would
  give all 3 control planes the same address; list them one by one
  (control_planes: as a list), each with its own node_ip`. A pool the line
  cannot name by its `name` is quoted as `workers[N]`.
- **`network:`, `firewalls:`, `address:` and `tls_san:`** (see "A Hetzner
  cluster on a private network"). `network` is one name or id
  (`control_planes[1]: network must be the name or id of an existing Hetzner
  network, not a list`). `firewalls` is a list of them (`… firewalls must be
  a list of names or ids of existing Hetzner firewalls, not 'cai-live-cluster'`,
  and `firewalls[2] must be the name or id of …` for one entry). `address` is
  `public` or `private` (`… address must be public or private, not
  'internal'`). `address: private` needs a `network` (`… address is private,
  which needs network: the Hetzner network whose address OCP is to use`).
  The first three are read for a `hetzner` control plane or pool only:
  `worker pool 'l': firewalls is read for a hetzner worker pool only:
  provider local creates no server, its machine is in the networks it is in
  -- delete it`. `tls_san` is a list of host names or addresses on a control
  plane of any provider (`control_planes[1]: tls_san[2] must be a host name
  or IP address, not 'a b'`).
- **`routes:`** (see "Static routes through the network gateway") is a list
  (`control_planes[1]: routes must be a list like [ { to: 10.230.30.0/24,
  via: gateway } ], not a mapping`) of mappings with `to` and `via` and no
  other key (`… routes[1].dev is an unknown key (must be to or via)`). Each
  needs both (`… routes[1] needs via: gateway (the Hetzner network gateway)
  or an IPv4 address`). `to` is an IPv4 network in its network-address form
  (`… routes[1].to must be an IPv4 CIDR (e.g. 10.230.30.0/24), not 'lab'`,
  `… routes[1].to '10.230.30.7/24' has host bits set; the network address is
  10.230.30.0/24`). It is never the default route (`… routes[1].to is the
  default route: the server keeps its public default route, and OCP does not
  replace it -- …`), and it is listed once (`… routes[2].to '10.230.30.0/24'
  is routed by routes[1] already`). `via` is `gateway` or an IPv4 address
  (`… routes[1].via must be gateway or an IPv4 address, not 'gw'`), and
  `gateway` needs a `network` (`… routes[1].via is gateway, which needs
  network: the Hetzner network whose gateway the route goes through`).
  `routes:` is read for a `hetzner` control plane or pool only (`worker pool
  'l': routes is read for a hetzner worker pool only: OCP leaves the routes of
  a machine it did not create to that machine -- set them there, and delete
  this`).
- **`gateway:`** (see "The Cilium Gateway on Hetzner: host-network mode")
  takes `mode` and `node_selector`, and nothing else
  (`gateway.nodes: unknown key (must be mode or node_selector)`). `mode` is
  `load_balancer` or `host_network` (`gateway.mode: must be load_balancer or
  host_network, not 'hostNetwork'`). `host_network` needs a `node_selector`
  (`gateway.mode is host_network, which needs gateway.node_selector: the
  labels of the nodes Envoy listens on, …`), and a `node_selector` without it
  is read by nothing (`gateway.node_selector: is read under gateway.mode:
  host_network only -- delete it, or set that mode`). The selector is a
  non-empty mapping of label keys to string values, refused in the words a
  pool's `labels:` are. Under `host_network`, `cilium.helm_values` must not set
  `gatewayAPI.hostNetwork` too (`… set one of them, not both`) or
  `envoy.enabled: false`.

## K3s: etcd or SQLite

`kubernetes.etcd` chooses the datastore of a K3s cluster: `true` is embedded
etcd, `false` is SQLite. The default is `false`: SQLite, as every OCP K3s
cluster has run so far, and the lighter choice for a small dev machine. RKE2
always runs on etcd, so the key changes nothing there: `etcd: true` is accepted
and only states what is the case anyway, and `etcd: false` is refused with a
line that names the way out (`kubernetes.etcd: false, but kubernetes.dist is
rke2, which always runs on etcd; remove kubernetes.etcd, or set kubernetes.dist
to k3s to run on SQLite`). The value is `true` or `false` (`1` and `0` too).

```yaml
kubernetes:
  dist: k3s
  etcd: true
```

Why you would want etcd: etcd snapshots, and with them the snapshot and
restore commands OCP is getting, exist only on etcd, and so do several K3s
control planes.

- **A new cluster** with `etcd: true` starts its first server with
  `cluster-init`, so it is on embedded etcd from the start.
- **An existing K3s server on SQLite** with `etcd: true` is not converted by
  `ocp apply`. Apply reports the mismatch as drift, and the server install
  prints a `[WARN]`; both point to `ocp update`.
- **`ocp update` converts it**, after a confirmation. The question says the API
  is down briefly while the first server restarts, and that the conversion
  cannot be undone. Without a terminal, `ocp update --yes` answers it; without
  a terminal and without `--yes` it refuses and changes nothing. The conversion
  runs under the cluster lock, before any component update. `--component`
  skips it.
- **In secure mode**, `ocp update` on K3s asks for PIN2 before it shows the
  plan, because it reads the datastore of the first server on a `--dry-run` too.
- **Back from etcd to SQLite** does not exist. `ocp update` on a server that
  runs on etcd while `kubernetes.etcd` is false or not set refuses with one
  line: a cluster cannot go back to SQLite; set `kubernetes.etcd: true`.

`ocp status` and `ocp apply` compare the datastore of the first K3s server with
`kubernetes.etcd` and report a mismatch as drift, with the step for each
direction: `ocp update` for SQLite with `etcd: true`, `kubernetes.etcd: true`
for etcd with the key false or not set. A server that cannot be asked is
reported as `could not be checked`, not as drift.

## `gpu.amd:` — AMD GPU nodes

`gpu.amd:` shapes the AMD side of the GPU stack. The block is optional, and
every key in it too: without it the defaults below hold. A key outside the five
below, or a value outside its list, is refused by `ocp apply` (`gpu.amd.X:
unknown key …`, `gpu.amd.allocation: invalid value … (must be device-plugin,
dra, or none)`).

| Key | Values | Default | What it does |
|---|---|---|---|
| `allocation` | `device-plugin`, `dra`, `none` | `device-plugin` | How the cluster hands AMD GPUs to pods: ROCm's device plugin (`amd.com/gpu`), ROCm's DRA driver (experimental, needs Kubernetes 1.34+), or neither. A node can override it with the label `ocp.internal/amd-gpu.allocation`, which OCP never sets itself. |
| `resource_naming` | `single`, `mixed` | `single` | Handed to the device plugin as is. `single` names every GPU `amd.com/gpu`; `mixed` names partitioned resources `amd.com/<partition>`. |
| `labeller` | `true`, `false` | `true` | Runs AMD's node labeller, which adds the `amd.com/gpu.*` descriptive labels. |
| `metrics` | `true`, `false` | `false` | Runs AMD's device-metrics-exporter (`/metrics` on port 5000). Upstream supports Instinct and Radeon AI, not Ryzen APUs. |
| `integrated` | `true`, `false` | `false` | Sets up an integrated AMD GPU (the iGPU of a Ryzen CPU or APU) on every node. Without it, only a node joined with `ocp node add --gpu` gets its iGPU set up. |

`integrated` reaches every node through the `OCPNodeProvider` CR: `ocp apply`
writes it to `spec.gpu.amd.integrated`, and robocop, `ocp apply`'s worker
reconcile and `ocp node add` read it from there. The first control plane gets it
from `ocp.yaml` directly, once, in the `ocp apply` that builds the cluster. It
is set at a node's install, so a changed value reaches only the nodes that join
after it — see [GPU settings a node takes at its install](#gpu-settings-a-node-takes-at-its-install).
`allocation`, `resource_naming`, `labeller` and `metrics` shape
the cluster's AMD stack, not a node's install, so they do not travel through the
CR.

`gpu.enabled: false` overrides all of it: no GPU is detected or set up on any
node, whatever `integrated` says, and an AMD stack already deployed is removed.
It wins over `ocp node add --gpu` as well. The switches take only `true` or
`false` (`1` and `0` too), like the other on/off switches above.

## GPU settings a node takes at its install

`gpu.toolkit` and `gpu.amd.integrated` are set on a node when it is installed,
and the node keeps them after that. The first control plane is installed once,
in the `ocp apply` that builds the cluster. Every other node is installed when
it joins. After that, `ocp apply` only checks a Ready node and installs nothing
on it. So when you change either value, the nodes that joined before keep the
old one. A node takes the new value only when it is joined again:

- **A worker:** run `ocp apply` first, so the `OCPNodeProvider` CR holds the new
  value, then `ocp node rebuild NAME`. It puts the node back to `Pending` and
  builds it again, with the flags it was added with (they stay on its
  `OCPNode`); on Hetzner it deletes the server that still stands, after a yes at
  the terminal or `--yes`. Only a `Ready` or a `Failed` node is rebuilt. The
  older way works too: `ocp node rm NAME` takes the node out of the cluster and
  tears it down, then `ocp apply` joins it again if `ocp.yaml` lists it under
  `workers:`, and a worker you added by hand is joined again with
  `ocp node add NAME` and the flags you gave it the first time.
- **A control plane:** any control plane but the first is joined again with
  `ocp node rebuild NAME`, as long as the cluster has another control plane
  that is `Ready`. The first control plane cannot be rebuilt, nor removed with
  `ocp node rm`: every node joins the cluster through it, so it keeps the value
  it was installed with.

Turning `gpu.amd.integrated` off uninstalls nothing. The `amdgpu` driver stays
on a machine that has it.

`ocp apply` says so when it sees the change, with a `[WARN]` on STDERR, and the
run ends `WITH WARNINGS`:

- **`gpu.amd.integrated`:** apply compares the value with the one the cluster's
  `OCPNodeProvider` CR holds, before it writes the new one. The warning names
  the Ready nodes that joined without `--gpu`, and gives the re-join for each
  kind of node among them. If none joined that way, it says nothing.
- **`gpu.toolkit`:** apply compares the value with the running GPU Operator's
  ClusterPolicy, and names the nodes with an NVIDIA GPU.

`ocp apply --dry-run` prints the same warnings. `ocp status` lists both values
in its Spec section with a reminder of what a change reaches. `ocp status --json`
has them under `spec.gpu` (`toolkit`, `amd_integrated`). Neither shows them
under `gpu.enabled: false` or before the cluster is deployed.

## Provider modes

`provider:` on a control plane or a worker pool picks how the machine comes
into existence:

| Provider | What it does |
|---|---|
| `hetzner` | Creates and destroys real Hetzner Cloud servers via the API. Idempotent, matched by label. |
| `ssh` | Uses an existing server you already have. Requires `host:` (a worker pool may list `nodes:` instead). OCP never creates or deletes this machine — it only installs and uninstalls Kubernetes on it. You put its public keys into root's `authorized_keys`: in secure mode the admin key on a control plane, the admin **and** the robo key on a worker (`ocp keys authorized-keys` prints them; see [security](security.md)). |
| `local` | Same as `ssh`, but provider operations (checks, uninstall) run directly on this machine instead of over SSH. The Kubernetes install itself still goes through Rex over SSH to `127.0.0.1`, so the admin public key must still be in this machine's `~/.ssh/authorized_keys`. |

Providers can also be registered imperatively, without touching `ocp.yaml`:

```bash
ocp provider add --name hetzner-fsn1 --type hetzner --token-file token.txt --default
ocp provider ls
```

Note that `ocp node add --provider` takes the **name** of an `OCPNodeProvider`
CR, not a provider type — `--provider ssh-default`, not `--provider ssh`.
`ocp apply` names the CRs it writes `<type>-default`, and `ocp provider ls`
lists what exists.

A Hetzner node's server type comes from `ocp node add --server-type`, or else
from its provider's (`ocp provider add --server-type`). There is no default
beyond those two: the `hetzner-default` provider `ocp apply` writes names none,
so `ocp node add` on it needs `--server-type`. A node with neither goes
`Failed` with a line that says what to add, and no server is created for it.

### A worker by hostname

`ocp node add --host NAME` with a name instead of an IP address works only if
the name also resolves **inside the cluster**. With robocop in the cluster, robocop reaches
the machine, and it looks the name up through CoreDNS and the node's resolver,
not on the machine running `ocp`. A name that resolves only on the CLI host —
through `/etc/hosts` or a container's `--add-host` — is unknown to every pod,
and the join fails.

`ocp node add` warns about this on STDERR whenever it is given a name; an IP
address gets no warning. A name that does not resolve is reported as that
(`Name 'X' does not resolve … This is not a key problem`), in the host-probe
warning, in the SSH error and in the node's `status.message` — not as a
rejected key. Use the IP address, or a DNS entry the cluster knows.

Without robocop, `ocp node add --host NAME` drives the join from the CLI and
checks the name **before it writes anything to the cluster**: first it resolves
the name on this machine, then (unless `--nowait`) it runs the usual SSH probe,
waiting as long as the join does (about 120 s). If either fails, the command
prints `Name 'X' does not resolve: the lookup failed on this machine …` or the
SSH error on STDERR and exits 1. No `OCPNode` or any other object has been
created, so there is nothing to clean up and no `node rm --keep-machine` is
needed. With `--nowait` only the resolution is checked. IP addresses are not
resolved. With robocop on nothing changes: the name can only resolve inside the
cluster, so the `OCPNode` is written as a request, the warning goes to STDERR,
and the node goes `Failed` with a message if the cluster cannot resolve it.

## Pinned versions

`kubernetes.version: ''` and every component version resolve to what this
release of OCP pins, not to whatever is newest upstream. The manifest lives in
`OCP::Versions` and covers RKE2/K3s, Cilium and its Gateway API CRD bundle,
cert-manager, and the whole GPU stack. `ocp version` prints the set in effect;
`ocp status` reports drift away from it, and `ocp update` closes the gap for
the components that can be updated in place. `ocp.yaml` is written by `ocp
init` only; `ocp apply` pins nothing back into it. A Kubernetes (RKE2/K3s)
version upgrade is manual: `ocp update` only reports it. The K3s datastore
(`kubernetes.etcd`) is no pinned version; see "K3s: etcd or SQLite".

## See also

- [Security model](security.md) — PIN1/PIN2 and the key layout
- [robocop](robocop.md) — the in-cluster controller that reconciles workers
- Example workloads in [`eg/`](../eg/)
