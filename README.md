# warpstack

Control plane for my anycast network (AS401144), loosely modeled on Borg. Every node runs `corticald`, which handles BGP, DNS, the websites, NTP/NTS/Roughtime, STUN, a WireGuard mesh between nodes, and containers.

## corticald

Each piece runs as its own systemd unit off the same binary.

```
bgpd, netd    GoBGP; peers and prefixes come from the cluster config
dnsd          authoritative DNS for deploy/*/zones
httpd         static sites, redirects, proxies; ACME HTTP-01 on every node
ntpd          NTP off chrony's clock, recvmmsg batching, per-client limits
nts           NTS-KE on 4460 and authenticated NTP (RFC 8915)
roughtime     Google, IETF drafts 01-19 and RFC 10049, ports 2002 and 5319
stund         STUN on 3478
mesh          WireGuard between every node
gossipd       ships releases and config over the mesh
drone         containers with containerd and gVisor
sickbay       health checks; pulls BGP routes when a local service fails
```

## Running it

```
make check              vet, tests, gofmt
make release            build, sign, canary, promote
make rollout            install or rejoin every node
make deploy IP=x.x.x.x  join one node
```

`secrets.local`, `release.key`, `nodes.local` and `mesh.local` stay out of git.

## Live

- https://time.corvaglianetworks.com
- https://stun.corvaglianetworks.com
- https://corvaglianetworks.com/metrics/

## Todo

- queen: job placement by region and affinity
- topology: pick mesh edges from RTT and loss
- transporter: edge proxy over the backbone
- CLI and web UI
