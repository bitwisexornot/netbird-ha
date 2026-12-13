# NetBird HA fork

This fork is preparing a staged port of its Redis-backed availability changes to [NetBird v0.85.1](https://github.com/netbirdio/netbird/tree/v0.85.1). Stage 01 establishes the native QEMU lab and records the legacy implementation and failure cases. The Redis-backed Management and Signal designs are subjects of qualification. For current evidence and open defects, use the phase PR and the audit below.

| Component | Responsibility |
| --- | --- |
| Management | Peer authentication, accounts, policies, network maps and durable store access |
| Signal | Peer rendezvous and signaling, with fork-specific Redis routing |
| Client | WireGuard peer, daemon IPC, routing, DNS and policy enforcement |
| NetBird Relay and coturn | Separate relay and STUN/TURN paths |
| Redis and PostgreSQL | Distributed coordination and durable state |
| Traefik and Dashboard | Native ingress and browser administration planned for edge qualification |

- [Build and deployment](docs/BUILD_DEPLOY.md)
- [QEMU tests and legacy scenario coverage](docs/TESTING.md)
- [Upstream port and audit](docs/REBASE_GUIDE.md)
- [Historical Stage 01 base](https://github.com/bitwisexornot/netbird-ha/tree/f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442)
