# NetBird HA fork

This fork is preparing a staged port of its Redis-backed availability changes to [NetBird v0.85.1](https://github.com/netbirdio/netbird/tree/v0.85.1). Stage 02 imports the upstream v0.85.1 single-node baseline into the native QEMU lab. The legacy fork remains available for comparison. The parity branch refuses legacy HA activation until the Redis-backed Signal and Management implementations are restored and qualified. See the phase pull request for runtime evidence.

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
- [Upstream licenses and attribution](docs/ha-parity/licenses-v0.85.1.md)
- [Historical Stage 01 base](https://github.com/bitwisexornot/netbird-ha/tree/f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442)
