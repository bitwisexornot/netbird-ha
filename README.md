<!-- README.md|README.md|rev 0.85.1 -->

<div align="center">
  <img width="234" src="docs/media/logo-full.png" alt="NetBird logo"/>
</div>

# NetBird HA

**A dockerless implementation of self-hosted NetBird** with active-active Management and Signal. The fork brings the NetBird v0.85.1 client and service interfaces to native Linux processes managed by systemd. It adds shared authority for Management state and Signal ownership, with a native installer and a full-system QEMU verification suite. [Upstream NetBird v0.85.1](https://github.com/netbirdio/netbird/tree/v0.85.1)

NetBird connects enrolled machines over an encrypted WireGuard network and gives operators a central place to manage access. Clients use ICE and STUN to discover direct paths and exchange encrypted connection candidates through Signal. When direct connectivity fails, NetBird Relay carries the WireGuard traffic. [Upstream architecture](https://docs.netbird.io/about-netbird/how-netbird-works#architecture)

## Capabilities

| Area | NetBird features |
| --- | --- |
| Connectivity | Direct WireGuard with Relay fallback, private-network and DNS-based routes, exit nodes and IPv6 overlays. [Network routes](https://docs.netbird.io/how-to/routing-traffic-to-private-networks) · [IPv6](https://docs.netbird.io/manage/settings/ipv6) |
| Administration | Web Dashboard and Management API, peer enrollment and setup keys, group policies, private DNS and custom zones, user invitations, profile switching and audit events. [Dashboard](https://github.com/netbirdio/dashboard) · [API](https://docs.netbird.io/api) · [DNS](https://docs.netbird.io/how-to/manage-dns-in-your-network) |
| Identity and access | OIDC single sign-on, multifactor authentication, posture checks, central SSH policies, and an identity-aware reverse proxy with automatic TLS. Upstream clients also offer browser SSH and RDP and optional quantum-resistant key exchange through Rosenpass. [Identity providers](https://docs.netbird.io/selfhosted/identity-providers) · [Device posture](https://docs.netbird.io/how-to/manage-posture-checks) · [Reverse proxy](https://docs.netbird.io/manage/reverse-proxy) · [Browser clients](https://docs.netbird.io/manage/peers/browser-client) |
| Automation | Setup-key enrollment, identity-provider group synchronization, the API, Terraform and Ansible. Agent Network adds identity-aware access to LLM APIs and private resources through the encrypted network. [Setup keys](https://docs.netbird.io/how-to/register-machines-using-setup-keys) · [Terraform](https://registry.terraform.io/providers/netbirdio/netbird/latest) · [Ansible](https://github.com/netbirdio/ansible-netbird) · [Agent Network](agent-network/) |
| Client platforms | Upstream offers Linux, macOS, Windows, Android and iOS clients, with guides for routers, network appliances and NAS systems. [Client installation](https://docs.netbird.io/get-started/install) |

The upstream diagram shows how peers negotiate and establish encrypted connections.

<img width="700" src="https://docs.netbird.io/docs-static/img/about-netbird/high-level-dia.png" alt="NetBird high-level architecture showing clients, Management, Signal, STUN and direct peer connections"/>

## Native HA architecture

```mermaid
flowchart TB
    Peers["NetBird peers"] --> Edge["Traefik TLS ingress"]
    Edge --> Management["Management replicas"]
    Edge --> Signal["Signal replicas"]
    Edge --> Relay["NetBird Relay"]
    Edge --> Dashboard["Dashboard"]
    Management --> PostgreSQL["PostgreSQL"]
    Management --> Redis["Redis"]
    Signal --> Redis
```

- **Management** uses PostgreSQL for durable accounts, peer state, ownership and network-map revisions. Redis supplies update hints and shared admission, grant and one-time state. An embedded HA identity provider uses a separate Dex database with a stable issuer. Activity events have their own database. [Management HA](docs/ha-parity/stage05-management-ha.md)
- **Signal** uses Redis to track expiring peer leases and deliver messages across replicas. Replicas in one namespace share PeerAuth trust and a protected message-signing key. Each replica has its own instance ID. [Signal HA](docs/ha-parity/stage04-signal-configuration.md)
- **Ingress and peer transport** use Traefik's native file provider for HTTPS, OIDC, REST, HTTP/2 gRPC and Relay WebSockets. STUN discovery and optional coturn have their own listeners and health checks. The static Dashboard uses browser OAuth with PKCE. [Native edge](docs/ha-parity/stage06-edge.md) · [Dashboard](infrastructure_files/native/dashboard/README.md) · [STUN and TURN](infrastructure_files/native/TURN.md)
- **Service layout** can use Combined or standalone executables. HA is enabled through protected configuration for each role. Keep backend listeners private, authorize forwarded identity only from the intended proxy addresses, and use synchronized clocks. A deployment with one PostgreSQL server, Redis service or edge depends on each service's availability. [Forwarding trust](docs/ha-parity/native-edge-trust.md) · [Qualification evidence](docs/ha-parity/stage08-evidence.md)

## Install on Debian or Ubuntu

Use a Debian or Ubuntu amd64 host with systemd, Git, Python 3.11 or newer, a compatible Go toolchain and the native build packages for the components you run. Use a public DNS name and TLS certificate for ingress. Allow TCP 443 for HTTPS and UDP access to the configured STUN port, which defaults to 3478. If you use coturn, allow its configured listener and UDP relay ports. For production builds, use the normal Go optimizer and `-O2` for native C, C++ and CGO compilation. [Build and deployment](docs/BUILD_DEPLOY.md)

1. Install and start PostgreSQL 17.11 or newer before running the native installer. Configure UTF-8 and the default `READ COMMITTED` isolation level, and allow SCRAM-authenticated connections from the assigned Management hosts. Give Management, embedded Dex and activity events their own databases and least-privilege logins. Bind PostgreSQL to a private interface. For a remote database, use `verify-full` and the PostgreSQL CA in the installer's prerequisite profile and in the service DSNs. Verify the live application connections after activation. [PostgreSQL configuration](docs/ha-parity/stage03-postgresql.md) · [Remote TLS profiles](docs/ha-parity/stage03-postgresql.md#configure-a-remote-tls-connection)
2. Create the private source-download profile for the build user. Use `fetch` to download the selected pinned GitHub sources and verify their checksums. Build NetBird from this checkout and build the selected dependencies from their verified sources. Record the SHA-256 of each binary or data file installed as a release payload. [Source lock](infrastructure_files/native/sources.lock.json) · [Download profile](infrastructure_files/native/INSTALLER.md#download-pinned-sources) · [Native build commands](docs/BUILD_DEPLOY.md)

   ```sh
   python3 infrastructure_files/native/install.py --config "$HOME/.config/netbird-ha/sources.json" fetch
   ```

3. Set the final payload paths and digests in the installation profile. Verify the inputs, check the activation plan, publish the release and prepare the native units. Use the protected runtime profile to list the services in dependency order. [Runtime profile](infrastructure_files/native/runtime.example.json) · [Installer and recovery commands](infrastructure_files/native/INSTALLER.md)

   ```sh
   sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json check
   sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json dry-run
   sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json prepare
   sudo python3 infrastructure_files/native/services.py --profile /etc/netbird-ha/services.json prepare
   sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json activate
   ```

4. Verify authenticated access through the intended TLS route and a live peer connection before admitting traffic. Keep persistent data, configuration and secrets outside versioned releases. [Upgrade and rollback](docs/ha-parity/stage07-upgrade.md)

### Protected configuration paths

The paths below use `/opt/netbird-ha` as the installation root. `services.py prepare` creates the native service users and publishes their readable configuration. Set the separate files referenced by that configuration to the permissions required by the process that reads them. [Protected files and ownership](infrastructure_files/native/INSTALLER.md#protected-files-and-service-ownership)

| File or directory | Reader and permissions |
| --- | --- |
| `/etc/netbird-ha/install.json`, `services.json`, `runtime.json`, `postgresql.json` and `postgresql.pgpass` | Installer and systemd preparation commands run as root. Make these files root-owned with mode `0600` or `0400`. |
| `/etc/netbird-ha/server.yaml` | Root-owned mode `0600` Combined input. `services.py` publishes it as `/opt/netbird-ha/service-config/netbird.conf`, owned by `root:nbha-server` with mode `0640`. |
| `/etc/netbird-ha/secrets/postgresql.pgpass` | Management and activity-store passfile in this example. Make it readable by the NetBird service user with mode `0600`. The installer uses its separate root-owned passfile above. |
| `/opt/netbird-ha/service-state/netbird` | Persistent NetBird data owned by the NetBird service user and group with mode `0700`. |

### Example Combined configuration

Copy [the full Combined configuration example](combined/config.yaml.example) to `/etc/netbird-ha/server.yaml` and point the `netbird` entry in `services.json` at it. This excerpt uses a loopback backend behind a local Traefik HTTPS edge, with a running local PostgreSQL server. Replace the example host name and secret values and create the roles, databases and passfiles first.

```yaml
server:
  listenAddress: "127.0.0.1:18080"
  exposedAddress: "https://netbird.example.com:443"
  healthcheckAddress: "127.0.0.1:19000"
  metricsPort: 19090
  stunPorts: [13478]
  dataDir: "/opt/netbird-ha/service-state/netbird"
  authSecret: "REPLACE_WITH_A_GENERATED_RELAY_SECRET"

  auth:
    issuer: "https://netbird.example.com/oauth2"
    dashboardRedirectURIs:
      - "https://netbird.example.com/nb-auth"
      - "https://netbird.example.com/nb-silent-auth"
    cliRedirectURIs:
      - "http://localhost:53000/"

  store:
    engine: "postgres"
    encryptionKey: "REPLACE_WITH_THE_SHARED_STORE_ENCRYPTION_KEY"
    dsn: "host=127.0.0.1 port=5432 dbname=netbird user=netbird_main passfile=/etc/netbird-ha/secrets/postgresql.pgpass sslmode=disable"

  authStore:
    engine: "postgres"
    dsn: "host=127.0.0.1 port=5432 dbname=netbird_auth user=netbird_auth password=REPLACE_WITH_DEX_DATABASE_PASSWORD sslmode=disable"

  activityStore:
    engine: "postgres"
    dsn: "host=127.0.0.1 port=5432 dbname=netbird_events user=netbird_events passfile=/etc/netbird-ha/secrets/postgresql.pgpass sslmode=disable"

  reverseProxy:
    trustedPeers: ["127.0.0.1/32"]
    trustedHTTPProxies: ["127.0.0.1/32"]
```

For multiple replicas, use protected HA YAML files via `server.managementHAConfigFile` and `server.signalHAConfigFile`. Give the deployment a stable issuer, datastore key and Redis authority. Coordinate PeerAuth and the shared signing keys across the corresponding replicas. Match every declared runtime port to its service listener and use the edge source address the backend observes. [Management configuration](docs/ha-parity/stage05-management-ha.md) · [Signal configuration](docs/ha-parity/stage04-signal-configuration.md) · [Edge example](infrastructure_files/native/edge.example.json)

For an existing installation, back up the original release, PostgreSQL stores, Redis authority and state, and matching keys and service configuration before moving the writer. Rehearse restore before upgrading persistent state. The runbook describes the maintenance cutover and the conditions for replacing a compatible replica while others serve traffic. [Upgrade, rollback and restore](docs/ha-parity/stage07-upgrade.md)

## What this fork adds

| Area | Changes from the upstream baseline |
| --- | --- |
| Compatibility and native tooling | Imported the NetBird v0.85.1 Combined and standalone service entry points, protocol contracts, and clients. Added native systemd deployment and QEMU tests for stores, Agent Network, MCP, reverse proxy, remote jobs, nblink and privileged networking. [Source inventory](ALTERATIONS.md) · [Test coverage](docs/ha-parity/stage08-coverage.md) |
| Signal ownership | Protected file configuration, Redis TLS and mutual TLS, independent peer expiry, verified owner renewal and release, namespace isolation, authenticated message envelopes and durable generation checks. [Message transport](docs/ha-parity/stage04-envelope.md) · [Lease fencing](docs/ha-parity/stage04-locks.md) |
| Management durability | PostgreSQL cluster identity, generation-fenced peer writes, serialized private-domain and ephemeral cleanup, and a revision journal for missed Redis wakeups. The embedded proxy commits liveness and account revision together. [Map projection](docs/ha-parity/stage05-map-projection.md) |
| Shared identity and credentials | PostgreSQL-backed Dex bootstrap and restart behavior, remote database hostname and CA verification for embedded Dex and its HA setup connection, coordinated Management transport keys, scoped proxy and MCP single-use claims, existing proxy-token verification, expiry checks, and stream-owned TURN, Relay and PeerAuth refresh. [Proxy tokens](docs/ha-parity/stage05-proxy-tokens.md) · [Identity and lifecycle](docs/ha-parity/stage07-review.md) · [Remote database TLS](docs/ha-parity/stage03-postgresql.md#configure-a-remote-tls-connection) |
| Edge and release operations | Private listener bindings, bounded forwarding trust, independent Relay readiness, a static Dashboard with checked WASM assets, versioned immutable binaries, and journaled activation and rollback. [Edge](docs/ha-parity/stage06-edge.md) · [Installer](infrastructure_files/native/INSTALLER.md) · [Regression evidence](docs/ha-parity/defect-ledger.md) |

## Support, testing and contributions

Use the fork repository for its native installer and HA issues. Include the software revision, OS, affected role, reproduction steps, expected and observed behavior, and redacted diagnostics. Capture local diagnostics with the NetBird CLI and review the results before sharing. [Fork contribution guide](CONTRIBUTING.md) · [CLI reference](https://docs.netbird.io/get-started/cli#debug-for)

```sh
netbird version
netbird status -d -A
netbird debug for 1m -A -S
```

The default anonymization level masks public addresses and common identifying fields. Use `--anonymize-level strict` for additional masking of private addresses, peer labels and WireGuard public keys. Review each bundle before sharing it. [Debug bundle guide](https://docs.netbird.io/help/troubleshooting-client#debug-bundle)

For upstream questions and feature proposals, use NetBird's discussion-first process. Report security vulnerabilities through the project's private reporting channel. [Upstream support](https://github.com/netbirdio/netbird/blob/v0.85.1/SUPPORT.md) · [Discussions](https://github.com/netbirdio/netbird/discussions) · [Security policy](https://github.com/netbirdio/netbird/security/policy) · [Community forum](https://forum.netbird.io) · [Discord](https://docs.netbird.io/discord-url)

Compile test executables on the host and run unit, race, privileged, integration and browser tests inside full-system QEMU. The published qualification evidence identifies the tested guest image, roles, dependencies, faults and recovery times. [Testing in QEMU](docs/TESTING.md) · [Qualification evidence](docs/ha-parity/stage08-evidence.md)

The native installer and Combined service passed QEMU qualification on Ubuntu 26.04.1 LTS with PostgreSQL 17.12 on a separate Debian 13 guest. The run verified remote database TLS, refusal of an untrusted CA, a mismatched hostname and plaintext, and persistence of Management, embedded Dex and activity data through application recovery. Provision PostgreSQL before each test using either the loopback fixture or the separate database guest. [Loopback installer test](tests/integration/guest/STAGE03.md#choose-the-postgresql-guest-input) · [Ubuntu and remote PostgreSQL TLS](docs/ha-parity/ubuntu-remote-postgresql-tls.md)

Community integrations include [netbird-tui](https://github.com/n0pashkov/netbird-tui) for terminal administration and [caddy-netbird](https://github.com/lixmal/caddy-netbird) for proxying HTTP and TCP or UDP through a NetBird network. [Upstream documentation](https://docs.netbird.io/) · [Upstream releases](https://github.com/netbirdio/netbird/releases)

## Licenses and acknowledgements

NetBird is credited to NetBird GmbH and the upstream AUTHORS. The root BSD 3-Clause license applies outside the `management/`, `signal/`, `relay/` and `combined/` trees. Those components use AGPLv3 under their respective license files. Third-party assets and libraries carry their own notices. [LICENSE](LICENSE) · [AUTHORS](AUTHORS) · [Upstream and asset notices](docs/ha-parity/licenses-v0.85.1.md)

NetBird builds on WireGuard, Pion ICE and Rosenpass. WireGuard and its logo are registered trademarks of Jason A. Donenfeld. [WireGuard](https://www.wireguard.com/) · [Pion ICE](https://github.com/pion/ice) · [Rosenpass](https://rosenpass.eu) · [WireGuard trademark policy](https://www.wireguard.com/trademark-policy/)

Upstream NetBird acknowledges support from Germany's StartUpSecure program and the CISPA Helmholtz Center for Information Security. [Upstream acknowledgement](https://github.com/netbirdio/netbird/blob/v0.85.1/README.md#support-acknowledgement)
