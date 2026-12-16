<!-- README.md|README.md|rev 4.0.0 -->

<div align="center">
  <img width="234" src="docs/media/logo-full.png" alt="NetBird logo"/>
</div>

# NetBird HA

**A dockerless implementation of self-hosted NetBird for sites with a third party vendor identity service.** This fork combines the [NetBird v0.85.1 network stack](https://github.com/netbirdio/netbird/tree/v0.85.1) with native systemd deployment, active-active Management and Signal, and separate human and private service authorization paths. Administrators approve existing accounts before users sign in. The network stores no portal passwords or TOTP seeds.

**Breaking change.** This revision is incompatible with stock NetBird and with the parent NetBird HA deployment. Deploy the matching Management server, browser application, CLI and daemon together. An old client cannot negotiate the new peer lease. An old server cannot enforce it. Block mixed traffic and complete the [offline transition](docs/IDENTITY_CUTOVER.md) before opening ingress. The 4.0.0 engineering release requires a coordinated clean cutover. There is no mixed-version service or compatibility fallback. Review the [current results and recovery plan](docs/QUALIFICATION-261215-v5.md) and [v3 baseline](docs/QUALIFICATION-261215-v3.md).

## What changed in 4.0.0

A CLI login now proves which WireGuard peer it authorizes. A short delay between password verification and publication of a new grant no longer forces the client to start over. Management waits before reserving the token and rechecks current authority. After registration the client discards the bearer locally. The peer can reconnect using its key within the same deadline. Only another attended sign-in can extend access.

Logging out at the issuer ends the matching CLI generation. An old logout cannot remove a newer grant for the same peer. A Dashboard logout affects its own session. Key retirement targets the exact signer, and unrelated peers can keep receiving maps. Back up both databases, drain previous generations, apply the offline upgrades and enroll each service independently before restarting clients.

Management supports reviewed first-account commissioning, an offline geolocation path and explicit listener checks. Signal now probes Redis before reporting readiness and requires the owning replica to acknowledge a forwarded frame. A private resource requires an operation ID even for a read, checks its shared signing epoch and authenticates the request before contacting the backend. A bounded chunked response is allowed under the same deadline. A lost reply requires status reconciliation.

The Dashboard's permanent emergency stop now requires a signed commitment to the exact account, profile and operation. A renewal cannot carry that approval forward. Six external inspections use individually enrolled [read-only publishers](management/tools/mcp-observer/README.md). A failed or missing publisher supplies no healthy result.

## Operating boundaries

Signal HA now requires peer-bound authentication. Provision the signing key and verify every client's enrollment before the cutover. A Combined HA node refuses to create a missing signing key on its own. Standalone Signal no longer opens a second listener on TCP 10000 when another primary port is configured.

The [offline checkpoint handoff](docs/MCP.md#fenced-profile-handoff) preserves the last signed retirement record when a commissioned profile changes. It requires two independent signatures and a separately confirmed fence. An emergency stop retains the original operation and profile even if a new profile is installed.

An optional [private MCP service](docs/MCP.md) exposes six bounded network queries and twelve individually authorized operational inspections. Both standalone and Combined Management require an explicitly enrolled deployment, a separate client certificate, a short-lived signed assertion and a fresh signed checkpoint. A shared rate limit and local account checks apply even when a client already has a valid assertion. The dedicated TLS endpoint is closed by default. No ordinary Dashboard or CLI credential grants tool access.

A separate human administrator surface reports current scope and supports emergency suspension. The application keeps grant issuance, profile review and two-person decisions with the external authority. Only a disposable review label can be changed with the offline demonstration executable. It has no effect on routes, identities or permissions. The [reviewed catalog](management/internals/modules/mcpapi/README.md) explains omitted operations and unavailable measurements.

Native deployment adds named service readers and an authenticated [placement handoff](infrastructure_files/native/placement.md). A signed handoff reports gateway eligibility. Independent route, DNS and return-path checks are still required. The [source inventory](ALTERATIONS.md) tracks all additions and changes against NetBird v0.85.1.

## Network and identity behavior

The Management writer now accepts signed, sequential deployment changes while the site is drained. The private readers isolate database logins by stream and keep durable retry state. A third party vendor can publish signed sponsor decisions without an interactive user session. Each optional family remains independently gated.

For directly connected Linux peers, a reviewed deployment can require the client to acknowledge the exact installed policy and enforce separate packet deadlines for each remote. The private proxy supports dedicated sign-in and readback tools and a durable receipt protocol for uncertain outcomes. A separate local publisher can sign short-lived placement observations for an independent site operator.

Read the [rollout and recovery instructions](docs/QUALIFICATION-261215-v5.md) before installing. A tested control or receipt does not independently approve the full deployment.

## Deployment capabilities

The public identity profile stays at version 1. A separate [generation-two deployment](docs/ISSUER_STATE.md) binds each Management installation to its own issuer streams and external recovery floors. Generation-one sites retain their original human-only path until an offline conversion. Generation two requires new client and daemon protocol support. After conversion, an older Management binary cannot use the upgraded authority schema. The new sync path checks full map markers and compares the last delivered serial with the writable database before renewing access. A serial check alone cannot attest that a remote device installed the policy. Keep optional credential families closed until the installation proves current sponsor import and withdrawal independently of a human CLI session.

| Capability | What an operator can rely on |
| --- | --- |
| Human login | Management matches the signed bearer to an imported generation, the enrolled audience, a complete entitlement revision and the reviewed local user. The Dashboard and CLI use different origins. |
| Native renewal | Each extension requires foreground sign-in and a fresh TOTP. Reconnection preserves the original deadline. Linux uses a separate packet deadline. Windows has a cross-build and Android has a companion source patch. Neither has device acceptance. |
| Distributed withdrawal | A private reader verifies and commits signed events, checks continuity, acknowledges committed work and bounds policy freshness. A terminal CLI generation ends only its matching lease. A separate administrative peer withdrawal fences the key. |
| Setup, machines and personal tokens | An optional private gateway implements proof-bound single-use setup, separate machine enrollment and connection decisions, and a restricted personal-token read. Legacy credentials remain unusable. A machine decision alone cannot create an operating tunnel. |
| Private services | Management checks private peer access for each request. An enrolled Linux listener checks both resident and caller leases. An integrated API can additionally require a signed single-request decision. The full cross-service path still requires commissioning and end-to-end acceptance. |
| Browser access | Dashboard login and renewal are supported. Browser SSH, desktop, generic application SSO and anonymous fallback remain disabled. |
| Shared sites | Use [separate guest allocations and live observations](infrastructure_files/native/placement.md). Prepare the public projection locally, then have an independent operator review and sign it. |

Keep public ingress closed until both streams, peer policy, deployment identity and each required runtime observer are current. Never mix these builds with unmodified upstream clients or the parent HA configuration.

## How peers connect

Clients generate tunnel keys locally. Management supplies policy, routes, private DNS, peer configuration and posture checks. Signal exchanges connection candidates. ICE and STUN help peers select a direct encrypted WireGuard path. NetBird Relay carries encrypted packets when direct connectivity fails. The [upstream network overview](https://docs.netbird.io/about-netbird/how-netbird-works#architecture) explains the transport.

<img width="700" src="https://docs.netbird.io/docs-static/img/about-netbird/high-level-dia.png" alt="Upstream peer connectivity, Signal and relay paths"/>

## Identity and authority

```mermaid
flowchart TD
  Browser["Dashboard"] -->|Same origin| Guard["TLS gateway"]
  Guard -->|Exact session and key paths| Web["Vendor Dashboard portal"]
  Guard -->|Application paths| Edge["Private Traefik"]
  Client["Foreground client"] -->|Sign in| Native["Vendor client portal"]
  Client -->|One-use local handoff| Daemon["Daemon"]
  Daemon -->|Protected peer RPC| Guard
  Edge --> M["Management A and B"]
  Edge --> S["Signal replicas"]
  M -->|Bindings, receipts, leases| PG["PostgreSQL"]
  M -->|Wakeups and coordination| Cache["Redis"]
  S --> Cache
  M -->|Key publication request| Guard
  Feed["Private issuer reader"] -->|Mutually authenticated read and receipt| Issuer["Third party vendor"]
  Feed -->|Bounded policy and withdrawal| PG
  M -->|Lease and policy deadlines| Daemon
  Daemon -->|Time-limited access| Kernel["Linux packet filter"]
```

| Boundary | Behavior |
| --- | --- |
| Browser | The Dashboard portal issues `netbird-dashboard` credentials. The application keeps the current token in memory. The gateway separates portal requests from the private API and transport routes. |
| Native client | A separately enrolled origin issues `netbird-cli` credentials. A verified token and proof of the peer key are required for enrollment or extension. Reconnecting with the same key cannot extend a lease. |
| Authorization | Management checks the exact issuer and route audience, the enrolled tenant, local account, approved subject binding, blocked state and configured group policy. Named groups must already exist. |
| Persistence | PostgreSQL retains local ownership, replay receipts, key publication epochs, network revisions and session deadlines. Redis supports HA notification, login throttling and Signal ownership. A cache miss grants no rights. |
| Withdrawal | Explicit Management logout withdraws the local lease. The paired reader also ends the exact CLI generation on issuer logout, expiry or retirement. Dashboard logout leaves CLI access unchanged. Verify the final packet cutoff independently of the database receipt. |

Embedded Dex, discovery, browser callbacks, password administration, device grants and PKCE remain absent. The separately commissioned MCP endpoint implements a restricted private profile. The human-only profile disables personal-token authentication and setup-key enrollment. Existing local administrator rights come only from the reviewed migration. A Dashboard bearer cannot authorize a tunnel, SSH, browser RDP, or reverse-proxy single sign-on. Keep protected applications offline until the target, backend, proxy, reader and one-request authority are enrolled and tested together. Never change them to anonymous access as a workaround.

[Private reverse proxy](proxy/README.md) requests require the account's tunnel listener, a roster match, an enabled private service, allowed groups and a current peer lease. Each new request goes back to Management. A timeout or unavailable authority closes access. The five-second limit applies to the decision. The dedicated route checks its protected deadlines and refuses upgrades and unbounded application streams. This path still requires an independently qualified proxy deployment.

For the [private credential gateway](management/server/workload/README.md) provision each family independently of the human endpoints. The default deployment has no automation listener. Setup redemption authorizes only its linked enrollment. The personal-token operation discloses one approved peer status. Machine tunnel activation remains blocked.

## Install on Debian or Ubuntu

1. Use systemd on amd64, Python 3.11 or later and the [native build prerequisites](docs/BUILD_DEPLOY.md). Install PostgreSQL 17.11 or later beforehand. Create separate UTF-8 Management and activity databases with dedicated SCRAM logins and `READ COMMITTED` isolation. Use `verify-full` with the database DNS name and a private CA for remote connections. Prepare a protected, persistent Redis instance.
2. Enroll both HTTPS origins and a trusted signing-key endpoint. Prepare [protected profiles](infrastructure_files/native/INSTALLER.md), the [Dashboard and TLS gateway](infrastructure_files/native/dashboard/README.md), and [client trust](client/PORTAL.md). The [identity profile](docs/IDENTITY_TRUST.md) describes the verification limits. Bind local backends to loopback. Restrict management metrics and health ports at the firewall.
3. Fetch selected [pinned GitHub sources](infrastructure_files/native/sources.lock.json), verify their hashes and build this checkout and the selected services using the native build guide. Compile C, C++ and CGO at `-O2`. Record payload SHA-256 digests in the release profile. Follow the [signed conversion order](docs/ISSUER_STATE.md). Drain all writers before principal migration, a generation upgrade or an HA fingerprint change.
4. Check and publish the prepared release, install units and activate through the [installer](infrastructure_files/native/INSTALLER.md). Prepare all prerequisites and service accounts before activation. Ensure the runtime port inventory matches the configured listeners.

```sh
python3 infrastructure_files/native/install.py --config "$HOME/.config/netbird-ha/sources.json" fetch
# Build the selected components and approve the protected deployment profiles before continuing.
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json check
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json dry-run
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json prepare
sudo python3 infrastructure_files/native/services.py --profile /etc/netbird-ha/services.json prepare
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json activate
```

Confirm `GET /api/health/management` returns 204. Verify a bound user, denied assertions, token-free reconnect and withdrawal through the intended public path. A healthy listener alone does not establish that sign-in works.

### Protected files

The [full permissions table](infrastructure_files/native/INSTALLER.md) separates root-only installation inputs under `/etc/netbird-ha`, credentials owned by `nbha-server` under `/etc/netbird-ha/secrets`, public trust anchors under `/etc/netbird-ha/trust`, and installed service profiles under `/opt/netbird-ha/service-config`. Keep the administrative migration plan and its database credentials offline after commissioning. Never place them inside the Dashboard export or versioned release.

### Combined example

For a two-replica deployment, replace the example hostnames and encryption key. Enroll the same protected Ed25519 signing identity on both Management replicas and use separate Signal HA profiles for their local listeners. Install the reviewed deployment file and verify both database endpoints through the HA file. Omit inline activity and access-log stores, inline database locations and the local relay secret.

The [Combined example](combined/config.yaml.example) uses local HTTP behind a protected TLS gateway. Standalone Management uses a [JSON profile](infrastructure_files/native/management.example.json). Both use the same [database and coordination configuration](infrastructure_files/native/management-ha.example.yaml).

```yaml
server:
  deploymentFile: /opt/netbird-ha/service-config/deployment.json
  listenAddress: "127.0.0.1:18080"
  exposedAddress: "https://console.example:443"
  healthcheckAddress: "127.0.0.1:19000"
  metricsPort: 19090
  stunPorts: [13478]
  logFile: console
  logLevel: info
  dataDir: /opt/netbird-ha/service-state/netbird
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  store:
    engine: postgres
    encryptionKey: REPLACE_WITH_BASE64_OF_32_RANDOM_BYTES
  managementHAConfigFile: /etc/netbird-ha/secrets/management-ha.yaml
  signalHAConfigFile: /etc/netbird-ha/secrets/signal-ha.yaml
  peerAuth:
    signingKeyFile: /etc/netbird-ha/secrets/management-signing.pem
    hostnames: [console.example]
    required: true
    checkTime: true
  identity:
    version: 1
    issuer: "https://auth.example"
    jwksURL: "https://console.example/.well-known/jwks.json"
    caFile: "/etc/netbird-ha/trust/issuer.pem"
    dashboardOrigin: "https://console.example"
    clientOrigin: "https://login.example"
    tenant: "site-one"
    refreshSeconds: 240
    maxStaleSeconds: 300
    peerLeaseSeconds: 900
```

## What this fork adds

- Management replicas share one stable transport identity, primary writer, revision journal and durable ownership. Lease checks cover enrollment, extension, reconnect and map delivery. The single-site profile also works with one Management process.
- Signal keeps its separate Redis namespace and authenticated cross-replica ownership. Peer-auth signing, Relay, optional coturn, NAT traversal, routing and DNS remain distinct from interactive identity.
- The native installer verifies inputs, privileges and service ownership. It journals activation and recovery, keeps immutable releases separate from mutable state and supports a protected remote PostgreSQL preflight.
- [ALTERATIONS.md](ALTERATIONS.md) lists path-level changes relative to the upstream baseline. Historical lab records under `docs/ha-parity` describe their original revisions. They carry no qualification credit for the replacement identity protocol.

## Support, testing and contributions

Use the fork repository for its native installer and HA issues. Include the software revision, OS, affected role, reproduction steps, expected and observed behavior, and redacted diagnostics. Capture local diagnostics with the NetBird CLI and review the results before sharing. [Fork contribution guide](CONTRIBUTING.md) · [CLI reference](https://docs.netbird.io/get-started/cli#debug-for)

```sh
netbird version
netbird status -d -A
netbird debug for 1m -A -S
```

The default anonymization level masks public addresses and common identifying fields. Use `--anonymize-level strict` for additional masking of private addresses, peer labels and WireGuard public keys. Review each bundle before sharing it. [Debug bundle guide](https://docs.netbird.io/help/troubleshooting-client#debug-bundle)

For upstream questions and feature proposals, use NetBird's discussion-first process. Report security vulnerabilities through the project's private reporting channel. [Upstream support](https://github.com/netbirdio/netbird/blob/v0.85.1/SUPPORT.md) · [Discussions](https://github.com/netbirdio/netbird/discussions) · [Security policy](https://github.com/netbirdio/netbird/security/policy) · [Community forum](https://forum.netbird.io) · [Discord](https://docs.netbird.io/discord-url)

Use [full-system Debian QEMU](tests/integration/guest/revision.md) for runtime tests. The [current qualification record](docs/QUALIFICATION-261215.md) distinguishes the verified client, installer and service paths from production and device gates. The [earlier two-guest Ubuntu to Debian TLS exercise](docs/ha-parity/ubuntu-remote-postgresql-tls.md) was performed against the predecessor release. Repeat cross-host verification for any new deployment.

## Licenses and acknowledgements

NetBird is credited to NetBird GmbH and the upstream AUTHORS. The root BSD 3-Clause license applies outside the `management/`, `signal/`, `relay/` and `combined/` trees. Those components use AGPLv3 under their respective license files. Third-party assets and libraries carry their own notices. [LICENSE](LICENSE) · [AUTHORS](AUTHORS) · [Upstream and asset notices](docs/ha-parity/licenses-v0.85.1.md)

NetBird builds on WireGuard, Pion ICE and Rosenpass. WireGuard and its logo are registered trademarks of Jason A. Donenfeld. [WireGuard](https://www.wireguard.com/) · [Pion ICE](https://github.com/pion/ice) · [Rosenpass](https://rosenpass.eu) · [WireGuard trademark policy](https://www.wireguard.com/trademark-policy/)

Upstream NetBird acknowledges support from Germany's StartUpSecure program and the CISPA Helmholtz Center for Information Security. [Upstream acknowledgement](https://github.com/netbirdio/netbird/blob/v0.85.1/README.md#support-acknowledgement)
