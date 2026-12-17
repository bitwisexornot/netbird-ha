<!-- README.md|README.md|rev 4.2.0 -->
# NetBranch 4.2.0

**Source release 4.2.0**. The [qualification report](docs/QUALIFICATION.md) and [release changelog](docs/CHANGELOG-4.2.0.md) distinguish measured lab controls from independently commissioned field acceptance. Keep uncommissioned duties disabled.

To reproduce the guest setup, start with the [QEMU lab guide](docs/qemu-lab.md), [role profiles](docs/qemu/profiles.tsv) and [native installation and failover runbook](docs/qemu-native.md). The [native caller](management/server/workload/README.md) measures actual client calls and issuer requests separately.

NetBranch is a self-hosted WireGuard network for Linux sites. It is a fork of [NetBird v0.85.1](https://github.com/netbirdio/netbird/tree/v0.85.1) descended from NetBird HA. It runs as native systemd services on Debian and Ubuntu. PostgreSQL stores the authoritative site state. Redis coordinates replicas and Signal delivery. A third party vendor operates the sole identity authority.

**Start with an empty site.** The protocol, protobuf bindings, executable names, service identities, configuration paths and signing contexts are specific to NetBranch. Deploy the matching client, daemon, Dashboard and servers together. Stock NetBird and the parent NetBird HA are incompatible. There is no upgrade, rollback or parallel compatibility listener.

## How peers connect

Management distributes encrypted network maps and peer-bound authorizations. Signal exchanges connection offers. ICE tries a direct path, and an authenticated Relay can carry encrypted traffic when a direct path is unavailable. Traffic stays encrypted between the WireGuard peers. Management and Signal can run separately or in the Combined server.

```mermaid
flowchart TD
  Issuer["External issuer"] -->|Signed grants and retirements| Reader["Private readers"]
  Reader --> DB[("PostgreSQL")]
  Browser["Dashboard"] -->|HTTPS| Edge["TLS edge"]
  Edge --> Management["Management replicas"]
  Management --> DB
  Management --> Redis[("Redis")]
  Signal["Signal replicas"] --> Redis
  Client["Linux peer"] -->|Login and Sync| Management
  Client -->|Offers| Signal
  Client <-->|Direct WireGuard| Host["Enrolled host"]
  Client <-->|Encrypted| Relay["Relay"]
  Relay <-->|Encrypted| Host
```

For one TLS application, [publish a dedicated service on a direct peer](infrastructure_files/native/SERVICE_FRONTS.md). Two independent approvals bind its exact overlay listener to one reviewed LAN destination. Management limits the callers and port. Clients still verify the original service name and certificate. The peer advertises no new subnet.

## Identity and access

| Path | Required authority | What ends it |
| --- | --- | --- |
| Native network | Attended approval, `netbranch-cli` and a matching peer-key commitment | Matching CLI retirement, expiry, policy withdrawal or stale feed |
| Dashboard | `netbranch-dashboard`, active subject and account | Dashboard retirement or loss of rights |
| SSH | Enrolled issuer, recent Dashboard JWT, authorized UUID, current generation, mapped OS user and destination opt-in | Session withdrawal, map removal, blocked inbound traffic or disabled listener |
| VNC | Desktop rule, X25519 session key, Noise IK and local approval | Key removal, Dashboard retirement or closed peer |
| Private application | Current peer, reviewed backend, exact resource audience and operation ID | Withdrawal, exhausted budget or failed online decision |
| Inspection | Dedicated assertion, reviewed projection and current owner scope | Expiry, terminal stop or unavailable source |
| Workload | Separately enrolled family, device proof, sponsor snapshot and exact operation | Terminal credential event, stale sequence or expired proof |

For read-only maintenance, the [private MCP endpoint](docs/MCP.md) implements the 2026-07-28 request model. Operators can inspect peers, access, routes and groups, then check replicas, database lag, withdrawal, gateway, policy, placement, certificate, lease and audit status. The server exposes 18 individually controlled tools, three JSON resources, one per-peer URI template and three operator prompts. The same authorization and freshness checks apply to the resource and tool paths. Authenticated `server/discover` describes this endpoint only. Model input cannot select a shell, SQL query, generic network target or action to execute.

The peer map decides which OS account a user may request. A display name or JWT group cannot select that account. A Dashboard login can join only the temporary browser peer created for that exact principal and authorization. Dashboard logout leaves normal CLI network leases intact. A stop assertion cannot open a shell. See [host access](docs/Host_Access.md) for host flags, policy, port translation and approval.

There is no embedded identity system, identity discovery, device grant, PKCE, silent native or host-session renewal or generic setup-key login. Ordinary Dashboard sessions can rotate within the enrolled session limit. Browser RDP, interactive application proxying and mixed credential activation remain closed. Managed offline enforcement is restricted to the qualified Linux kernel path. A separate browser peer has a short online lifetime and cannot request a native managed lease.

## Connect sites and services

Use a [signed site inventory](infrastructure_files/native/site_networks.md) to plan distinct site networks inside an account. Keep site identifiers stable when adding a location. Limit each approved [application listener](infrastructure_files/native/SERVICE_FRONTS.md) to its enrolled overlay interface and one fixed protected destination. Authorize the client group to reach only the receiving peer and TCP port. This supports an application on another site without distributing a general subnet route to managed endpoints.

Delegate just the reviewed private suffix to the two approved DNS servers through a non-primary nameserver group. Check collisions with existing DNS zones, disable search expansion, verify group membership, and read the saved configuration back before activating the pilot. A name or address never replaces certificate verification or application authorization. Remove the TCP policy when a service is retired even if DNS has already been withdrawn. A direct application front stops accepting traffic when its protected approval expires or becomes unavailable; verified TLS application authorization remains independent.

## Tested platforms

Current-release qualification targets full-system Debian 13 (Trixie) guests with the standard PostgreSQL 17.12 package. The earlier 4.1.0 release also exercised Ubuntu 26.04; that prior result is not a test of this release. Review [the measured scope](docs/QUALIFICATION.md) before commissioning a site. Linux kernel enforcement is required for managed native clients.

## Fresh installation

[Commission one time service](infrastructure_files/native/time-sync/README.md) per host before enrolling identities. Verify the approved source and the measured clock offset after each reboot.

Use a glibc amd64 host with systemd, Python 3.11 or later, PyYAML and PostgreSQL client tools. Prepare an existing PostgreSQL 17.11 or newer server, separate UTF-8 Management and events databases and SCRAM login roles. Require read committed isolation, a writable primary, durable commits, and verified TLS for network connections. Give each database role creation and usage privileges only in its assigned schema. Use a Redis ACL and TLS for replica communication.

1. Follow [the native build guide](docs/BUILD_DEPLOY.md) on the build host. Verify the pinned downloads and compile with the standard Go optimizer and `-O2` for native code.
2. Enroll the site using [commissioning](docs/COMMISSIONING.md). Obtain the role approvals independently and protect each service's keys.
3. Install the [Dashboard and portal guard](infrastructure_files/native/dashboard/README.md), the [readers](docs/ISSUER_STATE.md) and selected units. Check [native installation](infrastructure_files/native/INSTALLER.md) for ownership, permissions, profiles and health probes.
4. Verify fresh login, Sync, removal of an active grant, and service behavior with one replica unavailable. [Qualification](docs/QUALIFICATION.md) distinguishes tested behavior from site-specific acceptance.

A protected Management HA selector contains references to secrets. Keep usernames, credentials and encryption keys out of command lines, logs and the source tree.

```yaml
clusterID: site-one
postgresDSNFile: /etc/netbranch/secrets/management.dsn
eventPostgresDSNFile: /etc/netbranch/secrets/events.dsn
redisURLFile: /etc/netbranch/secrets/management.redis
```

Set `ManagementHAConfigFile` in the [standalone JSON](infrastructure_files/native/management.example.json) or `server.managementHAConfigFile` in Combined mode. Do not mix inline endpoints with this file. Use the same approved deployment, store identity, peer signer and encryption key on both replicas. Assign different Signal instance IDs.

```sh
sudo python3 infrastructure_files/native/install.py --config /etc/netbranch/install.json check
sudo python3 infrastructure_files/native/install.py --config /etc/netbranch/install.json prepare
sudo python3 infrastructure_files/native/install.py --config /etc/netbranch/install.json activate
```

## Operations

- [Identity trust](docs/IDENTITY_TRUST.md) describes key publication and local trust.
- [Private inspection](docs/MCP.md) describes read-only tools, owner controls and the restricted label operation.
- [Workload commissioning](management/server/workload/README.md) covers setup, machine and one-peer status decisions. These services stay off without independent qualification.
- [Changes from upstream](ALTERATIONS.md) identifies every changed path and preserves the original comparison point.
- Report defects to [this repository](https://github.com/bitwisexornot/netbranch/issues). Remove credentials, peer IDs and identifying traffic from public reports.

## Licenses and acknowledgements

NetBranch retains the attribution to NetBird GmbH and the upstream [AUTHORS](AUTHORS). The [root license](LICENSE) names BSD 3-Clause as the default and identifies `management/`, `signal/`, `relay/` and `combined/` as AGPLv3 components. The [proxy](proxy/LICENSE) and [IDP migration tool](tools/idp-migrate/LICENSE) also carry AGPLv3 license texts.

The [Android integration](client/android/app-integration/LICENSE) and [Management integrations](management/internals/integrations/LICENSE) carry GPLv3 texts. The [Signal dispatcher](signal/dispatcher/LICENSE) carries its own BSD 3-Clause notice. See [upstream provenance and asset notices](docs/ha-parity/licenses-v0.85.1.md) for the corresponding source paths, local adaptations and third-party terms.

NetBird builds on WireGuard, Pion ICE and Rosenpass. WireGuard and its logo are registered trademarks of Jason A. Donenfeld. [WireGuard](https://www.wireguard.com/) · [Pion ICE](https://github.com/pion/ice) · [Rosenpass](https://rosenpass.eu) · [WireGuard trademark policy](https://www.wireguard.com/trademark-policy/)

Upstream NetBird acknowledges support from Germany's StartUpSecure program and the CISPA Helmholtz Center for Information Security. [Upstream acknowledgement](https://github.com/netbirdio/netbird/blob/v0.85.1/README.md#support-acknowledgement)
