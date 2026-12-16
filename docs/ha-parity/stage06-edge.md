<!-- stage06-edge.md|docs/ha-parity/stage06-edge.md|rev 2.0.0 -->

# Native Traefik edge

Build Traefik 3.8.2 from its [GitHub source pin](../../infrastructure_files/native/sources.lock.json) and include `bin/traefik` as an installer payload. [Source build](../BUILD_DEPLOY.md#build-optional-native-services) Prepare the edge with the [checked service profile](../../infrastructure_files/native/edge.example.json) and the [native installer](../../infrastructure_files/native/INSTALLER.md). The profile is root-owned mode 0600. The executable lives under the immutable release and the unit uses the active-generation pointer. The service runs as the dedicated non-login `nbha-traefik` user.

Follow the [public TLS gateway and Dashboard deployment procedure](../../infrastructure_files/native/dashboard/README.md) before advertising the site. The gateway owns public TCP 443. Only it routes the three exact session writes and the public key document to a dedicated, verified TLS 1.3 portal. Traefik must bind loopback, typically `127.0.0.1:18443`, and accept verified TLS 1.3 from the gateway. Set one exact DNS hostname on both listeners and in the Dashboard origin. The issuer is independently pinned in Management. Provide the PEM leaf certificate followed by its intermediate chain and a matching unencrypted PEM key as regular files. The root-owned public certificate may be mode 0644. Protect the key with mode 0400 or 0600. The preparer validates the certificate hostname, expiration and matching key, then publishes the generated configuration and combined certificate/key bundle as root-owned mode 0640 under `service-config/` with the Traefik group. The service holds `CAP_NET_BIND_SERVICE` only when a configured port requires it.

Declare both ports in the installer's [activation profile](../../infrastructure_files/native/edge.runtime.example.json) for `netbird-ha-traefik.service`. Use HTTP readiness on `127.0.0.1:18081/ping` in the example. Put services on this host before the edge in the activation profile. The loopback probe checks the Traefik process. Before accepting external traffic, also request the protected hostname over HTTPS and verify the routed Management and any dashboard endpoints. Each backend pool has separate active checks.

| Public path | Backend | Upstream protocol and active check |
| --- | --- | --- |
| `/management.ManagementService/` | Management | gRPC and GET `/api/health/management` returning 204 |
| Allowed `/api/` resources | Management | HTTP and the same Management health check |
| `/ws-proxy/management` | Management | WebSocket Upgrade and the same Management health check |
| `/signalexchange.SignalExchange/` | Signal | h2c and HTTP GET `/health/signal-ha` when enabled, otherwise `/health/signal` |
| `/ws-proxy/signal` | Signal | HTTP with WebSocket Upgrade and the same Signal check |
| `/relay` | One Relay upstream for the public Relay URL | HTTP with WebSocket Upgrade and GET `/ready` on a dedicated Relay readiness listener, or the Combined Management check when it hosts Relay |
| Static GET and HEAD routes on the public hostname | Dashboard | Loopback HTTP and GET `/` |

These checks run over loopback HTTP or h2c unless `backend_tls` is set. Any remote endpoint requires that object and verified HTTPS on all service and readiness ports. Supply separate exact Management, Signal and Relay server names and a root-owned CA file. For a non-TLS service on another host, deploy a local TLS terminator on that host and keep the plaintext service on its loopback network. Keep interactive setup, provider endpoints, browser peer connections and reverse proxy application publishing disabled.

The gRPC routers allow long-lived bidirectional request and response streams. Other routes use the edge's default request-body read deadline.

Combined mode takes one or more private addresses in `combined`. To use standalone components, replace that field with `"standalone":{"management":["127.0.0.1:18080"],"signal":["127.0.0.1:10000"],"relay":"127.0.0.1:33080"}`. Keep the standalone Relay readiness port at its default `9000` or set `relay_readiness_port`. Standalone Signal serves gRPC, WebSockets and readiness on the configured primary. The example requires explicitly selecting port 10000. For any other primary port, point the edge at that exact port and leave TCP 10000 closed. Standalone Management maintains its legacy TCP 33073 listener unless it is the primary port or `--disable-legacy-port` is set. Use the multiplexed primary port to support WebSockets and readiness. Apply the backend TLS policy above. Keep legacy and backend listeners confined to the private network.

The edge pins a Combined Relay URL to the first Combined endpoint by default. Use an explicit `relay` address to select a different Combined endpoint. A dedicated Relay address also needs `relay_readiness_port`. A Relay connection has local session state. Use separate public addresses for independent relays and advertise their addresses through Management. Management and Signal use their whole healthy backend pools.

## Management transport identity and cutover

Use the same protected, cryptographically random 32-byte datastore key on all Management HA replicas. Encode it in base64 and keep it in the protected Management configuration. Each replica derives the same private Curve25519 key for encrypted Management RPCs from that key and the durable PostgreSQL deployment authority ID. A client can fetch the public key from one backend and send Login or Sync to another. PeerAuth separately uses an Ed25519 signing key for the credentials that Relay and Signal validate. Keep public client traffic on TLS.

For the first deployment of the shared transport identity, drain Management from the edge pool and coordinate the backend cutover. Upgrade all replicas and verify that a direct `GetServerKey` request to each yields the same public key before restoring the pool. Replicas from before the shared transport identity change advertise per-process keys. A mixed pool can fail the next encrypted request when a client crosses from one key to another. Peers fetch the current key when reconnecting.

Preserve the datastore key and the `authority_id` row in the PostgreSQL `netbird_management_ha_deployment` table in backup and restore. That pair reproduces the same Management transport identity. Restore the matching Redis authority marker through the Management HA recovery procedure. [Management HA configuration and recovery](stage05-management-ha.md)

## Edge operations

Keep the backend network private. All configured endpoints are literal loopback, RFC 1918 or IPv6 ULA addresses. Restrict backend reachability to the edge and required cluster peers. Configure Management's `reverseProxy.trustedPeers` and `reverseProxy.trustedHTTPProxies` with the edge's actual single-address CIDRs, for example `172.30.55.10/32`. The public gateway enforces the login budget on the incoming TCP peer. It discards inbound forwarding identity. Traefik sees the local gateway socket and cannot recover the original user address from that connection. A middleware removes client-supplied `Forwarded`, `X-Real-IP`, `X-Real-Port`, and user/client-certificate identity headers. Enable `access_log` to emit the route, service, private destination, protocol and response status in a JSON log record. [Traefik v3.8 file provider](https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/other-providers/file/) · [Traefik v3.8 entry points](https://doc.traefik.io/traefik/v3.8/reference/install-configuration/entrypoints/)

For a changed certificate or rule, drain the edge if required and stop its service before re-running `services.py check` and `services.py prepare`. Preparation refuses to change the files of an active unit. Certificate and key change together in one atomic managed-file replacement. Activate the release again and prove the publicly served TLS identity before returning the edge to service. Enable the prepared units using the host's managed systemd boot configuration when they should start after reboot. Replace older raw Traefik inputs under the `services` map with the checked top-level `edge` profile.

## Installer and rotation qualification

Run the [gateway and browser checks](../../infrastructure_files/native/dashboard/README.md#qemu-checks) in Debian Trixie QEMU. Then exercise the installed Traefik release, Management and the enrolled vendor portals. Test a real TLS certificate rotation with a coordinated gateway and Traefik restart. Check reboot persistence, denied legacy routes, authorized browser actions, and authenticated gRPC and Signal streams across two replicas. Keep the relay destination fixed. Historical fixtures that used an embedded provider and public Traefik listener do not establish readiness for this release.
