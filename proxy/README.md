<!-- README.md|proxy/README.md|rev 2.0.0 -->

# Private resources and reverse proxy

Use this fork's Management, proxy and client together. Old tunnel-only authorization RPCs cannot commission the new listener. Keep older interactive applications offline until approved. Removing their sign-in rules can expose public services. The Dashboard does not publish applications or forward resource credentials. Browser SSH, remote desktop, legacy callbacks, browser tunnel enrollment and general-purpose interactive application sessions remain closed.

## Private HTTP requests

The protected path serves one account on one approved resident Linux kernel WireGuard device. The resident endpoint must have its **own existing, renewable, authorized lease** and an explicitly reviewed public key. The remote caller needs a separate live peer on that account. An ephemeral embedded peer does not acquire an authority lease from a proxy token. The listener never creates such a peer and never substitutes an operator credential. Use a dedicated host and a separately approved listener identity. If the site cannot supply one, leave the service offline. Do not copy private keys or tokens from another client.

1. Inventory the former routes, aliases, group grants, credentials, redirects and active sessions. Close public ingress and deny direct access to the backend from other nodes. Use a dedicated application login and permission check at the backend in **both** modes. Keep host ACLs, peer policy, Management, the public Dashboard and private decision listeners separate.
2. Configure one enabled private HTTP service with specific access groups. Use a single enabled HTTPS target with `direct_upstream`, an approved RFC1918 IP outside `10.240.0.0/20`, its TLS port, exact DNS SAN and leaf SHA-256. Preserve the path. Disable redirect rewriting, public bypass, custom headers, middlewares, proxy protocol and insecure TLS. Configure each method and literal path separately. No wildcard, query string, escaping, path translation, protocol upgrades or fallback target.
3. Prepare the [Management enrollment](examples/management-resource.example.json) as the deployment's `resourceFile`. Pin its full file SHA-256 in `resourceSHA256`. Replace every placeholder, including `expiresMS` (UTC milliseconds), the positive policy revision, exact service and cluster, token **record ID**, and the complete listener record. A seed file contains only 64 hex digits encoding 32 private Ed25519 seed bytes and one optional final LF. Keep it on Management only, `0600` under the Management account. Provision the public verification key in the matching immutable policy. Keep keys independent by service, issuer, reviewer, backend and decision function.
4. Use the [proxy enrollment](examples/proxy-resource.example.json) for the same service and node. Use identical policy objects and route ordering at Management and the proxy. Remove unapproved entries from both files. The sample cannot authorize requests. Check the host's accepted CA bundles, DER leaf pins, exact origin with port, current and next key floors, node identity and deployment digest on each replica. Each replica needs a distinct proxy token, signing association and listener identity. Drain before modifying any of these files.
5. Build `netbird-proxy` and `netbird-roster` from [the same source](../docs/BUILD_DEPLOY.md). On a separate Linux proxy host use a protected service profile such as the following with [native service preparation](../infrastructure_files/native/INSTALLER.md). Use root-only permissions on the source. Prepare a reviewed generation and check that the two executables resolve under `current/bin` before a controlled start. Preparation never starts them.

```json
{
  "schema": 1,
  "install_root": "/opt/netbird-ha",
  "services": {"proxy": "/etc/netbird-ha/proxy-resource.json"}
}
```

| Protected input | Custody |
| --- | --- |
| `/etc/netbird-ha/proxy.token` | One Management proxy token, one optional final LF. `nbha-proxy:nbha-proxy 0600`. The proxy CLI reads this file for public and private roles. |
| `/opt/netbird-ha/service-config/proxy.conf` | Root-controlled `0640` copy readable by `nbha-proxy`. The unit supplies `--private --private-config`. A manually supervised private process defaults to `/etc/netbird-ha/proxy-resource.json`. |
| `/etc/netbird-ha/proxy-tls/tls.crt` and `tls.key` | Inbound certificate chain covering each private name, and its private key. Use a private directory and grant the proxy read access. Keep private keys `0600` under the service UID. |
| Backend, decision and Management trust | Use separate, dedicated roots for each hop. Give the service access only to the specified CA, CRL and client files. Files accessed by the deployment reader must have mode `0640` or stricter. Isolate writable epoch state in `service-state/proxy`. |
| `/run/netbird-ha-roster/peer.sock` | Systemd creates a dedicated runtime directory for `nbha-roster`. Group `nbha-roster` gives the proxy socket access. Only the isolated helper gets `CAP_NET_ADMIN` for the kernel interface query. Its socket families are limited to local Unix and netlink. It returns local IP, local public key and one caller public key. |

The listener binds `SO_BINDTODEVICE` and a single overlay IPv4 address from `100.64.0.0/10` with an explicit unprivileged HTTPS port. Give that device just one IPv4 address. Publish the exact name and port privately. The kernel must enforce peer source addresses. The local helper requires one exact `/32` allowed IP and a recent handshake within 180 seconds. A broader subnet, stale or duplicate peer, wrong local key or unavailable helper denies access. Restart the proxy after recreating its device. An independent loopback health probe does not certify authorization. Before production, prove the listener is unreachable from every other interface and that both sender and listener lease withdrawal stop access.

## Signed resource API

The `private` mode retains application authorization and requires a fresh signed Management proof for every request. The `resource` mode additionally accepts one short-lived, resource-specific bearer obtained through a separately enrolled factor-protected portal. Use only the registered `netbird-proxy-…` audience and a lifetime of at most 120 seconds. The proxy checks the ES256 signature, issuer and publication floor. Management receives a digest. Only the approved private decision service receives the compact, using its assigned mutual TLS identity and independent response signing key. The application receives neither the compact nor Management proof. Never route resource sign-in through Dashboard or CLI endpoints.

Send a fresh canonical UUID in `X-Request-ID` for each operation. Private GET and HEAD may omit it. Preserve the UUID for reconciliation. The gateway supplies the backend with `X-NetBird-Operation-ID` after authorization. Client-provided NetBird headers are forbidden. Have the backend bind that identifier to the caller, action and request digest and retain a durable outcome. The ID alone confers no authority. Limit the application body to 32 KiB with known length and integrated request content type `application/json`. Keep GET and HEAD empty. Include any independently issued application credential solely in `X-Application-Authorization`. The backend must understand this header and enforce its own policy. Responses require bounded length, at most 1 MiB, no redirect, no streaming and no compressed encoding. Integrated responses require JSON except for a 204. Cookies and redirects are never relayed.

Management checks a live proxy stream and current token, exact cluster, account, listener, service, target, policy digest, group permission and leases. The integrated mode also requires an acknowledged resource-stream head and current subject revision. The proxy verifies a separate, fresh, signed private decision. Recovered dispositions confer no forwarding permission. An approved request has at most five seconds, further bounded by every checked expiry. The gateway rechecks the kernel roster and the verified backend channel before dispatch. The incoming response writer must support deadlines. The gateway sets the cutoff before sending to the backend and flushes the response within that budget. Treat a failed write as uncertain and reconcile using the operation ID. The integrated decision evidence currently identifies the owner's request digest. It cannot independently reconstruct the signed reply or prove receipt by the application.

During the offline transition apply [resource_dispatch.sql](../management/server/resourcegate/resource_dispatch.sql) **once, as a separate migration** on the shared writable Management primary. The general authority tool and installer do not apply this optional table. Use the approved migration owner, the same protected Management database profile and schema as the application, and stop competing writers first. Include the reviewed SQL digest and resulting table in recovery records. Grant the actual Management runtime role only SELECT, INSERT and UPDATE on this journal. Do not grant the proxy or any public role direct database access. Verify its owner, constraints and privileges on each recovery before accepting traffic.

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  --dbname='service=reviewed_management_migration' \
  --file=management/server/resourcegate/resource_dispatch.sql
```

The example names a protected libpq service definition in the migration operator's private `.pg_service.conf`. Keep passwords out of arguments. A failure due to an existing table requires an inventory check against the approved migration. Never drop an existing journal or issue a new operation to hide an uncertain outcome.

The PostgreSQL `resource_dispatch` journal coordinates the replicas. A reservation is evidence of review. Only one replica may move it to `dispatched`. A later `observed` status records an HTTP response. Neither record proves an application commit. A lost or late response requires reconciliation by the original UUID and the backend's authoritative records. Do not retry the write. Keep unresolved operations and their backup history. Without owner receipts, keep workflows requiring recoverable business writes disabled.

## Verification boundary

Use `bash shared/management/proto/generate.sh /absolute/toolchain --proxy-only` to regenerate the private RPC types. The script checks pinned Linux amd64 SHA-256 values for protoc 34.1 and both Go plugins. The old external `ValidateTunnelPeer` method is absent. The internal Management function still checks the original peer policy on every RPC phase.

Debian Trixie QEMU tests exercised signed proof and response refusals, JWT audience and lifetime, a local TLS 1.3 mutual-authenticated backend, exact HTTP handling, simulated roster changes, Linux device binding on loopback, synthetic kernel device records and concurrent journal transitions using PostgreSQL with fixture authority tables. A separate interoperability check submitted a synthetic signed packet to the third party vendor verifier. These checks do not commission actual devices, a remote listener, private issuer, paired Management nodes, broker delivery or a backend receipt service. Rehearse those paths on the site's isolated network before exposure.


## Public mappings and target rules

Public services have separate policy. A service without authentication is public. Non-interactive service credentials, header checks, PIN and local password mechanisms cannot establish a vendor user identity. Do not reuse them as an interactive sign-in replacement.

The longest literal, case-sensitive location prefix selects both the upstream and its access rule. For example, `/api` also matches `/apiv2`. Use `/api/` when the trailing slash matters. Deleting a target can expose a less specific rule. Review the complete set after every change.

| Target action | Effect |
| --- | --- |
| `inherit` | Apply the service policy. |
| `block` | Reject the request without falling through to another target. |
| `bypass` | Skip user authentication on explicitly public targets only. Private and Agent Network targets cannot use it. Network restrictions still apply. |

Keep backend TLS verification enabled with the enrolled DNS name and trust root. Strip client-supplied identity headers and session credentials before forwarding. Validate path encoding, ambiguous authorities, header policy and custom upstream headers at every hop. Preserve upstream notices and deploy matching proxy and Management versions together.
