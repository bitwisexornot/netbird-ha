<!-- README.md|proxy/README.md|rev 4.0.0 -->

# Private resources and reverse proxy

Use this fork's Management, proxy and client together. Old tunnel-only authorization RPCs cannot commission the new listener. Keep older interactive applications offline until approved. Removing their sign-in rules can expose public services. The Dashboard does not publish applications or forward resource credentials. Browser SSH, remote desktop, legacy callbacks, browser tunnel enrollment and general-purpose interactive application sessions remain closed.

## Private HTTP requests

The protected path serves one account on one approved resident Linux kernel WireGuard device. The resident endpoint must have its **own existing, renewable, authorized lease** and an explicitly reviewed public key. The remote caller needs a separate live peer on that account. An ephemeral embedded peer does not acquire an authority lease from a proxy token. The listener never creates such a peer and never substitutes an operator credential. Use a dedicated host and a separately approved listener identity. If the site cannot supply one, leave the service offline. Do not copy private keys or tokens from another client.

1. Inventory the former routes, aliases, group grants, credentials, redirects and active sessions. Close public ingress and deny direct access to the backend from other nodes. Use a dedicated application login and permission check at the backend in **both** modes. Keep host ACLs, peer policy, Management, the public Dashboard and private decision listeners separate.
2. Configure one enabled private HTTP service with specific access groups. Use a single enabled HTTPS target with `direct_upstream`, an explicitly approved numeric backend IP, its TLS port, exact DNS SAN and leaf SHA-256. Preserve the path. Disable redirect rewriting, public bypass, custom headers, middlewares, proxy protocol and insecure TLS. Configure each method and literal path separately. No wildcard, query string, escaping, path translation, protocol upgrades or fallback target.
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
| Backend, decision and Management trust | Use separate, dedicated roots for each hop. Give the service access only to the specified CA, CRL and client files. Files accessed by the deployment reader must have mode `0640` or stricter. Provide a separate database reader key for each integrated resource. Keep it `0600` under the service UID. |
| `/run/netbird-ha-roster/peer.sock` | Systemd creates a dedicated runtime directory for `nbha-roster`. Group `nbha-roster` gives the proxy socket access. Only the isolated helper gets `CAP_NET_ADMIN` for the kernel interface query. Its socket families are limited to local Unix and netlink. It returns local IP, local public key and one caller public key. |

The listener binds `SO_BINDTODEVICE` and a single overlay IPv4 address from `100.64.0.0/10` with an explicit unprivileged HTTPS port. Give that device just one IPv4 address. Publish the exact name and port privately. The kernel must enforce peer source addresses. The local helper requires the caller peer to own exactly one `/32` allowed IP with no overlapping route on this device and a recent handshake within 180 seconds. A broader subnet, stale or duplicate peer, wrong local key or unavailable helper denies access. Restart the proxy after recreating its device. An independent loopback health probe does not certify authorization. Before production, prove the listener is unreachable from every other interface and that both sender and listener lease withdrawal stop access.

## Signed resource API

For an integrated resource, match the [paired issuer](../docs/IDENTITY_TRUST.md) and use one suffix throughout the reader, deployment policy, portal and client. The suffix starts with a lowercase ASCII letter followed by at most nine lowercase letters or digits. The sample `netbird-proxy-sales` uses the `issuer-resource-sales` reader. Fence and re-enroll incompatible scopes before upgrading. Keep the old signed history and reject old credentials after the switch.

The `private` mode retains application authorization and requires a fresh signed Management proof for every request. The `resource` mode additionally accepts one short-lived, resource-specific bearer obtained through a separately enrolled factor-protected portal. Use only the registered `netbird-proxy-…` audience and a lifetime of at most 120 seconds. The proxy checks the ES256 signature, issuer and publication floor. Management receives a digest. Only the approved private decision service receives the compact, using its assigned mutual TLS identity and independent response signing key. The application receives neither the compact nor Management proof. Never route resource sign-in through Dashboard or CLI endpoints.

Send a fresh canonical UUID in `X-Request-ID` for each operation. This includes GET and HEAD. Preserve the UUID for reconciliation. The gateway supplies the backend with `X-NetBird-Operation-ID` after authorization. Client-provided NetBird headers are forbidden. Have the backend bind that identifier to the caller, action and request digest and retain a durable outcome. The ID alone confers no authority. Limit the application body to 32 KiB with known length and integrated request content type `application/json`. Keep GET and HEAD empty. Include any independently issued application credential solely in `X-Application-Authorization`. The backend must understand this header and enforce its own policy. Responses require either a fixed length or a single HTTP/1.1 chunked transfer. The decoded body is bounded to 1 MiB, headers to 16 KiB, and the combined message to 1 MiB plus 32 KiB. No trailers, conflicting framing, redirects, upgrades or content encoding. Responses are fully buffered before release. Integrated responses require JSON except for a 204. Cookies and redirects are never relayed.

Management checks a live proxy stream and current token, exact cluster, account, listener, service, target, policy digest, group permission and leases. The integrated mode also requires an acknowledged resource-stream head and current subject revision. Management must first issue a signed reservation. The integrated proxy verifies a separate, fresh, signed private decision before dialing the backend. Recovered dispositions confer no forwarding permission. An approved request has at most five seconds, further bounded by every checked expiry. The gateway rechecks the kernel roster and the verified backend channel before dispatch. The incoming response writer must support deadlines. The gateway sets the cutoff before sending to the backend and flushes the response within that budget. The gateway checks cancellation and remaining time between 64 KiB writes and rechecks roster membership before continuing. Bytes already in transport buffers can still arrive. Treat a failed write as uncertain and reconcile using the operation ID.

## Shared publication state and backend address approval

Use proxy file version 3 and Management resource enrollment version 2. The proxy no longer accepts a local publication epoch file. For each integrated policy enroll a dedicated, certificate-only [database reader](internal/resource/EPOCH.md). It compares every candidate and cached snapshot with the writable Management primary, including during a publication outage. Only Management advances the shared epoch. The native resource client retains its own separately protected verifier state.

For each integrated resource declare `backendPrefixes` and `backendPlanSHA256` in both policy copies. Register the identical ordered list and digest for the resource ID and policy revision with the independent issuer. Sort one to 32 canonical IPv4 CIDRs in ASCII byte order. Hash each literal prefix followed by LF, including the last LF, without spaces, quotes or a BOM. Supply lowercase hexadecimal SHA-256. Example for a host grant, `printf '%s\n' 10.26.9.22/32 | sha256sum`. The destination must belong to the plan. Overlapping entries, duplicate networks and prefixes outside RFC1918 and `100.64.0.0/10` are forbidden. A prefix touching `10.240.0.0/20` must lie entirely inside that block. The protected application address must differ from the listener's own address. A private policy without an external issuer and without a plan is restricted to RFC1918 outside that block. This administrative approval never installs a route or confers a peer lease.

An exact repeated reservation may recover only the original signed proof while still reserved and unexpired, under the same live authority, policy, peer, content, entitlement and stream head. A conditional transition admits only one dispatch. The journal preserves the original signed expiry and narrows the phase deadline at dispatch and observation. Renewing a peer lease cannot extend the operation. A repeated observation returns only the matching historical disposition before that deadline. Changed commitments and second dispatches are refused. After an ambiguous dispatch use authorized readback with the original operation and intent. Never create a replacement operation to work around an unresolved decision.

## Enrolling and upgrading protected services

Keep ingress closed until an isolated two-peer rehearsal with independent credentials. Enroll a distinct `decisionKeyHex` per integrated resource. Pin the exact same public key in the gateway's `vendor.decision.signingKey`. Each administrative domain keeps its own private keys. A mutating route additionally needs an Ed25519 `applicationReceiptKeyHex` public key and [application-owned transaction and status handlers](backend/README.md). Leave such routes out until the application owner commissions the handler, including lost responses, key withdrawal and database failover. Every policy or key change requires matching Management and gateway profiles, renewed deployment approval and a coordinated drain.

For two Management replicas, the common Management enrollment can carry a top-level `armFile` absolute path and an `arm` field of `A` or `B` on **every** entry. Both arms must be present in that file. At the same protected path on each node supply exactly one local letter and LF. Keep the selector root-owned and read-only to Management. Install only that arm's signing seeds on that host. Route its proxy stream and authorization requests to that same Management node with a dedicated pinned endpoint. A different node will reject the association. Give each proxy a unique token, enrolled resident peer, listener address and separate signing associations. Keep the service, target, routing, audience, policy revision and receipt key identical between replicas of one resource. Give unrelated resources distinct names, service IDs, backend addresses and leaf pins, resource IDs, audiences, streams and keys. Do not use process failover to replay a request.

Install [resource_dispatch.sql](../management/server/resourcegate/resource_dispatch.sql) once for a **new** journal. Skip this first command only if the reviewed original journal already exists. Then apply [resource_evidence.sql](../management/server/resourcegate/resource_evidence.sql) once to either a new or a 2.0 journal. Apply [resource_recovery.sql](../management/server/resourcegate/resource_recovery.sql) once after the evidence migration. Use the Management migration owner, the same schema and writable primary as Management, with all writers fenced. Record all SQL digests and verify owner, constraints and privileges. Neither the installer nor the general authority tool runs these optional migrations.

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  --dbname='service=reviewed_management_migration' \
  --file=management/server/resourcegate/resource_dispatch.sql
psql -X -v ON_ERROR_STOP=1 \
  --dbname='service=reviewed_management_migration' \
  --file=management/server/resourcegate/resource_evidence.sql
psql -X -v ON_ERROR_STOP=1 --dbname='service=reviewed_management_migration' --file=management/server/resourcegate/resource_recovery.sql
```

The example uses the operator's protected `.pg_service.conf`. Keep secrets out of arguments. The second and third files contain their own transactions. Grant the Management runtime role only SELECT, INSERT and UPDATE on this journal. Never grant the proxy or a public role access to the journal. A configured site checks journal readiness before enabling Management. Historical rows keep unknown evidence fields. Never backfill signatures, drop the old journal, downgrade admission checks or issue a new operation to replace an unresolved one.

## Resource client

Build `./proxy/cmd/resource-client` as a separate supervised terminal application. Provision [the client profile](examples/resource-client.example.json) and roots as root-owned `0640` files in a protected directory readable by the enrolled local user. Give each user a private `0700` directory for its monotonic verifier epoch file. Replace every example value. The factor-protected portal and overlay listener have the same enrolled HTTPS authority, with an explicit unprivileged port, and **different** numeric destinations, leaf pins and CA files. The portal uses a dedicated private address. The overlay uses the resident's mesh address. Enroll the correct audience and independent issuer trust floor. Avoid DNS-based forwarding between the listeners.

Run `resource-client /etc/netbird-ha/resource-client/sales.json` on an authorized workstation with a live peer. It accepts interactive credentials without echo, obtains a resource bearer, verifies it, sends one enrolled read-only GET to the overlay and requests logout on the portal. The independent application credential is sent only to the overlay. The program writes JSON to standard output. Protect that output. Exit code 2 means logout could not be confirmed and requires portal review. No redirects, cookies, retries, refresh, browser session or arbitrary target selection are supported. Forced termination can leave the short-lived bearer outstanding. Do not use this client to provision a peer or permit background access.

## Outcome reconciliation

For an integrated request, Management records the local intent, policy digest, proof hash and canonical owner request commitment at reservation. One replica can dispatch after Management verifies the signed reply against the enrolled decision key, exact wire hashes and original commitment. The journal separates the signed decision ID, wire request and reply digests, signature, signer and expiry. An HTTP observation alone says nothing about application commit. For writes both the proxy and Management require the independently signed application disposition. A failure after dispatch may leave a committed operation without a local observation. Preserve the original UUID and do not retry.

Build `./proxy/cmd/resource-status` separately. A privileged operator supplies a root-owned `0640` query file to the original proxy account. Use its matching protected `/etc/netbird-ha/proxy-resource.json` and private key files. Run `resource-status /etc/netbird-ha/recovery/query.json` under that account only. Capture output in the protected audit channel. Choose exactly one readback at a time.

```json
{
  "service": "REVIEWED_SERVICE_ID",
  "proxy": "ORIGINAL_PROXY_ID",
  "cluster": "private.example",
  "operation": "ORIGINAL_OPERATION_UUID",
  "policySHA256": "JOURNAL_POLICY_SHA256",
  "ownerRequestSHA256": "JOURNAL_OWNER_REQUEST_SHA256"
}
```

- For the decision owner use `owner_request_sha256`. The mTLS request to `/private/v2/resource-status` includes a fresh nonce. A signed approval or denial is evidence only. It never grants dispatch.
- For application readback replace `ownerRequestSHA256` with `applicationIntentSHA256` using the original `intent_sha256`. The tool derives the separate backend operation and verifies the stored application receipt. Do not substitute an owner hash or a bearer digest.
- Reconcile all records with the independent owners and archive their signed evidence. The tool cannot change the journal or retrieve a response body. Missing, expired, rotated or conflicting evidence stays unresolved. Preserve spent IDs, backup history, trust floors and signer records across rollback. Do not reinstate an expired profile just to query it.

## Verification boundary

Use `bash shared/management/proto/generate.sh /absolute/toolchain --proxy-only` to regenerate the private RPC types. The script checks pinned Linux amd64 SHA-256 values for protoc 34.1 and both Go plugins. The old external `ValidateTunnelPeer` method is absent. The internal Management function still checks the original peer policy on every RPC phase.

Debian Trixie QEMU checks exercised signatures, strict HTTP handling, output faults, TLS 1.3 mutual authentication and competing journal transitions on PostgreSQL 17.12. Two mTLS identities competed for one application operation. The application tests included rollback, response loss after commit, a signed refusal and original-caller-only receipt recovery. A separate test ran the installed roster helper under a restricted systemd account with a real kernel WireGuard handshake between two network namespaces and a second service account on the local socket. Exact peer lookup, unknown address, overlapping route and removal checks passed. A paired test also verified a signed third party vendor decision readback after session withdrawal. Management authority tables in the journal test are fixtures. The network test isolates the roster. Rehearse the complete two-node Management mapping, private portal, issuer, listener and actual application together before exposing the site.

## Public mappings and target rules

Public services have separate policy. A service without authentication is public. Non-interactive service credentials, header checks, PIN and local password mechanisms cannot establish a vendor user identity. Do not reuse them as an interactive sign-in replacement.

The longest literal, case-sensitive location prefix selects both the upstream and its access rule. For example, `/api` also matches `/apiv2`. Use `/api/` when the trailing slash matters. Deleting a target can expose a less specific rule. Review the complete set after every change.

| Target action | Effect |
| --- | --- |
| `inherit` | Apply the service policy. |
| `block` | Reject the request without falling through to another target. |
| `bypass` | Skip user authentication on explicitly public targets only. Private and Agent Network targets cannot use it. Network restrictions still apply. |

Keep backend TLS verification enabled with the enrolled DNS name and trust root. Strip client-supplied identity headers and session credentials before forwarding. Validate path encoding, ambiguous authorities, header policy and custom upstream headers at every hop. Preserve upstream notices and deploy matching proxy and Management versions together.
