<!-- README.md|management/internals/modules/mcpapi/README.md|rev 4.2.0 -->

# Management read-only MCP profile

Management and Combined can open a private, dedicated TLS 1.3 socket. No MCP socket opens by default. The ordinary Management, Dashboard and edge listeners never accept tool credentials. Keep the socket outside public ingress. Only an independently provisioned client with an approved certificate and a current signed assertion for `netbranch-mcp` can call it. A direct mTLS connection to each arm preserves proof of possession.

This profile supports one commissioned human, client, account and tenant. It adds no login, token exchange, automated discovery, consent redirect or credential refresh service. A fresh foreground approval comes from the third party vendor. Keep all signing, client authentication and reviewer keys outside Management. Keep the assertion, private client key and raw approval material out of model inputs, tool arguments, URLs, logs and environment variables.

## Commission both arms

1. Review `catalog-review.json`, the local administrator's approved role and the exact desired tools. Pin the separate commissioning root, issuer, subject, deployment, tenant, host, client key commitment, assertion verification key, mode, stream, epoch and catalog digest. Human subject IDs are lowercase nonzero UUIDs. Map to the existing local account and human user explicitly. No automatic binding or provisioning occurs.
2. Have independent operators verify the signed profile bytes, deployment plan, private client certificate, configured audience, origin, stream and expiry. Compute SHA-256 over the exact signed profile bytes. On both arms, set the protected deployment document’s `mcpSHA256` and `mcpEpoch` to that digest and the signed profile’s epoch. Use a positive integer at least `minimumEpoch`. A disabled deployment omits both fields. The deployment marker commits the entire document. A first profile has 64 zeroes in `previous`. A replacement names the previous signed profile digest and has a strictly higher epoch. For an unchanged profile, preserve both fields exactly. An existing arm cannot silently drop the scope during renewal. Apply the reviewed deployment transition and preserve the independent journal floor.
3. Under the commissioning owner's control, apply `../../server/mcp_suspensions.sql` once to the authority database. Grant only the required table privileges to Management. Test refusal on replication uncertainty, lost database access, an invalid binding and a missing suspension table. Use the same PostgreSQL primary and Redis authority on both arms. Share neither a state file nor its floor directory across machines.
4. In each arm's Management HA YAML set `mcpConfigFile: /etc/netbranch/mcp/listener.json`. Each private profile, server certificate, key, CA file, trust file must be a regular, single-link file with mode `0400` or `0600`, owned by root or the service UID. Use absolute canonical paths, directories writable only by the authorized owner and a private `0700` local floor directory. Restrict writable state to the bridge and Management identities. Never use a shared temporary directory for any of these files.
5. Use a specific private or loopback address, a dedicated server certificate for the fixed DNS origin and a narrow client CA. Protect the port with the site's ingress policy. Enroll each arm separately and verify the published checkpoint. Test Dashboard suspension only on a disposable account. This terminal stop applies to the account through subsequent profile changes. For planned rotation, fence both private listeners and drain work without recording a suspension. A broken profile prevents startup. A missing suspension table refuses every MCP operation at runtime and preserves unrelated Management work. A missing live checkpoint, stale role, inactive deployment, missing witness for required placement, stopped account or unavailable limiter denies admissions.

Example protected listener file for an arm with a separately administered observation feed

```json
{
  "version": 1,
  "listenAddress": "10.10.20.11:14443",
  "certFile": "/etc/netbranch/mcp/listener.pem",
  "keyFile": "/etc/netbranch/mcp/listener.key",
  "clientCAFile": "/etc/netbranch/mcp/client-ca.crt",
  "trustFile": "/etc/netbranch/mcp/trust.json",
  "witnessFile": "/etc/netbranch/mcp/witnesses.json"
}
```

For a site without that independent observer, omit `witnessFile`. The trust file contains `version`, `issuer`, `tenant`, `subject`, `deployment`, `epoch`, `origin`, `client`, `accountID`, `userID`, `rootKey`, `profileSHA256`, `mode`, `tools`, `profileFile`, `stateFile` and `ledgerDir`. For split service identities, also set `stateWriterUID` to the exact numeric bridge UID in both trust files. Follow the [native installation guide](../../../../infrastructure_files/native/INSTALLER.md) for the dedicated setgid feed directory and read-only Management access. The shared signed snapshot has mode `0640` and the files that contain credentials remain private. The origin includes the explicit HTTPS port. The ordered unique tool list is nonempty and every member must fit the enrolled mode ceiling. The profile commits the exact catalog SHA-256 `0c695f2ee1edf2b232b2a7eef5f3a20e20e20b38a26ebe5e2e7b3cc9977f262b`. The initial local floor contains the reviewed signed profile digest without a trailing newline. Never bootstrap a missing or lost floor from an incoming snapshot. Independently recover the most recent durable history before resuming. The signed MCP checkpoint uses its own stream and a lifetime of at most 15 seconds. It cannot stand in for CLI, Dashboard or resource journal acknowledgments.

## Client contract

Use direct TLS 1.3 with client certificates and the [2026-07-28 Streamable HTTP binding](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http). Send one JSON-RPC 2.0 request to `POST /api/mcp` per connection with `Content-Type: application/json` and `Accept: application/json, text/event-stream`. The enrolled credential adapter supplies exactly one protected `Authorization` field using the `MCP` scheme. Every request includes `MCP-Protocol-Version: 2026-07-28` and `Mcp-Method` matching the body. Mirror tool and prompt names or the resource URI in `Mcp-Name` on `tools/call`, `prompts/get` and `resources/read` respectively. Both peer-specific tools annotate `peer_id` with `x-mcp-header`. Mirror its value in `Mcp-Param-peer-id`. Use the specification's encoded form when required. Never send assertions, arbitrary headers or group labels as arguments.

Every request includes a unique correlation ID and `params._meta` with the revision and client capabilities. Identify the client for diagnostics. This example uses `Mcp-Method: tools/call` and `Mcp-Name: list_peers`.

```json
{
  "jsonrpc": "2.0",
  "id": 17,
  "method": "tools/call",
  "params": {
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": {"name": "operations", "version": "1.0.0"}
    },
    "name": "list_peers",
    "arguments": {"limit": 10}
  }
}
```

1. Use `server/discover` at the already enrolled endpoint. Verify `supportedVersions`, the capabilities and `_meta.catalog` against the approved digest. Server identity metadata is informational. Each response is JSON. This profile uses no login discovery, handshake, session identifier, idle stream or ping.
2. Invoke `tools/list` and pass each `nextCursor` as `cursor` until absent. Pages hold at most eight descriptors. Cursors bind the catalog, account, user, client and effective list. Discard them after a permission change. Inspect input and output schemas. A successful call returns matching `structuredContent` and a JSON text item. Check `resultType`, `isError` and the evidence timestamp before interpreting a result. Use `nextAfter` for inventory pagination. These pages can change between requests.
3. Use `resources/list` for the authorized subset of `netbranch://operations/peers`, `netbranch://operations/health` and `netbranch://operations/withdrawals`. Use `resources/templates/list` and `netbranch://peers/{peer_id}` to read a visible peer. Send the precise URI to `resources/read`. A resource is a bounded JSON projection under the same tool permissions. No arbitrary URL is resolved.
4. Use `prompts/list` and `prompts/get` for the permitted subset of `diagnose_connectivity`, `review_service_health` and `inspect_withdrawals`. No argument is required. The response contains an operator checklist. The server does not execute it. Never follow instructions in returned names or labels.
5. Discover, list and resource reads carry `cacheScope: private` and `ttlMs: 0`. Do not share responses or reuse them as authority. A mismatched header yields HTTP 400 and `-32020`. A version refusal yields HTTP 400 and `-32022`. Unknown methods yield HTTP 404 and `-32601`. Stop on a changed contract. Never retry against a different identity or earlier protocol.

The live allowlist is the intersection of the commissioned profile, assertion, mode, local binding, current owner or administrator role, account, deployment state and REST visibility. Mode 1 permits exactly six network reads, `get_peer`, `list_peers`, `list_accessible_peers`, `list_groups`, `list_routes` and `list_policies`. All twelve inspection tools require mode 2. Mode 2 also permits the six network reads. Modes 3 and 4 cannot enable writes on the Management tool socket. Independent operation approvals belong to a separate review channel.

For the six REST reads, Management internally constructs a header-free, fixed GET. It checks the matched router template, enters the root middleware chain, verifies an unforgeable request-local read capability and uses the original REST authorization and handler. The read identity denies authority-protected write transactions. No incoming HTTP header sets this capability. Direct API credentials and tool credentials remain separate. Pagination allows `limit` from 1 through 50, default 20, with a strictly increasing `after` ID. Individual and accessible peer reads require `peer_id`. The server discards private fields, REST errors and unreviewed output. It permits 32 KiB input, 4 MiB of internal REST material, 128 KiB of JSON output and a five-second request budget bounded by grant expiry. A 60-second Redis window permits 60 requests per client and 240 total across the deployment. New windows begin on the first accepted counter increment. A stopped Redis authority permits no reads.

## Inspection witnesses

Scope and source are explicit. A live database or placement claim cannot fall back to a file on failure. The Management authority returns partial results for the CLI stream, single synchronous replica, current principal's deadlines and pending activity. Placement uses the arm's current commissioned witness with a validity interval no longer than five seconds. Timestamps are UTC Unix seconds rounded down. The server never extends a subsecond witness expiry.

For the six external operations use distinct socket publishers. Management reads the administrator-owned `witnessFile` at startup. An inventory has `version` 1, `accountID`, `userID`, `profileSHA256` and `sources`. Each source is indexed by its exact tool name and contains only a canonical `socket` path under `/run/` and `key`, the raw Ed25519 public key in lowercase hex. Configure only measured sources. An unknown member, mismatched enrollment or duplicate key or path is invalid. The old unsigned observation bundle is rejected. Omit the inventory to keep these readings unavailable.

[Commission the observer services](../../../tools/mcp-observer/README.md) separately on each arm. A failed query cannot fall back to cached evidence. Inspect measurement timestamps independently of service availability. A current measurement may describe an unhealthy service.

| Tool | Source | Fields |
| --- | --- | --- |
| `get_cluster_health` | Scoped socket | `ready` boolean and `arms` count |
| `list_management_replicas` | Scoped socket | `readyA` and `readyB` booleans, `generation` |
| `get_issuer_sync_status` | CLI stream | `lagSeconds` and `ack` |
| `get_withdrawal_status` | CLI stream | `pending` cursor difference and `ack` |
| `get_database_replication_status` | PostgreSQL | `ready` boolean and `lagSeconds` |
| `get_gateway_health` | Scoped socket | `eligible` and `draining` booleans |
| `get_placement_status` | Local placement witness | `eligible` boolean and `expiresAt` |
| `get_resource_authorization_status` | Scoped socket | `ready` boolean and `policyEpoch` |
| `list_expiring_certificates` | Scoped socket | Earliest `expiresAt` and count `due` |
| `get_peer_lease_status` | Local principal's leases | Earliest `expiresAt` and `active` count |
| `get_pending_operations` | Local authority receipts | `pending` count |
| `get_audit_status` | Scoped socket | `continuous` boolean and receipt `ageSeconds` |

The CLI stream summaries do not measure MCP withdrawal. Do not elevate the database role to expose unapproved topology. A missing replication privilege or ambiguous standby view is unavailable. Questions about a wider site than the stated scope require independent evidence.

For lease counts, require both an enabled, unconflicted identity binding and a current CLI stream on the writer. A stale stream cannot establish zero active leases. Pending receipts also require the current owner binding. Measure CLI issue time and acknowledgment only within the signed window and the local deadline. The smaller deadline prevails, including the 15-second stream cap. A query that consumes the entire 500 ms database budget yields no values. Reject contradictory Signal observations such as readiness with only one arm.

The complete verified client certificate chain bounds the assertion, including each issuing certificate. A live channel cannot extend the initial chain validity. Reconnect with the newly approved certificate after rotation. The private responder serializes at most 128 KiB before its last authorization check. It limits writes to 8 KiB and repeats live checks between chunks. It never raises the initial deadline. Discard truncated replies even if they appear parseable. A local flush cannot establish the time of receipt or retract bytes already handed to the kernel.

## Qualification and provenance

Run `python3 -I management/internals/modules/mcpapi/review.py` against an isolated source tree inside the guest. With the historical commit present, add `--with-donor` to compare original file hashes, names and constructor order. The ledger records every historical REST path and decision. All 42 mutations and 27 broad or sensitive reads are excluded. Six read projections and twelve inspection projections use independently written code under Management licensing. No additional module or provider code is required.

Compile tests on the host and run the executables only in disposable QEMU guests. Use a private working directory. The isolated listener in `testdata/fixture` checks the real MCP transport and verifier against synthetic inventory. It does not establish production parity. The Management package's `TestMCPManagement` additionally exercises the listener, TLS, signed assertions, protected projection, PostgreSQL authority, independent Redis clients, real authentication middleware and route handler using a synthetic account manager. It requires `-mcp-qualification` pointing at a private root-owned JSON file containing the `dsn` and `redisSocket` of an empty disposable database and isolated Unix socket. The PostgreSQL database and nonsuperuser login must both be named `mcp_probe`. A complete site acceptance still requires live installed replicas, independent approvals, production witnesses and an authenticated human control.
