<!-- README.md|management/tools/mcp-observer/README.md|rev 4.2.0 -->
# Read-only inspection publishers

The tool listener can consult six local publishers. Each instance answers one metric for one approved profile, account and principal. The socket is local to Management. Keep it outside ingress. A publisher has no database login or model interface. A missing or malformed measurement gives no positive status.

## Commission an instance

1. Review the [source and field list](../../internals/modules/mcpapi/README.md#inspection-witnesses). Give each source a dedicated non-login user and private group. A separate read-only monitoring owner must establish the measurement, origin, audience, signed service state where applicable, tenant and generation. The publisher authenticates the projection. It cannot validate an untrusted upstream collector or turn a test input into a site observation.
2. Use the supplied certificate service and socket units as a pair. Install under `/etc/systemd/system/` and adjust the binary path and Management group to the reviewed installation. Copy both under distinct unit names for each other selected metric. Change both unit references, socket name, service identity and role path. Require a root-owned socket in `/run`, mode 0660, accessible to Management only. Keep the matching service running after activation to avoid per-request process startup. It takes a single systemd Unix listening socket at descriptor 3. It admits four concurrent connections and sets a 500 ms I/O budget.
3. Provision a separate Ed25519 signing seed as 32 raw bytes under `/etc/netbranch/mcp/certs/`, mode 0400, owned by the service UID. Keep the directory root-controlled, mode 0750, with the publisher's private group. Provision the role and measurement under root ownership, group-readable by the publisher only, mode 0640. Use absolute, normalized, single-link paths. Never expose the seed to Management.
4. On each arm install the administrator-controlled inventory described in the [listener guide](../../internals/modules/mcpapi/README.md), mode 0640 with the Management group. Pin the corresponding public key directly. Enroll unique keys and sockets. Restart the affected listener after an approved inventory change. Never derive endpoints or trust from a query.
5. Load the units, start the socket and service, and validate timing from Management before opening inspection. Recheck healthy and negative samples, refused scopes, stopped publishers and denied signers. Remove the inventory first during retirement, restart the listener and stop both units before removing any keys. Retain the retirement evidence.

### Startup and request timing

Start the service with its socket before admitting monitoring traffic. Under the service identity, startup reads the protected role and seed, verifies local signing on a fixed non-protocol message and erases the temporary signing material. For a Signal pair it checks the two configured private addresses, distinct leaf pins and the configured CA file. A missing, malformed, expired or unreadable required trust file prevents service startup. Restore the approved files and verify service readiness. A live metric from another publisher can be absent while this service starts.

Startup makes no network request. It neither issues an observation nor retains a previous result. The actual request still loads and checks the current role, caller challenge, seed, source, pair and CA as applicable. Retiring or replacing a file can therefore withhold a previously available observation. Require an independently authenticated fresh measurement after any change.

Measure the first request after a cold service start separately from warm and concurrent requests. The 500 ms accepted-socket limit includes file access, probing, projection, signing and writing. Concurrent Signal probes each have at most 400 ms and share the earlier socket limit. The caller's separate 750 ms deadline includes its own transport, verification and projection. Socket activation does not extend the caller's deadline. A timeout withholds values. Do not treat an unavailable response as a degraded pair.

### Role file

```json
{
  "version": 1,
  "tool": "list_expiring_certificates",
  "scope": "REPLACE_WITH_REVIEWED_SCOPE_DIGEST",
  "keyFile": "/etc/netbranch/mcp/certs/seed",
  "input": "/etc/netbranch/mcp/certs/leaves.pem"
}
```

Compute the lowercase SHA-256 scope over six ordered UTF-8 values, each prefixed with its byte length as an unsigned big-endian 64-bit integer. The values are `mcp-witness-v1`, the catalog hex digest, the approved signed profile hex digest, the local account ID, the local user ID and the exact tool name. Use the hex strings as ASCII, without a newline.

For certificate inventory supply up to 64 distinct leaf certificates in PEM format, at most 64 KiB. Earliest expiration and count due within 30 days include expired leaves. Check trust and revocation separately. For other metrics without a direct source a privileged collector must atomically publish a bounded JSON object with `tool`, `scope` and `sample`. The sample contains `observedAt` and `expiresAt` as integer UTC seconds, plus `values` using exactly the named fields. Limit the lifetime to five seconds from observation and file size to 4,096 bytes. Never refresh an old sample by changing its timestamp. Never give the publisher unbounded shell or SQL access.

### Direct Signal pair

The `get_cluster_health` projection can cover two commissioned Signal replicas. This is the readiness of the Signal pair only. It cannot establish Management, database, gateway or whole-site health. Choose this source explicitly and record its meaning with the monitoring duty. Use its own signing identity, socket and scope as above. Set `tool` to `get_cluster_health`, `source` to `signal-pair` and `input` to the absolute path of an administrator-owned pair description. For example, replace the two addresses, issuer path, server identity and leaf hashes before commissioning.

```json
{
  "serverName": "signal.site.example",
  "caFile": "/etc/netbranch/mcp/signal/issuer.pem",
  "a": {"address": "10.22.0.11:18081", "leafSHA256": "REPLACE_A"},
  "b": {"address": "10.22.0.12:18081", "leafSHA256": "REPLACE_B"}
}
```

Require two distinct private IPs, two distinct lowercase SHA-256 hashes of the DER leaf certificates, one TLS server DNS name and a single CA certificate in PEM. Use the supplied `netbranch-mcp-signal.service` and matching socket. Install a service drop-in with `IPAddressAllow=` for each of the two exact enrolled addresses. Keep the files root-owned. Give the dedicated publisher group read access only. Permit `AF_UNIX` and the selected IP family in this unit, with egress restricted to the two literal addresses and ports by the site firewall. Keep the certificate-only duty restricted to `AF_UNIX`. Recommission the pin when replacing either server certificate. Never pass model-supplied addresses to a service.

The publisher contacts both endpoints concurrently, under one 400 ms budget, using TLS 1.3 with chain, name and leaf verification. The only request is `GET /health/signal-ha`. It uses no proxy, DNS lookup, cache or redirect. Two verified 204 replies produce `ready=true` and `arms=2`. A verified 503 reduces the count and reports `ready=false`. Loss of an endpoint, an unknown identity or any malformed response makes the reading unavailable. The result lives for at most three seconds from observation and the Management source deadline stays at 750 ms. No aggregate, file snapshot or older reading replaces a failed probe.

The health response must finish with a clean EOF. It requires HTTP/1.1, one `Cache-Control: no-store` header, at most 4,096 bytes and an empty body. A 204 omits Content-Length. A 503 may specify Content-Length once as zero. Neither response permits transfer coding, trailers, an upgrade or content encoding. A server that keeps the connection open past the budget cannot establish current health. The publisher closes the connection and sends no evidence.

### Deadline diagnosis

Account for each HTTP arm within 400 ms of the shared launch, including scheduler time. Count publisher startup work after socket acceptance within 500 ms and reader work from challenge generation through signature verification and projection within 750 ms. An earlier enclosing deadline shortens a nested budget. Never sum these limits to create a longer timeout.

Production builds have no timing output. In a disposable guest lane, first compile a separate diagnostic pair on the host.

```sh
go build -tags mcpdiagnostics -trimpath -o mcp-observer-diag ./management/tools/mcp-observer
go test -c -tags mcpdiagnostics -trimpath -o mcpapi-diag.test ./management/internals/modules/mcpapi
```

Use a private test unit to collect standard output only. Retain the production unit's isolation and keep ordinary logs disabled. Each `mcp-time` line identifies a reader, publisher or fixed arm, the last phase, a status and monotonic durations in microseconds. The total includes initial dispatch. A refused reader can be the deliberate foreign-account check. Match each trial to its expected status before aggregating. A timeout, missing record or interrupted call still counts toward attempted requests.

Test the first request, independent repeated requests, simultaneous requests, changed pin, a verified 503, restoration and a stopped publisher. Verify that loss of one arm yields no current reading. Probe both original pins after rejoin. Repeat with uninstrumented binaries under the same isolation, keeping the two runs distinct. The diagnostic output and separately timed direct HTTP calls cannot establish signed production performance.

### Wire contract

The requester writes a single JSON object containing `version` 1, `tool`, `scope` and `nonce`, then closes its write half. The nonce is 32 cryptographically random bytes encoded as lowercase hex. Limit requests to 512 bytes. The response contains the raw 64-byte Ed25519 signature followed by the exact UTF-8 JSON sample. The signed bytes are `netbranch/mcp/witness/v1`, a zero byte, the exact request, a zero byte and the exact sample. Close on error without a reply. Management requires a matching signature, a current bounded measurement and a complete response of at most 4,096 bytes within 750 ms. There is no automatic retry or alternate file source.

## Systemd certificate inventory test

Use a disposable QEMU guest with systemd, the `nb-management` service identity, OpenSSL, Python 3 and the cryptography package. Keep the guest connected to its own site only. Compile on the host from the repository root.

```sh
go build -trimpath -o mcp-observer ./management/tools/mcp-observer
go test -c -trimpath -o mcpapi.test ./management/internals/modules/mcpapi
```

Copy the executables, [guest test](../../../tests/integration/guest/mcp_certificate_service.sh), both unit templates and a file named `catalog.sha256` into one protected guest directory. The file contains only the 64 lowercase hexadecimal characters from the signed catalog review and a newline. Use a public PEM leaf from that guest. A private key is never an input to the test.

```sh
bash mcp_certificate_service.sh ./mcp-observer ./mcpapi.test /etc/netbranch/tls.pem
```

The test uses the stock units with isolated path and account substitutions. It refuses occupied test paths, creates a temporary publisher identity and checks the actual signed reply as the non-root Management reader. It verifies the expiry and count against the public leaf, exercises malformed and missing inventory, then tests recovery and loss of the provider. The test removes its units and account. Keep a separate operator review of the coverage, trust and revocation state of the installed certificate inventory.
