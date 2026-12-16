<!-- README.md|management/tools/mcp-observer/README.md|rev 4.0.0 -->
# Read-only inspection publishers

The tool listener can consult six local publishers. Each instance answers one metric for one approved profile, account and principal. The socket is local to Management. Keep it outside ingress. A publisher has no database login or model interface. A missing or malformed measurement gives no positive status.

## Commission an instance

1. Review the [source and field list](../../internals/modules/mcpapi/README.md#inspection-witnesses). Give each source a dedicated non-login user and private group. A separate read-only monitoring owner must establish the measurement, origin, audience, signed service state where applicable, tenant and generation. The publisher authenticates the projection. It cannot validate an untrusted upstream collector or turn a test input into a site observation.
2. Use the supplied certificate service and socket units as a pair. Install under `/etc/systemd/system/` and adjust the binary path and Management group to the reviewed installation. Copy both under distinct unit names for each other selected metric. Change both unit references, socket name, service identity and role path. Require a root-owned socket in `/run`, mode 0660, accessible to Management only. Keep the matching service running after activation to avoid per-request process startup. It takes a single systemd Unix listening socket at descriptor 3. It admits four concurrent connections and sets a 500 ms I/O budget.
3. Provision a separate Ed25519 signing seed as 32 raw bytes under `/etc/netbird-ha/mcp/certs/`, mode 0400, owned by the service UID. Keep the directory root-controlled, mode 0750, with the publisher's private group. Provision the role and measurement under root ownership, group-readable by the publisher only, mode 0640. Use absolute, normalized, single-link paths. Never expose the seed to Management.
4. On each arm install the administrator-controlled inventory described in the [listener guide](../../internals/modules/mcpapi/README.md), mode 0640 with the Management group. Pin the corresponding public key directly. Enroll unique keys and sockets. Restart the affected listener after an approved inventory change. Never derive endpoints or trust from a query.
5. Load the units, start the socket and service, and validate timing from Management before opening inspection. Recheck healthy and negative samples, refused scopes, stopped publishers and denied signers. Remove the inventory first during retirement, restart the listener and stop both units before removing any keys. Retain the retirement evidence.

### Role file

```json
{
  "version": 1,
  "tool": "list_expiring_certificates",
  "scope": "REPLACE_WITH_REVIEWED_SCOPE_DIGEST",
  "keyFile": "/etc/netbird-ha/mcp/certs/seed",
  "input": "/etc/netbird-ha/mcp/certs/leaves.pem"
}
```

Compute the lowercase SHA-256 scope over six ordered UTF-8 values, each prefixed with its byte length as an unsigned big-endian 64-bit integer. The values are `mcp-witness-v1`, the catalog hex digest, the approved signed profile hex digest, the local account ID, the local user ID and the exact tool name. Use the hex strings as ASCII, without a newline.

For certificate inventory supply up to 64 distinct leaf certificates in PEM format, at most 64 KiB. Earliest expiration and count due within 30 days include expired leaves. Check trust and revocation separately. For other metrics a privileged collector must atomically publish a bounded JSON object with `tool`, `scope` and `sample`. The sample contains `observedAt` and `expiresAt` as integer UTC seconds, plus `values` using exactly the named fields. Limit the lifetime to five seconds from observation and file size to 4,096 bytes. Never refresh an old sample by changing its timestamp. Never give the publisher unbounded shell or SQL access.

### Wire contract

The requester writes a single JSON object containing `version` 1, `tool`, `scope` and `nonce`, then closes its write half. The nonce is 32 cryptographically random bytes encoded as lowercase hex. Limit requests to 512 bytes. The response contains the raw 64-byte Ed25519 signature followed by the exact UTF-8 JSON sample. The signed bytes are `netbird-ha/mcp/witness/v1`, a zero byte, the exact request, a zero byte and the exact sample. Close on error without a reply. Management requires a matching signature, a current bounded measurement and a complete response of at most 4,096 bytes within 750 ms. There is no automatic retry or alternate file source.
